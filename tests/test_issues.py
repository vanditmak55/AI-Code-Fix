"""From a test to an approved fix: the issues in the chat, the words of a fix, fixes with several parts, branches, looking things up online, and the tools that fit. No Docker, no network, no AI."""
import json
import subprocess
import time

import pytest

import checks
import fitted
import online
import server
from conftest import git, mcp_call

J = json.loads
WORDS = {"title": "Sums come out right", "problem": "Totals are wrong.", "cause": "The numbers are subtracted.", "help": "Every total is right again."}
OLD, NEW = "  return a - b;\n", "  return a + b;\n"


def issue(n, sev="high", area="security", **k):
    return {**checks.finding("osv", area, sev, f"Problem {n}", f"Text {n}", f"Advice {n}", "app.js", n, ids=[str(n)]), **k}


def scan(pid, *found):
    now = time.time()
    server.x("INSERT INTO scans(project_id,created,data) VALUES(?,?,?)", (pid, now, json.dumps({"created": now, "findings": list(found), "scores": {"security": 40}, "tools": {"osv": {"ok": True}}, "target": "", "about": {}})))
    return [f["key"] for f in found]


@pytest.fixture()
def pid(project):
    for s in (server._SCANS, server._REPORT_ONLY, server._MOVING, server._DEPLOYING, server._ONLINE):
        s.clear()
    return project["id"]


@pytest.fixture()
def ai(pid, client, monkeypatch):
    """A stand-in for the AI: notes what it is told, then does what the test says."""
    client.post("/api/ai", {"api_key": "k"})
    box = {"said": [], "do": lambda: None}

    async def events(p, message):
        box["said"].append(message)
        box["do"]()
        yield {"type": "reply", "text": "done"}

    monkeypatch.setattr(server, "chat_events", events)
    return box


def care(client, pid):
    return client.get(f"/api/projects/{pid}/care").json()


def root(pid):
    return server.CFG["work"] / pid


# ---------------------------------------------------------------- the words of a fix
def test_an_ai_cannot_save_a_fix_without_the_words_for_the_person(pid, mcp_server, client):
    base = {"project_id": pid, "file": "app.js", "old_text": OLD, "new_text": NEW, "explanation": "sign"}
    err, text = mcp_call(mcp_server.url, "propose_fix", {**base, "title": "Better sums"})
    assert err and "problem, cause, help are missing" in text and client.get(f"/api/projects/{pid}/fixes").json()["fixes"] == []
    err, text = mcp_call(mcp_server.url, "propose_fix", {**base, **WORDS, "area": "bugs", "severity": "high", "page": "/cart"})
    assert not err
    assert client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]["info"] == {**WORDS, "area": "bugs", "severity": "high", "page": "/cart"}
    assert mcp_call(mcp_server.url, "propose_file", {"project_id": pid, "file": "a.html", "content": "<p>", "explanation": "x"})[0]


@pytest.mark.parametrize("page", ["//evil.example", "https://evil.example", "/a b", "javascript:alert(1)"])
def test_the_page_of_a_fix_stays_inside_the_preview(page):
    assert "page" not in J(server.fix_info(**WORDS, page=page))


def test_an_older_fix_gets_its_explanation(pid, client, ai):
    fid = J(server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign"))["id"]
    ai["do"] = lambda: server.tool_explain_fix(pid, fid, **WORDS)
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"preset": "explain"})
    assert f"Fix {fid} in app.js" in ai["said"][0] and ev[0]["text"] == "Explain the fixes in plain words."
    assert client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]["info"]["cause"] == WORDS["cause"]
    assert client.post(f"/api/projects/{pid}/chat", {"preset": "explain"}).status_code == 409, "nothing is left to explain"


# ---------------------------------------------------------------- one fix, several parts
def two(pid):
    a = J(server.tool_propose_file(pid, "sum.js", "module.exports = 1;\n", "new", **WORDS))["id"]
    b = J(server.tool_propose_fix(pid, "app.js", OLD, "  return a + b; // sum.js\n", "uses it", with_fix=a))["id"]
    return a, b


def state(client, pid):
    return {f["id"]: f["status"] for f in client.get(f"/api/projects/{pid}/fixes").json()["fixes"]}


def test_the_parts_of_a_fix_are_one_decision(pid, client):
    a, b = two(pid)
    f = {f["id"]: f for f in client.get(f"/api/projects/{pid}/fixes").json()["fixes"]}
    assert f[b]["info"]["with"] == a and f[b]["info"]["cause"] == WORDS["cause"] and server.fix_counts(pid)["pending"] == 1
    assert client.post(f"/api/fixes/{b}/approve").json()["id"] == b
    assert set(state(client, pid).values()) == {"approved"} and (root(pid) / "sum.js").exists() and "sum.js" in (root(pid) / "app.js").read_text()
    client.post(f"/api/fixes/{a}/undo")
    assert set(state(client, pid).values()) == {"pending"} and not (root(pid) / "sum.js").exists() and OLD in (root(pid) / "app.js").read_text()
    client.post(f"/api/fixes/{a}/reject")
    assert set(state(client, pid).values()) == {"rejected"}


def test_when_one_part_no_longer_fits_none_is_applied(pid, client):
    a, b = two(pid)
    f = root(pid) / "app.js"
    f.write_text(f.read_text().replace(OLD, "  return 0;\n"))
    assert client.post(f"/api/fixes/{a}/approve").status_code == 409
    assert set(state(client, pid).values()) == {"conflict"} and not (root(pid) / "sum.js").exists()


def test_a_part_needs_a_fix_of_the_same_project(pid):
    with pytest.raises(server.ToolError):
        server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", with_fix=999)


# ---------------------------------------------------------------- issues in the chat
def test_a_test_lists_its_issues_in_the_chat_and_asks_what_to_start_with(pid, client, ai):
    scan(pid, issue(1, "low", "seo"), issue(2), issue(3, "medium", "seo"))
    server.post_issues(pid, "tools")
    row = [m for m in client.get(f"/api/projects/{pid}/chat/history").json()["messages"] if m["kind"] == "issues"][0]
    assert [i["title"] for i in J(row["content"])["items"]] == ["Problem 2", "Problem 3", "Problem 1"], "the most important first"
    ask = care(client, pid)["ask"]
    assert ask["kind"] == "start" and "3 issues" in ask["questions"][0]["question"] and "Problem 2" in ask["questions"][0]["question"]
    first = ask["questions"][0]["options"][0]["label"]
    client.stream(f"/api/projects/{pid}/chat", {"answers": {"id": ask["id"], "items": [[first]]}})
    assert "Problem 2" in ai["said"][0] and "Problem 3" not in ai["said"][0]


def test_solving_leaves_out_what_has_a_fix_or_was_put_aside(pid, client, ai):
    k = scan(pid, issue(1), issue(2), issue(3, "low", "seo"), issue(4, "medium", "bugs"))
    server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", **WORDS, issue=f"{k[0]}, {k[1]}")
    assert [i["id"] for i in care(client, pid)["open"]] == [k[3], k[2]]
    r = client.post(f"/api/projects/{pid}/care/issue", {"id": k[3]}).json()
    assert [i["id"] for i in r["open"]] == [k[2]] and r["ignored"][k[3]]["by"] == "person"
    assert len(client.post(f"/api/projects/{pid}/care/issue", {"id": k[3], "back": True}).json()["open"]) == 2
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"solve": "top"})
    assert "Problem 4" in ai["said"][0] and "Problem 3" not in ai["said"][0], "small things wait for the person"
    client.stream(f"/api/projects/{pid}/chat", {"solve": [k[2]]})
    assert "Problem 3" in ai["said"][1] and "Problem 4" not in ai["said"][1]
    assert client.post(f"/api/projects/{pid}/chat", {"solve": "security"}).status_code == 409


def test_the_ai_can_close_a_false_alarm_only_while_it_works_here(pid, client):
    k = scan(pid, issue(1))
    with pytest.raises(server.ToolError):
        server.tool_close_issue(pid, k[0], "It is checked elsewhere.")
    server._BUSY.add(pid)
    try:
        with pytest.raises(server.ToolError):
            server.tool_close_issue(pid, "nope", "It is checked elsewhere.")
        server.tool_close_issue(pid, k[0], "It is checked elsewhere.")
    finally:
        server._BUSY.discard(pid)
    c = care(client, pid)
    assert c["open"] == [] and c["ignored"][k[0]]["by"] == "ai" and c["ignored"][k[0]]["why"] == "It is checked elsewhere."


def test_ideas_for_the_project_are_kept(pid, client):
    server.tool_save_brief(pid, {"what": "A shop"}, [{"title": "Repairs page", "prompt": "Create a page about repairs."}])
    assert care(client, pid)["ideas"] == [{"title": "Repairs page", "prompt": "Create a page about repairs."}]


# ---------------------------------------------------------------- branches
@pytest.fixture()
def branched(repo, client):
    git(repo, "checkout", "-q", "-b", "sale")
    (repo / "sale.txt").write_text("sale\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "sale")
    git(repo, "checkout", "-q", "main")
    r = client.post("/api/projects", {"name": "b", "repo_url": str(repo), "branch": "main"}).json()
    for s in (server._SCANS, server._MOVING):
        s.clear()
    return r["id"], repo


def test_every_branch_keeps_its_own_work(branched, client):
    pid, _ = branched
    u = f"/api/projects/{pid}/branches"
    b = client.get(u).json()
    assert b["branch"] == "main" and set(b["branches"]) == {"main", "sale"} and b["behind"] == 0
    fid = J(server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", **WORDS))["id"]
    client.post(f"/api/fixes/{fid}/approve")
    scan(pid, issue(1))
    assert client.post(u, {"branch": "sale"}).status_code == 200
    assert (root(pid) / "sale.txt").exists() and OLD in (root(pid) / "app.js").read_text() and state(client, pid) == {} and care(client, pid)["scan"] is None
    assert client.post(u, {"branch": "main"}).status_code == 200
    assert not (root(pid) / "sale.txt").exists() and NEW in (root(pid) / "app.js").read_text() and state(client, pid) == {fid: "approved"} and care(client, pid)["scan"]


@pytest.mark.parametrize("name", ["nope", "", "--upload-pack=x", "../main"])
def test_only_a_branch_that_exists_can_be_chosen(branched, client, name):
    assert client.post(f"/api/projects/{branched[0]}/branches", {"branch": name}).status_code >= 400
    assert client.get(f"/api/projects/{branched[0]}/branches").json()["branch"] == "main"


def test_the_branch_stays_while_something_runs(branched, client):
    pid, _ = branched
    server._BUSY.add(pid)
    try:
        assert client.post(f"/api/projects/{pid}/branches", {"branch": "sale"}).status_code == 400
    finally:
        server._BUSY.discard(pid)
    server._MOVING.add(pid)
    try:
        assert client.post(f"/api/projects/{pid}/test", {}).status_code == 409 and client.post(f"/api/projects/{pid}/deploy", {}).status_code == 409
    finally:
        server._MOVING.discard(pid)


def test_the_newest_code_keeps_approved_fixes_and_hands_back_what_no_longer_fits(branched, client):
    pid, repo = branched
    a = J(server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", **WORDS))["id"]
    b = J(server.tool_propose_fix(pid, "src/page.html", "Hello", "Welcome", "word", **WORDS))["id"]
    for i in (a, b):
        client.post(f"/api/fixes/{i}/approve")
    (repo / "src" / "page.html").write_text("<h1>Changed</h1>\n")
    git(repo, "commit", "-qam", "words")
    assert client.get(f"/api/projects/{pid}/branches").json()["behind"] == 1
    said = client.post(f"/api/projects/{pid}/branches", {"update": True}).json()["said"]
    assert "1 new commit" in said and "1 no longer fits" in said
    assert NEW in (root(pid) / "app.js").read_text() and "Changed" in (root(pid) / "src/page.html").read_text()
    s = state(client, pid)
    assert s[a] == "approved" and s[b] != "approved"
    assert subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True).stdout.strip() == "", "the person's repository is never changed"


# ---------------------------------------------------------------- online
@pytest.mark.parametrize("url", ["http://example.com", "https://localhost/x", "https://127.0.0.1/", "https://user:pw@example.com/", "https://example.com:8443/", "https://example.com/?d=" + "a" * 90, "https://example.com/" + "A1" * 40, "file:///etc/passwd"])
def test_only_plain_public_pages_can_be_opened(url):
    with pytest.raises(online.OnlineError):
        online.good_url(url)


def test_a_public_name_that_leads_into_the_home_network_is_refused(monkeypatch):
    monkeypatch.setattr(checks.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.1.10", 443))])
    with pytest.raises(online.OnlineError):
        online.good_url("https://router.example.com/")


def test_looking_things_up_can_be_switched_off_and_has_a_limit(pid, client, monkeypatch):
    monkeypatch.setattr(online, "search", lambda text, keys, limit=8: ([{"title": "t", "url": "https://a.example", "text": "x"}], "Tavily"))
    with pytest.raises(server.ToolError):
        server.tool_web_search(pid, "lamp repair")  # nothing works for the person right now
    monkeypatch.setattr(server, "_BUSY", {pid})
    assert J(server.tool_web_search(pid, "lamp repair"))["through"] == "Tavily"
    for secret in ("write to ann@example.com", "a" * 45):
        with pytest.raises(server.ToolError):
            server.tool_web_search(pid, secret)
    server._ONLINE[pid] = server.ONLINE_MAX
    with pytest.raises(server.ToolError):
        server.tool_web_search(pid, "lamp repair")
    server._ONLINE.clear()
    server._ONLINE.pop(pid, None)
    assert client.post(f"/api/projects/{pid}/care/online", {"on": False}).json()["online"]["on"] is False
    with pytest.raises(server.ToolError):
        server.tool_web_search(pid, "lamp repair")


def test_the_key_of_a_search_service_never_reaches_the_page_or_the_disk(pid, client):
    r = client.post(f"/api/projects/{pid}/care/online", {"tavily": "tvly-very-secret-key", "words": "lamp repair\n\nlamps"})
    o = r.json()["online"]
    assert r.status_code == 200 and "very-secret" not in r.text and {s["id"]: s["key_set"] for s in o["services"]} == {"firecrawl": False, "tavily": True, "brave": False} and o["words"] == ["lamp repair", "lamps"]
    assert all(b"very-secret" not in p.read_bytes() for p in server.CFG["data"].glob("*.db*")) if "data" in server.CFG else True


# ---------------------------------------------------------------- the tools that fit
def test_only_the_tools_that_fit_the_code_are_used():
    f = {"a.py": b"x", "Dockerfile": b"FROM a", ".github/workflows/ci.yml": b"on: push", "k/d.yaml": b"apiVersion: v1\nkind: Pod\n", "run.sh": b"ls"}
    assert {t for t in fitted.FITS if fitted.fits(t, f)} == {"ruff", "hadolint", "zizmor", "checkov", "shellcheck"}
    assert {t for t in fitted.FITS if fitted.fits(t, {"docker-compose.yml": b"services:\n"})} == set()
    assert set(fitted.AREAS_OF) == set(checks.TOOLS) == set(checks.RUN), "every tool belongs to an area and can be run"
    assert "osv" in fitted.tools_for(["security"]) and "osv" not in fitted.tools_for(["seo"])


def test_many_small_settings_are_one_entry(monkeypatch):
    rows = [{"check_id": f"C{n}", "check_name": f"Small setting {n}", "file_path": "/a.tf", "file_line_range": [n, n], "resource": "r"} for n in range(9)] + [{"check_id": "P", "check_name": "Do not admit privileged containers", "file_path": "/a.tf", "file_line_range": [3, 4], "resource": "r"}]
    monkeypatch.setattr(fitted, "_run", lambda *a, **k: {"results": {"failed_checks": rows}})
    found = fitted.run_checkov(None)
    assert [(f["severity"], f["title"]) for f in found] == [("medium", "Do not admit privileged containers"), ("low", "Server settings that could be stricter")]


# ---------------------------------------------------------------- the changes, looked at in the preview
class Shown:
    def __init__(self, pid, answers, phase="running"):
        self.s, self.answers = {"pid": pid, "phase": phase}, answers

    settled = lambda self, pid, seconds=0: True  # noqa: E731
    state = lambda self, pid: self.s  # noqa: E731
    look = lambda self, pid, path: {"page": {"path": path, "status": self.answers.get(path, 200)}}  # noqa: E731


def test_a_page_that_a_fix_breaks_fails_the_check_and_comes_into_the_chat(pid, client, monkeypatch):
    now = time.time()
    server.x("INSERT INTO scans(project_id,created,data) VALUES(?,?,?)", (pid, now, json.dumps({"created": now, "findings": [], "scores": {}, "tools": {}, "target": "", "about": {"pages": [{"path": "/", "status": 200}, {"path": "/old", "status": 404}, {"path": "/cart", "status": 200}]}})))
    monkeypatch.setattr(server, "PREVIEWS", Shown(pid, {"/cart": 500, "/old": 404}))
    r = server.run_tests(pid, False)
    assert not r["ok"] and r["site"]["newly_broken"] == ["/cart"] and "3 pages opened, 1 broken" in r["summary"]
    assert [i["title"] for i in server.issues_from_test(pid)] == ["The page /cart stopped working"]
    monkeypatch.setattr(server, "PREVIEWS", Shown(pid, {"/old": 404}))
    assert server.run_tests(pid, False)["ok"], "a page that was missing before is not blamed on the fixes"
    monkeypatch.setattr(server, "PREVIEWS", Shown(pid, {}, "error"))
    assert not server.run_tests(pid, False)["ok"], "a project that no longer starts fails"
    monkeypatch.setattr(server, "PREVIEWS", Shown("other", {}))
    assert server.run_tests(pid, False)["site"] is None


def test_a_schedule_gets_the_news_first_and_can_be_started_at_once(pid, client, monkeypatch):
    done = []

    async def run(p, kind):
        done.append((p, kind))

    monkeypatch.setattr(server, "scheduled_run", run)
    assert client.post(f"/api/projects/{pid}/care/runsched", {"kind": "seo"}).status_code == 200 and done == [(pid, "seo")]
    assert client.post(f"/api/projects/{pid}/care/runsched", {"kind": "deploy"}).status_code == 400


def test_a_scheduled_check_that_fails_leaves_the_project_free(pid, monkeypatch):
    import asyncio

    def broken(*a):
        raise RuntimeError("down")

    monkeypatch.setattr(server, "_quiet", broken)
    with pytest.raises(RuntimeError):
        asyncio.run(server.scheduled_run(pid, "security"))
    assert pid not in server._SCHED_NOW


def test_the_ai_knows_the_live_address_or_that_nobody_told_it(pid):
    assert "live address of this project is not known" in server.state_block(pid)
    server.set_setting(f"site.{pid}", "https://www.lamps.example")
    assert "live address of this project: https://www.lamps.example" in server.state_block(pid)
