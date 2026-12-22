"""Looking after a project: what the AI knows, new files, changes at once, questions, checks, schedules, news and search data. No Docker, no network, no AI."""
import base64
import io
import json
import threading
import time
import zipfile
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

import checks
import news
import server
import sources
from conftest import mcp_call

J = json.loads


@pytest.fixture()
def pid(project):
    server._SCANS.clear()
    server._REPORT_ONLY.clear()
    return project["id"]


@pytest.fixture()
def at_work(pid):
    server._BUSY.add(pid)
    yield pid
    server._BUSY.discard(pid)


def root(pid):
    return server.CFG["work"] / pid


# ---------------------------------------------------------------- new files
def test_a_new_file_waits_then_is_added_and_taken_out_again(client, pid):
    r = J(server.tool_propose_file(pid, "pages/new/about.html", "<h1>About</h1>\n", "The page about the shop."))
    f = root(pid) / "pages/new/about.html"
    assert r["status"] == "pending" and not f.exists()
    seen = client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]
    assert seen["diff"].startswith("--- /dev/null") and "+<h1>About</h1>" in seen["diff"]
    assert client.post(f"/api/fixes/{r['id']}/approve").status_code == 200 and f.read_text() == "<h1>About</h1>\n"
    assert client.post(f"/api/fixes/{r['id']}/undo").status_code == 200 and not f.exists() and not (root(pid) / "pages").exists(), "the folders made for it go too"
    assert client.post(f"/api/fixes/{r['id']}/approve").status_code == 200 and f.exists()
    f.write_text("changed by hand")
    assert client.post(f"/api/fixes/{r['id']}/undo").status_code == 409 and f.read_text() == "changed by hand", "later work is never deleted"


@pytest.mark.parametrize("file,content", [("app.js", "x"), ("../out.html", "x"), ("/etc/x", "x"), (".env", "A=1"), ("a.html", "  "), ("a.html", "a\0b"), ("a.html", "x" * 200_001), (".git/hooks/pre-commit", "x")])
def test_a_new_file_cannot_replace_leave_the_project_or_hold_secrets(pid, file, content):
    before = sorted(p for p in root(pid).parent.rglob("*"))
    with pytest.raises(server.ToolError):
        server.tool_propose_file(pid, file, content, "why")
    assert sorted(p for p in root(pid).parent.rglob("*")) == before


def test_a_new_file_whose_name_was_taken_meanwhile_is_not_written(client, pid):
    r = J(server.tool_propose_file(pid, "new.html", "mine", "why"))
    with pytest.raises(server.ToolError):
        server.tool_propose_file(pid, "new.html", "again", "why")
    (root(pid) / "new.html").write_text("theirs")
    assert client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]["status"] == "conflict"
    assert client.post(f"/api/fixes/{r['id']}/approve").status_code == 409 and (root(pid) / "new.html").read_text() == "theirs"


# ---------------------------------------------------------------- changes at once
def fix(pid, new="  return a + b;\n"):
    return J(server.tool_propose_fix(pid, "app.js", "  return a - b;\n", new, "add() subtracts."))


def test_changes_are_made_at_once_only_when_chosen_and_only_for_work_in_the_app(client, pid):
    assert client.post(f"/api/projects/{pid}/care/changes", {"changes": "instant"}).json()["changes"] == "instant"
    assert fix(pid)["status"] == "pending", "a connected outside chat never changes files by itself"
    server.x("DELETE FROM fixes")
    server._BUSY.add(pid)
    try:
        r = fix(pid)
        assert r["status"] == "approved" and "return a + b" in (root(pid) / "app.js").read_text()
        assert "AT ONCE" in server.state_block(pid)
        assert J(server.tool_propose_file(pid, "x/y.html", "<p>", "why"))["status"] == "approved" and (root(pid) / "x/y.html").exists()
        server._REPORT_ONLY.add(pid)
        assert not server.at_once(pid)
    finally:
        server._BUSY.discard(pid)
        server._REPORT_ONLY.discard(pid)
    assert client.post(f"/api/fixes/{r['id']}/undo").status_code == 200 and "return a - b" in (root(pid) / "app.js").read_text()
    assert client.post(f"/api/projects/{pid}/care/changes", {"changes": "deploy"}).status_code == 400


def test_a_change_that_breaks_its_file_is_taken_back(client, at_work):
    pid = at_work
    (root(pid) / "a.py").write_text("def f():\n    return 1\n")
    client.post(f"/api/projects/{pid}/care/changes", {"changes": "instant"})
    with pytest.raises(server.ToolError, match="taken back"):
        server.tool_propose_fix(pid, "a.py", "    return 1\n", "    return (1\n", "why")
    assert (root(pid) / "a.py").read_text() == "def f():\n    return 1\n"
    f = client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]
    assert f["status"] == "rejected" and "Taken back" in f["note"]
    with pytest.raises(server.ToolError, match="taken back"):
        server.tool_propose_file(pid, "b.json", "{", "why")
    assert not (root(pid) / "b.json").exists()


# ---------------------------------------------------------------- what the AI knows
def test_what_the_ai_learned_goes_to_every_later_request(client, pid):
    facts = J(server.tool_get_brief(pid))
    assert facts["brief"] is None and "playbook" in facts["note"] and "src/page.html" in facts["facts"]["page_like_files"]
    server.tool_save_brief(pid, {"what": "A lamp shop.", "design": "Colour #223, Georgia"})
    server.tool_save_brief(pid, {"what": "A shop for lamps."})
    s = server.system_prompt(pid, False)
    assert "A shop for lamps." in s and "Georgia" in s and "A lamp shop." not in s
    r = client.post(f"/api/projects/{pid}/care/brief", {"parts": {"what": "", "design": "Blue", "nonsense": "x"}}).json()["brief"]
    assert r["parts"] == {"design": "Blue"} and r["by"] == "person"
    with pytest.raises(server.ToolError):
        server.tool_save_brief(pid, {"password": "x"})
    assert client.post(f"/api/projects/{pid}/care/brief", {"parts": {"design": ""}}).json()["brief"] is None


def test_the_facts_count_colours_and_never_read_secret_files(pid):
    (root(pid) / "style.css").write_text(":root{--main:#AA3311}\nbody{color:#aa3311;font-family:Georgia, serif}\na{color:#aa3311}\nb{color:#fff}")
    f = server.project_facts(pid)
    assert f["colours_most_used"][0] == "#aa3311" and f["fonts"] == ["Georgia, serif"] and f["style_variables"]["--main"] == "#AA3311"
    assert "supersecret" not in json.dumps(f) and ".env" not in json.dumps(f)


def test_every_playbook_is_there_and_names_only_real_tools(pid):
    import re

    for name in server.PLAYBOOKS:
        t = server.tool_get_playbook(name)
        for w in re.findall(r"`([a-z]+_[a-z_]+)`", t):
            assert w in (*server.TOOL_NAMES, "with_fix"), (name, w)
    for bad in ("../server", "", "x"):
        with pytest.raises(server.ToolError):
            server.tool_get_playbook(bad)


# ---------------------------------------------------------------- questions
Q = [{"question": "Which colour?", "options": [{"label": "Blue", "detail": "As now"}, "Red"]}, {"question": "Which pages?", "options": ["Home", "About"], "multiple": True}]


def engine(monkeypatch, seen, act=None):
    async def run(p, message):
        seen.append(message)
        if act:
            act(p)
        yield {"type": "reply", "text": "ok"}

    monkeypatch.setattr(server, "chat_events", run)


def test_the_ai_asks_in_the_message_box_and_gets_the_answers(client, pid, monkeypatch):
    seen = []
    client.post("/api/ai", {"api_key": "k"})
    engine(monkeypatch, seen, lambda p: server.tool_ask_person(p, Q) if len(seen) == 1 else None)
    client.stream(f"/api/projects/{pid}/chat", {"message": "Make a page"})
    ask = client.get(f"/api/projects/{pid}/care").json()["ask"]
    assert ask["questions"][0]["options"] == [{"label": "Blue", "detail": "As now"}, {"label": "Red", "detail": ""}] and ask["questions"][1]["multiple"]
    u = f"/api/projects/{pid}/chat"
    assert client.stream(u, {"answers": {"id": "old", "items": ["a", "b"]}})[0] == 409
    assert client.stream(u, {"answers": {"id": ask["id"], "items": ["a"]}})[0] == 400
    code, ev = client.stream(u, {"answers": {"id": ask["id"], "items": [["Red"], ["Home", "About"]]}})
    assert code == 200 and ev[0]["text"] == "Which colour?\nRed\n\nWhich pages?\nHome, About"
    assert "Red" in seen[1] and "You were working on this:\nMake a page" in seen[1], "an AI that starts afresh each time is told what it was doing"
    assert client.get(f"/api/projects/{pid}/care").json()["ask"] is None
    assert client.stream(u, {"answers": {"id": ask["id"], "items": ["", ""]}})[0] == 409, "answered once"


def test_left_to_the_ai_or_passed_over(client, pid, monkeypatch):
    seen = []
    client.post("/api/ai", {"api_key": "k"})
    engine(monkeypatch, seen, lambda p: server.tool_ask_person(p, Q) if len(seen) in (1, 3) else None)
    u = f"/api/projects/{pid}/chat"
    client.stream(u, {"message": "one"})
    client.stream(u, {"answers": {"id": server.setting(f"ask.{pid}")["id"], "items": ["", ""]}})
    assert "Decide for me." in seen[1]
    client.stream(u, {"message": "two"})
    assert server.setting(f"ask.{pid}")
    client.stream(u, {"message": "something else"})
    assert server.setting(f"ask.{pid}") is None


@pytest.mark.parametrize("bad", [[], [{"question": "x", "options": ["one"]}], [{"question": "", "options": ["a", "b"]}], Q * 3, ["text"], "x"])
def test_questions_must_be_usable(at_work, bad):
    with pytest.raises(server.ToolError):
        server.tool_ask_person(at_work, bad)
    assert server.setting(f"ask.{at_work}") is None


def test_a_question_can_ask_for_text_only(at_work):
    server.tool_ask_person(at_work, [{"question": "How is a lamp made?", "options": []}, {"question": "What is your phone number?"}])
    assert [q["options"] for q in server.setting(f"ask.{at_work}")["questions"]] == [[], []]


def test_an_outside_chat_cannot_ask_or_start_checks(pid, mcp_server):
    assert mcp_call(mcp_server.url, "ask_person", {"project_id": pid, "questions": Q})[0]
    assert mcp_call(mcp_server.url, "run_checks", {"project_id": pid})[0]
    err, text = mcp_call(mcp_server.url, "see_page", {"project_id": pid})
    assert err and "preview is not running" in text


# ---------------------------------------------------------------- the checking tools
def fake_job(monkeypatch, results, seen=None):
    """results: one dict per run, tool -> findings (None: it did not run)."""
    runs = iter(results)

    class Job:
        def __init__(self, instance, files, secret, step, cancel, tools, versions, keys, at, live):
            self.tools, self.step, self.cancel = tools, step, cancel
            if seen is not None:
                seen.append({"files": files, "secret": secret, "tools": tools, "live": live})

        def run(self):
            self.step("Looking")
            r = {t: v for t, v in next(runs).items() if t in self.tools}
            found = [f for v in r.values() for f in v or []]
            return {"created": time.time(), "tools": {t: {"ok": v is not None, "note": "No."} for t, v in r.items()}, "findings": found, "scores": {"security": 100 - 10 * sum(f["area"] == "security" for f in found), **({"seo": 100 - 10 * sum(f["area"] == "seo" for f in found)} if r.get("crawl") is not None else {})}, "about": {"packages": {}}, "target": None}

    monkeypatch.setattr(checks, "Job", Job)


A = checks.finding("osv", "security", "critical", "lodash 1 has 1 known security hole", file="package.json", ids=["CVE-2020-1"])
B = checks.finding("code", "security", "medium", "eval is used", file="app.js", line=14)
C = checks.finding("crawl", "seo", "medium", "Pages without a description", where=["/"])


def test_a_check_says_what_is_new_and_gone_and_keeps_what_was_not_looked_at(pid, monkeypatch):
    seen = []
    fake_job(monkeypatch, [{"osv": [A], "code": [], "crawl": [C]}, {"osv": [], "code": [B]}, {"osv": None, "code": [B]}], seen)
    first = server.scan_project(pid)
    assert "before" not in first and len(first["findings"]) == 2
    assert ".env" not in seen[0]["files"] and "deploy.key" not in seen[0]["files"] and "app.js" in seen[0]["files"] and "logo.png" not in seen[0]["files"]
    assert "betterleaks" not in seen[0]["tools"] and "psi" not in seen[0]["tools"], "tools that are off do not run"
    second = server.scan_project(pid, ["osv", "code"])
    assert second["new"] == [B["key"]] and second["gone"] == [A["title"]] and {f["key"] for f in second["findings"]} == {B["key"], C["key"]} and second["scores"]["seo"] == 90
    third = server.scan_project(pid, ["osv", "code"])
    assert third["new"] == [] and third["gone"] == [], "a tool that failed proves nothing"
    h = J(server.tool_get_health(pid, "security"))
    assert [f["title"] for f in h["findings"]] == ["eval is used"] and h["findings"][0]["line"] == 14 and h["not_run"] == {"osv": "No."}
    assert J(server.tool_get_health(pid))["total"] == 2
    with pytest.raises(server.ToolError):
        server.tool_get_health(pid, "vibes")


def test_a_project_without_a_lock_file_is_still_checked_for_holes(monkeypatch):
    files = {"package.json": b'{"dependencies":{"a":"1.2.3","b":"^2.0.0"}}', "web/package.json": b'{"dependencies":{"c":"^1.0.0"}}', "api/composer.json": b'{"require":{"x/y":"1.0.0","php":">=8"}}', "ok/package.json": b"{}", "ok/yarn.lock": b"", "bad/package.json": b"{"}
    f = dict(files)
    assert server.add_locks(f, None) == {"package-lock.json": "package.json", "api/composer.lock": "api/composer.json"}
    assert list(J(f["package-lock.json"])["packages"]) == ["", "node_modules/a"] and J(f["api/composer.lock"])["packages"] == [{"name": "x/y", "version": "1.0.0"}]
    monkeypatch.setattr(server.preview, "docker", lambda *a, **k: '{"lockfileVersion":3,"packages":{"node_modules/b":{"version":"2.4.0"}}}' if a[-1] == "/app/package-lock.json" else "")
    f = dict(files)
    server.add_locks(f, ("http://x", "box", 3000))
    assert "2.4.0" in f["package-lock.json"].decode(), "what the preview really installed"


def test_only_one_check_at_a_time_and_it_can_be_stopped(client, pid, monkeypatch):
    go = threading.Event()

    class Slow:
        def __init__(self, *a):
            self.cancel = a[4]

        def run(self):
            go.set()
            assert self.cancel.wait(10)
            return {"tools": {}, "findings": [], "scores": {}, "about": {}, "created": 1, "target": None}

    monkeypatch.setattr(checks, "Job", Slow)
    assert client.post(f"/api/projects/{pid}/care/scan").json()["scanning"]
    assert go.wait(5) and client.post(f"/api/projects/{pid}/care/scan").status_code == 409
    client.post(f"/api/projects/{pid}/care/stopscan")
    for _ in range(100):
        if pid not in server._SCANS:
            break
        time.sleep(0.05)
    assert pid not in server._SCANS and server.latest_scan(pid) is None, "a stopped check is not kept"


def test_the_full_check_runs_the_tools_first_and_again_after_changes(client, pid, monkeypatch):
    seen, runs = [], []
    client.post("/api/ai", {"api_key": "k"})
    client.post(f"/api/projects/{pid}/care/changes", {"changes": "instant"})
    fake_job(monkeypatch, [{"osv": [A], "crawl": []}, {"osv": [], "crawl": []}, {"osv": []}, {}], runs)
    engine(monkeypatch, seen, lambda p: fix(p) if len(seen) == 1 else None)
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"preset": "full_check"})
    kinds = [e["type"] for e in ev if e["type"] != "step"]
    assert kinds == ["start", "scan", "reply", "scan", "issues", "done"] and J(ev[-3]["text"])["before"]["security"] == 90 and J(ev[-3]["text"])["scores"]["security"] == 100
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"preset": "full_check", "options": {"areas": ["security"]}})
    assert "crawl" not in runs[-1]["tools"] and "osv" in runs[-1]["tools"], "only the tools for the chosen areas"
    n = len(runs)
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"preset": "full_check", "options": {"tools": False}})
    assert [e["type"] for e in ev] == ["start", "reply", "done"] and len(runs) == n


# ---------------------------------------------------------------- the checks themselves, on a small site
class Site(BaseHTTPRequestHandler):
    pages = {"/": '<html><head><title>Lamps</title></head><body><h1>Lamps</h1><a href="/b">b</a><a href="/gone">x</a></body></html>', "/b": '<html lang="en"><head><title>Lamps</title><meta name="robots" content="noindex"></head><body><p>b</p></body></html>', "/robots.txt": "User-agent: GPTBot\nDisallow: /\n"}

    def do_GET(self):
        body = self.pages.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("content-type", "text/plain" if self.path.endswith(".txt") else "text/html")
        self.end_headers()
        self.wfile.write((body or "no").encode())

    def log_message(self, *a):
        pass


def test_the_crawler_and_the_protection_check_on_a_small_site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = checks.Job("t", {}, [], lambda s: None, threading.Event(), ["crawl", "headers"], {}, {}, (f"http://127.0.0.1:{srv.server_port}", "none", 1), "").run()
    finally:
        srv.shutdown()
    assert r["tools"]["crawl"]["ok"] and r["tools"]["headers"]["ok"] and r["about"]["seen"]["pages"] >= 2
    text = json.dumps([f["title"] + " " + " ".join(f["where"]) for f in r["findings"]]).lower()
    for must in ("description", "/gone", "title", "sitemap"):
        assert must in text, (must, text)
    assert all(0 <= v <= 100 for v in r["scores"].values()) and r["scores"]["seo"] < 90
    assert r["target"] == {"live": False, "address": "the preview"}


def test_advice_for_packages_names_a_safe_version_and_says_when_one_came_along(monkeypatch):
    def pkg(name, fixed):
        return {"package": {"name": name, "version": "1.2.0", "ecosystem": "npm"}, "groups": [{"ids": ["X"], "max_severity": "9.8"}], "vulnerabilities": [{"id": "X", "aliases": ["CVE-9"], "summary": "Bad", "affected": [{"package": {"name": name}, "ranges": [{"events": [{"introduced": "0"}, *({"fixed": f} for f in fixed)]}]}]}]}

    answer = {"results": [{"source": {"path": "/code/package-lock.json"}, "packages": [pkg("mine", ["1.0.1", "2.0.0-beta.1", "1.2.5", "2.0.0"]), pkg("theirs", ["1.3.0"]), pkg("open", [])]}]}
    monkeypatch.setattr(checks, "need_image", lambda *a: "img")
    monkeypatch.setattr(checks, "boxed", lambda *a, **k: (1, json.dumps(answer), {}))
    j = checks.Job("t", {"package.json": b'{"dependencies":{"mine":"1.2.0"}}', "package-lock.json": b"{}"}, [], lambda s: None, threading.Event(), ["osv"], {}, {}, None, "")
    f = {x["title"].split()[0]: x for x in checks.run_osv(j)}
    assert f["mine"]["fix"] == "Update mine to 1.2.5 or newer." and "comes in with another package" in f["theirs"]["fix"] and "1.3.0" in f["theirs"]["fix"] and "No fixed version" in f["open"]["fix"]
    assert f["mine"]["severity"] == "critical" and f["mine"]["ids"] == ["CVE-9", "X"] and f["mine"]["file"] == "package-lock.json"


def test_a_live_site_is_opened_only_through_the_address_check(monkeypatch):
    asked = []
    monkeypatch.setattr(checks, "not_private", lambda h: asked.append(h))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = checks.Job("t", {}, [], lambda s: None, threading.Event(), ["crawl", "headers"], {}, {}, None, f"http://127.0.0.1:{srv.server_port}").run()
    finally:
        srv.shutdown()
    assert r["target"]["live"] and r["tools"]["crawl"]["ok"] and r["tools"]["headers"]["ok"] and set(asked) == {"127.0.0.1"}
    assert any("https" in (f["title"] + f["detail"]).lower() for f in r["findings"]), "a live site without encryption is reported"


def test_robots_rules_and_addresses():
    txt = "User-agent: *\nDisallow: /private\nAllow: /private/ok\n\nUser-agent: GPTBot\nDisallow: /\n"
    assert checks.robots_allows(txt, "Googlebot", "/") and not checks.robots_allows(txt, "Googlebot", "/private/x") and checks.robots_allows(txt, "Googlebot", "/private/ok/1") and not checks.robots_allows(txt, "GPTBot", "/")
    for host in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "localhost", "::1"):
        with pytest.raises(checks.CheckError):
            checks.not_private(host)


# ---------------------------------------------------------------- settings
def test_schedules_are_checked_and_kept(client, pid):
    u = f"/api/projects/{pid}/care/schedule"
    r = client.post(u, {"security": {"every": "week", "day": 2, "hour": 7, "then": "fix"}, "news": False}).json()["schedule"]
    assert r["security"] == {"every": "week", "day": 2, "hour": 7, "then": "fix"} and r["seo"]["every"] == "off" and r["news"] is False
    nxt = datetime.fromtimestamp(r["next"]["security"])
    assert nxt.weekday() == 2 and nxt.hour == 7 and nxt > datetime.now() and r["next"]["seo"] is None
    for bad in ({"every": "hour"}, {"day": 9}, {"hour": 24}, {"then": "deploy"}, {"hour": "7"}):
        assert client.post(u, {"security": bad}).status_code == 400, bad


@pytest.mark.parametrize("every,now,last,nxt", [
    ("day", "2026-12-22 08:00", "2026-12-21 09:00", "2026-12-22 09:00"), ("day", "2026-12-22 09:00", "2026-12-22 09:00", "2026-12-23 09:00"),
    ("week", "2026-12-22 08:00", "2026-12-16 09:00", "2026-12-23 09:00"), ("week", "2026-12-23 10:00", "2026-12-23 09:00", "2026-12-30 09:00"),
    ("month", "2027-01-01 08:00", "2026-12-01 09:00", "2027-01-01 09:00"), ("month", "2026-12-22 08:00", "2026-12-01 09:00", "2027-01-01 09:00")])
def test_when_a_check_is_due(every, now, last, nxt):
    s, t = {"every": every, "day": 2, "hour": 9}, datetime.fromisoformat
    assert server.last_slot(s, t(now)) == t(last).timestamp() and server.next_slot(s, t(now)) == t(nxt).timestamp()


def test_the_live_address_must_be_public(client, pid, monkeypatch):
    u = f"/api/projects/{pid}/care/site"
    for bad in ("http://localhost:3000", "http://127.0.0.1", "ftp://example.com", "http://192.168.1.1/", "not an address"):
        assert client.post(u, {"site": bad}).status_code == 400, bad
    monkeypatch.setattr(checks, "not_private", lambda h: None)
    assert client.post(u, {"site": "https://www.lamps-shop.com/"}).json()["site"].startswith("https://www.lamps-shop.com")
    assert client.post(u, {"site": ""}).json()["site"] == ""


def test_switching_tools(client, pid):
    u = f"/api/projects/{pid}/care/tool"
    on = lambda r: {t["id"] for t in r.json()["tools"] if t["on"]}  # noqa: E731
    r = on(client.post(u, {"tool": "betterleaks", "on": True}))
    assert "betterleaks" in r and "gitleaks" not in r, "two tools for one job do not both run"
    assert "code" not in on(client.post(u, {"tool": "code", "on": False}))
    r = client.post(u, {"tool": "psi", "key": "SECRET-1"})
    assert "SECRET-1" not in r.text and next(t for t in r.json()["tools"] if t["id"] == "psi")["key_set"]
    assert client.post(u, {"tool": "rm"}).status_code == 400
    assert client.post(u, {"tool": "osv", "version": "1;rm -rf /"}).status_code == 400


def test_a_removed_project_leaves_nothing_behind(client, pid, monkeypatch):
    fake_job(monkeypatch, [{"osv": [A]}])
    server.scan_project(pid)
    server.tool_save_brief(pid, {"what": "x"})
    server.add_alert(pid, news.item("k", "security", "high", "t", "x"))
    assert client.request("DELETE", f"/api/projects/{pid}").status_code == 200
    for t in ("scans", "alerts"):
        assert not server.q(f"SELECT 1 FROM {t} WHERE project_id=?", (pid,))
    assert not server.q("SELECT 1 FROM settings WHERE key LIKE ?", (f"%.{pid}",))


# ---------------------------------------------------------------- scheduled checks
def run_schedule(pid, kind):
    import asyncio

    asked, real = [], server.collect_news
    server.collect_news = lambda *a: asked.append(a)  # never the real internet
    try:
        asyncio.run(server.scheduled_run(pid, kind))
    finally:
        server.collect_news = real
    return asked


def test_a_scheduled_check_tells_only_what_is_new(client, pid, monkeypatch):
    fake_job(monkeypatch, [{"osv": [A]}, {"osv": [A]}, {"osv": [A], "code": [B]}])
    server.set_setting(f"sched.{pid}", {"security": {"every": "day", "then": "alert"}})
    for _ in range(3):
        run_schedule(pid, "security")
        time.sleep(1.05)  # their keys hold the second
    a = client.get(f"/api/projects/{pid}/care").json()["alerts"]
    assert [x["title"] for x in a] == ["Security check: 1 new finding"], "the third run had a tool for the first time, so its findings are not called new"
    assert client.get("/api/state").json()["projects"][0]["alerts"] == 1


def test_a_scheduled_check_with_the_ai(client, pid, monkeypatch):
    seen = []
    client.post("/api/ai", {"api_key": "k"})
    fake_job(monkeypatch, [{"osv": [A]}])
    engine(monkeypatch, seen, lambda p: fix(p))
    server.set_setting(f"sched.{pid}", {"security": {"every": "day", "then": "fix"}})
    run_schedule(pid, "security")
    assert A["title"] in seen[0] and "get_health" in seen[0]
    a = client.get(f"/api/projects/{pid}/care").json()["alerts"][0]
    assert "1 proposed change waits for you" in a["text"] and "return a - b" in (root(pid) / "app.js").read_text(), "without the person's choice nothing is changed"
    assert client.get(f"/api/projects/{pid}/chat/history").json()["messages"][0]["content"] == "Scheduled Security check."
    assert pid not in server._BUSY


def test_a_scheduled_check_without_an_ai_says_so(client, pid, monkeypatch):
    fake_job(monkeypatch, [{"osv": [A]}])
    monkeypatch.setattr(server, "not_ready", lambda p: "No AI is connected.")
    server.set_setting(f"sched.{pid}", {"security": {"every": "day", "then": "fix"}})
    run_schedule(pid, "security")
    assert "The AI could not work on it: No AI is connected." in client.get(f"/api/projects/{pid}/care").json()["alerts"][0]["text"]


# ---------------------------------------------------------------- news
class Web:
    """Answers for the public sources, by the start of the address."""

    def __init__(self, monkeypatch, answers):
        self.asked = []

        def get(url, **kw):
            self.asked.append(url)
            for k, v in answers.items():
                if url.startswith(k):
                    return httpx.Response(200, text=v if isinstance(v, str) else json.dumps(v), request=httpx.Request("GET", url))
            raise httpx.ConnectError("down")

        def post(url, json=None, **kw):
            self.asked.append(json)
            return httpx.Response(200, json=answers["POST"], request=httpx.Request("POST", url))

        monkeypatch.setattr(news, "get", get)
        monkeypatch.setattr(news.httpx, "post", post)


def iso(days_ago):
    return datetime.fromtimestamp(time.time() - days_ago * 86400).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def test_new_holes_are_found_and_only_names_and_versions_are_sent(monkeypatch):
    w = Web(monkeypatch, {"POST": {"results": [{"vulns": [{"id": "OLD"}, {"id": "NEW"}]}, {}]}, news.SOURCES["osv_one"]: {"summary": "Bad thing", "database_specific": {"severity": "CRITICAL"}}})
    got, now = news.packages_news({"npm|@a/b|1.0.0": ["OLD"], "npm|c|2.0.0": []})
    assert [(g["title"], g["severity"]) for g in got] == [("New security hole in @a/b 1.0.0", "critical")] and now["npm|@a/b|1.0.0"] == ["NEW", "OLD"]
    assert w.asked[0] == {"queries": [{"package": {"name": "@a/b", "ecosystem": "npm"}, "version": "1.0.0"}, {"package": {"name": "c", "ecosystem": "npm"}, "version": "2.0.0"}]}


def test_attacks_support_and_search_news(monkeypatch):
    kev = {"vulnerabilities": [{"cveID": "CVE-1", "vendorProject": "X", "product": "Y", "dateAdded": iso(900)[:10], "shortDescription": "d"}, {"cveID": "CVE-2", "vendorProject": "Vercel", "product": "Next.js", "dateAdded": iso(1)[:10], "shortDescription": "d"},
                                {"cveID": "CVE-3", "vendorProject": "Vercel", "product": "Next.js", "dateAdded": iso(400)[:10], "shortDescription": "d"}, {"cveID": "CVE-4", "vendorProject": "PHPGroup-ish", "product": "phpthing", "dateAdded": iso(1)[:10], "shortDescription": "d"}]}
    eol = {"result": {"releases": [{"name": "24", "isEol": False, "isLts": True}, {"name": "18", "isEol": True, "eolFrom": "2025-04-30"}]}}
    rss = f"<rss><channel><item><title>New &amp; old</title><link>https://developers.google.com/x</link><pubDate>{iso(1)}</pubDate><description>&lt;p&gt;Hi&lt;/p&gt;</description></item><item><title>Old</title><pubDate>{iso(99)}</pubDate></item></channel></rss>"
    Web(monkeypatch, {news.SOURCES["kev"]: kev, news.SOURCES["eol"]: eol, news.SOURCES["blog"]: rss, news.SOURCES["google"]: [{"id": "a", "external_desc": "January core update", "modified": iso(0), "most_recent_update": {"text": "It <https://x.y|z> began"}}, {"id": "b", "external_desc": "old", "modified": iso(60)}]})
    got = news.attacked({"CVE-1": ["lodash"]}, {"next": "14", "php": "8.4"}, time.time() - 86400 * 21)
    assert [(g["severity"], g["title"]) for g in got] == [("critical", "Attackers are using a hole in lodash"), ("high", "Attacks reported on Next.js")]
    assert [g["title"] for g in news.support_ends({"node": "18.2"})] == ["Node.js 18 no longer gets security updates"] and news.support_ends({"node": "24"}) == [] and news.support_ends({"node": ""}) == []
    assert [g["title"] for g in news.search_news(time.time() - 86400 * 21)] == ["Google Search: January core update", "New & old"]


def test_tool_updates_are_offered_after_a_week_only(monkeypatch):
    rel = {"tag_name": "v9.0.0", "published_at": iso(3), "html_url": "https://github.com/x"}
    Web(monkeypatch, {news.SOURCES["github"]: rel})
    assert news.tool_news(checks.TOOLS, {}, ["osv"]) == []
    rel["published_at"] = iso(9)
    Web(monkeypatch, {news.SOURCES["github"]: rel})
    assert news.tool_news(checks.TOOLS, {}, ["osv"])[0]["act"] == {"tool": "osv", "version": "9.0.0"} and news.tool_news(checks.TOOLS, {"osv": {"version": "9.0.0"}}, ["osv"]) == []
    assert news.tool_news(checks.TOOLS, {"gitleaks": {"version": "99.0.0"}}, ["gitleaks"])[0]["act"] == {"tool": "betterleaks", "instead": "gitleaks"}


def test_news_become_alerts_once_and_one_that_was_closed_stays_closed(client, pid, monkeypatch):
    fake_job(monkeypatch, [{"osv": [A]}])
    server.scan_project(pid)
    Web(monkeypatch, {news.SOURCES["kev"]: {"vulnerabilities": [{"cveID": "CVE-2020-1", "dateAdded": iso(500)[:10], "shortDescription": "d"}]}})
    r = client.post(f"/api/projects/{pid}/care/news").json()
    a = next(a for a in r["alerts"] if a["title"].startswith("Attackers"))
    assert a["severity"] == "critical" and "CVE-2020-1" in a["ask"] and r["news"]["at"] > 0
    assert any("Google" not in f for f in r["news"]["failed"]) or r["news"]["failed"] == [], "a source that is down is noted and does not stop the others"
    assert not [x for x in client.post(f"/api/projects/{pid}/care/alert", {"id": a["id"]}).json()["alerts"] if x["id"] == a["id"]]
    assert not [x for x in client.post(f"/api/projects/{pid}/care/news").json()["alerts"] if x["title"] == a["title"]]


# ---------------------------------------------------------------- search data
def test_exports_from_search_console_bing_and_backlink_tools():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("Queries.csv", "Top queries,Clicks,Impressions,CTR,Position\nlamp,5,\"1,200\",0.4%,8.3\ndesk,9,100,9%,2\n")
        f.writestr("Pages.csv", "Top pages,Clicks,Impressions,CTR,Position\nhttps://x.com/a,5,100,5%,3\n")
        f.writestr("Chart.csv", "Date,Clicks,Impressions,CTR,Position\n2026-01-01,1,2,3%,4\n")
    r = sources.read_export("s.zip", z.getvalue())
    assert r["queries"][0] == {"name": "desk", "clicks": 9, "shown": 100, "position": 2.0} and r["queries"][1]["shown"] == 1200 and r["pages"][0]["name"] == "https://x.com/a" and r["queries_total"] == 2
    r = sources.read_export("l.csv", "\ufeffSource URL\tTarget\nhttps://a.com/1\tx\nhttps://a.com/2\tx\nhttps://b.com\tx\n".encode("utf-16"))
    assert r["links"] == [{"name": "a.com", "links": 2}, {"name": "b.com", "links": 1}]
    for bad in (b"PK\x03\x04broken", b"\x00\x01\x02" * 50, b"hello", b""):
        with pytest.raises(sources.SourceError):
            sources.read_export("x", bad)


def service_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    k = rsa.generate_private_key(65537, 2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return k, json.dumps({"type": "service_account", "client_email": "a@b.iam.gserviceaccount.com", "private_key": pem, "token_uri": "https://evil.example/token"})


def test_google_data_and_the_key_is_used_only_with_google(client, pid, monkeypatch):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    k, key = service_key()
    asked = []

    def request(method, url, **kw):
        asked.append(url)
        if url == sources.GOOGLE["token"]:
            h, c, s = kw["data"]["assertion"].split(".")
            k.public_key().verify(base64.urlsafe_b64decode(s + "=="), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())
            d = {"access_token": "T"}
        elif url.endswith("/sites"):
            d = {"siteEntry": [{"siteUrl": "sc-domain:lamps.com"}]}
        elif kw["json"].get("scope"):
            return httpx.Response(400, json={"error": {"message": "no"}})
        else:
            assert kw["headers"]["authorization"] == "Bearer T" and "sc-domain%3Alamps.com" in url
            d = {"rows": [{"keys": ["lamp"], "clicks": 3, "impressions": 90, "position": 7.26}]}
        return httpx.Response(200, json=d)

    monkeypatch.setattr(sources.httpx, "request", request)
    u = f"/api/projects/{pid}/care/web"
    assert client.post(u, {"google_key": key}).status_code == 400, "first the live address"
    server.set_setting(f"site.{pid}", "https://www.lamps.com")
    assert client.post(u, {"google_key": "{}"}).status_code == 400
    r = client.post(u, {"google_key": key, "ga4": ""})
    assert r.status_code == 200 and r.json()["web"]["google"]["queries"][0] == {"name": "lamp", "clicks": 3, "shown": 90, "position": 7.3}
    assert "PRIVATE KEY" not in r.text and all(a.startswith("https://") and ".googleapis.com/" in a for a in asked)
    assert "lamp" in server.tool_get_health(pid, "seo")
    assert client.post(u, {"forget": "google"}).json()["web"] == {} and not server.VAULT.has(pid, "google_key")


def test_bing_data(monkeypatch):
    def request(method, url, **kw):
        assert kw["params"]["apikey"] == "K"
        return httpx.Response(200, json={"d": {"Links": [{"Url": "https://x.com/a", "Count": 4}]} if "Link" in url else [{"Query": "lamp", "Clicks": 1, "Impressions": 10, "AvgImpressionPosition": 4}, {"Query": "lamp", "Clicks": 1, "Impressions": 30, "AvgImpressionPosition": 8}]})

    monkeypatch.setattr(sources.httpx, "request", request)
    r = sources.bing("K", "https://x.com")
    assert r["queries"] == [{"name": "lamp", "clicks": 2, "shown": 40, "position": 7.0}] and r["links"] == [{"name": "https://x.com/a", "links": 4}]


def test_the_rules_and_playbooks_are_part_of_the_app():
    here = Path(server.__file__).parent
    for f in ("rules/code.yml", "page_check.mjs", *(f"playbooks/{n}.md" for n in server.PLAYBOOKS)):
        assert (here / f).stat().st_size > 400, f
