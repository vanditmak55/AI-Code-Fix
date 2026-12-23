"""The words for somebody who does not know programming."""
import json
import re
import threading
from pathlib import Path

import pytest

import checks
import fitted
import plain
import server
from tests.test_issues import NEW, OLD, WORDS, ai, care, issue, pid, scan  # noqa: F401

J = json.loads
HARD = re.compile(r"\b(XSS|SQL|CSP|SEO|HTML|CSS|HTTPS?|JSON|YAML|API|URL|DOM|LCP|npm|package|dependenc\w+|repository|commit|branch|deploy\w*|endpoint|header|cache\w*|query|script|JavaScript|frontend|crawlers?|sitemap|robots|canonical|metadata|vulnerab\w+|render\w*)\b", re.I)


def rule_titles():
    return re.findall(r'title: "([^"]+)"', (Path(checks.__file__).parent / "rules" / "code.yml").read_text())


def test_every_kind_is_explained_without_technical_words():
    for k, (one, many, means, better) in plain.SAY.items():
        assert one and means and better, k
        for t in (one, many, means, better):
            assert not HARD.search(t), (k, HARD.search(t)[0], t)
        assert not many or "{n}" in many, k


def test_every_name_the_checks_use_has_its_own_words():
    used = {k for _, k in plain._RULES} | set(plain._AREA_KIND.values()) | {"server"}
    assert used == set(plain.SAY), "each kind can be found, and each one that is found is explained"
    for t in [*rule_titles(), *checks.PLAIN.values()]:
        assert plain.kind(t, "") in plain.SAY, t


@pytest.mark.parametrize("title, area, kind", [
    ("cross-spawn 6.0.6 has 3 known security holes", "security", "parts"), ("braces 2.3.2 has 1 known security hole", "security", "parts"),
    ("A secret is written in the code: jwt", "security", "secret"), ("/.env can be opened by anyone", "security", "openfile"), ("4 broken links within the site", "bugs", "broken"),
    ("/shop does not open", "bugs", "dead"), ("The page reports an error: x is not a function", "bugs", "error"), ("Largest Contentful Paint", "speed", "slowstart"),
    ("Something nobody has seen before", "bugs", "mistake"), ("Something nobody has seen before", "seo", "")])
def test_what_a_finding_is_called(title, area, kind):
    assert plain.kind(title, area) == kind


def test_what_the_ai_wrote_and_what_is_plain_already_stays_as_it_is():
    assert plain.of({"id": "r12", "title": "Database query", "area": "security"}) == ""
    assert plain.kind("The domain x.com runs out in 12 days", "security", "address") == ""


def test_things_of_one_kind_are_one_entry():
    l = [{"id": str(n), "title": f"p{n} 1.0 has 1 known security hole", "area": "security"} for n in range(69)] + [{"id": "z", "title": "No sitemap", "area": "crawlers"}]
    assert plain.names(l) == ["69 outdated building blocks with known weaknesses", "Google has no complete list of your pages"]


def packages(pid, n):
    return scan(pid, *[{**issue(i), "title": f"p{i} 1.0 has 1 known security hole"} for i in range(n)])


def test_the_chat_gets_the_words_also_for_an_older_list(pid, client, ai):  # noqa: F811
    packages(pid, 3)
    server.post_issues(pid, "tools")
    row = J(server.q("SELECT content FROM chat WHERE project_id=? AND kind='issues'", (pid,), one=True)["content"])
    server.x("UPDATE chat SET content=? WHERE project_id=? AND kind='issues'", (json.dumps({**row, "items": [{k: v for k, v in i.items() if k != "kind"} for i in row["items"]]}), pid))
    got = J([m for m in client.get(f"/api/projects/{pid}/chat/history").json()["messages"] if m["kind"] == "issues"][0]["content"])
    assert {i["kind"] for i in got["items"]} == {"parts"} and "ready-made parts" in got["words"]["parts"]["means"]
    c = care(client, pid)
    assert c["words"]["parts"]["many"].startswith("{n}") and {o["kind"] for o in c["open"]} == {"parts"} and c["progress"] is None
    assert c["ask"]["questions"][0]["question"] == "I found 1 thing to fix. Where should I start?", "three packages are one thing for the person"


def test_many_outdated_parts_are_solved_together_and_can_be_put_aside_together(pid, client, ai):  # noqa: F811
    k = packages(pid, 40)
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"solve": k})
    assert ev[0]["text"] == "Fix this: 40 outdated building blocks with known weaknesses" and "p39 1.0" in ai["said"][0]
    fid = server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", **WORDS, issue=", ".join(k))
    assert fid and care(client, pid)["open"] == [], "a fix can solve all of them"
    server.x("DELETE FROM fixes WHERE project_id=?", (pid,))
    assert client.post(f"/api/projects/{pid}/care/issue", {"ids": k[:39]}).json()["open"][0]["id"] == k[39]
    assert len(client.post(f"/api/projects/{pid}/care/issue", {"ids": k, "back": True}).json()["open"]) == 40


def test_asking_what_something_means_changes_nothing(pid, client, ai):  # noqa: F811
    k = packages(pid, 2)
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"mean": k})
    assert ev[0]["text"] == "What does this mean: “2 outdated building blocks with known weaknesses”?" and "never seen code" in ai["said"][0] and "Do not propose" in ai["said"][0]
    server.tool_propose_fix(pid, "app.js", OLD, NEW, "sign", **WORDS)
    fid = server.q("SELECT max(id) AS n FROM fixes", (), one=True)["n"]
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"mean": fid})
    assert WORDS["title"].rstrip(".") in ev[0]["text"] and "approving it" in ai["said"][1]
    for wrong in (["nope"], 99999):
        assert client.post(f"/api/projects/{pid}/chat", {"mean": wrong}).status_code == 409


def test_every_ai_is_told_to_speak_plainly(pid):  # noqa: F811
    sp = server.system_prompt(pid, with_state=True)
    assert server.PLAIN_TALK in sp and "Answer in the language the person writes in" in sp
    skill = (Path(server.__file__).parent / "skills" / "cah" / "SKILL.md").read_text(encoding="utf-8")
    assert server.PLAIN_TALK in skill
    for name in server.TOOL_NAMES:
        s = server.describe_step(name, {"path": "/" if name == "see_page" else "src/app.js", "file": "src/app.js", "query": "eval("})
        assert "app.js" not in s and s.endswith("…"), "no file names while it works"
    for t in checks.STEPS.values():
        assert not HARD.search(t), t


def test_the_buttons_the_ai_names_are_on_the_page():
    page = (Path(server.__file__).parent / "static" / "index.html").read_text(encoding="utf-8")
    for b in ("Test my project", "Yes, do this", "Yes to all", "Check it still works", "Put it live"):
        assert b in server.PLAIN_TALK and b in page, b


# ---------------------------------------------------------------- one button tests everything
@pytest.fixture
def runs(monkeypatch):
    s = {"phase": "idle", "pid": None}
    seen = []
    monkeypatch.setattr(server.PREVIEWS, "s", s)
    monkeypatch.setattr(server.preview, "docker_status", lambda fresh=False: "ready")
    monkeypatch.setattr(server, "preview_plan", lambda p: {"command": "npm start"})
    monkeypatch.setattr(server.PREVIEWS, "start", lambda p, *a, **k: (seen.append(p), s.update(phase="running", pid=p)))
    monkeypatch.setattr(server.PREVIEWS, "state", lambda p: s)
    return s, seen


def test_a_full_test_opens_the_project_so_that_its_pages_are_tested(pid, runs):  # noqa: F811
    s, seen = runs
    said = []
    go = lambda only=None: server.open_for_test(pid, only, said.append, threading.Event())  # noqa: E731
    go(["osv", "gitleaks"])
    assert not seen, "tests that only read the code do not need it"
    go()
    assert seen == [pid] and "Starting your project" in said[0]
    go()
    assert seen == [pid], "it runs already"
    s.update(pid="another", phase="running")
    server._BUSY.add("another")
    try:
        go()
        assert seen == [pid], "an AI is working on that other project"
    finally:
        server._BUSY.discard("another")
    go()
    assert seen == [pid, pid]


def test_a_project_that_did_not_start_is_not_started_again_by_a_test(pid, runs):  # noqa: F811
    s, seen = runs
    s.update(pid=pid, phase="error")
    server.open_for_test(pid, None, lambda t: None, threading.Event())
    assert not seen


def test_progress_counts_the_checks(monkeypatch):
    monkeypatch.setattr(checks.preview, "docker_status", lambda *a: "ready")
    monkeypatch.setitem(checks.RUN, "osv", lambda c: [])
    monkeypatch.setitem(checks.RUN, "code", lambda c: 1 / 0)
    j = checks.Job("t", {}, [], lambda t: None, threading.Event(), ["osv", "code"], {}, {}, None, "")
    assert j.through == 0
    j.run()
    assert j.through == 2 and fitted


def test_the_project_list_says_how_many_things_are_left(pid, client):  # noqa: F811
    mine = lambda: next(p for p in client.get("/api/state").json()["projects"] if p["id"] == pid)  # noqa: E731
    assert not mine()["tested"] and mine()["to_fix"] == 0
    scan(pid, *[{**issue(i), "title": f"p{i} 1.0 has 1 known security hole"} for i in range(5)], issue(9, "low", "seo"))
    assert mine()["tested"] and mine()["to_fix"] == 2, "five outdated parts are one thing"
