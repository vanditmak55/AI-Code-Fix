"""The whole flow: check -> report with suggestions -> approve -> test -> deploy, and that every AI is told about it."""
import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import server
from conftest import git, mcp_call, new_project

needs_php = pytest.mark.skipif(not shutil.which("php"), reason="PHP is not installed")


def php_repo(base: Path) -> Path:
    repo = base / "php-site"
    repo.mkdir()
    (repo / "index.php").write_text('<?php $t = "Home"; ?><html><body><h1><?= $t ?></h1><a href="/about.php">About</a> <a href="/broken.php">Broken</a> <a href="/logout.php">Out</a> <a href="/style.css">css</a></body></html>\n', encoding="utf-8", newline="\n")
    (repo / "about.php").write_text('<?php\necho "<h1>About us</h1>";\n', encoding="utf-8", newline="\n")
    (repo / "broken.php").write_text('<?php\nundefined_function_call();\n', encoding="utf-8", newline="\n")
    (repo / "data.json").write_text('{"ok": true}\n', encoding="utf-8", newline="\n")
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


@pytest.fixture()
def php_project(client, env):
    return new_project(client, php_repo(env), name="Php")


def propose(pid, file, old, new, why):
    r = json.loads(server.tool_propose_fix(pid, file, old, new, why))
    return r["id"]


def approve(client, fid):
    assert client.post(f"/api/fixes/{fid}/approve").status_code == 200


def run_test(client, pid, run_code):
    r = client.post(f"/api/projects/{pid}/test", {"run_code": run_code})
    assert r.status_code == 200, r.text
    return r.json()["test"]


# ------------------------------------------------------------------ the report
GOOD_ISSUES = [{"area": "security", "severity": "high", "title": "Eval on user input", "problem": "req.query.code is passed to eval.", "suggestion": "Remove the route or whitelist actions.", "file": "app.js", "line": 16}]
GOOD_SCORES = {"security": 3, "seo": 5, "crawlers": 6, "speed": 6, "accessibility": 5, "bugs": 4}


def test_a_report_with_suggestions_is_saved_over_mcp_and_shown_with_fix_status(client, project, mcp_server):
    pid = project["id"]
    fid = propose(pid, "app.js", "  return a - b;\n", "  return a + b;\n", "add() subtracts.")
    issues = GOOD_ISSUES + [{"area": "bugs", "severity": "medium", "title": "add() subtracts", "problem": "Returns a - b.", "suggestion": "Return a + b.", "file": "app.js", "fix_id": fid},
                            {"area": "seo", "severity": "low", "title": "No page title", "problem": "Hello page has no <title>.", "suggestion": "Add a unique <title> to src/page.html.", "needs_owner": True}]
    err, text = mcp_call(mcp_server.url, "save_report", {"project_id": pid, "summary": "Two real problems.", "scores": GOOD_SCORES, "issues": issues, "not_checked": "Search Console"})
    assert not err, text
    assert json.loads(text) == {"saved": True, "issues": 3, "with_fix": 1, "note": "The person can now read the report on the page."}
    rep = client.get(f"/api/projects/{pid}/report").json()["report"]
    assert rep["scores"]["security"] == 3 and len(rep["issues"]) == 3 and rep["not_checked"] == "Search Console"
    linked = [i for i in rep["issues"] if i.get("fix_id")][0]
    assert linked["fix_status"] == "pending"
    approve(client, fid)
    assert [i for i in client.get(f"/api/projects/{pid}/report").json()["report"]["issues"] if i.get("fix_id")][0]["fix_status"] == "approved"
    assert client.get("/api/state").json()["projects"][0]["has_report"] is True
    err, text = mcp_call(mcp_server.url, "get_report", {"project_id": pid})
    assert not err and json.loads(text)["summary"] == "Two real problems."


@pytest.mark.parametrize("change,fragment", [
    ({"scores": {}}, "score"),
    ({"scores": {"security": 11}}, "0 to 10"),
    ({"scores": {"vibes": 5}}, "Unknown area"),
    ({"scores": {"seo": "high"}}, "number"),
    ({"summary": "  "}, "summary"),
    ({"issues": "none"}, "list"),
    ({"issues": [{"area": "security", "severity": "high", "title": "t", "problem": "p"}]}, "suggestion"),
    ({"issues": [{"area": "nope", "severity": "high", "title": "t", "problem": "p", "suggestion": "s"}]}, "area"),
    ({"issues": [{"area": "seo", "severity": "urgent", "title": "t", "problem": "p", "suggestion": "s"}]}, "severity"),
    ({"issues": [{"area": "seo", "severity": "low", "title": "t", "problem": "p", "suggestion": "s", "fix_id": 9999}]}, "no fix #9999"),
    ({"issues": ["just a string"]}, "object"),
    ({"issues": [GOOD_ISSUES[0]] * 61}, "at most 60"),
])
def test_a_bad_report_is_refused_with_a_clear_reason(client, project, change, fragment):
    args = {"project_id": project["id"], "summary": "s", "scores": GOOD_SCORES, "issues": GOOD_ISSUES, **change}
    with pytest.raises(server.ToolError) as e:
        server.tool_save_report(**args)
    assert fragment in str(e.value)
    assert client.get(f"/api/projects/{project['id']}/report").json()["report"] is None, "nothing half-saved"


def test_a_fix_id_from_another_project_is_refused(client, env, project, repo):
    other = new_project(client, repo, name="Other")
    fid = propose(other["id"], "app.js", "  return a - b;\n", "  return a + b;\n", "other project's fix")
    with pytest.raises(server.ToolError, match="no fix"):
        server.tool_save_report(project["id"], "s", GOOD_SCORES, [{**GOOD_ISSUES[0], "fix_id": fid}])


def test_the_same_fix_is_not_proposed_twice_or_again_after_a_rejection(client, project):
    pid = project["id"]
    fid = propose(pid, "app.js", "  return a - b;\n", "  return a + b;\n", "add() subtracts.")
    with pytest.raises(server.ToolError, match="same explanation"):
        server.tool_propose_fix(pid, "app.js", "  return a - b;\n", "  return a - b + 0;\n", "Add() subtracts.")
    assert client.post(f"/api/fixes/{fid}/reject").status_code == 200
    with pytest.raises(server.ToolError, match="already rejected"):
        server.tool_propose_fix(pid, "app.js", "  return a - b;\n", "  return a + b;\n", "a different explanation")


# ------------------------------------------------------------------ every AI is told the same flow
def test_every_ai_is_told_the_flow_and_the_full_check_asks_for_suggestions(client, project, mcp_server):
    pid = project["id"]
    sp = server.system_prompt(pid, with_state=True)
    for word in ("CHECK", "SUGGEST", "APPROVE", "TEST", "DEPLOY", "save_report", "get_test_results"):
        assert word in sp, word
    for word in ("save_report", "suggestion", "needs_owner", "then press Check my changes, then Deploy", "at most 15"):
        assert word in server.FULL_CHECK, word

    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def go():
        async with streamable_http_client(mcp_server.url) as (r, w, _):
            async with ClientSession(r, w) as s:
                init = await s.initialize()
                prompts = await s.list_prompts()
                got = await s.get_prompt("full_check", {"project_id": pid})
                return init.instructions, [p.name for p in prompts.prompts], got.messages[0].content.text

    instructions, prompts, text = asyncio.run(go())
    assert "TEST" in instructions and "DEPLOY" in instructions and "full_check" in instructions
    assert prompts == ["full_check"] and f"[Project id: {pid}]" in text and "STEP 4" in text


def test_the_codex_and_gemini_settings_allow_every_tool_including_the_new_ones():
    assert set(server.TOOL_NAMES) == {"get_project", "list_files", "read_file", "search_code", "propose_fix", "list_fixes", "save_report", "get_report", "get_test_results", "get_preview", "set_run_setup", "propose_file", "get_brief", "save_brief", "get_playbook", "get_health", "run_checks", "see_page", "ask_person", "close_issue", "explain_fix", "web_search", "web_page"}
    assert server.toml_list(server.TOOL_NAMES).count("'") == 2 * len(server.TOOL_NAMES)


# ------------------------------------------------------------------ the test step
def test_no_tests_yet_is_said_plainly(client, project, mcp_server):
    err, text = mcp_call(mcp_server.url, "get_test_results", {"project_id": project["id"]})
    assert not err and "has not run the tests" in json.loads(text)["note"]
    assert client.get("/api/state").json()["projects"][0]["test"] is None


@needs_php
def test_syntax_checks_pass_then_catch_a_fix_that_breaks_a_file(php_project, client, mcp_server):
    pid = php_project["id"]
    t = run_test(client, pid, False)
    assert t["ok"] and t["syntax"]["checked"] == {"php": 3, "json": 1} and t["run_code"] is False and t["site"] is None
    assert "not selected" in t["summary"]

    good = propose(pid, "about.php", 'echo "<h1>About us</h1>";', 'echo "<h1>About Php Site</h1>";', "Better heading.")
    approve(client, good)
    t = run_test(client, pid, False)
    assert t["ok"] and t["fixes_tested"] == [good] and t["stale"] is False

    bad = propose(pid, "about.php", 'echo "<h1>About Php Site</h1>";', 'echo "<h1>About Php Site"; $x = ;', "A broken fix.")
    approve(client, bad)
    assert client.get("/api/state").json()["projects"][0]["test"]["stale"] is True, "a fix was approved after the last test"
    t = run_test(client, pid, False)
    assert t["ok"] is False
    f = t["syntax"]["failed"][0]
    assert f["file"] == "about.php" and f["changed_by_fix"] is True and "syntax error" in f["error"].lower()
    assert str(server.CFG["work"]) not in json.dumps(t), "no folder paths of this computer leak into the result"
    err, text = mcp_call(mcp_server.url, "get_test_results", {"project_id": pid})
    assert not err and json.loads(text)["ok"] is False, "the AI can read the failure and propose a corrected fix"


@needs_php
def test_the_site_run_only_blames_the_fixes_for_pages_they_broke(php_project, client):
    pid = php_project["id"]
    t = run_test(client, pid, True)
    paths = {p["path"]: p for p in t["site"]["pages"]}
    assert "/" in paths and "/about.php" in paths and "/broken.php" in paths
    assert "/logout.php" not in paths and "/style.css" not in paths, "links that act or are assets are not opened"
    assert paths["/"]["status"] == 200 and paths["/broken.php"]["problem"], "an already-broken page is seen"
    assert str(server.CFG["work"]) not in paths["/broken.php"]["problem"] and "<project>" in paths["/broken.php"]["problem"], "no folder names of this computer"
    assert t["site"]["newly_broken"] == [] or t["site"]["compared"] is False

    fid = propose(pid, "about.php", 'echo "<h1>About us</h1>";', 'echo "<h1>About Php Site</h1>";', "Better heading.")
    approve(client, fid)
    t = run_test(client, pid, True)
    assert t["site"]["compared"] is True and t["site"]["newly_broken"] == [] and t["ok"] is True, t["summary"]
    assert "broken by the fixes" in t["summary"]

    bad = propose(pid, "about.php", 'echo "<h1>About Php Site</h1>";', 'echo "<h1>About Php Site</h1>"; nothing_here();', "Calls a function that does not exist.")
    approve(client, bad)
    t = run_test(client, pid, True)
    assert t["syntax"]["failed"] == [] and t["site"]["newly_broken"] == ["/about.php"] and t["ok"] is False
    assert "broken.php" not in " ".join(t["site"]["newly_broken"]), "the page that was already broken is not blamed on the fixes"


def test_project_tests_are_skipped_with_a_reason_when_they_cannot_run(client, project):
    t = run_test(client, project["id"], True)
    assert t["tests"] is not None and t["site"].get("skipped"), "this is not a PHP site"
    assert t["ok"] is True and "Pages not opened" in t["summary"]


def test_secrets_are_not_in_the_environment_of_programs_started_on_project_files(monkeypatch, tmp_path):
    monkeypatch.setenv("MY_API_KEY", "sk-secret")
    monkeypatch.setenv("DEPLOY_PASSWORD", "pw")
    monkeypatch.setenv("HARMLESS_SETTING", "fine")
    import sys
    rc, out = server.run_checked([sys.executable, "-c", "import os,json;print(json.dumps([k for k in os.environ if k in ('MY_API_KEY','DEPLOY_PASSWORD','HARMLESS_SETTING')]))"], tmp_path, 20)
    assert rc == 0 and json.loads(out) == ["HARMLESS_SETTING"]
    rc, out = server.run_checked([sys.executable, "-c", "import time;time.sleep(30)"], tmp_path, 1)
    assert rc is None and "Timed out" in out


def test_the_test_endpoints_have_the_same_guard_and_handle_unknown_projects(client, project):
    assert client.post("/api/projects/nope/test", {}).status_code == 404
    assert client.get("/api/projects/nope/test").status_code == 404
    assert client.get("/api/projects/nope/report").status_code == 404
    assert client.post(f"/api/projects/{project['id']}/test", {}, headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post(f"/api/projects/{project['id']}/test", {}, headers={"content-type": "text/plain"}).status_code == 415


# ------------------------------------------------------------------ the skill and the docs stay in step with the server
def test_the_skill_file_and_readme_match_the_server():
    root = Path(server.__file__).parent
    skill = (root / "skills" / "ai-code-fix" / "SKILL.md").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert server.FLOW in skill and server.FULL_CHECK in skill, "regenerate skills/ai-code-fix/SKILL.md: the flow or the check changed"
    for tool in server.TOOL_NAMES:
        assert tool in skill, tool
    for area in server.AREAS:
        assert area in skill
    assert skill.startswith("---\nname: ai-code-fix\n")
    for word in ("Check", "Test", "Deploy", "full_check", "Codex", "Gemini"):
        assert word in readme, word


# ---------------------------------------------------------------- undo, stop and the file viewer
def _fix(pid, old="  return a - b;\n", new="  return a + b;\n"):
    return json.loads(server.tool_propose_fix(pid, "app.js", old, new, "add() subtracts."))["id"]


def test_undo_takes_an_approved_fix_out_and_reopens_a_skipped_one(client, project):
    pid = project["id"]
    app = server.CFG["work"] / pid / "app.js"
    before, fid = app.read_bytes(), _fix(pid)
    assert client.post(f"/api/fixes/{fid}/undo").status_code == 409  # nothing to undo yet
    client.post(f"/api/fixes/{fid}/approve")
    assert app.read_bytes() != before
    r = client.post(f"/api/fixes/{fid}/undo")
    assert r.status_code == 200 and r.json()["status"] == "pending" and app.read_bytes() == before
    client.post(f"/api/fixes/{fid}/reject")
    assert client.post(f"/api/fixes/{fid}/undo").json()["status"] == "pending" and app.read_bytes() == before


def test_undo_refuses_when_the_new_text_is_gone(client, project):
    pid = project["id"]
    app, fid = server.CFG["work"] / pid / "app.js", _fix(pid)
    client.post(f"/api/fixes/{fid}/approve")
    app.write_text("changed", encoding="utf-8")
    assert client.post(f"/api/fixes/{fid}/undo").status_code == 409
    assert app.read_text(encoding="utf-8") == "changed"


def test_the_file_viewer_stays_inside_the_project_and_hides_secrets(client, project):
    u = f"/api/projects/{project['id']}/files"
    names = client.get(u).json()["files"]
    assert "app.js" in names and not [n for n in names if server.SECRET_FILE.search(n) or n.startswith((".git/", "node_modules/"))]
    assert "express" in client.get(u + "?path=app.js").json()["text"]
    for bad in ("../../data.db", "/etc/passwd", ".git/config", ".env", "nope.js", "src"):
        assert client.get(u, ).status_code == 200 and client.get(f"{u}?path={bad}").status_code == 404, bad
    assert client.get("/api/projects/unknown/files").status_code == 404


def test_stop_ends_a_silent_chat_and_frees_the_project(client, project, monkeypatch):
    import asyncio
    import threading
    import time

    ended = []

    async def slow(pid, message):
        try:
            yield {"type": "step", "text": "reading app.js…"}
            await asyncio.sleep(60)
        finally:
            ended.append(True)

    monkeypatch.setattr(server, "chat_events", slow)
    pid, got = project["id"], {}
    client.post("/api/ai", {"api_key": "test-key"})
    t = threading.Thread(target=lambda: got.update(r=client.stream(f"/api/projects/{pid}/chat", {"message": "hi"})))
    t.start()
    for _ in range(100):
        if pid in server._STOP and client.get("/api/state").json()["projects"][0]["busy"]:
            break
        time.sleep(0.05)
    time.sleep(0.3)
    loop_stop = server._STOP[pid]
    # the test client gives every request its own event loop, so wake the chat's loop the thread-safe way
    loop_stop._loop.call_soon_threadsafe(loop_stop.set) if loop_stop._loop else loop_stop.set()
    t.join(10)
    assert not t.is_alive() and ended
    assert [e["type"] for e in got["r"][1]] == ["start", "step", "stopped", "done"]
    assert pid not in server._BUSY and pid not in server._STOP
    assert client.post(f"/api/projects/{pid}/chat/stop").json() == {"stopping": False}
