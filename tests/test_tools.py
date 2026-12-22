"""The tools, called directly and over a real MCP connection. Bad input must be refused."""
import json
import os
from pathlib import Path

import pytest

import server
from conftest import mcp_call, mcp_list, new_project


def pid_of(project):
    return project["id"]


def test_the_exact_tools_and_none_can_apply_run_deploy_or_read_credentials(mcp_server):
    tools = mcp_list(mcp_server.url)
    names = sorted(t.name for t in tools)
    assert names == ["ask_person", "close_issue", "explain_fix", "get_brief", "get_health", "get_playbook", "get_preview", "get_project", "get_report", "get_test_results", "list_files", "list_fixes", "propose_file", "propose_fix", "read_file", "run_checks", "save_brief", "save_report", "search_code", "see_page", "set_run_setup", "web_page", "web_search"]
    assert not any(w in n for n in names for w in ("apply", "approve", "deploy", "secret", "credential", "password", "key"))
    for t in tools:
        assert "project_id" in t.inputSchema["required"] or t.name == "get_playbook"


def test_get_project_and_list_files(client, project):
    pid = pid_of(project)
    info = json.loads(server.tool_get_project(pid))
    assert info["name"] == "Buggy" and info["branch"] == "main" and info["fixes"] == {"pending": 0, "approved": 0, "rejected": 0, "conflict": 0}
    files = json.loads(server.tool_list_files(pid))["files"]
    assert "app.js" in files and "src/util.js" in files and "README.md" in files
    assert not any(f.startswith(("node_modules/", ".git/")) for f in files), "build and git folders are skipped"
    assert ".env" not in files and "deploy.key" not in files, "secret files are not even listed"
    assert json.loads(server.tool_list_files(pid, pattern="*.html"))["files"] == ["src/page.html"]
    assert json.loads(server.tool_list_files(pid, path="src"))["files"] == ["src/page.html", "src/util.js"]
    assert len(json.loads(server.tool_list_files(pid, limit=2))["files"]) == 2


def test_read_file_numbers_lines_and_ranges(client, project):
    pid = pid_of(project)
    out = server.tool_read_file(pid, "app.js")
    assert out.startswith("app.js (")
    assert "\n6\t" in out and "SELECT * FROM users" in out
    part = server.tool_read_file(pid, "app.js", start_line=12, end_line=14)
    assert "12\t" in part and "11\t" not in part and "15\t" not in part
    assert "second line" in server.tool_read_file(pid, "windows.txt"), "CRLF files read fine"
    big = server.tool_read_file(pid, "app.js", max_bytes=1000)
    assert len(big) < 2500


@pytest.mark.parametrize("bad", ["../outside.txt", "..\\outside.txt", "src/../../x", "/etc/passwd", "C:/Windows/win.ini", "C:\\Windows\\win.ini", ".git/config", ".GIT/HEAD", "src/.git/x", "a\0b", "", "   ", ".env", "deploy.key", "logo.png", "nope.txt", "src"])
def test_read_file_refuses_escapes_secrets_binaries_and_missing_files(client, project, bad):
    with pytest.raises(server.ToolError):
        server.tool_read_file(pid_of(project), bad)


def test_a_link_pointing_outside_the_project_is_not_followed(client, project, env):
    outside = env / "outside-secret.txt"
    outside.write_text("top secret")
    link = server.CFG["work"] / pid_of(project) / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("this machine cannot create symbolic links")
    with pytest.raises(server.ToolError):
        server.tool_read_file(pid_of(project), "link.txt")
    with pytest.raises(server.ToolError):
        server.tool_propose_fix(pid_of(project), "link.txt", "top", "x", "y")
    assert "link.txt" not in json.loads(server.tool_list_files(pid_of(project)))["files"]


def test_search_code(client, project):
    pid = pid_of(project)
    hits = json.loads(server.tool_search_code(pid, "eval("))["matches"]
    assert [(h["file"], h["line"]) for h in hits] == [("app.js", 14)]
    rx = json.loads(server.tool_search_code(pid, r"console\.log\(", regex=True))["matches"]
    assert len(rx) == 2
    assert json.loads(server.tool_search_code(pid, "hunter2"))["matches"][0]["file"] == "app.js"
    assert json.loads(server.tool_search_code(pid, "supersecret"))["matches"] == [], "secret files are never searched"
    assert json.loads(server.tool_search_code(pid, "left-pad"))["matches"] == [] or all(not h["file"].startswith("node_modules") for h in json.loads(server.tool_search_code(pid, "left-pad"))["matches"])
    assert json.loads(server.tool_search_code(pid, "console", max_results=1))["truncated"] is True
    with pytest.raises(server.ToolError):
        server.tool_search_code(pid, "(", regex=True)
    with pytest.raises(server.ToolError):
        server.tool_search_code(pid, "x" * 300)
    with pytest.raises(server.ToolError):
        server.tool_search_code(pid, "a", path="../")


GOOD = dict(file="app.js", old_text="  return a - b;\n", new_text="  return a + b;\n", explanation="add() subtracts instead of adding.")


def test_propose_fix_saves_a_pending_fix_and_does_not_touch_the_file(client, project):
    pid = pid_of(project)
    before = (server.CFG["work"] / pid / "app.js").read_text()
    res = json.loads(server.tool_propose_fix(pid, **GOOD))
    assert res["status"] == "pending" and res["id"] > 0 and "NOT applied" in res["note"]
    assert "-  return a - b;" in res["diff"] and "+  return a + b;" in res["diff"]
    assert (server.CFG["work"] / pid / "app.js").read_text() == before
    again = json.loads(server.tool_propose_fix(pid, **GOOD))
    assert again["id"] == res["id"], "the same fix is not saved twice"
    listed = json.loads(server.tool_list_fixes(pid))["fixes"]
    assert [(f["id"], f["status"]) for f in listed] == [(res["id"], "pending")]


@pytest.mark.parametrize("change,msg", [
    (dict(old_text="this text is not in the file"), "not found"),
    (dict(old_text='console.log("debug");', file="src/util.js"), "appears 2 times"),
    (dict(old_text=""), "must not be empty"),
    (dict(new_text="  return a - b;\n"), "same as old_text"),
    (dict(explanation="  "), "Explain"),
    (dict(file="../escape.js"), "outside"),
    (dict(file=".git/config"), "off limits"),
    (dict(file=".env", old_text="DB_PASSWORD", new_text="X"), "secrets"),
    (dict(file="nope.js"), "No such file"),
    (dict(file="logo.png", old_text="PNG", new_text="X"), "binary"),
    (dict(new_text="x" * 60000), "too large"),
])
def test_propose_fix_refuses_bad_proposals(client, project, change, msg):
    with pytest.raises(server.ToolError, match=msg):
        server.tool_propose_fix(pid_of(project), **{**GOOD, **change})
    assert json.loads(server.tool_list_fixes(pid_of(project)))["fixes"] == []


def test_a_fix_for_a_file_with_windows_line_breaks_matches_and_applies(client, project):
    pid = pid_of(project)
    res = json.loads(server.tool_propose_fix(pid, "windows.txt", "second line\nthird line\n", "second line\nTHIRD\n", "reword"))
    assert res["status"] == "pending"
    r = client.post(f"/api/fixes/{res['id']}/approve")
    assert r.status_code == 200
    raw = (server.CFG["work"] / pid / "windows.txt").read_bytes()
    assert raw == b"first line\r\nsecond line\r\nTHIRD\r\n", "line endings are kept"


def test_a_pending_fix_becomes_a_conflict_when_the_file_changes(client, project):
    pid = pid_of(project)
    fid = json.loads(server.tool_propose_fix(pid, **GOOD))["id"]
    app = server.CFG["work"] / pid / "app.js"
    app.write_text(app.read_text().replace("return a - b;", "return add(a, b);"))
    fixes = json.loads(server.tool_list_fixes(pid))["fixes"]
    assert fixes[0]["status"] == "conflict" and "not found" in fixes[0]["note"]
    assert json.loads(server.tool_get_project(pid))["fixes"]["conflict"] == 1
    r = client.post(f"/api/fixes/{fid}/approve")
    assert r.status_code == 409 and "changed since" in r.json()["error"]
    assert json.loads(server.tool_list_fixes(pid, status="conflict"))["fixes"][0]["id"] == fid


def test_the_ai_sees_the_persons_decisions(client, project):
    pid = pid_of(project)
    a = json.loads(server.tool_propose_fix(pid, **GOOD))["id"]
    b = json.loads(server.tool_propose_fix(pid, "app.js", 'const ADMIN_PASSWORD = "hunter2-prod";', "const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;", "no secrets in code"))["id"]
    assert client.post(f"/api/fixes/{a}/approve").status_code == 200
    assert client.post(f"/api/fixes/{b}/reject").status_code == 200
    seen = {f["id"]: f["status"] for f in json.loads(server.tool_list_fixes(pid))["fixes"]}
    assert seen == {a: "approved", b: "rejected"}
    prompt = server.system_prompt(pid, with_state=True)
    assert f"#{a} approved" in prompt and f"#{b} rejected" in prompt


def test_unknown_project_ids_are_refused_without_hints(client, project):
    for fn, args in [(server.tool_get_project, ()), (server.tool_list_files, ()), (server.tool_read_file, ("app.js",)), (server.tool_list_fixes, ())]:
        with pytest.raises(server.ToolError, match="Unknown project id"):
            fn("not-a-real-id", *args)


# ---------------------------------------------------------------- over a real MCP connection
def test_over_mcp_good_calls_work_and_bad_calls_are_errors(mcp_server, client, project):
    pid, url = pid_of(project), mcp_server.url
    err, text = mcp_call(url, "get_project", {"project_id": pid})
    assert not err and json.loads(text)["name"] == "Buggy"
    err, text = mcp_call(url, "read_file", {"project_id": pid, "path": "app.js", "start_line": 1, "end_line": 3})
    assert not err and "express" in text
    err, text = mcp_call(url, "search_code", {"project_id": pid, "query": "eval("})
    assert not err and "app.js" in text
    err, text = mcp_call(url, "propose_fix", {"project_id": pid, **{"title": "Sums come out right", "problem": "Totals are wrong.", "cause": "The numbers are subtracted.", "help": "Every total is right."}, **GOOD})
    assert not err and json.loads(text)["status"] == "pending"
    err, text = mcp_call(url, "list_fixes", {"project_id": pid})
    assert not err and len(json.loads(text)["fixes"]) == 1
    # bad fix: the text is not there
    err, text = mcp_call(url, "propose_fix", {"project_id": pid, **{"title": "Sums come out right", "problem": "Totals are wrong.", "cause": "The numbers are subtracted.", "help": "Every total is right."}, **GOOD, "old_text": "nothing like this"})
    assert err and "not found" in text
    # path escape attempts
    for bad in ("../../etc/passwd", "..\\..\\Windows\\win.ini", "/etc/passwd", ".git/config", ".env"):
        err, text = mcp_call(url, "read_file", {"project_id": pid, "path": bad})
        assert err, bad
        assert "supersecret" not in text and "root:" not in text
    err, text = mcp_call(url, "propose_fix", {"project_id": pid, **{"title": "Sums come out right", "problem": "Totals are wrong.", "cause": "The numbers are subtracted.", "help": "Every total is right."}, **GOOD, "file": "../x.js"})
    assert err
    # a wrong project id
    err, text = mcp_call(url, "get_project", {"project_id": "nope"})
    assert err and "Unknown project" in text
    # a missing parameter
    err, text = mcp_call(url, "read_file", {"project_id": pid})
    assert err
    # nothing was written by any of this except the one pending fix
    assert "return a - b;" in (server.CFG["work"] / pid / "app.js").read_text()
