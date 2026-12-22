"""Finding the person's AI programs, the check flags, and connecting their own AI app. Nothing here touches real accounts."""
import io
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

import server


def put(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o755)
    return path


@pytest.fixture()
def bare(env, monkeypatch, tmp_path):
    """A home folder with nothing in it, and nothing on the PATH."""
    monkeypatch.setattr(server.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.delenv("ACF_CODEX_BIN", raising=False)
    real = server.cli_places
    monkeypatch.setattr(server, "cli_places", lambda n: [(p, w) for p, w in real(n) if str(p).startswith(str(tmp_path))])
    monkeypatch.setattr(server, "store_codex", lambda: None)
    return tmp_path / "home"


@pytest.mark.skipif(os.name == "nt", reason="Mac and Linux folders")
@pytest.mark.parametrize("where,label", [
    ("Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex", "ChatGPT app"),
    ("Applications/Codex.app/Contents/Resources/codex", "Codex app"),
    (".vscode/extensions/openai.chatgpt-26.1-darwin-x64/bin/macos-x86_64/codex", "VS Code extension"),
    (".nvm/versions/node/v22.1.0/bin/codex", "command"),
])
def test_codex_is_found_wherever_it_was_installed(bare, where, label):
    assert server.cli_find("codex") == (None, None)
    exe = put(bare / where)
    assert server.cli_find("codex") == ([str(exe)], label)
    assert server.cli_env("codex")["PATH"].split(os.pathsep)[0] == str(exe.parent)


@pytest.mark.skipif(os.name == "nt", reason="Mac and Linux folders")
def test_the_newest_extension_wins(bare):
    for v in ("26.9.1", "26.12.0"):
        put(bare / f".vscode/extensions/openai.chatgpt-{v}/bin/macos/codex")
    assert "26.12.0" in server.cli_find("codex")[0][0]


# ---------------------------------------------------------------- flags
def test_flags_narrow_the_check(client, project):
    pid = project["id"]
    assert server.check_message(pid, None) == (server.FULL_CHECK, server.FULL_CHECK_LABEL, True)
    text, label, fixes = server.check_message(pid, {"areas": ["bugs", "security"], "fixes": False, "important_only": True, "folder": "src/"})
    assert label == "Check: security and bugs; only in src, important issues only, report only." and not fixes
    assert text.startswith(server.FULL_CHECK) and "only these areas: security, bugs." in text and '"src"' in text
    for bad in ({"areas": []}, {"areas": ["nope"]}, {"folder": "../.."}, {"folder": "app.js"}):
        assert client.post(f"/api/projects/{pid}/chat", {"preset": "full_check", "options": bad}).status_code == 400, bad


def test_report_only_really_blocks_fixes_and_only_during_that_run(client, project, monkeypatch):
    pid, seen = project["id"], []

    def propose():
        return server.tool_propose_fix(pid, "app.js", "  return a - b;\n", "  return a + b;\n", "add() subtracts.")

    async def engine(p, message):
        with pytest.raises(server.ToolError):
            propose()
        seen.append(message)
        yield {"type": "reply", "text": "done"}

    monkeypatch.setattr(server, "chat_events", engine)
    client.post("/api/ai", {"api_key": "test-key"})
    _, ev = client.stream(f"/api/projects/{pid}/chat", {"preset": "full_check", "options": {"fixes": False}})
    assert [e["type"] for e in ev if e["type"] != "step"] == ["start", "scan", "reply", "issues", "done"] and ev[0]["text"] == "Full check; report only." and seen
    assert json.loads(propose())["status"] == "pending"


# ---------------------------------------------------------------- connect
def fake(tmp_path, code: str) -> str:
    f = tmp_path / "fake_program.py"
    f.write_text("import json,sys,time\nopen(%r,'a').write(json.dumps(sys.argv[1:])+'\\n')\n%s" % (str(tmp_path / "calls"), code))
    return json.dumps([sys.executable, str(f)])


def calls(tmp_path):
    return [json.loads(x) for x in (tmp_path / "calls").read_text().splitlines()]


def test_the_plugin_is_added_with_the_programs_own_commands(client, env, tmp_path, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, ""))
    monkeypatch.setenv("ACF_CODEX_BIN", os.environ["ACF_CLAUDE_BIN"])
    assert client.post("/api/connect/claude").status_code == 200 and client.post("/api/connect/codex").status_code == 200
    root = server.CFG["data"] / "connect"
    url = f"http://127.0.0.1:{server.CFG['mcp_port']}/mcp"
    assert calls(tmp_path) == [["plugin", "marketplace", "add", str(root)], ["plugin", "install", "ai-code-fix@ai-code-fix"], ["mcp", "add", "ai-code-fix", "--url", url]]
    assert json.loads((root / "plugin/.mcp.json").read_text())["mcpServers"]["ai-code-fix"]["url"] == url
    assert (root / "plugin/skills/ai-code-fix/SKILL.md").read_text(encoding="utf-8") == server.skill_text()
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "sys.exit('no such marketplace')"))
    r = client.post("/api/connect/claude")
    assert r.status_code == 400 and "no such marketplace" in r.json()["error"]


def test_the_skill_can_be_downloaded(client, env):
    z = zipfile.ZipFile(io.BytesIO(client.get("/api/connect/skill.zip").content))
    assert z.namelist() == ["ai-code-fix/SKILL.md"]


def test_a_public_address_starts_and_stops(client, env, tmp_path, monkeypatch):
    monkeypatch.setenv("ACF_CLOUDFLARED_BIN", fake(tmp_path, "print('see https://api.trycloudflare.com',flush=True)\nprint('| https://blue-cat.trycloudflare.com |',flush=True)\ntime.sleep(60)"))
    try:
        t = client.post("/api/connect/start").json()["tunnel"]
        assert t["url"] == "https://blue-cat.trycloudflare.com/mcp" and client.get("/api/connect").json()["tunnel"] == t
        args = calls(tmp_path)[0]
        port = server.CFG["mcp_port"]
        assert args[args.index("--url") + 1].endswith(f":{port}") and args[args.index("--http-host-header") + 1] == f"localhost:{port}"
        proc = server._TUNNEL["proc"]
        assert client.post("/api/connect/stop").json()["tunnel"]["url"] is None and proc.poll() is not None
    finally:
        server.tunnel_stop()
    monkeypatch.setenv("ACF_CLOUDFLARED_BIN", fake(tmp_path, "sys.exit('no network')"))
    assert "no network" in client.post("/api/connect/start").json()["error"]


def test_the_page_is_told_whose_account_is_used_and_when_it_is_an_api_key(client, env, tmp_path, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'loggedIn':True,'authMethod':'claude.ai','email':'a@x.test'}))"))
    assert client.get("/api/state?fresh=1").json()["accounts"]["claude_code"] == {"logged_in": True, "email": "a@x.test", "api_key": False}
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'loggedIn':True,'authMethod':'api_key'}))"))
    assert client.get("/api/state?fresh=1").json()["accounts"]["claude_code"] == {"logged_in": True, "email": None, "api_key": True}


def test_a_new_claude_session_gets_the_chat_so_far(client, project, tmp_path, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'type':'result','result':'ok','loggedIn':True}))"))
    client.post("/api/ai", {"engine": "claude_code"})
    url = f"/api/projects/{project['id']}/chat"
    client.stream(url, {"message": "first question"})
    server.x("UPDATE projects SET claude_session=NULL")
    client.stream(url, {"message": "second question"})
    said = [c[c.index("-p") + 1] for c in calls(tmp_path) if "-p" in c]
    assert "conversation so far" not in said[0] and "first question" in said[1] and said[1].count("second question") == 1


def test_nothing_is_asked_before_an_ai_is_connected_and_the_code_is_cloned(client, project, tmp_path, monkeypatch):
    pid, ran = project["id"], []

    async def engine(p, message):
        ran.append(message)
        yield {"type": "reply", "text": "done"}

    monkeypatch.setattr(server, "chat_events", engine)

    def ask(**body):
        r = client.post(f"/api/projects/{pid}/chat", body or {"message": "hi"})
        return r.status_code, r.json()["error"] if r.status_code != 200 else ""

    assert ask() == (409, "No AI is connected. Open AI connection first.") and ask(preset="full_check")[0] == 409
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'loggedIn':False}))"))
    client.post("/api/ai", {"engine": "claude_code"})
    assert ask()[0] == 409 and "not signed in" in ask()[1]
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'loggedIn':True}))"))
    assert ask()[0] == 200 and len(ran) == 1
    server.x("UPDATE projects SET status='cloning' WHERE id=?", (pid,))
    assert ask()[0] == 409 and "still being cloned" in ask()[1]
    server.x("UPDATE projects SET status='ready' WHERE id=?", (pid,))
    (server.CFG["work"] / pid).rename(tmp_path / "gone")
    assert ask()[0] == 409 and len(ran) == 1
    assert [m["content"] for m in client.get(f"/api/projects/{pid}/chat/history").json()["messages"]] == ["hi", "done"], "refused messages are not saved"


def test_a_sign_in_billed_by_use_is_refused(client, project, tmp_path, monkeypatch):
    url = f"/api/projects/{project['id']}/chat"
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, "print(json.dumps({'loggedIn':True,'authMethod':'api_key','apiKeySource':'/login managed key'}))"))
    client.post("/api/ai", {"engine": "claude_code"})
    r = client.post(url, {"message": "hi"})
    assert r.status_code == 409 and "billed by use" in r.json()["error"] and "Sign in" in r.json()["error"]
    monkeypatch.setenv("ACF_CODEX_BIN", fake(tmp_path, "print('Logged in using an API key - sk-***')"))
    client.post("/api/ai", {"engine": "codex"})
    r = client.post(url, {"message": "hi"})
    assert r.status_code == 409 and "ChatGPT plan" in r.json()["error"]
    assert not [c for c in calls(tmp_path) if "-p" in c or "exec" in c], "nothing was run"


def test_a_run_that_turns_out_to_use_a_key_is_stopped_at_once(client, project, tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://elsewhere.test")
    monkeypatch.setenv("ACF_CLAUDE_BIN", fake(tmp_path, """import os
assert 'ANTHROPIC_BASE_URL' not in os.environ
if 'auth' in sys.argv: print(json.dumps({'loggedIn':True,'authMethod':'claude.ai'})); sys.exit()
print(json.dumps({'type':'system','subtype':'init','apiKeySource':'ANTHROPIC_API_KEY'}),flush=True); time.sleep(30)"""))
    client.post("/api/ai", {"engine": "claude_code"})
    _, ev = client.stream(f"/api/projects/{project['id']}/chat", {"message": "hi"})
    assert "billed by use" in [e for e in ev if e["type"] == "error"][0]["text"] and not [e for e in ev if e["type"] == "reply"]
    assert all(c[:2] == ["--setting-sources", ""] for c in calls(tmp_path))
