"""Codex (ChatGPT) and Gemini CLI as chat engines, tested against stand-in programs (tests/fakecli.py)."""
import json
import sys
import time
from pathlib import Path

import pytest

import server

FAKE = str(Path(__file__).parent / "fakecli.py")


@pytest.fixture()
def cli(env, monkeypatch):
    for kind, var in (("codex", "ACF_CODEX_BIN"), ("gemini", "ACF_GEMINI_BIN")):
        monkeypatch.setenv(var, json.dumps([sys.executable, FAKE, kind]))
    monkeypatch.setenv("FAKE_CLI_LOGIN", str(env / "cli-login.flag"))
    monkeypatch.setenv("FAKE_CLI_LOG", str(env / "cli-log.jsonl"))
    monkeypatch.setenv("ACF_GEMINI_CREDS", str(env / "gemini-creds.json"))
    for k in ("OPENAI_API_KEY", "CODEX_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(k, "sk-must-not-reach-the-program")
    server._CLI_CACHE.clear()
    yield env
    p = server._CLI_LOGIN.get("codex")
    if p and p.poll() is None:
        p.kill()


def last_run(env):
    return json.loads((env / "cli-log.jsonl").read_text().splitlines()[-1])


def chat(client, project, **body):
    Path(server.os.environ["FAKE_CLI_LOGIN"]).write_text("yes")  # signed in, or the app refuses to start
    return client.stream(f"/api/projects/{project['id']}/chat", body)


def test_state_shows_both_programs(client, cli):
    st = client.get("/api/state").json()["cli"]
    assert st["codex"] == {"installed": True, "logged_in": False, "source": None}
    assert st["gemini"] == {"installed": True, "logged_in": None, "source": None}, "no status command: unknown until a saved login is seen"
    (cli / "gemini-creds.json").write_text("{}")
    assert client.get("/api/state?fresh=1").json()["cli"]["gemini"]["logged_in"] is True


def test_not_installed_is_said_plainly(client, env, monkeypatch):
    monkeypatch.setenv("ACF_CODEX_BIN", "codex-that-is-not-installed")
    server._CLI_CACHE.clear()
    assert client.get("/api/state").json()["cli"]["codex"] == {"installed": False, "logged_in": None, "source": None}
    r = client.post("/api/ai", {"engine": "codex"})
    assert r.status_code == 400 and "npm install -g @openai/codex" in r.json()["error"]
    assert client.post("/api/cli/codex/login").status_code == 400


def test_save_rules(client, cli):
    assert client.post("/api/ai", {"engine": "nothing"}).status_code == 400
    assert client.post("/api/ai", {"engine": "codex", "cli_model": "bad model; rm -rf"}).status_code == 400
    assert client.post("/api/ai", {"engine": "codex", "cli_model": "gpt-5.1-codex"}).status_code == 200
    st = client.get("/api/state").json()["ai"]
    assert st["engine"] == "codex" and st["cli_model"]["codex"] == "gpt-5.1-codex"
    assert client.post("/api/cli/unknown/login").status_code == 404


@pytest.mark.parametrize("kind", ["codex", "gemini"])
def test_a_chat_runs_the_tools_and_proposes_a_fix(client, project, cli, mcp_server, kind):
    client.post("/api/ai", {"engine": kind, "cli_model": "some-model"})
    status, events = chat(client, project, message="check app.js please")
    assert status == 200 and not [e for e in events if e["type"] == "error"], events
    steps = [e["text"] for e in events if e["type"] == "step"]
    assert any("app.js" in s for s in steps) and any("proposing a fix" in s for s in steps), steps
    reply = [e for e in events if e["type"] == "reply"][0]["text"]
    assert reply.startswith("Found a bug in add()") and "Proposed fix #" in reply, "streamed pieces are put together"
    assert (client.get(f"/api/projects/{project['id']}/fixes").json()) and True
    run = last_run(cli)
    assert "check app.js please" in run["stdin"] and "Project id: " + project["id"] in run["stdin"]
    assert run["env_keys"] == [], "API keys from the environment never reach the program"
    joined = " ".join(run["argv"])
    assert "check app.js please" not in joined, "what the person types never goes on the command line"
    assert "some-model" in run["argv"]
    assert Path(run["cwd"]).name == f"{kind}-cwd" and Path(run["cwd"]).parent == server.CFG["claude_cwd"].parent
    if kind == "codex":
        a = run["argv"]
        assert a[0] == "exec" and "--json" in a and "--ignore-user-config" in a and "--ephemeral" in a and a[-1] == "-"
        assert "sandbox_mode=read-only" in a and "approval_policy=never" in a
        assert any(x.startswith("mcp_servers.repo.url=http://127.0.0.1:") for x in a)
        assert any(x == "mcp_servers.repo.enabled_tools=" + server.toml_list(server.TOOL_NAMES) for x in a)
        assert "mcp_servers.repo.default_tools_approval_mode=approve" in a
    else:
        s = run["gemini_settings"]
        assert s["tools"]["core"] == ["google_web_search"], "every built-in tool but the web search is switched off"
        assert s["mcpServers"]["repo"]["includeTools"] == list(server.TOOL_NAMES)
        assert "--skip-trust" in run["argv"] and "--allowed-mcp-server-names" in run["argv"] and "--output-format" in run["argv"]
        assert run["argv"][run["argv"].index("-p") + 1] == "Follow the instructions given on stdin."


@pytest.mark.parametrize("kind", ["codex", "gemini"])
def test_the_earlier_conversation_is_sent_each_turn(client, project, cli, mcp_server, kind):
    client.post("/api/ai", {"engine": kind})
    chat(client, project, message="first question")
    chat(client, project, message="second question")
    stdin = last_run(cli)["stdin"]
    assert "Person: first question" in stdin and "You: Found a bug" in stdin
    assert stdin.count("second question") == 1, "the new message is not repeated inside the history"
    assert stdin.rstrip().endswith("second question")


@pytest.mark.parametrize("kind", ["codex", "gemini"])
def test_using_its_own_shell_is_stopped_at_once(client, project, cli, mcp_server, monkeypatch, kind):
    monkeypatch.setenv("FAKE_CLI_MODE", "guard")
    client.post("/api/ai", {"engine": kind})
    t0 = time.time()
    status, events = chat(client, project, message="go")
    assert time.time() - t0 < 20, "the program (which would sleep 30 s) was killed, not waited for"
    err = [e for e in events if e["type"] == "error"]
    assert err and "does not allow" in err[0]["text"] and "Nothing was changed" in err[0]["text"]
    assert not [e for e in events if e["type"] == "reply"]


@pytest.mark.parametrize("kind", ["codex", "gemini"])
def test_not_signed_in_is_explained(client, project, cli, mcp_server, monkeypatch, kind):
    monkeypatch.setenv("FAKE_CLI_MODE", "auth")
    client.post("/api/ai", {"engine": kind})
    err = [e for e in chat(client, project, message="go")[1] if e["type"] == "error"]
    assert err and "not signed in" in err[0]["text"]
    assert ("codex login" in err[0]["text"]) == (kind == "codex")


def test_a_program_that_dies_silently_gives_an_error_not_a_hang(client, project, cli, mcp_server, monkeypatch):
    monkeypatch.setenv("FAKE_CLI_MODE", "silent")
    client.post("/api/ai", {"engine": "codex"})
    err = [e for e in chat(client, project, message="go")[1] if e["type"] == "error"]
    assert err


def test_codex_sign_in_from_the_page(client, cli):
    r = client.post("/api/cli/codex/login")
    assert r.status_code == 200 and r.json()["url"].startswith("https://auth.openai.com/"), r.text
    for _ in range(40):
        if client.get("/api/state?fresh=1").json()["cli"]["codex"]["logged_in"]:
            break
        time.sleep(0.25)
    else:
        pytest.fail("the page never saw the sign-in finish")


def test_gemini_sign_in_is_explained_not_faked(client, cli):
    r = client.post("/api/cli/gemini/login")
    assert r.status_code == 400 and "Login with Google" in r.json()["error"]


def test_the_new_endpoint_has_the_same_guard(client, cli):
    assert client.post("/api/cli/codex/login", {}, headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/cli/codex/login", {}, headers={"content-type": "text/plain"}).status_code == 415
