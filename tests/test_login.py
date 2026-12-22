"""Signing in to Claude Code from the page: link, code, success, and every way it can go wrong."""
import json
import sys
import time
from pathlib import Path

import pytest

import server

FAKE = str(Path(__file__).parent / "fakeclaude.py")
GOOD = "GOODCODE-123456"


@pytest.fixture()
def fake_claude(env, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", json.dumps([sys.executable, FAKE]))
    monkeypatch.setenv("FAKE_CLAUDE_LOGIN", str(env / "login.flag"))
    monkeypatch.setenv("FAKE_CLAUDE_LOG", str(env / "claude-log.jsonl"))
    monkeypatch.setenv("FAKE_CLAUDE_STORE", str(env / "claude-sessions.txt"))
    server._CLAUDE_CACHE.clear()
    server._stop_login()
    yield env
    server._stop_login()


def claude_state(client):
    server._CLAUDE_CACHE.clear()
    return client.get("/api/state").json()["claude_code"]


def test_the_page_reports_installed_but_not_signed_in(client, fake_claude):
    assert claude_state(client) == {"installed": True, "logged_in": False}


def test_sign_in_gives_a_link_then_accepts_the_code(client, fake_claude, caplog):
    caplog.set_level("DEBUG")
    r = client.post("/api/claude/login")
    assert r.status_code == 200 and r.json()["url"].startswith("https://claude.com/cai/oauth/authorize"), r.text
    assert claude_state(client)["logged_in"] is False, "not signed in until the code is given"
    again = client.post("/api/claude/login").json()
    assert again["url"] == r.json()["url"], "pressing the button twice does not start a second sign-in"
    done = client.post("/api/claude/login/code", {"code": GOOD})
    assert done.status_code == 200 and done.json() == {"logged_in": True}
    assert claude_state(client) == {"installed": True, "logged_in": True}
    assert GOOD not in done.text and GOOD not in caplog.text
    blob = b"".join(p.read_bytes() for p in server.CFG["data"].rglob("*") if p.is_file() and ".git" not in p.parts)
    assert GOOD.encode() not in blob, "the code is never written by the app"
    assert server._LOGIN["proc"] is None, "the sign-in process has ended"


def test_a_wrong_code_is_refused_and_the_sign_in_must_be_restarted(client, fake_claude):
    client.post("/api/claude/login")
    r = client.post("/api/claude/login/code", {"code": "WRONG-CODE-999"})
    assert r.status_code == 400 and "not accepted" in r.json()["error"]
    assert "WRONG-CODE-999" not in r.text
    assert claude_state(client)["logged_in"] is False
    r = client.post("/api/claude/login/code", {"code": GOOD})
    assert r.status_code == 400 and "not running" in r.json()["error"], "the sign-in has to be started again"
    assert client.post("/api/claude/login").status_code == 200
    assert client.post("/api/claude/login/code", {"code": GOOD}).status_code == 200


@pytest.mark.parametrize("bad", ["", "abc", "has space in it", "semi;colon-code", "a" * 700, "code\nsecond line", "$(calc)-123456"])
def test_codes_that_do_not_look_like_a_code_are_refused_before_anything_runs(client, fake_claude, bad):
    client.post("/api/claude/login")
    r = client.post("/api/claude/login/code", {"code": bad})
    assert r.status_code == 400 and "does not look like" in r.json()["error"]
    assert server._login_alive(), "the sign-in is still waiting for a proper code"


def test_a_code_without_a_started_sign_in_is_refused(client, fake_claude):
    assert client.post("/api/claude/login/code", {"code": GOOD}).status_code == 400


def test_cancel_stops_the_sign_in(client, fake_claude):
    client.post("/api/claude/login")
    assert server._login_alive()
    assert client.post("/api/claude/login/cancel").status_code == 200
    assert not server._login_alive() and server._LOGIN["proc"] is None
    assert client.post("/api/claude/login/cancel").status_code == 200, "cancelling twice is fine"


def test_sign_in_when_claude_code_is_not_installed(client, env, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", "claude-code-that-is-not-installed")
    server._CLAUDE_CACHE.clear()
    r = client.post("/api/claude/login")
    assert r.status_code == 400 and "not installed" in r.json()["error"]


def test_the_sign_in_endpoints_have_the_same_guard_as_the_rest(client, fake_claude):
    for path in ("/api/claude/login", "/api/claude/login/code", "/api/claude/login/cancel"):
        assert client.post(path, {}, headers={"origin": "https://evil.example"}).status_code == 403
        assert client.post(path, {}, headers={"content-type": "text/plain"}).status_code == 415
        assert client.post(path, {}, headers={"host": "evil.example"}).status_code == 403
    assert client.post("/api/claude/login/code", {"code": GOOD}, headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert not server._login_alive()


def test_chat_with_claude_code_says_plainly_when_not_signed_in(client, project, fake_claude, monkeypatch):
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "auth_error")
    assert client.post("/api/ai", {"engine": "claude_code"}).status_code == 200
    status, events = client.stream(f"/api/projects/{project['id']}/chat", {"message": "review"})
    err = [e for e in events if e["type"] == "error"]
    assert err and "not signed in" in err[0]["text"] and "claude auth login" in err[0]["text"]
