"""The built-in full check (security, SEO, speed, accessibility, bugs) and how a chat message reaches the AI."""
import json
import sys
from pathlib import Path

import pytest

import server

FAKE = str(Path(__file__).parent / "fakeclaude.py")


@pytest.fixture()
def signed_in_claude(env, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", json.dumps([sys.executable, FAKE]))
    monkeypatch.setenv("FAKE_CLAUDE_LOGIN", str(env / "login.flag"))
    (env / "login.flag").write_text("yes")
    monkeypatch.setenv("FAKE_CLAUDE_LOG", str(env / "claude-log.jsonl"))
    monkeypatch.setenv("FAKE_CLAUDE_STORE", str(env / "claude-sessions.txt"))
    server._CLAUDE_CACHE.clear()
    return env


def test_full_check_sends_the_long_checklist_but_keeps_the_chat_short(client, project, signed_in_claude, mcp_server):
    assert client.post("/api/ai", {"engine": "claude_code"}).status_code == 200
    status, events = client.stream(f"/api/projects/{project['id']}/chat", {"preset": "full_check"})
    assert status == 200 and not [e for e in events if e["type"] == "error"], events
    sent = json.loads((signed_in_claude / "claude-log.jsonl").read_text().splitlines()[-1])["argv"]
    prompt = sent[sent.index("-p") + 1]
    for must in ("Security", "SEO and crawlers", "Speed", "Accessibility", "Bugs", "save_report", "not_checked", "at most 15"):
        assert must in prompt, must
    hist = client.get(f"/api/projects/{project['id']}/chat/history").json()["messages"]
    assert hist[0]["role"] == "user" and hist[0]["content"] == server.FULL_CHECK_LABEL
    assert all("Rules for this check" not in m["content"] for m in hist), "the long checklist is not stored in the chat"
    fixes = client.get(f"/api/projects/{project['id']}/fixes").json()
    assert any(f["status"] == "pending" for f in (fixes["fixes"] if isinstance(fixes, dict) else fixes))


def test_the_checklist_never_promises_things_the_tools_cannot_do():
    t = server.FULL_CHECK
    assert "Never say a fix is applied" in t and "Do not propose a fix that needs the owner's decision" in t
    assert "Google Search Console" in t.split("not_checked")[1], "outside-service checks are listed as not covered"
    assert len(t) < 8000


def test_a_normal_message_is_sent_as_written_and_an_empty_one_is_refused(client, project, signed_in_claude, mcp_server):
    client.post("/api/ai", {"engine": "claude_code"})
    assert client.post(f"/api/projects/{project['id']}/chat", {"message": "   "}).status_code == 400
    assert client.post(f"/api/projects/{project['id']}/chat", {"preset": "something_else"}).status_code == 400
    client.stream(f"/api/projects/{project['id']}/chat", {"message": "look at app.js only"})
    sent = json.loads((signed_in_claude / "claude-log.jsonl").read_text().splitlines()[-1])["argv"]
    assert "look at app.js only" in sent[sent.index("-p") + 1]


def test_the_message_being_answered_is_not_sent_twice(client, project, env, monkeypatch):
    seen = {}

    async def fake_engine(system, history, message, model, key, base, effort):
        seen.update(history=history, message=message)
        yield {"type": "reply", "text": "ok"}

    monkeypatch.setattr(server, "run_openai_compatible", fake_engine)
    client.post("/api/ai", {"engine": "api", "provider": "custom", "model": "m", "base_url": "http://127.0.0.1:9/v1"})
    client.stream(f"/api/projects/{project['id']}/chat", {"message": "first question"})
    assert seen["message"] == "first question" and seen["history"] == []
    client.stream(f"/api/projects/{project['id']}/chat", {"message": "second question"})
    assert seen["message"] == "second question"
    assert [m["content"] for m in seen["history"]] == ["first question", "ok"], seen["history"]
    client.stream(f"/api/projects/{project['id']}/chat", {"preset": "full_check"})
    assert seen["message"] == server.FULL_CHECK
    assert seen["history"][-1] == {"role": "assistant", "content": "ok"}
