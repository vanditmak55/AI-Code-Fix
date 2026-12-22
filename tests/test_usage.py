"""How full the conversation is, what the plan still allows, and compacting: per AI, as far as it says."""
import json
import time
from pathlib import Path

import pytest

import server
from test_cli_engines import chat, cli, last_run  # noqa: F401
from test_login import fake_claude  # noqa: F401


@pytest.fixture(autouse=True)
def fresh():
    server._LIMITS.clear()
    server._ASKED.clear()
    server._OPTIONS_CACHE.clear()


def use(client, project, full=False):
    return client.get(f"/api/projects/{project['id']}/usage" + ("?full=1" if full else "")).json()


def kinds(evs):
    return [e["type"] for e in evs]


@pytest.fixture()
def claude(client, fake_claude, mcp_server):  # noqa: F811
    Path(server.os.environ["FAKE_CLAUDE_LOGIN"]).write_text("yes")
    server.forget_status()
    client.post("/api/ai", {"engine": "claude_code"})


def test_claude_reports_and_compacts_its_own_session(client, project, claude, fake_claude):  # noqa: F811
    u = use(client, project)
    assert u["context"] is None and u["compact"] is False and "no conversation" in u["compact_not"]
    assert client.post(f"/api/projects/{project['id']}/chat", {"preset": "compact"}).status_code == 409
    _, evs = client.stream(f"/api/projects/{project['id']}/chat", {"message": "look"})
    assert "usage" not in kinds(evs)
    u = use(client, project)
    assert u["context"]["used"] == 3100 and u["context"]["max"] == 1_000_000 and u["last"] == {"input": 9000, "output": 200} and u["compact"], "the last request is the context, not the sum of all"
    assert u["limits"] == [{"name": "5-hour limit", "percent": 50, "resets": 1797929400}]
    server._LIMITS.clear()
    u = use(client, project, full=True)
    for _ in range(50):
        if not u["asking"]:
            break
        time.sleep(0.1)
        u = use(client, project)
    assert u["context"]["used"] == 5000 and u["context"]["parts"] == [{"name": "Messages", "tokens": 4000}]
    assert u["plan"] == "Pro" and [(w["name"], w["percent"]) for w in u["limits"]] == [("5-hour limit", 49), ("Weekly limit", 29)] and u["extra"] is False
    _, evs = client.stream(f"/api/projects/{project['id']}/chat", {"message": "/compact the login bug"})
    assert kinds(evs) == ["start", "compact", "done"] and "5,000 to 800" in evs[1]["text"] and "add() was fixed" in evs[1]["text"] and "me@example.com" not in evs[1]["text"]
    argv = json.loads((fake_claude / "claude-log.jsonl").read_text().splitlines()[-1])["argv"]
    assert argv[argv.index("-p") + 1] == "/compact the login bug" and "--resume" in argv
    u = use(client, project)
    assert u["context"]["used"] == 800 and u["context"]["parts"] == [] and not u["compact"] and "Already compacted" in u["compact_not"]
    assert "add() was fixed" in server.history_messages(project["id"])[0]["content"], "another AI goes on from the summary"
    client.post(f"/api/projects/{project['id']}/chat/reset", {})
    assert use(client, project)["context"] is None


def test_claude_with_too_little_to_compact(client, project, claude, monkeypatch):
    client.stream(f"/api/projects/{project['id']}/chat", {"message": "look"})
    monkeypatch.setenv("FAKE_CLAUDE_MODE", "short")
    _, evs = client.stream(f"/api/projects/{project['id']}/chat", {"preset": "compact"})
    assert kinds(evs) == ["start", "error", "done"] and "not enough" in evs[1]["text"]


def test_codex_limits_estimate_and_summary(client, project, cli, mcp_server, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    (tmp_path / "models_cache.json").write_text(json.dumps({"models": [{"slug": "a", "visibility": "list", "context_window": 1000, "effective_context_window_percent": 95}]}))
    client.post("/api/ai", {"engine": "codex"})
    chat(client, project, message="first question")
    server.x("INSERT INTO chat(project_id,role,kind,content,ts) VALUES(?,?,?,?,?)", (project["id"], "user", "msg", "long " * 4000, 1))
    chat(client, project, message="second question")
    u = use(client, project, full=True)
    assert u["context"]["max"] == 950 and u["context"]["exact"] is False and u["forgets"] and u["compact"]
    assert u["plan"] == "Go" and u["limits"] == [{"name": "Monthly limit", "percent": 12, "resets": 1800516868}] and u["extra"] is False
    _, evs = chat(client, project, preset="compact", message="names")
    assert kinds(evs) == ["start", "compact", "done"]
    sent = last_run(cli)["stdin"]
    assert "first question" in sent and "long long" in sent and "in particular: names" in sent, "everything is read when it is summed up"
    assert "first question" not in json.dumps(server.history_messages(project["id"])) and not use(client, project)["forgets"]
    chat(client, project, message="third question")
    sent = last_run(cli)["stdin"]
    assert "fix 1 is proposed" in sent and "second question" not in sent
    shown = [m["content"] for m in client.get(f"/api/projects/{project['id']}/chat/history").json()["messages"]]
    assert "first question" in shown, "the messages stay on the page"
