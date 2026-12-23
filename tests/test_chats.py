"""Several chats in one project: their messages and the AI's memory stay apart, the rest is shared."""
import server


def say(pid, text):
    server.x("INSERT INTO chat(project_id,role,kind,content,ts) VALUES(?,?,?,?,?)", (pid, "user", "msg", text, 1.0))


def shown(client, pid):
    return [m["content"] for m in client.get(f"/api/projects/{pid}/chat/history").json()["messages"]]


def test_each_chat_keeps_its_own_messages_and_memory(client, project):
    pid = project["id"]
    say(pid, "first question")
    server.x("UPDATE projects SET claude_session=? WHERE id=?", ("memory-of-first", pid))
    one = client.post(f"/api/projects/{pid}/chats", {"new": True}).json()
    assert one["current"] == 1 and [c["title"] for c in one["chats"]] == ["New chat", "first question"]
    assert shown(client, pid) == [] and not server.project_row(pid)["claude_session"] and server.history_messages(pid) == []
    assert client.post(f"/api/projects/{pid}/chats", {"new": True}).json()["current"] == 1, "an empty chat is new already"
    say(pid, "second question")
    server.x("UPDATE projects SET claude_session=? WHERE id=?", ("memory-of-second", pid))
    assert client.post(f"/api/projects/{pid}/chats", {"open": 0}).json()["current"] == 0
    assert shown(client, pid) == ["first question"] and server.project_row(pid)["claude_session"] == "memory-of-first"
    client.post(f"/api/projects/{pid}/chats", {"open": 1})
    assert shown(client, pid) == ["second question"] and server.project_row(pid)["claude_session"] == "memory-of-second"


def test_clearing_or_removing_a_chat_leaves_the_others(client, project):
    pid = project["id"]
    say(pid, "keep me")
    client.post(f"/api/projects/{pid}/chats", {"new": True})
    say(pid, "clear me")
    client.post(f"/api/projects/{pid}/chat/reset", {})
    assert shown(client, pid) == []
    say(pid, "remove me")
    left = client.post(f"/api/projects/{pid}/chats", {"remove": 1}).json()
    assert left["current"] == 0 and [c["title"] for c in left["chats"]] == ["keep me"] and shown(client, pid) == ["keep me"]
    assert client.post(f"/api/projects/{pid}/chats", {"new": True}).json()["current"] == 2, "a number is never used twice"
    assert client.post(f"/api/projects/{pid}/chats", {"open": 99}).status_code == 409


def test_no_switching_while_the_ai_works(client, project, monkeypatch):
    pid = project["id"]
    say(pid, "hello")
    monkeypatch.setattr(server, "_BUSY", {pid})
    assert client.post(f"/api/projects/{pid}/chats", {"new": True}).status_code == 409
