"""The model and effort choices: read from the AI in use, kept per AI, and passed on when it runs."""
import json

import httpx
import pytest

import server
from test_cli_engines import chat, cli, last_run  # noqa: F401
from test_login import fake_claude  # noqa: F401


@pytest.fixture(autouse=True)
def fresh():
    server._OPTIONS_CACHE.clear()


def get(client):
    return client.get("/api/ai/options").json()


def test_claude_lists_its_own_models_and_levels(client, fake_claude):  # noqa: F811
    client.post("/api/ai", {"engine": "claude_code"})
    o = get(client)
    assert [m["name"] for m in o["models"]] == ["Default (Opus 9)", "Sonnet 9", "Old 1"] and o["models"][0]["id"] == ""
    put = lambda **b: client.post("/api/ai/options", {"engine": "claude_code", **b})  # noqa: E731
    assert put(model="", effort="max").json()["effort"] == "max"
    r = put(model="sonnet", effort="max", thinking=False).json()
    assert (r["model"], r["effort"], r["thinking"]) == ("sonnet", "", False), "a level the model does not have goes back to its default"
    put(model="sonnet", effort="high", thinking=False)
    args = server.claude_args(["claude"], "hi", "p", "s", False, server.CFG["data"], server.CFG["data"])
    assert args[args.index("--model") + 1] == "sonnet" and args[args.index("--effort") + 1] == "high"
    assert put(model="old", effort="high", thinking=False).json()["thinking"] is True, "it cannot be turned off there"
    assert put(model="--evil").status_code == 400 and put(model="a b").status_code == 400 and put(effort="hi gh").status_code == 400
    assert client.post("/api/ai/options", {"engine": "codex", "model": ""}).status_code == 409


def test_models_that_may_be_billed_by_use_are_not_offered(client, fake_claude, monkeypatch):  # noqa: F811
    client.post("/api/ai", {"engine": "claude_code"})
    o = get(client)
    assert "fable" not in [m["id"] for m in o["models"]] and "Fable" in o["left_out"]
    assert client.post("/api/ai/options", {"engine": "claude_code", "model": "fable"}).status_code == 400
    monkeypatch.setenv("FAKE_CLAUDE_PLAN", "Claude Max")
    o = client.get("/api/ai/options?fresh=1").json()
    assert "fable" in [m["id"] for m in o["models"]] and not o["left_out"]


def test_codex_choices_reach_the_run(client, project, cli, mcp_server, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    client.post("/api/ai", {"engine": "codex"})
    o = get(client)
    assert [(m["id"], m["efforts"]) for m in o["models"]] == [("", ["low", "high"]), ("gpt-a", ["low", "high"])] and o["sure"]
    client.post("/api/ai/options", {"engine": "codex", "model": "gpt-a", "effort": "high"})
    chat(client, project, message="look")
    argv = last_run(cli)["argv"]
    assert argv[argv.index("--model") + 1] == "gpt-a" and "model_reasoning_effort=high" in argv
    client.post("/api/ai", {"engine": "gemini"})
    g = get(client)
    assert g["model"] == "" and g["effort"] == "" and g["typed"], "each AI keeps its own choice"


def test_codex_models_of_another_service_are_left_out(client, cli, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    (tmp_path / "config.toml").write_text('model_catalog_json = "/x.json"\n')
    client.post("/api/ai", {"engine": "codex"})
    o = get(client)
    assert [m["id"] for m in o["models"]] == ["", "gpt-b"] and o["sure"] is False
    (tmp_path / "models_cache.json").write_text(json.dumps({"models": [{"slug": "gpt-c", "visibility": "list"}, {"slug": "h", "visibility": "hide"}]}))
    o = client.get("/api/ai/options?fresh=1").json()
    assert [m["id"] for m in o["models"]] == ["", "gpt-c"] and o["sure"]


def test_an_api_key_lists_the_models_of_its_service(client, monkeypatch):
    client.post("/api/ai", {"engine": "api", "provider": "openai", "model": "gpt-z", "api_key": "sk-test"})
    seen = {}

    def answer(url, headers, timeout):
        seen.update(url=url, **headers)
        return httpx.Response(200, json={"data": [{"id": "gpt-z"}, {"id": "text-embedding-3"}]}, request=httpx.Request("GET", url))

    monkeypatch.setattr(server.httpx, "get", answer)
    o = get(client)
    assert [m["id"] for m in o["models"]] == ["gpt-z"] and o["typed"] and seen["url"].endswith("/v1/models")
    client.post("/api/ai/options", {"engine": "api", "model": "gpt-y", "effort": "low"})
    assert server.ai_settings()["model"] == "gpt-y"
    monkeypatch.setattr(server.httpx, "get", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("no sk-test")))
    o = client.get("/api/ai/options?fresh=1").json()
    assert o["models"] == [] and o["error"] and o["typed"], "a name can still be typed"
