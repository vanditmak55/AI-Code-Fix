"""Signing in at a service instead of pasting a key. The services are played by a small server here."""
import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import pytest

import online
import server
import signins

SEEN = {}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
        d = json.loads(raw) if "json" in self.headers.get("content-type", "") else dict(parse_qsl(raw))
        SEEN.setdefault(self.path, []).append({**d, "auth": self.headers.get("authorization")})
        code, out = 200, {}
        if self.path == "/register":
            out = {"client_id": f"app-{len(SEEN['/register'])}"}
        elif self.path == "/token" and d["grant_type"] == "authorization_code":
            good = base64.urlsafe_b64encode(hashlib.sha256(d["code_verifier"].encode()).digest()).decode().rstrip("=") == SEEN["challenge"] and d["code"] == "good"
            code, out = (200, {"access_token": "one", "refresh_token": "r1", "expires_in": SEEN.get("lasts", 3600)}) if good else (400, {"error": "invalid_grant", "error_description": "The code is <b>wrong"})
        elif self.path == "/token":
            n = len([x for x in SEEN["/token"] if x["grant_type"] == "refresh_token"])
            code, out = (200, {"access_token": f"new{n}", "refresh_token": f"r{n + 1}", "expires_in": 3600}) if d["refresh_token"] == f"r{n}" else (400, {"error": "invalid_grant"})
        elif self.path == "/keys":
            out = {"key": "or-key"}
        elif self.path == "/mcp":
            m = d.get("method")
            text = "Detailed Results:\n\nTitle: A shop\nURL: https://a.example/\nContent: Sells things\n\nTitle: B\nURL: https://b.example/\nContent: More"
            out = {"jsonrpc": "2.0", "id": d.get("id"), "result": {"initialize": {}, "tools/list": {"tools": [{"name": "tavily_extract"}, {"name": "tavily_search"}]}, "tools/call": {"content": [{"type": "text", "text": text}]}}.get(m, {})}
        body = json.dumps(out).encode()
        kind = "application/json"
        if self.path == "/mcp" and d.get("method") == "tools/call":
            body, kind = b"event: message\ndata: " + body + b"\n\n", "text/event-stream"
        self.send_response(code)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def fake(monkeypatch, client):
    SEEN.clear()
    s = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_port}"
    for k, v in signins.SERVICES.items():
        for f in ("authorize", "token", "register", "revoke", "keys"):
            if v.get(f):
                monkeypatch.setitem(v, f, f"{base}/{f}")
    monkeypatch.setattr(online, "TAVILY_MCP", base + "/mcp")
    server.x("DELETE FROM settings WHERE key LIKE 'signin.client.%'")
    yield client
    for k in signins.SERVICES:
        server.VAULT.set("signin", k, None)
    server.VAULT.set("ai", "api_key", None)
    server.SIGNINS.cancel()
    server.SIGNINS.error.clear()
    s.shutdown()


def back(c, **params):
    return c.get("/connect/callback?" + urlencode(params))


def start(c, name):
    r = c.post(f"/api/service/{name}/start", {})
    assert r.status_code == 200, r.text
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.json()["authorize"]).query).items()}
    SEEN["challenge"] = q["code_challenge"]
    return q


def test_signing_in_gives_access_without_any_key(fake):
    q = start(fake, "firecrawl")
    assert q["code_challenge_method"] == "S256" and q["redirect_uri"].startswith("http://localhost:") and q["redirect_uri"].endswith("/connect/callback") and q["resource"] == "https://api.firecrawl.dev/"
    assert SEEN["/register"][0]["token_endpoint_auth_method"] == "none" and SEEN["/register"][0]["client_name"] == "Code Analyzer and Helper"
    assert fake.get("/api/service").json()["waiting"] == "firecrawl"
    r = back(fake, state=q["state"], code="good")
    assert r.status_code == 200 and "Firecrawl is connected" in r.text and "one" not in r.text.split("<p>")[1]
    st = fake.get("/api/service").json()
    assert st["on"]["firecrawl"] and not st["waiting"] and "one" not in json.dumps(st)
    assert server.online_keys() == {"firecrawl": "one"}
    start(fake, "firecrawl")
    assert len(SEEN["/register"]) == 1, "the app introduces itself only once"


@pytest.mark.parametrize("params, says", [({"state": "wrong", "code": "good"}, "not valid any more"), ({"code": "good"}, "not valid any more"), ({"error": "access_denied"}, "was not approved"), ({"code": "bad"}, "did not accept")])
def test_a_wrong_answer_connects_nothing(fake, params, says):
    q = start(fake, "firecrawl")
    if "state" not in params and says != "not valid any more":
        params = {**params, "state": q["state"]}
    r = back(fake, **params)
    assert r.status_code == 400 and says in r.text and "<b>" not in r.text
    assert not server.VAULT.has("signin", "firecrawl")


def test_a_link_works_once_and_not_for_ever(fake):
    q = start(fake, "firecrawl")
    ok = {"state": q["state"], "code": "good"}
    assert back(fake, **ok).status_code == 200
    assert back(fake, **ok).status_code == 400
    q = start(fake, "firecrawl")
    server.SIGNINS.run["until"] = time.time() - 1
    assert back(fake, state=q["state"], code="good").status_code == 400


def test_access_is_renewed_once_even_when_two_ask_together(fake):
    SEEN["lasts"] = 30
    q = start(fake, "firecrawl")
    back(fake, state=q["state"], code="good")
    got = []
    ts = [threading.Thread(target=lambda: got.append(server.SIGNINS.token("firecrawl"))) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert got == ["new1"] * 6 and len([x for x in SEEN["/token"] if x["grant_type"] == "refresh_token"]) == 1


def test_an_ended_connection_is_said(fake):
    server.VAULT.set("signin", "firecrawl", json.dumps({"access": "old", "refresh": "gone", "until": 0, "client": "c"}))
    assert server.SIGNINS.token("firecrawl") is None
    r = fake.get("/api/service")
    assert "Sign in again" in r.json()["error"]["firecrawl"], (r.text, server.SIGNINS.error)


def test_disconnecting_also_ends_it_at_the_service(fake):
    q = start(fake, "firecrawl")
    back(fake, state=q["state"], code="good")
    assert not fake.post("/api/service/firecrawl/forget", {}).json()["on"]["firecrawl"]
    assert SEEN["/revoke"][0]["token"] == "r1" and server.online_keys() == {}


def test_tavily_is_searched_with_the_sign_in(fake):
    q = start(fake, "tavily")
    back(fake, state=q["state"], code="good")
    assert server.online_keys() == {"tavily_signin": "one"}
    rows, via = online.search("shops", server.online_keys(), 5)
    assert via == "Tavily" and rows[0] == {"title": "A shop", "url": "https://a.example/", "text": "Sells things"} and len(rows) == 2
    call = SEEN["/mcp"][-1]
    assert call["params"]["name"] == "tavily_search" and call["auth"] == "Bearer one"


def test_openrouter_becomes_the_ai(fake):
    was = server.ai_settings()
    q = start(fake, "openrouter")
    assert q["callback_url"].endswith("/connect/callback") and "client_id" not in q and "/register" not in SEEN
    try:
        assert back(fake, state=q["state"], code="x").status_code == 200
        ai = fake.get("/api/state").json()["ai"]
        assert ai["engine"] == "api" and ai["provider"] == "openrouter" and ai["model"] == "openrouter/auto" and ai["api_key_set"] and ai["signed_in"]
        assert "or-key" not in json.dumps(fake.get("/api/state").json())
        fake.post("/api/ai", {"engine": "api", "provider": "openrouter", "model": "", "api_key": ""})
        assert not server.VAULT.has("signin", "openrouter") and not server.VAULT.has("ai", "api_key")
    finally:
        for k in ("engine", "provider", "model", "base_url"):
            server.set_setting("ai." + k, was[k])


def test_only_known_services(fake):
    assert fake.post("/api/service/other/start", {}).status_code == 400
    assert fake.post("/api/service/firecrawl/nothing", {}).status_code == 404
