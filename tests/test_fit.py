"""Only the tests that fit the project: what it is, what is left out, and an API tried by calling its addresses."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import apitest
import checks
import detect
import plain
import server
from tests.test_issues import care, pid  # noqa: F401

EXPRESS = json.dumps({"scripts": {"start": "node server.js"}, "dependencies": {"express": "5"}})
SPEC = {"openapi": "3.0.3", "servers": [{"url": "/v1"}], "components": {"parameters": {"Id": {"name": "id", "in": "path", "required": True, "example": 7}}}, "paths": {
    "/ok": {"get": {}}, "/bad": {"get": {}}, "/gone": {"get": {}}, "/text": {"get": {}}, "/item/{id}": {"get": {"parameters": [{"$ref": "#/components/parameters/Id"}]}},
    "/find": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"example": "a b"}}]}}, "/needs": {"get": {"parameters": [{"name": "key", "in": "query", "required": True}]}},
    "/orders/delete": {"get": {}}, "/private": {"get": {}}, "/new": {"post": {}}, "/busy": {"get": {}}}}


def make(tmp_path, files):
    for k, v in files.items():
        p = tmp_path / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(v)
    return tmp_path


@pytest.mark.parametrize("files, kind", [
    ({"api/package.json": EXPRESS, "api/server.js": "app.get('/x', f)", "sql/a.sql": "select 1"}, "api"),
    ({"package.json": EXPRESS, "server.js": "x", "docs/swagger.html": "<html>", "emails/hello.html": "<html>"}, "api"),
    ({"package.json": EXPRESS, "server.js": "x", "views/home.ejs": "<h1>"}, "site"),
    ({"package.json": EXPRESS, "server.js": "res.send('<!doctype html><p>hi')"}, "site"),
    ({"requirements.txt": "fastapi\nuvicorn", "main.py": "from fastapi import FastAPI\napp = FastAPI()"}, "api"),
    ({"backend/package.json": EXPRESS, "backend/server.js": "x", "frontend/index.html": "<p>"}, "both"),
    ({"index.html": "<p>"}, "site"), ({"docs/index.html": "<p>"}, "site"), ({"index.php": "<html><body>"}, "site"), ({"get.php": "<?php echo json_encode($x);"}, "api"),
    ({"tool.py": "print(1)", "a.sql": ""}, "code")])
def test_what_a_project_is(tmp_path, files, kind):
    assert detect.what(make(tmp_path, files)) == kind


@pytest.mark.parametrize("files, paths", [
    ({"app.js": "app.use('/api/users', require('./routes/users'))\napp.get('/health', f)", "routes/users.js": "router.get('/', a); \nrouter.get('/:id', b)"}, {"/health", "/api/users", "/api/users/:id"}),
    ({"main.py": '@app.get("/items")\ndef a(): ...\n@app.route("/save", methods=["POST"])\ndef b(): ...\n@app.route("/all", methods=["GET"])\ndef c(): ...'}, {"/items", "/all"}),
    ({"routes/api.php": "Route::get('users', X);\nRoute::apiResource('posts', P::class);\nRoute::post('x', Y);"}, {"/api/users", "/api/posts"}),
    ({"src/cats.controller.ts": "@Controller('cats')\nclass A { @Get() all() {} @Get('top') top() {} }"}, {"/cats", "/cats/top"}),
    ({"a.py": "x.get('name'); r.get('b')"}, set())])
def test_addresses_are_read_out_of_the_code(files, paths):
    assert set(apitest.routes({k: v.encode() for k, v in files.items()})) == paths


class Api(BaseHTTPRequestHandler):
    asked: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Api.asked.append(self.path)
        p = self.path
        code, body = {"/openapi.json": (200, json.dumps(SPEC)), "/v1/ok": (200, "[1]"), "/v1/bad": (500, "{}"), "/v1/text": (200, "{broken"), "/v1/item/7": (200, "{}"), "/v1/find": (400, "{}"), "/v1/find?q=a+b": (200, "[]"),
                      "/v1/private": (401, "{}"), "/v1/busy": (503, "{}")}.get(p, (404, "{}"))
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture
def api():
    Api.asked = []
    s = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def job(base, files=None, kind="api"):
    j = checks.Job("t", files or {}, [], lambda t: None, threading.Event(), ["api"], {}, {"kind": kind}, (base, "x", 1), None)
    return j


def test_an_api_is_tried_like_another_program_would(api):
    j = job(api)
    got = {f["title"]: f for f in apitest.run_api(j)}
    assert got["API addresses that answer with an error"]["where"] == ["/v1/bad (500)"] and got["API answers that cannot be read"]["where"] == ["/v1/text"]
    assert got["API addresses that are described but do not exist"]["where"] == ["/v1/gone"] and got["API addresses that cannot reach a service they need"]["where"] == ["/v1/busy (503)"]
    assert len(got) == 4, "being refused without a login is right"
    about = j.extra["api"]
    assert about["from"] == "description" and about["left"] == 1 and {c["path"] for c in about["calls"]} >= {"/v1/item/7", "/v1/find?q=a+b", "/v1/private"}
    assert not any("delete" in p or "new" in p for p in Api.asked), "only what reads is asked"
    assert j.scores["bugs"] == [(50, 3)] and j.scores["speed"] == [(100, 3)]
    for f in got.values():
        assert plain.of(f) in plain.SAY, f["title"]


def test_code_is_used_when_there_is_no_description(api, monkeypatch):
    monkeypatch.setitem(SPEC, "paths", {})
    j = job(api, {"app.js": b"app.get('/v1/ok', a); \napp.get('/nowhere', b); app.get('/v1/bad', c)"})
    got = apitest.run_api(j)
    assert [f["where"] for f in got] == [["/v1/bad (500)"]], "an address that was only read out of the code may be hooked in elsewhere"
    with pytest.raises(checks.CheckError, match="could not be found"):
        apitest.run_api(job(api, {"a.js": b""}))


def test_every_name_has_plain_words():
    import re
    from pathlib import Path

    for t in re.findall(r'"(API [^"]+)"', Path(apitest.__file__).read_text()):
        if t.startswith(("API addresses", "API answers", "API errors")):
            assert plain.kind(t, "bugs", "api") not in ("", "mistake"), t


# ---------------------------------------------------------------- in the app
@pytest.fixture
def as_api(pid, monkeypatch):  # noqa: F811
    monkeypatch.setattr(server.preview.finder, "what", lambda root: "api")
    server._KINDS.clear()
    yield pid
    server._KINDS.clear()


def old_scan(pid, mark="", at=None, areas=("security", "seo", "bugs", "speed")):  # noqa: F811
    f = [checks.finding("crawl", "seo", "high", "No title"), checks.finding("osv", "security", "high", "x 1 has 1 known security hole")]
    tools = {t: {"ok": True, "found": 0, "mark": mark, "at": at or time.time()} for t in checks.TOOLS}
    server.x("INSERT INTO scans(project_id,created,data) VALUES(?,?,?)", (pid, time.time(), json.dumps({"created": time.time(), "tools": tools, "findings": f, "scores": {a: 80 for a in areas}, "about": {"pages": [{"path": "/"}]}, "target": None})))


def test_an_api_shows_only_what_fits_and_everything_on_request(client, as_api):
    old_scan(as_api)
    c = care(client, as_api)
    assert c["fit"] == {"kind": "api", "all": False, "areas": ["security", "bugs", "speed"]}
    assert {f["area"] for f in c["scan"]["findings"]} == {"security"} and "seo" not in c["scan"]["scores"] and "pages" not in c["scan"]["about"]
    assert not {t["id"] for t in c["tools"] if t["fits"]} & server.PAGE_TESTS
    assert {i["area"] for i in server.open_issues(as_api)} == {"security"}
    c = client.post(f"/api/projects/{as_api}/care/alltests", {"on": True}).json()
    assert c["fit"]["all"] and len(c["fit"]["areas"]) == 7 and len(c["scan"]["findings"]) == 2
    client.post(f"/api/projects/{as_api}/care/alltests", {"on": False})
    assert "Only safety" in server.state_block(as_api)
    text, label, _ = server.check_message(as_api, {})
    assert "Check only these areas: security, speed, bugs" in text
    assert "Check only these areas: seo" in server.check_message(as_api, {"areas": ["seo"]})[0], "what is asked for by name is done"


def test_news_from_google_is_not_shown_for_an_api(client, as_api):
    server.x("DELETE FROM alerts")
    server.add_alert("", server.news.item("google:x", "seo", "medium", "Google Search: core update", "t"))
    server.add_alert(as_api, server.news.item("osv:x", "security", "high", "New security hole", "t"))
    assert [a["kind"] for a in care(client, as_api)["alerts"]] == ["security"]
    client.post(f"/api/projects/{as_api}/care/alltests", {"on": True})
    assert len(care(client, as_api)["alerts"]) == 2
    client.post(f"/api/projects/{as_api}/care/alltests", {"on": False})


def test_scores_are_only_compared_when_the_same_was_tested():
    a, b = {"osv": {"ok": True}, "pages": {"ok": True}, "code": {"ok": True}}, {"osv": {"ok": True}, "api": {"ok": True}, "code": {"ok": True}, "pages": {"ok": None}}
    assert server.ok_in(a, "security") == server.ok_in(b, "security") and server.ok_in(a, "speed") != server.ok_in(b, "speed")


def test_a_full_test_leaves_out_what_does_not_fit(client, as_api, monkeypatch):
    ran = {}

    class Fake:
        def __init__(self, inst, files, secret, step, cancel, tools, versions, keys, at, live):
            ran.update(tools=tools, kind=keys["kind"])

        def run(self):
            return {"created": time.time(), "tools": {t: {"ok": True, "found": 0} for t in ran["tools"]}, "findings": [], "scores": {"security": 100}, "about": {}, "target": None}

    monkeypatch.setattr(checks, "Job", Fake)
    server.scan_project(as_api)
    assert ran["kind"] == "api" and not set(ran["tools"]) & server.PAGE_TESTS and "osv" in ran["tools"]


def test_nothing_changed_means_no_second_test(client, pid):  # noqa: F811
    old_scan(pid, server.test_mark(pid))
    assert all(care(client, pid)["fresh"].values())
    f = server.CFG["work"] / pid / "app.js"
    was = f.read_bytes()
    f.write_bytes(was + b"\n// new")
    assert not any(care(client, pid)["fresh"].values()), "a file has changed"
    f.write_bytes(was)
    assert all(care(client, pid)["fresh"].values()), "it is as it was"
    client.post(f"/api/projects/{pid}/care/tool", {"tool": "osv", "on": False})
    assert not any(care(client, pid)["fresh"].values()), "other tools could find something else"
    client.post(f"/api/projects/{pid}/care/tool", {"tool": "osv", "on": True})
    old_scan(pid, server.test_mark(pid), time.time() - 90_000)
    assert not any(care(client, pid)["fresh"].values()), "after a day there may be news"


def test_the_check_after_a_change_is_only_offered_when_there_is_something_to_check(client, pid):  # noqa: F811
    assert care(client, pid)["test_fresh"] is False
    server.run_tests(pid, False)
    assert care(client, pid)["test_fresh"] is True and not server.latest_test(pid)["stale"]
    (server.CFG["work"] / pid / "added.js").write_text("let a = 1\n")
    assert care(client, pid)["test_fresh"] is False and server.latest_test(pid)["stale"]
