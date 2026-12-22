"""The live preview: what is detected, how the container is locked down, how fixes reach it, and what the AI may see. Docker is a stand-in."""
import http.server
import json
import sys
import threading
import time

import os
import pytest

import detect
import preview
import server

FAKE = '''import sys, json, os, tarfile
d = %r; a = sys.argv[1:]
rec = {"argv": a}
if a[0] == "cp": rec["files"] = {m.name: m.uid for m in tarfile.open(fileobj=sys.stdin.buffer, mode="r|")}
if "--env-file" in a: rec["env"] = open(a[a.index("--env-file") + 1]).read()
open(d + "/calls", "a").write(json.dumps(rec) + "\\n")
if a[0] == "inspect" and a[-1].endswith("-redis"): print("false"); sys.exit()
if a[0] == "inspect": print("false" if os.path.exists(d + "/dead") else "true")
if a[0] == "images": print("sha")
if a[0] == "port": print("127.0.0.1:" + open(d + "/port").read())
if a[0] == "logs": print("server started, key is sk-test-12345")
if a[:2] == ["run", "--rm"] and os.path.exists(d + "/noblock"): print("ip: not permitted"); sys.exit(1)
'''


@pytest.fixture()
def dock(env, monkeypatch):
    d = env / "dock"
    d.mkdir()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<h1>Shop</h1>" + self.path.encode())

        def log_message(self, *a):
            pass

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    (d / "port").write_text(str(web.server_port))
    (d / "fake.py").write_text(FAKE % str(d))
    monkeypatch.setenv("ACF_DOCKER", json.dumps([sys.executable, str(d / "fake.py")]))
    monkeypatch.setitem(preview._DOCKER_SEEN, "at", 0.0)
    yield d
    server.PREVIEWS.stop()
    web.shutdown()


def calls(d):
    return [json.loads(x) for x in (d / "calls").read_text().splitlines()]


def settle(client, url, *ends):
    for _ in range(150):
        s = client.get(url + "?logs=1").json()
        if s["phase"] in ends:
            return s
        time.sleep(0.1)
    pytest.fail(str(s))


@pytest.mark.parametrize("files,kind,has,folder", [
    ({"package.json": '{"scripts":{"dev":"vite"}}', "package-lock.json": "{}"}, "node", "npm run dev -- --host 0.0.0.0 --port 3000", "."),
    ({"package.json": '{"scripts":{"dev":"next dev"}}', "yarn.lock": ""}, "node", "yarn dev -H 0.0.0.0", "."),
    ({"frontend/package.json": '{"scripts":{"start":"node a.js"}}', "README.md": ""}, "node", "npm run start", "frontend"),
    ({"requirements.txt": "", "main.py": "from fastapi import FastAPI\napi = FastAPI()\n"}, "python", "uvicorn main:api", "."),
    ({"manage.py": ""}, "python", "runserver 0.0.0.0:3000", "."),
    ({"public/index.php": "", "composer.json": "{}"}, "php", "-t public", "."),
    ({"index.html": ""}, "static", "http.server 3000", "."),
])
def test_how_a_project_starts_is_read_from_its_files(tmp_path, files, kind, has, folder):
    for k, v in files.items():
        (tmp_path / k).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / k).write_text(v)
    r = preview.detect(tmp_path)
    assert r["kind"] == kind and has in r["command"] and r["dir"] == folder


def test_broken_or_unknown_projects_are_not_guessed(tmp_path):
    (tmp_path / "package.json").write_text("[1")
    assert preview.detect(tmp_path) is None


def test_the_container_is_locked_down_and_a_fix_reaches_it(client, project, dock):
    pid, url = project["id"], f"/api/projects/{project['id']}/preview"
    assert client.get(url).json()["plan"]["found"] is False
    assert client.post(url + "/start", {}).status_code == 400, "no command known"
    r = client.post(url + "/start", {"kind": "node", "command": "node app.js", "port": 8080, "env": "API_KEY=sk-test-12345\n# note"})
    assert r.status_code == 200, r.text
    s = settle(client, url, "running", "error")
    assert s["phase"] == "running" and s["url"].startswith("http://127.0.0.1:") and "sk-test" not in json.dumps(s) and "***" in s["logs"]
    c = calls(dock)
    run = next(x for x in c if x["argv"][:2] == ["run", "-d"])
    a = " ".join(run["argv"])
    for need in ("--cap-drop ALL", "--security-opt no-new-privileges", "--user 1000:1000", "--memory 2g", "--pids-limit 512", "-p 127.0.0.1::8080"):
        assert need in a
    assert "--privileged" not in a and "docker.sock" not in a and str(server.CFG["work"]) not in a, "nothing of this computer is shared"
    assert "sk-test" not in a and "API_KEY=sk-test-12345" in run["env"] and "PORT=8080" in run["env"]
    order = [x["argv"][0] + (x["argv"][1] if x["argv"][0] == "run" else "") for x in c]
    assert order.index("run-d") < order.index("run--rm") < order.index("cp") < order.index("exec"), "the network is closed before the project starts"
    block = next(x for x in c if x["argv"][:2] == ["run", "--rm"])["argv"][-1]
    assert "192.168.0.0/16" in block and "10.0.0.0/8" in block
    files = next(x for x in c if x["argv"][0] == "cp")["files"]
    assert files["app/app.js"] == 1000 and "app/.env" not in files and "app/deploy.key" not in files and not any(".git/" in f or "node_modules" in f for f in files)

    server.tool_propose_fix(pid, "app.js", "return a - b;", "return a + b;", "adds")
    fid = client.get(f"/api/projects/{pid}/fixes").json()["fixes"][0]["id"]
    before = len(calls(dock))
    assert client.post(f"/api/fixes/{fid}/approve", {}).status_code == 200
    sent = [x for x in calls(dock)[before:] if x["argv"][0] == "cp"]
    assert len(sent) == 1 and "app/app.js" in sent[0]["files"] and client.get(url).json()["rev"] == 1
    client.post(f"/api/fixes/{fid}/undo", {})
    assert client.get(url).json()["rev"] == 2

    seen = json.loads(server.tool_get_preview(pid, "/about"))
    assert seen["state"] == "running" and seen["page"]["status"] == 200 and "/about" in seen["page"]["body"] and "sk-test" not in json.dumps(seen)

    (dock / "dead").write_text("")
    server.PREVIEWS.s["seen"] = 0
    s = client.get(url).json()
    assert s["phase"] == "error" and "stopped running" in s["error"]


def test_it_does_not_start_when_the_network_cannot_be_closed(client, project, dock):
    (dock / "noblock").write_text("")
    url = f"/api/projects/{project['id']}/preview"
    client.post(url + "/start", {"kind": "node", "command": "node app.js"})
    assert settle(client, url, "running", "error")["phase"] == "error"
    c = [x["argv"] for x in calls(dock)]
    assert not any(x[0] == "exec" for x in c) and any(x[:2] == ["rm", "-f"] for x in c), "the project never ran"


def test_stop_and_bad_settings(client, project, dock):
    url = f"/api/projects/{project['id']}/preview"
    for bad in ({"kind": "bash", "command": "x"}, {"kind": "node", "command": ""}, {"kind": "node", "command": "x", "port": 80}, {"kind": "node", "command": "x", "dir": "../.."}, {"kind": "node", "command": "x", "env": "not a value"}):
        assert client.post(url + "/start", bad).status_code == 400, bad
    client.post(url + "/start", {"kind": "node", "command": "node app.js"})
    settle(client, url, "running")
    assert client.post(url + "/stop", {}).json()["phase"] == "stopped"
    assert any(x["argv"][:2] == ["rm", "-f"] for x in calls(dock))
    assert client.get("/api/projects/nope/preview").status_code == 404


def test_without_docker_the_page_is_told(client, project):
    preview._DOCKER_SEEN["at"] = 0.0
    assert client.get(f"/api/projects/{project['id']}/preview").json()["docker"] == "missing"


def made(tmp_path, files):
    for k, v in files.items():
        (tmp_path / k).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / k).write_text(v)
    return preview.detect(tmp_path)


def test_a_php_site_with_its_own_mysql_login_and_export(tmp_path):
    r = made(tmp_path, {"index.php": "<?php include 'db.php';", "db.php": "<?php $c = new mysqli('localhost', 'root', '', 'shop');", "sql/shop.sql": "CREATE TABLE a(id int);", "composer.json": '{"require":{"php":"^7.4"}}'})
    assert r["services"] == ["mysql"] and r["db"] == {"user": "root", "password": "", "name": "shop"} and r["dump"] == "sql/shop.sql"
    assert r["version"] == "7.4" and {"mysqli", "pdo_mysql"} <= set(r["extensions"])


def test_settings_are_filled_in_and_only_real_keys_are_asked_for(tmp_path):
    r = made(tmp_path, {"requirements.txt": "flask\npsycopg2\n", "app.py": "import os\nfrom flask import Flask\napp = Flask(__name__)\nos.environ['MAIL_TOKEN']",
                        ".env.example": "DATABASE_URL=postgresql+psycopg2://shop:pw@db/shopdb\nSECRET_KEY=\nSTRIPE_SECRET_KEY=\nPAGE_SIZE=20\nDB_HOST=db\n"})
    env, missing = detect.settings(r, "seed")
    assert env["DATABASE_URL"] == "postgresql+psycopg2://shop:pw@127.0.0.1:5432/shopdb" and env["DB_HOST"] == "127.0.0.1" and env["PAGE_SIZE"] == "20"
    assert len(env["SECRET_KEY"]) == 64 and missing == ["MAIL_TOKEN", "STRIPE_SECRET_KEY"] and "libpq-dev" in r["packages"]


@pytest.mark.parametrize("files,services", [
    ({"package.json": '{"scripts":{"dev":"next dev"},"dependencies":{"mongoose":"8","ioredis":"5"}}'}, ["mongo", "redis"]),
    ({"package.json": '{"scripts":{"dev":"x"},"dependencies":{"@prisma/client":"6"}}', "prisma/schema.prisma": 'datasource db {\n provider = "sqlite"\n}'}, []),
    ({"manage.py": "", "requirements.txt": "django", "site/settings.py": "ENGINE = 'django.db.backends.sqlite3'"}, []),
    ({"package.json": '{"scripts":{"dev":"x"},"dependencies":{"pg":"8","mysql2":"3"}}', "docker-compose.yml": "services:\n  d:\n    image: mysql:8\n    environment:\n      MYSQL_DATABASE: crm\n"}, ["mysql"]),
])
def test_databases_are_recognised(tmp_path, files, services):
    r = made(tmp_path, files)
    assert r["services"] == services
    if services == ["mysql"]:
        assert r["db"]["name"] == "crm"


@pytest.mark.parametrize("bad", [{"kind": "alpine"}, {"version": "3 AS x"}, {"packages": ["git\nRUN curl x"]}, {"packages": ["-oX=y"]}, {"extensions": ["gd; rm"]}, {"services": ["oracle"]}, {"db": {"name": "a b"}}, {"env": {"A B": "x"}}, {"env": {"A": "x\ny"}}, {"port": 80}, {"command": " "}])
def test_nothing_unsafe_reaches_a_docker_command(bad):
    good = {"kind": "node", "version": "22", "command": "npm start", "port": 3000}
    preview.check_plan(good)
    with pytest.raises(preview.PreviewError):
        preview.check_plan({**good, **bad})


def test_the_ai_can_set_it_up_only_when_the_person_asked(client, project, dock):
    pid = project["id"]
    with pytest.raises(server.ToolError):
        server.tool_set_run_setup(pid, "node", "node app.js")
    server._BUSY.add(pid)
    try:
        with pytest.raises(server.ToolError):
            server.tool_set_run_setup(pid, "node", "node app.js", folder="../..")
        with pytest.raises(server.ToolError):
            server.tool_set_run_setup(pid, "node", "node app.js", system_packages=["x y"])
        server.tool_set_run_setup(pid, "node", "npm i && node app.js", version="20", system_packages=["ffmpeg"], databases=["redis"], settings={"MODE": "demo"})
        s = settle(client, f"/api/projects/{pid}/preview", "running", "error")
        assert s["phase"] == "error", "the stand-in has no database that listens"
    finally:
        server._BUSY.discard(pid)
    assert s["plan"]["by"] == "ai" and s["plan"]["services"] == ["redis"] and "Redis" in s["needs"]
    c = calls(dock)
    side = next(x["argv"] for x in c if x["argv"][0] == "create")
    assert any(a.startswith("container:acf-preview-") for a in side) and "-p" not in side, "the database is only on the project's own network"
    assert "MODE=demo" in next(x for x in c if x["argv"][:2] == ["run", "-d"])["env"]


# ---------------------------------------------------------------- server code that is only read when the program starts
@pytest.mark.parametrize("command,kind,file,again", [
    ("npm ci --omit=dev && node server.js", "node", "server.js", True), ("npm run dev", "node", "server.js", False), ("npx vite preview", "node", "src/a.ts", True), ("npx nodemon a.js", "node", "a.js", False), ("node --watch a.js", "node", "a.js", False),
    ("python app.py", "python", "app/views.py", True), ("uvicorn a:app --reload", "python", "a.py", False), ("node server.js", "node", "public/site.js", False), ("node server.js", "node", "views/a.ejs", False), ("php -S 0.0.0.0:3000", "php", "a.json", False)])
def test_which_changes_need_the_program_to_start_again(command, kind, file, again):
    assert preview.Previews._loads_once({"kind": kind, "command": command, "hot": False}, file) is again


@pytest.mark.skipif(os.name == "nt", reason="runs a shell script")
def test_the_program_starts_again_when_asked_and_ends_the_container_when_it_ends(tmp_path):
    import subprocess

    (tmp_path / "app").mkdir()
    script = preview.WAIT.replace("/tmp/", f"{tmp_path}/")
    p = subprocess.Popen(["sh", "-c", script, "sh", str(tmp_path / "app"), "echo up >> ../log; [ -f stop ] && exit 7; sleep 60 & wait"], stderr=subprocess.DEVNULL)

    def ups(n):
        for _ in range(60):
            if (tmp_path / "log").exists() and (tmp_path / "log").read_text().count("up") == n:
                return True
            time.sleep(0.1)

    try:
        time.sleep(0.4)
        assert not (tmp_path / "log").exists(), "it waits until the files are there"
        (tmp_path / ".go").touch()
        assert ups(1)
        (tmp_path / ".again").touch()
        assert ups(2) and p.poll() is None
        (tmp_path / "app/stop").touch()
        (tmp_path / ".again").touch()
        assert p.wait(10) == 7
    finally:
        if p.poll() is None:
            p.kill()


# ---------------------------------------------------------------- a protected site can still be shown in the page's own frame
def test_the_relay_only_lifts_the_rule_against_frames():
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import httpx

    class Site(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.headers.get("upgrade"):
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.end_headers()
                self.wfile.write(b"live:" + self.rfile.read(4))
                self.close_connection = True
                return
            n = int(self.headers.get("content-length") or 0)
            body = (self.path + "|" + self.headers["host"] + "|").encode() + self.rfile.read(n) + b"x" * 300_000
            self.send_response(200)
            for k, v in (("X-Frame-Options", "DENY"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("X-Content-Type-Options", "nosniff"), ("Content-Length", str(len(body)))):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    r = preview.Relay(srv.server_port)
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{r.port}", trust_env=False) as c:
            for _ in range(3):
                a = c.post("/p?q=1", content=b"hello" * 50_000)
                assert a.status_code == 200 and a.text.startswith(f"/p?q=1|127.0.0.1:{r.port}|hello") and len(a.content) > 550_000
            assert "x-frame-options" not in a.headers and a.headers["content-security-policy"].strip() == "default-src 'self'" and a.headers["x-content-type-options"] == "nosniff" and a.headers.get_list("set-cookie") == ["a=1", "b=2"]
        with socket.create_connection(("127.0.0.1", r.port), timeout=5) as s:
            s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            time.sleep(0.2)
            s.sendall(b"ping")
            got = b""
            while part := s.recv(4096):
                got += part
            assert b" 101 " in got and b"Connection: Upgrade" in got and got.endswith(b"live:ping")
    finally:
        r.close()
        srv.shutdown()
