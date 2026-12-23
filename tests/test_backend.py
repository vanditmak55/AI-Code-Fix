"""Projects with a program on a server: what it needs is recognised, only approved commands run there, and a version that does not start is taken back."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import deploys
import onserver
import preview
import server
from conftest import git, new_project
from servers import FtpTestServer, SftpTestServer
from test_safe_deploy import Site, tree

find = preview.finder
pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-in server needs a Unix shell")


def lay(root: Path, files: dict) -> Path:
    for n, t in files.items():
        p = root / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t if isinstance(t, str) else json.dumps(t))
    return root


EXPRESS = {"package.json": {"scripts": {"start": "node server.js"}, "dependencies": {"express": "4"}}, "package-lock.json": "{}", "server.js": "require('express')().listen(3000)\n"}
VITE = {"package.json": {"scripts": {"build": "vite build", "dev": "vite"}, "devDependencies": {"vite": "5"}}, "index.html": "<div id=app>"}


def under(folder, files):
    return {f"{folder}/{n}": t for n, t in files.items()}


# ---------------------------------------------------------------- recognising
@pytest.mark.parametrize("files, name, install, build, db", [
    (EXPRESS, "Express", "npm ci --omit=dev", [], ""),
    ({"package.json": {"scripts": {"build": "nest build", "start": "node dist/main"}, "dependencies": {"@nestjs/core": "10"}}, "yarn.lock": ""}, "NestJS", "yarn install --frozen-lockfile", ["yarn build"], ""),
    ({"package.json": {"scripts": {"build": "tsc", "start": "node dist/index.js"}, "dependencies": {"koa": "2"}}}, "Koa", "npm install", ["npm run build"], ""),
    ({**EXPRESS, "prisma/schema.prisma": "x"}, "Express", "npm ci", ["npx prisma generate"], "npx prisma migrate deploy"),
    ({"package.json": {"scripts": {"build": "next build", "start": "next start"}, "dependencies": {"next": "15"}}}, "Next.js", "npm install", ["npm run build"], ""),
    ({"requirements.txt": "django", "manage.py": "", "shop/settings.py": "STATIC_ROOT = 'x'"}, "Django", "{py} -m pip install -r requirements.txt", ["{py} manage.py collectstatic --noinput"], "{py} manage.py migrate --noinput"),
    ({"requirements.txt": "fastapi", "main.py": "app = FastAPI()\n"}, "FastAPI", "{py} -m pip install -r requirements.txt", [], ""),
    ({"requirements.txt": "httpx\nstarlette>=0.4\n", "serve.py": "x"}, "Python", "{py} -m pip install -r requirements.txt", [], ""),
    ({"composer.json": {"require": {"laravel/framework": "11"}}, "artisan": "", "public/index.php": "<?php"}, "Laravel", "composer install --no-dev --optimize-autoloader --no-interaction", ["php artisan optimize:clear"], "php artisan migrate --force"),
    ({"go.mod": "module x", "main.go": "package main"}, "Go", "", [], ""),
])
def test_what_a_backend_needs_is_read_from_its_files(tmp_path, files, name, install, build, db):
    b = find.backend(lay(tmp_path, files))
    assert (b["name"], b["install"], b["build"], b["db"]) == (name, install, build, db)
    assert b["note"] if name == "Go" else not b["note"]


def test_a_plain_website_has_no_backend(tmp_path):
    for n, files in enumerate((VITE, {"index.html": "x", "requirements.txt": "mkdocs\npillow\n"}, {"index.html": "x"}, {"index.php": "<?php"}, {"package.json": {"scripts": {"build": "vue-cli-service build"}, "dependencies": {"@vue/cli-service": "5"}}})):
        assert find.backend(lay(tmp_path / str(n), files)) is None, files


def test_two_parts_are_told_apart(tmp_path):
    of = lambda n, files: find.sides(lay(tmp_path / n, files))  # noqa: E731
    assert of("a", {**under("client", VITE), **under("server", EXPRESS)}) == {"front": "client", "back": "server"}
    assert of("b", {**VITE, **under("api", {"requirements.txt": "flask", "app.py": "app = Flask(__name__)\n"})}) == {"front": ".", "back": "api"}
    assert of("c", {**EXPRESS, **under("frontend", VITE)}) == {"front": "frontend", "back": "."}
    assert of("d", EXPRESS) is None and of("e", VITE) is None
    assert of("f", {"index.html": "x", "api/index.php": "<?php"}) is None, "plain PHP beside a page is one website"
    assert of("g", {"requirements.txt": "flask", "app.py": "app = Flask(__name__)\n", "static/index.html": "x"}) is None


def test_the_program_of_a_folder_is_found():
    pm2 = ["[{" + '"name":"api","pid":10,"pm2_env":{"pm_cwd":"/srv/api","status":"online"}},{"name":"other","pid":11,"pm2_env":{"pm_cwd":"/srv/api2"}}]']
    assert onserver._pm2(pm2, "/srv/api") == {"kind": "pm2", "names": ["api"], "pids": [10]}
    assert onserver._pm2(pm2, "/srv") is None, "two of them below the folder: which one is a guess"
    assert onserver._pm2(["", "no json"], "/srv") is None
    units = "Id=ssh.service\nWorkingDirectory=\nExecStart={ path=/usr/sbin/sshd ; }\nMainPID=1\n\nId=shop.service\nWorkingDirectory=/srv/shop\nExecStart={ path=/srv/shop/venv/bin/gunicorn ; argv[]=/srv/shop/venv/bin/gunicorn shop.wsgi ; }\nMainPID=20".splitlines()
    u = onserver._units(units, "/srv/shop", False)
    assert u["names"] == ["shop.service"] and u["py"] == "/srv/shop/venv/bin/python"
    assert onserver._port({20}, ['LISTEN 0 1 127.0.0.1:8000 0.0.0.0:* users:(("gunicorn",pid=22,fd=5))', 'LISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'], ["22 21", "21 20", "1 0"]) == 8000


# ---------------------------------------------------------------- a server where commands run
PM2 = '''#!/bin/sh
cd "$HOME"
case "$1" in
jlist) echo ">>> a line of noise"; printf '[{"name":"shop api","pid":%s,"pm2_env":{"pm_cwd":"%s/app","status":"%s","restart_time":%s,"pm_err_log_path":"%s/err.log","SECRET":"never-show-this"}}]' "$$" "$(pwd -P)" "$(cat state)" "$(wc -l < restarts | tr -d ' ')" "$HOME";;
restart) echo "$2" >> restarts; if grep -q BROKEN app/server.js; then echo errored > state; echo 'SyntaxError: BROKEN' >> err.log; else echo online > state; fi; cp app/server.js running; echo "restarted $2";;
esac
'''


@pytest.fixture()
def host(client, repo, env, monkeypatch):
    root = env / "home"
    lay(root, {"state": "online\n", "restarts": "", "bin/pm2": PM2, "bin/npm": '#!/bin/sh\npwd -P >> "$HOME/npm.log"; echo "npm $*" >> "$HOME/npm.log"; mkdir -p node_modules; [ ! -f npm-fails ]\n', "bin/curl": '#!/bin/sh\ncat "$HOME/answer" 2>/dev/null || printf "acf-code:200"\n', ".pm2/x": ""})
    for f in ("pm2", "npm", "curl"):
        (root / "bin" / f).chmod(0o755)
    subprocess.run([sys.executable, "-c", "import socket; socket.socket(socket.AF_UNIX).bind('rpc.sock')"], cwd=root / ".pm2", check=True)
    (root / "app").mkdir()
    for f in ("app.js", "logo.png", "windows.txt", "src/util.js", "src/page.html", "node_modules/left-pad/index.js"):
        (repo / f).unlink()
    lay(repo, {**EXPRESS, "migrate.sql": "x"})
    git(repo, "add", "-A"), git(repo, "commit", "-q", "-m", "api")
    monkeypatch.setattr(onserver.well, "__defaults__", (lambda s: None,))
    srv = SftpTestServer(root, shell=True)
    p = new_project(client, repo, deploy={"protocol": "sftp", "remote_dir": "app", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"})
    s = Site(client, p["id"], root, srv)
    s.app = server.project_dir(s.pid)
    yield s
    srv.close()


def on(plan):
    return [s["id"] for s in plan["after"]["steps"] if s["on"]]


def first(host):
    s = host.do("prepare")
    host.do("go", run=on(s["plan"]))
    assert host.last()["ok"], host.last()


def test_approved_commands_finish_the_deploy(host):
    s = host.do("prepare")
    a = s["plan"]["after"]
    assert a["can"] and a["name"] == "Express" and a["program"] == {"kind": "pm2", "names": ["shop api"]}
    assert [(x["cmd"], x["on"]) for x in a["steps"]] == [("npm ci --omit=dev", True), ("pm2 restart 'shop api'", True)]
    assert (host.root / "restarts").read_text() == "" and not (host.root / "npm.log").exists(), "looking runs nothing"
    assert "never-show-this" not in json.dumps(s)
    host.do("go", run=on(s["plan"]))
    L = host.last()
    assert L["ok"] and [r["ok"] for r in L["ran"]] == [True, True] and L["health"]["ok"] and L["todo"] == []
    assert (host.root / "running").read_text() == (host.app / "server.js").read_text()
    assert (host.root / "npm.log").read_text().split("\n")[0].endswith("/home/app")
    # the packages are the same next time
    (host.app / "server.js").write_text("// two\n")
    assert [x["on"] for x in host.do("prepare")["plan"]["after"]["steps"]] == [False, True]


def test_nothing_runs_that_was_not_ticked(host):
    host.do("prepare")
    host.do("go")
    L = host.last()
    assert L["ok"] and L["ran"] == [] and (host.root / "restarts").read_text() == ""
    assert [t["cmd"] for t in L["todo"]] == ["npm ci --omit=dev", "pm2 restart 'shop api'"], "and the person is told"
    host.do("prepare")
    host.do("go", run=["s9", "rm -rf /"])
    assert host.last()["ran"] == []


def test_a_version_that_does_not_start_is_taken_back(host):
    first(host)
    good = (host.root / "running").read_text()
    (host.app / "server.js").write_text("BROKEN\n")
    s = host.do("prepare")
    s = host.do("go", run=on(s["plan"]))
    L = host.last()
    assert not L["ok"] and L["state"] == "restored" and "did not stay up" in L["errors"][0] and "is running again" in L["errors"][1]
    assert L["ran"][-1] == {"kind": "log", "cmd": "", "what": "What the program wrote", "ok": False, "out": "SyntaxError: BROKEN"}
    assert (host.root / "app/server.js").read_text() == good == (host.root / "running").read_text() and (host.root / "state").read_text() == "online\n"
    assert s["history"][0]["state"] == "restored" and s["undo"] == s["history"][1]["id"]


def test_a_program_that_stops_answering_is_taken_back(host):
    first(host)
    host.client.post(host.url + "/after", {"do": "", "restart": "pm2 restart 'shop api' && grep -q two app/server.js server.js 2>/dev/null; cp server.js ../running; if grep -q two server.js; then printf acf-code:502 > ../answer; else rm -f ../answer; fi", "check": "http://127.0.0.1:3000/"})
    good = (host.root / "running").read_text()
    (host.app / "server.js").write_text("// two\n")
    s = host.do("prepare")
    host.do("go", run=on(s["plan"]))
    assert host.last()["state"] == "restored" and "error 502" in host.last()["errors"][0]
    assert (host.root / "running").read_text() == good


def test_a_command_that_fails_stops_the_rest(host):
    first(host)
    before = tree(host.root / "app")
    lay(host.app, {"npm-fails": "", "package-lock.json": "{ }\n"})
    n = (host.root / "restarts").read_text()
    s = host.do("prepare")
    host.do("go", run=on(s["plan"]))
    L = host.last()
    assert L["state"] == "restored" and "npm ci --omit=dev" in L["errors"][0] and "were put back" in L["errors"][1] or "put back" in L["errors"][1]
    assert tree(host.root / "app") == before and (host.root / "restarts").read_text() == n, "the running program was left alone"


def test_the_database_is_only_touched_when_ticked(host):
    lay(host.app, {"knexfile.js": "", "package.json": {**EXPRESS["package.json"], "devDependencies": {"knex": "3"}}, "migrations/002.js": "x"})
    lay(host.root, {"bin/npx": '#!/bin/sh\necho "$*" >> "$HOME/db.log"\n'})
    (host.root / "bin/npx").chmod(0o755)
    s = host.do("prepare")
    db = next(x for x in s["plan"]["after"]["steps"] if x["kind"] == "db")
    assert not db["on"] and s["plan"]["after"]["changes"] == ["migrations/002.js"]
    s = host.do("go", run=on(s["plan"]))
    assert not (host.root / "db.log").exists() and [t["cmd"] for t in host.last()["todo"]] == ["npx knex migrate:latest"]
    (host.app / "server.js").write_text("BROKEN\n")
    s = host.do("prepare")
    host.do("go", run=[x["id"] for x in s["plan"]["after"]["steps"]])
    assert (host.root / "db.log").read_text() == "knex migrate:latest\n", "once: going back does not repeat it"
    assert host.last()["state"] == "restored" and "database was already changed" in host.last()["errors"][-1]


def test_undo_restarts_the_earlier_version(host):
    first(host)
    good = (host.root / "running").read_text()
    (host.app / "server.js").write_text("// two\n")
    s = host.do("prepare")
    s = host.do("go", run=on(s["plan"]))
    assert (host.root / "running").read_text() == "// two\n" and s["history"][0]["again"] == ["pm2 restart 'shop api'"]
    s = host.do("undo")
    assert s["phase"] == "idle" and (host.root / "running").read_text() == good and host.last()["state"] == "undone"


def test_undo_says_when_the_server_needs_the_person(host):
    first(host)
    (host.app / "server.js").write_text("// two\n")
    s = host.do("prepare")
    host.do("go", run=on(s["plan"]))
    (host.root / "bin/pm2").write_text("#!/bin/sh\necho no such app; exit 1\n")
    s = host.do("undo")
    assert s["phase"] == "failed" and s["over"] and "earlier files are back" in s["error"] and "two" not in (host.root / "app/server.js").read_text()


def test_commands_alone_can_be_run_again(host):
    first(host)
    s = host.do("prepare")
    assert s["plan"]["count"]["changed"] == 0
    s = host.do("go", run=[x["id"] for x in s["plan"]["after"]["steps"] if x["kind"] == "restart"])
    assert host.last()["ok"] and len(host.last()["ran"]) == 1 and len(s["history"]) == 1


def test_a_login_for_files_only_leaves_the_steps_to_the_person(host):
    host.srv.shell = False
    a = host.do("prepare")["plan"]["after"]
    assert not a["can"] and "only transfer files" in a["why"] and a["steps"]
    host.do("go", run=["s0"])
    assert host.last()["ok"] and host.last()["ran"] == [] and {t["what"].split()[0] for t in host.last()["todo"]} == {"Installs", "Restart"}


def test_own_commands_and_their_limits(host):
    u = host.url + "/after"
    for b in ({"do": "x" * 2001}, {"check": "localhost:3000"}, {"check": "http://x/'; rm"}, {"do": "a\n" * 13}):
        assert host.client.post(u, b).status_code == 409, b
    host.client.post(u, {"do": "echo one\necho pw-123 >&2", "restart": "pm2 restart 'shop api'"})
    s = host.do("prepare")
    assert [x["cmd"] for x in s["plan"]["after"]["steps"]] == ["echo one", "echo pw-123 >&2", "pm2 restart 'shop api'"]
    host.client.post(u, {"do": "echo other"})
    assert host.client.get(host.url).json()["phase"] == "idle", "other commands have to be seen first"
    s = host.do("prepare")
    host.client.post(u, {"do": "echo pw-123"})
    s = host.do("prepare")
    host.do("go", run=["s0"])
    assert host.last()["ran"][0]["out"] == "***", "the server's password is never shown"


def test_a_command_that_hangs_is_stopped(host):
    with server.make_remote(host.pid) as up:
        code, _ = up.run("sleep 40; echo done", 1.5)
        assert code is None
        assert up.run("echo a; echo b >&2; exit 3") == (3, "a\nb\n")
        assert up.run("sleep 30 & echo started")[1] == "started\n", "something left running in the background does not hold it up"


# ---------------------------------------------------------------- website and backend apart
@pytest.fixture()
def pair(client, repo, env):
    for f in ("app.js", "logo.png", "windows.txt", "src/util.js", "src/page.html", "node_modules/left-pad/index.js"):
        (repo / f).unlink()
    lay(repo, {"index.html": "<h1>Shop</h1>", **under("server", EXPRESS)})
    git(repo, "add", "-A"), git(repo, "commit", "-q", "-m", "both")
    p = new_project(client, repo, deploy={"protocol": "local", "remote_dir": str(env / "web")})
    return Site(client, p["id"], env, None), p


def test_each_part_goes_to_its_own_place(client, pair, env):
    site, p = pair
    assert p["status"] in ("cloning", "ready")
    b = next(x for x in client.get("/api/state").json()["projects"] if x["id"] == site.pid)["back"]
    assert b["dir"] == "server" and b["front"] == "." and b["name"] == "Express" and not b["off"]
    site.do("prepare"), site.do("go")
    assert not (env / "web/server").exists() and (env / "web/index.html").exists(), "the backend's code does not go to the website"
    # the backend has no place yet, and must not get the website's
    assert client.post(f"{site.url}", {}).status_code == 200
    r = client.post(site.url + "/prepare", {"part": "back"})
    for _ in range(100):
        s = client.get(site.url + "?part=back").json()
        if s["phase"] != "preparing":
            break
    assert s["phase"] == "failed" and "Say where" in s["error"], r.text
    t = f"/api/projects/{site.pid}/target"
    assert client.post(t, {"part": "back", "protocol": "local", "remote_dir": str(env / "web")}).status_code == 400
    assert client.post(t, {"part": "back", "protocol": "local", "remote_dir": str(env / "web/api")}).status_code == 200
    server.deploy_prepare(site.pid, server.deploy_job(site.pid, "preparing", "back"), "back")
    s = client.get(site.url + "?part=back").json()
    assert sorted(s["plan"]["new"]) == ["package-lock.json", "package.json", "server.js"] and s["plan"]["after"]["public"] == "inside"
    server.deploy_send(site.pid, server.deploy_job(site.pid, "sending", "back"), False, False, "back")
    assert sorted(tree(env / "web/api")) == ["package-lock.json", "package.json", "server.js"]
    last = next(x for x in client.get("/api/state").json()["projects"] if x["id"] == site.pid)["back"]["last_deploy"]
    assert last["ok"] and [x["what"].split()[0] for x in last["todo"]] == ["Installs", "Restart"]
    # undoing one leaves the other
    server.deploy_undo(site.pid, server.deploy_job(site.pid, "undoing", "back"), False, "back")
    assert not tree(env / "web/api") and (env / "web/index.html").exists()
    # and it can be left out: then the project is one part again
    assert client.post(site.url + "/back", {"off": True}).status_code == 200
    assert "server/server.js" in site.do("prepare")["plan"]["new"]
    client.request("DELETE", f"/api/projects/{site.pid}")
    assert not server.q("SELECT key FROM settings WHERE key LIKE ?", (f"%{site.pid}%",))


def test_the_same_server_needs_its_login_once_and_another_never_gets_it(client, pair, env):
    site, _ = pair
    t, v = f"/api/projects/{site.pid}/target", server.VAULT
    one = {"protocol": "sftp", "host": "a.example", "port": 22, "user": "u", "remote_dir": "/web"}
    client.post(t, {**one, "password": "pw-a"})
    r = client.post(t, {**one, "part": "back", "remote_dir": "/srv/api"}).json()
    assert v.get(site.pid, "back_password") == "pw-a" and not r["back"]["needs_deploy_secret"] and "pw-a" not in json.dumps(r)
    r = client.post(t, {**one, "part": "back", "host": "b.example", "remote_dir": "/srv/api"}).json()
    assert v.get(site.pid, "back_password") is None and r["back"]["needs_deploy_secret"] and v.get(site.pid, "deploy_password") == "pw-a"
    client.post(f"/api/projects/{site.pid}/secrets", {"part": "back", "deploy_password": "pw-b"})
    assert v.get(site.pid, "back_password") == "pw-b" and v.get(site.pid, "deploy_password") == "pw-a"


def test_a_project_without_a_second_part_refuses_it(client, project):
    assert client.get(f"/api/projects/{project['id']}/deploy?part=back").status_code == 404
    assert client.post(f"/api/projects/{project['id']}/target", {"part": "back", "protocol": "local", "remote_dir": "/x"}).status_code == 404


def test_code_that_visitors_can_download_is_reported(client, pair, env, monkeypatch):
    site, _ = pair
    server.set_setting(f"site.{site.pid}", "https://shop.example")
    monkeypatch.setattr(server, "open_live", lambda url: (200, (env / "web" / url.removeprefix("https://shop.example/")).read_text()) if (env / "web" / url.removeprefix("https://shop.example/")).is_file() else (404, ""))
    client.post(f"/api/projects/{site.pid}/target", {"part": "back", "protocol": "local", "remote_dir": str(env / "web/api")})
    assert client.post(site.url + "?part=back").json()["exposed"] == "https://shop.example/api/package.json"
    client.post(f"/api/projects/{site.pid}/target", {"part": "back", "protocol": "local", "remote_dir": str(env / "srv")})
    assert client.post(site.url + "?part=back").json()["exposed"] == ""


@pytest.mark.parametrize("folder, open_", [("/home/u/public_html/api", True), ("/var/www/html", True), ("/srv/www", True), ("/var/www/shop-api", False), ("/srv/api", False), ("/home/u/api", False)])
def test_folders_that_look_public(folder, open_):
    assert bool(onserver.PUBLIC_DIR.search(folder)) is open_


def test_a_python_program_uses_its_own_python(tmp_path):
    b = find.backend(lay(tmp_path, {"requirements.txt": "django", "manage.py": ""}))
    f = {"dirs": set(), "py": "venv/bin/python", "program": None}
    assert [(s["cmd"], s["on"]) for s in onserver.steps(b, f, None, {"requirements.txt"})] == [("venv/bin/python -m pip install -r requirements.txt", True), ("venv/bin/python manage.py migrate --noinput", False)]
    assert onserver.steps(b, {**f, "py": ""}, None, {"requirements.txt"})[0]["on"] is False, "nothing is installed for the whole server unasked"
