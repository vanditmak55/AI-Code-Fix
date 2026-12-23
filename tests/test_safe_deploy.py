"""A deploy says first what it would change, keeps a copy, never leaves a half-changed site, and can be undone."""
import json
import os
import threading
import time
from pathlib import Path

import paramiko
import pytest

import deploys
import preview
import server
from conftest import git, new_project
from servers import FtpTestServer, SftpTestServer


def tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.fixture(params=["local", "sftp", "sftp-old", "ftp", "ftp-old"])
def live(request, client, repo, env):
    """A project and its live site, on every kind of server."""
    root = env / "live"
    root.mkdir()
    kind = request.param
    srv = None
    if kind == "local":
        dep = {"protocol": "local", "remote_dir": str(root)}
    elif kind.startswith("sftp"):
        srv = SftpTestServer(root)
        srv.quirks["old"] = kind == "sftp-old"
        dep = {"protocol": "sftp", "remote_dir": "/", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"}
    else:  # vsftpd and others have no MLSD
        srv = FtpTestServer(root, without=("MLSD", "MLST") if kind == "ftp-old" else ())
        dep = {"protocol": "ftp", "remote_dir": "/", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"}
    p = new_project(client, repo, deploy=dep)
    yield Site(client, p["id"], root, srv)
    if srv:
        srv.close()


class Site:
    def __init__(self, client, pid, root, srv):
        self.client, self.pid, self.root, self.srv = client, pid, root, srv
        self.url = f"/api/projects/{pid}/deploy"

    def wait(self):
        for _ in range(400):
            s = self.client.get(self.url).json()
            if s["phase"] not in ("preparing", "sending", "running", "checking", "undoing"):
                return s
            time.sleep(0.05)
        raise AssertionError(s)

    def do(self, act, **b):
        r = self.client.post(f"{self.url}/{act}", b)
        assert r.status_code == 200, r.text
        return self.wait()

    def last(self):
        return next(p for p in self.client.get("/api/state").json()["projects"] if p["id"] == self.pid)["last_deploy"]

    def fix(self, file="app.js", old="  return a - b;\n", new="  return a + b;\n"):
        fid = json.loads(server.tool_propose_fix(self.pid, file, old, new, "bug"))["id"]
        assert self.client.post(f"/api/fixes/{fid}/approve").status_code == 200


def put_original(site):
    """The live site already runs the project, as it was before any fix, plus things of its own."""
    for full, rel in server.walk_files(server.project_dir(site.pid), skip={".git"}):
        if not server.NOT_UP.search(rel):
            t = site.root / rel
            t.parent.mkdir(parents=True, exist_ok=True)
            t.write_bytes(full.read_bytes())
    (site.root / "uploads").mkdir()
    (site.root / "uploads/customer.jpg").write_bytes(b"\xff\xd8 theirs")
    (site.root / ".env").write_text("LIVE_PASSWORD=x\n")


def test_only_what_changed_goes_up_and_undo_puts_it_back(live):
    put_original(live)
    before = tree(live.root)
    live.fix()
    s = live.do("prepare")
    assert s["phase"] == "ready", s
    assert s["plan"]["changed"] == ["app.js"] and s["plan"]["new"] == [] and s["plan"]["edited"] == [] and s["plan"]["same"] == 6
    assert set(s["plan"]["left"]) == {".env", "deploy.key"}
    assert tree(live.root) == before, "looking changes nothing"
    s = live.do("go")
    assert s["phase"] == "idle" and live.last()["ok"] and live.last()["uploaded"] == 1, live.last()
    now = tree(live.root)
    assert b"return a + b;" in now["app.js"] and {k: v for k, v in now.items() if k != "app.js"} == {k: v for k, v in before.items() if k != "app.js"}
    assert s["undo"] == s["history"][0]["id"] and s["history"][0]["changed"] == 1
    # nothing left to do
    assert live.do("prepare")["plan"]["count"] == {"new": 0, "changed": 0, "edited": 0, "gone": 0}
    s = live.do("undo")
    assert tree(live.root) == before and s["history"][0]["state"] == "undone" and s["undo"] is None and live.last()["state"] == "undone"
    assert live.do("prepare")["plan"]["changed"] == ["app.js"], "it can go up again"


def test_a_first_deploy_to_an_empty_place_and_back(live):
    s = live.do("prepare")
    assert s["plan"]["count"] == {"new": 7, "changed": 0, "edited": 0, "gone": 0} and s["plan"]["first"]
    live.do("go")
    assert set(tree(live.root)) == {"app.js", "src/util.js", "src/page.html", "windows.txt", "logo.png", "README.md", "node_modules/left-pad/index.js"}
    live.do("undo")
    assert tree(live.root) == {}


def test_what_somebody_changed_on_the_server_is_never_replaced_unasked(live):
    put_original(live)
    page = live.root / "src/page.html"
    page.write_text("<h1>Hello, closed on Monday</h1>\n")
    live.fix()
    live.fix("src/page.html", "<h1>Hello</h1>", "<h1>Hi</h1>")
    s = live.do("prepare")
    assert s["plan"]["changed"] == ["app.js"] and [e["file"] for e in s["plan"]["edited"]] == ["src/page.html"]
    assert "-<h1>Hello, closed on Monday</h1>" in s["plan"]["edited"][0]["diff"] and "+<h1>Hi</h1>" in s["plan"]["edited"][0]["diff"]
    live.do("go")
    assert "closed on Monday" in page.read_text() and "a + b" in (live.root / "app.js").read_text()
    assert "src/page.html" in " ".join(live.last()["warnings"])
    # asked for, it is replaced, and the undo brings their version back, still marked as theirs
    assert [e["file"] for e in live.do("prepare")["plan"]["edited"]] == ["src/page.html"]
    live.do("go", replace=True)
    assert page.read_text() == "<h1>Hi</h1>\n"
    live.do("undo")
    assert "closed on Monday" in page.read_text()
    assert [e["file"] for e in live.do("prepare")["plan"]["edited"]] == ["src/page.html"]


def test_an_edit_after_a_deploy_is_noticed_by_the_next_one_and_by_undo(live):
    put_original(live)
    live.fix()
    live.do("prepare"), live.do("go")
    (live.root / "app.js").write_text("// quick repair on the server\n")
    assert [e["file"] for e in live.do("prepare")["plan"]["edited"]] == ["app.js"]
    s = live.do("undo")
    assert s["phase"] == "asking" and s["ask"] == ["app.js"] and "quick repair" in (live.root / "app.js").read_text()
    live.do("undo", force=True)
    assert "return a - b" in (live.root / "app.js").read_text()
    rec = server.shelf(live.pid).all()[0]
    assert b"quick repair" in server.shelf(live.pid).kept(rec["id"], rec["later"]["app.js"]), "their version is still kept"


def test_a_change_between_looking_and_uploading_stops_it(live):
    put_original(live)
    live.fix()
    live.do("prepare")
    (live.root / "app.js").write_text("// just now\n")
    live.do("go")
    assert not live.last()["ok"] and live.last()["state"] == "untouched" and "in the meantime" in live.last()["errors"][0]
    assert (live.root / "app.js").read_text() == "// just now\n"


def test_files_the_project_no_longer_has_go_only_when_asked(live):
    live.do("prepare"), live.do("go")
    (live.root / "theirs.txt").write_text("not ours")
    (server.project_dir(live.pid) / "src/util.js").unlink()
    s = live.do("prepare")
    assert s["plan"]["gone"] == ["src/util.js"] and s["plan"]["count"]["changed"] == 0
    live.do("go")
    assert (live.root / "src/util.js").exists()
    live.do("prepare"), live.do("go", clean=True)
    assert not (live.root / "src/util.js").exists() and (live.root / "theirs.txt").exists()
    live.do("undo")
    assert (live.root / "src/util.js").exists()


def test_line_ends_alone_are_no_change(live):
    put_original(live)
    (live.root / "app.js").write_bytes((live.root / "app.js").read_bytes().replace(b"\n", b"\r\n"))
    assert live.do("prepare")["plan"]["count"] == {"new": 0, "changed": 0, "edited": 0, "gone": 0}


def test_a_new_fix_or_target_makes_the_comparison_void(live):
    put_original(live)
    live.do("prepare")
    live.fix()
    assert live.client.get(live.url).json()["phase"] == "idle"
    r = live.client.post(live.url + "/go", {})
    assert r.status_code == 409 and "Compare" in r.json()["error"]


# ---------------------------------------------------------------- when things go wrong
@pytest.fixture()
def ssh(client, repo, env):
    root = env / "live"
    root.mkdir()
    srv = SftpTestServer(root)
    p = new_project(client, repo, deploy={"protocol": "sftp", "remote_dir": "/", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"})
    s = Site(client, p["id"], root, srv)
    put_original(s)
    s.fix()
    s.fix("src/page.html", "<h1>Hello</h1>", "<h1>Hi</h1>")
    s.fix("README.md", "# Buggy", "# Better")
    yield s
    srv.close()


def no_leftovers(site):
    return not [f for f in tree(site.root) if deploys.TMP in f]


def test_a_failed_upload_changes_nothing(ssh):
    before = tree(ssh.root)
    ssh.srv.quirks["fail"] = lambda op, path: paramiko.SFTP_FAILURE if op == "write" and "page.html" in path else None
    ssh.do("prepare"), ssh.do("go")
    assert ssh.last()["state"] == "untouched" and not ssh.last()["ok"]
    assert tree(ssh.root) == before
    assert ssh.client.get(ssh.url).json()["history"] == []


def test_a_failure_halfway_puts_everything_back(ssh):
    before, left = tree(ssh.root), [1]

    def fail(op, path):  # the second file cannot be put in place, once
        if op == "rename" and path.endswith("page.html") and left:
            left.pop()
            return paramiko.SFTP_FAILURE

    ssh.srv.quirks.update(fail=lambda op, path: fail(op, path))
    real = deploys.Sftp.rename
    deploys.Sftp.rename = lambda self, a, b: self.sftp.posix_rename(self._at(a), self._at(b))
    try:
        ssh.do("prepare"), ssh.do("go")
    finally:
        deploys.Sftp.rename = real
    assert not left and ssh.last()["state"] == "restored" and "put back" in ssh.last()["errors"][0]
    assert tree(ssh.root) == before


def test_a_lost_connection_halfway_is_kept_and_can_be_undone_later(ssh, monkeypatch):
    before = tree(ssh.root)
    monkeypatch.setattr(deploys.time, "sleep", lambda s: None)
    real, n = deploys.Sftp.rename, []

    def rename(self, a, b):
        n.append(b)
        if len(n) >= 2:
            raise EOFError("the line is gone")
        real(self, a, b)

    monkeypatch.setattr(deploys.Sftp, "rename", rename)
    ssh.do("prepare")
    s = ssh.do("go")
    assert ssh.last()["state"] == "partial" and s["history"][0]["state"] == "partial" and s["undo"]
    assert tree(ssh.root) != before
    monkeypatch.setattr(deploys.Sftp, "rename", real)
    s = ssh.do("undo")
    assert s["phase"] == "idle" and tree(ssh.root) == before and no_leftovers(ssh)


def test_closing_the_app_in_the_middle_leaves_a_deploy_that_can_be_undone(ssh, monkeypatch):
    before = tree(ssh.root)
    real, n = deploys.Sftp.rename, []

    class Gone(BaseException):
        pass

    def rename(self, a, b):
        n.append(b)
        if len(n) == 2:
            raise Gone
        real(self, a, b)

    ssh.do("prepare")
    monkeypatch.setattr(deploys.Sftp, "rename", rename)
    monkeypatch.setattr(deploys, "sweep", lambda up, names: None)
    with pytest.raises(Gone):
        server.deploy_send(ssh.pid, server.deploy_job(ssh.pid, "sending"), False, False)
    monkeypatch.undo()
    assert not no_leftovers(ssh)
    s = ssh.client.get(ssh.url).json()
    assert s["history"][0]["state"] == "partial" and s["undo"]
    ssh.do("undo")
    assert tree(ssh.root) == before


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs file rights")
def test_a_folder_that_takes_no_new_files_and_the_rights_of_a_file(ssh):
    (ssh.root / "app.js").chmod(0o755)
    (ssh.root / "src").chmod(0o555)
    try:
        ssh.do("prepare"), ssh.do("go")
        assert ssh.last()["ok"], ssh.last()
        assert (ssh.root / "src/page.html").read_text() == "<h1>Hi</h1>\n"
        assert (ssh.root / "app.js").stat().st_mode & 0o777 == 0o755
    finally:
        (ssh.root / "src").chmod(0o755)


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_a_linked_file_stays_a_link(ssh, env):
    real = env / "live" / "shared-readme"
    (ssh.root / "README.md").rename(real)
    (ssh.root / "README.md").symlink_to("shared-readme")
    ssh.do("prepare"), ssh.do("go")
    assert ssh.last()["ok"] and (ssh.root / "README.md").is_symlink() and real.read_text() == "# Better\n"


def test_a_full_disk_on_an_ftp_server_changes_nothing(client, repo, env):
    from pyftpdlib.filesystems import AbstractedFS
    root = env / "live"
    root.mkdir()

    full = []

    class File:
        def __init__(self, f):
            self.f, self.name, self.closed = f, f.name, False

        def write(self, data):
            if full:
                self.f.write(data[:3])
                raise OSError(28, "No space left on device")
            return self.f.write(data)

        def __getattr__(self, n):
            return getattr(self.f, n)

    class Small(AbstractedFS):
        def open(self, filename, mode):
            f = open(filename, mode)
            return File(f) if "w" in mode else f

    srv = FtpTestServer(root, abstracted_fs=Small)
    try:
        p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"})
        site = Site(client, p["id"], root, srv)
        put_original(site)
        site.fix()
        before = tree(root)
        site.do("prepare")
        full.append(1)
        site.do("go")
        assert not site.last()["ok"] and site.last()["state"] == "untouched", site.last()
        assert {k: v for k, v in tree(root).items() if deploys.TMP not in k} == before
    finally:
        srv.close()


def test_hidden_files_a_server_does_not_list_are_still_backed_up(client, repo, env):
    from pyftpdlib.filesystems import AbstractedFS

    class Shy(AbstractedFS):
        def listdir(self, path):
            return [n for n in super().listdir(path) if not n.startswith(".")]

    (repo / ".htaccess").write_text("Options -Indexes\n")
    git(repo, "add", "-A"), git(repo, "commit", "-q", "-m", "x")
    for without in ((), ("MLSD", "MLST")):
        root = env / f"live{len(without)}"
        root.mkdir()
        srv = FtpTestServer(root, without=without, abstracted_fs=Shy)
        try:
            p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/", "host": "127.0.0.1", "port": srv.port, "user": "deploy", "password": "pw-123"})
            site = Site(client, p["id"], root, srv)
            (root / ".htaccess").write_text("RewriteEngine On\n")
            assert [e["file"] for e in site.do("prepare")["plan"]["edited"]] == [".htaccess"]
            site.do("go", replace=True)
            assert (root / ".htaccess").read_text() == "Options -Indexes\n"
            site.do("undo")
            assert (root / ".htaccess").read_text() == "RewriteEngine On\n"
        finally:
            srv.close()


def test_stopping(ssh, monkeypatch):
    before, on = tree(ssh.root), threading.Event()
    real = deploys.Sftp.write

    def slow(self, rel, data):
        on.set()
        time.sleep(0.4)
        real(self, rel, data)

    monkeypatch.setattr(deploys.Sftp, "write", slow)
    ssh.do("prepare")
    ssh.client.post(ssh.url + "/go", {})
    assert on.wait(5)
    assert "still running" in ssh.client.post(f"/api/projects/{ssh.pid}/branches", {"branch": "x"}).text, "nothing else moves the files meanwhile"
    assert ssh.client.request("DELETE", f"/api/projects/{ssh.pid}").status_code == 409
    ssh.do("stop")
    assert ssh.last()["state"] == "untouched" and tree(ssh.root) == before


def test_old_backups_go_and_none_of_it_is_left_with_the_project(ssh, monkeypatch):
    monkeypatch.setattr(deploys, "KEEP", 2)
    f = server.project_dir(ssh.pid) / "README.md"
    for i in range(4):
        f.write_text(f"# {i}\n")
        ssh.do("prepare"), ssh.do("go")
    s = ssh.client.get(ssh.url).json()
    assert len(s["history"]) == 2
    ssh.do("undo"), ssh.do("undo")
    assert (ssh.root / "README.md").read_text() == "# 1\n"
    assert ssh.client.post(ssh.url + "/undo", {}).status_code == 200 and "nothing to undo" in ssh.wait()["error"]
    ssh.client.request("DELETE", f"/api/projects/{ssh.pid}")
    assert not (server.CFG["data"] / "backups" / ssh.pid).exists()


def test_another_target_cannot_be_undone_by_mistake(ssh, env):
    ssh.do("prepare"), ssh.do("go")
    ssh.client.post(f"/api/projects/{ssh.pid}/target", {"protocol": "local", "remote_dir": str(env / "elsewhere")})
    assert ssh.client.get(ssh.url).json()["undo"] == "elsewhere"
    ssh.client.post(ssh.url + "/undo", {})
    assert "Set the deploy details back" in ssh.wait()["error"]


# ---------------------------------------------------------------- the live pages afterwards
def test_a_page_that_broke_is_reported(ssh, monkeypatch):
    server.set_setting(f"site.{ssh.pid}", "https://shop.example")
    server.x("UPDATE fixes SET info=? WHERE project_id=?", (json.dumps({"page": "/contact"}), ssh.pid))
    asked = []

    def visit(url):
        asked.append(url)
        up = b"a + b" in (ssh.root / "app.js").read_bytes()
        return (500 if up and url.endswith("/contact") else 200), "<h1>x</h1>"

    monkeypatch.setattr(server, "open_live", visit)
    monkeypatch.setattr(server.time, "sleep", lambda s: None)
    monkeypatch.setattr(time, "sleep", lambda s, real=threading.Event(): real.wait(s))
    ssh.do("prepare")
    s = ssh.do("go")
    assert ssh.last()["ok"] and ssh.last()["live"]["broken"] == ["/contact"] and s["history"][0]["broken"] == ["/contact"]
    assert "https://shop.example/" in asked


def test_the_live_check_never_opens_a_private_address():
    with pytest.raises(server.checks.CheckError):
        server.open_live("http://localhost:1/")
    r = server.live_result({"/": (200, "")}, {"/": (200, '<script src="/js/app.111.js">')}, b'<script src="/js/app.222.js"></script>')
    assert r["old"] and not r["broken"]
    assert not server.live_result({"/": (200, "")}, {"/": (200, 'x /js/app.222.js')}, b'<script src="/js/app.222.js"></script>')["old"]


# ---------------------------------------------------------------- projects that are built first
def vue(repo: Path, **pkg) -> None:
    for f in ("app.js", "logo.png", "windows.txt"):
        (repo / f).unlink()
    (repo / "package.json").write_text(json.dumps({"scripts": {"serve": "vue-cli-service serve", "build": "vue-cli-service build", "build:abha": "vue-cli-service build --mode abha", "build:sw": "node sw.js"}, "devDependencies": {"@vue/cli-service": "^5.0.8"}, **pkg}))
    (repo / ".env.abha").write_text("VUE_APP_BASE_URL=https://abha.example\n")
    (repo / ".env.example").write_text("VUE_APP_BASE_URL=\nVUE_APP_SCREEN=\n")
    (repo / "src/main.js").write_text("fetch(process.env.VUE_APP_BASE_URL); x = process.env.VUE_APP_SCREEN || 'a'\n")
    git(repo, "add", "-A"), git(repo, "commit", "-q", "-m", "vue")


def fake_build(calls):
    def build(self, pid, root, plan, install, command, outs, env, settings, to, tell, cancel):
        calls.append({"install": install, "command": command, "env": env, "settings": settings, "plan": plan})
        tell("Building the project")
        for o in outs:
            (to / o / "js").mkdir(parents=True)
            (to / o / "index.html").write_text(f'<script src="/js/app.{len(calls)}.js"></script>')
            (to / o / f"js/app.{len(calls)}.js").write_text(env.get("VUE_APP_BASE_URL", "none"))
        return "built"
    return build


def test_a_project_with_a_build_sends_the_finished_site(client, repo, env, monkeypatch):
    vue(repo)
    calls = []
    monkeypatch.setattr(preview.Previews, "build", fake_build(calls))
    root = env / "live"
    p = new_project(client, repo, deploy={"protocol": "local", "remote_dir": str(root)})
    site = Site(client, p["id"], root, None)
    how = client.get(site.url).json()["how"]
    assert how["mode"] == "build" and how["command"] == "npm run build" and how["out"] == "dist" and how["scripts"] == ["npm run build", "npm run build:abha"] and how["missing"] == ["VUE_APP_BASE_URL"]
    s = site.do("prepare")
    assert s["plan"]["new"] == ["index.html", "js/app.1.js"] and s["plan"]["missing"] == ["VUE_APP_BASE_URL"] and s["plan"]["built"]
    site.do("go")
    assert set(tree(root)) == {"index.html", "js/app.1.js"}
    site.do("prepare")
    assert len(calls) == 1, "nothing changed, so the last build is used"
    # another build and a value for the live site
    r = client.post(site.url + "/how", {"mode": "build", "command": "npm run build:abha", "out": "dist", "env": "VUE_APP_BASE_URL=https://live.example\nSENTRY_TOKEN=s3cret-token"})
    assert r.status_code == 200 and r.json()["how"]["missing"] == []
    assert {"name": "SENTRY_TOKEN", "value": None} in r.json()["how"]["env"], "a secret is never sent back"
    s = site.do("prepare")
    assert calls[1]["settings"] == [".env", ".env.abha"] and calls[1]["env"] == {"VUE_APP_BASE_URL": "https://live.example", "SENTRY_TOKEN": "s3cret-token"}
    assert s["plan"]["changed"] == ["index.html"] and s["plan"]["new"] == ["js/app.2.js"] and s["plan"]["gone"] == ["js/app.1.js"] and s["plan"]["edited"] == []
    for f in (server.CFG["data"]).rglob("*"):
        assert not f.is_file() or b"s3cret-token" not in f.read_bytes(), f
    # an edit on the server is noticed for built files as well
    site.do("go")
    (root / "index.html").write_text("changed by hand")
    client.post(site.url + "/how", {"mode": "build", "command": "npm run build", "out": "dist"})
    assert [e["file"] for e in site.do("prepare")["plan"]["edited"]] == ["index.html"]


def test_a_build_that_fails_says_why_and_uploads_nothing(client, repo, env, monkeypatch):
    vue(repo)

    def build(*a):
        e = preview.PreviewError("Building the project did not work.")
        e.log = "Module not found: ./Missing.vue"
        raise e

    monkeypatch.setattr(preview.Previews, "build", build)
    p = new_project(client, repo, deploy={"protocol": "local", "remote_dir": str(env / "live")})
    s = Site(client, p["id"], env / "live", None).do("prepare")
    assert s["phase"] == "failed" and "did not work" in s["error"] and "Missing.vue" in s["log"] and not (env / "live").exists()


def test_what_has_to_be_built_is_read_from_the_project(tmp_path):
    def of(pkg, **files):
        d = tmp_path / str(len(list(tmp_path.iterdir())))
        d.mkdir()
        (d / "package.json").write_text(json.dumps(pkg))
        for n, t in files.items():
            (d / n.replace("__", ".")).write_text(t)
        return preview.finder.build(d)

    s = {"scripts": {"build": "vite build"}}
    assert of({**s, "devDependencies": {"vite": "5"}}, index__html="<div>", vite__config__ts="export default {build: {outDir: '../out'}}")["out"] == "dist"
    assert of({**s, "devDependencies": {"vite": "5"}}, index__html="<div>", vite__config__ts="export default {build: {outDir: 'www'}}")["out"] == "www"
    assert of({"scripts": {"build": "react-scripts build"}, "dependencies": {"react-scripts": "4.0.3"}})["command"] == "NODE_OPTIONS=--openssl-legacy-provider npm run build"
    n = of({"scripts": {"build": "next build"}, "dependencies": {"next": "15"}})
    assert n["mode"] == "files" and "Next.js" in n["why"]
    assert of({"scripts": {"build": "next build"}, "dependencies": {"next": "15"}}, next__config__js="module.exports = {output: 'export'}")["out"] == "out"
    assert of({"scripts": {"start": "node server.js"}})["mode"] == "files"
    php = of({"scripts": {"build": "vite build"}, "devDependencies": {"laravel-vite-plugin": "1"}}, artisan="")
    assert php["mode"] == "files" and php["hint"]["out"] == "public/build"


def test_the_settings_are_checked(client, project):
    u = f"/api/projects/{project['id']}/deploy/how"
    for b in ({"mode": "x"}, {"mode": "build", "command": "", "out": "dist"}, {"mode": "build", "command": "a\nb", "out": "dist"}, {"mode": "build", "command": "a", "out": "../x"}, {"mode": "build", "command": "a", "out": "/"}, {"mode": "build", "command": "a", "out": "dist", "dir": "../.."}):
        assert client.post(u, b).status_code in (400, 409), b
    with pytest.raises(deploys.DeployError):
        server.shelf(project["id"]).get("../../x")
