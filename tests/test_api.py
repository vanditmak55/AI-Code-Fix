"""The control API: who may call it, that secrets stay in memory, approvals, deploys to a folder."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import httpx
import pytest

import server
from conftest import CONTROL_PORT, Client, new_project

SSH_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYBODY-7f3a9c1e-do-not-leak\n-----END OPENSSH PRIVATE KEY-----"
DEPLOY_PW = "deploy-password-8d41c7-do-not-leak"
API_KEY = "sk-test-api-key-55aa99-do-not-leak"


def everything_on_disk(root: Path) -> bytes:
    blob = b""
    for p in root.rglob("*"):
        if p.is_file() and ".git" not in p.parts and "workspaces" not in p.parts:
            blob += p.read_bytes()
    return blob


# ---------------------------------------------------------------- who may call it
def test_the_page_and_state_load_on_the_right_host(client, project):
    r = client.get("/")
    assert r.status_code == 200 and "Code Analyzer and Helper" in r.text
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    st = client.get("/api/state").json()
    assert [p["name"] for p in st["projects"]] == ["Buggy"]
    assert st["ai"]["providers"]["anthropic"]["default_model"] == "claude-opus-5-5"
    assert set(st["ai"]["providers"]) == {"anthropic", "openai", "xai", "gemini", "openrouter", "custom"}


def test_the_page_brings_its_own_logo_and_fonts(client):
    page = client.get("/").text
    used = set(re.findall(r"/brand/([\w.-]+)", page))
    assert used == set(server.BRAND) and "fonts.googleapis" not in page
    for name in used:
        r = client.get(f"/brand/{name}")
        assert r.status_code == 200 and r.headers["content-type"].startswith(server.BRAND[name]) and len(r.content) > 1000
    for other in ("OFL.txt", "..%2findex.html", "..%2f..%2fserver.py", "%2e%2e/index.html"):
        assert client.get(f"/brand/{other}").status_code == 404, other


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "localhost:9999", "127.0.0.1:8002", "attacker.test:8001", "127.0.0.1.evil.test:8001"])
def test_a_wrong_host_header_is_refused(client, project, host):
    assert client.get("/api/state", headers={"host": host}).status_code == 403
    assert client.get("/", headers={"host": host}).status_code == 403


@pytest.mark.parametrize("host", [f"localhost:{CONTROL_PORT}", f"127.0.0.1:{CONTROL_PORT}"])
def test_localhost_host_headers_are_accepted(client, project, host):
    assert client.get("/api/state", headers={"host": host}).status_code == 200


def test_posts_must_be_json_and_from_this_page(client, project):
    pid = project["id"]
    assert client.get("/api/state").status_code == 200
    for ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", ""):
        r = client.post(f"/api/projects/{pid}/chat/reset", headers={"content-type": ct})
        assert r.status_code == 415, ct
    assert client.post(f"/api/projects/{pid}/chat/reset", headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post(f"/api/projects/{pid}/chat/reset", headers={"origin": "http://localhost:9999"}).status_code == 403
    assert client.post(f"/api/projects/{pid}/chat/reset", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert client.post(f"/api/projects/{pid}/chat/reset", headers={"sec-fetch-site": "same-site"}).status_code == 403
    assert client.post(f"/api/projects/{pid}/chat/reset", headers={"origin": f"http://127.0.0.1:{CONTROL_PORT}", "sec-fetch-site": "same-origin"}).status_code == 200
    r = client.request("DELETE", f"/api/projects/{pid}", headers={"content-type": "text/plain"})
    assert r.status_code == 415 and client.get("/api/state").json()["projects"], "nothing was deleted"
    assert client.post("/api/ai", {"engine": "api"}, headers={"origin": "https://evil.example"}).status_code == 403


def test_bad_bodies_are_polite_errors(client, project, monkeypatch):
    monkeypatch.setenv("ACF_CLAUDE_BIN", "claude-code-that-is-not-installed")
    pid = project["id"]
    r = client.post("/api/projects", None)
    assert r.status_code == 400
    r = client.request("POST", "/api/projects", None)
    assert r.status_code == 400
    assert client.post(f"/api/projects/{pid}/chat", {"message": ""}).status_code == 400
    assert client.post(f"/api/projects/{pid}/chat", {"message": "x" * 9000}).status_code == 400
    assert client.post("/api/projects/missing/chat", {"message": "hi"}).status_code == 404
    assert client.get("/api/projects/missing/fixes").status_code == 404
    assert client.post("/api/fixes/999/approve").status_code == 409
    assert client.post("/api/fixes/abc/approve").status_code in (404, 409)
    assert client.post("/api/fixes/1/explode").status_code == 404
    assert client.post("/api/ai", {"engine": "claude_code"}).status_code == 400, "Claude Code is not installed here"
    assert client.post("/api/ai", {"provider": "nope"}).status_code == 400
    assert client.post("/api/ai", {"base_url": "ftp://x"}).status_code == 400


# ---------------------------------------------------------------- creating projects
def test_create_project_clones_and_validates_input(client, repo):
    p = new_project(client, repo)
    assert p["status"] == "ready" and p["branch"] == "main" and len(p["id"]) >= 30
    assert (server.CFG["work"] / p["id"] / "app.js").is_file()
    assert p["mcp_url"].endswith("/mcp")
    base = {"name": "x", "repo_url": str(repo), "deploy": {"protocol": "local", "remote_dir": str(repo.parent / "s")}}
    bad = [
        ({"name": ""}, "name"), ({"repo_url": ""}, "repository"), ({"repo_url": "--upload-pack=calc"}, "repository"),
        ({"repo_url": "ext::sh -c touch /tmp/x"}, "repository"), ({"repo_url": "ftp://host/x"}, "https"), ({"repo_url": str(repo.parent / "no-such")}, "https"),
        ({"branch": "--evil"}, "branch"), ({"branch": "a b;c"}, "branch"),
        ({"deploy": {"protocol": "scp", "remote_dir": "/x"}}, "protocol"), ({"deploy": {"protocol": "local", "remote_dir": ""}}, "folder"),
        ({"deploy": {"protocol": "sftp", "remote_dir": "/x"}}, "host"), ({"deploy": {"protocol": "sftp", "remote_dir": "/x", "host": "h"}}, "user"),
        ({"deploy": {"protocol": "sftp", "remote_dir": "/x", "host": "h", "user": "u", "port": "abc"}}, "port"),
    ]
    for change, word in bad:
        r = client.post("/api/projects", {**base, **change})
        assert r.status_code == 400 and word in r.json()["error"].lower(), (change, r.text)
    assert len(client.get("/api/state").json()["projects"]) == 1, "failed attempts leave nothing behind"
    r = client.post("/api/projects", {**base, "branch": "does-not-exist"})
    assert r.status_code == 400 and "clone" in r.json()["error"].lower()
    assert [d.name for d in server.CFG["work"].iterdir()] == [p["id"]]


def test_deleting_a_project_removes_its_copy_and_data(client, project):
    pid = project["id"]
    server.tool_propose_fix(pid, "app.js", "return a - b;", "return a + b;", "bug")
    r = client.request("DELETE", f"/api/projects/{pid}")
    assert r.status_code == 200
    assert not (server.CFG["work"] / pid).exists()
    assert server.q("SELECT COUNT(*) c FROM fixes", one=True)["c"] == 0
    assert client.get("/api/state").json()["projects"] == []
    assert client.request("DELETE", f"/api/projects/{pid}").status_code == 404


# ---------------------------------------------------------------- secrets stay in memory
def test_secrets_never_reach_disk_responses_or_logs(client, repo, env, caplog):
    caplog.set_level("DEBUG")
    p = new_project(client, repo, ssh_key="", deploy={"protocol": "sftp", "remote_dir": "/srv/site", "host": "127.0.0.1", "port": 1, "user": "deploy", "password": DEPLOY_PW, "private_key": SSH_KEY})
    pid = p["id"]
    assert p["secrets_set"] == {"ssh_key": False, "deploy_password": True, "deploy_key": True}
    client.post("/api/ai", {"engine": "api", "provider": "openai", "model": "m", "api_key": API_KEY})
    blob = json.dumps([client.get("/api/state").json(), client.get(f"/api/projects/{pid}/fixes").json()]).encode()
    r = client.post(f"/api/projects/{pid}/secrets", {"deploy_password": DEPLOY_PW, "ssh_key": SSH_KEY})
    blob += r.content
    # a deploy that fails (nothing listens on port 1) must not echo the password either
    blob += client.post(f"/api/projects/{pid}/deploy").content
    for secret in (DEPLOY_PW, "SECRETKEYBODY-7f3a9c1e", API_KEY):
        assert secret.encode() not in blob, "returned to the page"
        assert secret.encode() not in everything_on_disk(server.CFG["data"]), "written to disk"
        assert secret not in caplog.text, "logged"
    assert API_KEY.encode() not in (server.CFG["db"]).read_bytes()
    assert server.VAULT.get(pid, "deploy_password") == DEPLOY_PW, "but they are held in memory for the session"
    assert "DEPLOY_PW" not in repr(server.VAULT) and DEPLOY_PW not in repr(server.VAULT)


def test_after_a_restart_secrets_are_gone_and_asked_for_again(client, repo):
    p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/x", "host": "127.0.0.1", "port": 1, "user": "u", "password": DEPLOY_PW})
    assert p["needs_deploy_secret"] is False
    server.VAULT = server.Vault()  # what a restart does
    st = Client().get("/api/state").json()["projects"][0]
    assert st["needs_deploy_secret"] is True and st["secrets_set"]["deploy_password"] is False
    r = Client().post(f"/api/projects/{p['id']}/deploy")
    assert r.status_code == 200 and r.json()["ok"] is False and "not in memory" in r.json()["errors"][0]


def test_repository_addresses_lose_their_passwords_before_they_are_saved():
    cases = {
        "https://user:pw@github.com/a/b.git": "https://github.com/a/b.git",
        "https://ghp_TOKEN123@github.com/a/b.git": "https://github.com/a/b.git",
        "ssh://git:pw@host:2222/a/b.git": "ssh://git@host:2222/a/b.git",
        "git@github.com:a/b.git": "git@github.com:a/b.git",
        "https://github.com/a/b.git": "https://github.com/a/b.git",
    }
    for given, saved in cases.items():
        assert server.sanitize_repo_url(given) == saved
        assert "pw" not in saved.replace("host", "") and "TOKEN" not in saved


def test_a_failed_clone_leaves_no_key_file_and_leaks_nothing(client, env):
    before = {p.name for p in Path(tempfile.gettempdir()).glob("acf-key-*")}
    r = client.post("/api/projects", {"name": "x", "repo_url": "ssh://git@127.0.0.1:1/a/b.git", "ssh_key": SSH_KEY, "deploy": {"protocol": "local", "remote_dir": str(env / "s")}})
    assert r.status_code == 400
    assert "SECRETKEYBODY" not in r.text and "acf-key-" not in r.text
    assert {p.name for p in Path(tempfile.gettempdir()).glob("acf-key-*")} == before, "the temporary key file is deleted"
    r = client.post("/api/projects", {"name": "x", "repo_url": "https://user:hunter2pw@127.0.0.1:1/a/b.git", "deploy": {"protocol": "local", "remote_dir": str(env / "s")}})
    assert r.status_code == 400 and "hunter2pw" not in r.text
    assert server.q("SELECT COUNT(*) c FROM projects", one=True)["c"] == 0


def test_the_key_file_exists_only_while_git_runs_and_is_private(env):
    seen = {}
    with server.temp_key_file(SSH_KEY) as p:
        seen["path"] = p
        assert p.read_text().startswith("-----BEGIN") and p.read_text().endswith("\n")
        if os.name != "nt":
            assert oct(p.stat().st_mode & 0o777) == "0o600"
    assert not seen["path"].exists() and not seen["path"].parent.exists()
    with pytest.raises(RuntimeError):
        with server.temp_key_file(SSH_KEY) as p:
            seen["p2"] = p
            raise RuntimeError("clone failed")
    assert not seen["p2"].exists(), "removed even when the clone fails"


# ---------------------------------------------------------------- approvals
def propose(pid, **kw):
    d = dict(file="app.js", old_text="  return a - b;\n", new_text="  return a + b;\n", explanation="add() subtracts.")
    d.update(kw)
    return json.loads(server.tool_propose_fix(pid, **d))["id"]


def test_approve_applies_to_the_working_copy_and_reject_discards(client, project):
    pid = project["id"]
    a, b = propose(pid), propose(pid, file="src/page.html", old_text="<h1>Hello</h1>", new_text="<h1>Hello world</h1>", explanation="greeting")
    fixes = client.get(f"/api/projects/{pid}/fixes").json()["fixes"]
    assert [f["status"] for f in fixes] == ["pending", "pending"]
    diff = next(f for f in fixes if f["id"] == a)["diff"]
    assert diff.startswith("--- a/app.js\n+++ b.app.js".replace("b.app", "b/app")) and "+  return a + b;" in diff
    app = server.CFG["work"] / pid / "app.js"
    assert "a - b" in app.read_text(), "nothing applied before approval"
    r = client.post(f"/api/fixes/{a}/approve")
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert "return a + b;" in app.read_text() and "a - b" not in app.read_text()
    assert client.post(f"/api/fixes/{a}/approve").status_code == 409, "twice is refused"
    assert client.post(f"/api/fixes/{a}/reject").status_code == 409, "an applied fix cannot be rejected"
    r = client.post(f"/api/fixes/{b}/reject")
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    assert (server.CFG["work"] / pid / "src/page.html").read_text() == "<h1>Hello</h1>\n"
    assert client.post(f"/api/fixes/{b}/approve").status_code == 409
    assert client.get(f"/api/projects/{pid}").status_code in (404, 405)
    assert not list((server.CFG["work"] / pid).rglob("*.acf-*.tmp")), "no temporary files are left"
    assert client.get("/api/state").json()["projects"][0]["fixes"] == {"pending": 0, "approved": 1, "rejected": 1, "conflict": 0}


def test_two_fixes_in_the_same_place_cannot_both_apply(client, project):
    pid = project["id"]
    a = propose(pid)
    b = propose(pid, new_text="  return Number(a) + Number(b);\n", explanation="coerce")
    assert client.post(f"/api/fixes/{a}/approve").status_code == 200
    r = client.post(f"/api/fixes/{b}/approve")
    assert r.status_code == 409 and "changed since" in r.json()["error"]
    states = {f["id"]: f["status"] for f in client.get(f"/api/projects/{pid}/fixes").json()["fixes"]}
    assert states == {a: "approved", b: "conflict"}
    assert "Number(" not in (server.CFG["work"] / pid / "app.js").read_text()


# ---------------------------------------------------------------- deploy to a local folder
def test_deploy_uploads_the_working_copy_with_approved_fixes_but_never_git(client, repo, env):
    target = env / "site"
    p = new_project(client, repo, deploy={"protocol": "local", "remote_dir": str(target)})
    pid = p["id"]
    fid = propose(pid)
    other = propose(pid, file="src/page.html", old_text="<h1>Hello</h1>", new_text="<h1>Hi</h1>", explanation="x")
    client.post(f"/api/fixes/{fid}/approve")
    res = client.post(f"/api/projects/{pid}/deploy").json()
    assert res["ok"] is True and res["errors"] == [] and res["uploaded"] == res["total"] == 7
    assert not (target / ".env").exists() and not (target / "deploy.key").exists(), "files with passwords and keys stay here"
    assert any("1 fix" in w and "NOT in this upload" in w for w in res["warnings"]), "a pending fix is called out"
    assert "return a + b;" in (target / "app.js").read_text(), "the approved fix is deployed"
    assert (target / "src/page.html").read_text() == "<h1>Hello</h1>\n", "the pending fix is not"
    assert (target / "windows.txt").read_bytes() == b"first line\r\nsecond line\r\nthird line\r\n"
    assert (target / "logo.png").read_bytes() == (server.CFG["work"] / pid / "logo.png").read_bytes()
    assert (target / "node_modules/left-pad/index.js").exists(), "only .git is skipped"
    assert not (target / ".git").exists() and not any(".git" in p.parts for p in target.rglob("*"))
    assert client.get("/api/state").json()["projects"][0]["last_deploy"]["ok"] is True
    # a second deploy after the last fix is clean
    client.post(f"/api/fixes/{other}/reject")
    res2 = client.post(f"/api/projects/{pid}/deploy").json()
    assert res2["ok"] and not res2["warnings"]


def test_deploy_refuses_dangerous_local_targets(client, repo, env):
    p = new_project(client, repo)
    pid = p["id"]
    for bad in (str(server.CFG["work"]), str(server.CFG["work"] / pid / "sub"), "relative/folder", "C:\\" if os.name == "nt" else "/"):
        server.x("UPDATE projects SET deploy=? WHERE id=?", (json.dumps({"protocol": "local", "remote_dir": bad}), pid))
        res = client.post(f"/api/projects/{pid}/deploy").json()
        assert res["ok"] is False and res["uploaded"] == 0 and res["errors"], bad


def test_deploy_reports_a_connection_failure_plainly(client, repo):
    p = new_project(client, repo, deploy={"protocol": "sftp", "remote_dir": "/x", "host": "127.0.0.1", "port": 1, "user": "u", "password": DEPLOY_PW})
    res = client.post(f"/api/projects/{p['id']}/deploy").json()
    assert res["ok"] is False and res["uploaded"] == 0 and "Could not connect" in res["errors"][0]
    assert DEPLOY_PW not in json.dumps(res)


# ---------------------------------------------------------------- network access (opt in, secret link)
def lan_client(monkeypatch, client_ip):
    monkeypatch.setattr(server, "local_ips", lambda: ["192.168.1.15"])
    server.CFG["lan"] = True
    app = server.build_control_app()

    def call(method, path, host="192.168.1.15:8001", headers=None, body=None):
        import asyncio

        async def go():
            tr = httpx.ASGITransport(app=app, client=(client_ip, 5555))
            async with httpx.AsyncClient(transport=tr, base_url=f"http://{host}", headers={"content-type": "application/json", **(headers or {})}, follow_redirects=False) as c:
                return await c.request(method, path, content=json.dumps(body) if body is not None else None)

        return asyncio.run(go())

    return call


def test_network_access_needs_the_secret_link(project, monkeypatch):
    call = lan_client(monkeypatch, "192.168.1.50")
    tok = server.CFG["token"]
    # another device on the network
    assert call("GET", "/").status_code == 401
    assert call("GET", "/api/state").status_code == 401
    assert call("GET", "/?t=wrong").status_code == 401
    assert call("POST", f"/api/projects/{project['id']}/chat/reset", body={}).status_code == 401
    assert call("GET", "/api/state", headers={"cookie": "acf_token=wrong"}).status_code == 401
    r = call("GET", f"/?t={tok}")
    assert r.status_code == 302 and r.headers["location"] == "/"
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and tok in cookie
    ok = {"cookie": f"acf_token={tok}"}
    assert call("GET", "/", headers=ok).status_code == 200
    assert call("GET", "/api/state", headers=ok).status_code == 200
    assert call("POST", f"/api/projects/{project['id']}/chat/reset", headers=ok, body={}).status_code == 200
    # the other protections still apply with a valid token
    assert call("GET", "/api/state", headers={**ok}, host="evil.example:8001").status_code == 403
    assert call("POST", f"/api/projects/{project['id']}/chat/reset", headers={**ok, "origin": "https://evil.example"}, body={}).status_code == 403
    assert call("POST", f"/api/projects/{project['id']}/chat/reset", headers={**ok, "content-type": "text/plain"}).status_code == 415
    assert tok not in json.dumps(call("GET", "/api/state", headers=ok).json()), "the token is never in a response body"


def test_on_this_computer_no_token_is_needed_even_with_network_access_on(project, monkeypatch):
    call = lan_client(monkeypatch, "127.0.0.1")
    assert call("GET", "/api/state", host="127.0.0.1:8001").status_code == 200
    assert call("GET", "/api/state", host="localhost:8001").status_code == 200


def test_network_access_is_off_by_default(project, monkeypatch):
    server.CFG["lan"] = False
    monkeypatch.setattr(server, "local_ips", lambda: ["192.168.1.15"])
    c = Client()
    assert c.get("/api/state", headers={"host": "192.168.1.15:8001"}).status_code == 403, "the network address is refused unless you switch it on"
    assert c.get("/api/state").status_code == 200


def test_local_ips_lists_only_real_addresses():
    ips = server.local_ips()
    assert all(not ip.startswith(("127.", "169.254.")) and ip != "0.0.0.0" for ip in ips)
