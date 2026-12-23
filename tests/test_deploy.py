"""Deploy over SFTP, FTP and FTPS against real local servers."""
import io
import json
from pathlib import Path

import paramiko
import pytest

import deploys
import server
from conftest import new_project
from servers import FtpTestServer, SftpTestServer, self_signed_cert


def files_under(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


def deploy(client, pid):
    return client.post(f"/api/projects/{pid}/deploy").json()


def sftp_project(client, repo, port, **dep):
    d = {"protocol": "sftp", "remote_dir": "/site", "host": "127.0.0.1", "port": port, "user": "deploy", "password": "pw-123"}
    d.update(dep)
    return new_project(client, repo, deploy=d)


def test_sftp_with_a_password(client, repo, env):
    root = env / "remote"
    root.mkdir()
    s = SftpTestServer(root)
    try:
        p = sftp_project(client, repo, s.port)
        res = deploy(client, p["id"])
        assert res["ok"] is True, res
        assert res["uploaded"] == res["total"] and res["warnings"] == []
        got = files_under(root / "site")
        assert {"app.js", "src/util.js", "src/page.html", "windows.txt", "logo.png", "README.md", "node_modules/left-pad/index.js"} <= got
        assert not any(".git" in f.split("/") for f in got)
        assert (root / "site" / "windows.txt").read_bytes() == b"first line\r\nsecond line\r\nthird line\r\n"
        assert (root / "site" / "logo.png").read_bytes() == (server.CFG["work"] / p["id"] / "logo.png").read_bytes()
        # approved fix goes out on the next deploy
        fid = json.loads(server.tool_propose_fix(p["id"], "app.js", "  return a - b;\n", "  return a + b;\n", "bug"))["id"]
        assert deploy(client, p["id"])["warnings"][0].startswith("1 fix(es) are still pending")
        client.post(f"/api/fixes/{fid}/approve")
        assert deploy(client, p["id"])["ok"]
        assert "return a + b;" in (root / "site" / "app.js").read_text()
    finally:
        s.close()


def test_sftp_with_a_private_key(client, repo, env):
    root = env / "remote"
    root.mkdir()
    key = paramiko.RSAKey.generate(2048)
    buf = io.StringIO()
    key.write_private_key(buf)
    s = SftpTestServer(root, password=None, pubkey=key)
    try:
        p = sftp_project(client, repo, s.port, password="", private_key=buf.getvalue())
        res = deploy(client, p["id"])
        assert res["ok"] is True, res
        assert "app.js" in files_under(root / "site")
        assert "BEGIN" not in json.dumps(res)
    finally:
        s.close()


def test_sftp_wrong_password_and_missing_credentials(client, repo, env):
    root = env / "remote"
    root.mkdir()
    s = SftpTestServer(root)
    try:
        p = sftp_project(client, repo, s.port, password="wrong-password")
        res = deploy(client, p["id"])
        assert res["ok"] is False and res["uploaded"] == 0 and "sign in" in res["errors"][0].lower()
        assert "wrong-password" not in json.dumps(res)
        server.VAULT.clear(p["id"])
        res = deploy(client, p["id"])
        assert "not in memory" in res["errors"][0]
        assert files_under(root) == set()
    finally:
        s.close()


def test_the_servers_host_key_is_trusted_once_then_must_match(client, repo, env):
    root = env / "remote"
    root.mkdir()
    s1 = SftpTestServer(root)
    port = s1.port
    p = sftp_project(client, repo, port)
    assert client.get("/api/state").json()["projects"][0]["host_key"] is None
    assert deploy(client, p["id"])["ok"]
    stored = client.get("/api/state").json()["projects"][0]["host_key"]
    assert stored and stored.startswith("SHA256:")
    assert deploy(client, p["id"])["ok"], "the same server is fine again"
    s1.close()
    # somebody else answers on that address with a different key
    root2 = env / "impostor"
    root2.mkdir()
    s2 = SftpTestServer(root2, port=port)
    try:
        res = deploy(client, p["id"])
        assert res["ok"] is False and res["uploaded"] == 0
        assert "host key has changed" in " ".join(res["errors"]) and "Nothing was uploaded" in " ".join(res["errors"])
        assert files_under(root2) == set(), "no file and no password reached the impostor"
        assert client.get("/api/state").json()["projects"][0]["host_key"] == stored, "the trusted key is not replaced"
    finally:
        s2.close()


def test_plain_ftp_works_and_warns(client, repo, env):
    root = env / "ftproot"
    root.mkdir()
    s = FtpTestServer(root)
    try:
        p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/www", "host": "127.0.0.1", "port": s.port, "user": "deploy", "password": "pw-123"})
        res = deploy(client, p["id"])
        assert res["ok"] is True, res
        assert any("not encrypted" in w for w in res["warnings"])
        got = files_under(root / "www")
        assert {"app.js", "src/page.html", "src/util.js", "windows.txt", "logo.png"} <= got and not any(".git" in f.split("/") for f in got)
        assert (root / "www" / "windows.txt").read_bytes() == b"first line\r\nsecond line\r\nthird line\r\n"
        assert (root / "www" / "logo.png").read_bytes() == (server.CFG["work"] / p["id"] / "logo.png").read_bytes()
        assert deploy(client, p["id"])["ok"], "a second deploy overwrites cleanly"
        # a relative folder works too
        server.x("UPDATE projects SET deploy=? WHERE id=?", (json.dumps({**json.loads(server.q("SELECT deploy FROM projects WHERE id=?", (p["id"],), one=True)["deploy"]), "remote_dir": "rel/dir"}), p["id"]))
        assert deploy(client, p["id"])["ok"]
        assert (root / "rel" / "dir" / "app.js").exists()
    finally:
        s.close()


def test_a_folder_of_slash_means_where_the_login_lands_and_the_upload_starts_there(client, repo, env):
    root = env / "ftproot"
    root.mkdir()
    s = FtpTestServer(root)
    try:
        p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/", "host": "127.0.0.1", "port": s.port, "user": "deploy", "password": "pw-123"})
        assert deploy(client, p["id"])["ok"]
        assert (root / "app.js").exists() and (root / "src" / "page.html").exists(), "files go straight into the root, not into a sub-folder"
    finally:
        s.close()

    # on a server that does NOT lock the user into their folder, "/" is the real top of the disk: "/" must still mean the login folder
    class Fake:
        def __init__(self): self.calls = []
        def cwd(self, d): self.calls.append(d)
        def mkd(self, d): self.calls.append("mkd " + d)
    for base, first in (("/", "/home/user"), ("", "/home/user"), ("/var/www/html", "/"), ("public_html", "/home/user")):
        up = object.__new__(deploys.Ftp)
        up.ftp, up.root, up.base, up._cur = Fake(), "/home/user", base, "\0"
        up._cd("src")
        assert up.ftp.calls[0] == first, (base, up.ftp.calls)


def test_ftp_wrong_password(client, repo, env):
    root = env / "ftproot"
    root.mkdir()
    s = FtpTestServer(root)
    try:
        p = new_project(client, repo, deploy={"protocol": "ftp", "remote_dir": "/www", "host": "127.0.0.1", "port": s.port, "user": "deploy", "password": "nope"})
        res = deploy(client, p["id"])
        assert res["ok"] is False and res["uploaded"] == 0 and res["errors"] and "nope" not in json.dumps(res)
    finally:
        s.close()


def test_ftps_checks_the_certificate_unless_told_not_to(client, repo, env):
    root = env / "ftproot"
    root.mkdir()
    cert = self_signed_cert(env / "cert.pem")
    s = FtpTestServer(root, tls_cert=cert)
    try:
        dep = {"protocol": "ftps", "remote_dir": "/www", "host": "127.0.0.1", "port": s.port, "user": "deploy", "password": "pw-123"}
        p = new_project(client, repo, deploy=dep)
        res = deploy(client, p["id"])
        assert res["ok"] is False and res["uploaded"] == 0 and "connect" in res["errors"][0].lower(), res
        assert files_under(root) == set(), "nothing was sent to a server with an unverified certificate"
        assert not any("not encrypted" in w for w in res["warnings"])
        server.x("UPDATE projects SET deploy=? WHERE id=?", (json.dumps({**{k: v for k, v in dep.items() if k != "password"}, "verify_tls": False}), p["id"]))
        res = deploy(client, p["id"])
        assert res["ok"] is True, res
        assert "app.js" in files_under(root / "www")
    finally:
        s.close()
