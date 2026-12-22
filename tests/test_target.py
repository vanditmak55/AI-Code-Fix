"""Deploy details given later: skipped at first, asked for on Deploy, and a login never follows to another server."""
import json

import server


def add(client, repo, **kw):
    r = client.post("/api/projects", {"name": "p", "repo_url": str(repo), **kw})
    assert r.status_code == 200, r.text
    return r.json()


def test_the_details_can_be_skipped_and_given_when_deploying(client, repo, tmp_path):
    p = add(client, repo, deploy=None)
    assert p["status"] == "ready" and p["deploy"]["protocol"] is None and not p["needs_deploy_secret"]
    url = f"/api/projects/{p['id']}"
    r = client.post(url + "/deploy", {})
    assert r.status_code == 409 and "where to deploy" in r.json()["error"]
    assert client.get("/api/state").json()["projects"][0]["last_deploy"] is None
    out = tmp_path / "site"
    out.mkdir()
    assert client.post(url + "/target", {"protocol": "local", "remote_dir": ""}).status_code == 400
    assert client.post(url + "/target", {"protocol": "local", "remote_dir": str(out)}).json()["deploy"]["protocol"] == "local"
    assert client.post(url + "/deploy", {}).json()["ok"] and (out / "app.js").is_file()
    assert client.post("/api/projects/nope/target", {"protocol": "local", "remote_dir": "/x"}).status_code == 404


def test_half_filled_details_are_still_refused_when_adding(client, repo):
    r = client.post("/api/projects", {"name": "p", "repo_url": str(repo), "deploy": {"protocol": "sftp", "remote_dir": "/x"}})
    assert r.status_code == 400 and "host" in r.json()["error"]


def test_a_login_never_follows_to_another_server(client, repo):
    p = add(client, repo)
    url, one = f"/api/projects/{p['id']}/target", {"protocol": "sftp", "host": "one.test", "port": 22, "user": "u", "remote_dir": "/a"}
    r = client.post(url, {**one, "password": "pw-one-secret"})
    assert not r.json()["needs_deploy_secret"] and "pw-one-secret" not in r.text
    d = json.loads(server.project_row(p["id"])["deploy"])
    server.x("UPDATE projects SET deploy=? WHERE id=?", (json.dumps({**d, "host_key": "SHA256:one"}), p["id"]))
    r = client.post(url, {**one, "remote_dir": "/b"}).json()
    assert r["deploy"]["remote_dir"] == "/b" and not r["needs_deploy_secret"] and r["host_key"] == "SHA256:one", "same server: login and key stay"
    r = client.post(url, {**one, "host": "two.test"}).json()
    assert r["needs_deploy_secret"] and r["host_key"] is None and not server.VAULT.get(p["id"], "deploy_password")
    assert b"pw-one-secret" not in server.CFG["db"].read_bytes()
