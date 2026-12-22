"""Connecting GitHub: the code, the approval, the repository list, and where the access may and may not go."""
import json
import os
import subprocess
import sys
import time
from urllib.parse import quote

import pytest

import server

TOKEN = "gho_supersecrettoken1234567890"


@pytest.fixture()
def gh(env, tmp_path, monkeypatch):
    f = tmp_path / "gh.py"
    f.write_text(f"""import os,sys,time,json
from pathlib import Path
T=Path({str(tmp_path)!r}); c=Path(os.environ.get('GH_CONFIG_DIR','none'))
with open(T/'gh-calls','a') as o: o.write(json.dumps([sys.argv[1:],str(c),'GH_TOKEN' in os.environ])+'\\n')
if sys.argv[1:3]==['auth','status']: print('  ok Logged in to github.com account octo (keyring)\\n  ok Logged in to github.com account second-one (keyring)'); sys.exit()
if '-u' in sys.argv: print({TOKEN!r} if sys.argv[-1]=='octo' else ''); sys.exit()
if sys.argv[1:3]==['auth','token']: print((c/'t').read_text()); sys.exit()
print('! First copy your one-time code: AB12-CD34',flush=True)
while not (T/'approve').exists(): time.sleep(.05)
if (T/'approve').read_text()=='no': sys.exit('access denied')
c.mkdir(); (c/'t').write_text({TOKEN!r})
""")
    monkeypatch.setenv("ACF_GH_BIN", json.dumps([sys.executable, str(f)]))
    monkeypatch.setenv("GH_TOKEN", "the-persons-own")
    monkeypatch.delenv("ACF_GITHUB_CLIENT_ID", raising=False)
    monkeypatch.delenv("ACF_GITHUB_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(server, "github_api", lambda path, token: {"login": "octo"} if path == "/user" else [{"full_name": "octo/site", "private": True, "default_branch": "main"}])
    server.github_forget()
    yield tmp_path
    server.github_forget()


def settle(client):
    for _ in range(100):
        s = client.get("/api/github").json()
        if not s["waiting"]:
            return s
        time.sleep(0.05)
    raise AssertionError("still waiting")


def test_connect_approve_and_list(client, gh):
    s = client.post("/api/github/connect").json()
    assert s["waiting"] and s["code"] == "AB12-CD34" and s["url"] == "https://github.com/login/device" and not s["connected"]
    assert client.get("/api/github/repos").status_code == 400
    (gh / "approve").write_text("yes")
    s = settle(client)
    assert s["connected"] and s["login"] == "octo" and TOKEN not in json.dumps(s)
    assert client.get("/api/github/repos").json()["repos"] == [{"name": "octo/site", "private": True, "branch": "main", "url": "https://github.com/octo/site.git"}]
    calls = [json.loads(x) for x in (gh / "gh-calls").read_text().splitlines()]
    assert not any(own for _, _, own in calls) and not any(os.path.exists(folder) for _, folder, _ in calls), "a throwaway folder, gone afterwards"
    assert "--insecure-storage" in calls[0][0]
    assert not client.post("/api/github/disconnect").json()["connected"] and not server.VAULT.has("github", "token")


def test_declined_and_cancelled(client, gh):
    client.post("/api/github/connect")
    assert client.post("/api/github/disconnect").json()["waiting"] is False
    (gh / "approve").write_text("no")
    client.post("/api/github/connect")
    s = settle(client)
    assert not s["connected"] and "denied" in s["error"]


def test_your_own_github_app(client, gh, monkeypatch):
    monkeypatch.setenv("ACF_GITHUB_CLIENT_ID", "Iv1.abc")
    answers = [{"error": "authorization_pending"}, {"access_token": TOKEN}]
    monkeypatch.setattr(server, "github_post", lambda path, data: {"device_code": "d", "user_code": "WXYZ-1234", "interval": 0.01} if path.endswith("code") else answers.pop(0))
    monkeypatch.setattr(server, "int", lambda v: v, raising=False)
    client.post("/api/github/connect")
    assert settle(client)["connected"] and not (gh / "gh-calls").exists()


def test_the_access_is_used_for_github_only(client, gh, monkeypatch, repo):
    seen = {}
    monkeypatch.setattr(server, "clone_repo", lambda pid, url, branch, key, token=None: seen.update(url=url, token=token) or "main")
    body = {"name": "x", "deploy": {"protocol": "local", "remote_dir": str(gh / "site")}, "github": True}
    assert client.post("/api/projects", {**body, "repo_url": "https://github.com/octo/site.git"}).status_code == 400, "not connected"
    server.VAULT.set("github", "token", TOKEN)
    for bad in ("https://github.com.evil.test/octo/site.git", "https://evil.test/github.com/a.git", "http://github.com/octo/site.git", str(repo)):
        assert client.post("/api/projects", {**body, "repo_url": bad}).status_code == 400, bad
    r = client.post("/api/projects", {**body, "repo_url": "git@github.com:octo/site.git"})
    assert r.status_code == 200 and seen == {"url": "https://github.com/octo/site.git", "token": TOKEN} and TOKEN not in r.text
    client.post("/api/projects", {**body, "github": False, "repo_url": "https://github.com/octo/site.git"})
    assert seen["token"] is None
    assert not [f for f in server.CFG["data"].rglob("*") if f.is_file() and TOKEN.encode() in f.read_bytes()]


def test_git_sends_it_to_github_com_and_nowhere_else(env):
    def header(url):
        return subprocess.run(["git", "config", "--get-urlmatch", "http.extraheader", url], env=server.git_env(None, TOKEN), capture_output=True, text=True).stdout.strip()
    assert header("https://github.com/octo/site.git").startswith("Authorization: Basic ")
    assert header("https://github.com.evil.test/a.git") == header("https://evil.test/a.git") == header("http://github.com/a.git") == ""
    assert "GIT_CONFIG_COUNT" not in server.git_env(None) or "GIT_CONFIG_COUNT" in os.environ


def test_one_click_with_an_account_on_this_computer(client, gh):
    r = client.get("/api/github/accounts")
    assert r.json() == {"accounts": ["octo", "second-one"]} and not server.VAULT.has("github", "token"), "only names until the person chooses"
    assert client.post("/api/github/use", {"login": "stranger"}).status_code == 400
    assert client.post("/api/github/use", {"login": "second-one"}).status_code == 400, "gh gave nothing"
    r = client.post("/api/github/use", {"login": "octo"})
    assert r.json()["connected"] and r.json()["login"] == "octo" and TOKEN not in r.text


def test_the_authorize_page_comes_back_with_no_code_to_type(client, gh, monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    monkeypatch.setenv("ACF_GITHUB_CLIENT_ID", "Iv1.abc")
    monkeypatch.setenv("ACF_GITHUB_CLIENT_SECRET", "app-secret")
    sent = []
    monkeypatch.setattr(server, "github_post", lambda path, data: sent.append(data) or {"access_token": TOKEN})
    r = client.post("/api/github/connect")
    u = urlsplit(r.json()["authorize"])
    ask = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert u.netloc == "github.com" and ask["redirect_uri"].endswith("/github/callback") and ask["code_challenge_method"] == "S256" and "app-secret" not in r.text
    assert client.get("/github/callback?code=c&state=forged").status_code == 400 and not sent, "someone else's link does nothing"
    assert client.get("/api/github").json()["waiting"]
    done = client.get(f"/github/callback?code=c&state={ask['state']}")
    assert done.status_code == 200 and TOKEN not in done.text and client.get("/api/github").json()["login"] == "octo"
    assert sent[0]["code"] == "c" and sent[0]["code_verifier"] and client.get(f"/github/callback?code=c&state={ask['state']}").status_code == 400, "works once"
    ask = parse_qs(urlsplit(client.post("/api/github/connect").json()["authorize"]).query)
    client.get(f"/github/callback?error=access_denied&state={ask['state'][0]}")
    s = client.get("/api/github").json()
    assert not s["connected"] and "not approved" in s["error"]


def test_branches_of_the_chosen_repository(client, monkeypatch):
    assert client.get("/api/github/branches?repo=octo/site").status_code == 400, "not connected"
    server.VAULT.set("github", "token", TOKEN)
    asked = []
    def api(path, token):
        asked.append(path)
        return [{"name": f"b{i}"} for i in range(100)] if path.endswith("&page=1") else [{"name": "feature/x"}]
    monkeypatch.setattr(server, "github_api", api)
    b = client.get("/api/github/branches?repo=octo%2Fsite.io").json()["branches"]
    assert len(b) == 101 and b[-1] == "feature/x" and asked[0].startswith("/repos/octo/site.io/branches?")
    for bad in ("", "octo", "octo/..", "octo/site/../../user", "octo/site?x=1", "../user"):
        assert client.get("/api/github/branches?repo=" + quote(bad, safe="")).status_code == 400
    assert len(asked) == 2
    server.github_forget()
