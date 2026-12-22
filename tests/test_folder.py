"""A project from a folder on this computer: the system's folder window, and a copy that leaves secrets out."""
import json
import sys

import pytest

import server



def body(folder, tmp):
    return {"name": "local", "folder": str(folder), "deploy": {"protocol": "local", "remote_dir": str(tmp / "out")}}


def copied(pid):
    root = server.CFG["work"] / pid
    return {rel for _, rel in server.walk_files(root, skip={".git"})}


def plain(tmp_path):
    f = tmp_path / "my site"
    (f / "vendor").mkdir(parents=True)
    (f / "node_modules/x").mkdir(parents=True)
    for rel, text in {"app.js": "a\n", "vendor/lib.php": "<?php\n", "node_modules/x/i.js": "", ".env": "KEY=topsecret\n", "server.key": "k"}.items():
        (f / rel).write_text(text)
    (f / "link").symlink_to("/etc/hosts")
    return f


def test_a_plain_folder_is_copied_without_secrets_and_the_original_is_untouched(client, tmp_path):
    f = plain(tmp_path)
    before = sorted((p.relative_to(f).as_posix(), p.lstat().st_mtime_ns) for p in f.rglob("*"))
    r = client.post("/api/projects", body(f, tmp_path))
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["left_out"] == 2 and p["branch"] == "" and copied(p["id"]) == {"app.js", "vendor/lib.php"}
    server.tool_propose_fix(p["id"], "app.js", "a\n", "b\n", "x")
    client.post("/api/fixes/1/approve")
    assert (server.CFG["work"] / p["id"] / "app.js").read_text() == "b\n"
    assert before == sorted((q.relative_to(f).as_posix(), q.lstat().st_mtime_ns) for q in f.rglob("*"))
    assert client.post(f"/api/projects/{p['id']}/deploy").json()["ok"] and not (tmp_path / "out/.env").exists()


def test_a_git_folder_keeps_uncommitted_work_and_leaves_ignored_files_out(client, repo, tmp_path):
    (repo / ".gitignore").write_text("ignored.txt\n")
    (repo / "ignored.txt").write_text("x")
    (repo / "new file.txt").write_text("not committed")
    (repo / "README.md").unlink()
    p = client.post("/api/projects", body(repo, tmp_path)).json()
    got = copied(p["id"])
    assert p["branch"] == "main" and "new file.txt" in got and not got & {"ignored.txt", "README.md", ".env", "deploy.key"}


@pytest.mark.parametrize("bad", ["relative/x", "/", "~", "/no/such/folder"])
def test_wrong_folders_are_refused(client, tmp_path, bad):
    assert client.post("/api/projects", body(bad, tmp_path)).status_code == 400


def test_too_large_or_empty_leaves_nothing_behind(client, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    assert "no files" in client.post("/api/projects", body(tmp_path / "empty", tmp_path)).json()["error"]
    monkeypatch.setattr(server, "FOLDER_MAX_FILES", 1)
    assert "too large" in client.post("/api/projects", body(plain(tmp_path), tmp_path)).json()["error"]
    assert not list(server.CFG["work"].iterdir()) and client.get("/api/state").json()["projects"] == []


def test_the_folder_window(client, env, monkeypatch):
    def window(code):
        monkeypatch.setenv("ACF_PICKER", json.dumps([sys.executable, "-c", code]))
        return client.post("/api/folder/pick")
    assert window("print('/tmp/my site')").json() == {"path": "/tmp/my site"}
    assert window("import sys; sys.exit('execution error: User canceled. (-128)')").json() == {"path": None}
