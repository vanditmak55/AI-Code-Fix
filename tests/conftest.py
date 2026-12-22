import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402

os.environ["ACF_DOCKER"] = "none"  # the tests never touch the real Docker
CONTROL_PORT = 8001  # the guard is built around this port, so the tests use the real one


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), "-c", "user.email=t@t", "-c", "user.name=t", *args], check=True, capture_output=True)


BUGGY_APP = '''const express = require('express');
const mysql = require('mysql');
const app = express();
const ADMIN_PASSWORD = "hunter2-prod";

app.get('/user', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id, (err, rows) => {
    res.send("<h1>" + req.query.name + "</h1>");
  });
});

app.get('/run', (req, res) => {
  eval(req.query.code);
});

function add(a, b) {
  return a - b;
}

module.exports = { add };
'''


def make_bug_repo(base: Path) -> Path:
    """A small repository with deliberate bugs, and the awkward files a real one has."""
    repo = base / "buggy-repo"
    (repo / "src").mkdir(parents=True)
    (repo / "node_modules" / "left-pad").mkdir(parents=True)
    (repo / "app.js").write_text(BUGGY_APP, encoding="utf-8", newline="\n")
    (repo / "src" / "util.js").write_text('function a() { console.log("debug"); }\nfunction b() { console.log("debug"); }\n', encoding="utf-8", newline="\n")
    (repo / "src" / "page.html").write_text("<h1>Hello</h1>\n", encoding="utf-8", newline="\n")
    (repo / "windows.txt").write_bytes(b"first line\r\nsecond line\r\nthird line\r\n")
    (repo / ".env").write_text("DB_PASSWORD=supersecret-from-env\n", encoding="utf-8")
    (repo / "deploy.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256)))
    (repo / "node_modules" / "left-pad" / "index.js").write_text("module.exports = 1;\n")
    (repo / "README.md").write_text("# Buggy\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    return repo


@pytest.fixture()
def env(tmp_path):
    """A fresh app: its own data folder, empty vault, a free MCP port."""
    server.VAULT = server.Vault()
    server.configure(tmp_path / "data", control_port=CONTROL_PORT, mcp_port=free_port())
    server.MCP = None
    server._BUSY.clear()
    server._CLAUDE_CACHE.clear()
    os.environ.pop("ACF_CLAUDE_BIN", None)
    return tmp_path


@pytest.fixture()
def repo(env):
    return make_bug_repo(env)


class Client:
    """Talks to the control API in-process, the way the page does (right Host and JSON headers)."""

    def __init__(self):
        self.app = server.build_control_app()

    def _c(self, headers=None):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=f"http://127.0.0.1:{CONTROL_PORT}", headers={"content-type": "application/json", **(headers or {})}, timeout=60)

    def request(self, method, path, body=None, headers=None):
        async def go():
            async with self._c(headers) as c:
                return await c.request(method, path, content=json.dumps(body) if body is not None else None)

        return asyncio.run(go())

    def get(self, path, headers=None):
        return self.request("GET", path, headers=headers)

    def post(self, path, body=None, headers=None):
        return self.request("POST", path, body if body is not None else {}, headers)

    def stream(self, path, body):
        """Post to a streaming endpoint and return the list of events."""

        async def go():
            async with self._c() as c:
                async with c.stream("POST", path, content=json.dumps(body)) as r:
                    if r.status_code != 200:
                        await r.aread()
                        return r.status_code, [json.loads(r.text)]
                    out = []
                    async for line in r.aiter_lines():
                        if line.strip():
                            out.append(json.loads(line))
                    return 200, out

        return asyncio.run(go())


@pytest.fixture()
def client(env):
    return Client()


def new_project(client, repo, **over):
    body = {"name": "Buggy", "repo_url": str(repo), "branch": "", "deploy": {"protocol": "local", "remote_dir": str(repo.parent / "site")}}
    body.update(over)
    r = client.post("/api/projects", body)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture()
def project(client, repo):
    return new_project(client, repo)


class McpServerThread:
    """The real MCP server on a real port, so tests can talk to it like a connector does."""

    def __init__(self):
        self.port = server.CFG["mcp_port"]
        cfg = uvicorn.Config(server.ensure_mcp().streamable_http_app(), host="127.0.0.1", port=self.port, log_level="warning")
        self.srv = uvicorn.Server(cfg)
        self.t = threading.Thread(target=self.srv.run, daemon=True)

    def __enter__(self):
        self.t.start()
        for _ in range(100):
            if self.srv.started:
                return self
            time.sleep(0.05)
        raise RuntimeError("MCP server did not start")

    def __exit__(self, *a):
        self.srv.should_exit = True
        self.t.join(10)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/mcp"


@pytest.fixture()
def mcp_server(env):
    with McpServerThread() as m:
        yield m


def mcp_call(url, name, args):
    """Call a tool the way Claude.ai would: over streamable HTTP. Returns (is_error, text)."""
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def go():
        async with streamable_http_client(url) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                res = await s.call_tool(name, args)
                return res.isError, "\n".join(getattr(b, "text", "") for b in res.content)

    return asyncio.run(go())


def mcp_list(url):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def go():
        async with streamable_http_client(url) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                return (await s.list_tools()).tools

    return asyncio.run(go())
