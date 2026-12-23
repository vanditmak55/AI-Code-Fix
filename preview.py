"""The live preview: runs one project at a time in its own Docker container and keeps the container's files up to date.

The project's files are COPIED into the container; nothing of this computer is shared with it, so whatever the project does in there
cannot change the working copy that gets deployed. The container has no extra rights, limited memory and processors, and cannot reach this
computer or the local network (only the internet, to install packages). This module only ever touches containers, networks and volumes
that carry its own label.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import httpx

import detect as finder
from detect import KINDS, PACKAGE, SERVICES, VERSION, detect  # noqa: F401

LABEL = "ai-code-fix.preview"
NETWORK = "ai-code-fix-preview"
PORT = finder.PORT
READY_SECONDS = 900
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".cache"}
MANIFESTS = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "pyproject.toml", "composer.json", "composer.lock", "Gemfile", "Gemfile.lock", "go.mod", "pom.xml", "Cargo.toml", "schema.prisma"}
HELPER = "python:3.12-alpine"  # small, and has the `ip` command that closes the network
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")


class PreviewError(Exception):
    pass


def docker_cmd() -> list[str] | None:
    v = os.environ.get("ACF_DOCKER", "").strip()
    if v == "none":
        return None
    if v.startswith("["):
        return json.loads(v)
    exe = shutil.which("docker")
    if exe:
        return [exe]
    for p in ("/usr/local/bin/docker", "/opt/homebrew/bin/docker", "/Applications/Docker.app/Contents/Resources/bin/docker"):
        if os.path.isfile(p):
            return [p]
    return None


def docker(*args: str, timeout: float = 60, stdin: Any = None, check: bool = True) -> str:
    exe = docker_cmd()
    if not exe:
        raise PreviewError("Docker is not installed on this computer.")
    try:
        r = subprocess.run([*exe, *args], stdin=stdin or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PreviewError("Docker did not answer in time.")
    except OSError:
        raise PreviewError("Docker could not be started.")
    out = r.stdout.decode("utf-8", "replace")
    if check and r.returncode != 0:
        raise PreviewError("Docker: " + (out.strip().splitlines() or ["failed"])[-1][:300])
    return out


def fetch(*args: str, timeout: float, stdin: bytes | None = None) -> None:
    """A Docker command that downloads. A slow or broken connection is tried again."""
    for left in (2, 1, 0):
        try:
            if stdin is None:
                docker(*args, timeout=timeout)
            else:
                with tempfile.TemporaryFile() as f:
                    f.write(stdin)
                    f.seek(0)
                    docker(*args, stdin=f, timeout=timeout)
            return
        except PreviewError as e:
            if not left or not re.search(r"timeout|timed out|TLS|reset by peer|\bEOF\b|temporary failure|connection refused|no such host|unexpected status.*5\d\d|exit code: 100", str(e), re.I):
                raise
            time.sleep(3)


_DOCKER_SEEN: dict[str, Any] = {"at": 0.0, "v": "missing"}


def docker_status(fresh: bool = False) -> str:
    """missing, stopped or ready."""
    if not fresh and _DOCKER_SEEN["at"] > time.time() - 4:
        return _DOCKER_SEEN["v"]
    v = "missing"
    if docker_cmd():
        try:
            docker("version", "--format", "{{.Server.Version}}", timeout=8)
            v = "ready"
        except PreviewError:
            v = "stopped"
    _DOCKER_SEEN.update(at=time.time(), v=v)
    return v


def boot_docker() -> None:
    """Start the Docker program that is installed here, and wait for it."""
    app, colima = Path("/Applications/Docker.app"), shutil.which("colima") or next((p for p in ("/usr/local/bin/colima", "/opt/homebrew/bin/colima") if os.path.isfile(p)), None)
    win = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Docker" / "Docker" / "Docker Desktop.exe"
    if sys.platform == "darwin" and app.exists():
        argv = ["open", "-g", "-a", "Docker"]
    elif colima:
        argv = [colima, "start"]
    elif os.name == "nt" and win.exists():
        argv = [str(win)]
    else:
        raise PreviewError("Start Docker on this computer, then try again.")
    env = {**os.environ, "PATH": os.environ.get("PATH", "") + os.pathsep + "/usr/local/bin" + os.pathsep + "/opt/homebrew/bin"}
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    for _ in range(90):
        # colima answers, and then starts Docker once more: it is only ready when its own command has ended
        if docker_status(fresh=True) == "ready" and (argv[0] != colima or p.poll() is not None):
            return
        time.sleep(2)
    raise PreviewError("Docker did not start. Open it yourself, then try again.")


# ---------------------------------------------------------------- the one running preview
def show_in_frame(head: bytes) -> bytes:
    """The head of an answer without the rules that forbid showing the page inside another one. A good site has them, and they stay in the project."""
    lines = head.split(b"\r\n")
    out = [lines[0]]
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name = name.strip().lower()
        if name == b"x-frame-options" or name == b"connection" or name == b"keep-alive":
            continue
        if name in (b"content-security-policy", b"content-security-policy-report-only"):
            value = b";".join(d for d in value.split(b";") if d.strip().split(b" ")[0].lower() not in (b"frame-ancestors", b"upgrade-insecure-requests"))
            if not value.strip():
                continue
            line = name + b":" + value
        out.append(line)
    return b"\r\n".join(out)


class Relay:
    """Between the page's frame and the project. Passes everything on as it is, live connections too, except for `show_in_frame`."""

    def __init__(self, target: int):
        relay = self

        class One(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                with contextlib.suppress(OSError):
                    relay._pass(self.request)

        class Srv(socketserver.ThreadingTCPServer):
            daemon_threads, block_on_close, request_queue_size = True, False, 64

        self.target = target
        self.srv = Srv(("127.0.0.1", 0), One)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True).start()

    def close(self) -> None:
        def go() -> None:
            self.srv.shutdown()
            self.srv.server_close()

        threading.Thread(target=go, daemon=True).start()

    @staticmethod
    def _head(s: socket.socket) -> tuple[bytes, bytes]:
        buf = b""
        while b"\r\n\r\n" not in buf:
            part = s.recv(65536)
            if not part or len(buf) > 262_144:
                raise OSError("no head")
            buf += part
        head, _, rest = buf.partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    def _pipe(a: socket.socket, b: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while part := a.recv(65536):
                b.sendall(part)
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)

    def _pass(self, client: socket.socket) -> None:
        client.settimeout(600)
        head, rest = self._head(client)
        upgrade = re.search(rb"(?im)^upgrade:", head)
        if not upgrade:  # one request per connection, so that no answer has to be counted
            head = b"\r\n".join(x for x in head.split(b"\r\n") if not re.match(rb"(?i)(connection|keep-alive):", x)) + b"\r\nConnection: close"
        with socket.create_connection(("127.0.0.1", self.target), timeout=10) as up:
            up.settimeout(600)
            up.sendall(head + b"\r\n\r\n" + rest)
            threading.Thread(target=self._pipe, args=(client, up), daemon=True).start()
            while True:
                head, rest = self._head(up)
                code = head.split(b" ", 2)[1][:3] if head.count(b" ") else b""
                if code != b"100" and code != b"103":
                    break
                client.sendall(head + b"\r\n\r\n")
                if rest:  # the real answer came along
                    more = rest
                    while b"\r\n\r\n" not in more:
                        part = up.recv(65536)
                        if not part:
                            return
                        more += part
                    head, _, rest = more.partition(b"\r\n\r\n")
                    break
            client.sendall((head if head.split(b" ", 2)[1][:3] == b"101" else show_in_frame(head) + b"\r\nConnection: close") + b"\r\n\r\n" + rest)
            self._pipe(up, client)


# What runs in the container: wait for the files, then keep the project's program going, and start it again when asked. When the program
# ends by itself, the container ends too. The container itself is never started again, because that would undo its closed network.
WAIT = """until [ -f /tmp/.go ]; do sleep 0.2; done; cd "$1" || exit 1
while :; do
  rm -f /tmp/.again
  if command -v setsid >/dev/null; then setsid sh -c "$2" & else sh -c "$2" & fi
  p=$!
  while kill -0 $p 2>/dev/null && [ ! -f /tmp/.again ]; do sleep 0.4; done
  if [ ! -f /tmp/.again ]; then wait $p; exit $?; fi
  kill -s TERM -- -$p 2>/dev/null || kill $p; sleep 0.6; kill -s KILL -- -$p 2>/dev/null; wait $p 2>/dev/null
done"""


class Previews:
    def __init__(self, instance: str, secret_file: re.Pattern, clean: Callable[[str, int], str]):
        self.instance = hashlib.sha256(instance.encode()).hexdigest()[:12]  # so two copies of the app never touch each other's containers
        self.secret_file, self.clean = secret_file, clean
        self.lock = threading.RLock()
        self.gen = 0
        self.s: dict[str, Any] = self._blank(None)
        self.hide: list[str] = []
        self.relay: Relay | None = None

    @staticmethod
    def _blank(pid: str | None, phase: str = "idle") -> dict[str, Any]:
        return {"pid": pid, "phase": phase, "step": "", "error": None, "name": None, "host_port": None, "rev": 0, "hot": False, "copied": False, "pending": [], "plan": None, "seen": 0.0, "last_logs": "", "guessed": False, "status": None, "again": 0.0, "frame": None}

    def _name(self, pid: str) -> str:
        return f"acf-preview-{self.instance}-{re.sub(r'[^a-zA-Z0-9]', '', pid)[:16]}"

    def _set(self, gen: int, **kw: Any) -> bool:
        with self.lock:
            if self.gen != gen:
                return False
            self.s.update(kw)
            return True

    def _redact(self, text: str) -> str:
        for v in self.hide:
            text = text.replace(v, "***")
        return text

    # ---- start and stop
    def start(self, pid: str, root: Path, plan: dict, env_text: str = "", boot: bool = False, _guessed: bool = False) -> None:
        check_plan(plan)
        env = parse_env(env_text)
        with self.lock:
            self.gen += 1
            self._close_relay()
            gen, old = self.gen, self.s["name"]
            self.s = {**self._blank(pid, "starting"), "step": "Starting Docker" if boot else "Getting ready", "plan": plan, "hot": bool(plan.get("hot")), "guessed": _guessed}
            self.hide = [v for v in env.values() if len(v) >= 6]
        if old:
            with contextlib.suppress(PreviewError):
                self._remove(old)
        threading.Thread(target=self._run, args=(gen, pid, root, plan, env, env_text, boot), daemon=True).start()

    def stop(self, phase: str = "stopped") -> None:
        with self.lock:
            self.gen += 1
            self._close_relay()
            name, pid = self.s["name"], self.s["pid"]
            self.s = self._blank(pid, phase if pid else "idle")
        if name:
            with contextlib.suppress(PreviewError):
                self._remove(name)

    def _close_relay(self) -> None:
        if self.relay:
            self.relay.close()
            self.relay = None

    @staticmethod
    def _remove(name: str) -> None:
        docker("rm", "-f", "-v", name, *(f"{name}-{s}" for s in SERVICES), check=False)

    def clean_up(self) -> None:
        """Remove every container this copy of the app has left behind. Only its own, found by label."""
        self.stop("idle")
        with contextlib.suppress(PreviewError):
            if docker_status() == "ready":
                ids = docker("ps", "-aq", "--filter", f"label={LABEL}={self.instance}").split()
                if ids:
                    docker("rm", "-f", *ids, check=False)

    def forget(self, pid: str) -> None:
        """The project was removed: its container and its package cache go too."""
        if self.s["pid"] == pid:
            self.stop("idle")
        with contextlib.suppress(PreviewError):
            if docker_status() == "ready":
                mine = docker("volume", "ls", "-q", "--filter", f"label={LABEL}.project={self._name(pid)}").split()
                docker("volume", "rm", "-f", *{*mine, self._name(pid) + "-cache"}, check=False)  # the first version did not label it

    def _run(self, gen: int, pid: str, root: Path, plan: dict, env: dict, env_text: str, boot: bool) -> None:
        name = f"{self._name(pid)}-{gen}"
        try:
            if boot and docker_status(fresh=True) != "ready":
                boot_docker()
            if docker_status(fresh=True) != "ready":
                raise PreviewError("Docker is not running.")
            port = int(plan["port"])
            if not docker("images", "-q", HELPER).strip():
                fetch("pull", "-q", HELPER, timeout=900)
            image = self._image(plan, lambda text: self._set(gen, step=text))
            services = [x for x in SERVICES if x in plan.get("services", [])]
            for x in services:
                if not docker("images", "-q", SERVICES[x]["image"]).strip():
                    if not self._set(gen, step=f"Downloading {SERVICES[x]['label']}. This happens once."):
                        return
                    fetch("pull", "-q", SERVICES[x]["image"], timeout=900)
            auto, _ = finder.settings(plan, self._name(pid))
            env = {**auto, **{str(k): str(v) for k, v in (plan.get("env") or {}).items()}, **env}
            self._network()
            if not self._set(gen, step="Copying the project", name=name):
                return
            # The container waits for /tmp/.go: first its way to this computer is closed and the files are copied in.
            wait = WAIT
            with tempfile.TemporaryDirectory(prefix="acf-env-") as tmp:
                envf = Path(tmp) / "env"
                envf.touch(mode=0o600)
                envf.write_text("".join(f"{k}={v}\n" for k, v in {"HOST": "0.0.0.0", "BROWSER": "none", "CI": "", "HOME": "/tmp", "npm_config_cache": "/cache/npm", "npm_config_update_notifier": "false", "PIP_CACHE_DIR": "/cache/pip", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "COMPOSER_HOME": "/tmp/composer", "COMPOSER_CACHE_DIR": "/cache/composer", "YARN_CACHE_FOLDER": "/cache/yarn", "PYTHONUNBUFFERED": "1", "NEXT_TELEMETRY_DISABLED": "1", "WATCHPACK_POLLING": "true", "CHOKIDAR_USEPOLLING": "true", "GOPATH": "/cache/go", "GOCACHE": "/cache/gobuild", "CARGO_HOME": "/cache/cargo", "BUNDLE_PATH": "/cache/bundle", "GRADLE_USER_HOME": "/cache/gradle", "NUGET_PACKAGES": "/cache/nuget", "DOTNET_CLI_HOME": "/tmp", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "SERVER_PORT": str(port), "PHP_CLI_SERVER_WORKERS": "4", **{k: v for k, v in env.items() if "\n" not in v}, "PORT": str(port)}.items()), encoding="utf-8")
                docker("run", "-d", "--name", name, "--label", f"{LABEL}={self.instance}", "--network", NETWORK, "--dns", "1.1.1.1", "--dns", "8.8.8.8",
                       "--init", "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "2g", "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "512",
                       "--log-opt", "max-size=2m", "--log-opt", "max-file=1", "--env-file", str(envf), "-v", self._volume(pid, "cache") + ":/cache",
                       *(["-v", self._volume(pid, "mysock") + ":/run/mysqld"] if "mysql" in services else []),
                       # the names a compose file usually gives its databases lead to the ones started here
                       *(a for h in ("db", "database", *SERVICES, "postgresql", "mariadb", "mongodb", "cache") for a in ("--add-host", f"{h}:127.0.0.1")), "-p", f"127.0.0.1::{port}",
                       "--entrypoint", "sh", image, "-c", wait, "sh", "/app" if plan["dir"] == "." else f"/app/{plan['dir']}", str(plan["command"]), timeout=120)
            self._close_in(name)
            for x in services:
                if not self._set(gen, step=f"Starting {SERVICES[x]['label']}"):
                    raise PreviewError("stopped")
                self._service(name, pid, root, plan, x)
            self._set(gen, step="Copying the project")
            with tempfile.TemporaryFile() as f:
                self._pack(root, f)
                f.seek(0)
                docker("cp", "-", f"{name}:/", stdin=f, timeout=600)
            with self.lock:
                if self.gen != gen:
                    raise PreviewError("stopped")
                self.s["copied"] = True
                late, self.s["pending"] = self.s["pending"], []
            for rel in late:
                self._copy_one(name, root, rel)
            self._wait_services(gen, name, services)
            docker("exec", name, "touch", "/tmp/.go")
            out = docker("port", name, f"{port}/tcp").strip().splitlines()[0]
            host_port = int(out.rsplit(":", 1)[1])
            with self.lock:
                if self.gen == gen:
                    self.relay = Relay(host_port)
            if not self._set(gen, step="Installing packages and starting" if plan["kind"] != "static" else "Starting", host_port=host_port, frame=self.relay.port if self.relay else None):
                raise PreviewError("stopped")
            self._wait_ready(gen, name, host_port, port, pid, root, plan, env_text)
        except Exception as e:
            msg = str(e) if isinstance(e, PreviewError) else "The preview could not be started."
            logs = self._logs(name)
            with contextlib.suppress(PreviewError):
                self._remove(name)
            self._set(gen, phase="error", error=msg, step="", last_logs=logs, name=None)

    def _wait_ready(self, gen: int, name: str, host_port: int, port: int, pid: str, root: Path, plan: dict, env_text: str) -> None:
        began = time.time()
        while time.time() - began < READY_SECONDS:
            if self.gen != gen:
                raise PreviewError("stopped")
            if not self._alive(name):
                raise PreviewError("The project stopped while starting. The log below says why.")
            try:
                r = httpx.get(f"http://127.0.0.1:{host_port}/", timeout=60, trust_env=False)
                self._set(gen, phase="running", step="", seen=time.time(), status=r.status_code)
                return
            except httpx.HTTPError:
                pass
            if time.time() - began > 6 and not self.s["guessed"]:
                other = self._other_port(name, port, {SERVICES[x]["port"] for x in plan.get("services", [])})
                if other:  # the project insists on its own port: start again with that one
                    if self.gen == gen:
                        self.start(pid, root, {**plan, "port": other}, env_text, _guessed=True)
                    raise PreviewError("stopped")
            time.sleep(1)
        raise PreviewError("The project did not answer in time. The log below may say why.")

    @staticmethod
    def _other_port(name: str, port: int, not_these: set[int]) -> int | None:
        with contextlib.suppress(PreviewError):
            found = {n for n, everywhere in _listening(name) if everywhere} - not_these
            if found and port not in found:
                return min(found)
        return None

    @staticmethod
    def _alive(name: str) -> bool:
        return docker("inspect", "-f", "{{.State.Running}}", name, check=False, timeout=15).strip() == "true"

    def _volume(self, pid: str, what: str) -> str:
        name = f"{self._name(pid)}-{what}"
        docker("volume", "create", "--label", f"{LABEL}.project={self._name(pid)}", name)
        return name

    @staticmethod
    def _network() -> None:
        if NETWORK not in docker("network", "ls", "--format", "{{.Name}}").split():
            docker("network", "create", "--label", f"{LABEL}=network", "-o", "com.docker.network.bridge.enable_icc=false", NETWORK, check=False)

    def _close_in(self, name: str) -> None:
        """This container reaches the internet, but not this computer or the network it is in."""
        block = " && ".join(f"ip route add blackhole {n}" for n in PRIVATE)
        docker("run", "--rm", "--network", f"container:{name}", "--user", "0", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--label", f"{LABEL}={self.instance}", "--entrypoint", "sh", HELPER, "-c", block)

    def _image(self, plan: dict, tell: Callable[[str], bool]) -> str:
        """The language's official image plus the system packages this project needs. Built once, then reused."""
        kind = KINDS[plan["kind"]]
        base = kind["image"].format(v=plan.get("version") or kind["version"])
        if plan["kind"] == "static":
            return HELPER
        packages, extensions = sorted({"git", "ca-certificates", "curl", *plan.get("packages", [])} | ({"unzip"} if plan["kind"] == "php" else set())), sorted(set(plan.get("extensions", [])))
        lines = [f"FROM {base}", "USER root", "RUN apt-get update && apt-get install -y --no-install-recommends " + " ".join(packages) + " && rm -rf /var/lib/apt/lists/*"]
        if plan["kind"] == "php":
            lines += ["COPY --from=composer:2 /usr/bin/composer /usr/bin/composer"]
            if extensions:
                lines += ["COPY --from=mlocati/php-extension-installer /usr/bin/install-php-extensions /usr/local/bin/", "RUN install-php-extensions " + " ".join(extensions)]
            lines += ["RUN printf 'mysqli.default_socket=/run/mysqld/mysqld.sock\\npdo_mysql.default_socket=/run/mysqld/mysqld.sock\\ndisplay_errors=1\\nupload_max_filesize=32M\\npost_max_size=32M\\n' > /usr/local/etc/php/conf.d/zz-preview.ini"]
        recipe = "\n".join(lines) + "\n"
        tag = "ai-code-fix-env:" + hashlib.sha256(recipe.encode()).hexdigest()[:16]
        if not docker("images", "-q", tag).strip():
            if not tell(f"Installing {kind['label']} {plan.get('version') or ''} and system packages. This can take a few minutes the first time.".replace("  ", " ")):
                raise PreviewError("stopped")
            try:  # no project files are part of this
                fetch("build", "-q", "--label", f"{LABEL}=image", "-t", tag, "-", stdin=recipe.encode(), timeout=1500)
            except PreviewError as e:
                raise PreviewError(f"The system packages could not be installed. {e}")
        return tag

    def _service(self, name: str, pid: str, root: Path, plan: dict, x: str) -> None:
        """A database that shares only the project's own network: nothing else can reach it, and it cannot reach this computer."""
        c, svc = finder.login(plan), SERVICES[x]
        env = {
            "postgres": {"POSTGRES_USER": c["user"], "POSTGRES_PASSWORD": c["password"], "POSTGRES_DB": c["name"]},
            "mysql": {"MARIADB_DATABASE": c["name"], "MARIADB_ROOT_HOST": "%", **({"MARIADB_ROOT_PASSWORD": c["password"]} if c["user"] == "root" and c["password"] else {"MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": "1"}),
                      **({"MARIADB_USER": c["user"], "MARIADB_PASSWORD": c["password"] or "app"} if c["user"] != "root" else {})},
        }.get(x, {})
        side = f"{name}-{x}"
        key = hashlib.sha256(json.dumps([c, plan.get("dump")]).encode()).hexdigest()[:8] if env else "0"
        docker("create", "--name", side, "--label", f"{LABEL}={self.instance}", "--network", f"container:{name}", "--cap-drop", "ALL", *(a for cap in ("CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER") for a in ("--cap-add", cap)),
               "--security-opt", "no-new-privileges", "--memory", "768m", "--pids-limit", "256", "--log-opt", "max-size=2m", *(a for k, v in env.items() for a in ("-e", f"{k}={v}")),
               "-v", f"{self._volume(pid, x + '-' + key)}:{svc['data']}", *(["-v", self._volume(pid, "mysock") + ":/run/mysqld"] if x == "mysql" else []), svc["image"])
        sql = plan.get("dump")
        if sql and env and (root / sql).is_file():
            with tempfile.TemporaryFile() as f:
                with tarfile.open(fileobj=f, mode="w") as tar:
                    full = root / sql
                    with full.open("rb") as src:
                        tar.addfile(self._entry("docker-entrypoint-initdb.d/project.sql", full.stat().st_size), src)
                f.seek(0)
                docker("cp", "-", f"{side}:/", stdin=f, timeout=300)
        docker("start", side)

    def _wait_services(self, gen: int, name: str, services: list[str]) -> None:
        want, began = {SERVICES[x]["port"]: x for x in services}, time.time()
        while want and time.time() - began < 180:
            if self.gen != gen:
                raise PreviewError("stopped")
            for x in list(want.values()):
                if not self._alive(f"{name}-{x}"):
                    raise PreviewError(f"{SERVICES[x]['label']} did not start. " + (self._logs(f"{name}-{x}").strip().splitlines() or [""])[-1][:200])
            for n, _ in _listening(name):
                want.pop(n, None)
            if want:
                time.sleep(0.5)
        if want:
            raise PreviewError("The database did not start in time.")

    # ---- making the finished version of a project
    def build(self, pid: str, root: Path, plan: dict, install: str, command: str, outs: list[str], env: dict[str, str], settings: list[str], to: Path, tell: Callable[[str], None], cancel: threading.Event) -> str:
        """Run the project's own build in a container of its own and copy the folders it made into `to`. Returns what the build said.
        The project's settings files go in after its packages were installed, so that the packages' install scripts never see them."""
        check_plan({**plan, "command": command or "x"})

        def step(text: str) -> bool:
            if cancel.is_set():
                raise PreviewError("Stopped.")
            tell(text)
            return True

        if docker_status(fresh=True) == "stopped":
            step("Starting Docker")
            boot_docker()
        if docker_status(fresh=True) != "ready":
            raise PreviewError("Docker is needed to build this project, and it is not running.")
        if not docker("images", "-q", HELPER).strip():
            fetch("pull", "-q", HELPER, timeout=900)
        image, name, work = self._image(plan, step), f"acf-build-{self.instance}-{uuid.uuid4().hex[:8]}", "/app" if plan["dir"] == "." else f"/app/{plan['dir']}"
        hide = [v for v in env.values() if len(v) >= 6]
        said = ""
        self._network()
        step("Copying the project")
        try:
            docker("run", "-d", "--name", name, "--label", f"{LABEL}={self.instance}", "--network", NETWORK, "--dns", "1.1.1.1", "--dns", "8.8.8.8", "--init", "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--memory", "4g", "--memory-swap", "4g", "--cpus", "2", "--pids-limit", "1024", "-v", self._volume(pid, "cache") + ":/cache", "--entrypoint", "sleep", image, "7200", timeout=120)
            self._close_in(name)
            with tempfile.TemporaryFile() as f:
                self._pack(root, f)
                f.seek(0)
                docker("cp", "-", f"{name}:/", stdin=f, timeout=600)
            base = {"HOME": "/tmp", "npm_config_cache": "/cache/npm", "npm_config_update_notifier": "false", "COMPOSER_HOME": "/cache/composer", "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "NEXT_TELEMETRY_DISABLED": "1", "CI": ""}
            for text, cmd, extra in (("Installing the project's packages", install, {}), ("Building the project", command, env)):
                if not cmd.strip():
                    continue
                step(text)
                if cmd is command:
                    for rel in settings:
                        self._copy_one(name, root, rel)
                code, out = self._exec(name, work, cmd, {**base, **extra}, cancel)
                for v in hide:
                    out = out.replace(v, "***")
                said = self.clean(out[-12000:], 12000)
                if code:
                    e = PreviewError(f"{text} did not work.")
                    e.log = said  # type: ignore[attr-defined]
                    raise e
            step("Taking the finished files")
            for out in outs:
                if not self._take(name, f"{work}/{out}", to / out):
                    e = PreviewError(f"The build finished, but it made no folder called {out}.")
                    e.log = said  # type: ignore[attr-defined]
                    raise e
            return said
        finally:
            with contextlib.suppress(PreviewError):
                docker("rm", "-f", "-v", name, check=False)

    @staticmethod
    def _exec(name: str, work: str, cmd: str, env: dict[str, str], cancel: threading.Event, seconds: int = 1800) -> tuple[int, str]:
        with tempfile.TemporaryDirectory(prefix="acf-env-") as tmp, tempfile.TemporaryFile() as out:
            envf = Path(tmp) / "env"
            envf.touch(mode=0o600)
            envf.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
            p = subprocess.Popen([*(docker_cmd() or ["docker"]), "exec", "-w", work, "--env-file", str(envf), name, "sh", "-c", cmd], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
            end = time.time() + seconds
            while p.poll() is None:
                if cancel.is_set() or time.time() > end:
                    p.kill()
                    p.wait()
                    raise PreviewError("Stopped." if cancel.is_set() else f"The build took longer than {seconds // 60} minutes.")
                time.sleep(0.2)
            out.seek(0, 2)
            out.seek(max(0, out.tell() - 60_000))
            return p.returncode, re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\r", "", out.read().decode("utf-8", "replace"))

    @staticmethod
    def _take(name: str, folder: str, to: Path) -> bool:
        """Copy a folder out of the container. Only plain files, and only to where they belong."""
        with tempfile.TemporaryFile() as f:
            r = subprocess.run([*(docker_cmd() or ["docker"]), "cp", f"{name}:{folder}", "-"], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.DEVNULL, timeout=900)
            if r.returncode:
                return False
            f.seek(0)
            total = 0
            with tarfile.open(fileobj=f) as tar:
                for m in tar:
                    parts = m.name.split("/")[1:]
                    if not m.isfile() or not parts or any(p in ("", ".", "..") or "\\" in p or "\0" in p for p in parts):
                        continue
                    total += m.size
                    if total > 2 * 1024**3:
                        raise PreviewError("The build made more than 2 GB of files.")
                    t = to.joinpath(*parts)
                    t.parent.mkdir(parents=True, exist_ok=True)
                    with t.open("wb") as o:
                        shutil.copyfileobj(tar.extractfile(m), o)
        return to.is_dir()

    # ---- files
    def _allowed(self, rel: str) -> bool:
        return not self.secret_file.search(rel) and not SKIP & set(rel.split("/")[:-1])

    @staticmethod
    def _entry(name: str, size: int = 0, folder: bool = False, mode: int = 0o644) -> tarfile.TarInfo:
        t = tarfile.TarInfo(name)
        t.uid = t.gid = 1000
        t.size, t.mtime = size, int(time.time())
        t.type, t.mode = (tarfile.DIRTYPE, 0o755) if folder else (tarfile.REGTYPE, mode)
        return t

    def _pack(self, root: Path, out: Any) -> None:
        with tarfile.open(fileobj=out, mode="w") as tar:
            for d in ("app", "cache"):
                tar.addfile(self._entry(d, folder=True))
            for base, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if d not in SKIP and not (Path(base) / d).is_symlink()]
                rel = Path(base).relative_to(root).as_posix()
                if rel != ".":
                    tar.addfile(self._entry("app/" + rel, folder=True))
                for f in files:
                    full = Path(base) / f
                    r = full.relative_to(root).as_posix()
                    if full.is_file() and not full.is_symlink() and self._allowed(r):
                        data = full.read_bytes()
                        tar.addfile(self._entry("app/" + r, len(data), mode=0o755 if os.access(full, os.X_OK) else 0o644), io.BytesIO(data))

    def _copy_one(self, name: str, root: Path, rel: str) -> None:
        full = root / rel
        if not full.is_file():
            docker("exec", name, "rm", "-f", "--", "/app/" + rel, check=False)
            return
        data = full.read_bytes()
        with tempfile.TemporaryFile() as f:
            with tarfile.open(fileobj=f, mode="w") as tar:
                parts = rel.split("/")
                for i in range(1, len(parts)):
                    tar.addfile(self._entry("app/" + "/".join(parts[:i]), folder=True))
                tar.addfile(self._entry("app/" + rel, len(data), mode=0o755 if os.access(full, os.X_OK) else 0o644), io.BytesIO(data))
            f.seek(0)
            docker("cp", "-", f"{name}:/", stdin=f)

    @staticmethod
    def _loads_once(plan: dict, rel: str) -> bool:
        """Does the project have to start again to notice this file? Not when it watches its files itself, and not for pages, styles and pictures."""
        if plan.get("hot") or plan.get("kind") in ("php", "static") or re.search(r"\b(watch|nodemon|rails)\b|\bdev\b(?<!=dev)|\bvite\b(?! (build|preview))|--(reload|watch|debug)\b", str(plan.get("command"))):
            return False
        return bool(re.search(r"\.(m?js|cjs|jsx?|tsx?|py|rb|go|java|kt|rs|cs|json|ya?ml|toml)$", rel)) and not re.search(r"(^|/)(public|static|assets|www)/", rel)

    def _again(self, gen: int, name: str) -> None:
        """Start the project's own program again inside its container. Several changes in a row are taken together."""
        with self.lock:
            running, self.s["again"] = self.s["again"], time.time() + 1.2
        if running:
            return

        def go() -> None:
            try:
                while self.gen == gen:
                    while time.time() < (at := self.s["again"]):
                        time.sleep(0.1)
                    docker("exec", name, "touch", "/tmp/.again", check=False)
                    end = time.time() + 120
                    while self.gen == gen and time.time() < end and docker("exec", name, "sh", "-c", "[ -f /tmp/.again ] && echo yes", check=False).strip() == "yes":
                        time.sleep(0.3)
                    while self.gen == gen and time.time() < end and self._alive(name):
                        with contextlib.suppress(httpx.HTTPError):
                            self._set(gen, status=httpx.get(f"http://127.0.0.1:{self.s['host_port']}/", timeout=30, trust_env=False).status_code)
                            break
                        time.sleep(0.4)
                    with self.lock:
                        if self.gen != gen or self.s["again"] == at:
                            return
            except PreviewError:
                pass
            finally:
                with self.lock:
                    if self.gen == gen:
                        self.s.update(again=0.0, rev=self.s["rev"] + 1, seen=0.0)

        threading.Thread(target=go, daemon=True).start()

    def settled(self, pid: str, seconds: float = 90) -> bool:
        """Wait until the last changes are really what the preview shows."""
        end = time.time() + seconds
        while self.s["pid"] == pid and (self.s["phase"] == "starting" or self.s["again"]) and time.time() < end:
            time.sleep(0.2)
        return self.state(pid)["phase"] == "running"

    def sync(self, pid: str, root: Path, rel: str, env_text: str = "") -> None:
        """A fix was applied or undone: put that file in the running project too."""
        with self.lock:
            s = self.s
            if s["pid"] != pid or s["phase"] not in ("starting", "running", "error") or not self._allowed(rel):
                return
            restart = s["phase"] == "error" or (s["copied"] and rel.split("/")[-1] in MANIFESTS)
            plan, name = s["plan"], s["name"]
            if not restart and not s["copied"]:
                s["pending"].append(rel)
                return
        if restart:
            self.start(pid, root, plan, env_text)
            return
        with contextlib.suppress(PreviewError):
            self._copy_one(name, root, rel)
        with self.lock:
            gen = self.gen
            if self.s["name"] == name:
                self.s["rev"] += 1
        if self.s["name"] == name and s["phase"] == "running" and self._loads_once(plan, rel):
            self._again(gen, name)

    # ---- looking at it
    def _logs(self, name: str | None) -> str:
        if not name:
            return ""
        try:
            raw = docker("logs", "--tail", "200", name, check=False, timeout=15)
        except PreviewError:
            return ""
        if "No such container" in raw[:200]:
            return ""
        raw = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\r", "", raw)
        return self.clean(self._redact(raw)[-12000:], 12000)

    def logs(self, pid: str) -> str:
        s = self.s
        return "" if s["pid"] != pid else (self._logs(s["name"]) or s["last_logs"])

    def state(self, pid: str) -> dict:
        with self.lock:
            s = dict(self.s)
            gen = self.gen
        if s["pid"] != pid:
            s = self._blank(pid)
        elif s["phase"] == "running" and s["seen"] < time.time() - 3:
            try:
                alive = self._alive(s["name"])
            except PreviewError:
                alive = False
            if alive:
                self._set(gen, seen=time.time())
            else:
                gone = {"phase": "error", "error": "The project stopped running.", "last_logs": self._logs(s["name"])}
                s.update(gone)
                self._set(gen, **gone)
        return {"phase": s["phase"], "step": s["step"], "error": s["error"], "rev": s["rev"], "hot": s["hot"], "status": s["status"], "url": f"http://127.0.0.1:{s['frame'] or s['host_port']}" if s["phase"] == "running" else None, "run": gen if s["pid"] == pid else 0}

    def look(self, pid: str, path: str) -> dict:
        """What the AI may see: is it running, what does the log say, and what does one page answer."""
        st = self.state(pid)
        out: dict[str, Any] = {"state": st["phase"], "error": st["error"], "log": self.logs(pid)[-4000:]}
        if st["url"]:
            if not path.startswith("/") or path.startswith("//"):
                path = "/" + path.lstrip("/")
            try:
                r = httpx.get(st["url"] + path, timeout=20, follow_redirects=False, trust_env=False)
                out["page"] = {"path": path, "status": r.status_code, "location": r.headers.get("location"), "type": r.headers.get("content-type"), "body": self.clean(self._redact(r.text)[:8000], 8000)}
            except (httpx.HTTPError, httpx.InvalidURL):
                out["page"] = {"path": path, "error": "The page did not answer."}
        return out


def _listening(name: str) -> list[tuple[int, bool]]:
    """The ports something listens on in the container, and whether they can be reached from outside it."""
    out = []
    for line in docker("exec", name, "cat", "/proc/net/tcp", "/proc/net/tcp6", check=False).splitlines():
        p = line.split()
        if len(p) > 3 and p[3] == "0A" and ":" in p[1]:
            addr, num = p[1].rsplit(":", 1)
            out.append((int(num, 16), not addr.strip("0")))
    return out


def check_plan(plan: dict) -> None:
    """Everything that ends up in a Docker command is checked here, whoever wrote it."""
    if plan.get("kind") not in KINDS:
        raise PreviewError("Choose what the project is written in: " + ", ".join(KINDS) + ".")
    if plan.get("version") and not VERSION.fullmatch(str(plan["version"])):
        raise PreviewError("The version must be a number, such as 20 or 3.12.")
    cmd = str(plan.get("command") or "")
    if not cmd.strip() or len(cmd) > 3000 or "\0" in cmd:
        raise PreviewError("Give the command that starts this project.")
    if not isinstance(plan.get("port"), int) or not 1024 <= plan["port"] <= 65535:
        raise PreviewError("The port must be a number from 1024 to 65535.")
    if not all(isinstance(p, str) and PACKAGE.fullmatch(p) for p in plan.get("packages", [])) or len(plan.get("packages", [])) > 60:
        raise PreviewError("Those system package names are not valid.")
    if not all(isinstance(p, str) and re.fullmatch(r"[a-z0-9_]{1,40}", p) for p in plan.get("extensions", [])) or len(plan.get("extensions", [])) > 60:
        raise PreviewError("Those PHP extension names are not valid.")
    if any(x not in SERVICES for x in plan.get("services", [])):
        raise PreviewError("The databases can be: " + ", ".join(SERVICES) + ".")
    if any(not isinstance(v, str) or not finder.SAFE.fullmatch(v) for v in (plan.get("db") or {}).values()):
        raise PreviewError("The database name or login has characters that are not allowed.")
    if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k)) or "\n" in str(v) for k, v in (plan.get("env") or {}).items()):
        raise PreviewError("Those setting names are not valid.")


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip().removeprefix("export ")
        if not line or line.startswith("#"):
            continue
        k, sep, v = line.partition("=")
        k, v = k.strip(), v.strip()
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            raise PreviewError("Write the values one per line, as NAME=value.")
        if len(v) > 1 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k] = v
    return out
