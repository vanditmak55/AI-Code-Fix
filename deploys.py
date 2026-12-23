"""Puts a project on its live site without surprises.

compare  looks at the live files and says what would change. It writes nothing.
send     keeps a copy of every live file it is about to touch, uploads the new ones beside them under names nobody can guess, and only then
         puts them in place. When something fails, the live site is as it was before.
undo     puts the kept copies back.

A file is known by its git id, so the live files can be compared with every version the project has ever had.
"""
from __future__ import annotations

import base64
import contextlib
import difflib
import errno
import ftplib
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import shutil
import ssl
import stat
import threading
import time
from pathlib import Path
from typing import Any, Callable

import paramiko

MEDIA = re.compile(r"\.(png|jpe?g|gif|webp|avif|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp[34]|m4[av]|webm|mov|avi|ogg|wav|pdf|zip|gz|rar|7z|psd)$", re.I)
KEEP = 10  # so many earlier deploys can be undone
TMP = ".acf-"


class DeployError(Exception):
    """Something the person should read."""


class Untouched(DeployError):
    """It stopped before anything on the live site was changed."""


def git_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def plain_id(data: bytes) -> str:
    """The id without the difference between Windows and Linux line ends. Some FTP programs change those."""
    return git_id(data.replace(b"\r\n", b"\n")) if b"\0" not in data[:8000] else git_id(data)


# ============================================================================ the places a project can go to
class Remote:
    """Paths are relative to the folder the person chose, with forward slashes."""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def close(self) -> None:
        pass

    def folder(self, at: str, want: set[str]) -> dict[str, tuple[int | None, Any]] | None:
        """Size and time of the files in a folder, or None when there is no such folder. `want` are the names that matter."""
        raise NotImplementedError

    def read(self, rel: str) -> bytes | None:
        raise NotImplementedError

    def write(self, rel: str, data: bytes) -> None:
        raise NotImplementedError

    def rename(self, a: str, b: str) -> None:
        raise NotImplementedError

    def remove(self, rel: str) -> None:
        raise NotImplementedError

    def in_place(self, rel: str) -> bool:
        """Is this a link to a file that lies elsewhere? Then it is written through, not replaced."""
        return False

    def same_rights(self, tmp: str, rel: str) -> None:
        pass

    def refused(self, e: Exception) -> bool:
        """May this name not be written here? (Anything else, such as a lost line or a full disk, is a reason to stop.)"""
        return isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EPERM)


class Local(Remote):
    def __init__(self, d: dict, not_in: Path):
        dest = Path(d["remote_dir"])
        if not dest.is_absolute() or len(dest.parts) <= 1:
            raise DeployError("For a local folder, give a full path such as C:\\sites\\mysite.")
        if not_in.resolve() in [dest.resolve(), *dest.resolve().parents]:
            raise DeployError("The target cannot be inside the app's own workspaces.")
        self.dest = dest

    def folder(self, at, want):
        try:
            with os.scandir(self.dest / at) as it:
                out = {}
                for e in it:
                    if e.name in want and e.is_file():
                        s = e.stat()
                        out[e.name] = (s.st_size, s.st_mtime_ns)
                return out
        except (FileNotFoundError, NotADirectoryError):
            return None

    def read(self, rel):
        try:
            return (self.dest / rel).read_bytes()
        except (FileNotFoundError, NotADirectoryError):
            return None

    def write(self, rel, data):
        t = self.dest / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_bytes(data)

    def rename(self, a, b):
        os.replace(self.dest / a, self.dest / b)

    def remove(self, rel):
        (self.dest / rel).unlink(missing_ok=True)

    def in_place(self, rel):
        return (self.dest / rel).is_symlink()

    def same_rights(self, tmp, rel):
        with contextlib.suppress(OSError):
            shutil.copymode(self.dest / rel, self.dest / tmp)


def load_pkey(text: str, passphrase: str | None):
    last: Exception | None = None
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase)
        except Exception as e:  # try the next key type
            last = e
    raise DeployError("The private key could not be read" + (" (wrong passphrase?)" if last else "") + ".")


class TofuPolicy(paramiko.MissingHostKeyPolicy):
    """Trust the server's host key the first time, then require the same key (stored as a fingerprint, no secret)."""

    def __init__(self, stored: str | None, trust: Callable[[str], None]):
        self.stored, self.trust = stored, trust

    def missing_host_key(self, client, hostname, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if not self.stored:
            self.trust(fp)
        elif self.stored != fp:
            raise paramiko.SSHException(f"The server's host key has changed (expected {self.stored}, got {fp}). Nothing was uploaded.")


class Sftp(Remote):
    def __init__(self, d: dict, login: dict, trust: Callable[[str], None]):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(TofuPolicy(d.get("host_key"), trust))
        kw: dict[str, Any] = dict(hostname=d["host"], port=int(d["port"]), username=d["user"], timeout=20, banner_timeout=20, auth_timeout=20, allow_agent=False, look_for_keys=False)
        if login.get("key"):
            kw["pkey"] = load_pkey(login["key"], login.get("passphrase"))
        elif login.get("password"):
            kw["password"] = login["password"]
        else:
            raise DeployError("The server password or key is not in memory. Enter it again on the Deploy panel.")
        self.client.connect(**kw)
        self.client.get_transport().set_keepalive(20)
        self.sftp = self.client.open_sftp()
        self.sftp.get_channel().settimeout(120)
        self.base = d["remote_dir"].rstrip("/")
        self._made: set[str] = set()

    def _at(self, rel: str) -> str:
        return f"{self.base}/{rel}" if rel else (self.base or "/")

    def _alive(self) -> bool:
        t = self.client.get_transport()
        return bool(t and t.is_active())

    def _there(self, rel: str) -> bool:
        try:
            self.sftp.stat(self._at(rel))
            return True
        except IOError as e:
            if e.errno == errno.ENOENT:
                return False
            raise

    def _mkdirs(self, path: str) -> None:
        if path in self._made or path in ("", "/", "."):
            return
        parent = path.rsplit("/", 1)[0] if "/" in path.strip("/") or path.startswith("/") else ""
        if parent and parent != path:
            self._mkdirs(parent)
        try:
            self.sftp.stat(path)
        except IOError:
            self.sftp.mkdir(path)
        self._made.add(path)

    def folder(self, at, want):
        try:
            found = self.sftp.listdir_attr(self._at(at))
        except IOError as e:
            if e.errno in (errno.ENOENT, errno.ENOTDIR) or (self._alive() and not self._there(at)):  # some servers only say "Failure"
                return None
            raise
        out = {}
        for a in found:
            if a.filename in want:
                if a.st_mode is not None and stat.S_ISLNK(a.st_mode):
                    try:
                        a2 = self.sftp.stat(self._at(f"{at}/{a.filename}" if at else a.filename))
                    except IOError:
                        a2 = None  # it leads nowhere
                    if a2 is None:
                        continue
                    a.st_mode, a.st_size, a.st_mtime = a2.st_mode, a2.st_size, a2.st_mtime
                if a.st_mode is None or stat.S_ISREG(a.st_mode):
                    out[a.filename] = (a.st_size, a.st_mtime)
        return out

    def read(self, rel):
        buf = io.BytesIO()
        try:
            self.sftp.getfo(self._at(rel), buf)
        except IOError as e:
            if e.errno in (errno.ENOENT, errno.ENOTDIR):
                return None
            raise
        return buf.getvalue()

    def write(self, rel, data):
        path = self._at(rel)
        self._mkdirs(path.rsplit("/", 1)[0])
        self.sftp.putfo(io.BytesIO(data), path)  # checks the size afterwards

    def rename(self, a, b):
        a, b = self._at(a), self._at(b)
        try:
            self.sftp.posix_rename(a, b)
        except IOError:  # older servers only rename to a name that is free
            with contextlib.suppress(IOError):
                self.sftp.remove(b)
            self.sftp.rename(a, b)

    def remove(self, rel):
        try:
            self.sftp.remove(self._at(rel))
        except IOError as e:
            if e.errno != errno.ENOENT:
                raise

    def in_place(self, rel):
        try:
            return stat.S_ISLNK(self.sftp.lstat(self._at(rel)).st_mode or 0)
        except IOError:
            return False

    def same_rights(self, tmp, rel):
        with contextlib.suppress(IOError):
            mode = self.sftp.stat(self._at(rel)).st_mode
            if mode:
                self.sftp.chmod(self._at(tmp), stat.S_IMODE(mode))

    def run(self, script: str, seconds: float = 600, most: int = 2_000_000) -> tuple[int | None, str]:
        """Run a shell script on the server. Returns its exit code (None: it took too long and was stopped) and what it said."""
        with self.client.get_transport().open_session(timeout=20) as ch:
            ch.set_combine_stderr(True)
            ch.exec_command("sh -c " + shlex.quote("echo acf-pid:$$\n" + script))
            ch.shutdown_write()
            ch.settimeout(1)
            out, end, quiet = b"", time.monotonic() + seconds, 0
            while time.monotonic() < end and quiet < 2:
                try:
                    data = ch.recv(65536)
                    if not data:
                        break
                    out, quiet = (out + data)[-most:] if len(out) > most else out + data, 0
                except TimeoutError:
                    quiet += ch.exit_status_ready()  # it has ended, but something it started still holds the line
            else:
                if not ch.exit_status_ready():
                    pid = re.search(rb"acf-pid:(\d+)", out)
                    if pid:
                        self.run(f"pkill -TERM -P {int(pid[1])}; kill {int(pid[1])}", 20)
                    return None, out.decode("utf-8", "replace")
            ch.settimeout(20)
            end = time.monotonic() + 20
            while not ch.exit_status_ready() and time.monotonic() < end:
                time.sleep(0.05)
            code = ch.recv_exit_status() if ch.exit_status_ready() else 1
            return code, re.sub(r"^acf-pid:\d+\n", "", out.decode("utf-8", "replace"))

    def close(self):
        for c in (getattr(self, "sftp", None), self.client):
            with contextlib.suppress(Exception):
                c.close()


class Ftp(Remote):
    def __init__(self, d: dict, login: dict):
        if not login.get("password"):
            raise DeployError("The server password is not in memory. Enter it again on the Deploy panel.")
        if d["protocol"] == "ftps":
            ctx = ssl.create_default_context() if d.get("verify_tls", True) else ssl._create_unverified_context()
            self.ftp: ftplib.FTP = ftplib.FTP_TLS(timeout=30, context=ctx)
        else:
            self.ftp = ftplib.FTP(timeout=30)
        self.ftp.connect(d["host"], int(d["port"]))
        self.ftp.login(d["user"], login["password"])
        if d["protocol"] == "ftps":
            self.ftp.prot_p()
        self.root = self.ftp.pwd()
        self.base = d["remote_dir"].strip()
        self._cur: str | None = None
        self._mlsd = True

    def _cd(self, folder: str, make: bool = True) -> None:
        if folder == self._cur:
            return
        self._cur = None
        # "/" (or empty) means "the folder you land in after logging in"; /var/www/html means that exact folder
        start = "/" if self.base.startswith("/") and self.base.strip("/") else self.root
        self.ftp.cwd(start)
        for part in [p for p in folder.split("/") if p]:
            try:
                self.ftp.cwd(part)
            except ftplib.error_perm:
                if not make:
                    raise
                self.ftp.mkd(part)
                self.ftp.cwd(part)
        self._cur = folder

    def _go(self, rel: str, make: bool = False) -> str:
        """Into the folder of this file. Returns the file's own name."""
        folder, _, name = rel.rpartition("/")
        self._cd("/".join(p for p in (self.base.strip("/"), folder) if p), make)
        return name

    @staticmethod
    def _code(e: Exception) -> str:
        return str(e)[:3]

    def _size(self, name: str) -> int | None:
        """The size of a file here. None: the server does not say. Raises error_perm 550 when there is none."""
        self.ftp.voidcmd("TYPE I")
        try:
            return self.ftp.size(name)
        except ftplib.error_perm as e:
            if self._code(e) in ("500", "501", "502", "504"):
                return None
            raise

    def _stat(self, name: str, listed: set[str] | None) -> tuple[int | None, Any] | None:
        try:
            size = self._size(name)
        except ftplib.error_perm:
            return (None, None) if listed and name in listed else None
        if size is None:
            return (None, None) if listed is None or name in listed else None
        when = None
        with contextlib.suppress(ftplib.error_perm):
            when = self.ftp.voidcmd("MDTM " + name)[4:].strip()
        return size, when

    def folder(self, at, want):
        try:
            self._go(f"{at}/x" if at else "x")
        except ftplib.error_perm:
            return None
        out: dict[str, tuple[int | None, Any]] = {}
        if self._mlsd:
            try:
                for name, facts in self.ftp.mlsd():
                    if name in want and facts.get("type", "file").lower() not in ("dir", "cdir", "pdir"):
                        out[name] = (int(facts["size"]) if facts.get("size", "").isdigit() else None, facts.get("modify"))
                for name in want - set(out):
                    if name.startswith("."):  # many servers do not show these in a list
                        s = self._stat(name, set())
                        if s:
                            out[name] = s
                return out
            except ftplib.error_perm as e:
                if self._code(e) not in ("500", "501", "502", "504"):
                    raise
                self._mlsd = False
        listed: set[str] | None = set()
        try:
            listed = {n.rstrip("/").rsplit("/", 1)[-1] for n in self.ftp.nlst()}
        except ftplib.error_perm:
            pass  # an empty folder is an error on some servers
        for name in want:
            if name in listed or name.startswith("."):
                s = self._stat(name, listed)
                if s:
                    out[name] = s
        return out

    def read(self, rel):
        try:
            name = self._go(rel)
        except ftplib.error_perm:
            return None
        buf = io.BytesIO()
        try:
            self.ftp.retrbinary("RETR " + name, buf.write)
        except ftplib.error_perm as e:
            there = bool(re.search(r"denied|permission|not allowed", str(e), re.I))
            with contextlib.suppress(ftplib.error_perm):
                there = there or self._size(name) is not None
            if there:
                raise DeployError(f"The live file {rel} cannot be read, so no copy of it can be kept.")
            return None
        return buf.getvalue()

    def write(self, rel, data):
        name = self._go(rel, make=True)
        self.ftp.storbinary("STOR " + name, io.BytesIO(data))
        size = None
        with contextlib.suppress(ftplib.error_perm):
            size = self._size(name)
        if size is not None and size != len(data):
            raise DeployError(f"{rel} did not arrive completely.")

    def rename(self, a, b):
        x, y = self._go(a), b.rpartition("/")[2]
        try:
            self.ftp.rename(x, y)
        except ftplib.error_perm:  # Windows servers only rename to a name that is free
            with contextlib.suppress(ftplib.error_perm):
                self.ftp.delete(y)
            self.ftp.rename(x, y)

    def remove(self, rel):
        try:
            name = self._go(rel)
        except ftplib.error_perm:
            return
        try:
            self.ftp.delete(name)
        except ftplib.error_perm:
            if self._stat(name, None):
                raise

    def refused(self, e):
        return isinstance(e, ftplib.error_perm) and self._code(e) in ("550", "553")

    def close(self):
        with contextlib.suppress(Exception):
            self.ftp.quit()
        with contextlib.suppress(Exception):
            self.ftp.close()


def target_key(d: dict) -> str:
    return hashlib.sha256(json.dumps([d.get(k) for k in ("protocol", "host", "port", "user", "remote_dir")]).encode()).hexdigest()[:16]


# ============================================================================ what lies in the project
class File:
    """One file that should be on the live site."""

    def __init__(self, path: Path):
        self.path, data = path, path.read_bytes()
        self.id, self.plain, self.size = git_id(data), plain_id(data), len(data)

    def read(self) -> bytes:
        data = self.path.read_bytes()
        if git_id(data) != self.id:
            raise Untouched("The project changed in the meantime. Compare it with the live site again.")
        return data


def _folder(rel: str) -> str:
    return rel.rpartition("/")[0]


def look(up: Remote, rels: set[str], step: Callable[[int, int], None] = lambda a, b: None) -> dict[str, tuple[int | None, Any]]:
    """Size and time of these live files. Those that are not there are left out."""
    by: dict[str, set[str]] = {}
    for r in rels:
        by.setdefault(_folder(r), set()).add(r.rpartition("/")[2])
    out, missing, n = {}, set(), 0
    for at in sorted(by):
        parts = at.split("/")
        found = None if any("/".join(parts[:i]) in missing for i in range(1, len(parts))) else up.folder(at, by[at])
        if found is None:
            missing.add(at)
        else:
            out.update({f"{at}/{k}" if at else k: v for k, v in found.items()})
        n += len(by[at])
        step(n, len(rels))
    return out


def _diff(live: bytes, ours: bytes) -> str:
    if b"\0" in live[:8000] or b"\0" in ours[:8000]:
        return ""
    lines = list(difflib.unified_diff(live.decode("utf-8", "replace").splitlines(), ours.decode("utf-8", "replace").splitlines(), n=2, lineterm=""))[2:]
    return "\n".join(x[:300] for x in lines[:120]) + ("\n…" if len(lines) > 120 else "")


def compare(up: Remote, want: dict[str, File], seen: dict[str, dict], known: Callable[[str], bool], step: Callable[[int, int], None], cancel: threading.Event) -> dict:
    """What a deploy would do. `seen` is what earlier looks and deploys learned, and is brought up to date here. `known` says whether
    the project ever had a file with this id: a live file it never had was changed by somebody on the server."""
    ours = {r for r, s in seen.items() if s.get("put")}

    def tell(a: int, b: int) -> None:
        if cancel.is_set():
            raise Untouched("Stopped. Nothing was uploaded.")
        step(a, b)

    live = look(up, set(want) | ours, tell)
    plan: dict[str, Any] = {"new": [], "changed": [], "edited": [], "gone": [], "same": 0, "ids": {}, "first": not ours}
    rels = sorted(set(want) | ours)
    for n, rel in enumerate(rels):
        tell(n, len(rels))
        f, at, old = want.get(rel), live.get(rel), seen.get(rel) or {}
        if at is None:
            if f:
                plan["new"].append(rel)
            else:
                seen.pop(rel, None)
            continue
        size, when = at
        data = None
        if when is not None and size is not None and (old.get("size"), old.get("when")) == (size, when):
            now, plain = old["id"], old["plain"]
        elif f and size == f.size and MEDIA.search(rel):  # not fetched only to see that it is the same picture
            now, plain = f.id, f.plain
        else:
            data = up.read(rel)
            if data is None:
                if f:
                    plan["new"].append(rel)
                continue
            now, plain = git_id(data), plain_id(data)
        seen[rel] = {"size": size, "when": when, "id": now, "plain": plain, **({"put": old["put"]} if old.get("put") else {})}
        if f and (now == f.id or plain == f.plain):
            plan["same"] += 1
            continue
        plan["ids"][rel] = now
        if not f:
            if now == old["put"]:
                plan["gone"].append(rel)
        elif now == old.get("put") or (not old.get("put") and (known(now) or known(plain))):
            plan["changed"].append(rel)
        else:
            if data is None:
                data = up.read(rel) or b""
            plan["edited"].append({"file": rel, "diff": _diff(data, f.read())})
    return plan


# ============================================================================ changing the live site
def _tmp(rel: str, token: str) -> str:
    # The ending stays, so that a server runs a .php file as always instead of showing its code to somebody who guesses the name.
    at, _, name = rel.rpartition("/")
    return f"{at}/{TMP}{token}-{name}" if at else f"{TMP}{token}-{name}"


def _late(rel: str) -> tuple:
    """Pages go last: whoever opens one while it is exchanged finds the styles and scripts it asks for."""
    return (bool(re.search(r"\.(html?|php|aspx?|jsp)$", rel, re.I)), "/" not in rel and rel.lower().startswith("index."), rel)


def exchange(up: Remote, puts: dict[str, Callable[[], bytes]], drops: list[str], token: str, step: Callable[[int, int], None], cancel: threading.Event | None, begun: list[str]) -> None:
    """Upload everything first, then put it in place. `begun` lists the live files that may have been touched, also when this fails."""
    direct: set[str] = set()
    staged: list[str] = []
    order = sorted(puts, key=_late)
    try:
        for n, rel in enumerate(order):
            if cancel and cancel.is_set():
                raise Untouched("Stopped. Nothing on the live site was changed.")
            step(n, len(order))
            data = puts[rel]()
            if up.in_place(rel):
                direct.add(rel)
                continue
            t = _tmp(rel, token)
            staged.append(t)
            try:
                up.write(t, data)
                up.same_rights(t, rel)
            except Exception as e:
                if not up.refused(e):
                    raise
                staged.remove(t)
                direct.add(rel)  # this file may be changed, but nothing may be added beside it
        step(len(order), len(order))
    except BaseException:
        sweep(up, staged)
        raise
    try:
        for rel in order:
            begun.append(rel)
            if rel in direct:
                up.write(rel, puts[rel]())
            else:
                up.rename(_tmp(rel, token), rel)
                staged.remove(_tmp(rel, token))
        for rel in drops:
            begun.append(rel)
            up.remove(rel)
    except BaseException:
        sweep(up, staged)
        raise


def sweep(up: Remote, names: list[str]) -> None:
    for t in names:
        with contextlib.suppress(Exception):
            up.remove(t)


class Shelf:
    """The kept copies of one project: a folder for each deploy, and what is known about each live site."""

    def __init__(self, at: Path):
        self.at = at

    def _dir(self, did: str) -> Path:
        if not re.fullmatch(r"\d{14}-[0-9a-f]{6}", did):
            raise DeployError("There is no such deploy.")
        return self.at / did

    def new(self) -> str:
        did = time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)
        self.at.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self.at.chmod(0o700)
        self._dir(did).mkdir()
        return did

    def save(self, rec: dict) -> None:
        self._write(self._dir(rec["id"]) / "record.json", rec)

    @staticmethod
    def _write(p: Path, what: Any) -> None:
        t = p.with_suffix(".tmp")
        t.write_text(json.dumps(what), encoding="utf-8")
        os.replace(t, p)

    def all(self) -> list[dict]:
        """Newest first."""
        out = []
        for p in self.at.glob("*/record.json"):
            with contextlib.suppress(OSError, ValueError):
                out.append(json.loads(p.read_text(encoding="utf-8")))
        return sorted(out, key=lambda r: r["at"], reverse=True)

    def get(self, did: str) -> dict:
        try:
            return json.loads((self._dir(did) / "record.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise DeployError("There is no such deploy.")

    def keep(self, did: str, data: bytes) -> str:
        """Kept under its id: names that differ only in capitals would be one file on some computers."""
        p, i = self._dir(did) / "files", git_id(data)
        p.mkdir(exist_ok=True)
        (p / i).write_bytes(data)
        return i

    def kept(self, did: str, i: str) -> bytes:
        data = (self._dir(did) / "files" / i).read_bytes()
        if git_id(data) != i:
            raise DeployError("A kept copy is damaged.")
        return data

    def drop(self, did: str) -> None:
        shutil.rmtree(self._dir(did), ignore_errors=True)

    def tidy(self) -> None:
        for r in self.all()[KEEP:]:
            self.drop(r["id"])

    def seen(self, key: str) -> dict[str, dict]:
        with contextlib.suppress(OSError, ValueError):
            return json.loads((self.at / f"live-{key}.json").read_text(encoding="utf-8"))
        return {}

    def learn(self, key: str, seen: dict[str, dict]) -> None:
        self.at.mkdir(parents=True, exist_ok=True)
        self._write(self.at / f"live-{key}.json", seen)


def _learned(up: Remote, seen: dict[str, dict], now: dict[str, tuple[str, str, str] | None]) -> None:
    """Remember what was just put there: its id, its plain id, and the version that counts as ours."""
    found = look(up, {r for r, v in now.items() if v})
    for rel, v in now.items():
        if v is None or rel not in found:
            seen.pop(rel, None)
        else:
            seen[rel] = {"size": found[rel][0], "when": found[rel][1], "id": v[0], "plain": v[1], **({"put": v[2]} if v[2] else {})}


def send(connect: Callable[[], Remote], shelf: Shelf, key: str, want: dict[str, File], plan: dict, replace: bool, clean: bool, about: dict,
         step: Callable[[str, int, int], None], cancel: threading.Event) -> dict:
    """Carry out a plan. Returns the record of the deploy, whose `state` is live, or untouched / restored / partial with an `error`."""
    edited = [e["file"] for e in plan["edited"]] if replace else []
    over, new, gone = [*plan["changed"], *edited], list(plan["new"]), list(plan["gone"]) if clean else []
    rec = {"id": shelf.new(), "at": time.time(), "state": "sending", "target": key, "token": secrets.token_hex(12), **about, "files": {}}
    begun: list[str] = []
    try:
        with connect() as up:
            there = look(up, set(new))
            if there:
                raise Untouched(f"{sorted(there)[0]} has appeared on the live site in the meantime. Compare again.")
            old = [*over, *gone]
            for n, rel in enumerate(old):
                if cancel.is_set():
                    raise Untouched("Stopped. Nothing on the live site was changed.")
                step("Keeping a copy of the live files", n, len(old))
                data = up.read(rel)
                if data is None or git_id(data) != plan["ids"][rel]:
                    raise Untouched(f"{rel} was changed on the live site in the meantime. Compare again.")
                rec["files"][rel] = {"before": shelf.keep(rec["id"], data), "after": want[rel].id if rel in want else None}
                if rel in edited:
                    rec["files"][rel]["edited"] = (shelf.seen(key).get(rel) or {}).get("put") or ""
            rec["files"].update({rel: {"before": None, "after": want[rel].id} for rel in new})
            shelf.save(rec)  # from here on it can be undone, even when this app is closed halfway
            exchange(up, {r: want[r].read for r in [*over, *new]}, gone, rec["token"], lambda a, b: step("Uploading", a, b), cancel, begun)
            seen = shelf.seen(key)
            with contextlib.suppress(Exception):  # it is live; not knowing the new times only makes the next look slower
                _learned(up, seen, {**{r: (want[r].id, want[r].plain, want[r].id) for r in [*over, *new]}, **{r: None for r in gone}})
                for rel, f in want.items():  # what was already right is ours from now on, too
                    if rel in seen and not seen[rel].get("put") and seen[rel]["id"] == f.id:
                        seen[rel]["put"] = f.id
                shelf.learn(key, seen)
        rec["state"] = "live"
        shelf.save(rec)
        shelf.tidy()
        return rec
    except Exception as e:
        rec["error"] = e
        if not begun:
            shelf.drop(rec["id"])
            return {**rec, "state": "untouched"}
        step("Putting the live site back", 0, 0)
        for pause in (0, 3, 10):
            time.sleep(pause)
            try:
                with connect() as up:
                    _back(up, shelf, rec, begun)
                shelf.drop(rec["id"])
                return {**rec, "state": "restored"}
            except Exception:
                continue
        shelf.save({**rec, "state": "partial", "error": None})
        return {**rec, "state": "partial"}


def _back(up: Remote, shelf: Shelf, rec: dict, rels: list[str], step: Callable[[int, int], None] = lambda a, b: None) -> None:
    did, files = rec["id"], rec["files"]
    puts = {r: (lambda i=files[r]["before"]: shelf.kept(did, i)) for r in rels if files[r]["before"]}
    exchange(up, puts, [r for r in rels if not files[r]["before"]], secrets.token_hex(12), step, None, [])
    sweep(up, [_tmp(r, rec["token"]) for r in files if files[r]["after"]] if rec["state"] != "live" else [])


def undo(connect: Callable[[], Remote], shelf: Shelf, did: str, force: bool, step: Callable[[str, int, int], None]) -> dict:
    """Put back what a deploy replaced. When files were changed on the server since then, it says which and does nothing, unless `force`."""
    rec = shelf.get(did)
    files, todo, later = rec["files"], [], []
    with connect() as up:
        for n, (rel, f) in enumerate(files.items()):
            step("Looking at the live files", n, len(files))
            data = up.read(rel)
            now = git_id(data) if data is not None else None
            if now == f["before"]:
                continue
            if now != f["after"]:
                later.append(rel)
                if force and data is not None:
                    rec.setdefault("later", {})[rel] = shelf.keep(did, data)
            todo.append(rel)
        if later and not force:
            return {"ask": later}
        _back(up, shelf, rec, todo, lambda a, b: step("Putting the earlier files back", a, b))
        seen = shelf.seen(rec["target"])
        with contextlib.suppress(Exception):
            _learned(up, seen, {r: (f["before"], plain_id(shelf.kept(did, f["before"])), f.get("edited", f["before"])) if f["before"] else None for r, f in files.items()})
            shelf.learn(rec["target"], seen)
    rec.update(state="undone", undone=time.time())
    shelf.save(rec)
    return {"files": len(todo)}
