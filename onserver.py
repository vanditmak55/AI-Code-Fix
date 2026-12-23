"""What has to happen on the web server after new files have arrived: install packages, build, restart, and see that it runs again.
Looking at the server only reads. Everything else is a command the person has seen and approved."""
from __future__ import annotations

import json
import re
import shlex
import time
from typing import Any, Callable

PUBLIC_DIR = re.compile(r"(^|/)(public_html|htdocs|httpdocs|wwwroot)(/|$)|^/var/www/html(/|$)|/(www|web|public)/?$", re.I)
TOOLS = "node npm npx pnpm yarn bun python3 php composer bundle pm2 systemctl docker curl uv poetry pipenv"


class StepFailed(Exception):
    def __init__(self, text: str, done: list[dict]):
        super().__init__(text)
        self.done = done


def _prelude(folder: str) -> str:
    """Commands sent over SSH do not get what a login gets: find Node from nvm, and what hosting panels set up for one app."""
    f = shlex.quote(folder)
    return f'''PATH="$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/opt/homebrew/bin:$HOME/.local/bin:$HOME/bin:$HOME/.yarn/bin:$HOME/.npm-global/bin:$HOME/.bun/bin"; export PATH
[ -s "$HOME/.nvm/nvm.sh" ] && . "$HOME/.nvm/nvm.sh" >/dev/null 2>&1
acf_dir={f}; acf_rel=${{acf_dir#"$HOME"/}}
for acf_a in "$HOME/nodevenv/$acf_rel"/*/bin/activate "$HOME/virtualenv/$acf_rel"/*/bin/activate; do [ -f "$acf_a" ] && . "$acf_a" && acf_panel=1; done
'''


LOOK = r'''echo acf:ok
echo "uid:$(id -u)"
for c in ''' + TOOLS + r'''; do command -v $c >/dev/null 2>&1 && echo "has:$c"; done
if [ -d "$acf_dir" ] && cd "$acf_dir"; then
echo "at:$(pwd -P)"
for d in node_modules vendor venv .venv env; do [ -d "$d" ] && echo "dir:$d"; done
for d in venv .venv env; do [ -x "$d/bin/python" ] && echo "py:$d/bin/python"; done
{ [ -n "$acf_panel" ] || [ -f tmp/restart.txt ] || grep -qi passenger .htaccess 2>/dev/null; } && echo "passenger:1"
echo acf:pm2
[ -S "${PM2_HOME:-$HOME/.pm2}/rpc.sock" ] && command -v pm2 >/dev/null 2>&1 && pm2 jlist 2>/dev/null
echo
echo acf:units
if command -v systemctl >/dev/null 2>&1; then
u=$(systemctl list-units --type=service --state=running,failed,activating --plain --no-legend 2>/dev/null | awk '{print $1}')
[ -n "$u" ] && systemctl show $u -p Id -p WorkingDirectory -p ExecStart -p MainPID 2>/dev/null
echo; echo acf:own
u=$(systemctl --user list-units --type=service --state=running,failed,activating --plain --no-legend 2>/dev/null | awk '{print $1}')
[ -n "$u" ] && systemctl --user show $u -p Id -p WorkingDirectory -p ExecStart -p MainPID 2>/dev/null
fi
echo
echo acf:docker
command -v docker >/dev/null 2>&1 && docker ps --format '{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.service"}}' 2>/dev/null
echo acf:ports
ss -ltnp 2>/dev/null
echo acf:procs
ps -eo pid=,ppid= 2>/dev/null
fi
echo acf:end
'''


def look(up: Any, folder: str) -> dict:
    """What is on the server, as far as this folder is concerned. `ok` is False when the login may only transfer files."""
    try:
        out = up.run(_prelude(folder) + LOOK, 60)[1]
    except Exception:
        if not up._alive():
            raise
        out = ""  # the server refuses commands
    f: dict[str, Any] = {"ok": False, "root": False, "has": set(), "at": "", "dirs": set(), "py": "", "passenger": False, "program": None, "port": 0}
    if "acf:ok" not in out or "acf:end" not in out:
        return f
    f["ok"] = True
    part: dict[str, list[str]] = {"": []}
    name = ""
    for line in out.splitlines():
        if line.startswith("acf:"):
            name = line[4:]
            part[name] = []
        else:
            part[name].append(line)
    for line in part["ok"]:
        k, _, v = line.partition(":")
        if k == "uid":
            f["root"] = v == "0"
        elif k == "has":
            f["has"].add(v)
        elif k == "dir":
            f["dirs"].add(v)
        elif k == "at":
            f["at"] = v
        elif k == "py" and not f["py"]:
            f["py"] = v
        elif k == "passenger":
            f["passenger"] = True
    if not f["at"]:
        return f
    found = _pm2(part.get("pm2", []), f["at"]) or _units(part.get("units", []), f["at"], False) or _units(part.get("own", []), f["at"], True)
    here = {line.partition("|")[0].rstrip("/") for line in part.get("docker", [])}
    if f["at"] in here:
        found = {"kind": "compose", "names": [f["at"].rsplit("/", 1)[-1]], "pids": []}
    if not found and f["passenger"]:
        found = {"kind": "passenger", "names": [], "pids": []}
    f["program"] = found
    if found:
        if not f["py"] and found.get("py"):
            f["py"] = found["py"]
        f["port"] = _port(set(found["pids"]), part.get("ports", []), part.get("procs", []))
    return f


def _mine(at: str, cwd: str, line: str = "") -> int:
    """2: runs in exactly this folder, 1: somewhere below it, 0: has nothing to do with it."""
    cwd = cwd.rstrip("/")
    if cwd == at:
        return 2
    return 1 if len(at) > 1 and (cwd.startswith(at + "/") or f"{at}/" in line) else 0


def _choose(all_: list[tuple[int, dict]]) -> list[dict]:
    best = [p for n, p in all_ if n == 2] or [p for n, p in all_ if n == 1]
    return best if any(n == 2 for n, _ in all_) or len(best) == 1 else []  # several below it: which one is meant is a guess


def _pm2(lines: list[str], at: str) -> dict | None:
    text = "\n".join(lines)
    try:
        l = json.loads(text[text.index("[{"):text.rindex("]") + 1])
    except ValueError:
        return None
    got = []
    for p in l:
        e = p.get("pm2_env") or {}
        got.append((_mine(at, str(e.get("pm_cwd") or ""), str(e.get("pm_exec_path") or "")), {"name": str(p.get("name")), "pid": p.get("pid") or 0}))
    mine = _choose(got)
    return {"kind": "pm2", "names": sorted({p["name"] for p in mine}), "pids": [p["pid"] for p in mine]} if mine else None


def _units(lines: list[str], at: str, own: bool) -> dict | None:
    got = []
    for block in "\n".join(lines).split("\n\n"):
        v = dict(line.partition("=")[::2] for line in block.splitlines() if "=" in line)
        if v.get("Id"):
            start = v.get("ExecStart", "")
            py = re.search(r"(/[^\s;]+/bin)/(?:gunicorn|uvicorn|daphne|hypercorn|flask|python[\d.]*)\b", start)
            got.append((_mine(at, v.get("WorkingDirectory", ""), start), {"name": v["Id"], "pid": int(v.get("MainPID") or 0), "py": py[1] + "/python" if py and not py[1].startswith(("/usr/", "/bin")) else ""}))
    mine = _choose(got)
    return {"kind": "systemd", "own": own, "names": [p["name"] for p in mine], "pids": [p["pid"] for p in mine], "py": next((p["py"] for p in mine if p["py"]), "")} if mine else None


def _port(pids: set[int], ports: list[str], procs: list[str]) -> int:
    kids = [tuple(map(int, p.split())) for p in procs if re.fullmatch(r"\s*\d+\s+\d+\s*", p)]
    pids = {p for p in pids if p}
    for _ in range(6):  # npm starts sh, which starts node
        pids |= {a for a, b in kids if b in pids}
    found = [int(m[1]) for line in ports if (m := re.search(r":(\d+)\s", line)) and any(int(p) in pids for p in re.findall(r"pid=(\d+)", line))]
    return min(found) if found else 0


def _quote(names: list[str]) -> str:
    return " ".join(shlex.quote(n) for n in names)


def restart(up: Any, f: dict) -> tuple[str, str]:
    """The command that restarts what runs in the folder, and what stands in the way of it, if anything."""
    p = f.get("program")
    if not p:
        return "", ""
    if p["kind"] == "pm2":
        return "pm2 restart " + _quote(p["names"]), ""
    if p["kind"] == "passenger":
        return "mkdir -p tmp && touch tmp/restart.txt", ""
    if p["kind"] == "compose":
        return "docker compose up -d --build", ""
    if p.get("own"):
        return "systemctl --user restart " + _quote(p["names"]), ""
    cmd = "systemctl restart " + _quote(p["names"])
    if f["root"]:
        return cmd, ""
    ok = up.run(f"sudo -n -l {cmd} >/dev/null 2>&1 && echo acf-yes", 20)[1]
    return "sudo -n " + cmd, "" if "acf-yes" in ok else "This user may not restart it without a password. Allow that on the server, or restart it yourself."


def steps(b: dict | None, f: dict | None, own: dict | None, files: set[str], again: tuple[str, str] = ("", "")) -> list[dict]:
    """What to run, in order. `on` is the suggestion; database changes are never suggested, only offered."""
    if own:
        out = [{"kind": "do", "cmd": c, "what": "Your own command", "on": True, "why": ""} for c in own.get("do") or []]
        out += [{"kind": "db", "cmd": own["db"], "what": "Changes the database", "on": False, "why": ""}] if own.get("db") else []
        out += [{"kind": "restart", "cmd": own["restart"], "what": "Restarts the program, so that it uses the new code", "on": True, "why": ""}] if own.get("restart") else []
        return [{**s, "id": f"s{n}"} for n, s in enumerate(out)]
    if not b:
        return []
    out = []
    composed = bool(f and (f.get("program") or {}).get("kind") == "compose")
    py = (f or {}).get("py") or "python3"
    if not composed:
        if b["install"]:
            there = not b["made"] or bool(f and b["made"] in f["dirs"])
            new = bool(files & set(b["locks"]))
            lone = b["kind"] == "python" and "{py}" in b["install"] and f is not None and not f["py"]
            out.append({"kind": "do", "cmd": b["install"], "what": "Installs the packages the code needs", "on": (new or not there) and not lone,
                        "why": "No separate Python environment was found for this folder, so the packages would go to the whole server." if lone else "" if new or not there else "The list of packages has not changed."})
        out += [{"kind": "do", "cmd": c, "what": "Clears saved settings and pages of the earlier version" if "optimize:clear" in c else "Lets background jobs use the new code" if "queue:" in c else "Builds the program from the new code", "on": True, "why": ""} for c in b["build"]]
        if b["db"]:
            out.append({"kind": "db", "cmd": b["db"], "what": "Changes the database to fit the new code", "on": False, "why": ""})
    if again[0]:
        out.append({"kind": "restart", "cmd": again[0], "what": "Builds the containers again and starts them" if composed else "Restarts the program, so that it uses the new code", "on": not again[1], "why": again[1]})
    return [{**s, "id": f"s{n}", "cmd": s["cmd"].replace("{py}", shlex.quote(py))} for n, s in enumerate(out)]


def perform(up: Any, folder: str, todo: list[dict], tell: Callable[[str, int, int], None], clean: Callable[[str], str], seconds: int = 1200) -> list[dict]:
    """Run the approved commands one after another, in the folder. Stops at the first that fails."""
    done: list[dict] = []
    for n, s in enumerate(todo):
        tell(s["what"], n, len(todo))
        code, out = up.run(_prelude(folder) + 'cd "$acf_dir" || exit 97\n' + s["cmd"], seconds)
        out = clean(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out).strip()[-6000:])
        out = "\n".join(line for line in out.splitlines() if not re.match(r"[┌├│└]|host metrics \|", line))  # pm2's tables
        done.append({"kind": s["kind"], "cmd": s["cmd"], "what": s["what"], "ok": code == 0, "out": out})
        if code:
            why = {97: "The folder was not found.", 127: "The server does not have this program.", None: "It took too long."}.get(code, f"It ended with error {code}.")
            raise StepFailed(f"This command failed on the server: {s['cmd']}. {why}", done)
    return done


def answers(up: Any, folder: str, url: str) -> int:
    """What an address answers when it is opened on the server itself. 0: nothing."""
    out = up.run(_prelude(folder) + f"curl -sk -o /dev/null -m 10 -w 'acf-code:%{{http_code}}' {shlex.quote(url)}", 30)[1]
    m = re.search(r"acf-code:(\d+)", out)
    return int(m[1]) if m else 0


def _state(up: Any, folder: str, p: dict) -> list[tuple]:
    """Running or not, and how often it was started, for each program."""
    if p["kind"] == "pm2":
        text = up.run(_prelude(folder) + "pm2 jlist 2>/dev/null", 40)[1]
        try:
            l = json.loads(text[text.index("[{"):text.rindex("]") + 1])
        except ValueError:
            return []
        return [((x.get("pm2_env") or {}).get("status") == "online", (x.get("pm2_env") or {}).get("restart_time")) for x in l if str(x.get("name")) in p["names"]]
    if p["kind"] == "systemd":
        text = up.run(f"systemctl {'--user ' if p.get('own') else ''}show {_quote(p['names'])} -p ActiveState -p NRestarts -p MainPID", 30)[1]
        return [("ActiveState=active" in b, b) for b in text.strip().split("\n\n")]
    if p["kind"] == "compose":
        text = up.run(_prelude(folder) + 'cd "$acf_dir" && docker compose ps -a --format "{{.State}}"', 60)[1]
        return [(s.strip() in ("running", "exited"), "") for s in text.splitlines() if s.strip()]
    return [(True, "")]


def well(up: Any, folder: str, program: dict | None, url: str, before: int, wait: Callable[[float], None] = time.sleep) -> dict:
    """After a restart: is it running, does it stay up, and does it answer? `ok` None means that nothing could tell."""
    if program and program["kind"] != "passenger":
        wait(2)
        a = _state(up, folder, program)
        wait(4)
        b = _state(up, folder, program)
        if not b or not all(s[0] for s in b) or a != b:
            return {"ok": False, "text": "The program did not stay up after the restart."}
    if url:
        code = 0
        for n in range(12):
            code = answers(up, folder, url)
            if 0 < code < 500:
                return {"ok": True, "text": "The program is running and answers."}
            wait(3)
        if not (0 < before < 500):  # it did not answer before either, so this says nothing about the new version
            return {"ok": None, "text": f"{url} does not answer on the server. It did not before the deploy either."}
        return {"ok": False, "text": f"The program does not answer any more at {url}" + (f" (error {code})." if code else ".")}
    return {"ok": True, "text": "The program is running."} if program and program["kind"] != "passenger" else {"ok": None, "text": ""}


def last_words(up: Any, folder: str, p: dict | None) -> str:
    """What the program wrote before it stopped, which usually says why."""
    if not p or p["kind"] == "passenger":
        return ""
    n, log = _quote(p["names"][:1]), ""
    if p["kind"] == "pm2":  # its own command for this can end before everything was said
        text = up.run(_prelude(folder) + "pm2 jlist 2>/dev/null", 40)[1]
        l = json.loads(text[text.index("[{"):text.rindex("]") + 1])
        log = next((str((x.get("pm2_env") or {}).get("pm_err_log_path") or "") for x in l if str(x.get("name")) in p["names"]), "")
    cmd = {"pm2": f"tail -n 30 {shlex.quote(log)} 2>/dev/null", "compose": "docker compose logs --tail 40 --no-color 2>&1",
           "systemd": f"journalctl {'--user ' if p.get('own') else ''}-u {n} -n 30 --no-pager -o cat 2>/dev/null"}[p["kind"]]
    return up.run(_prelude(folder) + 'cd "$acf_dir"\n' + cmd, 30)[1].strip()[-4000:]
