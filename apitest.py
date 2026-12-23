"""Tries the addresses of an API the way another program would: does each one answer, is the answer whole, and how long does it take?
Only reads (GET). The addresses come from the description the API offers (OpenAPI or Swagger), or else from the code."""
from __future__ import annotations

import json
import re
import time
from statistics import median
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx

import checks
import fitted
from checks import CheckError, Job, finding

MOST, ALL_SECONDS, WAIT = 25, 150, 15
SPECS = ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/api-docs.json", "/docs/openapi.json", "/api/openapi.json", "/api/swagger.json", "/docs-json", "/api-json", "/swagger/v1/swagger.json")
SPEC_FILE = re.compile(r"(^|/)[\w.-]*(openapi|swagger|api-docs)[\w.-]*\.json$", re.I)
CODE = re.compile(fitted.MINE + r".*\.(js|mjs|cjs|ts|py|php|rb|go|java|kt|cs|rs)$")
# an address that sounds as if it does something is left alone, even though reading should never change anything
ACTS = re.compile(r"(^|[/_.-])(delete|remove|destroy|drop|logout|signout|log-out|sign-out|unsubscribe|send|pay|charge|refund|reset|purge|clear|flush|cancel|run|start|stop|trigger|sync|import|webhooks?|cron|jobs?|shutdown|restart|seed|migrate|approve|publish|deploy|callback|oauth|stream|events|download)([/_.-]|$)", re.I)
INSIDE = re.compile(r"Traceback \(most recent call last\)|\n\s+at [^\n]+:\d+:\d+|File \"[^\"]+\", line \d+|\.php on line \d+|SQLSTATE\[|/node_modules/")
ROUTE = re.compile(r"""\b(?:app|api|server|fastify|[\w]*[rR]outer?|routes?|blueprint|bp|r|e|g|mux)\s*\.\s*(?:get|GET|route|Get|MapGet)\(\s*['"`](/[^'"`\s]*)['"`](?=([^\n]{0,120}))""")
MOUNT = re.compile(r"""\.(?:use|register|include_router|register_blueprint)\(\s*(?:['"`](/[^'"`\s]*)['"`]\s*,\s*)?(?:require\(\s*['"`]([^'"`]+)['"`]\s*\)|([\w.]+))([^)\n]{0,120})""")


def routes(files: dict[str, bytes]) -> list[str]:
    """The addresses that can be read out of the code. The place where a part is hooked in is often in another file, so this can miss some."""
    texts = {r: d[:400_000].decode("utf-8", "replace") for r, d in files.items() if CODE.search(r) and len(d) < 700_000}
    under: list[tuple[str, str]] = []
    for t in texts.values():
        for m in MOUNT.finditer(t):
            front = m[1] or next(iter(re.findall(r"(?:url_prefix|prefix)\s*[=:]\s*['\"](/[^'\"]*)", m[4])), "")
            name = m[2] or m[3] or ""
            if m[3]:  # const users = require('./routes/users')
                name = next(iter(re.findall(rf"""\b{re.escape(m[3].split('.')[0])}\b[^\n]{{0,40}}(?:require\(|from )\s*['"]([^'"]+)""", t)), m[3].split(".")[0])
            if front:
                under.append((re.sub(r"\.\w+$", "", name.split("/")[-1]), front.rstrip("/")))
    out: list[str] = []
    for rel, t in texts.items():
        stem = re.sub(r"\.\w+$", "", rel.split("/")[-1])
        stems = {stem, rel.split("/")[-2] if stem in ("index", "router", "routes", "views") and "/" in rel else stem}
        fronts = [f for n, f in under if n in stems] or [""]
        fronts = [f + p for f in fronts for p in (re.findall(r"""(?:APIRouter|Blueprint)\([^)\n]*?prefix\s*=\s*['"](/[^'"]*)""", t)[:1] or [""])]
        got = []
        for m in ROUTE.finditer(t):
            if not (re.search(r"methods\s*=", m[2]) and "GET" not in m[2].upper()):
                got.append(m[1])
        if rel.endswith(".php") and re.search(r"(^|/)routes/[\w-]+\.php$", rel):
            fronts = ["/api" if rel.endswith("/api.php") else ""]
            got += re.findall(r"""Route::get\(\s*['"]([^'"]*)""", t)
            for res, only in re.findall(r"""Route::(?:api)?[rR]esource\(\s*['"]([^'"]+)['"]([^\n;]*)""", t):
                got += [res] if "only" not in only or "index" in only else []
        nest = re.search(r"""@Controller\(\s*['"]?([^'")]*)""", t)
        if nest:
            got += ["/" + nest[1].strip("/") + "/" + (p or "").strip("/") for p in re.findall(r"""@Get\(\s*(?:['"]([^'"]*)['"])?""", t)]
        for p in got:
            for f in fronts:
                p1 = re.sub(r"/{2,}", "/", f + "/" + p.lstrip("/"))
                out.append(p1.rstrip("/") or "/")
    return list(dict.fromkeys(p for p in out if not re.search(r"[*()$\s]|\\", p)))


def has_addresses(files: dict[str, bytes]) -> list[str]:
    return [r for r in files if SPEC_FILE.search(r)] or routes(files)


def _ref(spec: dict, d: Any) -> dict:
    for _ in range(4):
        r = d.get("$ref") if isinstance(d, dict) else None
        if not isinstance(r, str) or not r.startswith("#/"):
            break
        d = spec
        for part in r[2:].split("/"):
            d = d.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(d, dict) else None
    return d if isinstance(d, dict) else {}


def _example(spec: dict, p: dict) -> Any:
    s = _ref(spec, p.get("schema") or {})
    many = [_ref(spec, e).get("value") for e in (p.get("examples") or {}).values()] if isinstance(p.get("examples"), dict) else []
    for v in (p.get("example"), *many[:1], p.get("x-example"), s.get("example"), *(s.get("examples") or [])[:1], s.get("default"), p.get("default"), *(s.get("enum") or p.get("enum") or [])[:1]):
        if isinstance(v, (str, int, float)):
            return str(v).lower() if isinstance(v, bool) else v
    return None


def from_spec(spec: Any) -> tuple[list[dict], int]:
    """What can be tried with the examples in the description, and how many addresses have none."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return [], 0
    first = (spec.get("servers") or [{}])[0]
    base = urlsplit(str(first.get("url") or "") if isinstance(first, dict) else "").path if "openapi" in spec else str(spec.get("basePath") or "")
    base = "/" + base.strip("/") if base.strip("/") and "{" not in base else ""
    out, left = [], 0
    for path, ops in list(spec["paths"].items())[:400]:
        op = _ref(spec, ops).get("get") if isinstance(ops, dict) else None
        if not isinstance(op, dict) or not str(path).startswith("/") or ACTS.search(path):
            continue
        params = [_ref(spec, p) for p in [*(ops.get("parameters") or []), *(op.get("parameters") or [])]]
        url, ask, more, ok = str(path), {}, {}, True
        for p in params:
            v = _example(spec, p)
            if p.get("in") == "path":
                ok = ok and v is not None
                url = url.replace("{" + str(p.get("name")) + "}", quote(str(v), safe=""))
            elif p.get("in") == "query" and p.get("required"):
                ok = ok and v is not None
                ask[str(p.get("name"))] = v
            elif p.get("in") == "query" and v is not None:
                more[str(p.get("name"))] = v
            elif p.get("required"):
                ok = False
        if not ok or "{" in url:
            left += 1
            continue
        out.append({"path": base + url + ("?" + urlencode(ask) if ask else ""), "more": base + url + "?" + urlencode({**ask, **more}) if more else "", "name": base + str(path), "sure": "{" not in str(path)})
    return out, left


class Caller:
    def __init__(self, ctx: Job):
        self.site, self.until = ctx.site, time.time() + ALL_SECONDS

    def ask(self, path: str) -> dict:
        url = self.site.base + path
        if not path.startswith("/") or path.startswith("//") or not self.site.same(url):
            raise CheckError("That address does not belong to the project.")
        if self.site.live:
            checks.not_private(urlsplit(url).hostname or "")
        t, body = time.perf_counter(), b""
        try:
            with self.site.http.stream("GET", url, headers={"accept": "application/json, */*;q=0.5"}, timeout=WAIT) as r:
                for part in r.iter_bytes():
                    body += part
                    if len(body) > 6_000_000 or time.perf_counter() - t > WAIT:
                        break
            return {"status": r.status_code, "ms": round((time.perf_counter() - t) * 1000), "size": len(body), "packed": bool(r.headers.get("content-encoding")), "type": r.headers.get("content-type", ""), "body": body}
        except httpx.TimeoutException:
            return {"status": 0, "ms": WAIT * 1000, "size": 0, "packed": True, "type": "", "body": b"", "late": True}
        except httpx.HTTPError:
            return {"status": 0, "ms": round((time.perf_counter() - t) * 1000), "size": 0, "packed": True, "type": "", "body": b""}


def find(ctx: Job, call: Caller) -> tuple[list[dict], int, str]:
    for p in SPECS:
        r = call.ask(p)
        if not r["status"] and p == SPECS[0]:
            raise CheckError("The program did not answer.")
        if r["status"] == 200 and r["body"][:1] in (b"{", b"\xef"):
            try:
                got, left = from_spec(json.loads(r["body"]))
            except ValueError:
                continue
            if got or left:
                return got, left, "description"
    for rel in [r for r in ctx.files if SPEC_FILE.search(r)][:5]:
        try:
            got, left = from_spec(json.loads(ctx.files[rel]))
        except ValueError:
            continue
        if got:
            return got, left, "description"
    all_ = [p for p in routes(ctx.files) if not ACTS.search(p)]
    fixed = [p for p in all_ if not re.search(r"[:{<\[]", p)]
    return [{"path": p, "more": "", "name": p, "sure": False} for p in fixed], len(all_) - len(fixed), "code"


def judge(r: dict, sure: bool) -> str:
    """What is wrong with an answer, or nothing. Refusing an unknown visitor or a wrong question is right, not wrong."""
    s = r["status"]
    if not s:
        return "late" if r.get("late") else "dead"
    if s in (502, 503, 504):
        return "busy"
    if s >= 500:
        return "error"
    if s == 404:
        return "lost" if sure else ""
    if s == 200 and "json" in r["type"] and r["size"] <= 6_000_000:
        try:
            json.loads(r["body"])
        except ValueError:
            return "broken"
    return ""


def run_api(ctx: Job) -> list[dict]:
    call = Caller(ctx)
    todo, left, source = find(ctx, call)
    if ctx.keys.get("kind") != "api":  # beside a website, its pages are tested as pages
        todo = [a for a in todo if source == "description" or "/api" in a["path"] or "/v1" in a["path"]]
    calls: list[dict] = []
    limited = False
    for a in todo[:MOST]:
        if ctx.cancel.is_set() or time.time() > call.until:
            break
        path = a["path"]
        r = call.ask(path)
        if r["status"] in (400, 422) and a["more"]:
            path, r = a["more"], call.ask(a["more"])
        if r["status"] == 429:
            limited = True
            break
        wrong = judge(r, a["sure"])
        if source == "code" and r["status"] in (404, 405):
            continue  # read out of the code, so it may be hooked in somewhere else
        ms = [r["ms"]]
        while r["status"] and r["status"] < 400 and len(ms) < 3 and ms[-1] < 5000 and time.time() < call.until:  # the first answer is often slower, because the program warms up
            again = call.ask(path)
            if again["status"] != r["status"]:
                limited = limited or again["status"] == 429
                break
            ms.append(again["ms"])
        calls.append({"path": path, "status": r["status"], "ms": round(median(ms)), "size": r["size"], "packed": r["packed"], "wrong": wrong, "inside": bool(r["status"] >= 400 and INSIDE.search(r["body"][:20_000].decode("utf-8", "replace")))})
    if not calls:
        raise CheckError("The project has no addresses that can be tried without more information." if todo or left else "The project's addresses could not be found.")
    ctx.extra["api"] = {"from": source, "calls": [{k: v for k, v in c.items() if k not in ("inside", "packed")} for c in calls], "left": left + max(0, len(todo) - len(calls)), "limited": limited}
    out: list[dict] = []

    def say(rows: list[dict], area: str, sev: str, title: str, detail: str, fix: str, show: Any = lambda c: c["path"]) -> None:
        if rows:
            out.append(finding("api", area, sev, title, detail, fix, where=[show(c) for c in rows]))

    is_ = lambda *w: [c for c in calls if c["wrong"] in w]  # noqa: E731
    say(is_("error"), "bugs", "high", "API addresses that answer with an error", "The program fails while it answers.", "Find the cause in the code behind the address and correct it.", lambda c: f"{c['path']} ({c['status']})")
    say(is_("dead", "late"), "bugs", "high", "API addresses that do not answer", f"Nothing came back within {WAIT} seconds.", "Find what the program waits for, and always send an answer.")
    say(is_("broken"), "bugs", "high", "API answers that cannot be read", "The answer says it is JSON but is not.", "Send valid JSON.")
    say(is_("busy"), "bugs", "medium", "API addresses that cannot reach a service they need", "They answer with 502, 503 or 504.", "Check the service and its settings. Keep the last good answer for such moments.", lambda c: f"{c['path']} ({c['status']})")
    say(is_("lost"), "bugs", "medium", "API addresses that are described but do not exist", "The description names them, but they answer 404.", "Correct the description, or add the address.")
    slow = [c for c in calls if c["status"] and c["ms"] > 1000]
    say(slow, "speed", "high" if any(c["ms"] > 4000 for c in slow) else "medium", "API addresses that answer slowly", "Measured three times each, the middle value counts.", "Find what takes the time, and keep results that rarely change.", lambda c: f"{c['path']} ({c['ms'] / 1000:.1f} s)")
    big = [c for c in calls if c["size"] > 1_500_000]
    say(big, "speed", "medium", "API answers that are very large", "Everything is sent at once.", "Send it in parts, with a limit and a way to get the next part.", lambda c: f"{c['path']} ({c['size'] / 1e6:.1f} MB)")
    say([c for c in calls if c["size"] > 60_000 and not c["packed"]], "speed", "low", "API answers are sent without compression", "", "Turn on gzip or Brotli in the program or the web server.", lambda c: f"{c['path']} ({c['size'] // 1000} KB)")
    if ctx.site.live:  # in the preview, details in an error are normal
        calls_in = [c for c in calls if c["inside"]]
        bad = call.ask("/%E0%A4%A")
        if bad["status"] >= 400 and INSIDE.search(bad["body"][:20_000].decode("utf-8", "replace")):
            calls_in.append({"path": "any mistyped address"})
        say(calls_in, "security", "medium", "API errors show the inside of the program", "", "Answer with a short message, and write the details to the log.")
    good = sum(1 for c in calls if not c["wrong"])
    ctx.scores.setdefault("bugs", []).append((round(100 * good / len(calls)), 3))
    timed = [c for c in calls if c["status"] or c["wrong"] == "late"]
    if timed:
        points = [100 if c["ms"] <= 200 else max(10, round(100 - (c["ms"] - 200) / 25)) for c in timed]
        ctx.scores.setdefault("speed", []).append((max(10, round(sum(points) / len(points)) - (10 if big else 0)), 3))
    return out


checks.TOOLS["api"] = {"label": "Address tester", "area": "bugs", "on": True, "own": True, "page": True, "does": "Asks the addresses of an API, checks the answers and how long they take", "sends": "", "for": "an API"}
fitted.AREAS_OF["api"] = ("bugs", "speed")
fitted.FITS["api"] = has_addresses
checks.RUN["api"] = run_api
checks.STEPS["api"] = "Asking your project's addresses and timing the answers"
