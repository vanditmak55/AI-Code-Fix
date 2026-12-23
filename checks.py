"""The checking tools: runs them on a project, turns what they say into one list of findings, and gives each area an approximate score.

Tools that read the code run in their own container, on a copy, without rights and (unless they need it) without internet. Pages are only
opened the way a visitor opens them: nothing here attacks, submits or changes anything.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

import preview

HERE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (compatible; CAH site check)"
SEVERITIES = ("critical", "high", "medium", "low")
LIGHTHOUSE = "13.9.1"

# Images are fixed to one exact build, so a tampered newer release is never picked up by itself.
TOOLS: dict[str, dict[str, Any]] = {
    "osv": {"label": "OSV-Scanner", "area": "security", "on": True, "docker": True, "does": "Known security holes in the packages the project uses", "sends": "Package names and versions go to osv.dev",
            "repo": "google/osv-scanner", "licence": "Apache 2.0", "version": "2.8.1", "tag": "ghcr.io/google/osv-scanner:v{v}", "digest": "sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612"},
    "gitleaks": {"label": "Gitleaks", "area": "security", "on": True, "docker": True, "does": "Passwords and keys left in the code", "sends": "", "instead": "betterleaks",
                 "repo": "gitleaks/gitleaks", "licence": "MIT", "version": "8.30.1", "tag": "ghcr.io/gitleaks/gitleaks:v{v}", "digest": "sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"},
    "betterleaks": {"label": "Betterleaks", "area": "security", "on": False, "docker": True, "does": "Passwords and keys left in the code", "sends": "", "instead": "gitleaks",
                    "repo": "betterleaks/betterleaks", "licence": "MIT", "version": "2.0.3", "tag": "ghcr.io/betterleaks/betterleaks:v{v}", "digest": "sha256:71cbc4c4a4e5778ee99f178c0ddd1cfd5c7df2619c95b159fe3514e0dab27cf3",
                    "suggest": "Betterleaks does the same job as Gitleaks and is updated more often: Gitleaks had its last release in March 2026."},
    "code": {"label": "Semgrep", "area": "security", "on": True, "docker": True, "does": "Risky code, such as input that reaches the database or the page unchecked", "sends": "",
             "repo": "semgrep/semgrep", "licence": "LGPL 2.1, with this app's own rules", "version": "1.190.0", "tag": "semgrep/semgrep:{v}", "digest": "sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402"},
    "headers": {"label": "Site protection", "area": "security", "on": True, "does": "Security headers, cookies, HTTPS and files that should not be public", "sends": "", "own": True, "page": True},
    "observatory": {"label": "MDN HTTP Observatory", "area": "security", "on": True, "does": "A second opinion on the live site's protection, as a grade", "sends": "The live address goes to Mozilla, which shows the result publicly", "live": True, "licence": "Online service"},
    "crawl": {"label": "Site crawler", "area": "seo", "on": True, "does": "Titles, descriptions, headings, links, sitemap, robots and AI crawlers, page by page", "sends": "", "own": True, "page": True},
    "pages": {"label": "Lighthouse and axe", "area": "speed", "on": True, "docker": True, "page": True, "does": "Speed, accessibility, page errors and phone layout, in a real browser", "sends": "",
              "repo": "GoogleChrome/lighthouse", "licence": "Apache 2.0", "version": LIGHTHOUSE},
    "psi": {"label": "PageSpeed Insights", "area": "speed", "on": False, "does": "Google's own speed test of the live site, with what real visitors measured", "sends": "The live address goes to Google", "live": True, "key": "psi_key", "licence": "Online service"},
}


class CheckError(Exception):
    pass


def finding(tool: str, area: str, severity: str, title: str, detail: str = "", fix: str = "", file: str = "", line: int | None = None, where: list[str] | None = None, ids: list[str] | None = None) -> dict:
    key = hashlib.sha256("|".join([tool, title, file, ",".join(ids or [])]).encode()).hexdigest()[:12]
    return {"key": key, "tool": tool, "area": area, "severity": severity, "title": title[:200], "detail": detail[:900], "fix": fix[:600], "file": file, "line": line, "where": (where or [])[:12], "ids": (ids or [])[:12]}


# ---------------------------------------------------------------- a tool in its own container
def pack(files: dict[str, bytes], folders: tuple[str, ...] = ()) -> io.BytesIO:
    out, made = io.BytesIO(), set()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for d in folders:
            tar.addfile(preview.Previews._entry(d, folder=True))
            made.add(d)
        for name, data in files.items():
            parts = name.split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in made and d != "tool":
                    tar.addfile(preview.Previews._entry(d, folder=True))
                    made.add(d)
            tar.addfile(preview.Previews._entry(name, len(data)), io.BytesIO(data))
    out.seek(0)
    return out


def boxed(instance: str, image: str, argv: list[str], files: io.BytesIO, net: str = "none", timeout: int = 240, memory: str = "768m", entry: str | None = None, env: dict | None = None, user: str = "1000:1000", take: str = "", cancel: threading.Event | None = None) -> tuple[int, str, dict[str, bytes]]:
    """Run one tool on a copy of the files. Returns its exit code, what it wrote, and the files in `take`."""
    exe = preview.docker_cmd()
    if not exe:
        raise CheckError("Docker is not installed.")
    name = f"acf-check-{instance}-{uuid.uuid4().hex[:8]}"
    preview.docker("create", "--name", name, "--label", f"{preview.LABEL}={instance}", "--network", net, "--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", memory, "--memory-swap", memory,
                   "--cpus", "2", "--pids-limit", "512", "--log-opt", "max-size=30m", *(a for k, v in {"HOME": "/tmp", **(env or {})}.items() for a in ("-e", f"{k}={v}")), *(["--entrypoint", entry] if entry else []), image, *argv, timeout=60)
    try:
        with tempfile.TemporaryFile() as f:
            f.write(files.getbuffer())
            f.seek(0)
            preview.docker("cp", "-", f"{name}:/", stdin=f, timeout=180)
        with tempfile.TemporaryFile() as so, tempfile.TemporaryFile() as se:
            p = subprocess.Popen([*exe, "start", "-a", name], stdin=subprocess.DEVNULL, stdout=so, stderr=se)
            end = time.time() + timeout
            while p.poll() is None:
                if time.time() > end or (cancel and cancel.is_set()):
                    p.kill()
                    p.wait()
                    raise CheckError("stopped" if cancel and cancel.is_set() else f"It took longer than {timeout // 60} minutes.")
                time.sleep(0.2)
            so.seek(0)
            se.seek(0)
            text, err = so.read(40_000_000).decode("utf-8", "replace"), se.read(20_000).decode("utf-8", "replace")
        got: dict[str, bytes] = {}
        if take:
            r = subprocess.run([*exe, "cp", f"{name}:{take}", "-"], capture_output=True, timeout=60)
            if r.returncode == 0:
                with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tar:
                    for m in tar:
                        if m.isfile() and m.size < 5_000_000:
                            got[m.name.split("/")[-1]] = tar.extractfile(m).read()
        return p.returncode, text or err, got
    finally:
        with contextlib.suppress(Exception):
            preview.docker("rm", "-f", "-v", name, check=False)


def image_of(tool: str, own: dict | None = None) -> str:
    t = {**TOOLS[tool], **(own or {})}
    return t["tag"].format(v=t["version"]) + "@" + t["digest"]


def need_image(ref: str, step: Callable[[str], None], label: str) -> str:
    if not re.search(r"sha256:", preview.docker("image", "inspect", "-f", "{{.Id}}", ref, check=False)):
        step(f"Downloading {label}. This happens once.")
        preview.fetch("pull", "-q", ref, timeout=1500)
    return ref


def browser_image(step: Callable[[str], None]) -> str:
    recipe = f"""FROM node:22-slim
USER root
RUN apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation ca-certificates && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /tool /out && cd /tool && npm init -y >/dev/null && npm install --no-audit --no-fund --omit=dev lighthouse@{LIGHTHOUSE} && npm cache clean --force && chown 1000:1000 /out /tool
"""
    tag = "ai-code-fix-env:pages-" + hashlib.sha256(recipe.encode()).hexdigest()[:12]
    if not preview.docker("images", "-q", tag).strip():
        step("Installing the browser that opens the pages. This happens once and can take a few minutes.")
        preview.fetch("build", "-q", "--label", f"{preview.LABEL}=image", "-t", tag, "-", stdin=recipe.encode(), timeout=1500)
    return tag


# ---------------------------------------------------------------- tools that read the code
LOCKS = re.compile(r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|composer\.lock|requirements[^/]*\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|pdm\.lock|Gemfile\.lock|go\.mod|Cargo\.lock|pom\.xml|gradle\.lockfile|packages\.lock\.json|pubspec\.lock|mix\.lock)$")
SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def _sev(score: Any) -> str:
    try:
        n = float(score)
    except (TypeError, ValueError):
        return "medium"
    return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"


def run_osv(ctx: "Job") -> list[dict]:
    files = {"code/" + r: d for r, d in ctx.files.items() if LOCKS.search(r)}
    if not files:
        if any(r.split("/")[-1] == "package.json" for r in ctx.files):
            raise CheckError("The project has no lock file (such as package-lock.json), so the exact package versions are not known.")
        raise CheckError("The project lists no packages.")
    code, text, _ = boxed(ctx.instance, ctx.image("osv"), ["scan", "source", "-r", "/code", "--format", "json", "--all-packages"], pack(files), net="bridge", cancel=ctx.cancel)
    try:
        d = json.loads(text[text.index("{"):])
    except ValueError:
        raise CheckError("It could not read the package list. " + text.strip()[-200:])
    out, packages = [], {}
    wanted: dict[str, set[str]] = {}  # what the project itself asks for, as opposed to what those packages bring along
    for rel, data in ctx.files.items():
        kind = {"package.json": "npm", "composer.json": "Packagist"}.get(rel.split("/")[-1])
        if kind:
            try:
                m = json.loads(data)
                wanted.setdefault(kind, set()).update(k for part in ("dependencies", "devDependencies", "optionalDependencies", "require", "require-dev") for k in (m.get(part) or {}))
            except (ValueError, AttributeError, TypeError):
                pass
    for r in d.get("results") or []:
        src = str((r.get("source") or {}).get("path") or "").removeprefix("/code/")
        for p in r.get("packages") or []:
            pk = p.get("package") or {}
            name, ver, eco = str(pk.get("name")), str(pk.get("version")), str(pk.get("ecosystem"))
            packages[f"{eco}|{name}|{ver}"] = sorted({v["id"] for v in p.get("vulnerabilities") or []})
            vulns = {v["id"]: v for v in p.get("vulnerabilities") or []}
            direct = wanted.get(eco)
            if not vulns:
                continue
            groups = p.get("groups") or [{"ids": [i]} for i in vulns]
            worst = min((SEVERITIES.index(_sev(g.get("max_severity")) if g.get("max_severity") else SEV.get(str(((vulns.get(g["ids"][0]) or {}).get("database_specific") or {}).get("severity")), "medium")) for g in groups), default=2)
            above = []  # the smallest step that closes every hole
            for v in vulns.values():
                f = sorted({e["fixed"] for a in v.get("affected") or [] if (a.get("package") or {}).get("name") == name for rg in a.get("ranges") or [] for e in rg.get("events") or [] if "fixed" in e and not re.fullmatch(r"[0-9a-f]{40}", e["fixed"]) and _ver(e["fixed"]) > _ver(ver)}, key=lambda x: (bool(re.search(r"[a-z]", x)), _ver(x)))
                above += f[:1]
            above.sort(key=_ver)
            say = [str(v.get("summary") or v.get("details") or "")[:140].split("\n")[0] for v in vulns.values()]
            ids = sorted({i for v in vulns.values() for i in [v["id"], *(v.get("aliases") or [])]}, key=lambda i: (not i.startswith("CVE"), i))
            dev = "dev" in str(p.get("dependency_groups") or "")
            out.append(finding("osv", "security", SEVERITIES[min(worst + (1 if dev else 0), 3)], f"{name} {ver} has {len(groups)} known security {'hole' if len(groups) == 1 else 'holes'}", "; ".join(x for x in say[:4] if x) + (". Used only during development." if dev else ""),
                               (f"Update {name} to {above[-1]} or newer." if direct is None or name in direct else f"It comes in with another package. Update the package that needs it, or set {name} {above[-1]} or newer as an override.") if above else f"No fixed version of {name} is known. Consider replacing it.", src, ids=ids))
    ctx.extra["packages"] = packages
    return out


def _ver(v: str) -> tuple:
    return tuple((0, int(x), "") if x.isdigit() else (-1, 0, x) for x in re.split(r"[.\-+]", str(v).lstrip("v"))[:6])


def run_leaks(ctx: "Job", tool: str = "gitleaks") -> list[dict]:
    files = pack({"code/" + r: d for r, d in ctx.files.items() if not LOCKS.search(r)}, ("code", "out"))
    if tool == "gitleaks":
        argv = ["dir", "/code", "--report-format", "json", "--report-path", "/out/r.json", "--redact", "--no-banner", "--exit-code", "0"]
    else:  # version 2 of Betterleaks; checking a key against its service is a separate option that is never used
        argv = ["fs", "/code", "--output", "/out/r.json", "--redact", "--no-banner", "--silent", "--exit-code", "0"]
    code, text, got = boxed(ctx.instance, ctx.image(tool), argv, files, take="/out", cancel=ctx.cancel)
    if "r.json" not in got:
        raise CheckError("It did not finish. " + text.strip()[-200:])
    rows = json.loads(got["r.json"] or b"[]") or []
    if isinstance(rows, dict):
        rows = rows.get("findings") or rows.get("results") or []
    out = []
    for r in rows:
        low = {str(k).lower(): v for k, v in r.items()}
        at = low.get("location") if isinstance(low.get("location"), dict) else {}
        file = str(low.get("file") or at.get("path") or "").removeprefix("/code/").removeprefix("code/")
        rule = str(low.get("ruleid") or low.get("rule_id") or "secret")
        test = bool(re.search(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|docs?)/|\.(example|sample|md)$", file, re.I))
        out.append(finding(tool, "security", "low" if test else "high", f"A secret is written in the code: {rule.replace('-', ' ')}", str(low.get("description") or "") + (" It is in a test or example file, so it may be harmless." if test else ""),
                           "Move it to an environment value, and replace the key at its service: whoever has the code has the old one.", file, low.get("startline") or at.get("start_line")))
    return out


def run_code(ctx: "Job") -> list[dict]:
    keep = {"code/" + r: d for r, d in ctx.files.items() if re.search(r"\.(js|jsx|mjs|cjs|ts|tsx|php|py|html?|vue|ejs|rb)$", r) and not re.search(r"\.min\.(js|css)$|(^|/)(tests?|__tests__)/", r) and len(d) < 700_000}
    if not keep:
        raise CheckError("No code in a language it reads.")
    keep["rules/code.yml"] = (HERE / "rules" / "code.yml").read_bytes()
    code, text, _ = boxed(ctx.instance, ctx.image("code"), ["semgrep", "scan", "--config", "/rules/code.yml", "--json", "--metrics", "off", "--disable-version-check", "--no-git-ignore", "--quiet", "--jobs", "2", "--timeout", "10", "--max-memory", "1200", "/code"],
                          pack(keep), timeout=300, memory="1536m", env={"SEMGREP_SEND_METRICS": "off"}, cancel=ctx.cancel)
    try:
        d = json.loads(text[text.index("{"):])
    except ValueError:
        raise CheckError("It did not finish. " + text.strip()[-200:])
    groups: dict[tuple, dict] = {}
    for r in d.get("results") or []:
        e, file = r.get("extra") or {}, str(r.get("path") or "").removeprefix("/code/")
        rule, m = str(r.get("check_id")).split(".")[-1], e.get("metadata") or {}
        f = groups.setdefault((rule, file), finding("code", "security", str(m.get("level") or "medium"), str(m.get("title") or rule), str(e.get("message") or ""), str(m.get("fix") or ""), file, (r.get("start") or {}).get("line")))
        f["where"].append(f"line {(r.get('start') or {}).get('line')}")
    for f in groups.values():
        f["where"] = [] if len(f["where"]) == 1 else f["where"][:12]
    return list(groups.values())


# ---------------------------------------------------------------- tools that open the site
class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title, self.h1, self.meta, self.links, self.imgs, self.no_alt, self.ld, self.lang, self.canonical, self.text = "", [], {}, [], 0, 0, [], "", "", []
        self.icon, self.headings, self.inputs, self.scripts, self._in, self._skip = False, [], [], [], None, 0

    def handle_starttag(self, tag: str, a: list) -> None:
        d = {k: v or "" for k, v in a}
        if tag == "html":
            self.lang = d.get("lang", "")
        elif tag == "meta":
            k = (d.get("name") or d.get("property") or "").lower()
            if k and k not in self.meta:
                self.meta[k] = d.get("content", "").strip()
        elif tag == "a" and d.get("href"):
            self.links.append(d["href"])
        elif tag == "img":
            self.imgs += 1
            self.no_alt += "alt" not in d
        elif tag == "link":
            rel = d.get("rel", "").lower().split()
            if "canonical" in rel:
                self.canonical = d.get("href", "")
            self.icon = self.icon or "icon" in rel
        elif tag == "script":
            if d.get("src"):
                self.scripts.append(d["src"])
            self._in = "ld" if "ld+json" in d.get("type", "") else None
            if self._in:
                self.ld.append("")
        if tag in ("script", "style", "noscript", "template"):
            self._skip += 1
        if tag in ("title", "h1") and not self._skip:
            self._in = tag
            if tag == "h1":
                self.h1.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript", "template"):
            self._skip = max(0, self._skip - 1)
        if tag in ("title", "h1", "script"):
            self._in = None

    def handle_data(self, t: str) -> None:
        if self._in == "ld":
            self.ld[-1] += t
        elif self._in == "title":
            self.title += t
        elif not self._skip:
            if self._in == "h1":
                self.h1[-1] += t
            self.text.append(t)


SKIP_URL = re.compile(r"\.(png|jpe?g|gif|svg|webp|avif|ico|css|js|mjs|pdf|zip|mp4|webm|mp3|woff2?|xml|json|txt|docx?|xlsx?)$|(^|/)(logout|signout|log-out|sign-out|delete|remove)(/|$|\.)", re.I)
SEARCH_BOTS, AI_BOTS = ("Googlebot", "Bingbot"), ("OAI-SearchBot", "ChatGPT-User", "Claude-SearchBot", "Claude-User", "PerplexityBot", "Google-Extended", "Applebot")
SIGNALS = {"Google Analytics 4": r"gtag/js\?id=G-|['\"]G-[A-Z0-9]{8,12}['\"]", "Google Tag Manager": r"googletagmanager\.com/(gtm|ns)|GTM-[A-Z0-9]{5,}", "Plausible": r"plausible\.io/js", "Matomo": r"matomo\.(js|php)|_paq\.push", "Microsoft Clarity": r"clarity\.ms/tag",
           "Meta Pixel": r"connect\.facebook\.net/.{0,20}fbevents", "Umami": r"umami\.(is|js)|data-website-id", "PostHog": r"posthog", "Hotjar": r"static\.hotjar\.com"}


def public_site(url: str) -> str:
    """The live address the person gives. It must be a public web address, so this can never be pointed at this computer or network."""
    url = str(url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    u = urlsplit(url)
    try:
        host, port = u.hostname or "", u.port
    except ValueError:
        host, port = "", None
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", host, re.I) or u.username or port not in (None, 80, 443):
        raise CheckError("Give the site's public address, such as https://example.com.")
    return f"{u.scheme.lower()}://{host.lower()}"


def not_private(host: str) -> None:
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        raise CheckError(f"{host} could not be found.")
    if any(not ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs):
        raise CheckError(f"{host} leads to a private address, so it was not opened.")


class Site:
    """One place to look at: the running preview or the live site. Never leaves it."""

    def __init__(self, base: str, live: bool):
        self.base, self.live, self.host = base.rstrip("/"), live, urlsplit(base).hostname or ""
        self.http = httpx.Client(timeout=20, follow_redirects=False, trust_env=False, headers={"user-agent": UA, "accept": "text/html,*/*;q=0.8"}, limits=httpx.Limits(max_connections=6))
        self.moved = ""

    def same(self, url: str) -> bool:
        h = urlsplit(url).hostname or ""
        return h == self.host or (self.live and h.removeprefix("www.") == self.host.removeprefix("www."))

    def get(self, url: str, hops: int = 5) -> tuple[httpx.Response | None, str]:
        """Follows redirects, but only within the site."""
        url = urljoin(self.base + "/", url)
        for _ in range(hops):
            if not self.same(url):
                return None, url
            if self.live:
                not_private(urlsplit(url).hostname or "")
            with self.http.stream("GET", url) as r:
                body = b""
                for part in r.iter_bytes():
                    body += part
                    if len(body) > 2_500_000:
                        break
            res = httpx.Response(r.status_code, headers=[(k, v) for k, v in r.headers.multi_items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")], content=body, request=r.request)
            if r.is_redirect and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            return res, url
        return None, url

    def path(self, url: str) -> str:
        u = urlsplit(url)
        return (u.path or "/") + ("?" + u.query if u.query else "")


def robots_allows(text: str, bot: str, path: str = "/") -> bool:
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    agents, rules, last = [], [], ""
    for line in text.splitlines():
        k, _, v = line.split("#")[0].partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "user-agent":
            if last != "user-agent" and agents:
                groups.append((agents, rules))
                agents, rules = [], []
            agents.append(v.lower())
        elif k in ("allow", "disallow"):
            rules.append((k, v))
        else:
            continue
        last = k
    groups.append((agents, rules))
    mine = [r for a, r in groups if bot.lower() in a] or [r for a, r in groups if "*" in a]
    best = ("allow", "")
    for k, v in (x for r in mine for x in r):
        if v and re.match(re.escape(v).replace(r"\*", ".*").replace(r"\$", "$"), path) and (len(v) > len(best[1]) or (len(v) == len(best[1]) and k == "allow")):
            best = (k, v)
    return best[0] == "allow"


def run_crawl(ctx: "Job") -> list[dict]:
    site, out = ctx.site, []
    try:
        first, home = site.get("/")
    except httpx.HTTPError:
        raise CheckError("The site did not answer.")
    if first is None or first.status_code >= 500:
        raise CheckError("The site's first page did not load" + (f" (error {first.status_code})." if first is not None else f": it leads to {home}."))

    def text_of(path: str, kinds: str) -> str | None:
        with contextlib.suppress(httpx.HTTPError, CheckError):
            r, _ = site.get(path)
            if r is not None and r.status_code == 200 and re.search(kinds, r.headers.get("content-type", "")) and "<html" not in r.text[:500].lower():
                return r.text
        return None

    robots = text_of("/robots.txt", "text/plain|^$")
    maps = re.findall(r"(?im)^\s*sitemap:\s*(\S+)", robots or "") or ["/sitemap.xml"]
    urls: list[str] = []
    sitemap = None
    for m in maps[:3]:
        t = text_of(site.path(m), "xml|text|^$")
        if t and "<loc>" in t:
            sitemap = t
            locs = re.findall(r"<loc>\s*(.*?)\s*</loc>", t, re.S)
            if "<sitemapindex" in t:
                for x in locs[:3]:
                    locs = locs + re.findall(r"<loc>\s*(.*?)\s*</loc>", text_of(site.path(x), "xml|text|^$") or "", re.S)
                locs = [x for x in locs if not x.endswith(".xml")]
            urls += [site.path(x) for x in locs[:500]]
    queue, seen, pages, links = ["/", *dict.fromkeys(urls[:25])], set(), {}, {}
    end = time.time() + 90
    with ThreadPoolExecutor(5) as pool:
        while queue and len(pages) < 40 and time.time() < end and not ctx.cancel.is_set():
            batch = []
            while queue and len(batch) < 5:
                p = queue.pop(0)
                if p not in seen and not SKIP_URL.search(p.split("?")[0]):
                    seen.add(p)
                    batch.append(p)

            def look(p: str):
                try:
                    return p, site.get(p)
                except (httpx.HTTPError, httpx.InvalidURL, CheckError):
                    return p, (None, "")

            for p, (r, url) in pool.map(look, batch):
                if r is None:
                    if not url or site.same(url):
                        links.setdefault(p, {"status": 0, "from": []})
                    continue
                links.setdefault(p, {"from": []})["status"] = r.status_code
                if r.status_code != 200 or "html" not in r.headers.get("content-type", "html"):
                    continue
                h = Page()
                with contextlib.suppress(Exception):
                    h.feed(r.text)
                real = site.path(url)
                if real in pages:
                    continue
                pages[real] = {"p": h, "raw": r.text, "noindex": "noindex" in (h.meta.get("robots", "") + r.headers.get("x-robots-tag", "")).lower()}
                for a in h.links:
                    a = a.strip()
                    if re.match(r"^(mailto|tel|javascript|data|#)", a, re.I) or not a:
                        continue
                    full = urljoin(url, a.split("#")[0])
                    if urlsplit(full).scheme in ("http", "https") and site.same(full):
                        q = site.path(full)
                        links.setdefault(q, {"from": []})["from"].append(real)
                        if q not in seen and q.count("?") == 0:
                            queue.append(q)
    if not pages:
        raise CheckError("No page could be read.")
    index = {k: v for k, v in pages.items() if not v["noindex"]} or pages
    n = len(index)
    marks: list[tuple[str, float, float]] = []  # area, weight, share that is right

    def rule(area: str, weight: float, bad: list[str], sev: str, title: str, detail: str, fix: str, of: int | None = None) -> None:
        marks.append((area, weight, 1 - min(1, len(bad) / max(1, of or n))))
        if bad:
            out.append(finding("crawl", area, sev, title, detail, fix, where=sorted(dict.fromkeys(bad))))

    def dupes(get: Callable[[Page], str]) -> list[str]:
        by: dict[str, list[str]] = {}
        for k, v in index.items():
            if get(v["p"]).strip():
                by.setdefault(get(v["p"]).strip().lower(), []).append(k)
        return [k for l in by.values() if len(l) > 1 for k in l]

    P = {k: v["p"] for k, v in index.items()}
    words = {k: len(" ".join(p.text).split()) for k, p in P.items()}
    rule("seo", 10, [k for k, p in P.items() if not p.title.strip()], "high", "Pages without a title", "The title is the headline in search results.", "Give each page its own title of about 30 to 60 characters, with what the page offers.")
    rule("seo", 6, dupes(lambda p: p.title), "medium", "Several pages share the same title", "Search engines cannot tell these pages apart.", "Write a title for each page that says what only that page has.")
    rule("seo", 3, [k for k, p in P.items() if p.title.strip() and not 15 <= len(p.title.strip()) <= 65], "low", "Titles that are very short or too long", "Long titles are cut off in results; short ones say too little.", "Aim for 30 to 60 characters.")
    rule("seo", 7, [k for k, p in P.items() if not p.meta.get("description")], "medium", "Pages without a description", "Search engines often show it under the title.", "Add a meta description of about 70 to 155 characters that says what a visitor gets.")
    rule("seo", 3, dupes(lambda p: p.meta.get("description", "")), "low", "Several pages share the same description", "", "Write one for each page.")
    rule("seo", 5, [k for k, p in P.items() if len([h for h in p.h1 if h.strip()]) == 0 and words[k] > 0], "medium", "Pages without a main heading", "", "Add one h1 that names the page's topic.")
    rule("seo", 4, [k for k, p in P.items() if not p.canonical], "low", "Pages without a canonical link", "It tells search engines which address counts when a page can be opened at several.", "Add a canonical link with the page's own full address.")
    rule("seo", 3, [k for k, p in P.items() if not p.lang], "low", "The page language is not set", "", 'Set it on the html tag, for example lang="en".')
    rule("seo", 4, [k for k, p in P.items() if not (p.meta.get("og:title") and p.meta.get("og:image"))], "low", "No preview card for shared links", "Links shared in chats and on social media show no title or picture.", "Add og:title, og:description and og:image.")
    bad_ld = []
    for k, p in P.items():
        for t in p.ld:
            try:
                json.loads(t)
            except ValueError:
                bad_ld.append(k)
    rule("seo", 4, bad_ld, "medium", "Structured data that cannot be read", "The JSON-LD on these pages is not valid.", "Correct the JSON.")
    rule("seo", 3, [] if any(p.ld for p in P.values()) else ["/"], "low", "No structured data", "It helps search engines and AI answers understand who runs the site and what it offers.", "Add JSON-LD for the organisation and for what the pages are about, using only facts that are on the page.", of=1)
    rule("seo", 5, [k for k, p in P.items() if p.no_alt], "low", "Pictures without a description", "", 'Describe each picture in its alt text, or use alt="" for decoration.')
    thin = [k for k, p in P.items() if words[k] < 40 and p.scripts]  # without a script nothing is filled in later: it is just short
    rule("seo", 2, [k for k in P if words[k] < 40 and k not in thin], "low", "Pages with very little text", "Search engines have little to go by.", "Say what a visitor wants to know there, if the page is meant to be found.")
    rule("seo", 8, thin, "high" if len(thin) > n / 2 else "medium", "Little or no text without JavaScript", "The page arrives almost empty and is filled in by JavaScript. Google reads it later; most AI crawlers and link previews do not see it at all.", "Render the content on the server or when building the site.")
    rule("seo", 9, [k for k, v in pages.items() if v["noindex"]], "medium", "Pages kept out of search", "They carry noindex. That is right for private pages, wrong for public ones.", "Remove noindex from pages people should find.", of=len(pages))
    broken = {k: v for k, v in links.items() if v.get("status") in (0, 404, 410, 500, 502, 503) and v["from"]}
    marks.append(("bugs", 8, 1 - min(1, len(broken) / max(4, len(links)) * 4)))
    marks.append(("seo", 6, 1 - min(1, len(broken) / max(4, len(links)) * 4)))
    if broken:
        out.append(finding("crawl", "bugs", "high" if len(broken) > 3 else "medium", f"{len(broken)} broken {'link' if len(broken) == 1 else 'links'} within the site", "; ".join(f"{k} (linked from {v['from'][0]})" for k, v in list(broken.items())[:8]), "Correct the address, restore the page or redirect it.", where=list(broken)))
    blocked = [b for b in SEARCH_BOTS if robots and not robots_allows(robots, b)]
    ai_blocked = [b for b in AI_BOTS if robots and not robots_allows(robots, b)]
    rule("crawlers", 4, [] if robots is not None else ["/robots.txt"], "low", "No robots.txt", "Crawlers are allowed without it, but it is where they look for the sitemap.", "Add robots.txt that allows crawling and names the sitemap.", of=1)
    rule("crawlers", 12, ["/robots.txt"] if blocked else [], "critical", "Search engines are blocked", f"robots.txt keeps out {', '.join(blocked)}, so the site cannot rank.", "Remove the rule that disallows the whole site.", of=1)
    rule("crawlers", 5, ["/robots.txt"] if ai_blocked else [], "medium", "Some AI assistants are blocked", f"robots.txt keeps out {', '.join(ai_blocked)}, so answers there will not point to the site.", "Allow them, unless you keep them out on purpose.", of=1)
    rule("crawlers", 8, [] if sitemap else ["/sitemap.xml"], "medium", "No sitemap", "It lists the pages for search engines.", "Add sitemap.xml with every public page, and name it in robots.txt.", of=1)
    if sitemap:
        dead = [u for u in dict.fromkeys(urls[:25]) if links.get(u, {}).get("status") not in (200, None)]
        rule("crawlers", 5, dead, "medium", "The sitemap lists pages that do not open", "", "Take them out of the sitemap or restore them.", of=max(1, len(urls[:25])))
        rule("crawlers", 3, [k for k in index if k not in urls and k.rstrip("/") not in {u.rstrip("/") for u in urls}] if len(urls) < 500 else [], "low", "Pages missing from the sitemap", "", "Add them, ideally by generating the sitemap.")
    with contextlib.suppress(httpx.HTTPError, CheckError):
        r, _ = site.get(f"/acf-no-such-page-{uuid.uuid4().hex[:6]}")
        rule("crawlers", 4, ["/any-missing-page"] if r is not None and r.status_code == 200 else [], "low", "Missing pages answer as if they existed", "An address that does not exist answers 200 instead of 404.", "Answer with status 404 and a helpful page.", of=1)
    raw = " ".join(v["raw"][:400_000] for v in list(pages.values())[:6])
    ctx.extra["signals"] = {"analytics": [k for k, rx in SIGNALS.items() if re.search(rx, raw)], "google_verified": "google-site-verification" in raw, "bing_verified": "msvalidate.01" in raw}
    ctx.extra["paths"] = _varied(list(index))
    ctx.extra["html"] = {k: P_raw["raw"].encode() for k, P_raw in list(pages.items())[:12]}
    ctx.extra["seen"] = {"pages": len(pages), "links": len(links)}
    for area in ("seo", "crawlers", "bugs"):
        mine = [(w, s) for a, w, s in marks if a == area]
        if mine:
            ctx.scores.setdefault(area, []).append((round(100 * sum(w * s for w, s in mine) / sum(w for w, _ in mine)), 2))
    return out


def _varied(paths: list[str], n: int = 6) -> list[str]:
    """The first page, then one of each kind: /blog/a and /blog/b look the same."""
    paths = sorted(paths, key=lambda p: (p != "/", p.count("/"), len(p)))
    kinds, first, rest = set(), [], []
    for p in paths:
        k = "/".join(p.split("?")[0].split("/")[:-1]) + str(p.count("/"))
        (rest if k in kinds and p.count("/") > 1 else first).append(p)
        kinds.add(k)
    return (first + rest)[:n]


EXPOSED = {"/.env": rb"(?m)^[A-Z][A-Z0-9_]+\s*=", "/.git/HEAD": rb"^ref: refs/", "/.git/config": rb"\[core\]", "/phpinfo.php": rb"PHP Version", "/composer.lock": rb'"content-hash"', "/backup.sql": rb"(?i)(CREATE TABLE|INSERT INTO)", "/database.sql": rb"(?i)(CREATE TABLE|INSERT INTO)",
           "/dump.sql": rb"(?i)(CREATE TABLE|INSERT INTO)", "/wp-config.php.bak": rb"DB_PASSWORD", "/.DS_Store": rb"\x00\x00\x00\x01Bud1", "/server-status": rb"Apache Server Status", "/debug.log": rb"PHP (Notice|Warning|Fatal)"}


def run_headers(ctx: "Job") -> list[dict]:
    site, out = ctx.live or ctx.site, []
    try:
        r, url = site.get("/")
    except httpx.HTTPError:
        raise CheckError("The site did not answer.")
    if r is None:
        raise CheckError(f"The site leads to {url}.")
    h, https = r.headers, url.startswith("https://")
    csp = h.get("content-security-policy", "")
    where = "Set it in the web server or in the app's responses."

    def miss(bad: bool, sev: str, title: str, detail: str, fix: str) -> None:
        if bad:
            out.append(finding("headers", "security", sev, title, detail, fix + " " + where))

    pages = ctx.keys.get("kind") != "api"  # these two protect pages, not answers to programs
    miss(pages and not csp, "medium", "No Content-Security-Policy", "Without it, a script that gets into a page can do anything there.", "Start with Content-Security-Policy-Report-Only, then enforce it once nothing breaks.")
    miss(pages and "frame-ancestors" not in csp and not h.get("x-frame-options"), "medium", "Other sites can show this site inside theirs", "That allows tricking visitors into clicking things (clickjacking).", "Send X-Frame-Options: SAMEORIGIN or the frame-ancestors policy.")
    miss(h.get("x-content-type-options", "").lower() != "nosniff", "low", "Browsers may guess file types", "", "Send X-Content-Type-Options: nosniff.")
    miss(not h.get("referrer-policy"), "low", "No referrer policy", "Full page addresses can be passed on to other sites.", "Send Referrer-Policy: strict-origin-when-cross-origin.")
    miss(site.live and bool(re.search(r"\d+\.\d+", h.get("server", "") + h.get("x-powered-by", ""))), "low", "The server tells its version", f"It answers with {h.get('server', '')} {h.get('x-powered-by', '')}".strip() + ", which helps attackers choose.", "Hide the version.")
    for c in h.get_list("set-cookie"):
        name, low = c.split("=")[0].strip(), c.lower()
        if re.search(r"sess|sid|auth|token|login|jwt", name, re.I) and ("httponly" not in low or "samesite" not in low or (https and "secure" not in low)):
            miss(True, "medium", f"The login cookie {name[:40]} is not fully protected", "", "Set HttpOnly, SameSite=Lax and, on HTTPS, Secure.")
    if site.live:
        miss(not https, "high", "The site opens without HTTPS", "Anyone on the way can read and change it.", "Get a certificate (free from Let's Encrypt) and redirect http to https.")
        miss(https and "max-age" not in h.get("strict-transport-security", ""), "low", "HTTPS is not enforced for the next visit", "", "Send Strict-Transport-Security: max-age=31536000.")
        if https:
            with contextlib.suppress(httpx.HTTPError, CheckError):
                rr = site.http.get("http://" + site.host + "/")
                miss(rr.status_code == 200, "medium", "http is not redirected to https", "", "Redirect every http address to https.")
            with contextlib.suppress(OSError, ValueError):
                with socket.create_connection((site.host, 443), 10) as s, ssl.create_default_context().wrap_socket(s, server_hostname=site.host) as t:
                    left = (ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]) - time.time()) / 86400
                miss(left < 21, "high" if left < 7 else "medium", f"The certificate runs out in {int(left)} days", "After that browsers refuse to open the site.", "Renew it, and make renewal automatic.")
    for path, rx in EXPOSED.items():
        if ctx.cancel.is_set():
            break
        with contextlib.suppress(httpx.HTTPError, CheckError):
            e, _ = site.get(path)
            if e is not None and e.status_code == 200 and re.search(rx, e.content[:20000]):
                out.append(finding("headers", "security", "critical" if path in ("/.env", "/backup.sql", "/database.sql", "/dump.sql", "/wp-config.php.bak") else "high", f"{path} can be opened by anyone", "It can give away passwords, code or data.", "Remove it from the public folder or block it in the server, and change every password in it.", where=[path]))
    return out


def run_observatory(ctx: "Job") -> list[dict]:
    try:
        d = httpx.post("https://observatory-api.mdn.mozilla.net/api/v2/scan", params={"host": ctx.live.host}, timeout=60, headers={"user-agent": UA}).json()
    except (httpx.HTTPError, ValueError):
        raise CheckError("The service did not answer.")
    if d.get("error") or d.get("score") is None:
        raise CheckError("The service could not check the site.")
    ctx.extra["observatory"] = {"grade": d["grade"], "score": d["score"], "link": d.get("details_url")}
    ctx.scores.setdefault("security", []).append((min(100, int(d["score"])), 1))
    return [] if d["score"] >= 70 else [finding("observatory", "security", "medium" if d["score"] < 45 else "low", f"MDN Observatory grade {d['grade']}", f"{d.get('tests_failed')} of {d.get('tests_quantity')} tests failed.", "Add the missing security headers listed under Site protection.")]


def run_psi(ctx: "Job") -> list[dict]:
    try:
        r = httpx.get("https://www.googleapis.com/pagespeedonline/v5/runPagespeed", params=[("url", ctx.live.base), ("strategy", "mobile"), *(("category", c) for c in ("performance", "seo", "accessibility"))], headers={"x-goog-api-key": ctx.keys.get("psi_key") or ""}, timeout=120)
        d = r.json()
    except (httpx.HTTPError, ValueError):
        raise CheckError("Google did not answer.")
    if r.status_code != 200:
        raise CheckError("Google refused: " + str((d.get("error") or {}).get("message"))[:160])
    cats = (d.get("lighthouseResult") or {}).get("categories") or {}
    field = (d.get("loadingExperience") or {}).get("metrics") or {}
    ctx.extra["psi"] = {"scores": {k: round(100 * (v.get("score") or 0)) for k, v in cats.items()}, "visitors": {k: {"value": v.get("percentile"), "rating": v.get("category")} for k, v in field.items()}}
    for k, area in (("performance", "speed"), ("seo", "seo"), ("accessibility", "accessibility")):
        if (cats.get(k) or {}).get("score") is not None:
            ctx.scores.setdefault(area, []).append((round(100 * cats[k]["score"]), 2 if k == "performance" else 1))
    slow = [k for k, v in field.items() if v.get("category") == "SLOW"]
    return [finding("psi", "speed", "high", "Real visitors find the site slow", "Google measured these as poor: " + ", ".join(k.replace("_", " ").lower() for k in slow), "Start with the largest picture and the scripts that run while loading.")] if slow else []


def run_pages(ctx: "Job") -> list[dict]:
    img = browser_image(ctx.step)
    ctx.step("Opening the pages in a browser")
    paths = ctx.extra.get("paths") or ["/"]
    holder = None
    if ctx.site.live:  # its own network, closed towards this computer and the local network
        holder = f"acf-check-{ctx.instance}-{uuid.uuid4().hex[:8]}"
        preview.docker("run", "-d", "--name", holder, "--label", f"{preview.LABEL}={ctx.instance}", "--dns", "1.1.1.1", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--entrypoint", "sh", preview.HELPER, "-c", " && ".join(f"ip route add blackhole {x}" for x in preview.PRIVATE) + " && sleep 900")
        net, base = f"container:{holder}", ctx.site.base
    else:
        net, base = f"container:{ctx.container}", f"http://localhost:{ctx.port}"
    try:
        job = json.dumps({"base": base, "paths": paths, "lh": True}).encode()
        code, text, got = boxed(ctx.instance, img, ["/tool/page_check.mjs"], pack({"tool/job.json": job, "tool/page_check.mjs": (HERE / "page_check.mjs").read_bytes()}), net=net, timeout=420, memory="1536m", entry="node", take="/out", cancel=ctx.cancel)
    finally:
        if holder:
            preview.docker("rm", "-f", holder, check=False)
    if "result.json" not in got:
        raise CheckError("The browser did not finish. " + text.strip()[-200:])
    d = json.loads(got["result.json"])
    if not d["pages"]:
        raise CheckError(d.get("error") or "No page could be opened.")
    ctx.shots = {f"{i}-{k}.jpg": got[f"{i}-{k}.jpg"] for i in range(len(d["pages"])) for k in ("wide", "phone") if f"{i}-{k}.jpg" in got}
    out, ps = [], d["pages"]

    def group(get: Callable[[dict], list[str]]) -> dict[str, list[str]]:
        g: dict[str, list[str]] = {}
        for p in ps:
            for x in dict.fromkeys(get(p)):
                g.setdefault(x, []).append(p["path"])
        return g

    for msg, at in group(lambda p: p["errors"]).items():
        out.append(finding("pages", "bugs", "medium", "The page reports an error: " + msg[:120], msg, "Find where this happens in the code and correct the cause.", where=at))
    for what, at in group(lambda p: [f"{f['url']} ({f['status'] or f.get('why')})" for f in p["failed"]]).items():
        out.append(finding("pages", "bugs", "low" if "favicon" in what else "medium", "Something on the page does not load: " + what[:120], what, "Correct the address, or add the missing file.", where=at))
    for p in ps:
        if p.get("problem") or p["status"] >= 500:
            out.append(finding("pages", "bugs", "high", f"{p['path']} does not open", p.get("problem") or f"Error {p['status']}", "Look at the log and correct the cause.", where=[p["path"]]))
    wide = [p["path"] for p in ps if p["wide"]]
    if wide:
        out.append(finding("pages", "design", "medium", "Pages are wider than a phone screen", "Visitors have to scroll sideways.", "Find the element that is too wide, and let it wrap or shrink.", where=wide))
    small = [p["path"] for p in ps if p["small"] > 2]
    if small:
        out.append(finding("pages", "design", "low", "Buttons that are hard to hit on a phone", "Some are smaller than 24 pixels.", "Make them at least 24 pixels high, better 44.", where=small))
    ax: dict[str, dict] = {}
    for p in ps:
        for v in p["a11y"]:
            a = ax.setdefault(v["id"], {**v, "at": [], "ex": v["at"], "n": 0})
            a["at"].append(p["path"])
            a["n"] += v["n"]
    for v in ax.values():
        out.append(finding("pages", "accessibility", {"critical": "high", "serious": "medium"}.get(v["impact"], "low"), PLAIN.get(v["id"], v["help"]), f"{v['n']} {'place' if v['n'] == 1 else 'places'}, for example {v['ex']}", "", where=v["at"], ids=[v["id"]]))
    lh = d.get("lighthouse") or {}
    for a in lh.get("audits") or []:
        if "performance" in a["in"] and "accessibility" not in a["in"]:
            out.append(finding("pages", "speed", "medium" if a["score"] < 0.5 and a["weight"] else "low", PLAIN.get(a["id"], a["title"]), (a["value"] + ". " if a["value"] else "") + a["about"], "", where=a["items"], ids=[a["id"]]))
        elif "seo" in a["in"] and a["id"] not in ("document-title", "meta-description", "image-alt", "canonical", "robots-txt"):
            out.append(finding("pages", "seo", "medium", a["title"], a["about"], "", where=a["items"], ids=[a["id"]]))
    for k, area in (("performance", "speed"), ("accessibility", "accessibility"), ("seo", "seo")):
        if (lh.get("scores") or {}).get(k) is not None:
            ctx.scores.setdefault(area, []).append((lh["scores"][k], 1))
    bugs = sum(1 for f in out if f["area"] == "bugs")
    ctx.scores.setdefault("bugs", []).append((max(5, 100 - 12 * bugs), 1))
    ctx.scores.setdefault("design", []).append((max(20, 100 - 35 * len(wide) // len(ps) - 15 * len(small) // len(ps)), 1))
    ctx.extra["pages"] = [{k: p.get(k) for k in ("path", "status", "title", "words", "wide")} for p in ps]
    ctx.extra["look"], ctx.extra["lighthouse"] = d.get("look"), {"scores": lh.get("scores"), "metrics": lh.get("metrics"), "error": lh.get("error")}
    return out


def look(instance: str, container: str, port: int, path: str) -> tuple[dict, dict[str, bytes]]:
    """One page of the running preview, right now."""
    job = json.dumps({"base": f"http://localhost:{port}", "paths": [path], "lh": False}).encode()
    _, text, got = boxed(instance, browser_image(lambda t: None), ["/tool/page_check.mjs"], pack({"tool/job.json": job, "tool/page_check.mjs": (HERE / "page_check.mjs").read_bytes()}), net=f"container:{container}", timeout=70, memory="1024m", entry="node", take="/out")
    pages = json.loads(got.get("result.json") or b"{}").get("pages")
    if not pages:
        raise CheckError("The page could not be opened in a browser.")
    return pages[0], got


# what axe and Lighthouse call these is written for specialists
PLAIN = {"color-contrast": "Text with too little contrast", "button-name": "Buttons without a name", "link-name": "Links without a name", "image-alt": "Pictures without a description", "label": "Form fields without a label", "select-name": "Choice lists without a label", "html-has-lang": "The page language is not set",
         "heading-order": "Headings that skip a level", "landmark-one-main": "The main part of the page is not marked", "region": "Content outside the marked parts of the page", "page-has-heading-one": "No main heading", "meta-viewport": "Visitors cannot zoom in", "list": "Lists with the wrong structure", "duplicate-id-aria": "The same id used twice",
         "render-blocking-insight": "Files that hold up the first view", "render-blocking-resources": "Files that hold up the first view", "network-dependency-tree-insight": "Files that wait for one another", "unused-javascript": "JavaScript that is loaded but not used", "unused-css-rules": "Styles that are loaded but not used", "image-delivery-insight": "Pictures larger than needed",
         "unsized-images": "Pictures without a set size", "cache-insight": "Files that are not cached for long", "document-latency-insight": "The server answers slowly or without compression", "font-display-insight": "Text that waits for its font", "legacy-javascript-insight": "Old-style JavaScript for old browsers", "bf-cache": "Going back loads the page again", "total-byte-weight": "Heavy pages"}


RUN: dict[str, Callable[["Job"], list[dict]]] = {"osv": run_osv, "gitleaks": run_leaks, "betterleaks": lambda c: run_leaks(c, "betterleaks"), "code": run_code, "headers": run_headers, "observatory": run_observatory, "crawl": run_crawl, "pages": run_pages, "psi": run_psi}
STEPS = {"osv": "Looking for outdated building blocks", "gitleaks": "Looking for passwords left in the code", "betterleaks": "Looking for passwords left in the code", "code": "Looking for ways a stranger could get in", "headers": "Checking how well visitors are protected", "observatory": "Asking a public service how safe the site is",
         "crawl": "Reading your pages the way Google does", "pages": "Opening your pages on a computer and a phone", "psi": "Asking Google how fast the site is"}


# ---------------------------------------------------------------- one run
class Job:
    def __init__(self, instance: str, files: dict[str, bytes], secret_files: list[str], step: Callable[[str], None], cancel: threading.Event, tools: list[str], versions: dict, keys: dict, preview_at: tuple[str, str, int] | None, live: str):
        self.instance, self.files, self.secret_files, self.step, self.cancel, self.tools, self.versions, self.keys = instance, files, secret_files, step, cancel, tools, versions, keys
        self.live = Site(live, True) if live else None
        self.container, self.port = (preview_at[1], preview_at[2]) if preview_at else ("", 0)
        self.site = Site(preview_at[0], False) if preview_at else self.live
        self.scores: dict[str, list[tuple[int, int]]] = {}
        self.extra: dict[str, Any] = {}
        self.shots: dict[str, bytes] = {}
        self.through = 0
        self.state: dict[str, dict] = {}  # how each check went, readable while the others still run
        self.now: set[str] = set()
        said = [""]

        def once(t: str) -> None:
            if t != said[0]:
                said[0] = t
                step(t)

        self.step = once

    def image(self, tool: str) -> str:
        return need_image(image_of(tool, self.versions.get(tool)), self.step, TOOLS[tool]["label"])

    def run(self) -> dict:
        docker = preview.docker_status() == "ready"
        state = self.state
        found: list[dict] = []
        lock = threading.Lock()

        def one(t: str) -> None:
            spec = TOOLS[t]
            why = "Docker is not running." if spec.get("docker") and not docker else "Needs the live address." if spec.get("live") and not self.live else "Needs the preview to be running, or the live address." if spec.get("page") and not self.site else "Needs its key." if spec.get("key") and not self.keys.get(spec["key"]) else ""
            if why or self.cancel.is_set():
                state[t] = {"ok": None, "note": why or "Stopped."}
                return
            self.now.add(t)
            self.step(STEPS[t])
            t0 = time.time()
            try:
                got = RUN[t](self)
                with lock:
                    found.extend(got)
                state[t] = {"ok": True, "found": len(got), "seconds": round(time.time() - t0, 1)}
            except (CheckError, preview.PreviewError) as e:
                state[t] = {"ok": None if str(e).startswith(("The project", "No code")) else False, "note": str(e)}
            except Exception as e:  # one tool that fails must not lose the others' results
                state[t] = {"ok": False, "note": f"It failed: {type(e).__name__}: {str(e)[:200]}"}
            finally:
                self.now.discard(t)
                with lock:
                    self.through += 1

        code = [t for t in self.tools if t not in ("crawl", "pages", "html", "api") and not TOOLS[t].get("live") and t != "headers"]
        web = [t for t in self.tools if t not in ("crawl", "pages", "html", "api") and t not in code]

        def pages() -> None:  # the crawler finds the pages the browser then opens
            for t in ("api", "crawl", "pages", "html"):  # one after the other, so that the times measured are not each other's fault
                if t in self.tools:
                    one(t)

        with ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(one, t) for t in code + web] + [pool.submit(pages)]
            for j in jobs:
                j.result()
        if self.secret_files:  # counted on the line of the check that looks for secrets
            for t in ("gitleaks", "betterleaks"):
                if (state.get(t) or {}).get("ok"):
                    state[t]["found"] += len(self.secret_files)
                    break
        for f in self.secret_files:
            if any(t in self.tools for t in ("gitleaks", "betterleaks")):
                found.append(finding("gitleaks", "security", "high", "A file with secrets is part of the project", "Everyone who gets the code gets what is in it.", "Take it out of the repository, add it to .gitignore, and replace the keys that were in it.", f))
        if (state.get("pages") or {}).get("ok"):  # the browser found the same, with the exact place
            found = [f for f in found if f["title"] not in ("Pictures without a description", "The page language is not set")]
        order = {s: i for i, s in enumerate(SEVERITIES)}
        found.sort(key=lambda f: (order[f["severity"]], f["area"], f["title"]))
        return {"created": time.time(), "tools": state, "findings": found, "scores": self.score(found, state), "about": {k: v for k, v in self.extra.items() if k not in ("paths", "html")},
                "target": None if not self.site else {"live": self.site.live, "address": self.site.base if self.site.live else "the preview"}}

    def score(self, found: list[dict], state: dict) -> dict[str, int]:
        """Approximate, and the same way every time, so that two runs can be compared."""
        out = {a: round(sum(s * w for s, w in v) / sum(w for _, w in v)) for a, v in self.scores.items()}
        sec = [t for t in ("osv", "gitleaks", "betterleaks", "code", "headers", "ruff", "hadolint", "zizmor", "checkov", "address") if (state.get(t) or {}).get("ok")]
        if sec:
            n = {s: sum(1 for f in found if f["area"] == "security" and f["severity"] == s and f["tool"] != "observatory") for s in SEVERITIES}
            own = 100 - min(60, 25 * n["critical"] + 12 * n["high"]) - min(25, 4 * n["medium"]) - min(10, n["low"])
            cap = 49 if n["critical"] else 69 if n["high"] else 100  # one open door matters more than many small things done well
            both = self.scores.get("security") or []
            out["security"] = min(cap, round((own * 3 + sum(s * w for s, w in both)) / (3 + sum(w for _, w in both))))
        return out


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
