"""News that matters to a project: new security holes in its packages, versions that are no longer supported, holes that are being used
in attacks right now, changes to Google Search, and newer versions of the checking tools. Only official public sources are read.
Apart from package names and versions (osv.dev), nothing about the project is sent."""
from __future__ import annotations

import contextlib
import html
import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

SOURCES = {
    "osv": "https://api.osv.dev/v1/querybatch",
    "osv_one": "https://api.osv.dev/v1/vulns/",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "eol": "https://endoflife.date/api/v1/products/",
    "google": "https://status.search.google.com/incidents.json",
    "blog": "https://developers.google.com/search/blog/feed.xml",
    "github": "https://api.github.com/",
}
AGENT = {"user-agent": "ai-code-fix"}
DAY = 86400
# name in a package list -> (product on endoflife.date, name people know, words that CISA uses for it)
STACK: dict[str, tuple[str, str, str]] = {
    "node": ("nodejs", "Node.js", "node.js"), "php": ("php", "PHP", "php"), "python": ("python", "Python", ""), "ruby": ("ruby", "Ruby", ""), "next": ("nextjs", "Next.js", "next.js"), "react": ("react", "React", "react server components"), "vue": ("vue", "Vue", ""),
    "nuxt": ("nuxt", "Nuxt", ""), "@angular/core": ("angular", "Angular", ""), "svelte": ("svelte", "Svelte", ""), "express": ("express", "Express", ""), "jquery": ("jquery", "jQuery", "jquery"), "bootstrap": ("bootstrap", "Bootstrap", ""), "tailwindcss": ("tailwind-css", "Tailwind CSS", ""),
    "laravel/framework": ("laravel", "Laravel", "laravel"), "symfony/symfony": ("symfony", "Symfony", "symfony"), "django": ("django", "Django", "django"), "flask": ("", "Flask", ""), "rails": ("rails", "Ruby on Rails", "rails"), "wordpress": ("wordpress", "WordPress", "wordpress"), "drupal/core": ("drupal", "Drupal", "drupal"),
}


def get(url: str, **kw: Any) -> Any:
    for left in (1, 0):
        try:
            r = httpx.get(url, timeout=30, follow_redirects=True, headers=AGENT, **kw)
            r.raise_for_status()
            return r
        except httpx.HTTPError:
            if not left:
                raise
            time.sleep(1)


def when(text: str) -> float:
    with contextlib.suppress(ValueError):
        d = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    with contextlib.suppress(ValueError, TypeError):
        from email.utils import parsedate_to_datetime

        return parsedate_to_datetime(str(text)).timestamp()
    return 0.0


def stack(root: Path, files: list[str], packages: list[str]) -> dict[str, str]:
    """What the project is made with and in which version, only where its own files say so."""
    out: dict[str, str] = {}
    first = lambda v: (re.search(r"\d+(\.\d+)*", str(v or "")) or [""])[0]  # noqa: E731
    for p in packages:
        eco, _, rest = p.partition("|")
        name, _, ver = rest.rpartition("|")
        if name.lower() in STACK and name.lower() not in out:
            out[name.lower()] = first(ver)
    for rel in [f for f in files if f.split("/")[-1] in ("package.json", "composer.json", ".nvmrc", "runtime.txt", ".python-version", "version.php") and f.count("/") <= 2][:12]:
        with contextlib.suppress(Exception):
            text = (root / rel).read_text(encoding="utf-8", errors="replace")[:300_000]
            name = rel.split("/")[-1]
            if name == ".nvmrc":
                out.setdefault("node", first(text))
            elif name in ("runtime.txt", ".python-version"):
                out.setdefault("python", first(text))
            elif name == "version.php" and "wp_version" in text:
                out["wordpress"] = first(re.search(r"\$wp_version\s*=\s*'([^']+)", text)[1])
            elif name.endswith(".json"):
                d = json.loads(text)
                for k, v in {**(d.get("dependencies") or {}), **(d.get("devDependencies") or {}), **(d.get("require") or {})}.items():
                    if k in STACK:
                        out.setdefault(k, first(v))
                if (d.get("engines") or {}).get("node") and re.fullmatch(r"[\^~]?v?\d+(\.[\dx*]+)*", str(d["engines"]["node"]).strip()):
                    out.setdefault("node", first(d["engines"]["node"]))
    return {k: v for k, v in out.items() if k in STACK}


def item(key: str, kind: str, severity: str, title: str, text: str, link: str = "", ask: str = "", at: float = 0) -> dict:
    return {"key": key, "kind": kind, "severity": severity, "title": title[:200], "text": text[:700], "link": link if link.startswith("https://") else "", "ask": ask[:1500], "at": at or time.time()}


# ---------------------------------------------------------------- security
def packages_news(known: dict[str, list[str]]) -> tuple[list[dict], dict[str, list[str]]]:
    """Holes that became known after the last check. `known` is what the last check saw: "npm|lodash|4.17.15" -> ids."""
    names = [n for n in known if n.count("|") >= 2][:3000]
    fresh: dict[str, list[str]] = {}
    for i in range(0, len(names), 500):
        part = names[i:i + 500]
        ask = []
        for n in part:
            eco, _, rest = n.partition("|")
            name, _, ver = rest.rpartition("|")
            ask.append({"package": {"name": name, "ecosystem": eco}, "version": ver})
        r = httpx.post(SOURCES["osv"], json={"queries": ask}, timeout=60, headers=AGENT)
        r.raise_for_status()
        for n, a in zip(part, r.json().get("results") or []):
            fresh[n] = sorted({v["id"] for v in (a or {}).get("vulns") or []})
    out = []
    for n, ids in fresh.items():
        new = [i for i in ids if i not in known[n]]
        if not new:
            continue
        eco, _, rest = n.partition("|")
        name, _, ver = rest.rpartition("|")
        said, sev = "", "high"
        with contextlib.suppress(httpx.HTTPError, ValueError):
            v = get(SOURCES["osv_one"] + new[0]).json()
            if v.get("withdrawn"):
                continue
            said = str(v.get("summary") or v.get("details") or "")[:300]
            sev = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}.get(str((v.get("database_specific") or {}).get("severity")), "high")
        out.append(item(f"osv:{n}:{new[0]}", "security", sev, f"New security hole in {name} {ver}", said or "A new hole was published for a package this project uses.", f"https://osv.dev/vulnerability/{new[0]}",
                        f"A new security hole ({', '.join(new[:4])}) was published for the package {name}, and this project uses version {ver}. Find where it is used, say whether this project is affected, and propose the smallest safe update."))
    return out, fresh


def attacked(ids: dict[str, list[str]], used: dict[str, str], since: float) -> list[dict]:
    """CISA lists holes that are being used in attacks. `ids`: CVE -> packages of this project that have it."""
    out = []
    for v in get(SOURCES["kev"]).json().get("vulnerabilities") or []:
        cve, words = str(v.get("cveID")), f"{v.get('vendorProject')} {v.get('product')}".lower()
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        if cve in ids:
            out.append(item(f"kev:{cve}", "security", "critical", f"Attackers are using a hole in {ids[cve][0]}", f"{v.get('shortDescription')} This project has the affected version.", link,
                            f"{cve} in {ids[cve][0]} is being used in real attacks (CISA list) and this project has the affected version. Propose the update that closes it now, and check whether the code needs changes for it.", when(v.get("dateAdded"))))
        elif when(v.get("dateAdded")) >= since:
            for k in used:
                w = STACK[k][2]
                if w and re.search(r"(^|\W)" + re.escape(w) + r"($|\W)", words):
                    out.append(item(f"kev:{cve}", "security", "high", f"Attacks reported on {STACK[k][1]}", f"{v.get('shortDescription')} This project uses {STACK[k][1]} {used[k]}. Check whether that version is affected.", link,
                                    f"{cve} affects {STACK[k][1]} and is being used in attacks: {v.get('shortDescription')} This project uses {STACK[k][1]} {used[k]}. Check whether it is affected and propose what to change.", when(v.get("dateAdded"))))
                    break
    return out


def support_ends(used: dict[str, str], now: float | None = None) -> list[dict]:
    out, now = [], now or time.time()
    for k, ver in used.items():
        product, label, _ = STACK[k]
        if not product or not ver:
            continue
        try:
            rel = get(SOURCES["eol"] + product + "/").json()["result"]["releases"]
        except (httpx.HTTPError, ValueError, KeyError):
            continue
        mine = next((r for n in (3, 2, 1) for r in rel if str(r.get("name")) == ".".join(ver.split(".")[:n])), None)
        if not mine:
            continue
        good = next((r for r in rel if not r.get("isEol") and (r.get("isLts") or not any(x.get("isLts") for x in rel))), None)
        to = f" Move to {label} {good['name']}." if good and good is not mine else ""
        end = when(mine.get("eolFrom") or "")
        if mine.get("isEol"):
            out.append(item(f"eol:{k}:{mine['name']}", "security", "high", f"{label} {mine['name']} no longer gets security updates", f"New holes in it stay open.{to}", f"https://endoflife.date/{product}",
                            f"This project uses {label} {mine['name']}, which no longer gets security updates.{to} List what has to change in this project for that, then propose the changes one by one, starting with the safe ones."))
        elif end and end - now < 90 * DAY:
            out.append(item(f"eol:{k}:{mine['name']}:soon", "security", "medium", f"{label} {mine['name']} stops getting security updates soon", f"Support ends in {max(1, int((end - now) / DAY))} days.{to}", f"https://endoflife.date/{product}",
                            f"Support for {label} {mine['name']} ends soon.{to} Say what has to change in this project and propose the safe steps."))
    return out


# ---------------------------------------------------------------- search
def search_news(since: float) -> list[dict]:
    out = []
    with contextlib.suppress(httpx.HTTPError, ValueError):
        for i in get(SOURCES["google"]).json():
            last = i.get("most_recent_update") or {}
            if when(i.get("modified") or i.get("begin")) < since:
                continue
            text = re.sub(r"<https?://[^>]+>", "", str(last.get("text") or "")).strip()
            core = "update" in str(i.get("external_desc")).lower()
            over = bool(re.search(r"\b(was|is) complete", text))
            out.append(item(f"google:{i.get('id')}", "seo", "medium" if core and not over else "low", f"Google Search: {i.get('external_desc')}", text, "https://status.search.google.com/summary",
                            f"Google announced: {i.get('external_desc')}. {text}\nLook at this project's pages with that in mind (use the seo and content playbooks). Say which pages are most at risk or could gain, and propose improvements that make them more useful to a visitor." if core else "", when(i.get("modified") or i.get("begin"))))
    with contextlib.suppress(httpx.HTTPError, ET.ParseError):
        raw = get(SOURCES["blog"]).text
        if "<!ENTITY" not in raw:
            for e in list(ET.fromstring(raw).iter("item"))[:15]:
                at = when(e.findtext("pubDate") or "")
                if at < since:
                    continue
                title = html.unescape((e.findtext("title") or "").strip())
                text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", e.findtext("description") or "")).split())
                link = (e.findtext("link") or "").strip()
                out.append(item("blog:" + link[-120:], "seo", "low", title, text[:400], link, f"Google Search Central published “{title}”: {text[:500]}\nSay in a few lines whether this matters for this project, and if it does, propose what to change.", at))
    return out


# ---------------------------------------------------------------- the checking tools themselves
def tool_news(tools: dict[str, dict], versions: dict[str, dict], on: list[str]) -> list[dict]:
    out = []
    for k, t in tools.items():
        if k not in on or not t.get("tag"):
            continue
        with contextlib.suppress(httpx.HTTPError, ValueError, KeyError):
            r = get(f"{SOURCES['github']}repos/{t['repo']}/releases/latest").json()
            new, have = str(r["tag_name"]).lstrip("v"), (versions.get(k) or {}).get("version") or t["version"]
            # a release is offered after a week, so a bad or tampered one has time to be noticed
            if re.fullmatch(r"\d+(\.\d+)+", new) and tuple(map(int, new.split("."))) > tuple(map(int, have.split("."))) and time.time() - when(r.get("published_at")) > 7 * DAY:
                out.append({**item(f"tool:{k}:{new}", "tool", "low", f"{t['label']} {new} is available", f"You use {have}. {t['does']}.", str(r.get("html_url") or ""), "", when(r.get("published_at"))), "act": {"tool": k, "version": new}})
    for k, t in tools.items():
        if t.get("suggest") and k not in on and t.get("instead") in on:
            out.append({**item(f"swap:{k}", "tool", "low", f"Use {t['label']} instead of {tools[t['instead']]['label']}", t["suggest"], f"https://github.com/{t['repo']}"), "act": {"tool": k, "instead": t["instead"]}})
    return out


FREE = {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "MPL-2.0", "ISC", "LGPL-2.1", "LGPL-3.0", "GPL-3.0", "AGPL-3.0"}


def new_tools() -> list[dict]:
    """Popular new open source projects in these fields. Only shown as something to look at: this app has not tried them."""
    out, year = [], datetime.fromtimestamp(time.time() - 400 * DAY, timezone.utc).strftime("%Y-%m-%d")
    for kind, topics in (("security", ("sast", "secret-scanning")), ("seo", ("seo-tools", "lighthouse"))):
        got = {}
        for t in topics:
            with contextlib.suppress(httpx.HTTPError, ValueError):
                for r in get(SOURCES["github"] + "search/repositories", params={"q": f"topic:{t} stars:>1500 created:>{year}", "sort": "stars", "per_page": 5}).json().get("items") or []:
                    text = str(r.get("description") or "")
                    if (r.get("license") or {}).get("spdx_id") in FREE and not r.get("archived") and text.isascii() and not re.search(r"pentest|exploit|hack|attack|offensive|\bred team", text + r["full_name"], re.I):
                        got[r["full_name"]] = r
        for r in sorted(got.values(), key=lambda r: -r["stargazers_count"])[:2]:
            out.append(item("new:" + r["full_name"], "tool", "low", f"New {'SEO' if kind == 'seo' else kind} tool: {r['full_name'].split('/')[-1]}", f"{r['description']} ({r['stargazers_count']:,} stars on GitHub, {r['license']['spdx_id']}). This app has not tried it.", r["html_url"]))
    return out


def gather(job: Callable[[], list[dict]], failed: list[str], name: str) -> list[dict]:
    try:
        return job()
    except Exception as e:  # a source that is down must not stop the others
        failed.append(f"{name}: {type(e).__name__}")
        return []
