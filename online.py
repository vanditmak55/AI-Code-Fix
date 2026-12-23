"""What the app looks up on the internet: web search and web pages for the AI, and what the outside world sees of the live address.
Searches go through a service the person connects (Firecrawl, Tavily or Brave), or through Firecrawl's free access without a key.
Claude, ChatGPT and Gemini can also search by themselves, on the person's own plan."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

import checks

SERVICES: dict[str, dict[str, str]] = {
    "firecrawl": {"label": "Firecrawl", "does": "Searches the web and reads pages that need JavaScript", "link": "https://www.firecrawl.dev/app/api-keys", "free": "1,000 free credits a month"},
    "tavily": {"label": "Tavily", "does": "Searches the web", "link": "https://app.tavily.com", "free": "Has a free plan"},
    "brave": {"label": "Brave Search", "does": "Searches the web with Brave's own index", "link": "https://api-dashboard.search.brave.com", "free": "Needs an account with Brave"},
}
MAX_TEXT = 14_000
TAVILY_MCP = "https://mcp.tavily.com/mcp/"


class OnlineError(Exception):
    pass


def _ask(method: str, url: str, name: str, **kw: Any) -> dict:
    try:
        r = httpx.request(method, url, timeout=45, trust_env=False, **kw)
        d = r.json()
    except (httpx.HTTPError, ValueError):
        raise OnlineError(f"{name} did not answer.")
    if r.status_code in (401, 403) and (kw.get("headers") or {}).keys() & {"authorization", "x-subscription-token"}:
        raise OnlineError(f"{name} did not accept the key.")
    if r.status_code == 429 or r.status_code == 402:
        raise OnlineError(f"{name}'s limit is used up for now.")
    if r.status_code >= 400 or d.get("success") is False:
        raise OnlineError(f"{name} refused: {str(d.get('error') or d.get('detail') or r.status_code)[:160]}")
    return d


def _tavily(text: str, token: str, limit: int) -> list[tuple]:
    """Tavily's sign-in only opens its MCP server, not the address that takes keys."""
    head = {"authorization": "Bearer " + token, "accept": "application/json, text/event-stream"}

    def say(n: int | None, method: str, params: dict) -> dict:
        body = {"jsonrpc": "2.0", "method": method, "params": params, **({"id": n} if n else {})}
        try:
            r = httpx.post(TAVILY_MCP, json=body, headers=head, timeout=45, trust_env=False)
        except httpx.HTTPError:
            raise OnlineError("Tavily did not answer.")
        if r.status_code in (401, 403):
            raise OnlineError("Tavily did not accept the sign-in.")
        if r.status_code in (402, 429):
            raise OnlineError("Tavily's limit is used up for now.")
        if r.status_code >= 400:
            raise OnlineError(f"Tavily refused: {r.status_code}")
        if r.headers.get("mcp-session-id"):
            head["mcp-session-id"] = r.headers["mcp-session-id"]
        for part in [x[5:] for x in r.text.splitlines() if x.startswith("data:")] or [r.text]:
            try:
                d = json.loads(part)
            except ValueError:
                continue
            if n and isinstance(d, dict) and d.get("id") == n:
                if d.get("error"):
                    raise OnlineError("Tavily refused: " + str((d["error"] or {}).get("message") if isinstance(d["error"], dict) else d["error"])[:160])
                return d.get("result") or {}
        if n:
            raise OnlineError("Tavily did not answer.")
        return {}

    say(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "cah", "version": "1"}})
    say(None, "notifications/initialized", {})
    tool = next((t["name"] for t in say(2, "tools/list", {}).get("tools") or [] if re.search(r"search$", str(t.get("name")))), "tavily_search")
    res = say(3, "tools/call", {"name": tool, "arguments": {"query": text, "max_results": limit}})
    said = "\n".join(str(c.get("text") or "") for c in res.get("content") or [] if isinstance(c, dict))
    if res.get("isError"):
        raise OnlineError("Tavily refused: " + said[:160])
    d = res.get("structuredContent")
    if not isinstance(d, dict):
        try:
            d = json.loads(said)
        except ValueError:
            d = {}
    if isinstance(d, dict) and isinstance(d.get("results"), list):
        return [(x.get("title"), x.get("url"), x.get("content")) for x in d["results"] if isinstance(x, dict)]
    return [(m[1], m[2], m[3]) for m in re.finditer(r"(?m)^Title: (.*)\nURL: (\S+)\n(?:Content: )?([^\n]*)", said)]


def search(text: str, keys: dict[str, str], limit: int = 8) -> tuple[list[dict], str]:
    """Results as title, url and text, and the name of the service that gave them."""
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    if not 2 <= len(text) <= 200:
        raise OnlineError("Search with 2 to 200 characters.")
    bad = []
    for k in [k for k in SERVICES if keys.get(k) or keys.get(k + "_signin")] or ["firecrawl"]:
        name = SERVICES[k]["label"]
        try:
            if k == "firecrawl":
                d = _ask("POST", "https://api.firecrawl.dev/v2/search", name, json={"query": text, "limit": limit}, headers={"authorization": "Bearer " + keys[k]} if keys.get(k) else {})
                got = d.get("data") or {}
                rows = [(r.get("title"), r.get("url"), r.get("description")) for r in (got.get("web") or [] if isinstance(got, dict) else got)]
            elif k == "tavily" and not keys.get(k):
                rows = _tavily(text, keys["tavily_signin"], limit)
            elif k == "tavily":
                d = _ask("POST", "https://api.tavily.com/search", name, json={"query": text, "max_results": limit}, headers={"authorization": "Bearer " + keys[k]})
                rows = [(r.get("title"), r.get("url"), r.get("content")) for r in d.get("results") or []]
            else:
                d = _ask("GET", "https://api.search.brave.com/res/v1/web/search", name, params={"q": text, "count": limit}, headers={"x-subscription-token": keys[k], "accept": "application/json"})
                rows = [(r.get("title"), r.get("url"), re.sub(r"<[^>]+>", "", str(r.get("description") or ""))) for r in (d.get("web") or {}).get("results") or []]
            return [{"title": str(t or "")[:200], "url": str(u), "text": str(x or "")[:500]} for t, u, x in rows if re.match(r"https?://", str(u or ""))][:limit], name
        except OnlineError as e:
            bad.append(str(e))
    if not any(keys.get(k) or keys.get(k + "_signin") for k in SERVICES):
        raise OnlineError("No search service is connected, and Firecrawl's free access does not work from this network. " + bad[-1][:120])
    raise OnlineError(" ".join(bad))


class _Text(HTMLParser):
    """The words of a page, without its menus and scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out, self.title, self._skip, self._in = [], "", 0, ""

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in ("script", "style", "noscript", "svg", "nav", "footer", "template"):
            self._skip += 1
        self._in = tag
        if tag in ("p", "li", "h1", "h2", "h3", "h4", "br", "tr", "div", "pre", "section"):
            self.out.append("\n" + ("# " if tag in ("h1", "h2", "h3") else "- " if tag == "li" else ""))

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript", "svg", "nav", "footer", "template"):
            self._skip = max(0, self._skip - 1)
        self._in = ""

    def handle_data(self, data: str) -> None:
        if self._in == "title" and not self.title:
            self.title = data.strip()[:200]
        elif not self._skip and data.strip():
            self.out.append(re.sub(r"\s+", " ", data))


def good_url(url: str) -> str:
    """A public web page. Long or odd addresses are refused, so that an address cannot be used to carry the project's code away."""
    url = str(url or "").strip()
    u = urlsplit(url)
    if len(url) > 300 or len(u.query) > 100 or u.username or u.password or u.scheme != "https" or not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", u.hostname or "", re.I) or u.port not in (None, 443) or re.search(r"[\w+/=-]{60,}", u.path + "?" + u.query):
        raise OnlineError("Only normal https addresses of public pages can be opened.")
    try:
        checks.not_private(u.hostname)
    except checks.CheckError as e:
        raise OnlineError(str(e))
    return url


def read(url: str, keys: dict[str, str]) -> dict:
    url = good_url(url)
    if keys.get("firecrawl"):
        try:
            d = (_ask("POST", "https://api.firecrawl.dev/v2/scrape", "Firecrawl", json={"url": url, "formats": ["markdown"], "onlyMainContent": True}, headers={"authorization": "Bearer " + keys["firecrawl"]}).get("data") or {})
            if d.get("markdown"):
                return {"url": url, "title": str((d.get("metadata") or {}).get("title") or "")[:200], "text": d["markdown"][:MAX_TEXT], "through": "Firecrawl"}
        except OnlineError:
            pass  # read it from here instead
    with httpx.Client(timeout=20, follow_redirects=False, trust_env=False, headers={"user-agent": checks.UA, "accept": "text/html,text/plain,application/json;q=0.9"}) as http:
        for _ in range(5):
            try:
                with http.stream("GET", url) as r:
                    body = b""
                    for part in r.iter_bytes():
                        body += part
                        if len(body) > 2_000_000:
                            break
            except httpx.HTTPError:
                raise OnlineError("That page did not answer.")
            if r.is_redirect and r.headers.get("location"):
                url = good_url(urljoin(url, r.headers["location"]))
                continue
            break
    if r.status_code >= 400:
        raise OnlineError(f"That page answered with {r.status_code}.")
    kind = r.headers.get("content-type", "")
    text = body.decode(r.charset_encoding or "utf-8", "replace")
    if "html" in kind or text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        p = _Text()
        p.feed(text)
        title, text = p.title, re.sub(r"\n\s*\n+", "\n", "".join(p.out)).strip()
    elif re.search(r"text/|json|xml", kind):
        title = ""
    else:
        raise OnlineError("That address is not a page with text.")
    return {"url": url, "title": title, "text": text[:MAX_TEXT], "through": ""}


# ---------------------------------------------------------------- the live address, seen from outside
def _dns(name: str, kind: str) -> list[str] | None:
    try:
        d = httpx.get("https://dns.google/resolve", params={"name": name, "type": kind}, timeout=15, trust_env=False).json()
        return [str(a.get("data") or "").strip('"').replace('" "', "") for a in d.get("Answer") or [] if a.get("type") == {"TXT": 16, "CAA": 257, "MX": 15}[kind]] if d.get("Status") in (0, 3) else None
    except (httpx.HTTPError, ValueError):
        return None


def _main_domain(host: str) -> list[str]:
    parts = host.removeprefix("www.").split(".")
    return [".".join(parts[-n:]) for n in ((2, 3) if len(parts) > 2 else (2,))]


def run_address(ctx: Any) -> list[dict]:
    """The certificate, the domain and its mail protection: things that break a site without any change in its code."""
    host, out, f, about = ctx.live.host, [], checks.finding, {}
    checks.not_private(host)
    try:
        with socket.create_connection((host, 443), timeout=12) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
            ends = datetime.strptime(t.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (ends - datetime.now(timezone.utc)).days
            about["certificate_days"] = days
            if days < 21:
                out.append(f("address", "security", "high" if days < 8 else "medium", f"The security certificate ends in {days} days", "After that, browsers warn visitors away from the site.", "Renew it, and turn on automatic renewal at the hosting provider."))
    except ssl.SSLCertVerificationError as e:
        out.append(f("address", "security", "critical", "Browsers do not trust the site's certificate", str(e.verify_message or e)[:200], "Install a valid certificate for this address, with its full chain."))
    except OSError:
        out.append(f("address", "security", "high", "The site has no working https", "Everything visitors type can be read on the way.", "Turn on https at the hosting provider."))
    for d in _main_domain(host):
        try:
            r = httpx.get(f"https://rdap.org/domain/{d}", timeout=20, trust_env=False, follow_redirects=True)
            if r.status_code != 200:
                continue
            end = next((e["eventDate"] for e in r.json().get("events") or [] if e.get("eventAction") == "expiration"), "")
        except (httpx.HTTPError, ValueError, KeyError):
            continue
        if end:
            days = int((datetime.fromisoformat(end.replace("Z", "+00:00")).timestamp() - time.time()) / 86400) if re.match(r"\d{4}-\d\d-\d\dT.*(Z|[+-]\d\d:\d\d)$", end) else None
            about["domain_days"] = days
            if days is not None and days < 45:
                out.append(f("address", "security", "high" if days < 15 else "medium", f"The domain {d} runs out in {days} days", "If it is not renewed, the site and its email stop, and others can buy the name.", "Renew it at the registrar and turn on automatic renewal."))
        mail = _dns(d, "MX")
        if mail:
            spf, dmarc = _dns(d, "TXT"), _dns("_dmarc." + d, "TXT")
            if spf is not None and not any(x.lower().startswith("v=spf1") for x in spf):
                out.append(f("address", "security", "medium", "Others can send email in this domain's name", f"{d} has no SPF record.", "Add the SPF record that the email provider names, at the place where the domain's DNS is managed."))
            if dmarc is not None and not any(x.lower().startswith("v=dmarc1") for x in dmarc):
                out.append(f("address", "security", "low", "No rule for forged email", f"{d} has no DMARC record, so other mail servers do not know what to do with forged mail.", "Add a DMARC record. Start with p=none and read the reports, then make it stricter."))
        break
    ctx.extra["address"] = about
    return out


def run_rank(ctx: Any) -> list[dict]:
    """Where the site stands for the searches the person wants to be found with."""
    words = [w for w in (ctx.keys.get("words") or []) if w][:5]
    host = ctx.live.host.removeprefix("www.")
    if not words:
        raise checks.CheckError("The project has no searches to follow yet. Add them with the live address.")
    out, rows, own = [], [], lambda u: (urlsplit(u).hostname or "").removeprefix("www.") == host
    for w in words:
        if ctx.cancel.is_set():
            break
        try:
            got, via = search(w, ctx.keys, 20)
        except OnlineError as e:
            if rows:
                break
            raise checks.CheckError(str(e))
        at = next((i for i, r in enumerate(got, 1) if own(r["url"])), None)
        rows.append({"search": w, "position": at, "first": [urlsplit(r["url"]).hostname for r in got[:3]], "via": via})
        if not at or at > 10:
            out.append(checks.finding("rank", "seo", "medium", f"Not on the first page for “{w}”", (f"Found at position {at}." if at else f"Not among the first {len(got)} results.") + " Shown first: " + ", ".join(dict.fromkeys(urlsplit(r["url"]).hostname or "" for r in got[:4])) + ".", "Give this search its own page, or make the page that fits it answer it better than the ones shown first."))
    ctx.extra["rank"] = rows
    return out
