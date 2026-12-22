"""What search engines and analytics know about the live site: Google Search Console, Google Analytics, Bing Webmaster Tools, or files exported from them."""
from __future__ import annotations

import base64
import csv
import io
import json
import re
import time
import zipfile
from datetime import date, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

GOOGLE = {"token": "https://oauth2.googleapis.com/token", "gsc": "https://www.googleapis.com/webmasters/v3", "ga4": "https://analyticsdata.googleapis.com/v1beta"}
BING = "https://ssl.bing.com/webmaster/api.svc/json"


class SourceError(Exception):
    pass


def check_google_key(text: str) -> dict:
    try:
        d = json.loads(text)
    except ValueError:
        d = {}
    if not isinstance(d, dict) or d.get("type") != "service_account" or not str(d.get("client_email", "")).endswith(".gserviceaccount.com") or "PRIVATE KEY" not in str(d.get("private_key")):
        raise SourceError("That is not a Google service account key. It is a .json file with “service_account” in it.")
    return d


def google_token(key: str) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    d = check_google_key(key)
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")  # noqa: E731
    now = int(time.time())
    claim = {"iss": d["client_email"], "scope": "https://www.googleapis.com/auth/webmasters.readonly https://www.googleapis.com/auth/analytics.readonly", "aud": GOOGLE["token"], "iat": now, "exp": now + 3000}
    body = enc(b'{"alg":"RS256","typ":"JWT"}') + b"." + enc(json.dumps(claim).encode())
    try:
        sig = serialization.load_pem_private_key(d["private_key"].encode(), None).sign(body, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, TypeError):
        raise SourceError("The key in that file cannot be read. Make a new one.")
    r = _ask("POST", GOOGLE["token"], "Google", data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": (body + b"." + enc(sig)).decode()})
    return r["access_token"]


def _ask(method: str, url: str, who: str, **kw: Any) -> Any:
    try:
        r = httpx.request(method, url, timeout=40, **kw)
        d = r.json()
    except httpx.HTTPError:
        raise SourceError(f"{who} did not answer.")
    except ValueError:
        raise SourceError(f"{who} gave an answer that could not be read.")
    if r.status_code != 200:
        e = d.get("error") if isinstance(d, dict) else None
        said = (e.get("message") if isinstance(e, dict) else d.get("error_description") or d.get("Message") or e) if isinstance(d, dict) else ""
        raise SourceError(f"{who} refused: " + re.sub(r"https?://\S+", "", str(said or f"HTTP {r.status_code}"))[:220])
    return d


def google(key: str, site: str, ga4: str = "") -> dict:
    head = {"authorization": "Bearer " + google_token(key)}
    out: dict[str, Any] = {"at": time.time(), "from": "Google"}
    host = (urlsplit(site).hostname or "").removeprefix("www.")
    mine = [s["siteUrl"] for s in _ask("GET", GOOGLE["gsc"] + "/sites", "Search Console", headers=head).get("siteEntry") or []]
    prop = next((s for s in mine if s == "sc-domain:" + host), None) or next((s for s in mine if s.rstrip("/") == site.rstrip("/")), None) or next((s for s in mine if (urlsplit(s).hostname or "").removeprefix("www.") == host), None)
    if not prop and not ga4:
        raise SourceError(f"This key has no access to {host} in Search Console. Add {json.loads(key)['client_email']} as a user there, with restricted access.")
    if prop:
        end = date.today() - timedelta(days=3)  # the newest days are not complete yet
        span = lambda a, b: {"startDate": str(end - timedelta(days=a)), "endDate": str(end - timedelta(days=b))}  # noqa: E731
        q = lambda **b: _ask("POST", f"{GOOGLE['gsc']}/sites/{quote(prop, safe='')}/searchAnalytics/query", "Search Console", headers=head, json=b).get("rows") or []  # noqa: E731
        tidy = lambda rows: [{"name": r["keys"][0], "clicks": int(r.get("clicks") or 0), "shown": int(r.get("impressions") or 0), "position": round(r.get("position") or 0, 1)} for r in rows]  # noqa: E731
        total = lambda rows: {"clicks": int(rows[0].get("clicks") or 0), "shown": int(rows[0].get("impressions") or 0), "position": round(rows[0].get("position") or 0, 1)} if rows else {"clicks": 0, "shown": 0, "position": None}  # noqa: E731
        out["search"] = {"now": total(q(**span(27, 0))), "before": total(q(**span(55, 28))), "queries": tidy(q(**span(27, 0), dimensions=["query"], rowLimit=50)), "pages": tidy(q(**span(27, 0), dimensions=["page"], rowLimit=50))}
        try:  # how often the site appears in Google's AI answers
            out["search"]["ai"] = total(q(**span(27, 0), scope="generativeAi"))
        except SourceError:
            pass
    if ga4:
        rep = lambda dim: [{"name": r["dimensionValues"][0]["value"], "sessions": int(r["metricValues"][0]["value"]), "engaged": round(100 * float(r["metricValues"][1]["value"]))} for r in _ask("POST", f"{GOOGLE['ga4']}/properties/{ga4}:runReport", "Google Analytics", headers=head, json={"dateRanges": [{"startDate": "28daysAgo", "endDate": "yesterday"}], "dimensions": [{"name": dim}], "metrics": [{"name": "sessions"}, {"name": "engagementRate"}], "limit": "25"}).get("rows") or []]  # noqa: E731
        out["visits"] = {"channels": rep("sessionDefaultChannelGroup"), "pages": rep("landingPage")}
    return out


def bing(key: str, site: str) -> dict:
    def ask(what: str, **kw: Any) -> Any:
        return _ask("GET", f"{BING}/{what}", "Bing", params={"siteUrl": site, "apikey": key, **kw}).get("d")

    by: dict[str, dict] = {}
    for r in ask("GetQueryStats") or []:
        e = by.setdefault(str(r.get("Query")), {"name": str(r.get("Query")), "clicks": 0, "shown": 0, "p": 0.0})
        n = int(r.get("Impressions") or 0)
        e["clicks"] += int(r.get("Clicks") or 0)
        e["shown"] += n
        e["p"] += n * float(r.get("AvgImpressionPosition") or 0)
    rows = sorted(({"name": e["name"], "clicks": e["clicks"], "shown": e["shown"], "position": round(e["p"] / e["shown"], 1) if e["shown"] else None} for e in by.values()), key=lambda r: (-r["clicks"], -r["shown"]))
    links = (ask("GetLinkCounts", page=0) or {}).get("Links") or []
    return {"at": time.time(), "from": "Bing", "queries": rows[:50], "links": [{"name": str(x.get("Url")), "links": int(x.get("Count") or 0)} for x in links[:50]]}


# ---------------------------------------------------------------- exported files
def _num(v: str) -> float:
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", "").replace("\u202f", ""))
    return float(m[0]) if m else 0.0


def _table(text: str) -> tuple[str, list[dict]] | None:
    text = text.lstrip("\ufeff")
    head = text.split("\n", 1)[0]
    rows = list(csv.reader(io.StringIO(text), delimiter="\t" if head.count("\t") > head.count(",") else ","))
    if len(rows) < 2:
        return None
    cols = [c.strip().lower() for c in rows[0]]
    at = lambda *names: next((i for i, c in enumerate(cols) for n in names if n in c), None)  # noqa: E731
    val = lambda r, i: r[i].strip()[:300] if i is not None and i < len(r) else ""  # noqa: E731
    body = [r for r in rows[1:] if r and r[0].strip()][:20000]
    clicks, shown = at("clicks"), at("impressions")
    if clicks is not None and shown is not None:
        kind = "pages" if re.match(r"https?://", body[0][0] if body else "") else "queries" if re.search(r"quer|keyword", cols[0]) else ""
        return (kind, [{"name": val(r, 0), "clicks": int(_num(val(r, clicks))), "shown": int(_num(val(r, shown))), "position": round(_num(val(r, at("position"))), 1)} for r in body]) if kind else None
    src = at("site", "domain", "linking", "referring page", "source url", "source page")
    if src is not None:
        n = at("linking pages", "links", "backlinks")
        by: dict[str, int] = {}
        for r in body:
            s = val(r, src)
            s = (urlsplit(s).hostname or s) if "://" in s else s
            by[s] = by.get(s, 0) + (int(_num(val(r, n))) if n is not None and n != src else 1)
        return "links", [{"name": k, "links": v} for k, v in sorted(by.items(), key=lambda x: -x[1]) if k]
    return None


def read_export(name: str, data: bytes) -> dict:
    """A .zip or .csv from Search Console, Bing Webmaster Tools or a backlink tool."""
    texts = []
    if data[:2] == b"PK":
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            for i in z.infolist()[:20]:
                if i.filename.lower().endswith(".csv") and i.file_size < 8_000_000:
                    texts.append(z.read(i))
        except (zipfile.BadZipFile, RuntimeError):
            raise SourceError("That .zip file could not be opened.")
        if not texts:
            raise SourceError("There is no .csv file in it. In Search Console choose Export, then Download CSV.")
    else:
        texts = [data]
    out: dict[str, Any] = {}
    for t in texts:
        if b"\0" in t[:2000] and t[:2] not in (b"\xff\xfe", b"\xfe\xff"):
            raise SourceError("Choose the CSV version of the export.")
        got = _table(t.decode("utf-16" if t[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace"))
        if got and got[1]:
            out[got[0]] = sorted(got[1], key=lambda r: -(r.get("clicks") or r.get("links") or 0))[:50]
            out[got[0] + "_total"] = len(got[1])
    if not out:
        raise SourceError("This file has no list of searches, pages or links that the app can read.")
    return {"at": time.time(), "from": name[:80], **out}
