"""Connecting an outside service by saying yes on its own page, instead of pasting a key.
The person signs in at the service, which sends them back here with a code that only this app can use, once. Nobody has to register
this app by hand: these services let an app introduce itself. What they give is kept in memory only and is never written down."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
from typing import Any, Callable
from urllib.parse import urlencode

import httpx

NAME = "Code Analyzer and Helper"
SERVICES: dict[str, dict[str, Any]] = {
    "firecrawl": {"label": "Firecrawl", "authorize": "https://www.firecrawl.dev/api/oauth/authorize", "token": "https://www.firecrawl.dev/api/oauth/token", "register": "https://www.firecrawl.dev/api/oauth/register",
                  "revoke": "https://www.firecrawl.dev/api/oauth/revoke", "scope": "firecrawl:global offline_access", "resource": "https://api.firecrawl.dev/"},
    "tavily": {"label": "Tavily", "authorize": "https://mcp.tavily.com/authorize", "token": "https://mcp.tavily.com/token", "register": "https://mcp.tavily.com/register",
               "revoke": "https://mcp.tavily.com/revoke", "scope": "openid offline_access", "resource": "https://mcp.tavily.com/mcp"},
    # gives a key of its own for this app instead of a token
    "openrouter": {"label": "OpenRouter", "authorize": "https://openrouter.ai/auth", "keys": "https://openrouter.ai/api/v1/auth/keys"},
}


class SigninError(Exception):
    pass


def _post(url: str, label: str, **kw: Any) -> dict:
    try:
        r = httpx.post(url, timeout=30, trust_env=False, headers={"accept": "application/json"}, **kw)
        d = r.json() if r.content else {}
    except (httpx.HTTPError, ValueError):
        raise SigninError(f"{label} did not answer. Try again in a moment.")
    if r.status_code >= 400 or not isinstance(d, dict):
        why = d.get("error_description") or d.get("error") if isinstance(d, dict) else ""
        raise SigninError(f"{label} did not accept the sign-in. " + (re.sub(r"[^\w .,:'()-]", "", why)[:160] if isinstance(why, str) else ""))
    return d


class Signins:
    def __init__(self, vault: Callable[[], Any], get: Callable[[str], Any], put: Callable[[str, Any], None]):
        self._vault, self.get, self.put = vault, get, put
        self.run: dict[str, Any] | None = None
        self.error: dict[str, str] = {}
        self.lock = threading.Lock()
        self.one = {k: threading.Lock() for k in SERVICES}  # a refresh token works once, so two at the same time would end the connection

    @property
    def vault(self) -> Any:
        return self._vault()

    def state(self) -> dict:
        r = self.run
        return {"waiting": r["name"] if r and time.time() < r["until"] else "", "on": {k: self.vault.has("signin", k) for k in SERVICES}, "error": self.error}

    def start(self, name: str, back: str) -> str:
        s = SERVICES.get(name)
        if not s:
            raise SigninError("This service cannot be connected this way.")
        self.error.pop(name, None)
        run = {"name": name, "state": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48), "back": back, "until": time.time() + 600, "client": ""}
        ask = {"code_challenge": base64.urlsafe_b64encode(hashlib.sha256(run["verifier"].encode()).digest()).decode().rstrip("="), "code_challenge_method": "S256", "state": run["state"]}
        if s.get("keys"):
            ask.update(callback_url=back, key_label=NAME)
        else:
            known = self.get(f"signin.client.{name}") or {}  # not a secret: only the number under which the service knows this app
            if known.get("back") != back or not known.get("id"):
                d = _post(s["register"], s["label"], json={"client_name": NAME, "redirect_uris": [back], "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "token_endpoint_auth_method": "none"})
                if not isinstance(d.get("client_id"), str):
                    raise SigninError(f"{s['label']} did not accept this app. Use a key instead.")
                known = {"id": d["client_id"], "back": back}
                self.put(f"signin.client.{name}", known)
            run["client"] = known["id"]
            ask.update(response_type="code", client_id=run["client"], redirect_uri=back, scope=s["scope"], resource=s["resource"])
        with self.lock:
            self.run = run
        return s["authorize"] + "?" + urlencode(ask)

    def cancel(self) -> None:
        with self.lock:
            self.run = None

    def finish(self, state: str, code: str, denied: bool) -> tuple[str, str]:
        """The service and what went wrong, if anything. Only for the sign-in this app started, once, and in time."""
        with self.lock:
            r = self.run
            if not r or not secrets.compare_digest(r["state"].encode(), state.encode()) or time.time() > r["until"]:
                return "", "This link is not valid any more. Go back to the app and sign in again."
            self.run = None
        name, s = r["name"], SERVICES[r["name"]]
        try:
            if denied or not code:
                raise SigninError(f"Access was not approved at {s['label']}.")
            if s.get("keys"):
                d = _post(s["keys"], s["label"], json={"code": code, "code_verifier": r["verifier"], "code_challenge_method": "S256"})
                if not isinstance(d.get("key"), str):
                    raise SigninError(f"{s['label']} gave no key. Try again.")
                self.vault.set("signin", name, d["key"])
            else:
                self._keep(name, r["client"], _post(s["token"], s["label"], data={"grant_type": "authorization_code", "code": code, "code_verifier": r["verifier"], "client_id": r["client"], "redirect_uri": r["back"], "resource": s["resource"]}), "")
        except SigninError as e:
            self.error[name] = str(e)
            return name, str(e)
        return name, ""

    def _keep(self, name: str, client: str, d: dict, old: str) -> None:
        if not isinstance(d.get("access_token"), str):
            raise SigninError(f"{SERVICES[name]['label']} gave no access. Try again.")
        try:
            lasts = float(d.get("expires_in") or 3600)
        except (TypeError, ValueError):
            lasts = 3600.0
        self.vault.set("signin", name, json.dumps({"access": d["access_token"], "refresh": d.get("refresh_token") or old, "until": time.time() + lasts, "client": client}))

    def token(self, name: str) -> str | None:
        """What to send with a request. Renewed when it is about to run out."""
        with self.one[name]:
            v = self.vault.get("signin", name)
            if not v or SERVICES[name].get("keys"):
                return v
            d = json.loads(v)
            if d["until"] > time.time() + 90:
                return d["access"]
            if d["refresh"]:
                try:
                    self._keep(name, d["client"], _post(SERVICES[name]["token"], SERVICES[name]["label"], data={"grant_type": "refresh_token", "refresh_token": d["refresh"], "client_id": d["client"]}), d["refresh"])
                    return json.loads(self.vault.get("signin", name) or "{}").get("access")
                except SigninError as e:
                    if "did not answer" in str(e):
                        return d["access"] if d["until"] > time.time() else None
            self.vault.set("signin", name, None)
            self.error[name] = f"The connection to {SERVICES[name]['label']} has ended. Sign in again."
            return None

    def forget(self, name: str) -> None:
        """Ends the connection here and at the service."""
        with self.one[name]:
            v = self.vault.get("signin", name)
            self.vault.set("signin", name, None)
        self.error.pop(name, None)
        if v and SERVICES[name].get("revoke"):
            d = json.loads(v)
            try:
                _post(SERVICES[name]["revoke"], SERVICES[name]["label"], data={"token": d["refresh"] or d["access"], "client_id": d["client"]})
            except SigninError:
                pass  # it can also be ended in the account at the service
