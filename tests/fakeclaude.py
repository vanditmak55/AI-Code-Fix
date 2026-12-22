"""A stand-in for the `claude` command that follows the real interface closely enough to test the app:
`auth status`, `auth login` (link, then a code on stdin) and print mode with stream-json that really calls the MCP server."""
import asyncio
import json
import os
import sys
from pathlib import Path

argv = sys.argv[1:]
if argv[:1] == ["--setting-sources"]:  # the app leaves the person's settings out
    argv = argv[2:]
login_file = Path(os.environ["FAKE_CLAUDE_LOGIN"])

if argv[:2] == ["auth", "status"]:
    print(json.dumps({"loggedIn": login_file.exists(), "authMethod": "claude.ai" if login_file.exists() else "none", "apiProvider": "firstParty"}))
    sys.exit(0)

if argv[:2] == ["auth", "login"]:
    print("Opening browser to sign in…", flush=True)
    print("If the browser didn't open, visit: https://claude.com/cai/oauth/authorize?code=true&client_id=fake&state=abc123", flush=True)
    print("Paste code here if prompted > ", end="", flush=True)
    if os.environ.get("FAKE_CLAUDE_BROWSER"):  # the person approves in the browser
        import time
        time.sleep(0.5)
        login_file.write_text("yes")
        sys.exit(0)
    code = sys.stdin.readline().strip()
    if code == "GOODCODE-123456":
        login_file.write_text("yes")
        print("\nLogin successful", flush=True)
        sys.exit(0)
    print("\nInvalid code", flush=True)
    sys.exit(1)

if "--input-format" in argv:  # asked what it offers, before any message
    asked = [json.loads(sys.stdin.readline())]
    if "--tools" in argv:
        asked += [json.loads(sys.stdin.readline()) for _ in range(2 if "--resume" in argv else 1)]
        for a in asked:
            what = a["request"]["subtype"]
            r = {"get_usage": {"subscription_type": "pro", "rate_limits": {"limits": [{"kind": "session", "percent": 49, "resets_at": "2026-12-22T08:50:00+00:00"}, {"kind": "weekly_all", "percent": 29, "resets_at": None}], "extra_usage": {"is_enabled": False}}},
                 "get_context_usage": {"totalTokens": 5000, "maxTokens": 1000000, "categories": [{"name": "Messages", "tokens": 4000, "kind": "used"}, {"name": "Free space", "tokens": 9, "kind": "free"}]}}.get(what, {})
            print(json.dumps({"type": "control_response", "response": {"subtype": "success", "request_id": a["request_id"], "response": r}}), flush=True)
        sys.stdin.read()
        sys.exit(0)
    lv = ["low", "medium", "high", "xhigh", "max"]
    print(json.dumps({"type": "control_response", "response": {"subtype": "success", "response": {"models": [
        {"value": "default", "displayName": "Default (recommended)", "description": "Opus 9 · Best for everyday, complex tasks", "supportsEffort": True, "supportedEffortLevels": lv},
        {"value": "sonnet", "displayName": "Sonnet 9", "description": "Most efficient", "supportsEffort": True, "supportedEffortLevels": lv[:3], "supportsThinkingOff": True},
        {"value": "fable", "resolvedModel": "claude-fable-9", "displayName": "Fable 9", "description": "Most capable"},
        {"value": "old", "displayName": "Old 1", "description": "No levels"}], "account": {"subscriptionType": os.environ.get("FAKE_CLAUDE_PLAN", "Claude Pro")}}}}), flush=True)
    sys.stdin.read()
    sys.exit(0)

log = os.environ["FAKE_CLAUDE_LOG"]
mode = os.environ.get("FAKE_CLAUDE_MODE", "ok")
store = Path(os.environ["FAKE_CLAUDE_STORE"])

def val(flag):
    return argv[argv.index(flag) + 1] if flag in argv else None

rec = {"argv": argv, "cwd": os.getcwd(), "has_api_key": "ANTHROPIC_API_KEY" in os.environ, "thinking": os.environ.get("MAX_THINKING_TOKENS"), "has_auth_token": "ANTHROPIC_AUTH_TOKEN" in os.environ,
       "mcp_config": json.loads(Path(val("--mcp-config")).read_text()) if val("--mcp-config") and Path(val("--mcp-config")).exists() else None,
       "system": Path(val("--append-system-prompt-file")).read_text() if val("--append-system-prompt-file") else None}
Path(log).open("a").write(json.dumps(rec) + "\n")

def out(o):
    print(json.dumps(o), flush=True)

session = val("--resume") or val("--session-id")
store.touch(exist_ok=True)
if "--resume" in argv and session not in store.read_text().split():
    out({"type": "result", "subtype": "success", "is_error": True, "result": "No conversation found with session ID: " + session, "session_id": session})
    sys.exit(1)
store.write_text(store.read_text() + session + "\n")

if val("-p").startswith("/compact"):
    out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": []})
    if mode == "short":
        out({"type": "result", "subtype": "success", "is_error": False, "result": "Not enough messages to compact.", "session_id": session})
        sys.exit(0)
    out({"type": "system", "subtype": "compact_boundary", "compact_metadata": {"trigger": "manual", "pre_tokens": 5000, "post_tokens": 800}})
    out({"type": "user", "message": {"role": "user", "content": "This session is being continued.\n\nSummary:\n1. me@example.com: add() was fixed"}})
    out({"type": "result", "subtype": "success", "is_error": False, "result": "", "session_id": session})
    sys.exit(0)
if mode == "mcp_error":
    out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": [{"name": "repo", "status": "failed"}]})
    out({"type": "result", "subtype": "success", "is_error": False, "result": "I have no tools.", "session_id": session})
    sys.exit(0)
if mode == "no_result":
    out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": [{"name": "repo", "status": "connected"}]})
    sys.exit(3)
if mode == "auth_error":
    out({"type": "result", "subtype": "success", "is_error": True, "result": "Failed to authenticate: OAuth session expired and could not be refreshed", "session_id": session})
    sys.exit(1)

out({"type": "system", "subtype": "init", "session_id": session, "mcp_servers": [{"name": "repo", "status": "connected"}], "tools": ["mcp__repo__read_file"]})

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

msg = argv[argv.index("-p") + 1]
pid = msg.split("[Project id: ")[1].split("]")[0]
url = rec["mcp_config"]["mcpServers"]["repo"]["url"]

async def call(s, name, args, n):
    out({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": f"toolu_{n}", "name": "mcp__repo__" + name, "input": args}]}, "session_id": session})
    res = await s.call_tool(name, args)
    text = "\n".join(getattr(b, "text", "") for b in res.content)
    out({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"toolu_{n}", "content": text, "is_error": bool(res.isError)}]}, "session_id": session})
    return text

async def main():
    async with streamable_http_client(url) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            await call(s, "list_fixes", {"project_id": pid}, 1)
            await call(s, "read_file", {"project_id": pid, "path": "app.js"}, 2)
            t = await call(s, "propose_fix", {"project_id": pid, "file": "app.js", "old_text": "  return a - b;\n", "new_text": "  return a + b;\n", "title": "Sums come out right", "problem": "Adding two numbers gives a wrong result.", "cause": "The numbers are subtracted.", "help": "Every total is right again.", "explanation": "add() subtracts."}, 3)
            return json.loads(t)["id"]

fid = asyncio.run(main())
text = f"Found a bug in add(). Proposed fix #{fid}, waiting for your approval."
out({"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": {"five_hour": {"utilization": 0.5, "resetsAt": 1797929400}}}})
out({"type": "assistant", "message": {"role": "assistant", "usage": {"input_tokens": 10, "cache_read_input_tokens": 3000, "output_tokens": 90}, "content": [{"type": "text", "text": text}]}, "session_id": session})
out({"type": "result", "subtype": "success", "is_error": False, "result": text, "session_id": session, "total_cost_usd": 0.0, "usage": {"input_tokens": 9000, "output_tokens": 200}, "modelUsage": {"m": {"contextWindow": 1000000}}})
