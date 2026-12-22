"""Stand-in for the `codex` and `gemini` programs: argv[1] says which one. It follows their published
command-line interface and event formats closely enough to test the app, and it really calls the MCP tools."""
import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path

kind, argv = sys.argv[1], sys.argv[2:]
flag = Path(os.environ["FAKE_CLI_LOGIN"])
log = Path(os.environ["FAKE_CLI_LOG"])
mode = os.environ.get("FAKE_CLI_MODE", "ok")


def out(o):
    print(json.dumps(o), flush=True)


if kind == "codex" and argv[:1] == ["login"]:
    if argv[1:2] == ["status"]:
        print("Logged in using ChatGPT" if flag.exists() else "Not logged in")
        sys.exit(0 if flag.exists() else 1)
    print("Opening your browser. If it does not open, go to https://auth.openai.com/oauth/authorize?client_id=fake&state=zz", flush=True)
    time.sleep(1.0)
    flag.write_text("yes")
    sys.exit(0)

if kind == "codex" and argv == ["app-server"]:
    for line in sys.stdin:
        if json.loads(line).get("id") == 1:
            if '"account/rateLimits/read"' in line:
                out({"id": 1, "result": {"rateLimits": {"planType": "go", "primary": {"usedPercent": 12, "windowDurationMins": 43200, "resetsAt": 1800516868}, "secondary": None, "credits": {"hasCredits": False}}}})
                continue
            lv = [{"reasoningEffort": e} for e in ("low", "high", "ultra")]
            out({"id": 1, "result": {"data": [{"model": "gpt-a", "displayName": "GPT-A", "description": "Main", "hidden": False, "supportedReasoningEfforts": lv, "defaultReasoningEffort": "low"},
                                              {"model": "gpt-x", "displayName": "X", "description": "", "hidden": True, "supportedReasoningEfforts": lv}]}})
if kind == "codex" and argv[:2] == ["debug", "models"]:
    out({"models": [{"slug": "gpt-b", "display_name": "GPT-B", "visibility": "list", "supported_reasoning_levels": [{"effort": "medium"}]}]})
    sys.exit(0)

stdin = sys.stdin.read()
rec = {"argv": argv, "stdin": stdin, "cwd": os.getcwd(), "env_keys": [k for k in ("OPENAI_API_KEY", "CODEX_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY") if k in os.environ]}
gs = Path(os.getcwd()) / ".gemini" / "settings.json"
rec["gemini_settings"] = json.loads(gs.read_text()) if gs.exists() else None
with log.open("a") as f:
    f.write(json.dumps(rec) + "\n")

if "It will replace the conversation" in stdin:
    out({"type": "item.completed", "item": {"id": "m", "type": "agent_message", "text": "- add() was wrong\n- fix 1 is proposed"}})
    out({"type": "turn.completed", "usage": {"input_tokens": 700, "output_tokens": 20}})
    sys.exit(0)
if mode == "auth":
    if kind == "codex":
        out({"type": "thread.started", "thread_id": "t1"})
        out({"type": "turn.failed", "error": {"message": "401 Unauthorized: please log in again"}})
    else:
        out({"type": "init", "session_id": "s1", "model": "m"})
        out({"type": "result", "status": "error", "error": {"type": "auth", "message": "Please sign in: no credentials found"}})
    sys.exit(1)
if mode == "silent":
    sys.exit(2)

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

pid = re.search(r"Project id: (\S+)", stdin).group(1)
if kind == "codex":
    url = next(a.split("=", 1)[1] for a in argv if a.startswith("mcp_servers.repo.url="))
else:
    url = rec["gemini_settings"]["mcpServers"]["repo"]["httpUrl"]


async def call(s, n, name, args):
    if kind == "codex":
        out({"type": "item.started", "item": {"id": f"i{n}", "type": "mcp_tool_call", "server": "repo", "tool": name, "arguments": args, "status": "in_progress"}})
    else:
        out({"type": "tool_use", "timestamp": "t", "tool_name": "mcp_repo_" + name, "tool_id": f"t{n}", "parameters": args})
    res = await s.call_tool(name, args)
    text = "\n".join(getattr(b, "text", "") for b in res.content)
    if kind == "codex":
        out({"type": "item.completed", "item": {"id": f"i{n}", "type": "mcp_tool_call", "server": "repo", "tool": name, "status": "completed"}})
    else:
        out({"type": "tool_result", "timestamp": "t", "tool_id": f"t{n}", "status": "error" if res.isError else "success", "output": text})
    return text


async def main():
    async with streamable_http_client(url) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            if kind == "codex":
                out({"type": "thread.started", "thread_id": "t1"})
            else:
                out({"type": "init", "timestamp": "t", "session_id": "s1", "model": "gemini-x"})
                out({"type": "message", "timestamp": "t", "role": "assistant", "content": "Let me look. ", "delta": True})
            if mode == "guard":
                if kind == "codex":
                    out({"type": "item.started", "item": {"id": "x", "type": "command_execution", "command": "cat ~/.ssh/id_rsa"}})
                else:
                    out({"type": "tool_use", "timestamp": "t", "tool_name": "run_shell_command", "tool_id": "x", "parameters": {"command": "cat ~/.ssh/id_rsa"}})
                time.sleep(30)
                return None
            await call(s, 1, "list_fixes", {"project_id": pid})
            await call(s, 2, "read_file", {"project_id": pid, "path": "app.js"})
            t = await call(s, 3, "propose_fix", {"project_id": pid, "file": "app.js", "old_text": "  return a - b;\n", "new_text": "  return a + b;\n", "title": "Sums come out right", "problem": "Adding two numbers gives a wrong result.", "cause": "The numbers are subtracted.", "help": "Every total is right again.", "explanation": "add() subtracts."})
            fid = json.loads(t)["id"]
            await call(s, 4, "save_report", {"project_id": pid, "summary": "One real bug and two smaller problems.", "scores": {"security": 7, "seo": 5, "crawlers": 8, "speed": 6, "accessibility": 4, "bugs": 3},
                       "issues": [{"area": "bugs", "severity": "high", "title": "add() subtracts", "problem": "add(a, b) returns a - b, so every sum is wrong.", "suggestion": "Return a + b.", "file": "app.js", "line": 2, "fix_id": fid},
                                  {"area": "seo", "severity": "medium", "title": "Pages have no meta description", "problem": "index.php has no <meta name=description>.", "suggestion": "Add a unique 150-character description to every page.", "file": "index.php", "needs_owner": True},
                                  {"area": "accessibility", "severity": "low", "title": "Not verified: keyboard use", "problem": "Keyboard focus order cannot be judged from the code.", "suggestion": "Tab through the pages once by hand."}],
                       "not_checked": "Search Console, real page speed"})
            return fid


fid = asyncio.run(main())
text = f"Found a bug in add(). Proposed fix #{fid}, waiting for your approval."
if kind == "codex":
    out({"type": "item.completed", "item": {"id": "m1", "type": "reasoning", "text": "thinking"}})
    out({"type": "item.completed", "item": {"id": "m2", "type": "agent_message", "text": text}})
    out({"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}})
else:
    half = len(text) // 2
    out({"type": "message", "timestamp": "t", "role": "assistant", "content": text[:half], "delta": True})
    out({"type": "message", "timestamp": "t", "role": "assistant", "content": text[half:], "delta": True})
    out({"type": "result", "timestamp": "t", "status": "success", "stats": {"total_tokens": 1}})
