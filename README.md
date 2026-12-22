# AI Code Fix & Deploy

Point it at a Git repository. An AI checks the code, tells you every issue with a concrete suggestion, proposes fixes, and **you** approve each one. Then you test and deploy to your server. The AI can only read, propose and write a report: it can never apply a fix, run anything or deploy.

## The flow (the same text every AI is given)

1. **Check** the AI reviews the code and saves a report: scores for security, SEO, crawlers, speed, accessibility and bugs, and every issue with a suggestion.
2. **Suggest / approve** where one safe change fixes an issue, the AI proposes it. You approve or reject each one on the page.
3. **Test** syntax check of every PHP, JavaScript, Python and JSON file (nothing is run). Optionally also the project's own tests, and for PHP sites the site is started and its pages opened, **before and after the fixes**, so only pages a fix broke are blamed.
4. **Deploy** unlocked when the tests pass (there is a clearly marked "deploy anyway"). Local folder, SFTP, FTPS or FTP.

## Run it

```powershell
.\.venv\Scripts\python.exe server.py
```

Control page: http://127.0.0.1:8001 (this computer only). MCP server: http://127.0.0.1:8000/mcp.
For other devices on your Wi-Fi: `$env:ACF_LAN_ACCESS="1"` first, then open the full link (with `?t=...`) it prints.

## Connect an AI (any of them)

| Way | What you need |
| --- | --- |
| Claude Code | installed and signed in (the page has a sign-in button) |
| Codex (ChatGPT) | the ChatGPT / Codex desktop app, or `npm install -g @openai/codex`; the page finds it |
| Gemini CLI | `npm install -g @google/gemini-cli`, then run `gemini` once and choose Login with Google |
| API key | Anthropic, OpenAI, Gemini, Grok, OpenRouter or any OpenAI-compatible server such as Ollama |
| Connector | `cloudflared tunnel --url http://localhost:8000`, add `https://<tunnel>/mcp` in Claude.ai or ChatGPT, say `Work on project id <id>` and use the `full_check` prompt |

Keys are kept in memory only. Skill file for chat bots: [skills/ai-code-fix/SKILL.md](skills/ai-code-fix/SKILL.md).

## What is tested, and what is not

Automated tests (`pytest`) cover the tools over a real MCP connection, path escapes, bad fixes, the guard, secrets never on disk, approve/reject, report validation, the test step (including a PHP site run before/after), local/SFTP/FTP/FTPS deploy, and every engine against stand-in programs.
Run for real: the Codex program (from the desktop app) on a small repository.
**Not tested for real:** Gemini CLI, a real API key, the tunnel connector with Claude.ai, and real remote servers.

## Running on a server later

Everything that starts a program on a project's files goes through one function, `run_checked` in `server.py`: today it runs on this computer with secrets removed from the environment; on a server this is where a container goes. Not done yet (next phase): user accounts, sign-in for the MCP connector, encrypted credentials, verified host keys, an audit log, the sandbox, a usage and cost limit.
