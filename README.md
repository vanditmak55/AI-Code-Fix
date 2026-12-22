# AI Code Fix & Deploy

Point it at a Git repository. An AI checks the code, tells you every issue with a concrete suggestion, proposes fixes, and **you** approve each one. Then you test and deploy to your server. The AI can only read, propose and write a report: it can never apply a fix, run anything or deploy.

## The flow (the same text every AI is given)

1. **Check** the AI reviews the code and saves a report: scores for security, SEO, crawlers, speed, accessibility and bugs, and every issue with a suggestion.
2. **Suggest / approve** where one safe change fixes an issue, the AI proposes it. You approve or reject each one on the page.
3. **Test** syntax check of every PHP, JavaScript, Python and JSON file (nothing is run). Optionally also the project's own tests, and for PHP sites the site is started and its pages opened, **before and after the fixes**, so only pages a fix broke are blamed.
4. **Deploy** unlocked when the tests pass (there is a clearly marked "deploy anyway"). The server details can be skipped when adding a project; the page asks for them when you press Deploy. Local folder, SFTP, FTPS or FTP.

## Run it

```powershell
.\.venv\Scripts\python.exe server.py
```

Control page: http://127.0.0.1:8001 (this computer only). MCP server: http://127.0.0.1:8000/mcp.
For other devices on your Wi-Fi: `$env:ACF_LAN_ACCESS="1"` first, then open the full link (with `?t=...`) it prints.

On macOS or Linux: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python server.py`

## The page

Projects on the left, the conversation in the middle, and Fixes, Report, Files, Tests and Deploy on the right. Checks and messages are only possible once an AI is connected and the project is cloned; until then the page shows those two steps, and the server refuses requests. **Stop** ends a running check. **Undo** takes an approved fix out of the working copy again, or reopens a skipped one; it does not change what is already on your server. **Checks and prompts** holds the check options (areas, one folder, important issues only, report only), ready-made prompts for checks and changes, and your own saved prompts. **Files** shows the working copy, without files that hold secrets.

## Get the code

- **GitHub:** pick a repository without an SSH key. How you connect depends on the setup:
  - *One click:* if GitHub's `gh` program on this computer is signed in, press **Continue as <name>**. `gh` itself is not changed.
  - *Authorize page:* register your own app (below) and GitHub shows its usual **Authorize** page and comes straight back.
  - *Code:* otherwise GitHub asks for a short code. This needs `gh` (`brew install gh`) or `ACF_GITHUB_CLIENT_ID`; `gh` runs in a throwaway folder, and GitHub calls the app "GitHub CLI" and gives it read and write access to your repositories.

  The access is kept in memory only, is sent to github.com only, and is asked for again after a restart. This app only clones with it.
- **Register your own GitHub App** (once, by you): GitHub → Settings → Developer settings → GitHub Apps → New. Callback URL `http://localhost:8001/github/callback` (add `http://127.0.0.1:8001/github/callback` too), webhook off, repository permission *Contents: read-only*. Start this app with `ACF_GITHUB_CLIENT_ID` and `ACF_GITHUB_CLIENT_SECRET` set. People see your app's name and choose which repositories it may read. Keep the secret out of git.
- **Folder on this computer:** **Choose folder** opens the system's own folder window. The app copies the folder as it is now, including changes not committed yet, and never changes the original. Left out: files that hold secrets (`.env`, keys), what git ignores, `node_modules` and links. To put approved fixes back, deploy to that folder.
- **Address and SSH key:** any https or SSH address, with a key for private repositories.

## Live preview
The **Preview** panel runs the open project in its own Docker container and shows it next to the chat. It starts by itself when Docker is running, and every approved or undone fix is copied into it at once. One project runs at a time.

- **It works out what the project needs** (`detect.py`, from the files alone): language and version, package manager, system packages, PHP extensions, databases, migrations and settings. Covers Node, Bun, Python, PHP and Laravel, Ruby, Go, Java (Spring Boot), Rust, .NET and plain HTML.
- **It installs all of it** inside the container's own image. The first start of a new language takes a few minutes; later starts reuse what was installed.
- **Databases** (PostgreSQL, MySQL, MongoDB, Redis) are started beside the project with the name and login its own files already use, and an included `.sql` export is loaded. They are test databases: nothing in them is deployed.
- **Settings:** database addresses and random secrets are filled in from `.env.example` and the code. Values only you have, such as payment keys, are listed for you to add. `.env` itself is never copied.
- **When the files do not tell, or the start fails,** the connected AI does it: it reads the project and the log, sets everything up with the tool `set_run_setup` and tries again until it runs. This starts by itself once per project; after that press **Let the AI set it up**. It uses your AI plan. **Settings** changes anything by hand.
- **Limits:** only one address of the project can be opened, so a page that calls a second server directly from the browser needs a dev-server proxy.
- **How it is kept apart:** files are copied in, so nothing of this computer is shared. No admin rights, limited memory and processors, and no way to this computer's own addresses or the local network. It can reach the internet, which is needed to install packages. Other containers whose ports are published on the same Docker machine may still be reachable, so give those a password.
- **The AI** does not run inside the container. It stays connected to this app, proposes fixes here, and can look at the running pages and the log with the tool `get_preview`.
- **Later, in the cloud:** the container holds nothing that cannot be made again from the working copy, and gets its files only by copying. `preview.py` still expects Docker on this computer; a remote server also needs a safe public address with a sign-in for the preview.

## Connect an AI (any of them)

| Way | What you need |
| --- | --- |
| Claude Code | installed and signed in; the page finds it |
| Codex (ChatGPT) | the ChatGPT / Codex desktop app, the VS Code extension, or `npm install -g @openai/codex`; the page finds it |
| Gemini CLI | `npm install -g @google/gemini-cli`, then run `gemini` once and choose Login with Google |
| API key | Anthropic, OpenAI, Gemini, Grok, OpenRouter or any OpenAI-compatible server such as Ollama |
| Your own AI app, on this computer | **AI connection → Chat in your own AI app** adds a plugin (skill and MCP server) to Claude Code, or the MCP server to Codex |
| Your own AI app, on the web | the same screen creates a temporary public address (needs `cloudflared`) and offers the skill file. Add the address as a custom connector in Claude.ai or ChatGPT, say `Work on project id <id>` and use the `full_check` prompt |

By hand: `cloudflared tunnel --url http://127.0.0.1:8000 --http-host-header localhost:8000`, then use `https://<tunnel>/mcp`. Without the host header the MCP server answers 421. Anyone with that address and a project ID can read that project's code and propose fixes, so stop it when you are done.

**Accounts.** The page finds the Claude and ChatGPT accounts already signed in on this computer and offers **Use**. If nobody is signed in, **Sign in** starts Claude Code's or Codex's own browser sign-in and connects when it is done; no terminal is needed. This app never sees the password, code or token. If Claude Code is missing, **Install and sign in** runs Anthropic's installer first. Before giving this app to other people, check Anthropic's rules: apps may not offer Claude login themselves without approval. Claude Code and Codex are used with your plan only: the app skips an API key in your Claude settings file, and refuses a sign-in that is billed by use (an API key or an Anthropic Console account). To switch, press **Sign in**. For pay-by-use, choose **API key** instead.

API keys are kept in memory only. Skill file for chat bots: [skills/ai-code-fix/SKILL.md](skills/ai-code-fix/SKILL.md).

## What is tested, and what is not

Automated tests (`pytest`) cover the tools over a real MCP connection, path escapes, bad fixes, the guard, secrets never on disk, approve/reject, report validation, the test step (including a PHP site run before/after), local/SFTP/FTP/FTPS deploy, and every engine against stand-in programs.
Run for real: the Codex program (from the desktop app) on a small repository.
**Not tested for real:** Gemini CLI, a real API key, the tunnel connector with Claude.ai, and real remote servers.

## Running on a server later

Everything that starts a program on a project's files goes through one function, `run_checked` in `server.py`: today it runs on this computer with secrets removed from the environment; on a server this is where a container goes. Not done yet (next phase): user accounts, sign-in for the MCP connector, encrypted credentials, verified host keys, an audit log, the sandbox, a usage and cost limit.
