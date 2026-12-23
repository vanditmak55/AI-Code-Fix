# Code Analyzer and Helper (CAH)

Point it at a Git repository. Tests and an AI look for what is wrong, list it in the chat, and prepare fixes. Each fix says in plain words what is wrong, what causes it and how the change helps, and **you** approve it there and see it in the preview. Then you test and deploy to your server. The AI reads, proposes and writes a report. If you choose **Just do it**, its changes go into the working copy at once, and you can undo each one. It can never deploy.

## The flow (the same text every AI is given)

1. **Test** run all tests or one of them: security, SEO, crawlers, speed, accessibility, does it work, look and layout. What they find is listed in the chat by importance. The **thorough check** also has the AI read the code and write a report.
2. **Approve fixes** right after a test the AI prepares fixes, the most important first. Approve, skip or undo each one in the chat; the preview opens at the page that changed. Changes that need each other are one decision.
3. **Check it still works** syntax check of every PHP, JavaScript, Python and JSON file (nothing is run). When the live preview is running, its pages are opened too, for every kind of project, and one that no longer opens is reported. Optionally also the project's own tests, and for PHP sites the site is started and its pages opened, **before and after the fixes**, so only pages a fix broke are blamed.
4. **Put it live** (Deploy) unlocked when that check passes (there is a clearly marked way to do it anyway). The server details can be skipped when adding a project; the page asks for them when you press Put it live. Local folder, SFTP, FTPS or FTP. See [Safe deploys](#safe-deploys).

## Run it

```powershell
.\.venv\Scripts\python.exe server.py
```

Control page: http://127.0.0.1:8001 (this computer only). MCP server: http://127.0.0.1:8000/mcp.
For other devices on your Wi-Fi: `$env:ACF_LAN_ACCESS="1"` first, then open the full link (with `?t=...`) it prints.

On macOS or Linux: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python server.py`

## The page

The look follows ARK TMS: warm paper colours, thin lines, one ARK blue, IBM Plex, and a matching dark theme. The colours are the variables at the top of `static/index.html`. The logo and fonts are in `static/brand/` (IBM Plex: SIL Open Font License, `OFL.txt`), so the page loads nothing from other websites.

Projects on the left, the conversation in the middle, and on the right one of three views, opened with the buttons at the top: the **Preview**, the **Files** (file symbol), or the list symbol with **Tests, Results, Fixes** and **Deploy**. What happens by itself, and the connections, are under **Project settings**. The bar under the project name shows the steps and offers the next one. Checks and messages are only possible once an AI is connected and the project is cloned; until then the page shows those two steps, and the server refuses requests. **Stop** ends a running check. **Undo** takes an approved fix out of the working copy again, or reopens a skipped one; it does not change what is already on your server. **Tests and prompts** holds the tests, suggestions made for this project, ready-made prompts, your own saved prompts, and the options (how changes are handled, thorough check). **Files** shows the working copy as a tree, without files that hold secrets, and marks what was changed.

**What was found, in everyday words.** Every test puts its list into the chat. Findings of one kind are one line (69 outdated packages are one thing to decide), grouped into *Fix these first*, *Fix these soon* and *Small things*. Each line opens to what it means and what gets better, with **Fix this for me**, **What does this mean for me?** and **Leave it as it is**. The technical text and the files are under **For a developer**. Three numbers on top show what is found and not fixed yet, what waits for your yes, and what is fixed. The words are in `plain.py`; `tests/test_plain.py` keeps technical words out of them. The AI gets the same rule (`PLAIN_TALK` in `server.py`) and answers in the language you write in.

**One button.** **Test my project** runs every test. If the project is not running it is opened first, so that its pages are tested too. While it runs, the chat lists each check: what it looks for, where, with which tool, and how it went. Testing by itself every day, week or month is turned on in **Project settings**, under **Regular tests**.

**Only the tests that fit.** The app reads from the files what the project is: a website, an API that other programs use, both, or only code (`what` in `detect.py`). For an API it shows Safety, Works properly and Speed, and leaves out the tests for pages; **Show all tests** brings them back for that project. *Test my project*, the automatic tests, the results and the AI all follow the same choice.

**Testing an API.** `apitest.py` asks its addresses the way another program would, and looks at whether each one answers, whether the answer is whole, and how long it takes. The addresses and example values come from the API's own description (OpenAPI or Swagger), or else from the code. It only reads (GET), leaves out addresses that sound as if they do something, and stops when the project says it is asked too often.

**Nothing changed, no second test.** The test buttons are only there when testing again could find something else: a file, the live address or a tool has changed, or a day has passed and new weaknesses may have become known.

**Versions (branches).** Press the version next to the project name to switch. Every branch keeps its own copy, fixes, tests and reports. **Get the newest version** fetches new commits and puts the approved fixes into them again; one that no longer fits waits for you.

## Looking after a project

**What the AI knows.** When a project is added and an AI is connected, the AI reads it once and saves a short brief: what it is, features, pages, colours and components, tone, how a new page is added, what to be careful with. Every AI gets it with every request, so a new page or text fits. You can read and correct it. It uses your AI plan.

**Playbooks** (`playbooks/*.md`) say how each kind of work is done: understand, security, seo, design, functional, create. The AI reads the one that fits with the tool `get_playbook`. They are plain text files, so they work the same for Claude, ChatGPT, Gemini, API keys and your own chat app, and you can change them.

**Checking tools.** They use none of your AI plan. The app looks at the code and takes the tools that fit; each is downloaded the first time it is needed. Each open source tool runs in its own container on a copy of the code, from an image pinned to one exact build.

| Tool | Looks for | What leaves this computer |
| --- | --- | --- |
| OSV-Scanner | packages with known holes | package names and versions, to osv.dev |
| Gitleaks, or Betterleaks | secrets in the code | nothing |
| Semgrep, with the rules in `rules/code.yml` | risky code | nothing |
| Address tester (part of this app) | whether the addresses of an API answer, properly and fast | nothing |
| Site protection, Site crawler (part of this app) | headers, cookies, public files; titles, links, sitemap, robots, AI crawlers | nothing |
| Lighthouse and axe | speed, accessibility, page errors, phone layout | nothing |
| Biome, Ruff, PHPStan, ShellCheck | mistakes in JavaScript, Python, PHP and shell scripts | nothing |
| Hadolint, zizmor, Checkov | weak spots in Dockerfiles, GitHub Actions, Terraform and Kubernetes files | nothing |
| Nu Html Checker | how the pages are built | nothing |
| Address check (part of this app) | certificate, end of the domain, protection against forged e-mail | the domain, to its registry and Google’s DNS |
| Search position (part of this app) | where the live site stands for the searches you name | those searches, to the search service you connected |
| MDN HTTP Observatory | a second opinion on the live site | the live address, and Mozilla shows the result publicly |
| PageSpeed Insights (off, needs a Google key) | what real visitors measure | the live address, to Google |

Semgrep's own rule collection may not be used in products for others, so this app has its own rules. Pages are looked at in the running preview, or at the **live address** when the preview does not run. Give only an address of a site you run: a few paths that should not be public are tried there.

**Scores** are approximate and worked out the same way each time, so two runs can be compared. They are not Google's opinion, and nobody can promise a ranking.

**Changes:** *Ask me first*, *Just do it* or *Only tell me*. A change that breaks its file's syntax is taken back by itself. *Just do it* counts only for work started in this app, never for a connected outside chat.

**Questions.** When only you can decide something, the AI asks in the message box, with options and a field for your own answer. **Decide for me** leaves it to the AI.

**Internet.** Claude, ChatGPT and Gemini look things up with their own web search, on your plan. Firecrawl and Tavily can be connected by signing in there, or with a key; Brave Search only with a key. They add search positions, web search for API keys, and Firecrawl reads pages that need JavaScript. Pages are opened only at public https addresses, with a limit per run, and the AI is told never to put code or keys into a search. **Project settings → Internet search** switches all of it off.

**Regular tests** (in Project settings). Every day, week or month, at the time you choose, for safety, Google and pages, or both; each can also get its own time. A run fetches the newest security notices first, tests the live address, looks things up online, and puts the result into the chat. It either only tells you what is new, or the AI also prepares the fixes and asks you. It runs only while this app is open; a missed test runs the next time.

**News**, once a day: new holes in the project's packages (osv.dev), holes used in attacks (CISA), versions without support (endoflife.date), Google Search updates, newer versions of the checking tools (offered a week after release, installed when you press **Update**) and, once a month, popular new open source tools, which this app has not tried.

**Search data.** Connect Google Search Console and Analytics with a service account key, or Bing Webmaster Tools with its API key, or import an export (.csv, .zip) from these or from a backlink tool. Google gives no backlinks through its API: export them there. Keys are kept in memory only.

## Safe deploys

Pressing **Put it live** uploads nothing yet. The app first makes the project ready, compares it with the live site and shows what would change. After you confirm:

- **Only what changed is uploaded.** New and changed files go up under a temporary name first and are swapped in at the end, pages last. If anything fails, the live site is put back as it was.
- **A copy is kept** of every file that is replaced or removed, for the last 10 deploys. **Undo this deploy** puts them back. If a file was changed on the server since then, you are asked first. An upload that was cut off (lost connection, app closed) can be undone as well.
- **Files somebody changed directly on the server** are shown with the difference and stay as they are, unless you tick the box to replace them.
- **Projects that need a build** (Vite, Vue CLI, Create React App, Angular and others with a `build` script) are built in Docker, and the finished folder goes up instead of the source. **Change** beside "What is uploaded" sets the command, the folder and the settings for the live site. If the code asks for a setting that has no value, you are told before the upload.
- **Files with passwords or keys** (`.env`, private keys, `.npmrc`, `credentials.json`) are never uploaded. Put them on the server yourself.
- **The live pages are opened afterwards**, when the live address is set under Project settings. Pages that worked before and do not any more are listed next to the undo button.

The copies are in `backups/`, which only your user account can read and git ignores. They are deleted together with the project. A database is not part of a deploy, so undo does not touch it.

### Backends

A program on a server (Node, Python, Laravel, Ruby and others) needs more than new files. The app recognises it and shows what is left to do before you upload.

- **Website and backend in one project** (for example `client/` and `server/`) are two parts on the Deploy page, each with its own place, login, history and undo. A login is reused only for the same server and user.
- **Commands on the server.** With an SFTP login that also allows commands, the app looks which program runs in the folder (pm2, a systemd service, Docker Compose, or a hosting panel's app) and suggests the commands: install packages, build, restart. **Only commands you tick are run.** You can replace them with your own.
- **It has to start.** After a restart the app checks that the program stays up and, when its address is known, that it answers. If not, the earlier files are put back and restarted, and you see what the program wrote.
- **Database changes** (migrations) are never ticked for you. Make a backup first: neither a failed deploy nor an undo reverses them.
- **FTP, FTPS and logins for files only** cannot run commands. The remaining steps are listed for you.
- **Code that visitors could open.** You are warned when the folder looks public, and, when the live address is set, the app tries to download one of the program's files after the upload and tells you if that works.
- A systemd service needs `sudo` without a password for its restart, or a login as root. Compiled programs (Go, Java, Rust, .NET) need your own build command.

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
The **Preview** panel runs the open project in its own Docker container and shows it next to the chat. It starts by itself when Docker is running, and every approved or undone fix is copied into it at once. When a change is in code that is only read at the start, the project's program is started again, which takes a few seconds. One project runs at a time. The page shows it through a small relay on this computer that lifts only the rule against being shown inside another page; the project keeps that rule.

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

**Signing in instead of pasting a key** (`signins.py`): Firecrawl, Tavily and OpenRouter let an app introduce itself, so no app has to be registered by hand. You say yes on their page and are sent back; what they give is kept in memory only, renewed when needed, and ended at Firecrawl and Tavily when you press **Disconnect**. Google, Bing and Brave do not allow this without a registered app, so they keep their key.

API keys are kept in memory only. Skill file for chat bots: [skills/cah/SKILL.md](skills/cah/SKILL.md).

### Model and effort

Press the model name under the message box to choose the AI tool, model and effort. The choices come from the AI in use, so they match the account and stay up to date:

- **Claude:** models, effort levels and, where the model allows it, thinking on or off, as Claude Code itself reports them.
- **ChatGPT:** Codex's own list for the account. If `~/.codex/config.toml` replaces that list with another service's models, those are left out, because the app runs Codex without that file. The "ultra" level is left out too: it starts further agents.
- **Gemini:** Pro, Flash, Flash-Lite or a typed name. The Gemini command has no list and no effort levels.
- **API key:** the models the service lists, or a typed name.

Each AI keeps its own choice. A change applies from the next message. Fast mode is not offered, because Claude bills it by use. Fable is offered only on Max and Ultra plans: on others it can be billed as usage credits without Claude Code asking.

### Usage: context, limits and compacting

Press **Usage** under the message box, or type `/compact` with anything it should keep.

| | Context | Plan limits | Compact |
|---|---|---|---|
| Claude | Exact, with a breakdown | 5-hour and weekly, with reset times | Claude Code's own `/compact`; it also does it by itself |
| ChatGPT | Estimated, against the model's size | As Codex reports them | The app has the AI write a summary |
| Gemini | Estimated, size not known | Not reported | The app has the AI write a summary |
| API key | Estimated; the size is shown when the service lists it | None: billed by the provider | The app has the AI write a summary |

Asking for the numbers uses up nothing; compacting does. After it, the AI is sent the summary in place of the earlier messages, which stay on the page. ChatGPT, Gemini and API keys are sent the conversation with every message, up to a limit; the panel says when older messages no longer fit.

## What is tested, and what is not

Automated tests (`pytest`) cover the tools over a real MCP connection, path escapes, bad fixes, the guard, secrets never on disk, approve/reject, report validation, the test step (including a PHP site run before/after), local/SFTP/FTP/FTPS deploy, and every engine against stand-in programs.
Run for real: the Codex program (from the desktop app) on a small repository.
Also run for real: every checking tool in the table except PageSpeed Insights and those that need a live address, a full test with the fixes prepared by Codex, and switching and updating branches, on a small Node shop.
Claude Code with the checking tools, questions, changes at once and a scheduled check, on a small Node shop; Codex with questions and a new page, on the same shop.
**Not tested for real:** Google Search Console, Analytics, Bing and PageSpeed Insights with real accounts, checks of a real live site (including Observatory, address check and search position), Firecrawl, Tavily and Brave with a key, signing in at Firecrawl, Tavily and OpenRouter (tried against a stand-in only), updating a checking tool, Gemini CLI, a real API key, the tunnel connector with Claude.ai, and real remote servers.

## Running on a server later

Everything that starts a program on a project's files goes through one function, `run_checked` in `server.py`: today it runs on this computer with secrets removed from the environment; on a server this is where a container goes. Not done yet (next phase): user accounts, sign-in for the MCP connector, encrypted credentials, verified host keys, an audit log, the sandbox, a usage and cost limit.
