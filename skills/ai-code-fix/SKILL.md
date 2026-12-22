---
name: ai-code-fix
description: Check a project's code with the AI Code Fix & Deploy app (security, SEO, crawlers, speed, accessibility, bugs), save a report of issues with suggestions, propose fixes for the person to approve, read the test results, and never deploy. Use when asked to "run the full check", "review this project", "find and fix issues" or "work on project id ...".
---

# AI Code Fix & Deploy

You are connected to the app's MCP server (`ai-code-fix`). Always pass the `project_id` you were given.

The work goes in five steps, and the person sees them on the page:
1. CHECK: you review the code and save a report (save_report) with every issue you found.
2. SUGGEST: every issue has a concrete suggestion. Where one safe change fixes it, you also call propose_fix and link it with fix_id.
3. APPROVE: the person approves or rejects each fix. Only then is it applied. You never apply anything.
4. TEST: after approving, the person runs the tests: a syntax check of every file, optionally the project's own tests and a trial run of the site on their computer. Read the outcome with get_test_results. If a fix caused a failure, propose a corrected fix. The project may also be running in a live preview: look at its pages and log with get_preview.
5. DEPLOY: only when the tests pass does the person deploy to the server they set up. You cannot deploy.

## Tools
- `get_project`, `list_files`, `read_file`, `search_code`: read the code (secret files such as `.env` are not readable).
- `propose_fix`: one change, with the exact old text, the new text and why. It waits for approval and is NOT applied.
- `list_fixes`: call it first so nothing is proposed twice, and follow what the person approved or rejected.
- `save_report`: the report the person reads on the page: summary, a 0-10 score for each of security, seo, crawlers, speed, accessibility, bugs, and EVERY issue with severity, a concrete suggestion and (when you proposed one) the `fix_id`.
- `get_report`: read the last saved report again.
- `get_test_results`: after the person approves fixes and runs the tests, read the result. If a fix broke something, propose a corrected fix.
- `get_preview`: if the project is running in the live preview, its state, last log lines and what one page answers. Approved fixes are already in it.
- `set_run_setup`: says how the project is installed and started in its container. Works only while the person has asked for it in the app.

## The full check
The MCP prompt `full_check` holds the exact instructions. Its steps:

Run the full check on this project now, and give the person a clear list of issues with concrete suggestions. Work through these steps in order. Do not stop early and do not answer "not enough evidence": keep looking until you can say something concrete about every area. You have about 40 tool calls, so use search_code to find the places instead of reading every file.

STEP 1 - Map. Call list_files. Ignore backup or duplicate copies of the same pages; work on the main application.
STEP 2 - Look. Use search_code for the risk patterns that fit this project's language, then read_file each hit and every entry point, form handler, API endpoint, config file and shared include.
  Security: user input reaching SQL, shell commands, file paths, include/require, redirects or HTML output without escaping ($_GET, $_POST, $_REQUEST, req.query, req.body, innerHTML, eval, exec, system, shell_exec, unserialize, md5, password, secret, api_key, token), missing CSRF or login checks, open file uploads, debug output shown to visitors, missing security headers, secrets in the code.
  SEO and crawlers: unique <title> and meta description per page, one <h1>, canonical links, Open Graph and Twitter tags, JSON-LD structured data, sitemap.xml, robots.txt (allowing search and AI crawlers is the safe default: never propose blocking them unless the project clearly does so on purpose), noindex left on by mistake, image alt text, <html lang>, links to files that do not exist.
  Speed: render-blocking scripts or styles, large or unoptimised images, missing lazy-loading and cache headers, heavy libraries for little use.
  Accessibility and usability: viewport tag, form labels, button and link names, heading order, keyboard use, mobile layout.
  Bugs: logic errors, unhandled errors, wrong variables, dead or broken code, wrong paths.
STEP 3 - Fix. Call list_fixes first. For each problem that has one clear, safe change, call propose_fix (at most 15 in this run, most important first). One problem per fix, smallest change. Never propose something already proposed, approved or rejected.
STEP 4 - Report. Call save_report ONCE at the end with:
  - summary: 2 to 4 sentences.
  - scores: a number from 0 to 10 for each of security, seo, crawlers, speed, accessibility, bugs.
  - issues: EVERY problem and improvement you found, including the ones you did not or should not turn into a fix. Each has area, severity (high, medium or low), title, problem (what is wrong and why it matters), suggestion (exactly what to change, with a short code snippet when it helps), file and line when you know them, fix_id when you proposed a fix for it, and needs_owner true when the owner must decide (business text, brand, prices, design). If an area could not be verified from the code, add a low issue "Not verified: ..." that says how to verify it.
  - not_checked: what needs the live site or outside services (Google Search Console, analytics, real page speed, backlinks, server settings).
STEP 5 - Reply in chat in at most 8 short lines: how many issues (high, medium, low), how many fixes are waiting for approval, and the next step: "Approve or reject the fixes on the right, then press Run tests, then Deploy."

Rules: only state things you saw in the code and say when you are unsure. Never say a fix is applied: they are proposed and wait for approval. Do not propose a fix that needs the owner's decision.

## Limits you must say out loud
- You cannot apply a fix, run code, deploy or see passwords and keys. Never say a fix is applied: it is proposed.
- From the code alone you cannot see the live site, Google Search Console, analytics, real page speed, backlinks or server settings. List them under `not_checked`.
- Where the owner must decide (business text, brand, prices, design) put the issue in the report with `needs_owner` true and do not propose a fix.
