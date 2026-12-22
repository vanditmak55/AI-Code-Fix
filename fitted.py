"""Checking tools that are only used when the project has files for them. The app looks at the code, downloads the ones that fit (once), and leaves
the others out. They work like the tools in checks.py: in their own container, on a copy, without the internet, from one exact build."""
from __future__ import annotations

import json
import re
from typing import Any, Callable

import checks
import online
from checks import CheckError, Job, finding

MINE = r"(?!.*(\.min\.|(^|/)(tests?|__tests__|spec|fixtures|examples?|public/(js|lib|vendor)|assets/(js/)?(lib|vendor|plugins))/))"
JS = re.compile(MINE + r".*\.(js|jsx|mjs|cjs|ts|tsx|vue|svelte|astro)$")
PY, PHP = re.compile(MINE + r".*\.py$"), re.compile(MINE + r".*\.php$")
SH, DOCKER = re.compile(MINE + r".*\.(sh|bash)$"), re.compile(r"(^|/)((Docker|Container)file(\.[\w-]+)?|[\w-]+\.[Dd]ockerfile)$")
FLOWS = re.compile(r"^\.github/(workflows/[^/]+\.ya?ml|actions/.*action\.ya?ml)$")
CLOUD = re.compile(r"\.tf$")

checks.TOOLS.update({
    "address": {"label": "Address check", "area": "security", "on": True, "live": True, "own": True, "does": "Certificate, domain expiry and protection against forged email", "sends": "The domain name goes to Google DNS and rdap.org"},
    "rank": {"label": "Search position", "area": "seo", "on": True, "live": True, "own": True, "does": "Where the live site stands for the searches you choose, and who is shown above it", "sends": "Those searches go to the connected search service"},
    "html": {"label": "Nu Html Checker", "area": "accessibility", "on": True, "docker": True, "page": True, "does": "Mistakes in the structure of the pages", "sends": "", "for": "web pages", "repo": "validator/validator", "licence": "MIT", "version": "26.12.17", "tag": "ghcr.io/validator/validator", "digest": "sha256:337fe2ca0a192bc888ab8c06da6780c70b8cc0fa759d8c41e8601b7de67e3cdb", "size": 137},
    "biome": {"label": "Biome", "area": "bugs", "on": True, "docker": True, "does": "Mistakes in JavaScript, TypeScript, Vue and Svelte code", "sends": "", "for": "JavaScript", "repo": "biomejs/biome", "licence": "MIT or Apache 2.0", "version": "2.6.10", "tag": "ghcr.io/biomejs/biome:{v}", "digest": "sha256:c80979f52821ead44985db66b9d5ccdabf6336e6cff29193aad1d72f63fb1872", "size": 78},
    "ruff": {"label": "Ruff", "area": "bugs", "on": True, "docker": True, "does": "Mistakes and risky calls in Python code", "sends": "", "for": "Python", "repo": "astral-sh/ruff", "licence": "MIT", "version": "0.17.8", "tag": "ghcr.io/astral-sh/ruff:{v}", "digest": "sha256:49a800f3cfca89f992186078528dc5b8d331c25256b215b598dabcaa982f98fb", "size": 11},
    "phpstan": {"label": "PHPStan", "area": "bugs", "on": True, "docker": True, "does": "Mistakes in PHP code", "sends": "", "for": "PHP", "repo": "phpstan/phpstan", "licence": "MIT", "version": "2.4.1", "tag": "ghcr.io/phpstan/phpstan:{v}", "digest": "sha256:2638ca54e6b9e2b78366cc9dedf6dd9d44c9e1a6135b3f2b11de2c2903d1083a", "size": 66},
    "shellcheck": {"label": "ShellCheck", "area": "bugs", "on": True, "docker": True, "does": "Mistakes in shell scripts", "sends": "", "for": "shell scripts", "repo": "koalaman/shellcheck", "licence": "GPL 3.0", "version": "0.12.0", "tag": "koalaman/shellcheck:v{v}", "digest": "sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149", "size": 2},
    "hadolint": {"label": "Hadolint", "area": "security", "on": True, "docker": True, "does": "Weak spots in Dockerfiles", "sends": "", "for": "a Dockerfile", "repo": "hadolint/hadolint", "licence": "GPL 3.0", "version": "2.17.0", "tag": "hadolint/hadolint:v{v}", "digest": "sha256:fcfb13bca1f605f3eb57d6afe57feb3451d1d4cbdfee1d3bdeeb3e7275b0f569", "size": 11},
    "zizmor": {"label": "zizmor", "area": "security", "on": True, "docker": True, "does": "GitHub Actions that strangers could misuse", "sends": "", "for": "GitHub Actions", "repo": "zizmorcore/zizmor", "licence": "MIT", "version": "1.33.1", "tag": "ghcr.io/zizmorcore/zizmor:{v}", "digest": "sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516", "size": 19},
    "checkov": {"label": "Checkov", "area": "security", "on": True, "docker": True, "does": "Unsafe settings in Terraform and Kubernetes files", "sends": "", "for": "Terraform or Kubernetes", "repo": "bridgecrewio/checkov", "licence": "Apache 2.0", "version": "3.4.15", "tag": "bridgecrew/checkov:{v}", "digest": "sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc", "size": 200},
})


def _cloud(files: dict[str, bytes]) -> list[str]:
    return [r for r, d in files.items() if CLOUD.search(r) or (r.endswith((".yml", ".yaml")) and not FLOWS.search(r) and re.search(rb"(?m)^apiVersion:", d[:20_000]) and re.search(rb"(?m)^kind:", d[:20_000]))]


def _by(rx: re.Pattern) -> Callable[[dict[str, bytes]], list[str]]:
    return lambda files: [r for r, d in files.items() if rx.search(r) and len(d) < 700_000]


FITS: dict[str, Callable[[dict[str, bytes]], list[str]]] = {"biome": _by(JS), "ruff": _by(PY), "phpstan": _by(PHP), "shellcheck": _by(SH), "hadolint": _by(DOCKER), "zizmor": _by(FLOWS), "checkov": _cloud}
AREAS_OF = {"osv": ("security",), "gitleaks": ("security",), "betterleaks": ("security",), "code": ("security",), "headers": ("security",), "observatory": ("security",), "address": ("security",), "hadolint": ("security",), "zizmor": ("security",), "checkov": ("security",),
            "crawl": ("seo", "crawlers", "speed", "accessibility", "bugs", "design"), "pages": ("seo", "speed", "accessibility", "bugs", "design"), "psi": ("speed",), "rank": ("seo",), "html": ("accessibility", "design"),
            "biome": ("bugs",), "ruff": ("bugs", "security"), "phpstan": ("bugs",), "shellcheck": ("bugs",)}


def fits(tool: str, files: dict[str, bytes]) -> bool:
    return tool not in FITS or bool(FITS[tool](files))


def tools_for(areas: Any) -> list[str]:
    """The tools that look at these areas, in the order they run."""
    return [t for t in checks.TOOLS if set(AREAS_OF[t]) & set(areas)]


def _run(ctx: Job, tool: str, argv: list[str], more: dict[str, bytes] | None = None, entry: str | None = None, memory: str = "768m", names: bool = False) -> Any:
    have = FITS[tool](ctx.files) if tool in FITS else []
    files = {"code/" + r: ctx.files[r] for r in have[:4000]}
    code, text, _ = checks.boxed(ctx.instance, ctx.image(tool), argv + (["/code/" + r for r in have[:300]] if names else []), checks.pack({**files, **(more or {})}), entry=entry, memory=memory, timeout=300, cancel=ctx.cancel)
    at = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    try:
        return json.JSONDecoder().raw_decode(text[at:])[0] if at >= 0 else None
    except ValueError:
        raise CheckError("It did not finish. " + text.strip()[-200:])


def _group(tool: str, rows: list[tuple[str, str, str, str, str, str, int | None]]) -> list[dict]:
    """One finding per kind of mistake, with every place. rows: rule, area, severity, title, detail, file, line"""
    out: dict[str, dict] = {}
    for rule, area, sev, title, detail, file, line in rows:
        f = out.get(rule)
        if not f:
            f = out[rule] = finding(tool, area, sev, title, detail, "", file, line, ids=[rule])
        f["where"].append(f"{file}{':' + str(line) if line else ''}")
    for f in out.values():
        n = len(f["where"])
        f["where"] = [] if n == 1 else [*f["where"][:12], *([f"and {n - 12} more"] if n > 12 else [])]
    rank = {s: i for i, s in enumerate(checks.SEVERITIES)}
    return sorted(out.values(), key=lambda f: rank[f["severity"]])[:40]


def _bugs(ctx: Job, found: list[dict]) -> list[dict]:
    n = {s: sum(1 for f in found if f["area"] == "bugs" and f["severity"] == s) for s in checks.SEVERITIES}
    ctx.scores.setdefault("bugs", []).append((max(20, 100 - 15 * n["high"] - 6 * n["medium"] - min(15, 2 * n["low"])), 1))
    return found


SAY = {  # what the tools call these is written for programmers
    "noUndeclaredVariables": "Code uses a name that does not exist", "noUnreachable": "Code that is never reached", "useValidTypeof": "A type check that can never be true", "noConstAssign": "A fixed value is changed, which stops the script", "noConstantCondition": "A condition that is always the same",
    "noAssignInExpressions": "A value is set where a comparison may be meant", "noSelfAssign": "A value is set to itself", "noDuplicateObjectKeys": "The same entry twice in one object", "noDuplicateCase": "The same case twice in one choice", "noFallthroughSwitchClause": "One case runs on into the next",
    "noInvalidUseBeforeDeclaration": "A value is used before it exists", "useHookAtTopLevel": "React hooks called in the wrong place", "useExhaustiveDependencies": "A React effect misses changes it depends on", "noUnsafeOptionalChaining": "Code that stops when a value is missing", "useIsNan": "A check for \u201cnot a number\u201d that never works",
    "F821": "Code uses a name that does not exist", "F811": "The same name is defined twice", "B006": "A default value that is shared between calls", "B023": "A function in a loop uses the wrong value", "F632": "Text is compared the wrong way", "S602": "A system command is built in an unsafe way", "S605": "A system command is built in an unsafe way", "S608": "A database query is put together from text", "S501": "Certificates are not checked", "S113": "A request to another server can wait for ever",
}
NOISY = {"noUnusedVariables", "noUnusedImports", "noUnusedFunctionParameters", "noExplicitAny", "noDoubleEquals", "noArrayIndexKey", "noConsole", "noImplicitAnyLet", "noEmptyBlockStatements", "noEmptyBlock", "useIterableCallbackReturn", "noPrototypeBuiltins", "noShadowRestrictedNames", "noControlCharactersInRegex", "noUnknownAtRules"}
LINT = {"linter": {"enabled": True, "rules": {"recommended": False, "correctness": {"recommended": True, "noUndeclaredVariables": "off"}, "suspicious": {"recommended": True}}}, "formatter": {"enabled": False}, "vcs": {"enabled": False}}


def run_biome(ctx: Job) -> list[dict]:
    d = _run(ctx, "biome", ["lint", "--reporter=json", "--max-diagnostics=600", "--diagnostic-level=error", "--config-path=/tool", "/code"], {"tool/biome.json": json.dumps(LINT).encode()}, memory="1024m") or {}
    rows = []
    for x in d.get("diagnostics") or []:
        kind, rule = (str(x.get("category")).split("/") + ["", ""])[1:3]
        at = x.get("location") or {}
        if x.get("severity") != "error" or not str(x.get("category")).startswith("lint/") or rule in NOISY:
            continue
        rows.append((rule, "bugs", "medium" if kind == "correctness" else "low", SAY.get(rule) or str(x.get("message"))[:140], str(x.get("message")), str(at.get("path") or "").removeprefix("/code/"), (at.get("start") or {}).get("line")))
    return _bugs(ctx, _group("biome", rows))


def run_ruff(ctx: Job) -> list[dict]:
    d = _run(ctx, "ruff", ["check", "--isolated", "--no-cache", "--output-format", "json", "--select", "E9,F63,F7,F82,F811,B,S", "--ignore", "B007,B008,B009,B010,B011,B904,B905,S101,S105,S106,S107,S110,S112,S311,S603,S607,S404", "--exit-zero", "/code"]) or []
    rows = []
    for x in d:
        rule = str(x.get("code") or "error")
        sec = rule.startswith("S") and rule[1:].isdigit()
        rows.append((rule, "security" if sec else "bugs", "high" if rule in ("F821", "S602", "S605") or rule.startswith("E9") else "medium" if sec or rule.startswith("F") else "low", SAY.get(rule) or str(x.get("message"))[:140], str(x.get("message")), str(x.get("filename")).removeprefix("/code/"), (x.get("location") or {}).get("row")))
    return _bugs(ctx, _group("ruff", rows))


def run_phpstan(ctx: Job) -> list[dict]:
    conf = "parameters:\n  level: 0\n  paths: [/code]\n  tmpDir: /tmp/ps\n"
    d = _run(ctx, "phpstan", ["analyse", "-c", "/tool/ps.neon", "--error-format=json", "--no-progress", "--memory-limit=900M"], {"tool/ps.neon": conf.encode()}, memory="1200m") or {}
    # the project's own packages are not in the copy, so what comes from them cannot be judged
    skip = re.compile(r"^(class|interface|trait|function|constant|enum|attribute)\.notFound|^(include|require)" + (r"|\.(notFound|nonObject)$|^(staticMethod|method|property)\." if "composer.json" in ctx.files else ""))
    rows = []
    for file, v in (d.get("files") or {}).items() if isinstance(d.get("files"), dict) else []:
        for m in v.get("messages") or []:
            rule = str(m.get("identifier") or "")
            if rule and not skip.search(rule):
                rows.append((rule, "bugs", "medium", str(m.get("message"))[:140], str(m.get("message")), file.removeprefix("/code/"), m.get("line")))
    return _bugs(ctx, _group("phpstan", rows))


def run_shellcheck(ctx: Job) -> list[dict]:
    d = _run(ctx, "shellcheck", ["-f", "json", "-S", "warning"], names=True) or []
    return _bugs(ctx, _group("shellcheck", [(f"SC{x.get('code')}", "bugs", "medium" if x.get("level") == "error" or x.get("code") == 2115 else "low", str(x.get("message"))[:140], str(x.get("message")), str(x.get("file")).removeprefix("/code/"), x.get("line")) for x in d]))


def run_hadolint(ctx: Job) -> list[dict]:
    d = _run(ctx, "hadolint", ["--no-fail", "-f", "json"], entry="/bin/hadolint", names=True) or []
    pins = {"DL3008", "DL3013", "DL3016", "DL3018", "DL3033", "DL3028", "DL3059"}
    say = {"DL3007": "The base image can change by itself", "DL3006": "The base image can change by itself", "DL3002": "The container runs with full rights", "DL3004": "sudo inside the container"}
    return _group("hadolint", [(x["code"], "security", "medium" if x["code"] in ("DL3002", "DL3004") else "low", say.get(x["code"]) or str(x.get("message"))[:140], str(x.get("message")), str(x.get("file")).removeprefix("/code/"), x.get("line")) for x in d if x.get("level") in ("error", "warning") and x.get("code") not in pins])


def run_zizmor(ctx: Job) -> list[dict]:
    rows = []
    for x in _run(ctx, "zizmor", ["--offline", "--format", "json", "--no-exit-codes", "/code/.github"]) or []:
        how, at = x.get("determinations") or {}, next((l for l in x.get("locations") or [] if (l.get("symbolic") or {}).get("kind") == "Primary"), (x.get("locations") or [{}])[0])
        sev = {"High": "high", "Medium": "medium", "Low": "low"}.get(str(how.get("severity")))
        if not sev or how.get("confidence") == "Low":
            continue
        file = str((((at.get("symbolic") or {}).get("key") or {}).get("Local") or {}).get("verbatim_path") or "").removeprefix("/code/")
        row = (((at.get("concrete") or {}).get("location") or {}).get("start_point") or {}).get("row")
        rows.append((str(x.get("ident")), "security", sev, "GitHub Actions: " + str(x.get("desc"))[:120], str((at.get("symbolic") or {}).get("annotation") or x.get("desc")), file, row + 1 if isinstance(row, int) else None))
    return _group("zizmor", rows)


def run_checkov(ctx: Job) -> list[dict]:
    d = _run(ctx, "checkov", ["-d", "/code", "-o", "json", "--compact", "--quiet", "--framework", "terraform", "kubernetes", "--skip-download"], entry="checkov", memory="1200m") or {}
    rows = []
    for part in d if isinstance(d, list) else [d]:
        for x in (part.get("results") or {}).get("failed_checks") or []:
            serious = re.search(r"privileg|public|0\.0\.0\.0|encrypt|secret|root|wildcard|\*|ingress", str(x.get("check_name")), re.I)
            rows.append((str(x.get("check_id")), "security", "medium" if serious else "low", str(x.get("check_name"))[:140], f"{x.get('resource')}: {x.get('check_name')}", str(x.get("file_path") or "").lstrip("/"), (x.get("file_line_range") or [None])[0]))
    found = _group("checkov", rows)
    top, rest = [f for f in found if f["severity"] != "low"][:12], [f for f in found if f["severity"] == "low"]
    if rest:  # one entry, not a page of them
        f = finding("checkov", "security", "low", "Server settings that could be stricter", "; ".join(x["title"] for x in rest[:20]), "", rest[0]["file"], rest[0].get("line"), ids=["checkov-low"])
        top.append(f)
    return top


def run_html(ctx: Job) -> list[dict]:
    """The pages as the server sends them, so it works for every kind of project."""
    pages = dict(list((ctx.extra.get("html") or {}).items())[:12])
    if not pages:
        raise CheckError("The project has no pages that could be read.")
    names = {f"p{i}.html": p for i, p in enumerate(pages)}
    _, text, _ = checks.boxed(ctx.instance, ctx.image("html"), ["-cp", "/vnu.jar", "nu.validator.client.SimpleCommandLineValidator", "--format", "json", "--exit-zero-always", "--stdout", *("/tool/" + n for n in names)], checks.pack({"tool/" + n: pages[p] for n, p in names.items()}), entry="java", timeout=180, cancel=ctx.cancel)
    try:
        d = json.loads(text[text.index("{"):])
    except ValueError:
        raise CheckError("It did not finish. " + text.strip()[-200:])
    seen: dict[str, dict] = {}
    for m in d.get("messages") or []:
        t = str(m.get("message") or "")
        if m.get("type") != "error" or re.search(r"must have an .alt|instance of child element .title|CSS:|trailing slash|Attribute .(v-|:|@|x-|ng-|data-)", t):
            continue  # found by other tools already, or not a mistake for visitors
        f = seen.setdefault(re.sub(r"“[^”]*”", "…", t)[:90], finding("html", "accessibility", "low", "Page structure: " + t[:130], t, "Correct the markup. Browsers guess what was meant, and screen readers can guess differently.", ids=[re.sub(r"“[^”]*”", "…", t)[:60]]))
        at = names.get(str(m.get("url")).split("/")[-1], "")
        if at not in f["where"]:
            f["where"].append(at)
    return list(seen.values())[:15]


checks.RUN.update({"address": online.run_address, "rank": online.run_rank, "html": run_html, "biome": run_biome, "ruff": run_ruff, "phpstan": run_phpstan, "shellcheck": run_shellcheck, "hadolint": run_hadolint, "zizmor": run_zizmor, "checkov": run_checkov})
checks.STEPS.update({"address": "Looking at the certificate and the domain", "rank": "Searching the web for the site", "html": "Checking how the pages are built", "biome": "Looking for mistakes in the JavaScript", "ruff": "Looking for mistakes in the Python code", "phpstan": "Looking for mistakes in the PHP code",
                     "shellcheck": "Looking for mistakes in the scripts", "hadolint": "Checking the Dockerfile", "zizmor": "Checking the GitHub Actions", "checkov": "Checking the server settings"})
