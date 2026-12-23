"""Works out, from the files alone, what a project is and what it needs to run: language and version, system packages, databases,
settings, and the commands that install and start it. Nothing is run here."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

PORT = 3000
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".cache"}
KINDS: dict[str, dict[str, Any]] = {
    "node": {"label": "JavaScript (Node)", "image": "node:{v}-slim", "version": "22"},
    "bun": {"label": "JavaScript (Bun)", "image": "oven/bun:{v}-slim", "version": "1"},
    "python": {"label": "Python", "image": "python:{v}-slim", "version": "3.12"},
    "php": {"label": "PHP", "image": "php:{v}-cli", "version": "8.3"},
    "ruby": {"label": "Ruby", "image": "ruby:{v}-slim", "version": "3.3"},
    "go": {"label": "Go", "image": "golang:{v}", "version": "1"},
    "java": {"label": "Java", "image": "maven:3-eclipse-temurin-{v}", "version": "21"},
    "rust": {"label": "Rust", "image": "rust:{v}-slim", "version": "1"},
    "dotnet": {"label": ".NET", "image": "mcr.microsoft.com/dotnet/sdk:{v}", "version": "9.0"},
    "static": {"label": "Plain HTML", "image": "python:3.12-alpine", "version": ""},
}
SERVICES: dict[str, dict[str, Any]] = {
    "postgres": {"label": "PostgreSQL", "image": "postgres:17-alpine", "port": 5432, "data": "/var/lib/postgresql/data"},
    "mysql": {"label": "MySQL (MariaDB)", "image": "mariadb:11.8", "port": 3306, "data": "/var/lib/mysql"},
    "mongo": {"label": "MongoDB", "image": "mongo:8", "port": 27017, "data": "/data/db"},
    "redis": {"label": "Redis", "image": "redis:7-alpine", "port": 6379, "data": "/data"},
}
PACKAGE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,80}")
VERSION = re.compile(r"\d{1,2}(\.\d{1,2}){0,2}")
SAFE = re.compile(r"[A-Za-z0-9_.@!#%^*+=:-]{0,80}")
BUILD = ["build-essential", "pkg-config"]
NODE_NATIVE = {"bcrypt", "better-sqlite3", "sqlite3", "canvas", "node-sass", "argon2", "bufferutil", "node-pty", "re2", "couchbase"}


def text(p: Path, limit: int = 300_000) -> str:
    try:
        with p.open("rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _files(root: Path, deep: int = 6, most: int = 6000):
    n = 0
    for base, dirs, files in os.walk(root):
        depth = len(Path(base).relative_to(root).parts)
        dirs[:] = [] if depth >= deep else sorted(d for d in dirs if d not in SKIP and d not in ("vendor", "dist", "build", "target") and not (Path(base) / d).is_symlink())
        for f in sorted(files):
            p = Path(base) / f
            if p.is_symlink():
                continue
            n += 1
            if n > most:
                return
            yield p


# ---------------------------------------------------------------- the language and how it starts
def _manager(d: Path) -> tuple[str, str, str]:
    """What runs it, how its packages are installed, and how one of its scripts is started."""
    if (d / "bun.lockb").is_file() or (d / "bun.lock").is_file():
        return "bun", "bun install", "bun run"
    if (d / "pnpm-lock.yaml").is_file():
        return "node", "npx -y pnpm@9 install", "npx -y pnpm@9 run"
    if (d / "yarn.lock").is_file():
        return "node", "yarn install", "yarn"
    return "node", ("npm ci || npm install" if (d / "package-lock.json").is_file() else "npm install") + " || npm install --legacy-peer-deps", "npm run"


def _node(d: Path) -> dict | None:
    try:
        pkg = json.loads(text(d / "package.json"))
        scripts = pkg.get("scripts") or {}
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
        engines = str((pkg.get("engines") or {}).get("node") or "")
    except (ValueError, AttributeError):
        return None
    name = next((n for n in ("dev", "start", "serve", "develop") if isinstance(scripts.get(n), str)), None)
    main = next((f for f in (pkg.get("main"), "server.js", "index.js", "app.js", "src/index.js") if isinstance(f, str) and re.fullmatch(r"[\w./-]+", f) and (d / f).is_file()), None)
    if not name and not (main and re.search(r"\.listen\(", text(d / main))):
        return None
    line, hot, extra = scripts.get(name or "", ""), False, ""
    if re.search(r"\bnext\b", line):
        hot, extra = True, f"-H 0.0.0.0 -p {PORT}"
    elif re.search(r"\b(vite|astro|nuxt|nuxi|ng serve|webpack(-dev-server| serve)|vue-cli-service)\b", line) and not re.search(r"concurrently|npm-run-all|&&|&", line):
        hot, extra = True, f"--host 0.0.0.0 --port {PORT}"
    elif "react-scripts" in line:
        hot = True
    kind, inst, start = _manager(d)
    run = f"{start} {name}" + (f"{' --' if start == 'npm run' else ''} {extra}" if extra else "") if name else f"{'bun' if kind == 'bun' else 'node'} {main}"
    prep = ""
    if (d / "prisma" / "schema.prisma").is_file():
        prep = "npx prisma generate && (npx prisma migrate deploy || npx prisma db push --accept-data-loss); " if list((d / "prisma").glob("migrations/*/")) else "npx prisma generate && npx prisma db push --accept-data-loss; "
    want = re.search(r"\d{2}", text(d / ".nvmrc") or text(d / ".node-version") or engines)
    v = want[0] if want and 16 <= int(want[0]) <= 24 else "22"
    pk = ["python3", *BUILD] if NODE_NATIVE & set(deps) else []
    if "prisma" in deps or "@prisma/client" in deps:
        pk.append("openssl")
    return {"kind": kind, "version": v if kind == "node" else "1", "command": f"({inst}) && {prep}{run}".strip(), "hot": hot, "packages": pk}


def _python(d: Path) -> dict | None:
    req = (text(d / "requirements.txt") + text(d / "pyproject.toml") + text(d / "Pipfile")).lower()
    inst = "python -m venv /tmp/venv && . /tmp/venv/bin/activate && "
    if (d / "requirements.txt").is_file():
        inst += "pip install -r requirements.txt && "
    elif (d / "uv.lock").is_file():
        inst += "pip install uv && uv sync --active && "
    elif (d / "poetry.lock").is_file():
        inst += "pip install poetry && poetry install --no-root && "
    elif (d / "Pipfile").is_file():
        inst += "pip install pipenv && PIPENV_VERBOSITY=-1 pipenv install --skip-lock && "
    elif (d / "pyproject.toml").is_file():
        inst += "pip install . && "
    want = re.search(r"3\.(\d+)", text(d / ".python-version") or text(d / "runtime.txt") or (re.search(r"(?:requires-python|python)\s*=\s*[\"'][^\"']*", text(d / "pyproject.toml")) or [""])[0])
    v = f"3.{max(9, min(13, int(want[1])))}" if want else "3.12"
    if want and ">" in (re.search(r"requires-python\s*=.*", text(d / "pyproject.toml")) or [""])[0] and int(want[1]) < 12:
        v = "3.12"
    pk = []
    if re.search(r"mysqlclient", req):
        pk += [*BUILD, "default-libmysqlclient-dev"]
    if re.search(r"psycopg2(?!-binary)|psycopg\[c\]", req):
        pk += [*BUILD, "libpq-dev"]
    if re.search(r"opencv-python(?!-headless)", req):
        pk += ["libgl1", "libglib2.0-0"]
    out = {"kind": "python", "version": v, "hot": False, "packages": list(dict.fromkeys(pk))}
    if (d / "manage.py").is_file():
        extra = "" if "django" in req else "pip install django && "
        return {**out, "command": inst + extra + f"python manage.py migrate --noinput; python manage.py runserver 0.0.0.0:{PORT}"}
    for f in ("app.py", "main.py", "wsgi.py", "server.py", "run.py", "api.py", "app/main.py", "src/main.py", "app/app.py", "app/__init__.py", "src/app.py", "backend/main.py", "streamlit_app.py"):
        t = text(d / f)
        mod = f[:-3].replace("/", ".").removesuffix(".__init__")
        m = re.search(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:\w+\.)?(FastAPI|Flask)\(", t, re.M)
        if m and m[2] == "FastAPI":
            return {**out, "command": inst + f"pip install uvicorn && uvicorn {mod}:{m[1]} --host 0.0.0.0 --port {PORT} --reload"}
        if m or (re.search(r"def create_app\(", t) and "flask" in t.lower()):
            return {**out, "command": inst + ("" if "flask" in req else "pip install flask && ") + f"flask --app {mod} run --host 0.0.0.0 --port {PORT} --debug"}
        if re.search(r"^import streamlit", t, re.M):
            return {**out, "hot": True, "command": inst + ("" if "streamlit" in req else "pip install streamlit && ") + f"streamlit run {f} --server.address 0.0.0.0 --server.port {PORT} --server.headless true"}
        if re.search(r"^import gradio", t, re.M):
            return {**out, "command": inst + f"GRADIO_SERVER_NAME=0.0.0.0 GRADIO_SERVER_PORT={PORT} python {f}"}
    web = re.search(r"^web:\s*(.+)$", text(d / "Procfile"), re.M)
    if web and (req or (d / "setup.py").is_file()):
        return {**out, "command": inst + web[1].strip()}
    return None


def _php(d: Path) -> dict | None:
    comp = text(d / "composer.json")
    web = next((w for w in ("public", ".", "web", "htdocs", "public_html", "www") if (d / w / "index.php").is_file()), None)
    if not web and not (d / "artisan").is_file():
        return None
    want = re.search(r'"php"\s*:\s*"[^"\d]*(\d)(?:\.(\d))?', comp)
    v = "7.4" if want and want[1] == "7" and not re.search(r'"php"\s*:\s*"[^"]*8', comp) else "8.3"
    ext = ["zip", "intl", "bcmath", "gd", "exif"] if comp else []
    ext += [e for e in re.findall(r'"ext-([a-z0-9_]+)"', comp) if e not in ("json", "mbstring", "openssl", "ctype", "tokenizer", "xml", "curl", "fileinfo", "dom", "libxml", "pdo", "simplexml", "filter", "hash", "session", "iconv", "phar", "xmlwriter", "xmlreader")]
    inst = "composer install --no-interaction && " if comp else ""
    out = {"kind": "php", "version": v, "hot": False, "packages": [], "extensions": list(dict.fromkeys(ext))}
    if (d / "artisan").is_file():
        env = "[ -f .env ] || cp .env.example .env; " if (d / ".env.example").is_file() else ""
        vite = "vite" in text(d / "package.json")
        if vite:
            out["packages"] = ["nodejs", "npm"]
        return {**out, "command": env + inst + "mkdir -p database && touch database/database.sqlite; " + ("(npm install && npm run build); " if vite else "") + f"php artisan migrate --force --seed || php artisan migrate --force; php artisan serve --host 0.0.0.0 --port {PORT}"}
    router = f" {web}/router.php" if (d / web / "router.php").is_file() else ""
    return {**out, "command": inst + f"php -S 0.0.0.0:{PORT} -t {web}{router}"}


def _others(d: Path) -> dict | None:
    base = {"hot": False, "packages": []}
    if (d / "Gemfile").is_file():
        g = text(d / "Gemfile")
        want = re.search(r"3\.\d", text(d / ".ruby-version") or (re.search(r"^ruby .*", g, re.M) or [""])[0])
        out = {**base, "kind": "ruby", "version": want[0] if want else "3.3", "packages": [*BUILD, "libyaml-dev", "git", "libpq-dev", "default-libmysqlclient-dev", "libsqlite3-dev"]}
        if re.search(r"""gem ["']rails["']""", g):
            return {**out, "command": f"bundle install && (bundle exec rails db:prepare); bundle exec rails server -b 0.0.0.0 -p {PORT}"}
        if "jekyll" in g:
            return {**out, "command": f"bundle install && bundle exec jekyll serve --host 0.0.0.0 --port {PORT}"}
        if (d / "config.ru").is_file():
            return {**out, "command": f"bundle install && (gem list -i rackup || gem install --user-install rackup); bundle exec rackup -o 0.0.0.0 -p {PORT}"}
    if (d / "go.mod").is_file():
        cmds = [f"./cmd/{p.parent.name}" for p in sorted(d.glob("cmd/*/main.go"))]
        if (d / "main.go").is_file() or cmds:
            return {**base, "kind": "go", "version": "1", "command": f"go mod download && go run {'.' if (d / 'main.go').is_file() else cmds[0]}"}
    if (d / "pom.xml").is_file() and "spring-boot" in text(d / "pom.xml"):
        want = re.search(r"<java\.version>(\d+)", text(d / "pom.xml"))
        return {**base, "kind": "java", "version": want[1] if want and want[1] in ("8", "11", "17", "21") else "21", "command": "mvn -B -q -Dmaven.repo.local=/cache/m2 spring-boot:run"}
    grad = text(d / "build.gradle") + text(d / "build.gradle.kts")
    if "org.springframework.boot" in grad and (d / "gradlew").is_file():
        return {**base, "kind": "java", "version": "17" if re.search(r"(VERSION_|of\(|= ?['\"]?)17", grad) else "21", "command": "sh ./gradlew bootRun --no-daemon"}
    if (d / "Cargo.toml").is_file() and (d / "src" / "main.rs").is_file() and re.search(r"^(axum|actix-web|rocket|warp|tide|poem|hyper)\b", text(d / "Cargo.toml"), re.M):
        return {**base, "kind": "rust", "version": "1", "packages": ["pkg-config", "libssl-dev"], "command": "cargo run"}
    for p in sorted(d.glob("*.csproj")):
        if "Microsoft.NET.Sdk.Web" in text(p):
            want = re.search(r"<TargetFramework>net(\d+\.\d)", text(p))
            return {**base, "kind": "dotnet", "version": want[1] if want else "9.0", "command": f"dotnet run --project {p.name} --no-launch-profile --urls http://0.0.0.0:{PORT}"} if re.fullmatch(r"[\w.-]+", p.name) else None
    return None


def _static(d: Path) -> dict | None:
    for web in (".", "public", "dist", "build", "docs", "www", "htdocs"):
        if (d / web / "index.html").is_file():
            return {"kind": "static", "version": "", "command": f"python -m http.server {PORT} --bind 0.0.0.0 --directory {web}", "hot": False, "packages": []}
    return None


# ---------------------------------------------------------------- databases and settings
SQL_KEY = re.compile(r"^(?:\w+_)?(?:DB|DATABASE|POSTGRES|POSTGRESQL|PG|MYSQL|MARIADB|SQL)_?(HOST(?:NAME)?|SERVER|PORT|USER(?:NAME)?|PASS(?:WORD|WD)?|PWD|NAME|DATABASE|DB)$")
SIGNS = {
    "postgres": r"postgres|psycopg|\"pg\"|asyncpg|pgsql|gem ['\"]pg['\"]|lib/pq|jackc/pgx|Npgsql",
    "mysql": r"mysql|mariadb",
    "mongo": r"mongoose|mongodb|pymongo|motor\b|mongoengine|mongoid",
    "redis": r"\bredis\b|ioredis|bullmq|\"bull\"|celery\[redis|sidekiq",
}


def _example_env(d: Path, root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for folder in dict.fromkeys((root, d)):
        for n in (".env.example", ".env.sample", ".env.dist", ".env.template", "env.example", ".env.local.example"):
            for line in text(folder / n).splitlines():
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
                if m:
                    v = m[2]
                    v = v[1:-1] if len(v) > 1 and v[0] == v[-1] and v[0] in "\"'" else re.split(r"\s+#", v)[0]
                    out[m[1]] = v
    return out


def _needs(d: Path, root: Path, example: dict[str, str]) -> tuple[list[str], dict[str, str], set[str]]:
    """The databases, the login the project already uses for them, and every setting its code asks for."""
    manifests = "\n".join(text(x / n) for x in dict.fromkeys((d, root)) for n in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "composer.json", "Gemfile", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts"))
    compose = "\n".join(text(root / n) for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"))
    strong = "\n".join([text(d / "prisma" / "schema.prisma"), "\n".join(f"{k}={v}" for k, v in example.items() if re.search(r"DB|DATABASE|MONGO|REDIS|SQL|PG", k)), "\n".join(re.findall(r"^\s*image:.*$", compose, re.M)), text(d / "config" / "database.yml")])
    code, names, creds = [], set(), {}
    for p in _files(d):
        if p.suffix in (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".py", ".php", ".rb", ".go", ".java", ".properties", ".yml", ".yaml", ".inc") and p.stat().st_size < 200_000 and p.name not in ("package-lock.json", "pnpm-lock.yaml"):
            t = text(p)
            names |= set(re.findall(r"""(?:process\.env\.|process\.env\[['"]|import\.meta\.env\.|os\.environ(?:\.get\(|\[)\s*['"]|os\.getenv\(\s*['"]|\bgetenv\(\s*['"]|\benv\(\s*['"]|config\(\s*['"]|ENV\[['"]|ENV\.fetch\(['"]|os\.Getenv\(")([A-Z][A-Z0-9_]{2,})""", t))
            if re.search(r"mysqli|mysql:|mysql://|django\.db\.backends|postgres(ql)?://|mongodb(\+srv)?://|jdbc:|DB_(NAME|USER|HOST)", t):
                code.append(t)
    blob = "\n".join(code)
    found: list[str] = []
    for source in (strong, blob, manifests):
        sql = [s for s in ("postgres", "mysql") if re.search(SIGNS[s], source, re.I)]
        if "sqlite" in strong.lower() and not re.search(SIGNS["postgres"] + "|" + SIGNS["mysql"], strong, re.I):
            break
        if source is blob and "backends.sqlite3" in source and not sql:
            break
        if sql:
            found.append(sql[0])
            break
    for s in ("mongo", "redis"):
        if any(re.search(SIGNS[s], x, re.I) for x in (strong, manifests)):
            found.append(s)
    # the login: what the project itself says, so that nothing in it has to change
    def take(user=None, password=None, name=None):
        for k, v in (("user", user), ("password", password), ("name", name)):
            if v is not None and k not in creds and "$" not in v and SAFE.fullmatch(v) and (v or k == "password"):
                creds[k] = v
    for k, v in example.items():
        if re.match(r"(postgres(ql)?|mysql2?|mariadb)(\+\w+)?://", v):
            with contextlib.suppress(ValueError):
                u = urlsplit(v)
                take(unquote(u.username or ""), unquote(u.password or ""), u.path.strip("/"))
    get = lambda pat: next((v for k, v in example.items() if (m := SQL_KEY.match(k)) and re.match(pat, m[1])), None)  # noqa: E731
    take(get(r"USER") or None, get(r"PASS|PWD"), get(r"NAME|DATABASE|DB") or None)
    for k, field in ((r"(?:POSTGRES|MYSQL|MARIADB)_USER", "user"), (r"(?:POSTGRES|MYSQL|MARIADB)_PASSWORD", "password"), (r"(?:POSTGRES_DB|MYSQL_DATABASE|MARIADB_DATABASE)", "name")):
        m = re.search(rf"^\s*-?\s*{k}\s*[:=]\s*[\"']?([^\s\"'#]+)", compose, re.M)
        if m:
            take(**{field: m[1]})
    m = re.search(r"""(?:mysqli_connect|new\s+mysqli)\(\s*['"][^'"]*['"]\s*,\s*['"]([^'"]*)['"]\s*,\s*['"]([^'"]*)['"](?:\s*,\s*['"]([^'"]*)['"])?""", blob)
    if m:
        take(m[1], m[2], m[3])
    grab = lambda pat: (re.search(pat, blob) or [None, None])[1]  # noqa: E731
    take(grab(r"""(?i)(?:define\(\s*['"]\w*DB_?USER(?:NAME)?['"]\s*,\s*|\$\w*(?:db_?user(?:name)?|username|user)\s*=\s*|['"]USER['"]\s*:\s*)['"]([^'"]+)['"]"""),
         grab(r"""(?i)(?:define\(\s*['"]\w*DB_?PASS(?:WORD)?['"]\s*,\s*|\$\w*(?:db_?pass(?:word)?|password|pass)\s*=\s*|['"]PASSWORD['"]\s*:\s*)['"]([^'"]*)['"]"""),
         grab(r"""(?i)(?:define\(\s*['"]\w*DB_?NAME['"]\s*,\s*|\$\w*(?:db_?name|database|dbname)\s*=\s*|['"]NAME['"]\s*:\s*|dbname=)['"]?([A-Za-z0-9_-]+)"""))
    return found, creds, names


def login(plan: dict) -> dict[str, str]:
    c = plan.get("db") or {}
    mysql = "mysql" in (plan.get("services") or [])
    user = c.get("user") or "app"
    return {"user": user, "password": c.get("password", "" if mysql and user == "root" else "app") or ("" if mysql else "app"), "name": c.get("name") or "app"}


def service_url(name: str, c: dict[str, str]) -> str:
    pw = ":" + c["password"] if c["password"] else ""
    return {"postgres": f"postgresql://{c['user']}{pw}@127.0.0.1:5432/{c['name']}", "mysql": f"mysql://{c['user']}{pw}@127.0.0.1:3306/{c['name']}", "mongo": f"mongodb://127.0.0.1:27017/{c['name']}", "redis": "redis://127.0.0.1:6379"}[name]


def settings(plan: dict, seed: str) -> tuple[dict[str, str], list[str]]:
    """Values for the settings the project asks for, and the names nobody but the person can fill in."""
    services, c = plan.get("services") or [], login(plan)
    sql = next((s for s in ("postgres", "mysql") if s in services), None)
    out: dict[str, str] = {}
    missing: list[str] = []
    example = plan.get("example") or {}
    # these reach every project that has the service, whether or not its code was understood
    names = {**{n: "" for n in plan.get("names") or []}, **({"DATABASE_URL": "", "DB_HOST": "", "DB_PORT": "", "DB_USER": "", "DB_USERNAME": "", "DB_PASSWORD": "", "DB_NAME": "", "DB_DATABASE": ""} if sql else {}), **({"MONGO_URI": "", "MONGODB_URI": "", "MONGO_URL": ""} if "mongo" in services else {}), **({"REDIS_URL": "", "REDIS_HOST": ""} if "redis" in services else {}), **example}
    for k, v in names.items():
        made = hashlib.sha256(f"{seed}:{k}".encode()).digest()
        m = SQL_KEY.match(k)
        if k in ("PORT", "HOST", "NODE_ENV", "CI", "HOME", "PATH", "SERVER_PORT"):
            continue
        if sql and (re.match(r"(postgres(ql)?|mysql2?|mariadb)(\+\w+)?://", v) or (not v and re.search(r"DATABASE_URL|DB_URL|(POSTGRES|MYSQL)_UR[LI]|DIRECT_URL", k))):
            url = service_url(sql, c)
            drv = re.match(r"\w+(\+\w+)?://", v)
            if drv and drv[1]:  # keeps the driver the project names, as in postgresql+asyncpg://
                url = v.split("://")[0] + "://" + url.split("://", 1)[1]
            out[k] = url
        elif "mongo" in services and (v.startswith("mongodb") or re.search(r"MONGO.*(UR[LI]|CONN)|MONGODB$", k)):
            out[k] = service_url("mongo", c)
        elif "redis" in services and (v.startswith("redis") or re.search(r"REDIS_UR[LI]", k)):
            out[k] = service_url("redis", c)
        elif "redis" in services and k == "REDIS_HOST":
            out[k] = "127.0.0.1"
        elif sql and m:
            f = m[1]
            out[k] = "127.0.0.1" if f.startswith(("HOST", "SERVER")) else str(SERVICES[sql]["port"]) if f == "PORT" else c["user"] if f.startswith("USER") else c["password"] if f.startswith(("PASS", "PWD")) else c["name"]
        elif k == "APP_KEY":
            out[k] = "base64:" + base64.b64encode(made).decode()
        elif re.search(r"SECRET(_KEY)?(_BASE)?$|_SALT$|^(JWT|SESSION|COOKIE|AUTH|ENCRYPTION|HASH)\w*(KEY|SECRET|SALT)$", k) and not re.search(r"STRIPE|AWS|GOOGLE|GITHUB|FACEBOOK|CLIENT|PAYPAL|RAZORPAY|TWILIO|CLOUD|API", k):
            out[k] = made.hex()
        elif re.search(r"^(NEXTAUTH_URL|APP_URL|BASE_URL|SITE_URL|FRONTEND_URL)$", k) and (not v or "localhost" in v):
            out[k] = v or f"http://localhost:{PORT}"
        elif v and not re.search(r"(?i)^(your|change|xxx|<|todo|replace|example)|your[-_]", v):
            out[k] = v
        elif re.search(r"KEY|SECRET|TOKEN|PASSWORD|DSN|_ID$|_URL$|_URI$", k):
            missing.append(k)
    return out, sorted(missing)[:40]


def dump(root: Path) -> str | None:
    """A database export that comes with the project, to fill the new database with."""
    best: tuple[int, str] | None = None
    for p in _files(root, deep=3):
        if p.suffix.lower() == ".sql" and "migration" not in p.as_posix().lower():
            size = p.stat().st_size
            if size < 200_000_000 and re.search(r"create\s+table", text(p, 2_000_000), re.I) and (not best or size > best[0]):
                best = (size, p.relative_to(root).as_posix())
    return best[1] if best else None


def detect(root: Path) -> dict | None:
    """Everything needed to run the project, or None when the files do not tell."""
    dirs = [root]
    with contextlib.suppress(OSError):
        kids = [p for p in sorted(root.iterdir()) if p.is_dir() and not p.is_symlink() and p.name not in SKIP and re.fullmatch(r"[\w.-]+", p.name) and not p.name.startswith(".")]
        first = ("frontend", "client", "web", "app", "site", "website", "www")
        dirs += sorted((p for p in kids if p.name not in ("tests", "test", "docs", "examples", "vendor")), key=lambda p: (first.index(p.name) if p.name in first else 99, p.name))[:30]
    laravel = (root / "artisan").is_file()
    top = (_php, _node, _python, _others, _static) if laravel else (_node, _php, _python, _others, _static)
    for finders, where in ((top, dirs[:1]), ((_node, _php, _python, _others), dirs[1:])):
        for d in where:
            for find in finders:
                r = find(d)
                if not r:
                    continue
                plan = {"services": [], "db": {}, "extensions": [], "names": [], "example": {}, **r, "dir": "." if d == root else d.name, "port": PORT}
                if r["kind"] != "static":
                    plan["example"] = _example_env(d, root)
                    plan["services"], plan["db"], names = _needs(d, root, plan["example"])
                    plan["names"] = sorted(names)[:200]
                    if r["kind"] == "php":
                        plan["extensions"] = list(dict.fromkeys(plan["extensions"] + (["pdo_mysql", "mysqli"] if "mysql" in plan["services"] else []) + (["pdo_pgsql", "pgsql"] if "postgres" in plan["services"] else []) + (["mongodb"] if "mongo" in plan["services"] else []) + (["redis"] if "redis" in plan["services"] else [])))
                    if {"postgres", "mysql"} & set(plan["services"]):
                        plan["dump"] = dump(root)
                # more than one part (a separate server and page) needs a closer look
                parts = [k.name for k in dirs[1:] if d != k and (_node(k) or _python(k) or _others(k) or (_php(k) if d != root else None))] if d != root or r["kind"] == "static" else []
                plan["parts"] = parts[:5]
                return plan
    return None


# ---------------------------------------------------------------- the finished version, for a web server
PUBLIC_NAME = re.compile(r"^(VITE_|VUE_APP_|REACT_APP_|NEXT_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|GATSBY_)\w+$")  # these end up in the pages, so they are no secrets
SETTINGS_FILE = re.compile(r"^\.env(\.(?!example$|sample$|dist$|template$)[\w.-]+)?$")


def build(root: Path, where: str = ".") -> dict:
    """What has to go to the web server: the project's files as they are, or what its build makes. `why` says it in words."""
    d = root if where == "." else root / where
    asis: dict[str, Any] = {"mode": "files", "install": "", "command": "", "out": "", "scripts": [], "why": ""}
    try:
        pkg = json.loads(text(d / "package.json") or "{}")
        scripts = {k: v for k, v in (pkg.get("scripts") or {}).items() if isinstance(v, str) and re.fullmatch(r"[\w:.-]+", k)}
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    except (ValueError, AttributeError):
        return asis
    php = (d / "composer.json").is_file() or (d / "index.php").is_file() or (d / "artisan").is_file()
    line = scripts.get("build", "")
    names = [k for k in scripts if re.match(r"(build|generate)\b", k) and not re.search(r":(sw|css|types?|lib|watch|dev|storybook|docs|server|ssr)$", k)]
    if not names:
        return asis
    _, inst, start = _manager(d)
    conf = "\n".join(text(p, 60_000) for p in sorted(d.glob("*.config.*"))[:12]) + text(d / ".eleventy.js", 60_000)

    def out_dir(pattern: str, default: str) -> str:
        m = re.search(pattern, conf)
        v = m[1].removeprefix("./").strip("/") if m else ""
        return v if v and re.fullmatch(r"[\w./-]+", v) and ".." not in v else default

    def made(out: str, script: str = "build") -> dict:
        script = script if script in scripts else names[0]
        old = re.match(r"\D*(\d+)", str(deps.get("@vue/cli-service") or deps.get("react-scripts") or deps.get("webpack") or ""))
        legacy = old and int(old[1]) <= 4
        return {"mode": "build", "install": inst, "command": f"{'NODE_OPTIONS=--openssl-legacy-provider ' if legacy else ''}{start} {script}", "out": out, "scripts": [f"{start} {n}" for n in names], "why": ""}

    if php:
        out = "public/build" if "laravel-vite-plugin" in deps else ""
        return {**asis, "scripts": [f"{start} {n}" for n in names], "why": "This project also has a build step. If the server does not run it itself, choose to build before uploading.", "hint": {"mode": "both", "install": inst, "command": f"{start} {names[0]}", "out": out}} if out else asis
    server = "This project runs as a program on the server ({})."
    if "next" in deps:
        return made(out_dir(r"distDir\s*:\s*['\"]([^'\"]+)", "out")) if re.search(r"output\s*:\s*['\"]export['\"]", conf) else {**asis, "why": server.format("Next.js")}
    if "nuxt" in deps or "nuxt3" in deps:
        return made(".output/public" if re.match(r"\D*[3-9]", str(deps.get("nuxt") or "3")) else "dist", "generate") if re.search(r"nuxi? generate", " ".join(scripts.values())) and re.search(r"ssr\s*:\s*false|target\s*:\s*['\"]static", conf) else {**asis, "why": server.format("Nuxt")}
    if "@sveltejs/kit" in deps:
        return made(out_dir(r"pages\s*:\s*['\"]([^'\"]+)", "build")) if "@sveltejs/adapter-static" in deps else {**asis, "why": server.format("SvelteKit")}
    if "astro" in deps:
        return {**asis, "why": server.format("Astro")} if re.search(r"output\s*:\s*['\"]server['\"]", conf) else made(out_dir(r"outDir\s*:\s*['\"]([^'\"]+)", "dist"))
    if "@vue/cli-service" in deps:
        return made(out_dir(r"outputDir\s*:\s*['\"]([^'\"]+)", "dist"))
    if "react-scripts" in deps:
        return made("build")
    if "gatsby" in deps:
        return made("public")
    if "@angular/core" in deps:
        return made("dist")
    if "@11ty/eleventy" in deps:
        return made(out_dir(r"output\s*:\s*['\"]([^'\"]+)", "_site"))
    if re.search(r"\bvite\b", line) and (d / "index.html").is_file() or "html-webpack-plugin" in deps or re.search(r"\bparcel\b", line):
        if re.search(r"\b(node|nodemon|tsx|pm2)\b", scripts.get("start", "")):
            return {**made(out_dir(r"outDir\s*:\s*['\"]([^'\"]+)", "dist")), "mode": "files", "why": server.format("Node")}
        return made(out_dir(r"outDir\s*:\s*['\"]([^'\"]+)", "dist"))
    return {**asis, "scripts": [f"{start} {n}" for n in names], "why": "This project has a build step. If the server does not run it itself, choose to build before uploading."}


def build_settings(root: Path, where: str, command: str) -> tuple[list[str], set[str], set[str]]:
    """The settings files a build reads, the names they set, and the public names the code asks for."""
    d = root if where == "." else root / where
    try:
        scripts = json.loads(text(d / "package.json") or "{}").get("scripts") or {}
    except (ValueError, AttributeError):
        scripts = {}
    lines, todo = command, [command]
    for _ in range(4):  # a script may start another one
        todo = [str(scripts.get(n, "")) for t in todo for n in re.findall(r"(?:npm run|yarn|bun run|pnpm(?:@\d+)? run|run-[sp])\s+([\w:.-]+)", t)]
        lines += "\n" + "\n".join(todo)
    m = re.search(r"--(?:mode|configuration)[ =]([\w-]+)", lines)
    mode = m[1] if m else "production"
    files, has = [], set()
    for folder in dict.fromkeys((root, d)):
        for n in (".env", ".env.local", f".env.{mode}", f".env.{mode}.local"):
            p = folder / n
            if p.is_file() and not p.is_symlink():
                files.append(p.relative_to(root).as_posix())
                has |= set(re.findall(r"^\s*(?:export\s+)?(\w+)\s*=\s*\S", text(p), re.M))
    conf = "\n".join(text(p, 60_000) for p in sorted(d.glob("*.config.*"))[:12])
    has |= set(re.findall(r"process\.env\.(\w+)\s*=[^=]", conf)) | set(re.findall(r"(?:^|\s)([A-Z][A-Z0-9_]+)=\S", lines))
    asks: set[str] = set()
    for p in _files(d):
        if p.suffix in (".js", ".ts", ".mjs", ".tsx", ".jsx", ".vue", ".svelte", ".astro", ".html") and ".config." not in p.name and p.stat().st_size < 400_000:
            # one with a value to fall back on works without being set
            asks |= {n for pair in re.findall(r"(?:process\.env|import\.meta\.env)\.(\w+)\b(?!\s*(?:\|\||\?\?))|%(\w+)%", text(p)) for n in pair if PUBLIC_NAME.fullmatch(n)}
    named = set(_example_env(d, root))
    return files, has, (asks & named if named else asks)


# ---------------------------------------------------------------- the part that runs on a server
SERVERS = (("@nestjs/core", "NestJS"), ("next", "Next.js"), ("nuxt", "Nuxt"), ("nuxt3", "Nuxt"), ("@strapi/strapi", "Strapi"), ("@adonisjs/core", "AdonisJS"), ("@sveltejs/kit", "SvelteKit"), ("fastify", "Fastify"),
           ("koa", "Koa"), ("@hapi/hapi", "hapi"), ("hono", "Hono"), ("express", "Express"), ("@apollo/server", "Apollo"), ("apollo-server", "Apollo"), ("socket.io", "Socket.IO"))
OFTEN_FRONT = ("frontend", "client", "web", "site", "website")


def _pkg(d: Path) -> tuple[dict, dict]:
    try:
        pkg = json.loads(text(d / "package.json") or "{}")
        return ({k: v for k, v in (pkg.get("scripts") or {}).items() if isinstance(v, str)}, {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})})
    except (ValueError, AttributeError):
        return {}, {}


def backend(root: Path, at: str = ".") -> dict | None:
    """What a program on a server needs after its files have changed, or None when there is no such program.
    `{py}` in a command stands for the Python that belongs to it on that server."""
    d = root if at == "." else root / at
    base: dict[str, Any] = {"kind": "", "name": "", "program": True, "install": "", "locks": [], "made": "", "build": [], "db": "", "migrations": "", "note": ""}
    scripts, deps = _pkg(d)
    if (d / "bun.lockb").is_file() or (d / "bun.lock").is_file():
        inst, run, prod = "bun install --frozen-lockfile", "bun run", " --production"
    elif (d / "pnpm-lock.yaml").is_file():
        inst, run, prod = "pnpm install --frozen-lockfile", "pnpm run", " --prod"
    elif (d / "yarn.lock").is_file():
        inst, run, prod = "yarn install --frozen-lockfile", "yarn", " --production"
    else:
        inst, run, prod = "npm ci" if (d / "package-lock.json").is_file() else "npm install", "npm run", " --omit=dev"
    locks = ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"]

    if (d / "artisan").is_file():
        todo = [f"{inst} && {run} build"] if "build" in scripts and not (d / "public" / "build").is_dir() else []
        todo += ["php artisan optimize:clear"] + (["php artisan queue:restart"] if (d / "app" / "Jobs").is_dir() else [])
        return {**base, "kind": "php", "name": "Laravel", "program": False, "install": "" if (d / "vendor").is_dir() else "composer install --no-dev --optimize-autoloader --no-interaction",
                "locks": ["composer.json", "composer.lock"], "made": "vendor", "build": todo, "db": "php artisan migrate --force", "migrations": "database/migrations/"}

    name = next((n for k, n in SERVERS if k in deps), "")
    start = scripts.get("start", "")
    main = any(re.search(r"\.listen\(", text(d / f)) for f in ("server.js", "index.js", "app.js", "src/index.js")) if (d / "package.json").is_file() else False
    if (name or main or re.search(r"\b(node|nodemon|tsx|ts-node|pm2)\b", start)) and build(root, at)["mode"] != "build":
        needs = "build" in scripts and (name in ("NestJS", "Next.js", "Nuxt", "Strapi", "AdonisJS", "SvelteKit") or bool(re.search(r"\b(dist|build|out|lib)/", start)))
        prisma = (d / "prisma" / "schema.prisma").is_file()
        db, where = "", ""
        if prisma:
            db, where = "npx prisma migrate deploy", "prisma/migrations/"
        elif "sequelize-cli" in deps:
            db, where = "npx sequelize-cli db:migrate", "migrations/"
        elif "knex" in deps and any(d.glob("knexfile.*")):
            db, where = "npx knex migrate:latest", "migrations/"
        full = needs or prisma or bool(db)  # their tools are usually listed as development packages
        return {**base, "kind": "node", "name": name or "Node", "install": "" if (d / "node_modules").is_dir() else inst + ("" if full else prod), "locks": locks, "made": "node_modules",
                "build": (["npx prisma generate"] if prisma else []) + ([f"{run} build"] if needs else []), "db": db, "migrations": where}

    py = _python(d)
    if not py and re.search(r"^[\s\"']*(starlette|uvicorn|gunicorn|hypercorn|daphne|waitress|aiohttp|tornado|sanic|bottle|falcon|quart|litestar|flask|fastapi|django|mcp)\b", text(d / "requirements.txt") + "\n" + text(d / "pyproject.toml") + "\n" + text(d / "Pipfile"), re.M | re.I):
        py = {"command": ""}  # how it is started cannot be told, but it is a program that serves something
    if py:
        how = next(((c, f) for f, c in (("requirements.txt", "{py} -m pip install -r requirements.txt"), ("uv.lock", "uv sync --frozen"), ("poetry.lock", "poetry install --no-root"), ("Pipfile.lock", "pipenv install --deploy"), ("pyproject.toml", "{py} -m pip install .")) if (d / f).is_file()), ("", ""))
        out = {**base, "kind": "python", "install": how[0], "locks": [how[1]] if how[1] else [], "made": ""}
        if (d / "manage.py").is_file():
            static = any("STATIC_ROOT" in text(p) for p in _files(d, deep=3) if p.name.startswith(("settings", "base", "prod")) and p.suffix == ".py" or p.parent.name == "settings")
            return {**out, "name": "Django", "build": ["{py} manage.py collectstatic --noinput"] if static else [], "db": "{py} manage.py migrate --noinput", "migrations": "/migrations/"}
        name = "FastAPI" if "uvicorn " in py["command"] else "Flask" if "flask --app" in py["command"] else "Python"
        return {**out, "name": name, **({"db": "{py} -m alembic upgrade head", "migrations": "versions/"} if (d / "alembic.ini").is_file() else {})}

    if (d / "composer.json").is_file() and _php(d):
        return {**base, "kind": "php", "name": "PHP", "program": False, "install": "" if (d / "vendor").is_dir() else "composer install --no-dev --optimize-autoloader --no-interaction", "locks": ["composer.json", "composer.lock"], "made": "vendor"}
    other = _others(d)
    if other and "jekyll" not in other["command"]:
        if other["kind"] == "ruby":
            rails = "rails" in other["command"]
            return {**base, "kind": "ruby", "name": "Rails" if rails else "Ruby", "install": "bundle install", "locks": ["Gemfile", "Gemfile.lock"], "build": ["RAILS_ENV=production bundle exec rails assets:precompile"] if rails and (d / "app" / "assets").is_dir() else [],
                    "db": "RAILS_ENV=production bundle exec rails db:migrate" if rails else "", "migrations": "db/migrate/"}
        label = KINDS[other["kind"]]["label"]
        return {**base, "kind": other["kind"], "name": label, "note": f"A {label} program has to be compiled after its code changes. How this one is compiled on your server cannot be seen from the files, so enter the command."}
    return None


def sides(root: Path) -> dict | None:
    """A website and a separate program in one project: the folder of each. None when there is only one of them."""
    dirs = ["."]
    with contextlib.suppress(OSError):
        dirs += [p.name for p in sorted(root.iterdir()) if p.is_dir() and not p.is_symlink() and p.name not in SKIP and re.fullmatch(r"[\w-][\w.-]*", p.name) and p.name not in ("tests", "test", "docs", "examples", "vendor")][:40]
    front, back = [], []
    for at in dirs:
        d = root / at
        b = backend(root, at)
        # plain PHP beside a page is one website, not two parts
        if b and (b["kind"] != "php" or (d / "composer.json").is_file() and at != "." or (d / "artisan").is_file()) and b["name"] not in ("Next.js", "Nuxt", "SvelteKit"):
            back.append(at)
        elif b and b["name"] in ("Next.js", "Nuxt", "SvelteKit") or build(root, at)["mode"] == "build" or (d / "index.html").is_file() and (at == "." or at in OFTEN_FRONT):
            front.append(at)
    if not front or not back:
        return None
    first = lambda l, names: min(l, key=lambda a: (names.index(a) if a in names else 9, l.index(a)))  # noqa: E731
    return {"front": first(front, OFTEN_FRONT), "back": first(back, ("backend", "server", "api"))}


PAGE = re.compile(r"\.(html?|vue|svelte|astro|jsx|tsx|ejs|pug|hbs|handlebars|twig|erb|haml|cshtml|jinja2?|njk|liquid|mustache)$|\.blade\.php$", re.I)
NO_PAGE = re.compile(r"(^|/)(swagger[\w-]*|redoc|openapi|coverage|htmlcov|tests?|__tests__|spec|fixtures|examples?|e?mails?|mailers?|email-templates|reports?)/|(^|/)(swagger|redoc|openapi|e?mail)[\w.-]*\.\w+$", re.I)
INLINE = re.compile(r"<!doctype html|<html[\s>]", re.I)


def what(root: Path) -> str:
    """What the project is for the person who uses it: a website ("site"), an API that only other programs talk to ("api"), both, or neither ("code")."""
    if sides(root):
        return "both"
    at = ["."]
    with contextlib.suppress(OSError):
        at += [p.name for p in sorted(root.iterdir()) if p.is_dir() and not p.is_symlink() and p.name not in SKIP and p.name not in ("tests", "test", "docs", "examples", "vendor", "dist", "build")]
    server = any(backend(root, a) for a in at)
    php = False
    for f in _files(root):
        rel = f.relative_to(root).as_posix()
        if NO_PAGE.search(rel) or server and rel.startswith("docs/"):
            continue
        if PAGE.search(rel):
            return "site"
        if f.suffix == ".php":
            php = True
        if f.suffix in (".php", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".go") and f.stat().st_size < 400_000 and INLINE.search(text(f)):
            return "site"
    if not server and any((root / a / b / "index.html").is_file() for a in at for b in ("dist", "build", "out")):
        return "site"  # only what a build has made is kept
    return "api" if server or php else "code"
