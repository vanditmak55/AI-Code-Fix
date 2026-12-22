# Security
Start from `get_health` (area security): the tools have already looked for known holes in packages, secrets, risky code and missing protection. Your work is what tools cannot do.

1. Check each critical and high finding in the code. Is the input really controlled by a visitor? Is it already checked elsewhere? Drop false alarms, and say why in one line.
2. Look for what no tool finds. For every action that reads or changes data: who may do it, and where is that checked? Typical gaps: a page checks the login but its API does not; an id in the address opens someone else's record; the price or role comes from the browser; admin pages are only hidden; password reset can be guessed; no limit on login attempts; uploads can be run; errors show details.
3. Fix the cause where data enters or is used, once, in the shared place, not at ten call sites. Use what the framework offers: prepared statements, template escaping, its own login checks.
4. Packages: take the smallest update that closes the hole. The finding names that version: use it, not one from memory. Change the manifest, and say that the lock file is renewed by installing. For a new major version, look at how the package is used first and tell the person what may break.
5. Secrets in the code: move them to an environment value, and tell the person to replace the key at its service, because the old one is known to everyone who has the code. Never repeat a secret in chat, a fix or the report.
6. When you are not sure that what you know is current, look it up: the advisory of the hole (its id is in the finding), or the framework's own security guide. Search with public words only.
7. In the words for the person say what a stranger could do ("read other customers' orders"), not the name of the weakness.
8. Content-Security-Policy: list what the pages really load, and start with Report-Only.
Order: what a stranger can use without a login, then what a logged-in user can do to others, then hardening. Never write code that attacks, and never test on the live site.
