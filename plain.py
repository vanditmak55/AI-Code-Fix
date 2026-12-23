"""What the checks found, in words for somebody who does not know programming.

The checks keep their own exact titles: the AI and a developer need them. Here each kind of finding gets a name, what it means for the
owner and the visitors, and what is better once it is solved. Findings of one kind are shown as one entry, because "69 weak building
blocks" can be decided at once and 69 lines with package names cannot. No AI is used, so this also works before one is connected.
"""
from __future__ import annotations

import re

AREAS = {"security": "Safety", "seo": "Found on Google", "crawlers": "Search and AI access", "speed": "Speed", "accessibility": "Easy for everyone", "bugs": "Works properly", "design": "Look and layout"}

# kind: (name, name for several (or "" for the same), what it means, what fixing brings)
SAY: dict[str, tuple[str, str, str, str]] = {
    # ---- safety
    "parts": ("An outdated building block with a known weakness", "{n} outdated building blocks with known weaknesses", "Your project uses ready-made parts written by others. For these versions, weaknesses are publicly known, so attackers know what to look for. How serious it is depends on how your project uses them.", "Newer versions of these parts have the weakness repaired. Visitors notice nothing."),
    "secret": ("A password or key is written in the code", "{n} passwords or keys are written in the code", "Anyone who gets to see the code can use it, for example to get into your accounts or run up costs. It works like leaving a key under the doormat.", "The key is taken out of the code. It then also has to be replaced by a new one, because the old one may have been seen."),
    "secretfile": ("A file with passwords is stored together with the code", "{n} files with passwords are stored together with the code", "Everyone who receives a copy of the project also receives these passwords.", "The file is kept out of the project, and the passwords in it are replaced by new ones."),
    "database": ("Strangers could read or change your data", "", "What a visitor types into the site can reach your database as a command. Someone who knows how could read, change or delete customer data.", "What visitors type is treated as plain text only, so it can no longer give commands."),
    "takeover": ("Strangers could take control of your site", "", "What a visitor sends can be run as a program on your server. That is one of the most serious problems a site can have.", "What visitors send is no longer run, only read."),
    "script": ("Someone could plant harmful content in your pages", "", "Text that comes from a visitor is shown without being cleaned. A prepared link could run something in another visitor's browser, for example to take over their login.", "Text from visitors is cleaned before it is shown."),
    "readfile": ("Strangers could open private files on your server", "", "A visitor can influence which file the site opens, so also files that were never meant to be public.", "Only the files that are meant to be opened can be opened."),
    "redirect": ("A link to your site can lead people somewhere else", "", "Fraudsters can send a link that starts with your address but ends on their page. People trust it because of your name.", "Links only lead to places you allow."),
    "inside": ("Your server can be used to reach places it should not", "", "A visitor can tell your server which address to open, including ones only you should be able to reach.", "Your server only opens addresses you allow."),
    "login": ("The login can be tricked", "", "Someone could pretend to be logged in as another person.", "Only real logins are accepted."),
    "passwords": ("Passwords are not stored safely enough", "", "If your data were ever stolen, the passwords of your users could be guessed quickly.", "Passwords are stored in a way that is very hard to guess, even if the data is stolen."),
    "encrypt": ("Information travels without protection", "", "What is sent can be read or changed on the way, for example in an open Wi-Fi network.", "Everything is sent encrypted."),
    "stranger": ("Other websites can act in the name of your visitors", "", "While someone is logged in to your site, another website they open could do things in their account.", "Only the websites you allow can do that."),
    "upload": ("Someone could upload a harmful file", "", "Files are saved the way the visitor names them, so a program can be put on your server.", "Uploaded files are checked and stored safely."),
    "debug": ("Visitors can see internal details", "", "Messages or settings meant for developers are visible. They help an attacker find a way in.", "Visitors only see a friendly message. The details stay with you."),
    "riskycode": ("A risky place in the code", "{n} risky places in the code", "The code does something in a way that is known to go wrong or to be misused.", "The code does the same in the safe way."),
    "shield": ("A protection in the browser is not switched on", "{n} protections in the browser are not switched on", "Browsers can protect your visitors against several known tricks, but only if your site asks for it. Your site does not ask yet.", "Your site asks browsers for this protection. Visitors notice nothing."),
    "cookie": ("The login is not fully protected", "", "The small file that keeps someone logged in could be stolen more easily than necessary.", "It is protected against the usual ways of stealing it."),
    "https": ("Visits to your site are not protected", "", "Without the lock symbol in the browser, others can read along, and browsers warn people about your site.", "Every visit is encrypted and the warning goes away."),
    "certificate": ("Your site's security certificate runs out soon", "", "After that day browsers show a big warning and refuse to open your site.", "It is renewed, best automatically from then on."),
    "openfile": ("A private file can be opened by anyone", "", "It can give away passwords or data. People search for exactly these files.", "The file can no longer be opened from outside. Passwords in it have to be replaced."),
    "server": ("Server settings that could be safer", "{n} server settings that could be safer", "The way the server is set up leaves more open than needed.", "Only what is needed stays open."),
    # ---- programs that other programs talk to
    "apierror": ("Some requests end with an error", "", "Other programs ask yours for information at certain addresses. Some of them get an error instead of an answer, so whatever depends on it stops working.", "Those requests get a proper answer again."),
    "apidead": ("Some requests never get an answer", "", "Programs that ask have to wait until they give up. For their users it looks as if everything hangs.", "Every request gets an answer in time."),
    "apibroken": ("Some answers arrive damaged", "", "Your project sends something other programs cannot read, so they treat it as a failure.", "The answers can be read again."),
    "apibusy": ("Your project cannot reach another service it needs", "", "Part of what it answers comes from somewhere else, and that place did not respond during the test.", "It copes with such moments, for example by using the last good answer."),
    "apilost": ("The instructions name addresses that do not exist", "", "Developers who follow the instructions for your project get “not found”.", "Instructions and project match again."),
    "apislow": ("Some answers take long", "", "Everything that uses your project has to wait along with it.", "Answers arrive sooner."),
    "apibig": ("Some answers are larger than needed", "", "They cost waiting time and mobile data.", "Answers are smaller and arrive sooner."),
    # ---- being found
    "title": ("Page headlines on Google are missing or not clear", "", "The title is the blue line people click on in search results. Without a good one, fewer people click.", "Each page gets its own clear headline."),
    "description": ("The short text under your Google result is missing", "", "Google picks some text by itself, which often does not make people want to click.", "Each page gets a short text that says what people find there."),
    "heading": ("Pages do not say clearly what they are about", "", "Without a main heading, visitors and search engines have to guess the topic.", "Each page starts with a clear heading."),
    "share": ("Shared links look empty", "", "When someone shares your page on WhatsApp or social media, no picture and no title appear.", "Shared links show a picture, a title and a short text."),
    "facts": ("Google and AI assistants do not get the key facts", "", "There is a standard way to tell them who you are and what you offer. Your site does not use it yet, or it has a mistake.", "They can read the facts directly, and can show them with your result."),
    "address": ("Search engines cannot tell which address is the right one", "", "The same page can often be opened at several addresses. Search engines then may split its value.", "Each page names its one proper address."),
    "language": ("Your site does not say which language it is in", "", "Browsers and reading aids have to guess, and may offer a translation or read it out wrongly.", "The language is set."),
    "alt": ("Pictures have no description", "", "Blind visitors and Google cannot see what is on them.", "Each picture gets a short description in words."),
    "thin": ("Pages with hardly any text", "", "Search engines have little to go by, so these pages are rarely found.", "The pages say what people want to know there."),
    "blank": ("Google and AI assistants see almost empty pages", "", "Your pages are filled in only after they have opened. Many AI assistants and some search engines do not wait for that.", "The content is there right away, so everybody can read it."),
    "hidden": ("Some pages are kept out of Google", "", "They carry a sign that says: do not show me in search. That is fine for private pages, but not for public ones.", "Public pages can be found again."),
    "rank": ("You are not on the first page of Google for a search you want", "", "Most people never look at the second page.", "The page that fits this search answers it better."),
    "blocked": ("Search engines are told to stay away", "", "Your site currently cannot appear on Google.", "Search engines may visit again."),
    "aiblocked": ("Some AI assistants are told to stay away", "", "ChatGPT and others may then not mention or link to your site.", "They may read your public pages, unless you do not want that."),
    "map": ("Google has no complete list of your pages", "", "A list of your pages helps search engines find all of them, also new ones. Yours is missing or not up to date.", "Search engines get a complete list."),
    "missingpage": ("Wrong addresses do not show “page not found”", "", "Search engines can then store empty pages, and visitors do not learn that the address is wrong.", "Wrong addresses say so and help people on."),
    # ---- speed
    "slowvisitors": ("Real visitors find your site slow", "", "Google measured this with real people. Slow pages lose visitors and rank lower.", "Pages open faster."),
    "slowstart": ("Pages take long to appear", "", "Visitors wait before they see anything. Many leave after a few seconds.", "The first things appear sooner."),
    "slowtouch": ("Pages react slowly while they load", "", "Visitors tap or click and nothing happens for a moment.", "Buttons and links react sooner."),
    "heavy": ("Pages load more than they need", "", "That costs waiting time and mobile data, especially on phones.", "Only what is needed gets loaded."),
    "pictures": ("Pictures are not prepared for fast loading", "", "They are larger than needed, or make the page jump while it loads.", "Pictures load faster and the page stays still."),
    "again": ("Everything is loaded again on every visit", "", "The browser is not told what it can keep, so returning visitors wait as long as the first time.", "Returning visitors see your pages much faster."),
    "server_slow": ("Your server answers slowly", "", "Visitors wait before anything at all can start loading.", "The first answer comes sooner."),
    "speedtip": ("A smaller thing that slows pages down", "{n} smaller things that slow pages down", "Each one costs a little time.", "Pages load a little faster."),
    # ---- easy for everyone
    "contrast": ("Some text is hard to read", "", "The text and its background are too similar, which is hard on the eyes, above all in sunlight or for older people.", "The text stands out clearly."),
    "form": ("Form fields do not say what to fill in", "", "People who have pages read out to them hear “text field” and do not know what belongs there.", "Each field has a name."),
    "unnamed": ("Buttons or links without a name", "", "People who have pages read out to them only hear “button” and do not know what it does.", "Each button and link says what it does."),
    "zoom": ("Visitors cannot zoom in", "", "People who need larger letters cannot read your site well.", "Everybody can zoom in."),
    "structure": ("Pages are hard to follow with reading aids", "", "Blind visitors move through a page by its headings and parts. Here these are missing or mixed up.", "The page has a clear order."),
    # ---- works properly
    "broken": ("Links that lead nowhere", "", "Visitors click and get an error page. It looks careless, and they may give up.", "The links lead to the right page again."),
    "dead": ("A page does not open", "{n} pages do not open", "Visitors see an error where a page should be.", "The page opens again."),
    "load": ("Something on a page does not load", "{n} things on your pages do not load", "A picture, a style or some information could not be fetched. Something may look wrong or be missing.", "Everything on the page appears."),
    "error": ("A page reports an error in the background", "{n} errors in the background of your pages", "Visitors may not see it, but some function may not work.", "The cause is removed, and the function works."),
    "mistake": ("A likely mistake in the code", "{n} likely mistakes in the code", "The code was probably meant differently. It can work most of the time and fail in certain cases.", "The code does what it was meant to do."),
    "stops": ("A file has a mistake and cannot run", "", "Everything that depends on it does not work.", "The file runs again."),
    "worse": ("Something that worked before is broken now", "", "It broke with the last changes.", "It works again, without losing the other changes."),
    "owntest": ("A built-in test of your project fails", "", "The people who made the project wrote this test to notice when something breaks. It has noticed something.", "The function behind it works as expected."),
    # ---- look
    "wide": ("Pages do not fit on a phone", "", "Visitors have to push the page sideways to read it.", "Everything fits on the screen."),
    "small": ("Buttons are too small to tap on a phone", "", "People miss them or hit the wrong one.", "Buttons are large enough for a thumb."),
}

_RULES = [(re.compile(p), k) for k, p in (
    ("apierror", r"^API addresses that answer with an error"), ("apidead", r"^API addresses that do not answer"), ("apibroken", r"^API answers that cannot be read"), ("apibusy", r"^API addresses that cannot reach"),
    ("apilost", r"^API addresses that are described"), ("apislow", r"^API addresses that answer slowly"), ("apibig", r"^API answers (that are very large|are sent without)"), ("debug", r"^API errors show the inside"),
    ("parts", r"known security holes?$"), ("secretfile", r"^A file with secrets"), ("secret", r"^A secret is written|key that signs logins"),
    ("database", r"database|SQL injection"), ("takeover", r"system command|run as code|unserialize|YAML is read unsafely"), ("script", r"unescaped|inserted as HTML|\(XSS\)"),
    ("readfile", r"which file is opened"), ("redirect", r"^Redirect to an address"), ("inside", r"server opens an address"), ("login", r"tokens are accepted unsigned"),
    ("passwords", r"^Passwords are stored"), ("encrypt", r"Certificate checks|Certificates are not checked|form is sent without HTTPS"), ("stranger", r"^Every website may call"), ("upload", r"^Uploads keep"),
    ("debug", r"^Errors are shown|^Debug mode|server tells its version"), ("cookie", r"^The login cookie"), ("https", r"without HTTPS|not redirected to https|HTTPS is not enforced"), ("certificate", r"^The certificate runs out"),
    ("openfile", r"can be opened by anyone"), ("shield", r"Content-Security-Policy|inside theirs|guess file types|referrer policy|Observatory grade"),
    ("title", r"without a title|same title|^Titles that|does(n't| not) have a .title"), ("description", r"^Pages without a description|same description|meta description"), ("heading", r"without a main heading|^No main heading"),
    ("share", r"^No preview card"), ("facts", r"[Ss]tructured data"), ("address", r"canonical"), ("language", r"language is not set"), ("alt", r"^Pictures without a description"), ("thin", r"very little text"),
    ("blank", r"text without JavaScript"), ("hidden", r"^Pages kept out"), ("rank", r"^Not on the first page"), ("blocked", r"^Search engines are blocked"), ("aiblocked", r"^Some AI assistants"),
    ("map", r"sitemap|robots\.txt"), ("missingpage", r"^Missing pages answer"),
    ("slowvisitors", r"^Real visitors"), ("slowstart", r"Contentful Paint|^Speed Index|LCP|first view|wait for one another|waits for its font"), ("slowtouch", r"Blocking Time|main-thread|JavaScript execution|[Ff]orced reflow|Interactive|Input Delay"),
    ("pictures", r"^Pictures (larger|without a set)|Layout Shift|image"), ("again", r"not cached|Going back loads"), ("server_slow", r"^The server answers slowly"), ("heavy", r"^Heavy pages|not used$|[Mm]inify|for old browsers|DOM size|third[- ]part|Duplicated"),
    ("contrast", r"too little contrast"), ("form", r"without a label"), ("unnamed", r"without a name"), ("zoom", r"cannot zoom"), ("structure", r"skip a level|not marked|marked parts|wrong structure|used twice|^Page structure"),
    ("broken", r"broken links? within"), ("dead", r"does not open$"), ("load", r"^Something on the page does not load"), ("error", r"^The page reports an error"),
    ("stops", r"has a syntax error"), ("worse", r"^The page .* stopped working"), ("owntest", r"own test .* fails"), ("wide", r"wider than a phone"), ("small", r"hard to hit on a phone"))]
_AREA_KIND = {"security": "riskycode", "speed": "speedtip", "accessibility": "structure", "bugs": "mistake"}
_SETTINGS = {"hadolint", "zizmor", "checkov"}


def kind(title: str, area: str, tool: str = "") -> str:
    """Which entry of SAY this finding belongs to, or "" when it speaks for itself."""
    if tool in _SETTINGS:
        return "server"
    if tool == "address":  # written for the owner already, with the date or the domain in it
        return ""
    return next((k for p, k in _RULES if p.search(title)), _AREA_KIND.get(area, ""))


def of(item: dict) -> str:
    """The kind of an issue on the list. What the AI wrote is in everyday words already and stays as it is."""
    if "kind" in item:
        return item["kind"]
    return "" if str(item.get("id") or "").startswith("r") else kind(str(item.get("title") or ""), str(item.get("area") or ""), str(item.get("tool") or ""))


def words(kinds: set[str]) -> dict[str, dict[str, str]]:
    return {k: dict(zip(("one", "many", "means", "better"), SAY[k])) for k in sorted(kinds) if k in SAY}


def name(items: list[dict]) -> str:
    """What to call these issues, which are all of one kind."""
    k = of(items[0])
    if not k:
        return str(items[0]["title"])
    one, many = SAY[k][:2]
    return many.format(n=len(items)) if many and len(items) > 1 else one


def entries(items: list[dict]) -> list[list[dict]]:
    """The issues as the person sees them: those of one kind together, in the order they came."""
    out: dict[str, list[dict]] = {}
    for i in items:
        out.setdefault(of(i) or "=" + str(i.get("id") or i["title"]), []).append(i)
    return list(out.values())


def names(items: list[dict]) -> list[str]:
    return [name(e) for e in entries(items)]
