# Get to know a project
Goal: a short brief that lets any AI add a page, change an element or write text so that it looks and reads as if the project's own team had done it.

1. `get_brief` gives facts the app already collected: pages, colours, fonts, packages. Do not collect them again.
2. Read, in this order and only as far as needed: README; the shared layout, header and footer; the main stylesheet or theme file; the first page; two pages of a different kind; the routes; the data model; one form from page to database.
3. If the preview runs, `see_page` for `/` and one other page. Trust what you see over what the code suggests.
4. `save_brief` with every part, each at most 900 characters. Write what is true here, not what is usual:
   - what: what it is, for whom, what a visitor should do in the end.
   - features: what works today, and what is unfinished.
   - pages: address -> file, for every kind of page.
   - design: exact colours, fonts, sizes, spacing, corner radius, and the names and files of the components or classes to reuse.
   - writing: language, tone, how long texts are, the words it uses for its products and buttons. Quote two short examples.
   - tech: language, framework, where data comes from, how styles are done.
   - adding: the exact steps this project needs for a new page (file, route, menu, sitemap, translations).
   - care: what breaks easily, and what only the owner can decide.
5. In the same `save_brief` call give `ideas`: 3 to 6 things that would help this project most, each with a `title` of up to 6 words and a `prompt` that asks for it completely. Name the real page, product or feature. Think of what its owner wants: more customers, fewer questions, less risk. No idea that fits every website, and none that repeats a test (security, SEO, speed).
Never write passwords, keys or personal data into the brief. If you do not know something, say so in it.
