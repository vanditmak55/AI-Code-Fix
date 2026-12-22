# Does everything work?
1. `get_health` (area bugs) lists broken links, page errors and files that do not load. `get_preview` shows the log and what a page answers. `see_page` shows it.
2. Follow each main thing a user does from click to result: the button, the request, the server code, the database, the answer, and what the page shows. Check that names match on both sides, that the answer for "nothing found", "not allowed" and "failed" is handled, and that empty, long and odd input does not break it.
3. Look for: links and forms that point nowhere, code that is never reached, awaited calls that are not awaited, variables that can be missing, wrong conditions, times and money handled loosely, things that only work on the developer's computer.
4. For each problem find the cause before you change anything. Say how to see it happen, and what changes for the user.
5. A repair that needs several places is one fix for the person: link its parts with `with_fix`.
6. After changes, look again with `see_page` or `get_preview`. If the page got worse, correct it.
