#!/usr/bin/env python3
"""tools/watch_sources.py: does it show new names, and only new ones? The list comes from outside: can a broken or hostile row stop it, or write into the page on GitHub? No internet."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys, tempfile, shutil; sys.dont_write_bytecode = True; sys.path.insert(0, H + "/tools"); import watch_sources as w
D = tempfile.mkdtemp(prefix="aisoc-sources-", dir=os.environ.get("AISOC_TMP")); w.SEEN = D + "/seen.txt"; bad = 0
def check(good, text, more=""):
    global bad; bad += not good; print("ok  " if good else "FAIL", text, "" if good else repr(more)[:600])
HEAD = "type,value,confidence,context,actor,source,source_url,reported,review_by,framework"; row = lambda v, kind="user_agent": f'{kind},"{v}",high,,,,,2026-12-01,,x'
FILL = [row(f"PentAGI/{i}.0") for i in range(120)]
def ask(rows, *a, head=HEAD):
    p = D + "/x.csv"; open(p, "w", encoding="utf-8").write("\n".join([head, *rows]) + "\n"); out = []; code = w.main(["--file", p, *a], out.append); return code, "\n".join(out)
c, o = ask(FILL); check(c == 0 and "New: 0" in o, "names that our rules find: nothing new", o)
c, o = ask([*FILL, row("BrandNewAgent/1.0"), row("evil-ai.example", "domain"), row("/brand-new-probe", "uri_string")]); check(c == 1 and all(x in o for x in ("New: 3", "BrandNewAgent/1.0", "evil-ai.example", "/brand-new-probe")), "three new ones, each with its kind", o)
c, o = ask([*FILL, row("BrandNewAgent/1.0")], "--accept"); check(c == 0 and ask([*FILL, row("BrandNewAgent/1.0")])[0] == 0 and ask([*FILL, row("BrandNewAgent/1.0"), row("OtherAgent/2")])[0] == 1, "--accept remembers them, and the next new one still comes", o)
c, o = ask([*FILL, "user_agent", "user_agent,", row("Hostile`$(id)`\x1b[2J @everyone ```/1.0")]); check(c == 1 and not set("`\x1b") & set(o) and "@" not in o, "short rows do not stop it, and signs for the terminal or the page are gone", o)
for what, rows, head in (("a field of 200,000 signs", [*FILL, row("A" * 200000)], HEAD), ("another list", FILL, "a,b,c"), ("an empty list", [], HEAD)): c, o = ask(rows, head=head); check(c == 2 and "could not be read" in o, f"{what}: end 2, never \"something new\"", (c, o))
y = open(H + "/.github/workflows/sources.yml", encoding="utf-8").read(); check("author:app/github-actions" in y and "${{ github.event" not in y and "contents: read" in y, "the weekly run: a title from outside cannot switch it off, and it cannot change files")
shutil.rmtree(D); print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
