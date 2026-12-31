#!/usr/bin/env python3
"""Did others publish new names or texts of AI attack tools that our rules do not find yet? New tools appear every week, and nobody can read everything.

  python3 tools/watch_sources.py                 downloads one public list and shows what is new for us
  python3 tools/watch_sources.py --file x.csv    the same with a file that you downloaded yourself
  python3 tools/watch_sources.py --accept        you have looked at the new ones: remember them, so that the next run shows only newer ones

The list: indicators of ThreatDefence, agentic-attack-detections (MIT licence). It compares names of programs, addresses of web requests and domain names with the rules of this kit.
It never changes a rule. A person decides, because a name that is too general blocks honest visitors. .github/workflows/sources.yml runs it once a week.
End: 0 nothing new, 1 something new, 2 the list could not be read."""
import argparse, csv, io, json, os, re, sys, urllib.request
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from sigma_eval import Rule
URL = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"; SEEN = H + "/rules/sources-seen.txt"; MOST = 20_000_000
def clean(t, n=100): return re.sub(r"[^ -~]", "?", str(t)).replace("`", "'").replace("@", "(at)")[:n]  # the list comes from outside, and the output goes into a page on GitHub
def event(kind, value):
    if kind == "user_agent": return {"cs-user-agent": value, "cs-uri-stem": "/", "cs-uri-query": "", "cs-method": "GET", "sc-status": "404"}
    if kind == "uri_string": path, mark, query = value.partition("?"); part = "cs-uri-stem" if mark or value.startswith("/") else "cs-uri-query"; return {"cs-user-agent": "x", "cs-uri-stem": path if part == "cs-uri-stem" else "/", "cs-uri-query": query if mark else "" if part == "cs-uri-stem" else value, "cs-method": "GET", "sc-status": "404"}
    if kind == "domain": return {"QueryName": value}
def read(text):
    rows = [r for r in csv.DictReader(io.StringIO(text)) if all(isinstance(r.get(k), str) for k in ("type", "value"))]  # a short row has no value
    if len(rows) < 100 or not {"type", "value", "framework"} <= set(rows[0]): raise ValueError("this is not the list that this program knows")
    return [(r["type"], r["value"].strip(), r["framework"] or "?", r.get("reported") or "") for r in rows if r["type"] in ("user_agent", "uri_string", "domain") and len(r["value"].strip()) > 3]
def missing(rows):
    rules = [Rule(r["title"], det=r["detection"]) for r in json.load(open(H + "/rules/all-rules.json", encoding="utf-8")) if r["group"] in ("web", "network") and r["level"] in ("medium", "high")]
    return sorted({x for x in rows if not any(r.match(event(x[0], x[1])) for r in rules)}), len(rows)
def main(argv=None, out=print):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--file"); a.add_argument("--accept", action="store_true"); a = a.parse_args(argv)
    try:
        if a.file: text = open(a.file, encoding="utf-8", errors="replace").read(MOST)
        else:
            with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "watch-sources"}), timeout=60) as r: text = r.read(MOST).decode("utf-8", "replace")
        gone, n = missing(read(text))
    except (OSError, ValueError, csv.Error) as x: out(f"The list could not be read: {clean(x)}"); return 2
    key = lambda x: f"{x[0]}\t{clean(x[1], 300)}"; seen = set(open(SEEN, encoding="utf-8").read().splitlines()) if os.path.exists(SEEN) else set()
    if a.accept: open(SEEN, "w", encoding="utf-8").write("\n".join(sorted({key(x) for x in gone})) + "\n"); out(f"Remembered {len(gone)} values that our rules do not find, in rules/sources-seen.txt"); return 0
    new = [x for x in gone if key(x) not in seen]
    out(f"{n} names, addresses and domains in the list. Our rules find {n - len(gone)}. {len(gone) - len(new)} others are known and left out on purpose or not yet decided. New: {len(new)}")
    for kind, title in (("user_agent", "Names of programs"), ("uri_string", "Texts in web addresses"), ("domain", "Domain names")):
        if rows := [x for x in new if x[0] == kind]: out(f"\n{title}:"); [out(f"  {clean(v)}   ({clean(f, 40)}{', ' + clean(d, 10) if d else ''})") for _, v, f, d in rows[:60]]
    if new: out("\nWhat now: read where each one comes from. Is it exact enough? A name such as ARIA-X can also be an honest app. Add it to TOOL_STARTS or TOOL_INSIDE in tools/build_sigma.py (it blocks), or to MAYBE (only an alert), and build again. Or leave it out. Then run this program with --accept.")
    return 1 if new else 0
if __name__ == "__main__": sys.exit(main())
