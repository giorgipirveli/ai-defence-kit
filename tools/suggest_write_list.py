#!/usr/bin/env python3
"""Suggests the list for protect/nginx-write-list.conf from your own nginx log (ai.json.log of this kit).

  python3 tools/suggest_write_list.py /var/log/nginx/ai.json.log [more logs] [--least 3]

It only reads and prints. Take a log from at least two weeks WITHOUT an attack. The log says what visitors did, not what they should be
allowed to do: read every line before you use it. Lines with # in front need a decision: few addresses, or only programs.
A path from a log is text that a stranger wrote. So only simple names get into a line, everything else is counted and left out."""
import argparse, collections, gzip, json, re, sys

READ = {"GET", "HEAD", "OPTIONS"}
SIMPLE = re.compile(r"[A-Za-z0-9_.~-]{1,60}\Z")
METHOD = re.compile(r"[A-Z]{3,20}\Z")
KINDS = ((re.compile(r"[0-9]{1,20}\Z"), "[0-9]+"),
         (re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z"), "[0-9a-f-]{36}"),
         (re.compile(r"[0-9a-fA-F]{24}\Z"), "[0-9a-f]{24}"),
         (re.compile(r"[0-9a-fA-F]{32,64}\Z"), "[0-9a-f]{32,64}"))
MANY = 20                                            # more different names than this at one place: it is a value, not a function


def shape(path):
    """The path as a tuple of patterns, or None if a part is not a simple name."""
    parts = []
    for part in path.strip("/").split("/"):
        if part in (".", "..") or (part and not SIMPLE.match(part)): return None
        for look, pattern in KINDS:
            if look.match(part): parts.append(pattern); break
        else:
            parts.append(part.replace(".", r"\."))
    return tuple(parts)


def read(files):
    seen, skipped, broken = collections.defaultdict(lambda: [0, set(), 0]), 0, 0
    for name in files:
        opener = gzip.open if name.endswith(".gz") else open
        with opener(name, "rt", encoding="utf-8", errors="replace") as lines:
            for line in lines:
                try: d = json.loads(line); method, status = d["method"], int(d["status"])
                except (ValueError, KeyError, TypeError): broken += 1; continue
                if method in READ or not 200 <= status < 400: continue
                if status in (301, 308): continue                      # only sent on, for example from http to https
                path = shape(str(d.get("uri_decoded") or d.get("uri") or ""))
                if path is None or not METHOD.match(str(method)): skipped += 1; continue
                entry = seen[method, path]
                entry[0] += 1; entry[1].add(d.get("src_ip")); entry[2] += bool(d.get("sec_fetch_mode"))
    return seen, skipped, broken


def join_values(seen):
    """/coupon/A, /coupon/B, ... with more than MANY names at the last place become one line."""
    places = collections.defaultdict(list)
    for method, path in seen:
        if len(path) > 1 and "[" not in path[-1]: places[method, path[:-1]].append(path)
    for (method, front), paths in places.items():
        if len(paths) <= MANY: continue
        total = [0, set(), 0]
        for path in paths:
            n, who, browser = seen.pop((method, path)); total[0] += n; total[1] |= who; total[2] += browser
        seen[method, front + ("[^/]+",)] = total
    return seen


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("log", nargs="+"); a.add_argument("--least", type=int, default=3, help="fewer different addresses than this: only a line with # (default 3)")
    o = a.parse_args()
    try: seen, skipped, broken = read(o.log)
    except OSError as e: sys.exit(f"cannot read the log: {e}")
    seen = join_values(seen); owners = []
    print("  # From tools/suggest_write_list.py. READ EVERY LINE: may each visitor of the internet do this?")
    for (method, path), (n, who, browser) in sorted(seen.items(), key=lambda x: (x[0][1], x[0][0])):
        why = [w for w, yes in ((f"only {len(who)} address{'es' if len(who) != 1 else ''}", len(who) < o.least), ("no browser, only programs", not browser)) if yes]
        rule = f'"~*^{method} /{"/".join(path)}/*$"  customer;'
        print(f'  {"# " if why else ""}{rule}   # {n} times, {len(who)} addresses{", LOOK FIRST: " + " and ".join(why) if why else ""}')
        if any("[" in p for p in path): owners.append(f"{method} /{'/'.join(path)}")
    if not seen: print("  # nothing found: no successful POST, PUT, PATCH or DELETE in this log")
    if owners:
        print("\n# TEST THESE BY HAND, with two test customers: can customer A change or delete the record of customer B? The list cannot stop that.")
        for line in owners: print("#   " + line)
    if skipped: print(f"\n# {skipped} successful requests have unusual characters in the path. They are left out here: look at them in the log.")
    if broken: print(f"# {broken} lines are not from the log format of this kit and were not read.")


if __name__ == "__main__": main()
