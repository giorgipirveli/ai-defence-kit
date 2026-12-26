#!/usr/bin/env python3
"""Which WAF rules stop whom? Reads the audit log of protect/waf and shows rules, paths and field names, never values.
docker compose -f protect/waf/compose.yaml exec -T waf cat /var/log/modsecurity/audit.json | python3 tools/waf_report.py [--json]
--json: one clean line per request, for a SIEM. Save it every day: a restart of the WAF empties the audit log."""
import collections, json, re, sys
FULL = 60_000_000  # the audit log has room for 64 MB (tmpfs in compose.yaml)
PASSWORD = re.compile(r"(?i)pass|pwd"); AT_ONCE = {"10112", "10113", "10115"}  # own rules 12 and 13 of protect/waf/exclusions-before.conf
# Exceptions of protect/waf/exclusions-before.conf (4: exclusions-after.conf). They are all switched off
HELP = {"911100": "1", "920420": "2, 8, 9 or 10", "932330": "3", "933180": "3", "932260": "4", "200007": "7"}; WHERE = {"3": "REQUEST_FILENAME", "4": "REQUEST_COOKIES"}
def hint(rule, place):
    n = "5" if PASSWORD.search(place) else HELP.get(rule); return f"   <- {'password field:' if n == '5' else 'an ordinary visitor?'} exception {n} can help" if n and place.startswith(WHERE.get(n, "")) else ""
clean = lambda s, n=60: "".join(c if c.isprintable() and c not in "`\"'" else "?" for c in s)[:n]  # an attacker chooses names and paths
def parse(line):
    """One audit line -> address, time, method, path without parameters, would block?, [(rule, message, place)]"""
    try: t = json.loads(line)["transaction"]; q = t["request"]
    except (ValueError, KeyError, TypeError): return None
    hits, block = [], False
    for m in t.get("messages", []):
        d = m["details"]; i = d["ruleId"]; block |= i.startswith("2000") or i in AT_ONCE  # these refuse at once, without the sum of points
        if i in ("949110", "959100"): block = True; continue  # the total reached the limit
        p = re.search(r"found within ([A-Z_]+(?::[^:\s]{1,60})?)", d.get("data", "")) or re.search(r"against variable `([A-Z_]+(?::[^' ]{1,60})?)", d.get("match", ""))
        hits.append((i, clean(m["message"], 70), clean(p.group(1)) if p else "?"))
    return {"time": t["time_stamp"], "src_ip": t["client_ip"], "method": clean(q["method"], 12), "uri": clean(q["uri"].split("?")[0], 80), "status": t["response"]["http_code"], "over_limit": block, "rules": hits}
if __name__ == "__main__":
    n = over = size = 0; span = []; who = set(); G = collections.defaultdict(lambda: [0, set(), collections.Counter()])
    for l in sys.stdin:
        size += len(l.encode("utf-8", "replace")); r = parse(l)
        if not r: continue
        if "--json" in sys.argv: print(json.dumps({**r, "rules": sorted({h[0] for h in r["rules"]}), "places": sorted({h[2] for h in r["rules"]})})); continue
        n += 1; span = [*span[:1], r["time"]]
        if not r["over_limit"]: continue
        over += 1; who.add(r["src_ip"])
        for h in set(r["rules"]): g = G[h]; g[0] += 1; g[1].add(r["src_ip"]); g[2][r["method"] + " " + r["uri"]] += 1
    if size >= FULL: print(f"WARNING: the audit log is full ({size // 1000000} of 64 MB). Newer hits are MISSING, and a clean report means nothing. Empty it (docs/install-waf.md) and look again tomorrow.", file=sys.stderr if "--json" in sys.argv else sys.stdout)
    if "--json" not in sys.argv:
        print(f"First hit: {span[0] if span else 'none'}. Last hit: {span[-1] if span else 'none'} (clock of the container, usually UTC). Is the last one much too old? Then the log is full, or nobody comes through the WAF.")
        print(f"{n} requests matched a rule. {over} reached the limit (blocked, or would be blocked), from {len(who)} addresses.\nMany different addresses on an ordinary path = probably a false alarm. A hit in a password field is almost always a false alarm, also from one address.\nAll exceptions are switched off at first. How to switch one on: protect/waf/exclusions-before.conf\n\nrequests addresses rule    place / message / most frequent path")
        for (i, msg, place), (k, a, p) in sorted(G.items(), key=lambda x: (-len(x[1][1]), -x[1][0]))[:40]: print(f"{k:8d} {len(a):9d} {i:7s} {place}{hint(i, place)}\n{'':27s}{msg}\n{'':27s}{p.most_common(1)[0][0]}  ({len(p)} different)")
