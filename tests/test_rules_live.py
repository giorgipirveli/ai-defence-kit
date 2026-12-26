#!/usr/bin/env python3
"""Does EVERY rule really work in a running Wazuh? The other tests calculate the rules in Python. This one asks the detectors.
  test_rules_live.py --live    WRITES TO YOUR WAZUH TEST SERVER (top of tools/wazuh5.py. Never one that protects something): every test case of tests/test_wazuh5.py as an event
                               with the mark event.dataset = lab.NUMBER. They raise real alarms there. Then it compares each event with the findings: none may be missing, none may be too many. Takes 2 to 5 minutes
  test_wazuh5_threshold.py --clean    deletes these events and findings again
Why: a rule with a query that is too long never works. The server takes it without an error, and only a test on a running server shows it."""
import collections, json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, HOME_DIR + "/tools")
from wazuh5 import Wazuh, live
from read_logs import Decoders
from check_gaps import Rule
if __doc__ and {"-h", "--help"} & set(sys.argv): sys.exit(__doc__)
src = open(HOME_DIR + "/tests/test_wazuh5.py").read(); t = {"__name__": "cases", "__file__": HOME_DIR + "/tests/test_wazuh5.py"}; argv, sys.argv = sys.argv, ["test_wazuh5.py"]
exec(compile(src[:src.index('if not ENGINE and "--live" not in sys.argv:')], "test_wazuh5.py", "exec"), t); sys.argv = argv
bundle = t["BUNDLE"]; rules = {r["metadata"]["title"]: (r["level"], Rule(r["metadata"]["title"], det=r["detection"], exact=True)) for r in bundle["rules"]}; SEC, ACT = "wazuh-events-v5-security", "wazuh-events-v5-system-activity"
D = Decoders(bundle["decoders"]); run = str(int(time.time())); events = []  # (index, flat fields)
for n, k, e in t["jobs"]:
    if (n, k, e) not in t["FAR"] and (f := D.fields(t["text"](t["raw"](e)))): events.append((SEC, f))
for title in [x for x in rules if "too long for the rules" in x]:  # the very long texts: a few of them are enough here, tests/test_wazuh5.py --engine reads them all
    events += [(SEC, f) for n, k, e in t["FAR"][::7] if (f := D.fields(t["text"](t["raw"](e)))) and rules[title][1].match(f)][:6]
for n, k, e in t["WIN"]: events.append((ACT, t["plain"](e)))
both = {d["index"]: set() for d in bundle["detectors"]}; [both[d["index"]].update(d["rules"]) for d in bundle["detectors"]]
for title in sorted(both[ACT] & both[SEC]): events += [(ACT, f) for i, f in events if i == SEC and rules[title][1].match(f)][:2]  # rules that look in both places
seen, unique = set(), []
for i, f in events:
    f = {k: v for k, v in f.items() if k in t["FIELDS"] or k in ("source.ip", "tags")}; key = json.dumps([i, f], sort_keys=True, default=str)
    if key not in seen: seen.add(key); unique.append((i, f))
must = [{x for x in both[i] if rules[x][1].match(f)} for i, f in unique]; never = {(x, i) for i in both for x in both[i]} - {(x, i) for (i, _), m in zip(unique, must) for x in m}
print(f"{len(unique)} different events, {sum(map(len, must))} findings must come, {len(rules)} rules" + (f". NO EVENT for: {sorted(never)}" if never else ", each with at least one event"))
if not live(f"{len(unique)} events (event.dataset = lab.NUMBER) and their findings, which raise real alarms"): sys.exit(2 if "--live" in sys.argv else bool(never))
def nest(f):
    out = {}
    for k, v in f.items():
        d = out; *p, last = k.split(".")
        for x in p: d = d.setdefault(x, {})
        d[last] = v
    return out
w = Wazuh()
def put(n):
    i, f = unique[n]; o = nest({**f, "event.kind": "event", "event.dataset": "lab." + run, "wazuh.integration.name": bundle["integration"]["metadata"]["title"], "wazuh.integration.category": "security" if i == SEC else "system-activity", "wazuh.space.name": "custom"}); o["@timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    r = w.call("POST", f"/{i}/_create/lab-{run}-{n}", o); return None if r[0] in (200, 201) else (n, r[0], json.dumps(r[1])[:300])
with ThreadPoolExecutor(4) as ex: bad = [x for x in ex.map(put, range(len(unique))) if x]
for x in bad[:5]: print("FAIL the server did not take the event", x)
t0, have, still = time.time(), {}, 0; want = sum(map(len, must))
while time.time() - t0 < 300 and still < 3:  # every detector looks once a minute. Ready when the number is right, or when nothing new came for a while
    time.sleep(10); new, after = collections.defaultdict(set), None
    while True:
        q = {"size": 2000, "sort": [{"@timestamp": "asc"}, {"event.doc_id": "asc"}], "query": {"term": {"event.dataset": "lab." + run}}, "_source": ["event.doc_id", "wazuh.rule.title"], **({"search_after": after} if after else {})}
        h = w.call("POST", "/wazuh-findings-v5-security,wazuh-findings-v5-system-activity/_search", q)[1].get("hits", {}).get("hits", [])
        for x in h: new[x["_source"]["event"]["doc_id"]].add(x["_source"]["wazuh"]["rule"]["title"])
        if len(h) < 2000: break
        after = h[-1]["sort"]
    total = sum(map(len, new.values())); still = still + 1 if total >= want and new == have else 0; have = new
print(f"{sum(map(len, have.values()))} findings after {time.time() - t0:.0f} s")
C = collections.Counter; right, lost, extra = C(), C(), C()
for n, m in enumerate(must):
    g = have.get(f"lab-{run}-{n}", set()) & set(rules); right.update(m & g); lost.update(m - g); extra.update(g - m)
for x in sorted(rules):
    if lost[x] or extra[x] or not right[x]: print(f"FAIL {x} ({rules[x][0]}): found {right[x]} of {right[x] + lost[x]}, too many {extra[x]}" + ("   THIS RULE DOES NOT WORK ON THE SERVER" if not right[x] else ""))
ok = sum(bool(right[x]) and not lost[x] and not extra[x] for x in rules); print(f"{ok} of {len(rules)} rules work on the server exactly as calculated"); good = ok == len(rules) and not bad
print("RESULT", "PASS" if good else "FAIL"); sys.exit(not good)
