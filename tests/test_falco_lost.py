#!/usr/bin/env python3
"""When does a loss of Falco raise an alert? tools/falco_lost.py decides it with a pattern, because the numbers are text. This test compares the pattern with real arithmetic, and looks whether the rules of Wazuh and the macro of Splunk hold the same pattern. Needs no server. 2 seconds
  python3 tests/test_falco_lost.py"""
import json, os, random, re, sys; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, H + "tools"); from falco_lost import FALCO_DROP, LOST; from splunk_lab import read; bad = 0
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else info)
alert = lambda lost, every: bool(re.match(LOST, f"lost {lost} of {every}")); r = random.Random(1); pairs = []
for _ in range(200000): every = int(10 ** r.uniform(2, 9)); pairs.append((min(every, max(1, int(every * 10 ** r.uniform(-3, 0)))), every))
pairs += [(x, y) for d in range(3, 9) for k in range(1, 10) for y in (k * 10 ** d - 1, k * 10 ** d, k * 10 ** d + 1) for x in (-(-y // 10), y // 10 + 1, y // 20, y // 20 - 1, y, 999, 1000)]
must = [p for p in pairs if p[0] >= 1000 and p[0] * 10 >= p[1] >= p[0]]; never = [p for p in pairs if p[1] >= p[0] and (p[0] < 1000 or p[0] * 20 < p[1])]
ok(f"1,000 or more events and 10% or more: always an alert ({len(must):,} pairs of numbers)", not (x := [p for p in must if not alert(*p)]), x[:5]); ok(f"below 1,000 events or below 5%: never ({len(never):,} pairs)", not (x := [p for p in never if alert(*p)]), x[:5])
ok("real losses: 21%, 14%, 32% and 19%", all(alert(*p) for p in ((100494, 482006), (116192, 846982), (74515, 233426), (225991, 1173369)))); ok("anything that is no number: never", not any(alert(a, b) for a, b in ((None, None), ("", ""), ("1e5", "1e5"), ("100494 ", "482006"), ("-5000", "9000"), ("100494", "482006 of 1"))))
dec = next(d for d in json.load(open(H + "rules/wazuh5/bundle.json"))["decoders"] if d["name"] == "decoder/ai-exec/0"); ok("the decoder of Wazuh has this pattern, and only for this message of Falco", f"regex_match('{LOST}')" in str(dec).replace('\\"', '"') and {"_j.rule": FALCO_DROP} in [c for s in dec["normalize"] for c in s.get("check", [])])
ok("the macro of Splunk has it too", f'match(lost,"{LOST}")' in open(H + "rules/splunk/TA-ai-attack-agents/default/macros.conf").read())
line = lambda a, b: json.dumps({"output_fields": {"n_drops": a, "n_evts": b}, "priority": "Debug", "rule": FALCO_DROP}); ok("the line of Falco, numbers as text or as numbers", [read(line(a, b)) != [] for a, b in (("100494", "482006"), (100494, 482006), ("12000", "900000"))] == [True, True, False])
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
