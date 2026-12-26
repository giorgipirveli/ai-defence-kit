#!/usr/bin/env python3
"""Commands that Wazuh collects without Falco: from auditd, and its own list of running programs. They come to the index wazuh-events-v5-system-activity.
This test gives our own cases to the rules with ONLY the fields that each of the two sources has. No server is needed.
  python3 tests/test_other_index.py"""
import collections, glob, json, os, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, H + "tools"); from build_wazuh5 import BOTH, DIFF, MAP, NO_PARENT, monitors; from sigma_eval import Rule
src = open(H + "tests/test_wazuh5.py").read(); ns = {"json": json}; exec("from build_wazuh5 import HEADS\n" + src[src.index("CH = "):src.index("FALCO = {")], ns); bad = 0; n = 0
def check(ok, name, more=""):
    global bad, n; n += 1; bad += not ok; print("  ok  " if ok else "  FAIL", name, "" if ok else more)
B = json.load(open(H + "rules/wazuh5/bundle.json")); det = {r["metadata"]["title"]: r["detection"] for r in B["rules"]}; at = {d["suffix"]: d for d in B["detectors"]}; name = {}
for p in glob.glob(H + "rules/sigma/*/*.yml"): name[Rule(p).d["title"]] = p.split("/")[-1][:-4]
Z = {name[t]: Rule(name[t], det=d, exact=True) for t, d in det.items()}; there = {name[t] for t in at["-windows"]["rules"]}; server = {name[t] for t in at["-server"]["rules"]}
# What the decoders of Wazuh 5.0.0 give. Tried with real records of auditd and with stored events of the list of programs
LIST = {"wazuh.integration.name": "wazuh-it-hygiene", "wazuh.agent.host.os.type": "linux", "event.action": "started", "event.type": ["start"]}
AUDIT = {"wazuh.integration.name": "auditd", "wazuh.agent.host.os.type": "linux", "event.action": "started", "event.type": ["start"], "user.name": "alice"}
SOURCES = {"auditd": (AUDIT, ("CommandLine", "Image")), "list of programs": (LIST, ("CommandLine",))}
jobs = [(r, k, e) for r, pair in ns["C"].items() for k, e in zip(("fire", "near miss"), pair)] + list(ns["X"]); jobs = [j for j in jobs if isinstance(j[2], dict) and "CommandLine" in j[2]]
event = lambda e, s: {**SOURCES[s][0], **{MAP[f]: e[f] for f in SOURCES[s][1] if f in e}}
got = {s: collections.defaultdict(collections.Counter) for s in SOURCES}
for s in SOURCES:
    for r, k, e in jobs: got[s][r][k] += Z[r].match(event(e, s))
total = collections.Counter((r, k) for r, k, _ in jobs)
check(set(NO_PARENT) <= there & server, "each of these rules is in the detector for servers AND in the one for the other index", str(set(NO_PARENT) - there))
check(all(got["auditd"][r]["fire"] == total[r, "fire"] > 0 for r in NO_PARENT), "auditd: all cases of these rules are found, also without the parent program", str({r: (got["auditd"][r]["fire"], total[r, "fire"]) for r in NO_PARENT}))
blind = {r for r in NO_PARENT if not got["list of programs"][r]["fire"]}; check(blind == {"proc_ai_worm_loader"}, "list of programs: only the loader rule finds nothing, it asks for the path of the program", str(blind))
full = lambda e: {MAP[f]: v for f, v in e.items() if f in MAP}
for s in SOURCES: x = [(r, sorted(m)) for r, k, e in jobs if (m := {z for z in there if z.startswith("proc_") and Z[z].match(event(e, s)) and not Z[z].match(full(e))})]; check(not x, f"{s}: in all {len(jobs)} cases, no alert that comes only because a field is missing", str(x[:5]))
# The other way round: a rule that stays out must have a reason, and the reason must be true
OUT = {"proc_command_too_long": "asks for a mark of our own decoder"}
for r in sorted({r for r, _, _ in jobs if r.startswith("proc_")} - set(NO_PARENT) - set(BOTH) - set(OUT)):
    a = got["auditd"][r]; check(a["fire"] < total[r, "fire"] or a["near miss"], f"{r} stays out: without the parent it " + ("raises false alerts" if a["near miss"] else "does not find its cases"), "it would work there: add it to NO_PARENT")
cmd = "claude --dangerously-skip-permissions"; hit = lambda **k: {z for z in there if Z[z].match({**LIST, "process.command_line": cmd, **k})}
check("proc_ai_cli_approvals_off" in hit(), "a program that runs is found once"); w = lambda k: k.replace("__", ".")
check(not hit(**{"event.action": "stopped", "event.type": ["end"]}) and not hit(**{"event.action": "process-modified", "event.type": ["change"]}), "the same program again, when it changes or ends: no second alert")
check(not any(hit(**{"event.type": x}) for x in (["access"], ["creation"], ["deletion"], ["change"], ["info"], ["connection", "start"])), "auditd writes the title of a program for each file that it opens: no alert for each file")
check(not {z for z in hit(**{"wazuh.agent.host.os.type": "windows"}) if z in NO_PARENT} and not {z for z in hit(**{"wazuh.integration.name": "windows"}) if z in NO_PARENT}, "the same words on a Windows computer: the server rules stay silent, Windows has its own rules")
decoy = ns["C"]["proc_decoy_account"][0]["CommandLine"]; check("proc_decoy_account" in hit(**{"process.command_line": decoy, "wazuh.agent.host.os.type": "windows"}) and "proc_decoy_account" not in hit(**{"process.command_line": decoy, "event.type": ["end"]}) and "proc_decoy_account" in hit(**{"process.command_line": decoy, "event.type": ["change"]}), "the decoy account is still found on Windows too, also in a changed service, but not again when the program ends")
check(all(Z[r].match({"process.command_line": e["CommandLine"], **({"process.executable": e["Image"]} if "Image" in e else {}), "event.dataset": "falco.ai", "wazuh.integration.name": "ai-attack-agents"}) for r, k, e in jobs if k == "fire" and r in NO_PARENT), "events of Falco: the exceptions change nothing")
two = [m for m in monitors() if m["name"].startswith(("AI agent is driving a shell", "AI attack-style comments"))]; src_ = lambda m: m["inputs"][0]["search"]
check(len(two) == 2 and all(set(src_(m)["indices"]) == {"wazuh-findings-v5-security*", "wazuh-findings-v5-system-activity*"} for m in two), "the two counting alarms read the findings of both indices")
key = lambda m: {k: v["terms"] for s in src_(m)["query"]["aggregations"]["by"]["composite"]["sources"] for k, v in s.items()}
check(all("return c == 'host' ? 'none' : c" in key(m)["container.name"]["script"]["source"] and DIFF["diff"] == src_(m)["query"]["aggregations"]["by"]["aggregations"]["diff"] for m in two), "Falco and auditd see the same command: one group, and it counts once")
check(len(B["detectors"]) == 3 and max(len(d["rules"]) for d in B["detectors"]) <= 50 and len(monitors()) <= 10, "no new detector and no new monitor")
print(f"RESULT {'PASS' if not bad else 'FAIL'} {n - bad} of {n}"); sys.exit(bool(bad))
