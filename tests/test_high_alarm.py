#!/usr/bin/env python3
"""The alarm for every finding of the level high, and for logins with the decoy account. No server: query, groups and window are read from the monitor that we ship."""
import copy, fnmatch, glob, json, os, sys; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools")
import build_wazuh5 as bw; from sigma_eval import Rule
B, M = json.load(open(H + "/rules/wazuh5/bundle.json")), next(m for m in json.load(open(H + "/rules/wazuh5/monitors.json")) if m["name"] == bw.STRONG)
S = M["inputs"][0]["search"]; FLT = S["query"]["query"]["bool"]["filter"]; KEYS = S["query"]["aggregations"]["by"]["composite"]["sources"]; WINDOW = int(FLT[0]["range"]["@timestamp"]["gte"].split("-")[-1][:-1]) * 60; bad = 0
def ok(name, good, note=""): global bad; bad += not good; print("ok  " if good else "FAIL", name, "" if good else note)
def hit(q, e):  # the kinds of filter that this monitor uses. Another kind stops the test
    (k, v), = q.items()
    if k == "bool":
        n = sum(hit(x, e) for x in v.get("should", [])); assert not v.get("should") or v["minimum_should_match"] == 1
        return all(hit(x, e) for x in v.get("filter", [])) and not any(hit(x, e) for x in v.get("must_not", [])) and (n > 0 or not v.get("should"))
    (f, x), = v.items(); val = e.get(f)
    if k == "terms": return val in x
    if k == "wildcard": assert x["case_insensitive"]; return val is not None and fnmatch.fnmatchcase(val.lower(), x["value"].replace("\\\\", "[\\]").lower())
    raise AssertionError(k)
def group(e):
    out = []
    for s in KEYS:
        (f, how), = s.items(); sc = how["terms"]["script"]
        if "params" in sc: assert "params.high.contains(t) ? t : '" + bw.DECOY_LOGIN + "'" in sc["source"]; out.append(e.get(f) if e.get(f) in sc["params"]["high"] else bw.DECOY_LOGIN)
        elif f == "wazuh.agent.id": assert sc["source"] == bw.SERVER["source"]; out.append(":".join([e.get(f, "none"), *([e["wazuh.agent.name"]] if "wazuh.agent.name" in e else [])]))
        else: assert f"doc['{f}'].value : 'none'" in sc["source"]; out.append(e.get(f, "none"))
    return tuple(out)
def alarms(events): return {group(e) for e in events if hit(FLT[1], e)}
F = lambda title, ip="198.51.100.7", agent="001", **k: {"wazuh.rule.title": title, "source.ip": ip, "wazuh.agent.id": agent, **k}  # a finding
L = lambda **k: {k_.replace("__", "."): v for k_, v in {"source__ip": "198.51.100.7", "wazuh__agent__id": "001", **k}.items()}       # an event of a login
high, rest = [[r["metadata"]["title"] for r in B["rules"] if (r["level"] in ("high", "critical")) == x] for x in (True, False)]
silent = [t for t in high if alarms([F(t)]) != {(t, "001", "198.51.100.7")}]; ok(f"each of the {len(high)} rules of the level high raises an alarm with its own name", high and not silent, silent)
ok("no address and no server in the finding: it still raises the alarm", alarms([{"wazuh.rule.title": high[0]}]) == {(high[0], "none", "none")})
ok("the alarm names the server with number and name", alarms([F(high[0], **{"wazuh.agent.name": "web1"})]) == {(high[0], "001:web1", "198.51.100.7")})
loud = [t for t in rest if alarms([F(t)])]; ok(f"none of the {len(rest)} other rules does", not loud, loud)
ok("a high finding of Wazuh itself, for example a missing update: silent", not alarms([F("Vulnerability found in a package", **{"wazuh.rule.level": "high"})]))
def stops(b, ms):
    try: bw.alarms(b, ms); return ""
    except SystemExit as e: return str(e)
new = copy.deepcopy(B); new["rules"].append({"metadata": {"title": "A new high rule"}, "level": "high"}); ok("a new high rule that is not in the monitor stops the build", "A new high rule" in stops(new, [M]) and not stops(B, [M]))
ok("a build without this monitor stops", "is missing" in stops(B, []))
ix = {d["index"].replace("events", "findings") for d in B["detectors"] if set(d["rules"]) & set(high)} | {d["index"] for d in B["detectors"]}; ok(f"the monitor reads all {len(ix)} indices of our detectors and findings", all(any(fnmatch.fnmatchcase(i, p) for p in S["indices"]) for i in ix), ix)
# ---- the decoy account. The Sigma rule is the measure: the monitor must see each spelling that the rule sees
D = bw.DECOY; R = Rule(H + "/rules/sigma/identity/auth_decoy_account.yml"); names = [D, D.upper(), "CORP\\" + D, "corp.example\\" + D.capitalize(), D + "@corp.example", D.upper() + "@CORP"]; near = [D + "-old", "x" + D, "backup", "", "CORP\\" + D + "2", "a@" + D]
for f in ("user.name", "user.target.name", "user.effective.name"): got = [n for n in names + near if alarms([L(**{f.replace(".", "__"): n})])]; ok(f"decoy account in {f}: {len(names)} spellings raise the alarm, {len(near)} similar names do not", got == names, got)
ok("the Sigma rule for Splunk sees the same names", [n for n in names + near if R.match({"User": n})] == names)
login = L(user__name=D); ok("the alarm of such a login has a name of its own", alarms([login]) == {(bw.DECOY_LOGIN, "001", "198.51.100.7")})
ok("the finding of a rule of Wazuh for the same login makes no second alarm", len(alarms([login, {**login, "wazuh.rule.title": "sshd: authentication failed"}])) == 1)
ok("a program, a file or a changed account with this name is no login", not any(alarms([{**login, "event.category": c}]) for c in ("process", "file", "iam")))
# ---- a flood, and findings that come late
ok("72 findings of one rule, one address, one server: one alarm", len(alarms([F(high[0])] * 72)) == 1)
ok("two addresses: two alarms", len(alarms([F(high[0]), F(high[0], ip="198.51.100.8")])) == 2)
def seen(late, second): return any(second <= run and second + late <= run <= second + WINDOW for run in range(0, 3 * WINDOW, 60))  # one run a minute. A finding has the time of its event, but it is in the index only `late` seconds after that
most = max(l for l in range(0, WINDOW) if all(seen(l, s) for s in range(60, 120))); ok(f"a finding may come {most} seconds late and is still seen. Seen in our lab: up to 100", most >= 500, most)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
