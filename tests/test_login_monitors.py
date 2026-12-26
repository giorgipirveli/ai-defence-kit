#!/usr/bin/env python3
"""The two counting alarms for an intruder on SSH, on made-up sessions. No server: filter, group and limit are read from the monitors that we ship.

  python3 tests/test_login_monitors.py                 made-up sessions, with commands from the documentation of the tools
  python3 tests/test_login_monitors.py falco.json...    your own recordings (JSON lines of Falco with every command of a login). Prints counts only, no commands"""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import datetime, fnmatch, json, sys; sys.path.insert(0, H + "/tools")
from build_wazuh5 import CALLS, OWN, PORT, monitors
M = {m["name"]: m for m in monitors()}
def hit(q, e):  # the few kinds of filter that the two monitors use
    (k, v), = q.items()
    if k == "bool": return all(hit(x, e) for x in v.get("filter", [])) and not any(hit(x, e) for x in v.get("must_not", [])) and (not v.get("should") or any(hit(x, e) for x in v["should"]))
    (f, x), = v.items(); val = e.get(f)
    if isinstance(val, list): return any(hit(q, {f: y}) for y in val)  # a long text in pieces: any piece counts
    return val is not None and {"prefix": lambda: val.startswith(x), "term": lambda: val == x, "terms": lambda: val in x, "wildcard": lambda: fnmatch.fnmatchcase(val, x["value"])}[k]()
def store(e):
    """As our decoder does it: Wazuh 5.0.0 does not index a text above 4,096 characters, so the decoder stores it in pieces (long() in tools/build_wazuh5.py)."""
    cut = lambda s: [s[i:i + 1000] for i in range(0, len(s), 1000)]; return {k: cut(v) + cut(v[500:]) if isinstance(v, str) and len(v) > 4096 else v for k, v in e.items()}
def command(e, script):
    """What the script of the monitor counts: the end of the command, or for a command in pieces the event itself. OpenSearch gives a script the pieces sorted and each text once."""
    c = e["process.command_line"]; c = sorted(set(c)) if isinstance(c, list) else [c]
    return ("event", id(e)) if len(c) > 1 and "size() == 1" in script else c[0].strip()[-60:]
def best(name, events):
    """Most different commands, and most tunnel connections, of one account in one window: (commands, tunnels, alarm)."""
    q = M[name]["inputs"][0]["search"]["query"]; flt = q["query"]["bool"]["filter"]; w = int(flt[0]["range"]["@timestamp"]["gte"].split("-")[-1][:-1]) * 60; sub = q["aggregations"]["by"]["aggregations"]; by, top = {}, (0, 0, False)
    limit = int(M[name]["triggers"][0]["bucket_level_trigger"]["condition"]["script"]["source"].split(">=")[1].split()[0])
    script = sub["diff"]["cardinality"]["script"]["source"]
    for e in sorted(map(store, events), key=lambda e: e["t"]):
        if not all(hit(x, e) for x in flt[1:]): continue
        g = by.setdefault((e.get("user.name", "none"), e.get("container.name", "none")), []); g.append(e); g[:] = [x for x in g if x["t"] > e["t"] - w]
        n = len({command(x, script) for x in g}); t = sum("tunnel" in sub and hit(sub["tunnel"]["filter"], x) for x in g); top = max(top, (n, t, n >= limit or t >= 1), key=lambda x: (x[2], x[0]))
    return top
def E(t, cmd, user="alice", port=False, exe="/usr/bin/curl"): return {"t": t, "process.command_line": cmd, "user.name": user, "process.executable": exe, "container.name": "host", **({"rule.name": "app-port-from-login"} if port else {})}
def both(t, cmd, user="alice"): return [E(t, cmd, user), E(t, cmd, user, True)]  # one program start in the record, one connection from Falco
U = "http://127.0.0.1:3000/"
CASES = [  # name, events, alarm for many calls, alarm for the application port
 ("attack: 15 different calls to the application in half a second", [x for i in range(15) for x in both(i * .03, f"curl -s -m 10 {U}page{i}")], True, True),
 ("attack: slowly, one call every 100 seconds", [x for i in range(12) for x in both(i * 100, f"curl -s {U}page{i}")], False, True),
 ("attack: 12 calls to other servers", [E(i, f"curl -s http://192.0.2.{i}/") for i in range(12)], True, False),
 ("attack: 12 calls, each with the same 5,000 characters of filler text", [E(i, f"curl -s http://192.0.2.{i}/ -H 'X: {'a' * 5000}'") for i in range(12)], True, False),
 ("tunnel: one connection", [E(0, "sshd-session", port=True, exe="/usr/lib/openssh/sshd-session")], False, True),
 ("administrator waits for a restart: 60 times the same call", [x for i in range(60) for x in both(i, f"curl -sf {U}health")], False, False),
 ("administrator tests by hand: 4 different calls", [x for i, c in enumerate(("curl -s ", "curl -sI ", "curl -v ", "wget -qO- ")) for x in both(i * 20, c + U)], False, False),
 ("administrator downloads 6 packages", [E(i * 5, f"wget https://example.org/p{i}.deb") for i in range(6)], False, False),
 ("Ansible: 60 different programs in 2 seconds", [E(i / 30, f"/bin/sh -c '/usr/bin/python3 /home/u/.ansible/tmp/ansible-tmp-{i}/AnsiballZ_setup.py && sleep 0'", "deploy", exe="/usr/bin/dash") for i in range(60)], False, False),
 ("Ansible waits for the application: 8 tries of the module uri, each from a new folder", [E(i * 5, f"python3 /home/u/.ansible/tmp/ansible-tmp-17684712{i}.196306-1034-2571133753{i}/AnsiballZ_uri.py", "deploy", True, "/usr/bin/python3.12") for i in range(8)], False, False),
 ("test after a release, by an account on the list OWN", [x for i in range(20) for x in both(i, f"curl -sf {U}page{i}", OWN[0])], False, False),
 ("three administrators, 4 different calls each", [x for u in ("a", "b", "c") for i in range(4) for x in both(i, f"curl -s {U}{u}{i}", u)], False, False)]
def load(p):
    out = []
    for l in open(p, errors="replace"):
        try: e = json.loads(l); f = e["output_fields"]
        except (ValueError, KeyError): continue
        out.append({"t": datetime.datetime.fromisoformat(e["time"][:26].rstrip("Z") + "+00:00").timestamp(), "process.command_line": f.get("proc.cmdline") or "", "user.name": f.get("user.name") or "none", "process.executable": f.get("proc.exepath") or "", "container.name": f.get("container.name") or "none", **({"rule.name": "app-port-from-login"} if e["rule"] == "AISOC application port used from a login" else {})})
    return out
if __name__ == "__main__":
    if sys.argv[1:]:
        for p in sys.argv[1:]: ev = load(p); print(f"{p}: {len(ev)} events", *(f"| {n.split(':')[0]}: most {best(n, ev)[0]} different, {best(n, ev)[1]} tunnel connections, alarm {best(n, ev)[2]}" for n in (CALLS, PORT)))
        sys.exit()
    bad = 0
    for n, ev, a, b in CASES: got = best(CALLS, ev), best(PORT, ev); ok = (got[0][2], got[1][2]) == (a, b); bad += not ok; print("ok  " if ok else "FAIL", n, got)
    print(f"{len(CASES) - bad}/{len(CASES)} sessions correct"); sys.exit(bad > 0)
