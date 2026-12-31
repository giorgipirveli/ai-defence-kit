#!/usr/bin/env python3
"""The cloud rules on the logs of real attacks. ThreatDefence published them with a label on each line: attacker, staff and so on (MIT licence). This package does not hold them.

  git clone https://github.com/ThreatDefence/agentic-attack-detections /tmp/td
  python3 tests/test_cloud.py --data /tmp/td/lab/datasets            our own evaluator, no server and no container
  python3 tests/test_cloud.py --data /tmp/td/lab/datasets --engine   also the decoders of this kit in the real engine of Wazuh 5.0.0 (docker, 512 MB, no network)

It prints for each rule how many lines of each label it finds, and stops with an error if a number is not the one of docs/cloud.md."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import collections as C, glob, gzip, json, sys, yaml
sys.dont_write_bytecode = True; sys.path.insert(0, H + "/tools"); from sigma_eval import Rule
if "--data" not in sys.argv: sys.exit(print("Nothing was tested. This test needs the published logs: see the top of this file"))
D = sys.argv[sys.argv.index("--data") + 1]; bad = 0
FILES = {"aws": "aws-stolen-credentials-intrusion/cloudtrail", "azure": "azure-stolen-service-principal-intrusion/events", "kubernetes": "kubernetes-stolen-service-account/events"}
WANT = {"aws_admin_role": {"attacker": 319}, "aws_key_copies_data": {"attacker": 12}, "aws_key_maps_rights": {"attacker": 192}, "aws_key_new_access": {"attacker": 6}, "aws_key_opens_door": {"attacker": 60}, "aws_key_runs_commands": {"attacker": 463, "responder": 3},
        "azure_vault_by_script": {"attacker": 149, "responder": 17}, "k8s_account_asks_rights": {"attacker": 3}, "k8s_account_gives_rights": {"attacker": 1}, "k8s_account_shell": {"attacker": 4, "ci": 18}, "k8s_account_token": {"attacker": 4}, "k8s_host_container": {"attacker": 1}}
def flat(o, p="", out=None):
    out = {} if out is None else out
    if isinstance(o, dict): [flat(v, f"{p}{k}.", out) for k, v in o.items()]
    elif isinstance(o, list): [flat(v, p, out) for v in o]
    elif p[:-1] in out: x = out[p[:-1]]; out[p[:-1]] = (x if isinstance(x, list) else [x]) + [o]
    else: out[p[:-1]] = o
    return out
def line(kind, e):
    """The real log line. The published Kubernetes lines have no longer the head of the format and the address of the request."""
    e = {k: v for k, v in e.items() if k != "label"}
    return json.dumps({"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "auditID": "x", **e} if kind == "kubernetes" else e)
def check(good, text, detail=""):
    global bad; bad += not good; print("ok  " if good else "FAIL", text, "" if good else detail)
rules = {p.split("/")[-1][:-4]: Rule(p) for p in glob.glob(H + "/rules/sigma/cloud/*.yml")}; found, logs = {}, {}
for kind, f in FILES.items():
    logs[kind] = [json.loads(l) for l in gzip.open(f"{D}/{f}.jsonl.gz", "rt")]
    for e in logs[kind]:
        x = flat(e)
        for n, r in rules.items():
            if r.match(x): found.setdefault(n, C.Counter())[e["label"]] += 1
for n in sorted(rules): check(dict(found.get(n, {})) == WANT.get(n, {}), f"{n:28} {dict(found.get(n, {})) or 'no line in these logs'}", f"expected {WANT.get(n, {})}")
if "--engine" in sys.argv:
    src = open(H + "/tests/test_wazuh5.py").read(); ns = {"__file__": H + "/tests/test_wazuh5.py"}; exec(src[src.index("import os; HOME_DIR"):src.index("CH = ")] + src[src.index("rules = {p.split"):src.index("def get(d, path)")], ns)
    get = lambda d, path: d if not path else get(d.get(path[0]), path[1:]) if isinstance(d, dict) else None
    eng = ns["Engine"](); FIELDS, WZ = ns["FIELDS"], {n: r for n, r in ns["WZ"].items() if n in rules}; got, stored = {}, C.Counter()
    for kind, ev in logs.items():
        for e in ev:
            if kind == "azure" and e["category"] == "AppServiceHTTPLogs": continue  # the web log of Azure: not one of the logs that the kit reads
            r = eng.post("/logtest", {"space": "test", "queue": 1, "location": "x", "event": line(kind, e), "trace_level": "NONE"}); out = (r[1].get("result") or {}).get("output") or {}
            if not get(out, ("event", "dataset")): continue
            stored[kind] += 1; x = {p: v for p, v in ((p, get(out, p.split("."))) for p in FIELDS) if v is not None}
            for n, z in WZ.items():
                if z.match(x): got.setdefault(n, C.Counter())[e["label"]] += 1
    for n in sorted(WANT): check(dict(got.get(n, {})) == WANT[n], f"Wazuh {n:28} {dict(got.get(n, {}))}", f"expected {WANT[n]}")
    check(all(stored[k] < len(v) / 2 for k, v in logs.items()), "Wazuh stores only what a rule can need: " + ", ".join(f"{stored[k]} of {len(v)} lines ({k})" for k, v in logs.items()))
print("RESULT", "PASS" if not bad else f"FAIL {bad}"); sys.exit(bool(bad))
