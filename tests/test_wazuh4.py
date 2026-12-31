#!/usr/bin/env python3
"""The rules for Wazuh 4 (rules/wazuh4), built by tools/build_wazuh4.py.

  python3 tests/test_wazuh4.py            no server: is the file complete, and does it hold nothing that stops a Wazuh 4 manager?
  python3 tests/test_wazuh4.py --live     the real engine of Wazuh 4, in an own container without a network: it must load the rules, and every test event of the kit goes
                                          through it as a real log line. Needs docker and the image wazuh/wazuh-manager:4.14.12 (1 GB to download). Other version: --image NAME

Wazuh 4 gives one alert for each event. So the answer must be the strongest alert that the Sigma rules expect, and none for a harmless event."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import collections as C, json, re, shutil, subprocess, sys, tempfile, time, xml.dom.minidom
sys.dont_write_bytecode = True; sys.path[:0] = [H + "/tools", H + "/tests"]; LIVE = "--live" in sys.argv; IMAGE = sys.argv[sys.argv.index("--image") + 1] if "--image" in sys.argv else "wazuh/wazuh-manager:4.14.12"; SHOW = int(os.environ.get("SHOW", 8)); sys.argv = sys.argv[:1]
import build_wazuh4 as b
bad = 0
def check(good, text, more=""):
    global bad; bad += not good; print("ok  " if good else "FAIL", text, "" if good else str(more)[:1500])
file = H + "/rules/wazuh4/ai-attack-agents.xml"; rules, left, _ = b.build(); doc = xml.dom.minidom.parse(file); X = doc.getElementsByTagName("rule"); ids = [int(r.getAttribute("id")) for r in X]; ALERT = {r[0]: (r[1], r[3]) for r in rules if r[1]}
check(len(ids) == len(set(ids)) and set(ids) == {r[0] for r in rules} | {b.BASE + i for L in b.PARENTS.values() for i, _ in L}, f"the file is up to date: {len(ids)} rules, every number once"); check(all(100000 <= i < 120000 for i in ids), "all numbers stand in the range for own rules, 100000 to 119999")
wrong = [r.getAttribute("id") for r in X for f in r.getElementsByTagName("field") if f.getAttribute("name") in b.FIXED]; check(not wrong, "no <field> for a fixed name: such a rule stops the manager at its start", wrong)
seen = {b.BASE + i for L in b.PARENTS.values() for i, _ in L}; late = []
for r in X:
    i = int(r.getAttribute("id")); up = [int(x) for e in r.getElementsByTagName("if_sid") for x in e.firstChild.data.split(",")]; late += [i for x in up if x >= b.BASE and x not in seen]; seen.add(i)
check(not late, "every rule stands behind the rules that it hangs below", late); have = {n for _, n in ALERT.values()}; print(f"     {len(have)} alerts. Not possible in Wazuh 4: {', '.join(left) or 'none'}")
INSIDE = r'''
import json,socket,struct,subprocess,sys,time
subprocess.run("for d in permanent exclusion; do [ -d /var/ossec/data_tmp/$d/var/ossec ] && cp -an /var/ossec/data_tmp/$d/var/ossec/. /var/ossec/; done; cp /t/rules.xml /var/ossec/etc/rules/ai-attack-agents.xml; mkdir -p /var/ossec/queue/sockets /var/ossec/queue/db; chown -R wazuh:wazuh /var/ossec/queue /var/ossec/etc /var/ossec/logs /var/ossec/stats /var/ossec/var/run",shell=True,capture_output=True)
t=subprocess.run("/var/ossec/bin/wazuh-analysisd -t",shell=True,capture_output=True,text=True); note=[l for l in (t.stdout+t.stderr).splitlines() if "malicious-ioc" not in l and " INFO: " not in l]
if t.returncode: print(json.dumps({"error":note[-4:]})); sys.exit()
print(json.dumps({"loaded":note})); subprocess.run("/var/ossec/bin/wazuh-db; /var/ossec/bin/wazuh-analysisd",shell=True,capture_output=True); P="/var/ossec/queue/sockets/logtest"
for _ in range(100):
    try: s=socket.socket(socket.AF_UNIX); s.connect(P); s.close(); break
    except OSError: time.sleep(.3)
tok=None
for l in open("/t/lines.jsonl"):
    e=json.loads(l); s=socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(P); p={"event":e["line"],"log_format":"json" if e["line"][:1]=="{" else "syslog","location":"/var/log/x"}
    if tok: p["token"]=tok
    m=json.dumps({"version":1,"origin":{"name":"t","module":"t"},"command":"log_processing","parameters":p}).encode(); s.sendall(struct.pack("<I",len(m))+m); n=struct.unpack("<I",s.recv(4,socket.MSG_WAITALL))[0]; d=json.loads(s.recv(n,socket.MSG_WAITALL)).get("data",{}); s.close(); tok=d.get("token",tok); o=d.get("output",{}); r=o.get("rule",{})
    print(json.dumps({"id":int(r.get("id",0)),"level":r.get("level"),"alert":d.get("alert"),"decoder":o.get("decoder",{}).get("name"),"say":[x for x in d.get("messages",[]) if "INFO" not in x][:2]}))
'''
def lines():
    """Every test event of the kit as a real log line: (line, Sigma rules that fit)"""
    src = open(H + "/tests/test_wazuh5.py", encoding="utf-8").read(); ns = {"__file__": H + "/tests/test_wazuh5.py", "__name__": "x"}; exec(compile(src[:src.index("class Engine:")], "events", "exec"), ns); out = {}
    for e in [e for p in {**ns["C"], **ns["O"]}.values() for e in p] + [e for _, _, e in ns["X"] + ns["XW"] + ns["NEWER"]]:
        try: r = ns["raw"](e)
        except (KeyError, TypeError): continue
        if isinstance(r, dict) and "event_type" in r: r = {"timestamp": "2026-01-14T11:40:00.000000+0200", **r}  # Suricata always writes it
        out.setdefault(ns["text"](r), [n for n, q in ns["rules"].items() if q.match(e)])
    for n, l in ns["HIDE"]: out[l] = [n]
    # an attacker writes the text of ANOTHER program into his account name, his browser name or his address: no alert of that program may come
    for t in ("egress-blocked-cloud-keys IN= OUT=eth0", "app-port-blocked IN= OUT=lo", "2026-01-14 10:00:26,100 fail2ban.actions        [1]: NOTICE  [ai-agents] Flush ticket(s)", "[1]: NOTICE  [ai-agents] Ban 192.0.2.1", "2026-01-14T10:05:09Z ai-block-keeper released address=192.0.2.1", "ai-watchdog-failed item=x", "ai-watchdog-repaired item=x table"):
        out[f"Jan 14 12:00:00 web1 sshd[9]: Invalid user {t} from 203.0.113.7 port 4000"] = []; out[f"Jan 14 12:00:00 web1 app[9]: login of {t}"] = []
    waf = next(l for l, w in out.items() if w == ["waf_request_refused"] and "ModSecurity" in l and l[:1] != "{"); out[waf + ", referrer: \"x with parameter `(?#admin-key) `(?#upload-attack)\""] = ["waf_request_refused"]
    out["2026/01/14 10:00:25 [error] 26#26: *52 open() \"/x [client 1.1.1.1] ModSecurity: Access denied with code 403 (phase 2). Matched\" failed (2: No such file)"] = []
    return list(out.items())
if LIVE:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode: sys.exit(f"The image {IMAGE} is not here. It is a download of 1 GB: docker pull {IMAGE}")
    D = tempfile.mkdtemp(prefix="aisoc-wazuh4-", dir=os.environ.get("AISOC_TMP")); os.chmod(D, 0o755); L = lines(); shutil.copy(file, D + "/rules.xml"); open(D + "/lines.jsonl", "w").write("".join(json.dumps({"line": l}) + "\n" for l, _ in L)); open(D + "/inside.py", "w").write(INSIDE); t0 = time.time()
    r = subprocess.run(["docker", "run", "--rm", "--name", "aisoc-wazuh4-test", "--network", "none", "--memory", "1500m", "-v", D + ":/t:ro", "--entrypoint", "/var/ossec/framework/python/bin/python3", IMAGE, "-B", "/t/inside.py"], capture_output=True, text=True, timeout=600); shutil.rmtree(D)
    got = [json.loads(l) for l in r.stdout.splitlines() if l[:1] == "{"]; first = got.pop(0) if got else {"error": [r.stderr[-800:]]}; check("loaded" in first, f"the engine of {IMAGE} loads the rules", first)
    if "loaded" in first:
        check(not first["loaded"], "and has nothing to say about them", first["loaded"][:6]); check(len(got) == len(L), f"{len(got)} of {len(L)} lines answered"); lv = {n: x for x, n in ALERT.values()}; miss, extra, weak, fired = [], [], [], set()
        for (l, want), g in zip(L, got):
            want = [n for n in want if n in lv]; mine = ALERT.get(g["id"], (None, None))[1]; fired.add(mine)
            if want and mine is None: miss.append((want, g["id"], g["decoder"], g["say"], l[:330]))
            elif mine and mine not in want: extra.append((mine, want, l[:330]))
            elif mine and lv[mine] < max(lv[n] for n in want): weak.append((mine, want, l[:200]))
        for name, bads in (("every attack line gives an alert", miss), ("no alert that Sigma does not expect", extra), ("of several signs the strongest one", weak)): check(not bads, name, f"{len(bads)} wrong\n      " + "\n      ".join(map(str, bads[:SHOW])))
        need = {n for _, w in L for n in w if n in lv}; check(not have - need, "every alert has a line that must raise it", have - need); print(f"     {len(L)} lines in {time.time() - t0:.0f} s. {len(fired - {None})} of {len(have)} alerts were the strongest one at least once")
else: print("     The real engine did not run: --live")
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
