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
file = H + "/rules/wazuh4/ai-attack-agents.xml"; rules, left, _ = b.build(); doc = xml.dom.minidom.parse(file); X = doc.getElementsByTagName("rule"); ids = [int(r.getAttribute("id")) for r in X]; joined = b.counting(rules, b.techniques())[1]; ALERT = {**{r[0]: (r[1], r[3]) for r in rules if r[1]}, **{i: x for i, x in joined.items() if x[0] > 1}}
OWN = {b.BASE + i for L in b.PARENTS.values() for i, _ in L} | {b.BASE + x[0] for x in b.COUNTED + b.COUNTS + b.LINES} | set(joined)
check(len(ids) == len(set(ids)) and set(ids) == {r[0] for r in rules} | OWN, f"the file is up to date: {len(ids)} rules, every number once"); check(all(100000 <= i < 120000 for i in ids), "all numbers stand in the range for own rules, 100000 to 119999")
wrong = [r.getAttribute("id") for r in X for f in r.getElementsByTagName("field") if f.getAttribute("name") in b.FIXED]; check(not wrong, "no <field> for a fixed name: such a rule stops the manager at its start", wrong)
groups = {g for r in X for e in r.getElementsByTagName("group") for g in e.firstChild.data.split(",") if g}; check(not (lost := [x[1] for x in b.COUNTS if x[4] != "waf_json" and "ai_" + x[4] not in groups]), "every counting alarm counts something that exists", lost)
seen = {b.BASE + i for L in b.PARENTS.values() for i, _ in L}; late = []
for r in X:
    i = int(r.getAttribute("id")); up = [int(x) for e in r.getElementsByTagName("if_sid") for x in e.firstChild.data.split(",")]; late += [i for x in up if x >= b.BASE and x not in seen]; seen.add(i)
check(not late, "every rule stands behind the rules that it hangs below", late); have = {n for _, n in ALERT.values()}; print(f"     {len(have)} alerts. Not possible in Wazuh 4: {', '.join(left) or 'none'}")
INSIDE = r'''
import json,os,socket,struct,subprocess,sys,time
subprocess.run("for d in permanent exclusion; do [ -d /var/ossec/data_tmp/$d/var/ossec ] && cp -an /var/ossec/data_tmp/$d/var/ossec/. /var/ossec/; done; cp /t/rules.xml /var/ossec/etc/rules/ai-attack-agents.xml; mkdir -p /var/ossec/queue/sockets /var/ossec/queue/db /var/ossec/logs/alerts; chown -R wazuh:wazuh /var/ossec/queue /var/ossec/etc /var/ossec/logs /var/ossec/stats /var/ossec/var/run",shell=True,capture_output=True)
t=subprocess.run("/var/ossec/bin/wazuh-analysisd -t",shell=True,capture_output=True,text=True); note=[l for l in (t.stdout+t.stderr).splitlines() if "malicious-ioc" not in l and " INFO: " not in l]
if t.returncode: print(json.dumps({"error":note[-4:]})); sys.exit()
print(json.dumps({"loaded":note})); subprocess.run("/var/ossec/bin/wazuh-db; /var/ossec/bin/wazuh-analysisd",shell=True,capture_output=True); P="/var/ossec/queue/sockets/logtest"
for _ in range(100):
    try: s=socket.socket(socket.AF_UNIX); s.connect(P); s.close(); break
    except OSError: time.sleep(.3)
tok=None
for l in open("/t/lines.jsonl"):
    e=json.loads(l)
    if e.get("new"): tok=None
    tok_was=tok; s=socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(P); p={"event":e["line"],"log_format":"json" if e["line"][:1]=="{" else "syslog","location":"/var/log/x"}
    if tok: p["token"]=tok
    t1=time.time()
    m=json.dumps({"version":1,"origin":{"name":"t","module":"t"},"command":"log_processing","parameters":p}).encode(); s.sendall(struct.pack("<I",len(m))+m); n=struct.unpack("<I",s.recv(4,socket.MSG_WAITALL))[0]; d=json.loads(s.recv(n,socket.MSG_WAITALL)).get("data",{}); s.close(); tok=d.get("token",tok); o=d.get("output",{}); r=o.get("rule",{})
    print(json.dumps({"ms":(time.time()-t1)*1000 if e.get("line","")[:1]=="{" and tok_was else 0,"id":int(r.get("id",0)),"level":r.get("level"),"alert":d.get("alert"),"decoder":o.get("decoder",{}).get("name"),"say":[x for x in d.get("messages",[]) if "INFO" not in x][:2]}))
# Windows events: logtest does not know their decoder. So they go into the queue of the manager, as an agent sends them, and the answer stands in the file of alerts
if os.path.exists("/t/windows.jsonl"):
    s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.connect("/var/ossec/queue/sockets/queue"); W=[json.loads(l) for l in open("/t/windows.jsonl")]
    for e in W: s.send(("f:[001] (pc1) any->EventChannel:"+e["line"]).encode()); time.sleep(.004)
    seen={}; end=time.time()+20
    while time.time()<end and W[-1]["n"] not in seen:
        time.sleep(1); seen={}
        for l in open("/var/ossec/logs/alerts/alerts.json"):
            try: a=json.loads(l); seen[int(a["data"]["win"]["system"]["eventRecordID"])]=int(a["rule"]["id"])
            except (ValueError,LookupError): pass
    print(json.dumps({"windows":[seen.get(e["n"],0) for e in W]}))
'''
def windows():
    """Events of Windows as an agent of Wazuh 4 sends them: (line, rules that fit). Each start of a program two times: from Sysmon, and from the security log (4688)"""
    from xml.sax.saxutils import escape
    src = open(H + "/tests/test_wazuh5.py", encoding="utf-8").read(); ns = {"__file__": H + "/tests/test_wazuh5.py", "__name__": "x"}; exec(compile(src[:src.index("class Engine:")], "events", "exec"), ns)
    R = {os.path.basename(p)[:-4]: b.Rule(p) for p in b.glob.glob(H + "/rules/sigma/windows/*.yml")}; R |= {"windows_" + n: b.Rule(f"{H}/rules/sigma/host/{n}.yml") for n in b.SHARED}; out = []
    E = [e for n, p in {**ns["O"], **ns["C"]}.items() if n in R or n in b.SHARED for e in p] + [e for n, _, e in ns["X"] + ns["XW"] + ns["NEWER"] if n in R or n in b.SHARED]
    E += [{"CommandLine": c, "Image": r"C:\Windows\System32\cmd.exe"} for c in (r"C:\Windows\System32\notepad.exe C:\Users\bob\a.txt", "powershell -NoProfile Get-Date", r'"C:\Program Files\App\app.exe" --update')]
    def event(n, eid, channel, provider, level, d): return json.dumps({"Message": "x", "Event": f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}' Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/><EventID>{eid}</EventID><Version>5</Version><Level>{level}</Level><Task>1</Task><Opcode>0</Opcode><Keywords>{'0x8020000000000000' if eid == 4688 else '0x8000000000000000'}</Keywords><TimeCreated SystemTime='2026-01-14T10:00:00.1234567Z'/><EventRecordID>{n}</EventRecordID><Correlation/><Execution ProcessID='1' ThreadID='2'/><Channel>{channel}</Channel><Computer>pc1</Computer><Security UserID='S-1-5-18'/></System><EventData>" + "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in d.items() if v) + "</EventData></Event>"})
    seen = set()
    for e in E:
        k = {x: v for x, v in e.items() if x in ("CommandLine", "Image", "ParentImage", "ParentCommandLine", "TargetFilename", "User")}
        if not k or str(sorted(k.items())) in seen or len(str(k)) > 6000 or any(ord(c) < 32 and c not in "\n\t" for v in k.values() for c in str(v)): continue
        seen.add(str(sorted(k.items()))); kind = "winfile" if "TargetFilename" in k else "win"; fits = lambda e: [n for n, r in R.items() if ("winfile" if r.d["logsource"]["category"] == "file_event" else "win") == kind and r.match(e)]
        out.append((event(len(out) + 1, 11 if kind == "winfile" else 1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", 4, k), fits(k)))
        if kind == "win" and "CommandLine" in k:
            z = {x: v for x, v in k.items() if x in ("CommandLine", "Image", "ParentImage")}; out.append((event(len(out) + 1, 4688, "Security", "Microsoft-Windows-Security-Auditing", 0, {{"Image": "NewProcessName", "ParentImage": "ParentProcessName"}.get(x, x): v for x, v in z.items()}), fits(z)))
    return out
def stories():
    """Several lines one after the other: (name, lines, number of the alarm that must come, or None). Each attack has an honest twin"""
    W = lambda uri, ip, method="GET", status=200, ua="curl/8.18.0", **k: json.dumps({"time": "2026-01-14T10:00:00+00:00", "src_ip": ip, "method": method, "uri": uri, "uri_decoded": uri, "args": "", "status": status, "ua": ua, "accept_language": "" if ua[:3] != "Moz" else "en", "sec_ch_ua": "", "sec_fetch_mode": "" if ua[:3] != "Moz" else "navigate", "content_type": "application/json", **k})
    F = lambda cmd, user="bob", rule="AISOC AI-style shell command", box="host", exe="/usr/bin/bash": json.dumps({"rule": rule, "output_fields": {"user.name": user, "container.name": box, "proc.cmdline": cmd, "proc.exepath": exe, "proc.pexepath": "/usr/bin/bash", "proc.pcmdline": "bash"}})
    N = lambda ip, n=7: f'2026/01/14 10:00:2{n} [error] 26#26: *52 [client {ip}] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge\' with parameter `5\' against variable `TX:X\'", client: {ip}, server: shop, request: "GET /?a={n} HTTP/1.1", host: "shop"'
    CH = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"; no = lambda ip, i=0, **k: W(f"/search{i}", ip, status=403, waf="blocked", **k); login = lambda ip: W("/rest/user/login", ip, "POST")
    return [("a program counts through the records", [W(f"/api/Orders/{i}", "198.51.100.1") for i in range(12)], 58), ("a program reads the same record again and again", [W("/api/Orders/5", "198.51.100.2") for _ in range(14)], None), ("a program that calls itself a browser counts through the records", [W(f"/api/Orders/{i}", "198.51.100.24", ua=CH, accept_language="", sec_fetch_mode="") for i in range(12)], 58), ("the numbers are written in another way", [W((f"/api/Orders/%3{i % 10}%3{i // 10}", f"/api/Orders%2F{i}", f"/api/Orders/{i}/%2e", f"/api/Orders/{i};a=b")[i % 4], "198.51.100.29") for i in range(12)], 58), ("the same with the headers of Node", [W(f"/api/Orders/{i}", "198.51.100.25", ua=CH, accept_language="*", sec_fetch_mode="cors") for i in range(12)], 58), ("a person with a browser reads many records", [W(f"/api/Orders/{i}", "198.51.100.3", ua=CH) for i in range(14)], None),
            ("a program reads pages without a number", [W(f"/page/a{i}b", "198.51.100.4") for i in range(14)], None), ("many programs read one record each", [W(f"/api/Orders/{i}", f"198.51.100.{20 + i}") for i in range(14)], None), ("a program asks for records that do not exist", [W(f"/api/Orders/{i}", "198.51.100.5", status=404) for i in range(14)], None),
            ("an AI agent drives a shell", [F(f"bash -c echo '=== step {i} ==='; ls /srv/{i} 2>/dev/null | head -5") for i in range(8)], 50), ("the same script every minute", [F("bash -c echo '=== disk ==='; df -h 2>/dev/null | head -5", "eve") for _ in range(9)], None), ("one command each of eight users", [F(f"bash -c echo '=== step {i} ==='; ls 2>/dev/null | head -5", f"u{i}") for i in range(8)], None),
            ("an AI agent explains its steps", [F(f"bash -c # Step {i}: look at the folder\nls /srv/{i}", "carol") for i in range(6)], 51), ("a script client changes things", [W(f"/api/Cards/{i}", "198.51.100.6", "POST", 201) for i in range(4)], 52), ("two changes, then ordinary reading", [W(f"/api/Cards/{i}", "198.51.100.7", "POST", 201) for i in range(2)] + [W("/about", "198.51.100.7") for _ in range(6)], None),
            ("the web firewall refuses one address", [no("198.51.100.8", i) for i in range(6)], 53), ("the web firewall refuses six addresses", [no(f"198.51.100.{60 + i}") for i in range(6)], None), ("the web firewall refuses, error log", [N("198.51.100.9", i) for i in range(6)], 54), ("six refusals that name somebody else as the visitor", [N("198.51.100.9", i).replace("against", f", client: 203.0.113.50, server: x against") for i in range(6)], None), ("the same in capital letters", [N("198.51.100.9", i).replace("against", f", CLIENT: 203.0.113.50, server: x against") for i in range(6)], None), ("a false address, and nginx cut the line", [N("198.51.100.9", i).replace("against", f", client: 203.0.113.50, server: x against").split("), client: ")[0].rsplit(", client: 198", 1)[0] for i in range(6)], None),
            ("a false address that is only a word", [N("198.51.100.9", i).replace("against", ", client: x, against") for i in range(6)], None), ("nginx cut the line inside the real address", [N("198.51.100.28", i).split(".28, server")[0] for i in range(6)], None), ("a false address, written as another firewall writes it", [N("198.51.100.9", i).replace("against", "NAXSI_FMT: ip=203.0.113.50&server=a&uri=/&learning=0&vers=1&total_processed=1&total_blocked=1&block=0&cscore0=a&score0=8& against") for i in range(6)], None), ("nginx cut the line, no other address", [N("198.51.100.26", i).rsplit(", client: 198", 1)[0] for i in range(6)], None), ("the visitor writes his own address once more", [N("198.51.100.27", i).replace("against", ", client: 198.51.100.27, against") for i in range(6)], 54), ("a false address behind the real one", [N("198.51.100.14", i).replace("/?a=", "/?b=, client: 203.0.113.50, &a=") for i in range(6)], None), ("error log, six addresses", [N(f"198.51.100.{70 + i}") for i in range(6)], None),
            ("many calls with curl", [F(f"curl -s http://192.0.2.1/{i}", "dave", "AISOC record", exe="/usr/bin/curl") for i in range(12)], 55), ("health checks of twelve containers", [F(f"curl -f http://localhost:{8000 + i}/health", "root", "AISOC record", f"box{i}", "/usr/bin/curl") for i in range(12)], None), ("around the web server", [F(f"curl http://127.0.0.1:3000/{i}", "frank", "AISOC application port used from a login", exe="/usr/bin/curl") for i in range(6)], 56),
            ("one account wants records of others", [W(f"/rest/basket/{i}", f"198.51.100.{80 + i}", status=403, deny="owner", acct="a1b2c3d4e5f60718") for i in range(4)], 57), ("three accounts, one refusal each", [W(f"/rest/basket/{i}", f"198.51.100.{90 + i}", status=403, deny="owner", acct=f"{i}1b2c3d4e5f60718") for i in range(4)], None),
            ("refusals, then a login", [no("198.51.100.10", i) for i in range(5)] + [login("198.51.100.10")], (53, 59)), ("an attack text, then a login", [W("/item", "198.51.100.21", args="id=1%27+union+select+1,password", status=403, waf="blocked"), login("198.51.100.21")], 61), ("a scanner, then a login of somebody else", [W("/", "198.51.100.22", ua="sqlmap/1.9"), login("198.51.100.23")], None), ("three refusals, then a login", [no("198.51.100.15", i) for i in range(3)] + [login("198.51.100.15")], None), ("a decoy, then a login", [W("/internal-backup-7f3a", "198.51.100.16", decoy="path"), login("198.51.100.16")], 60), ("a decoy of somebody else, then a login", [W("/internal-backup-7f3a", "198.51.100.17", decoy="path"), login("198.51.100.18")], None), ("a decoy, then a login without a name of a program", [W("/internal-backup-7f3a", "198.51.100.19", decoy="path"), W("/rest/user/login", "198.51.100.19", "POST", ua=CH, accept_language="", sec_fetch_mode="")], 60), ("a login without an attack", [login("198.51.100.11")], None), ("one refusal, then a login", [no("198.51.100.12"), login("198.51.100.12")], None), ("refusals of others, then a login", [no(f"198.51.100.{100 + i}") for i in range(6)] + [login("198.51.100.13")], None)]
HOSTILE = ["/api/1" + ";" * 3000 + "/a", "/api/1" + ";." * 1500 + "/a", "/api/1" + "/." * 1500 + "a", "/1" * 1500 + "a", "/api/1" + ";a.%2e" * 600 + "/a"]  # addresses that keep a careless pattern busy
def lines():
    """Every test event of the kit as a real log line: (line, Sigma rules that fit)"""
    src = open(H + "/tests/test_wazuh5.py", encoding="utf-8").read(); ns = {"__file__": H + "/tests/test_wazuh5.py", "__name__": "x"}; exec(compile(src[:src.index("class Engine:")], "events", "exec"), ns); out = {}
    for e in [e for p in {**ns["C"], **ns["O"]}.values() for e in p] + [e for _, _, e in ns["X"] + ns["XW"] + ns["NEWER"]]:
        try: r = ns["raw"](e)
        except (KeyError, TypeError): continue
        if isinstance(r, dict) and "event_type" in r: r = {"timestamp": "2026-01-14T11:40:00.000000+0200", **r}  # Suricata always writes it
        out.setdefault(ns["text"](r), [n for n, q in ns["rules"].items() if q.match(e)])
    for n, l in ns["HIDE"]: out[l] = [n]
    admin = ns["WAFJ"]("blocked-admin", uri="/login").replace('"status":403', '"status":418')
    out[admin] = ["waf_admin_from_outside"]
    out[admin.replace('"blocked-admin"', '""')] = []
    # an attacker writes the text of ANOTHER program into his account name, his browser name or his address: no alert of that program may come
    for t in ("egress-blocked-cloud-keys IN= OUT=eth0", "app-port-blocked IN= OUT=lo", "2026-01-14 10:00:26,100 fail2ban.actions        [1]: NOTICE  [ai-agents] Flush ticket(s)", "[1]: NOTICE  [ai-agents] Ban 192.0.2.1", "2026-01-14T10:05:09Z ai-block-keeper released address=192.0.2.1", "ai-watchdog-failed item=x", "ai-watchdog-repaired item=x table"):
        out[f"Jan 14 12:00:00 web1 sshd[9]: Invalid user {t} from 203.0.113.7 port 4000"] = []; out[f"Jan 14 12:00:00 web1 app[9]: login of {t}"] = []
    waf = next(l for l, w in out.items() if w == ["waf_request_refused"] and "ModSecurity" in l and l[:1] != "{"); out[waf + ", referrer: \"x with parameter `(?#admin-key) `(?#upload-attack)\""] = ["waf_request_refused"]
    out["2026/01/14 10:00:25 [error] 26#26: *52 open() \"/x [client 1.1.1.1] ModSecurity: Access denied with code 403 (phase 2). Matched\" failed (2: No such file)"] = []
    for u in HOSTILE: out[json.dumps({"time": "2026-01-14T10:00:00+00:00", "src_ip": "198.51.100.30", "method": "GET", "uri": u, "uri_decoded": u, "args": "", "status": 200, "ua": "curl/8.18.0", "accept_language": "", "sec_ch_ua": "", "sec_fetch_mode": "", "content_type": ""})] = None
    for c in ("cat a | head; " * 600, "find " * 1600, "ls find " * 900 + "wazuh", "curl " * 1600, "echo --- " * 900, "'" * 8000, "sh -c " * 1300, "which " * 1300, "which wazuh" * 700, "for a in " * 900, "for a in " + "wazuh " * 1300, "for a in " + "wazuh a" * 1100 + ";", "wazuh" * 1600, "wazuh-" * 1300, "ls " * 2000 + "/var/ossec " * 200 + " 2>", "1514 " * 1600): out[json.dumps({"rule": "AISOC AI-style shell command", "output_fields": {"user.name": "bob", "container.name": "host", "proc.cmdline": c, "proc.exepath": "/usr/bin/bash", "proc.pexepath": "/usr/bin/bash", "proc.pcmdline": c}})] = None
    return list(out.items())
if LIVE:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode: sys.exit(f"The image {IMAGE} is not here. It is a download of 1 GB: docker pull {IMAGE}")
    D = tempfile.mkdtemp(prefix="aisoc-wazuh4-", dir=os.environ.get("AISOC_TMP")); os.chmod(D, 0o755); L = lines(); shutil.copy(file, D + "/rules.xml"); open(D + "/lines.jsonl", "w").write("".join(json.dumps({"line": l}) + "\n" for l, _ in L)); open(D + "/inside.py", "w").write(INSIDE); WIN = windows(); open(D + "/windows.jsonl", "w").write("".join(json.dumps({"n": i + 1, "line": l}) + "\n" for i, (l, _) in enumerate(WIN))); t0 = time.time(); T = stories(); first_story = len(L); open(D + "/lines.jsonl", "a").write("".join(json.dumps({"line": l, "new": i == 0 and k == 0}) + "\n" for i, (_, q, _) in enumerate(T) for k, l in enumerate(q)))
    r = subprocess.run(["docker", "run", "--rm", "--name", "aisoc-wazuh4-test", "--network", "none", "--memory", "1500m", "-v", D + ":/t:ro", "--entrypoint", "/var/ossec/framework/python/bin/python3", IMAGE, "-B", "/t/inside.py"], capture_output=True, text=True, timeout=600); shutil.rmtree(D)
    got = [json.loads(l) for l in r.stdout.splitlines() if l[:1] == "{"]; first = got.pop(0) if got else {"error": [r.stderr[-800:]]}; check("loaded" in first, f"the engine of {IMAGE} loads the rules", first)
    if "loaded" in first:
        check(not first["loaded"], "and has nothing to say about them", first["loaded"][:6]); win = next((g["windows"] for g in got if "windows" in g), []); got = [g for g in got if "windows" not in g]; told = got[first_story:]; got = got[:first_story]; under = {b.BASE + x[0]: x[7] or [x[4]] for x in b.COUNTS}; check(len(got) == len(L), f"{len(got)} of {len(L)} lines answered"); lv = {n: x for x, n in ALERT.values()}; miss, extra, weak, fired = [], [], [], set()
        for (l, want), g in zip(L, got):
            if want is None: continue  # only the time counts
            want = [n for n in want if n in lv and not n.startswith("win")]; mine = ALERT.get(g["id"], (None, None))[1] or next((n for n in under.get(g["id"], []) if n in want), None); fired.add(mine)  # a counting alarm stands in place of the alert that it counts
            if want and mine is None: miss.append((want, g["id"], g["decoder"], g["say"], l[:330]))
            elif not mine and g["id"] in under and not under[g["id"]][0].startswith("count_"): extra.append((g["id"], want, l[:330]))
            elif mine and mine not in want: extra.append((mine, want, l[:330]))
            elif mine and lv[mine] < max(lv[n] for n in want): weak.append((mine, want, l[:200]))
        for name, bads in (("every attack line gives an alert", miss), ("no alert that Sigma does not expect", extra), ("of several signs the strongest one", weak)): check(not bads, name, f"{len(bads)} wrong\n      " + "\n      ".join(map(str, bads[:SHOW])))
        wrong = [("no answer",)] if len(win) != len(WIN) else []
        for (l, want), i in zip(WIN, win):
            want = [n for n in want if n in lv]; mine = ALERT.get(i, (None, None))[1]; fired.add(mine)
            if bool(want) != bool(mine) or mine and (mine not in want or lv[mine] < max(lv[n] for n in want)): wrong.append((mine, i, want, re.sub(r".*<EventData>", "", l)[:300]))
        check(not wrong, f"{len(WIN)} events of Windows through the queue of the manager: {sum(bool(w) for _, w in WIN)} with an alert, {sum(not w for _, w in WIN)} without", f"{len(wrong)} wrong\n      " + "\n      ".join(map(str, wrong[:SHOW])))
        wrong = []
        for name, q, want in T:
            ids_, told = [g["id"] - b.BASE for g in told[:len(q)]], told[len(q):]; rang = {i for i in ids_ if 50 <= i < b.JOIN}
            if "false address" in name or "somebody else as" in name or "capital" in name: rang |= {i for i in ids_ if i != 43}  # each of these lines raises the alert about the false address, and nothing else
            if rang != (set(want) if isinstance(want, tuple) else {want} if want else set()): wrong.append((name, want, ids_))
        check(not wrong, f"{len(T)} of {len(T)} stories: {sum(bool(x[2]) for x in T)} attacks raise the counting alarm, {sum(not x[2] for x in T)} others raise none", "\n      " + "\n      ".join(map(str, wrong[:SHOW])))
        slow = [(round(g["ms"]), l[90:140]) for (l, _), g in zip(L, got) if g["ms"] > 500]; check(not slow, f"no line takes longer than half a second, also not the {sum(w is None for _, w in L)} hostile ones: the slowest {max(g['ms'] for g in got):.0f} ms", slow[:4])
        need = {n for _, w in L + WIN if w for n in w if n in lv}; check(not have - need, "every alert has a line that must raise it", have - need); print(f"     {len(L)} lines in {time.time() - t0:.0f} s. {len(fired - {None})} of {len(have)} alerts were the strongest one at least once")
else: print("     The real engine did not run: --live")
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
