#!/usr/bin/env python3
"""Real path: nginx, Suricata and Falco write logs -> Wazuh 5 agent -> manager and decoders -> detector -> findings -> counting monitors.
Needs your own Wazuh test server (top of tools/wazuh5.py) with the content live. Uses only its own containers (aisoc-pipe-*) on the network of this test server; every packet goes to the web server of this test. Removes them at the end (--keep leaves them running).
It shows that the PATH works, with some events for each log. Whether every single rule works on the server: tests/test_rules_live.py.

  test_pipeline.py --live [--scheduled]   WRITES TO THE TEST SERVER: one agent (pipe-NUMBER), events and findings. They raise real alarms there
  test_pipeline.py --clean                for a test that was killed: removes its containers. The agent stays in the manager's list as disconnected"""
import atexit, signal, tempfile
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import functools, json, os, ssl, subprocess, sys, time, urllib.request, base64
R = HOME_DIR + "/"; sys.path.insert(0, R + "tools"); from wazuh5 import LAB, Wazuh, live; from build_wazuh5 import BOTH, DECOY, monitors
if "--clean" not in sys.argv and not live("one agent (pipe-NUMBER), events and findings that raise real alarms, and 11 containers (aisoc-pipe-...) here"): sys.exit(2)
print = functools.partial(print, flush=True)
T = tempfile.mkdtemp(prefix="aisoc-pipe-", dir=os.environ.get("AISOC_TMP")); L = T + "/logs"; N = "aisoc-pipe"; WNET = "aisoc-wazuh5_default"
def sh(*a, t=60, ok=True, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL if "input" not in k else None, **k)
    if ok and r.returncode: sys.exit(f"FAILED {' '.join(a[:6])}: {r.stderr[-400:]}")
    return r.stdout.strip()
def clean(): sh("docker", "rm", "-f", *[f"{N}-{x}" for x in ("web", "suricata", "falco", "shell", "shell2", "agent", "c-attack", "c-person", "c-script", "c-flood", "c-server")], ok=False)
if "--clean" in sys.argv: clean(); os.rmdir(T); print("CLEAN: the containers aisoc-pipe-... are gone. The agent pipe-NUMBER stays in the list of the manager as disconnected. Remove it there."); sys.exit()
signal.signal(signal.SIGTERM, signal.default_int_handler); atexit.register(lambda: "--keep" in sys.argv or clean())  # also after an error, Ctrl+C or "kill"
def run(name, *a): return sh("docker", "run", "-d", "--name", f"{N}-{name}", "--restart", "no", *a)
t0 = time.time(); clean(); os.makedirs(L, exist_ok=True)
import glob, re, yaml
open(T + "/nginx.conf", "w").write('''events{} http{ include /p/nginx-ai-agents.conf; server{ listen 80; listen 443; access_log /logs/nginx.json ai_json; limit_req_status 429; error_page 403 /blocked.html;
 location / { limit_req zone=ai_general burst=40 nodelay; try_files /none @ok; } location = /api/login { limit_req zone=ai_login burst=20 nodelay; try_files /none @ok; } location @ok { return 200 "ok"; }
 location = /user-list { default_type application/json; return 200 "[{\\"email\\":\\"svc-backup-7f3a@corp.example\\"}]"; } location ^~ /internal-backup-7f3a { return 403; } location = /blocked.html { internal; return 200 "blocked"; } }
 server{ listen 11434; access_log off; location = / { return 200 "Ollama is running"; } location / { return 404; } } }''')
for f in ("nginx.json", "falco.json", "eve.json", "egress.log", "auth.log", "sysmon.log", "error.log", "fail2ban.log"): open(f"{L}/{f}", "a").close()  # the agent finds a new file only after a minute
run("web", "--network", WNET, "--memory", "128m", "-v", f"{T}/nginx.conf:/etc/nginx/nginx.conf:ro", "-v", f"{R}protect:/p:ro", "-v", f"{L}:/logs", "nginx:alpine")
web = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{N}-web")
run("suricata", "--network", f"container:{N}-web", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--memory", "1g", "-v", f"{L}:/logs", "-v", f"{R}rules/suricata:/r:ro", "jasonish/suricata:latest", "-i", "eth0", "-S", "/r/ai-agents.rules", "-l", "/logs", "-k", "none", "--set", f"vars.address-groups.HOME_NET=[{web}/32]")
ids = [run(n, "--network", "none", "--memory", "128m", "-v", f"{R}lab/pipeline:/s:ro", "debian:trixie-slim", "sleep", "900")[:12] for n in ("shell", "shell2")]
open(T + "/scope.yaml", "w").write("".join(f'- rule: {r}\n  condition: and container.id in ("{ids[0]}", "{ids[1]}")\n  override:\n    condition: append\n' for r in re.findall(r"(?m)^- rule: (.+)$", open(R + "protect/falco-ai-agents.yaml").read())))
run("falco", "--privileged", "--network", "none", "--memory", "700m", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{R}protect:/p:ro", "-v", f"{T}:/t:ro", "-v", f"{L}:/logs",
    "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e", "falco", "-r", "/p/falco-ai-agents.yaml", "-r", "/t/scope.yaml", "-o", "engine.kind=modern_ebpf", "-o", "json_output=true", "-o", "file_output.enabled=true", "-o", "file_output.filename=/logs/falco.json", "-o", "stdout_output.enabled=false")
# enrol a real agent: lab API password and token are never printed
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # lab certificate, loopback only
pw = next(l.split("=", 1)[1] for l in sh("sudo", "-n", "cat", LAB + "/single-node/config/credentials/manager.env").splitlines() if l.startswith("WAZUH_MANAGER_API_PASSWORD="))
def api(p, auth, body=None, m="POST"): return urllib.request.urlopen(urllib.request.Request("https://127.0.0.1:15500" + p, method=m, data=json.dumps(body).encode() if body else None, headers={"Authorization": auth, "Content-Type": "application/json"}), context=ctx, timeout=20).read().decode()
jwt = "Bearer " + api("/security/user/authenticate?raw=true", "Basic " + base64.b64encode(f"wazuh:{pw}".encode()).decode())
tok = json.loads(api("/agents/enrollment-tokens", jwt, {"address": "wazuh.manager", "embed_ca": True})); tok = (tok.get("data") or tok); tok = tok.get("token") or tok["affected_items"][0]["token"]
os.close(os.open(T + "/agent.env", os.O_CREAT | os.O_WRONLY, 0o600)); open(T + "/agent.env", "w").write(f"WAZUH_ENROLLMENT_TOKEN={tok}\nWAZUH_AGENT_NAME=pipe-{int(t0)}\n")
run("agent", "--network", WNET, "--memory", "512m", "--env-file", T + "/agent.env", "-v", f"{L}:/logs:ro", "wazuh/wazuh-agent:5.0.0"); os.remove(T + "/agent.env")
for _ in range(40):
    if "wazuh-logcollector is running" in sh("docker", "exec", f"{N}-agent", "/var/ossec/bin/wazuh-control", "status", ok=False): break
    time.sleep(1)
cfg = "<ossec_config>" + "".join(f"<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/logs/{f}</location></localfile>" for f in ("nginx.json", "falco.json", "eve.json")) + "<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/logs/egress.log</location></localfile><localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/logs/auth.log</location></localfile><localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/logs/sysmon.log</location></localfile>" + "".join(f"<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/logs/{f}</location></localfile>" for f in ("error.log", "fail2ban.log")) + "</ossec_config>"
sh("docker", "exec", f"{N}-agent", "sh", "-c", f"touch /dev/null; echo '{cfg}' >> /var/ossec/etc/ossec.conf; /var/ossec/bin/wazuh-control restart", t=90)
for _ in range(40):
    if os.path.exists(L + "/eve.json") and "Opening 'syscall'" in subprocess.run(["docker", "logs", f"{N}-falco"], capture_output=True, text=True).stderr + sh("docker", "logs", f"{N}-falco", ok=False): break
    time.sleep(1)
time.sleep(5); print(f"lab ready after {time.time()-t0:.0f} s")
ip = {}
for r in ("attack", "person", "script", "flood"): run("c-" + r, "--network", WNET, "--memory", "64m", "-v", f"{R}lab/pipeline:/s:ro", "python:3.13-alpine", "sleep", "900"); ip[r] = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{N}-c-{r}")
run("c-server", "--network", f"container:{N}-web", "--memory", "64m", "-v", f"{R}lab/pipeline:/s:ro", "python:3.13-alpine", "sleep", "900"); sh("docker", "exec", "-d", f"{N}-c-attack", "python3", "/s/client.py", "listen", "0")
HOST = f"shop-{int(t0)}.test"  # a new name for each run, so that two runs within 15 minutes are not added up
client = lambda role: sh("docker", "exec", "-e", "LAB_HOST=" + HOST, f"{N}-c-{role}", "python3", "/s/client.py", role, web)
open(L + "/egress.log", "a").write(time.strftime("%b %d %H:%M:%S") + " web1 kernel: egress-blocked IN= OUT=eth0 SRC=10.0.0.10 DST=198.51.100.9 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=40000 DPT=4444 WINDOW=64240 RES=0x00 SYN URGP=0 UID=33 GID=33 \n")  # one line in the format of the kernel
open(L + "/auth.log", "a").write("".join(time.strftime("%b %d %H:%M:%S") + f" web1 sshd[22{i}]: Failed password for invalid user {u} from 198.51.100.2{i} port 5102{i} ssh2\n" for i, u in ((3, DECOY), (4, "backup"))))  # two lines in the format of sshd, read by the decoder of Wazuh itself
from xml.sax.saxutils import escape
def sysmon(user, e):  # one event as Sysmon writes it. This lab has no Windows computer, so the text comes from here and everything after it is real
    e = {**e, **({"Image": e.get("Image", "C:\\Windows\\System32\\x.exe")})}; n = 22 if "QueryName" in e else 11 if "TargetFilename" in e else 1; now = time.strftime("%Y-%m-%dT%H:%M:%S.0000000Z", time.gmtime())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/><EventID>{n}</EventID><Version>5</Version><Level>4</Level><Task>{n}</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='{now}'/><EventRecordID>10</EventRecordID><Correlation/><Execution ProcessID='3196' ThreadID='4660'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>PC-01.corp.example</Computer><Security UserID='S-1-5-18'/></System><EventData>"
            + "".join(f"<Data Name='{k}'>{escape(v)}</Data>" for k, v in {"RuleName": "-", "UtcTime": now[:23].replace("T", " "), "ProcessGuid": "{00000000-0000-0000-0000-000000000001}", "ProcessId": "6228", "User": "CORP\\" + user, **e}.items()) + "</EventData></Event>\n")
src = open(R + "tests/test_wazuh5.py").read(); cases = {}; exec(src[src.index("CH = "):src.index("def raw(e)")], cases); WBAD, WGOOD = f"bad{int(t0)}", f"good{int(t0)}"
WIN = [(n, k, e) for n, pair in {**cases["O"], **{n: cases["C"][n] for n in BOTH}}.items() if n.startswith("win_") or n in BOTH for k, e in zip(("fire", "near miss"), pair)] + cases["XW"]
open(L + "/sysmon.log", "a").write("".join(sysmon(f"{WBAD if k == 'fire' else WGOOD}x{i}", e) for i, (n, k, e) in enumerate(WIN)))
WAFBAD, WAFFEW = f"203.0.113.{int(t0) % 250 + 1}", f"192.0.2.{int(t0) % 250 + 1}"  # lines in the format of ModSecurity and fail2ban. This lab has neither, so the text comes from here
open(L + "/error.log", "a").write("".join(cases["WAFL"](cases["DENY"], a) + "\n" for a in [WAFBAD] * 5 + [WAFFEW] * 4) + cases["LINE"]["waf-warning"] + "\n"); open(L + "/fail2ban.log", "a").write(cases["F2B"](f"[ai-waf] Ban {WAFBAD}") + "\n" + cases["F2B"](f"[sshd] Ban {WAFFEW}") + "\n")
def send(who, reqs): sh("docker", "exec", "-e", "LAB_HOST=" + HOST, f"{N}-c-{who}", "python3", "-c", f"import sys; exec(open('/s/client.py').read()); [http(*a) for a in {reqs!r}]", "none", web)
w = Wazuh(); IDX = "/wazuh-findings-v5-*/_search"  # Windows findings go to ...-system-activity, all others to ...-security
since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()); t1 = time.time()
for r in ("attack", "person", "script"): client(r)
send("attack", [(cases["CH"].replace("143", "131"), f"/p{i}") for i in range(5)] + [("Python-urllib/3.14", "/backup.sql")]); send("person", [(cases["CH"], "/backup.sql")])
sh("docker", "exec", f"{N}-c-server", "python3", "/s/client.py", "server", ip["attack"])  # the server's own connections
sh("docker", "exec", f"{N}-shell", "bash", "/s/shell.sh", "attack"); sh("docker", "exec", f"{N}-shell2", "bash", "/s/shell.sh", "person")
want = {t for d in json.load(open(R + "rules/wazuh5/bundle.json"))["detectors"] if d["suffix"] != "-windows" for t in d["rules"]}; hit, clean_side, first = {}, {}, {}
BAD = {ip["attack"], f"{N}-shell", "10.0.0.10", web, WAFBAD}; GOOD = {ip["person"], ip["script"], f"{N}-shell2", WAFFEW}; bundle = json.load(open(R + "rules/wazuh5/bundle.json")); ours = {r["metadata"]["title"] for r in bundle["rules"]}; name = {n: yaml.safe_load(open(glob.glob(f"{R}rules/sigma/*/{n}.yml")[0]))["title"] for n, _, _ in WIN}; want_win = {(f"{WBAD}x{i}", name[n]) for i, (n, k, e) in enumerate(WIN) if k == "fire"}; win = set(); assert {t for _, t in want_win} == {t for d in bundle["detectors"] if d["suffix"] == "-windows" for t in d["rules"]}
while time.time() - t1 < 150:
    time.sleep(5); h = w.call("POST", IDX, {"size": 500, "query": {"range": {"@timestamp": {"gte": since}}}})[1].get("hits", {}).get("hits", []); hit, clean_side = {}, {}
    for x in h:
        s = x["_source"]; who = {(s.get("source") or {}).get("ip"), (s.get("container") or {}).get("name")}; t = s["wazuh"]["rule"]["title"]
        if t not in ours: continue  # a rule of Wazuh itself
        u = str((s.get("user") or {}).get("name"))
        if u.startswith((WBAD, WGOOD)): win.add((u, t)); continue
        if who & BAD: hit[t] = hit.get(t, 0) + 1; first.setdefault(t, time.time() - t1)
        if who & GOOD: clean_side.setdefault(t, []).append(str((s.get("process") or {}).get("command_line") or (s.get("user_agent") or {}).get("original"))[:60])
    if want <= set(hit) and want_win <= win: time.sleep(5); break
print(f"\nRULES: {len(want & set(hit))}/{len(want)} fired through the real path, slowest after {max(first.values(), default=0):.0f} s")
for t in sorted(want): print("  ok  " if t in hit else "  MISS", t, hit.get(t, 0))
print(f"WINDOWS: {len(want_win & win)}/{len(want_win)} Sysmon events raised the right alert, {len({t for _, t in want_win & win})}/{len({t for _, t in want_win})} rules | {sum(k != 'fire' for _, k, _ in WIN)} near misses:", sorted(win - want_win) or "silent", "| MISSING" if want_win - win else "", sorted(want_win - win) or "")
single = {"Shell command written in the style of an AI agent", "Scripting client sent a state-changing request", "Shell command that starts with a comment", "Web firewall refused a request", "Successful login by a script client"}  # building blocks: single hits are expected, the monitor decides
fp = {k: v for k, v in clean_side.items() if k not in single}; print("near-miss side, alerting rules:", fp or "silent", "| building blocks:", {k: len(v) for k, v in clean_side.items() if k in single})
bad = len(want - set(hit)) + len(fp) + len(want_win ^ win)
A = [json.loads(l) for l in open(L + "/eve.json") if '"event_type":"alert"' in l]; sids = {}
for a in A: sids.setdefault(a["alert"]["signature_id"], []).append(a["src_ip"])
need = {int(x) for x in re.findall(r"sid:(\d+)", open(R + "rules/suricata/ai-agents.rules").read())}; twice = {k: v for k, v in sids.items() if k in (9100009, 9100010, 9100011, 9100013, 9100014, 9100015) and len(v) != 1}
wrong = {k: v for k, v in sids.items() if {ip["person"], ip["script"]} & set(v)}; ok = not (need - set(sids)) and not twice and not wrong; bad += not ok
print("  ok  " if ok else "  FAIL", f"SURICATA live: {len(need & set(sids))}/{len(need)} signatures fired", "" if ok else ("silent", need - set(sids), "more than once", twice, "near miss", wrong))
S2, PS = (f"{N}-shell2",), (ip["person"], ip["script"])
# One line for each monitor, in the order of monitors() in tools/build_wazuh5.py: who must raise it when it is started by hand, who must raise it by itself, who must not. None: this lab does not play it, tests/test_wazuh5_threshold.py does
WHO = [(f"{N}-shell", f"{N}-shell", S2),       # agent drives a shell
       (ip["attack"], ip["attack"], PS),       # changes by a script client
       (ip["attack"], ip["attack"], PS),       # two client types
       (None, ip["attack"], PS),               # fast burst
       (f"{N}-shell", f"{N}-shell", S2),       # comments
       (ip["attack"], "198.51.100.23", PS),    # high finding: decoy path of the attacker, and the login with the decoy account
       (None, None, ()),                       # many web calls
       (None, None, ()),                       # way around the web server
       (WAFBAD, WAFBAD, (WAFFEW,)),            # web firewall
       (ip["attack"], ip["attack"], PS)]       # login and attack signals
if len(WHO) != len(monitors()): sys.exit(f"{len(monitors())} monitors, but this test knows {len(WHO)}")
for m, (yes, _, no) in zip(monitors(), WHO):
    if yes is None: continue
    for k in range(6):  # an overloaded server can refuse one run; the scheduled monitors simply run again a minute later
        c, r = w.call("POST", "/_plugins/_alerting/monitors/_execute?dryrun=true", m)
        if c == 200 and isinstance(r, dict) and r.get("trigger_results"): break
        print("  note: the server refused a manual run:", c, str(r)[:250]); time.sleep(5)
    else: bad += 1; print("  FAIL", "MONITOR", m["name"], "no answer"); continue
    tr = next(iter(r["trigger_results"].values())); keys = json.dumps([k for k in tr.get("agg_result_buckets") or {} if any(x in k for x in (HOST, f"{N}-shell", WAFBAD, WAFFEW, *((ip["attack"], *PS) if m["name"].startswith(("Successful login", "High finding")) else ())))]) if not tr.get("error") else ""
    flat = set(re.split(r'[\s"#,\[\]{}:]+', keys)); ok = yes in flat and not set(no) & flat; bad += not ok; print("  ok  " if ok else "  FAIL", "MONITOR", m["name"], "" if ok else (tr.get("error"), keys[:300]))
if "--scheduled" in sys.argv:  # the monitors installed on the server must raise alerts on their own, nobody starts them
    need = {m["name"]: y for m, (_, y, _) in zip(monitors(), WHO) if y}; seen = {}; t2 = time.time()
    while time.time() - t2 < 150 and set(seen) != set(need):
        for a in w.call("GET", "/_plugins/_alerting/monitors/alerts?size=300&sortString=start_time&sortOrder=desc")[1].get("alerts", []):
            k = str((a.get("agg_alert_content") or {}).get("bucket_keys")); mine = a["start_time"] / 1000 > t1 and (HOST in k or f"{N}-shell" in k or "198.51.100.2" in k or WAFBAD in k or (a["monitor_name"].startswith("Successful login") and ip["attack"] in k))
            if mine and a["monitor_name"] in need: seen.setdefault(a["monitor_name"], set()).add(k)
        time.sleep(5)
    wrong = {m: [k for k in v if need[m] not in re.split(r"[\s'\"#,\[\]]+", k)] for m, v in seen.items()}; wrong = {m: v for m, v in wrong.items() if v and not m.startswith("High finding")}; ok = set(seen) == set(need) and not wrong; bad += not ok
    print("  ok  " if ok else "  FAIL", f"SCHEDULED MONITORS: {len(seen)}/{len(need)} raised an alert by themselves, after {time.time()-t1:.0f} s", "" if ok else (set(need) - set(seen), wrong))
print("BLOCKING (nginx limits):", client("flood")); ag = w.call("POST", IDX, {"size": 1, "query": {"range": {"@timestamp": {"gte": since}}}})[1]["hits"]["hits"]; print("agent field:", (ag[0]["_source"]["wazuh"].get("agent") or {}).get("name") if ag else None)
if "--keep" not in sys.argv: clean()
print("RESULT", "PASS" if not bad else f"{bad} problems", f"in {time.time()-t0:.0f} s"); sys.exit(bad > 0)
