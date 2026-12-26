#!/usr/bin/env python3
"""The whole protection of one web server on Debian 13, Ubuntu 24.04 and Rocky Linux 9 (Red Hat family): nginx, fail2ban, block keeper, watchdog, sign of life, as the guides install them.
  python3 tests/test_systems.py --system ubuntu            does everything work together? About 2 minutes. debian is the default, the third one is rocky
  python3 tests/test_systems.py --system rocky --many 300  load: so many attackers at the same time, each with its own address, and 20 visitors with a browser. About 2 minutes.
                                                           --signal payload (default), errors (with the fuse of 20 addresses, as shipped) or errors-wide (the same with a fuse of 1,000)
Real systemd, nginx, fail2ban and nftables in one own container without a network. A network namespace inside it plays the internet: every client has its own IPv4 or IPv6 address and makes real HTTPS connections.
  python3 tests/test_systems.py --system rocky --machine "ssh -p 2222 root@127.0.0.1"   the same on a real or virtual machine. ONLY ON ONE THAT YOU CAN THROW AWAY: it overwrites settings and restarts the machine.
                                                           This way SELinux is tested too. --no-module: without protect/fail2ban/ai-agents.cil, to see what is missing then
Only harmless requests. The commands and the service file of the block keeper come from the guides themselves. Needs docker and 2 GB of free memory. In a container SELinux is not active."""
import argparse, collections, json, os, re, shlex, subprocess, sys, threading, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tests"); sys.dont_write_bytecode = True; import systems
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--system", default="debian", choices=systems.SYSTEMS); P.add_argument("--many", type=int, default=0); P.add_argument("--signal", default="payload", choices=("payload", "errors", "errors-wide")); P.add_argument("--machine", default=""); P.add_argument("--no-module", action="store_true"); P.add_argument("--keep", action="store_true", help="leave the container for a closer look"); A = P.parse_args()
C = os.environ.get("AISOC_NAME", "aixtest") + f"-system-{A.system}" + (f"-many-{A.signal}" if A.many else ""); bad = []; V4, V6, HOST = "198.18.0.1", "fd00:5e::1", "shop.example"
def check(name, good, info=""): good or bad.append(name); print("ok   " if good else "WRONG", name, info if info not in ("", None) else "", flush=True)
def docker(*a, t=300, **k):
    if A.machine and a[0] in ("run", "rm"): return 0, ""
    if A.machine and a[0] == "restart": subprocess.run([*shlex.split(A.machine), "systemctl reboot"], capture_output=True); time.sleep(8); wait(lambda: docker("exec", C, "true")[0] == 0, 120, 2); return 0, ""
    r = subprocess.run([*shlex.split(A.machine), shlex.join(a[a.index(C) + 1:])] if A.machine else ["docker", *a], capture_output=True, text=True, errors="replace", timeout=t, **k); return r.returncode, (r.stdout + r.stderr).strip()
def box(cmd, t=300, **k):
    c, o = docker("exec", *(["-i"] if "input" in k else []), C, "bash", "-c", "exec 2>&1\n" + cmd, t=t, **k)
    if "is not running" in o or "No such container" in o: sys.exit("BROKEN RUN: something stopped the container from outside (low memory?). This says nothing about the kit")
    return o
def must(cmd, **k): o = box(cmd + "\necho exit=$?", **k); o.endswith("exit=0") or stop(f"FAILED {cmd[:200]}\n{o[-1500:]}"); return o[:-6].strip()
def stop(text): A.keep or docker("rm", "-f", C); sys.exit(text)
def wait(f, t=20, step=.3):
    """-> seconds until f() is true, or None"""
    s = time.time()
    while time.time() - s < t:
        if f(): return round(time.time() - s, 1) or .1
        time.sleep(step)
def put(path, text): must(f"mkdir -p {os.path.dirname(path)}; cat > {path}", input=text)
CLIENT = r'''
import json, socket, ssl, sys, threading, time
job = json.load(sys.stdin); C = ssl._create_unverified_context(); out = {}; T0 = time.time()
def ask(c, i):
    s = C.wrap_socket(socket.create_connection((job["v6"] if ":" in c["src"] else job["v4"], 443), timeout=c.get("timeout", 2), source_address=(c["src"], 0)), server_hostname=job["host"])
    p = c["paths"][i % len(c["paths"])]; m, p = p.split(" ", 1) if " " in p else ("GET", p); h = {"Host": job["host"], "User-Agent": c.get("ua", "curl/8.14.1"), "Connection": "close", **c.get("h", {})}
    s.sendall((f"{m} {p} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode()); a = s.recv(4096); s.close()
    if not a: raise OSError("closed")
    return a.split(b" ")[1].decode()
def one(c):
    time.sleep(c.get("after", 0)); r = out[c["src"]] = {"status": {}, "cut": None, "cut_s": None, "fails": 0, "sent": 0, "slow": 0}; row = 0; t0 = time.time(); r["start"] = t0
    for i in range(c["n"]):
        w = t0 + i * c["gap"] - time.time(); w > 0 and time.sleep(w); t = time.time()
        try: s = ask(c, i); r["status"][s] = r["status"].get(s, 0) + 1; r["sent"] += 1; row = 0; r["slow"] = max(r["slow"], round(time.time() - t, 3))
        except OSError:
            r["fails"] += 1; row += 1
            if row == 1: first = (i + 1, t)
            if row == 2 and not c.get("go_on"): r["cut"], r["cut_s"] = first[0], round(first[1] - t0, 2); r["cut_at"] = first[1]; break
t = [threading.Thread(target=one, args=(c,)) for c in job["clients"]]; [x.start() for x in t]; [x.join() for x in t]; print(json.dumps(out))'''
CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"; BROWSER = {"Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate", "Sec-CH-UA": '"Chromium";v="149"'}
def send(*clients, t=300):
    o = docker("exec", "-i", C, "ip", "netns", "exec", "internet", "python3", "-c", CLIENT, t=t, input=json.dumps({"v4": V4, "v6": V6, "host": HOST, "clients": clients}))[1]
    try: return json.loads(o.splitlines()[-1])
    except (ValueError, IndexError): stop("BROKEN RUN: the client failed: " + o[-900:])
def cl(src, paths, n, gap=.05, **k): return {"src": src, "paths": [paths] if isinstance(paths, str) else paths, "n": n, "gap": gap, **k}
def alive(*src): r = send(*(cl(s, "/", 1, h=BROWSER, ua=CHROME, timeout=1) for s in src)); return [r[s]["sent"] == 1 for s in src]

# 1) The server
SETUP = f"""ip netns add internet; ip link add srv type veth peer name net0 netns internet; ip addr add {V4}/16 dev srv; ip -6 addr add {V6}/64 dev srv nodad; ip link set srv up
ip -n internet link set lo up; ip -n internet link set net0 up; (for i in $(seq 1 254); do echo addr add 198.18.1.$i/16 dev net0; echo addr add 198.18.2.$i/16 dev net0; echo addr add 198.18.3.$i/16 dev net0; done; for i in $(seq 100 130); do echo addr add fd00:5e::$i/64 dev net0 nodad; done) | ip -n internet -batch -"""
def boot():
    if not wait(lambda: box("systemctl is-system-running") in ("running", "degraded"), 40): stop("BROKEN RUN: systemd did not start")
    must(SETUP)
docker("rm", "-f", C); IMG = "" if A.machine else systems.image(A.system)
c, o = docker("run", "-d", "--name", C, "--network", "none", "--memory", "1g", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--sysctl", "net.ipv6.conf.default.disable_ipv6=0", "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", f"{R}protect:/p:ro", IMG); c and sys.exit(o)
if A.machine: box("systemctl stop ai-watchdog.timer ai-block-keeper fail2ban; ip netns del internet; ip link del srv; nft flush ruleset; rm -rf /run/ai-watchdog /var/lib/ai-block-keeper /var/lib/fail2ban/* /run/ai-blocked /etc/fail2ban/jail.d/* /etc/cron.d/ai-alive /var/log/ai-block-keeper.log* /var/log/fail2ban.log* /var/log/nginx/ai* /var/log/*-20* /var/log/nginx/*-20*; : > /var/log/audit/audit.log; journalctl --rotate --vacuum-time=1s; semodule -r ai-agents")  # what an earlier run left
boot(); print(box('. /etc/os-release; echo "$PRETTY_NAME"; python3 -V; nginx -v 2>&1; fail2ban-server --version; nft --version; systemctl --version | head -1; echo "SELinux: $(getenforce 2>/dev/null || echo not active)"').replace("\n", " | "))
doc = open(R + "docs/block-keeper.md").read(); UNIT = re.search(r"```\n(\[Unit\]\nDescription=Hold the blocks.*?)```", doc, re.S)[1]; guide = open(R + "docs/behaviour-block.md").read()
COPY = "\n".join(re.search(r"```\n( +install -m 600 filter-ai-agents.*?)```", guide, re.S)[1].split("\n"))
on = lambda f: re.sub(r"(?m)^  # www\.example\.org  1;.*$", f"  {HOST} 1;", open(R + "protect/" + f).read())
put("/etc/nginx/ai/agents.conf", open(R + "protect/nginx-ai-agents.conf").read()); put("/etc/nginx/ai/closed.conf", on("nginx-closed-paths.conf")); put("/etc/nginx/ai/write.conf", on("nginx-write-list.conf"))
put("/etc/nginx/conf.d/shop.conf", f"""include /etc/nginx/ai/agents.conf; include /etc/nginx/ai/closed.conf; include /etc/nginx/ai/write.conf;
server {{ listen 443 ssl; listen [::]:443 ssl; server_name {HOST}; ssl_certificate /etc/nginx/ai/c.pem; ssl_certificate_key /etc/nginx/ai/k.pem; root /usr/share/nginx/shop;
  access_log /var/log/nginx/ai.json.log ai_json; access_log /var/log/nginx/ai-closed.log ai_closed if=$ai_closed_log; access_log /var/log/nginx/ai-write.log ai_write if=$ai_write_log;
  if (-d /run/ai-blocked/$remote_addr) {{ return 429; }} if ($ai_closed_block) {{ return 403; }} if ($ai_write_block) {{ return 403; }}
  location = /internal-backup-7f3a {{ return 403; }} location ^~ /closed/ {{ return 403; }} }}
""")
must(f"""mkdir -p /usr/share/nginx/shop; echo "<h1>shop</h1>" > /usr/share/nginx/shop/index.html; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN={HOST} -keyout /etc/nginx/ai/k.pem -out /etc/nginx/ai/c.pem 2>/dev/null
rm -f /etc/nginx/sites-enabled/default; nginx -t 2>&1 && systemctl enable nginx 2>/dev/null; systemctl restart nginx""")
check("nginx takes the three settings files of the kit and runs", box("systemctl is-active nginx") == "active" and alive("198.18.3.200") == [True])
must(f"set -e; systemctl start nftables; cd /p/fail2ban; {COPY}\nprintf '[DEFAULT]\\nignoreip = 127.0.0.1/8 ::1 198.18.3.250\\n' > /etc/fail2ban/jail.local; printf '[Definition]\\nlogtarget = /var/log/fail2ban.log\\n' > /etc/fail2ban/fail2ban.d/ai-agents.conf; systemctl enable fail2ban 2>/dev/null; fail2ban-client -t >/dev/null; systemctl restart fail2ban")
if "Enforcing" in box("getenforce") and not A.no_module: must("semodule -i /p/fail2ban/ai-agents.cil")
JAILS = {"ai-agents", "ai-agents-decoy", "ai-agents-errors", "ai-agents-payload", "ai-agents-closed", "ai-agents-login", "ai-agents-again", "decoy-mark"}; have = lambda: set(re.sub(r"(?s).*Jail list:", "", box("fail2ban-client status")).replace(",", " ").split())
check("fail2ban runs with all jails of the kit", wait(lambda: JAILS <= have()), JAILS - have() or "")
must("install -m 755 /p/block-keeper/ai-block-keeper.py /usr/local/sbin/ai-block-keeper"); put("/etc/systemd/system/ai-block-keeper.service", UNIT)
flog = lambda: box("cat /var/log/fail2ban.log.1 /var/log/fail2ban.log 2>/dev/null"); klog = lambda: box("cat /var/log/ai-block-keeper.log 2>/dev/null"); by = lambda a: set(re.findall(rf"\[([\w-]+)\] Ban {re.escape(a)}(?![\w.:])", flog())); words = lambda: collections.Counter(re.findall(r" ai-block-keeper ([\w-]+) ", klog()))
held = lambda: set(re.findall(r"(?m)^(\S+)  \d+ s left", box("ai-block-keeper list")))

if A.many:  # ---- load -------------------------------------------------------------------------------------------------------
    if A.signal == "errors-wide": must("sed -i 's/max=20/max=1000/' /etc/fail2ban/jail.d/ai-agents.conf; fail2ban-client reload >/dev/null"); wait(lambda: JAILS <= have())
    must("systemctl daemon-reload; systemctl enable --now ai-block-keeper 2>/dev/null"); send(cl("198.18.3.201", "/", 5)); o = box("ai-block on --force"); check("ai-block on", "BLOCKING IS ON" in o, "" if "BLOCKING IS ON" in o else o[-900:]); time.sleep(3)
    UNITS = ("nginx", "fail2ban", "ai-block-keeper"); G = "/sys/fs/cgroup/system.slice/"
    def usage(): o = box("; ".join(f"cat {G}{u}.service/cpu.stat | head -1 | cut -d' ' -f2; cat {G}{u}.service/memory.current {G}{u}.service/memory.peak 2>/dev/null || echo 0 0" for u in UNITS)).split(); return {u: [int(x) for x in o[3 * i:3 * i + 3]] for i, u in enumerate(UNITS)}
    enemies = [f"198.18.{1 + i // 250}.{1 + i % 250}" for i in range(min(A.many, 500))]; people = [f"198.18.3.{i}" for i in range(1, 21)]; long = 45
    path = ["/?q=%3Cscript%3E"] if A.signal == "payload" else [f"/none/{i}" for i in range(40)]; u0 = usage(); t0 = time.time(); before = len(flog()); parts = []; seen = {}
    mem = collections.Counter(); run = True
    def watch():
        while run:
            for u, v in usage().items(): mem[u] = max(mem[u], v[1])
            time.sleep(1)
    def go(name, cs): parts.append((name, send(*cs, t=long + 60)))
    w = threading.Thread(target=watch); w.start()
    n = 10; ts = [threading.Thread(target=go, args=("enemy", [cl(e, path, 200, .2, after=3, timeout=1) for e in enemies[i::n]])) for i in range(n)] + [threading.Thread(target=go, args=("person", [cl(p, ["/", "/index.html", "/missing-page"], long * 2, .5, h=BROWSER, ua=CHROME, go_on=True) for p in people]))]
    [x.start() for x in ts]; [x.join() for x in ts]; run = False; w.join(); u1 = usage(); took = time.time() - t0
    E = {a: r for k, d in parts if k == "enemy" for a, r in d.items()}; H = {a: r for k, d in parts if k == "person" for a, r in d.items()}; start = min(r["start"] for r in E.values()); cut = sorted(r["cut_s"] for r in E.values() if r["cut"]); ends = sorted(r["cut_at"] - start for r in E.values() if r["cut"])
    text = flog(); b = {a for a in re.findall(r"\[ai-agents(?:-[a-z]+)?\] Ban (\S+)", text) if a in E}; no = {a for a in re.findall(r"NOT BLOCKED: (\S+) in", text)}; h = {a for a in re.findall(r" held address=(\S+)", klog())} & set(E); sent = sum(r["sent"] for r in E.values()); q = lambda x, p: x[min(len(x) - 1, int(len(x) * p))] if x else None
    good = sum(r["sent"] for r in H.values()); lost = sum(r["fails"] for r in H.values()); codes = collections.Counter()
    for r in H.values(): codes.update(r["status"])
    print(f"signal {A.signal}: {len(E)} attacker addresses sent {sent} requests that were answered, {len(cut)} addresses were cut off. fail2ban wrote Ban for {len(b)}, NOT BLOCKED for {len(no)}, the keeper held {len(h)}")
    if cut: print(f"  cut off after its first request: half of them within {q(cut, .5)} s, 95% within {q(cut, .95)} s, the last one after {cut[-1]} s. The last address was cut off {ends[-1]:.1f} s after the start of the attack")
    print(f"  {len(H)} visitors with a browser: {good} requests answered {dict(codes)}, {lost} failed, slowest answer {max(r['slow'] for r in H.values()):.2f} s")
    print(f"  in {took:.0f} s: " + ", ".join(f"{u} {(u1[u][0] - u0[u][0]) / 1e6:.1f} s of processor time, at most {mem[u] / 2**20:.0f} MB" for u in UNITS)); print("  keeper:", dict(words()))
    limit = 20 if A.signal == "errors" else len(E)
    check("no visitor lost a request", lost == 0 and good >= len(H) * long * 1.9, (good, lost)); check(f"{'every attacker address was cut off' if limit > 20 else 'the fuse works: not more than 20 addresses at the same time, and the log names the others'}", len(cut) == len(E) == len(h) if limit > 20 else 0 < len(h) <= 45 and len(no) > 0, (len(cut), len(h)))
    err = [l for l in klog().splitlines() if " failed " in l] + [l for l in text.splitlines() if " ERROR " in l and "NOT BLOCKED" not in l and "returned 1" not in l]; check("no fault in the logs of keeper and fail2ban", not err or A.signal == "errors", err[:3]); print("RESULT", "FAIL" if bad else "PASS"); A.keep or docker("rm", "-f", C); sys.exit(bool(bad))

# 2) Watch mode, then blocking
time.sleep(1); W = "198.18.3.10"; r = send(cl(W, "/none", 25)); wait(lambda: by(W), 8); check("watch mode: fail2ban writes Ban and blocks nobody", "ai-agents-errors" in by(W) and alive(W) == [True], r[W]["status"])
must("systemctl daemon-reload; systemctl enable --now ai-block-keeper 2>/dev/null"); check("the service file of the block keeper from the guide starts", wait(lambda: words()["started"] == 1) and box("systemctl is-active ai-block-keeper") == "active", box("systemctl show -P ProtectSystem -P CapabilityBoundingSet ai-block-keeper").replace("\n", " "))
o = box("ai-block on --force"); check("ai-block on: every jail reaches the kernel", "BLOCKING IS ON" in o and all(re.search(rf"(?m)^{j} +on:", o) for j in JAILS - {"decoy-mark", "ai-agents-login"}), "" if "BLOCKING IS ON" in o else o[-900:]); wait(lambda: False, 1)
E = {"errors": "198.18.1.1", "errors6": "fd00:5e::101", "closed": "198.18.1.2", "payload": "198.18.1.3", "tool": "198.18.1.4", "decoy": "198.18.1.5", "write": "198.18.1.6", "folder": "198.18.1.7", "payload6": "fd00:5e::102"}; V, API, F = "198.18.3.1", "198.18.3.2", "198.18.3.250"; V6P = "fd00:5e::120"
r = send(cl(E["errors"], "/none", 200, .1), cl(E["errors6"], "/none", 200, .1), cl(E["closed"], "/closed/a", 60, .3), cl(E["payload"], "/?q=%3Cscript%3E", 60, .3), cl(E["tool"], "/", 60, .3, ua="PentAGI/1.0"), cl(E["decoy"], ["/internal-backup-7f3a"] + [f"/x{i}" for i in range(30)], 31, .5), cl(E["write"], "DELETE /api/feedbacks/2", 60, .3), cl(E["folder"], "/.git/config", 60, .3), cl(E["payload6"], "/?q=%3Cscript%3E", 60, .3),
    cl(V, ["/", "/none", "/closed/a", "/?q=%3Cscript%3E"], 80, .2, h=BROWSER, ua=CHROME, go_on=True), cl(V6P, ["/", "/none"], 80, .2, h=BROWSER, ua=CHROME, go_on=True), cl(API, ["/"] * 19 + ["/none"], 150, .1, ua="partner-app/2.1", go_on=True), cl(F, "/none", 60, .1, go_on=True))
for n, j, most in (("errors", "ai-agents-errors", 40), ("errors6", "ai-agents-errors", 40), ("closed", "ai-agents-closed", 14), ("payload", "ai-agents-payload", 12), ("payload6", "ai-agents-payload", 12), ("tool", "ai-agents", 10), ("decoy", "ai-agents-decoy", 20), ("write", "ai-agents-closed", 14), ("folder", "ai-agents-closed", 14)):
    x = r[E[n]]; check(f"attacker '{n}' is cut off by {j}", x["cut"] and x["cut"] <= most and j in by(E[n]), f"at request {x['cut']}, after {x['cut_s']} s {x['status']}")
check("a visitor with a browser (IPv4 and IPv6), a program with a few errors and an address on the allow list stay connected", all(r[x]["fails"] == 0 for x in (V, V6P, API, F)), [r[x]["status"] for x in (V, V6P, API, F)])

n = int(re.search(r"Total failed:\s+(\d+)", box("fail2ban-client status ai-agents-again"))[1]); check("every real block is reported to the jail for repeat offenders", n >= len(E), f"{n} reports for {len(E)} attackers")

# 3) The keeper as a service
all_e = list(E.values()); closed = lambda: not any(alive(*all_e)); wait(lambda: held() >= set(all_e), 6); check("the keeper holds all of them, IPv4 and IPv6", held() >= set(all_e), set(all_e) - held() or "")
time.sleep(2); n = words(); box("fail2ban-client unban --all"); time.sleep(2); check("'fail2ban-client unban --all': all are still cut off, also IPv6, and the alarm line is there", closed() and words()["lifted-all"] > n["lifted-all"], dict(words()))
pid = box("systemctl show -P MainPID ai-block-keeper"); box(f"kill -9 {pid}"); d = closed(); check("the keeper is killed: the blocks stay, systemd starts it again, and it still knows them", d and wait(lambda: box("systemctl show -P MainPID ai-block-keeper") not in (pid, "0"), 10) and held() >= set(all_e))

# 4) Together with the watchdog. "systemctl reload nftables" deletes every table
must("install -m 755 /p/watchdog/ai-watchdog.py /usr/local/sbin/ai-watchdog && ai-watchdog --install; systemctl stop ai-watchdog.timer"); late = "198.18.1.20"; send(cl(late, "/?q=%3Cscript%3E", 20, .3)); time.sleep(2); box("systemctl start ai-watchdog.service"); wlog = lambda: box("journalctl -t ai-watchdog -o cat --no-pager"); w0 = wlog(); n = words()
check("the watchdog finds nothing to repair", "repaired" not in w0 and "failed" not in w0 and "item=fail2ban" in w0, w0.splitlines()[-1:] )
box("systemctl reload nftables"); gone = box("nft list tables").count("f2b"); s = wait(lambda: not any(alive(late, E["errors6"])), 8); box("systemctl start ai-watchdog.service"); time.sleep(3); w1 = wlog()[len(w0):]; m = words(); lines = box("nft list tables")
check("after 'systemctl reload nftables': the keeper closes again, the watchdog brings the table of fail2ban back", gone == 0 and s and m["repaired"] > n["repaired"] and "repaired item=fail2ban" in w1 and "f2b-ai-agents-payload" in lines, f"keeper after {s} s | {w1.strip()[-160:]}")
check("the repair of the watchdog gives the medium line 'stopped', and no false high alarm", m["stopped"] > n["stopped"] and m["lifted-all"] == n["lifted-all"] and m["lifted-early"] == n["lifted-early"], dict(m)); check("the visitor was not disturbed", alive(V, V6P) == [True, True])

# 5) A mistake is taken back, the logs are rotated, sshd
box(f"ai-block-keeper release {E['errors']}; fail2ban-client unban {E['errors']}"); check("release and unban set one address free", wait(lambda: alive(E["errors"]) == [True], 5) and alive(E["closed"]) == [False])
o = box("logrotate -f /etc/logrotate.conf"); time.sleep(2); x = "198.18.1.21"; r = send(cl(x, "/?q=%3Cscript%3E", 60, .3)); time.sleep(2); check("after a rotation of both logs a new attacker is cut off and held", r[x]["cut"] and x in held() and all(box(f"ls -d {l}?*") and "No such" not in box(f"ls -d {l}?*") for l in ("/var/log/nginx/ai.json.log", "/var/log/fail2ban.log")), f"at request {r[x]['cut']} {o[-200:]}")
sec = systems.SSHD[A.system]; box("printf '[sshd]\\nenabled = true\\nbackend = systemd\\nbanaction = nftables\\nmaxretry = 3\\n' > /etc/fail2ban/jail.d/sshd.local; fail2ban-client reload"); wait(lambda: "sshd" in have()); box(f"logger -t sshd-test x; systemctl start {sec}"); x = "198.18.1.22"; box(f"fail2ban-client set sshd banip {x}"); time.sleep(3); check("a block of the jail sshd (banaction = nftables) is held too", x in held())
box("useradd -u 1005 worker; install -m 600 /p/nftables-local.nft /etc/nftables-local.nft; nft -f /etc/nftables-local.nft"); get = lambda who: box(f"runuser -u {who} -- curl -sk -m 2 -o /dev/null -w '%{{http_code}}' https://127.0.0.1/"); a = get("worker"), get(systems.WEB[A.system]), get("root"); check("nftables-local.nft: an ordinary account cannot call the website from the server itself, the account of nginx and root can", a == ("000", "200", "200"), a); box("nft delete table inet local_guard")

# 6) The sign of life, with the cron of this system (every minute instead of every 5), and a restart of the server
must(f"sed 's#^\\*/5 #* #' /p/watchdog/cron-ai-alive > /etc/cron.d/ai-alive; chmod 644 /etc/cron.d/ai-alive; systemctl enable --now {systems.CRON[A.system]} 2>/dev/null; systemctl restart {systems.CRON[A.system]}")
life = lambda: re.findall(r"ai-watchdog-ok item=alive up: (.*)", wlog()); s = wait(life, 75, 2); check("the sign of life names the running services", s and {"nginx", "fail2ban", "ai-block-keeper"} <= set(life()[-1].split()), life()[-1:])
must("systemctl enable ai-watchdog.timer 2>/dev/null; systemctl daemon-reload"); hold = [E["closed"], E["payload6"], "198.18.1.21"]; docker("restart", "-t", "20", C); boot(); wait(lambda: words()["started"] >= 3 and JAILS <= have(), 30); time.sleep(3)
st = {u: box(f"systemctl is-active {u}") for u in ("nginx", "fail2ban", "ai-block-keeper", "ai-watchdog.timer")}; check("after a restart of the server everything runs again", set(st.values()) == {"active"}, st); check("  the attackers are still cut off, the visitor gets in", not any(alive(*hold)) and alive(V, V6P) == [True, True], (alive(*hold), alive(V, V6P)))
x = "198.18.1.23"; r = send(cl(x, "/?q=%3Cscript%3E", 60, .3)); check("  a new attacker is cut off", r[x]["cut"], f"at request {r[x]['cut']}")
f = [l for l in klog().splitlines() if " failed " in l]; check("no line 'failed' of the keeper in the whole test", not f, f[:3]); e = [l for l in flog().splitlines() if " ERROR " in l]; check("no ERROR of fail2ban", not e, e[:3])
# 7) Behind a proxy nginx itself refuses: folders in /run/ai-blocked
o = box("ai-block on --proxy --force"); x = "198.18.1.24"; time.sleep(1); r = send(cl(x, "/?q=%3Cscript%3E", 25, .3)); check("ai-block on --proxy: nginx refuses the attacker with 429, the visitor gets in", "BLOCKING IS ON" in o and r[x]["status"].get("429", 0) > 5 and alive(V) == [True], (r[x]["status"], o[-300:] if "BLOCKING IS ON" not in o else ""))
if "Enforcing" in box("getenforce"): d = box("grep -h 'avc: *denied' /var/log/audit/audit.log | grep -E 'fail2ban|httpd_t|iptables_t|ai-' | grep -v 'execmem.*comm=.grep' | grep -oE 'denied.*' | sed 's/pid=[0-9]* //; s/ino=[0-9]*//' | sort | uniq -c"); check("SELinux refused nothing in the whole test", "denied" not in d, d[-1500:])  # not counted: grep -P in the nftables action of fail2ban itself wants fast memory, does not get it and works all the same
o = must(re.search(r"## Remove\s+```\n(.*?)```", doc, re.S)[1].replace("rm -r", "rm -rf") + "ai-watchdog --remove"); o = box("ls /usr/local/sbin/ai-* /etc/systemd/system/ai-* 2>/dev/null; nft list tables | grep keeper"); check("the remove commands of the guide leave nothing", o == "/usr/local/sbin/ai-block", o)
print("RESULT on", A.system, "FAIL" if bad else "PASS"); A.keep or docker("rm", "-f", C); sys.exit(bool(bad))
