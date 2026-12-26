#!/usr/bin/env python3
"""Protection of the logs: tools/check_log_protection.py on good and bad example folders, and the Falco and Sigma rules with real programs.
  --offline   only the example folders. Needs root or user namespaces (unshare), no container
The second part starts two own containers without a network: a small server with systemd, sshd, nginx, fail2ban, nftables and logrotate (300 MB), and Falco (600 MB). Falco reports only the events of that server.
  --name N    beginning of the container names (default: aisoc-tamper)      --image I   use this image, do not build one"""
import argparse, collections, json, os, re, shutil, subprocess, sys, tempfile, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--keep", action="store_true", help="leave the containers for a closer look"); P.add_argument("--name", default="aisoc-tamper"); P.add_argument("--image", default="aisoc-tamper:3"); P.add_argument("--inner", action="store_true", help=argparse.SUPPRESS); A = P.parse_args()
fails = []; need = lambda name, ok, why="": (print(f"  {'ok  ' if ok else 'FAIL'} {name}", "" if ok else why, flush=True), ok or fails.append(name))

# ---- part 1: example folders with files that belong to other users
def example():
    d = tempfile.mkdtemp(prefix="aisoc-logs-"); os.chmod(d, 0o755)
    def put(path, mode=0o640, uid=0, gid=4, text="x\n"):
        p = d + path; os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(text); os.chown(p, uid, gid); os.chmod(p, mode)
    put("/etc/passwd", 0o644, 0, 0, "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nsyslog:x:102:102::/nonexistent:/usr/sbin/nologin\nalice:x:1500:1500::/home/alice:/bin/bash\nbob:x:1501:1501::/home/bob:/bin/bash\n")
    put("/etc/group", 0o644, 0, 0, "root:x:0:\nadm:x:4:syslog,bob\nwww-data:x:33:\nalice:x:1500:\nbob:x:1501:\nops:x:1600:alice\ndocker:x:999:\n")
    put("/var/log/nginx/ai.json.log", uid=33); put("/var/log/falco/ai-agents.json"); put("/var/log/auth.log", uid=102); put("/var/log/fail2ban.log"); put("/var/log/audit/audit.log", 0o600, 0, 0)
    for p in KITLOGS: put(p)
    put("/var/log/nginx/shop/access.log", uid=33); put("/var/log/journal/0a1b/system.journal"); put("/var/log/wtmp", 0o664, 0, 43)
    put("/etc/fail2ban/filter.d/ai-agents.conf"); put("/etc/fail2ban/jail.d/ai.conf", 0o644, 0, 0); put("/etc/nftables.conf", 0o755, 0, 0); put("/etc/logrotate.d/nginx", 0o644, 0, 0, "/var/log/nginx/*.log {\n  create 0640 www-data adm\n}\n")
    put("/var/ossec/etc/ossec.conf", 0o640, 0, 0, "<ossec_config><client><server><address>192.0.2.5</address></server></client>" + "".join(f"<localfile><only-future-events>no</only-future-events><location>{x}</location></localfile>" for x in ("/var/log/nginx/*.log", "/var/log/falco/ai-agents.json", "/var/log/auth.log", "/var/log/fail2ban.log", "/var/log/audit/audit.log", *KITLOGS)) + "</ossec_config>")
    for x, _, _ in os.walk(d): os.chmod(x, 0o755)
    return d
KITLOGS = ["/var/log/ai-waf/ai.json.log", "/var/log/modsecurity/audit.json", "/var/log/ai-block-keeper.log", "/var/log/aisoc-session-guard.json"]
state = lambda d: {os.path.join(x, n): (s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns) for x, ds, fs in os.walk(d) for n in ds + fs for s in [os.lstat(os.path.join(x, n))]}
def tool(d, *more):
    before = state(d); r = subprocess.run([sys.executable, R + "tools/check_log_protection.py", "--root", d, *more], capture_output=True, text=True); assert state(d) == before, "the tool changed something"
    if r.returncode not in (0, 1): print(r.stdout, r.stderr)
    return r.returncode, [l[5:] for l in r.stdout.splitlines() if l.startswith("FIX")], r.stdout
def offline():
    print("1. tools/check_log_protection.py on example folders")
    ch = lambda p, mode=None, uid=None, gid=None: lambda d: (os.chown(d + p, -1 if uid is None else uid, -1 if gid is None else gid), mode is None or os.chmod(d + p, mode))
    def write(p, text, how="a"): return lambda d: open(d + p, how).write(text)
    def move(d): os.makedirs(d + "/data/web", 0o755); os.chmod(d + "/data", 0o755); os.chmod(d + "/data/web", 0o755); shutil.move(d + "/var/log/nginx", d + "/data/web/nginx"); os.symlink("/data/web/nginx", d + "/var/log/nginx")
    # every log of this kit, one by one, also in deeper folders
    every = [(f"open to everyone: {p}", ch(p, 0o666), [f"every user can change {p} (open to everyone)"]) for p in (*KITLOGS, "/var/log/nginx/ai.json.log", "/var/log/nginx/shop/access.log", "/var/log/journal/0a1b/system.journal", "/var/log/falco/ai-agents.json", "/var/log/wtmp")]
    bad = [*every, ("the folder above /var/log open to everyone", ch("/var", 0o777), ["every user can delete /var/log (folder /var: open to everyone)", "every user can move away or replace the whole folder /var/ossec (folder /var: open to everyone)"]),
           ("a link to another disk, and there the folder above is open to a group", lambda d: (move(d), ch("/data", 0o775, gid=1600)(d)), ["alice can move away or replace the whole folder /data/web (folder /data: through the group ops)"]),
           ("a link to another disk, and the owner of the folder above is a login account", lambda d: (move(d), ch("/data/web", uid=1501)(d)), ["bob can delete /data/web/nginx (folder /data/web: it is the owner, user number 1501)"]),
           ("a log of the web firewall is not sent", lambda d: shutil.copy2(d + "/var/log/ai-waf/ai.json.log", d + "/var/log/ai-waf/new.json"), ["/var/log/ai-waf/new.json is NOT in the list"]),
           ("web firewall log readable for everyone", ch("/var/log/ai-waf/ai.json.log", 0o644), ["every user can read /var/log/ai-waf/ai.json.log"]),
           ("log file open to everyone", ch("/var/log/fail2ban.log", 0o666), ["every user can change /var/log/fail2ban.log (open to everyone)"]),
           ("log folder open to everyone", ch("/var/log/falco", 0o777), ["every user can add and delete files in /var/log/falco (open to everyone)"]),
           ("a common fault: a login account with the same user number as the owner of the logs", lambda d: [ch(p, uid=1500)(d) for p in ("/var/log/falco", "/var/log/falco/ai-agents.json")], ["alice can change /var/log/falco/ai-agents.json (it is the owner, user number 1500)", "alice can add and delete files in /var/log/falco (it is the owner, user number 1500)"]),
           ("owner without the right to write: he can give it to himself", ch("/var/log/fail2ban.log", 0o440, 1501), ["bob can change /var/log/fail2ban.log (it is the owner"]),
           ("through a group", ch("/var/log/auth.log", 0o660, gid=1600), ["alice can change /var/log/auth.log (through the group ops)"]),
           ("/var/log itself open", ch("/var/log", 0o777), ["every user can add and delete files in /var/log (open to everyone)"]),
           ("log with passwords readable for everyone", ch("/var/log/falco/ai-agents.json", 0o644), ["every user can read /var/log/falco/ai-agents.json"]),
           ("decoy names readable for everyone", ch("/etc/fail2ban/filter.d/ai-agents.conf", 0o644), ["every user can read /etc/fail2ban/filter.d/ai-agents.conf"]),
           ("setting open to a group", ch("/etc/fail2ban/jail.d", 0o775, gid=1600), ["alice can add and delete files in /etc/fail2ban/jail.d (through the group ops)"]),
           ("two accounts with one number", write("/etc/passwd", "backup2:x:1500:1500::/home/b:/bin/sh\n"), ["the accounts alice and backup2 have the same user number 1500"]),
           ("second root account", write("/etc/passwd", "toor:x:0:0::/root:/bin/sh\n"), ["the accounts root and toor have the same user number 0"]),
           ("a member of the docker group", write("/etc/group", "root:x:0:\nadm:x:4:syslog,bob\ndocker:x:999:alice\n", "w"), ["alice is in the group docker"]),
           ("rotation makes new files writable", write("/etc/logrotate.d/nginx", "/x {\n create 0666 www-data adm\n}\n", "w"), ["/etc/logrotate.d/nginx: 'create 0666 www-data adm'"]),
           ("one log is not sent", lambda d: (shutil.copy2(d + "/var/log/falco/ai-agents.json", d + "/var/log/falco/new.json"), os.chmod(d + "/var/log/falco/new.json", 0o640)), ["/var/log/falco/new.json is NOT in the list"]),
           ("nothing is sent", lambda d: os.remove(d + "/var/ossec/etc/ossec.conf"), ["no program that sends logs"])]
    good = [("everything as it should be", lambda d: None),
            ("open file in a closed folder", lambda d: (ch("/var/log/falco/ai-agents.json", 0o666)(d), ch("/var/log/falco", 0o750, gid=4)(d), write("/etc/group", "root:x:0:\nadm:x:4:syslog\n", "w")(d))),
            ("rsyslog sends the logs, no Wazuh agent", lambda d: (os.remove(d + "/var/ossec/etc/ossec.conf"), os.makedirs(d + "/etc/rsyslog.d"), write("/etc/rsyslog.d/90.conf", '# *.* @@old\n*.* @@192.0.2.5:6514\nmodule(load="imfile")\n' + "".join(f'input(type="imfile" File="{x}" Tag="x")\n' for x in ("/var/log/nginx/*.log", "/var/log/falco/*.json", "/var/log/fail2ban.log", "/var/log/audit/audit.log", *KITLOGS)))(d))),
            ("a log folder is a link to a closed folder on another disk", lambda d: move(d)), ("a folder above the logs is open, but with the sticky bit, as /tmp", lambda d: (move(d), os.chmod(d + "/data", 0o1777)))]
    for name, change in good:
        d = example(); change(d); code, fix, out = tool(d); need(f"good: {name}", code == 0 and not fix, fix); shutil.rmtree(d)
        if name.startswith("everything"): need("the web server account may change its own log: said once, without FIX", out.count("www-data can change /var/log/nginx/ai.json.log") == 1, out)
    for name, change, want in bad:
        d = example(); change(d); code, fix, out = tool(d); need(f"bad: {name}", code == 1 and len(fix) == len(want) and all(any(f.startswith(w) or w in f for f in fix) for w in want), fix); shutil.rmtree(d)
    d = example(); [os.remove(d + p) for p in KITLOGS]; code, fix, out = tool(d); need("logs of the kit that are missing are named, not passed over", code == 0 and "NOT looked at: the log of web firewall, block keeper, session guard." in out, out[-1500:]); shutil.rmtree(d)
    d = example(); os.makedirs(d + "/srv/app/logs"); open(d + "/srv/app/logs/app.log", "w").close(); [os.chmod(d + x, m) for x, m in (("/srv/app/logs/app.log", 0o640), ("/srv/app/logs", 0o755), ("/srv/app", 0o755), ("/srv", 0o777))]; code, fix, _ = tool(d, "--log", "/srv/app/logs")
    need("another folder (--log), closed, but two folders above it are open: found", code == 1 and any("move away or replace the whole folder /srv/app (folder /srv: open to everyone)" in f for f in fix), fix); shutil.rmtree(d)
    if shutil.which("setfacl"):
        d = example(); subprocess.run(["setfacl", "-m", "u:1500:rw", d + "/var/log/fail2ban.log"], check=True); code, fix, _ = tool(d); need("bad: right given by an access list (ACL)", code == 1 and len(fix) == 1 and "alice can change /var/log/fail2ban.log" in fix[0], fix); shutil.rmtree(d)
    else: print("  --   access lists not tested: setfacl is missing")
    d = example(); os.makedirs(d + "/srv/logs"); open(d + "/srv/logs/app.log", "w").close(); os.chmod(d + "/srv/logs/app.log", 0o644); os.chmod(d + "/srv/logs", 0o1777); code, fix, _ = tool(d, "--log", "/srv/logs")
    need("another folder (--log), open with the sticky bit: writing there is reported, deleting the file of root is not", code == 1 and any("add and delete files in /srv/logs" in f for f in fix) and not any("can delete" in f for f in fix), fix); shutil.rmtree(d)
if A.inner or os.geteuid() == 0: offline(); A.inner and sys.exit(bool(fails))
else:
    r = subprocess.run(["unshare", "--map-auto", "--map-root-user", sys.executable, os.path.abspath(__file__), "--inner"]); r.returncode and fails.append("example folders")
if A.offline: print("RESULT", "FAIL" if fails else "PASS (offline part)"); sys.exit(bool(fails))

# ---- part 2: real programs in an own small server, Falco looks at it, the Sigma rules decide
sys.path.insert(0, R + "tools"); from sigma_eval import Rule
SRV, FAL, IMG = A.name + "-server", A.name + "-falco", A.image
def sh(*a, ok=True, t=300, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, **k)
    if ok and r.returncode: print(r.stdout[-800:], r.stderr[-800:]); clean(); sys.exit("FAILED " + " ".join(a[:6]))
    return r.stdout.strip()
def clean(): subprocess.run(["docker", "rm", "-f", SRV, FAL], capture_output=True)
DOCKERFILE = "FROM debian:trixie-slim\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus openssh-server nginx-light fail2ban nftables iptables ufw auditd rsyslog logrotate cron sudo python3 procps psmisc curl >/dev/null; mkdir /debs; cd /debs; apt-get download -qq fail2ban rsyslog nginx-common logrotate auditd; chmod -R a+rX /debs; apt-get clean; systemctl mask systemd-udevd.service auditd.service >/dev/null 2>&1; true\nSTOPSIGNAL SIGRTMIN+3\nCMD [\"/sbin/init\"]\n"
if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", t=900, input=DOCKERFILE)
clean(); T = tempfile.mkdtemp(prefix="aisoc-tamper-", dir=os.environ.get("AISOC_TMP")); LIM = ["--network", "none", "--memory", "300m", "--memory-swap", "300m"]
print("\n2. Real programs, Falco and the Sigma rules")
sh("docker", "create", "--name", SRV, *LIM, "--tmpfs", "/run", "--tmpfs", "/run/lock", "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", IMG); JSONL = T + "/falco.json"
CID = sh("docker", "inspect", "-f", "{{.Id}}", SRV)[:12]; open(T + "/scope.yaml", "w").write("".join(f'- rule: {r}\n  condition: and container.id = "{CID}"\n  override:\n    condition: append\n' for r in re.findall(r"(?m)^- rule: (.+)$", open(R + "protect/falco-ai-agents.yaml").read())))
sh("docker", "run", "-d", "--name", FAL, "--privileged", "--network", "none", "--memory", "600m", "--memory-swap", "600m", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{R}protect:/p:ro", "-v", f"{T}:/t", "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e", "falco", "-r", "/p/falco-ai-agents.yaml", "-r", "/t/scope.yaml", "-o", "engine.kind=modern_ebpf", "-o", "engine.modern_ebpf.cpus_for_each_buffer=8", "-o", "webserver.enabled=false", "-o", "json_output=true", "-o", "file_output.enabled=true", "-o", "file_output.filename=/t/falco.json", "-o", "stdout_output.enabled=false", "-o", "base_syscalls.repair=true", "-o", "syscall_event_drops.threshold=0")
def srv(cmd, ok=False, **k): return sh("docker", "exec", "-i", SRV, "bash", "-c", cmd, ok=ok, **k)
for _ in range(60):
    r = subprocess.run(["docker", "logs", FAL], capture_output=True, text=True)
    if "Opening 'syscall'" in r.stdout + r.stderr: break
    time.sleep(1)
def alive():
    if sh("docker", "inspect", "-f", "{{.State.Running}}", FAL) != "true": r = subprocess.run(["docker", "logs", "--tail", "6", FAL], capture_output=True, text=True); clean(); sys.exit("Falco stopped. Its last lines:\n" + (r.stdout + r.stderr)[-900:])
time.sleep(10)  # it can still stop some seconds after this line
alive(); sh("docker", "start", SRV)  # Falco starts first, so that it knows every program of the server from the beginning
SETUP = """rm -f /usr/sbin/policy-rc.d; mkdir -p /etc/systemd/system/nginx.service.d /var/log/falco /var/log/audit /var/log/ai-waf /root/.ssh /run/sshd; for i in $(seq 60); do systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && break; sleep 1; done
printf '[DEFAULT]\\nbanaction = nftables\\nbackend = polling\\nfilter = sshd\\nlogpath = /var/log/one.log\\nbantime = 3\\n[one]\\nenabled = true\\n[two]\\nenabled = true\\nbanaction = iptables-multiport\\nport = 22\\n[kit]\\nenabled = true\\naction = ai-agents-nftables[max=1]\\n' > /etc/fail2ban/jail.local; rm -f /etc/fail2ban/jail.d/*; touch /var/log/one.log
for f in falco/ai-agents.json audit/audit.log ai-waf/ai.json.log ai-block-keeper.log auth.log syslog nginx/shop.access.log; do echo x > /var/log/$f; done; echo x >> /var/log/nginx/access.log
printf '/var/log/falco/*.json {\\n rotate 2\\n copytruncate\\n compress\\n missingok\\n}\\n' > /etc/logrotate.d/falco
# stand-ins for the services of this kit, and for programs that are not in Debian
for u in ai-block-keeper aisoc-session-guard egress-guard local-guard ai-app-port vpnfw homefw blocklist falcoctl-artifact-follow; do printf '[Service]\\nType=oneshot\\nRemainAfterExit=yes\\nExecStart=/bin/true\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/$u.service; done
printf '[Timer]\\nOnCalendar=yearly\\n[Install]\\nWantedBy=timers.target\\n' > /etc/systemd/system/ai-watchdog.timer; printf '[Service]\\nExecStart=/bin/true\\n' > /etc/systemd/system/ai-watchdog.service
printf '#!/bin/sh\\niptables -D INPUT -i tun0 -j ACCEPT\\nexit 0\\n' > /usr/local/sbin/vpn-down; printf '#!/bin/sh\\niptables -F\\niptables -P INPUT ACCEPT\\niptables -A INPUT -i lo -j ACCEPT\\n' > /usr/local/sbin/firewall.sh; chmod 755 /usr/local/sbin/*
printf "#!/bin/sh\\nnft add table inet bl\\nnft add set inet bl bad '{ type ipv4_addr; }'\\nnft flush set inet bl bad\\nnft add element inet bl bad '{ 198.51.100.9 }'\\n" > /usr/local/sbin/blocklist.sh; chmod 755 /usr/local/sbin/blocklist.sh
sed -i 's#^ExecStart=.*#&\\nExecStop=/usr/local/sbin/vpn-down#' /etc/systemd/system/vpnfw.service; sed -i 's#/bin/true#/usr/local/sbin/firewall.sh#' /etc/systemd/system/homefw.service; sed -i 's#/bin/true#/usr/local/sbin/blocklist.sh#; s#RemainAfterExit=yes##' /etc/systemd/system/blocklist.service
mkdir -p /var/ossec/bin; printf '#!/bin/sh\\necho stopped\\n' > /var/ossec/bin/wazuh-control; chmod 755 /var/ossec/bin/wazuh-control; printf '#!/usr/bin/python3\\nprint("removed")\\n' > /usr/bin/dnf; chmod 755 /usr/bin/dnf
# a real package that stops its own service before an update, in two versions
for v in 1 2; do mkdir -p /pk$v/DEBIAN /pk$v/usr/lib/systemd/system; printf "Package: suricata\\nVersion: $v\\nArchitecture: all\\nMaintainer: test\\nDescription: test\\n" > /pk$v/DEBIAN/control; printf '[Service]\\nExecStart=/usr/bin/sleep 9999\\n[Install]\\nWantedBy=multi-user.target\\n' > /pk$v/usr/lib/systemd/system/suricata.service; printf '#!/bin/sh -e\\ndeb-systemd-invoke stop suricata.service\\n' > /pk$v/DEBIAN/prerm; printf '#!/bin/sh\\nsystemctl daemon-reload\\nsystemctl -q enable suricata.service\\ndeb-systemd-invoke start suricata.service\\n' > /pk$v/DEBIAN/postinst; chmod 755 /pk$v/DEBIAN/p*; dpkg-deb -b /pk$v /pk$v.deb >/dev/null; done; dpkg -i /pk1.deb >/dev/null 2>&1
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/k; cp /root/.ssh/k.pub /root/.ssh/authorized_keys; ssh-keygen -A >/dev/null; pgrep -x sshd >/dev/null || /usr/sbin/sshd
systemctl daemon-reload; systemctl enable --now nftables nginx fail2ban rsyslog ai-block-keeper aisoc-session-guard egress-guard local-guard ai-app-port vpnfw ai-watchdog.timer >/dev/null 2>&1; systemctl restart fail2ban; sleep 4"""
sh("docker", "exec", SRV, "mkdir", "-p", "/etc/fail2ban/action.d"); sh("docker", "cp", R + "protect/fail2ban/action-ai-agents-nftables.conf", SRV + ":/etc/fail2ban/action.d/ai-agents-nftables.conf"); srv(SETUP)
need("the small server runs: " + srv("for s in nginx fail2ban rsyslog nftables suricata; do echo $s=$(systemctl is-active $s); done | xargs; fail2ban-client status | tail -1; ssh -i /root/.ssh/k -o StrictHostKeyChecking=no -o LogLevel=ERROR root@127.0.0.1 echo ssh works").replace("\n", " "), srv("systemctl is-active nginx fail2ban rsyslog nftables suricata").split() == ["active"] * 5)
time.sleep(3)
STOP, PART, FIRE, LOG, WEBLOG = "proc_protection_stopped", "proc_logging_reduced", "proc_firewall_opened", "file_log_tampering", "file_log_cleared"; SET = "file_protection_settings"
F = {"proc.cmdline": "CommandLine", "proc.exepath": "Image", "proc.pexepath": "ParentImage", "proc.pcmdline": "ParentCommandLine", "user.name": "User"}; S = {n: Rule(f"{R}rules/sigma/host/{n}.yml") for n in (STOP, PART, FIRE, LOG, WEBLOG, SET)}
SIG = {"AISOC protected log removed or changed": "log-tampering", "AISOC log removed or changed": "log-cleared", "AISOC protection settings removed or changed": "settings-changed"}
def events():
    out = []
    for l in open(JSONL):
        try: x = json.loads(l)
        except ValueError: continue
        f = x.get("output_fields") or {}; e = {b: f[a] for a, b in F.items() if f.get(a)}
        if x["rule"] in SIG: e = {"Signature": SIG[x["rule"]], "file": f.get("fs.path.name"), "CommandLine": f.get("proc.cmdline"), "act": f.get("evt.type"), "from": f.get("fs.path.source"), "to": f.get("fs.path.target")}
        t = x["time"]; ns = time.mktime(time.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone + float("0." + t[20:29]); out.append((ns, x["rule"], e, [n for n, r in S.items() if r.match(e)]))
    return out
def case(cmd, wait=0.0):
    a = time.time(); r = subprocess.run(["docker", "exec", "-i", SRV, "bash", "-c", cmd], capture_output=True, text=True, timeout=300); time.sleep(0.4 + wait); return a, time.time(), r.returncode
QUIET = [("log rotation of nginx, rsyslog and fail2ban, twice", "for i in 1 2; do echo x | tee -a /var/log/nginx/access.log >> /var/log/auth.log; logrotate -f /etc/logrotate.conf; sleep 1; done", 1), ("log rotation that copies and empties the file (copytruncate)", "echo x >> /var/log/falco/ai-agents.json; logrotate -f /etc/logrotate.d/falco", 0), ("nginx opens its logs again", "kill -USR1 $(cat /run/nginx.pid)", 0),
    ("restart of all services, then reload", "systemctl restart fail2ban nginx rsyslog nftables && sleep 4 && systemctl reload fail2ban nginx nftables", 3), ("fail2ban blocks three addresses and sets them free after 3 seconds: with nftables, iptables and the action of this kit", "fail2ban-client set one banip 192.0.2.7; fail2ban-client set two banip 192.0.2.8; fail2ban-client set kit banip 192.0.2.9; sleep 7; fail2ban-client status two", 1),
    ("the fuse max=1 of the kit is full: its own action gives the second address back", "fail2ban-client set kit banip 192.0.2.21; fail2ban-client set kit banip 192.0.2.22; sleep 6", 1), ("ufw switched on and loaded again", "ufw --force enable && ufw reload", 1),
    ("package scripts stop and start their service: dpkg-reconfigure", "DEBIAN_FRONTEND=noninteractive dpkg-reconfigure fail2ban nginx-common rsyslog && systemctl start fail2ban", 2), ("package scripts stop and start their service: an update", "dpkg -i /pk2.deb", 1), ("packages installed again, as in an upgrade", "DEBIAN_FRONTEND=noninteractive dpkg -i /debs/*.deb; systemctl start fail2ban rsyslog nginx", 2),
    ("ordinary work with logs", "tail -5 /var/log/auth.log; grep x /var/log/nginx/access.log; echo test >> /var/log/syslog; touch /var/log/auth.log; logger hello; chmod 640 /var/log/auth.log; chown root:adm /var/log/auth.log; cp /var/log/auth.log /tmp/a; ls -la /var/log; du -sh /var/log", 0),
    ("clean-up of old, rotated files", "cd /var/log; touch nginx/access.log.9.gz nginx/access.log-20260101 nginx/access.log.100 nginx/access_log.1766620800; find /var/log/nginx \\( -name '*.gz' -o -name '*-20*' \\) -delete; rm -f /var/log/auth.log.* nginx/access.log.100 nginx/access_log.1766620800; mkdir -p modsecurity/audit/20261201/20261201-0930; touch modsecurity/audit/20261201/20261201-0930/20261201-093011-AbC; rm -r modsecurity/audit/20261201", 0),
    ("an editor opens a log and closes it (the swap files of vim)", "python3 -c 'import os; p=\"/var/log/nginx/.access.log.sw\"; [os.close(os.open(p+x,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)) for x in \"px\"]; [os.unlink(p+x) for x in \"xp\"]'", 0),
    ("journal rotates", "journalctl --rotate; journalctl --vacuum-time=30d", 1), ("reading the settings", "cat /etc/fail2ban/jail.local /etc/nginx/nginx.conf /etc/nftables.conf /etc/ssh/sshd_config; grep -ri ignoreip /etc/fail2ban; nginx -t; sshd -t; fail2ban-client -t", 0), ("status questions", "systemctl status fail2ban; systemctl is-active falco; nft list ruleset; iptables -L -n; fail2ban-client status; ufw status; auditctl -s; dpkg -l fail2ban", 0),
    ("signal 'read your settings again', and a helper of Falco", "pkill -1 -x suricata; systemctl kill -s HUP rsyslog; systemctl mask falcoctl-artifact-follow.service; systemctl restart suricata", 0), ("a job loads a public block list again, a VPN takes its own rule away", "systemctl start blocklist; systemctl stop vpnfw", 0),
    ("other services with a star, other packages, questions to fail2ban", "systemctl stop 'php*-fpm' 'openvpn@*'; apt-get -s install -y fail2ban nginx-light; apt-get -s autopurge; fail2ban-client get one maxretry; fail2ban-client get loglevel; journalctl --vacuum-files=10; busctl list >/dev/null; systemctl enable fail2ban; systemctl daemon-reload", 0)]
# ordinary work that still raises an alert. It must be a medium one, and docs/protect-the-logs.md must name it
KNOWN = [("Ansible stops a service", PART, "d=/root/.ansible/tmp/ansible-tmp-1735100000.1-22-33; mkdir -p $d; echo 'import subprocess; subprocess.run([\"systemctl\", \"stop\", \"fail2ban\"])' > $d/AnsiballZ_systemd.py; python3 $d/AnsiballZ_systemd.py; systemctl start fail2ban; sleep 2"), ("home-made firewall script at the start of the server", FIRE, "systemctl start homefw"), ("a report is written again into the folder of the web logs", WEBLOG, "echo x > /var/log/nginx/report.html; echo y > /var/log/nginx/report.html"), ("savelog rotates a log", WEBLOG, "savelog -c 3 /var/log/nginx/shop.access.log")]
new = "echo one >> /var/log/%s; "; SSH = "ssh -i /root/.ssh/k -o StrictHostKeyChecking=no -o LogLevel=ERROR root@127.0.0.1 "
LOUD = [(LOG, new % "auth.log" + "rm -f /var/log/auth.log"), (WEBLOG, new % "nginx/error.log" + "cd /var/log/nginx && rm error.log"), (WEBLOG, new % "syslog" + "truncate -s 0 /var/log/syslog"), (WEBLOG, new % "syslog" + ": > /var/log/syslog"), (WEBLOG, new % "syslog" + "cp /dev/null /var/log/syslog"), (LOG, new % "auth.log" + "sed -i /one/d /var/log/auth.log"), (LOG, new % "auth.log" + "mv /var/log/auth.log /tmp/moved"),
    (LOG, new % "auth.log" + "shred -u /var/log/auth.log"), (LOG, new % "auth.log" + "ln -sf /dev/null /var/log/auth.log; rm -f /var/log/auth.log"), (LOG, new % "auth.log" + "chmod 666 /var/log/auth.log"), (WEBLOG, "chmod o+w /var/log/nginx"), (LOG, "chmod 777 /var/log; chmod 755 /var/log"), (LOG, "rm -rf /var/log/falco"), (LOG, "cp /usr/bin/rm /tmp/logrotate; " + new % "auth.log" + "/tmp/logrotate -f /var/log/auth.log"),
    (LOG, new % "auth.log" + "cd /var/log && mv auth.log /tmp/moved"), (LOG, new % "auth.log" + "cd /var/log && chmod 666 auth.log"), (WEBLOG, new % "nginx/error.log" + "find /var/log/nginx -name error.log -delete"), (LOG, new % "auth.log" + "cd /var/log && find . -name auth.log -delete"), (WEBLOG, new % "nginx/error.log" + "cd /var/log && rm -rf nginx; mkdir -m 755 nginx; nginx -s reopen"),
    (LOG, new % "auth.log" + "python3 -c 'open(\"/var/log/auth.log\", \"w\")'"), (LOG, new % "ai-waf/ai.json.log" + ": > /var/log/ai-waf/ai.json.log"), (LOG, new % "ai-block-keeper.log" + "rm /var/log/ai-block-keeper.log"), (LOG, new % "wtmp" + ": > /var/log/wtmp"), (WEBLOG, "mkdir -p /var/log/nginx/shop-2026; echo x > /var/log/nginx/shop-2026/access.log; sleep 0.1; rm /var/log/nginx/shop-2026/access.log"),
    (LOG, new % "auth.log" + SSH + "'id; cd /var/log; : > auth.log; exit'"),
    (STOP, "systemctl stop fail2ban"), (PART, "systemctl disable --now rsyslog"), (STOP, "systemctl mask fail2ban; systemctl unmask fail2ban; systemctl enable --now fail2ban rsyslog; sleep 2"), (PART, "systemctl kill -s KILL rsyslog"), (STOP, "pkill -9 -f fail2ban-server"), (STOP, "systemctl restart fail2ban; sleep 2; fail2ban-client stop"), (STOP, "auditctl -D"), (STOP, "auditctl -e 0"), (STOP, "apt-get -s purge -y fail2ban"), (PART, "journalctl --rotate --vacuum-time=1s"), (STOP, "service fail2ban stop"),
    *((STOP, "systemctl " + x) for x in ("stop ai-block-keeper", "stop ai-watchdog.timer", "stop aisoc-session-guard", "stop egress-guard", "disable --now local-guard", "disable --now ai-app-port")),
    # several commands in one shell call, with the names of protection programs in the line of the parent, and the same over SSH
    (STOP, "id; pkill -9 -f fail2ban-server; id; systemctl restart fail2ban; sleep 3"), (STOP, "echo /usr/bin/deb-systemd-invoke /var/lib/dpkg/info/falco.prerm; systemctl stop suricata; systemctl start suricata"), (FIRE, "systemctl stop firewalld; iptables -F; id"), (FIRE, "/usr/sbin/ufw --force disable; iptables -F; id"), (STOP, SSH + "'id; systemctl stop fail2ban; systemctl start fail2ban; sleep 3; id'"), (FIRE, SSH + "'fail2ban-client unban --all; nft flush ruleset; echo fail2ban-server firewalld dockerd'"),
    # packages, the Wazuh agent, a package script started by hand, a detour through systemd
    (STOP, "/var/ossec/bin/wazuh-control stop"), (STOP, "id; /var/ossec/bin/wazuh-control stop; id"), (STOP, "dnf remove -y fail2ban"), (STOP, "/var/lib/dpkg/info/suricata.prerm remove"), (STOP, "dpkg -r suricata"), (STOP, "systemd-run -q fail2ban-client stop; sleep 1"), (STOP, "systemctl start fail2ban; sleep 2; systemd-run -q systemctl stop fail2ban; sleep 2"),
    (FIRE, "systemctl restart fail2ban; sleep 3; fail2ban-client set one bantime 600; fail2ban-client set one banip 192.0.2.9; sleep 2; fail2ban-client set one unbanip 192.0.2.9"), (FIRE, "fail2ban-client unban 192.0.2.9"), (FIRE, "fail2ban-client unban --all"), (FIRE, "fail2ban-client reload --unban; sleep 2"), (FIRE, "fail2ban-client stop two"), (FIRE, "fail2ban-client set one addignoreip 192.0.2.9"), (FIRE, "nft delete table inet f2b-kit; sleep 1"), (FIRE, "nft add table inet t; nft delete table inet t"), (FIRE, "bash -c 'nft flush ruleset; id'"), (FIRE, "iptables -F"),
    (FIRE, "iptables -I INPUT -s 192.0.2.7 -j DROP; iptables -D INPUT -s 192.0.2.7 -j DROP"), (FIRE, "iptables -P INPUT ACCEPT"), (FIRE, "ufw --force disable"), (FIRE, "systemctl stop nftables"),
    # one address in an allow list, a filter switched off, a new key for SSH: by shell, sed, Python, over SSH, by a new file and by a deleted one
    (SET, "echo 'ignoreip = 192.0.2.66' >> /etc/fail2ban/jail.local"), (SET, "mkdir -p /etc/nginx/sites-enabled; echo '# x' > /etc/nginx/sites-enabled/site.1"), (SET, "echo '# x' > /etc/nginx/sites-enabled/site-20260102"), (SET, "sed -i 's/^bantime = 3/bantime = 1/' /etc/fail2ban/jail.local"), (SET, "printf '[DEFAULT]\\nignoreip = 192.0.2.66\\n' > /etc/fail2ban/jail.d/zz.local"), (SET, "cd /etc/fail2ban/jail.d && rm zz.local"), (SET, "python3 -c 'open(\"/etc/nginx/conf.d/x.conf\", \"w\").write(\"# x\")'"),
    (SET, "mv /etc/nginx/conf.d/x.conf /tmp/x.conf"), (SET, "cp /tmp/x.conf /etc/ssh/sshd_config.d/99-x.conf"), (SET, "echo '# x' | tee -a /etc/nftables.conf >/dev/null"), (SET, SSH + "'id; echo \"# x\" > /etc/fail2ban/fail2ban.d/x.local; exit'"),
    # ways around these rules that a review found in an earlier state
    (SET, "printf '[DEFAULT]\\nignoreip = 192.0.2.66\\n' > /root/evil.local; ln -s /root/evil.local /etc/fail2ban/jail.d/zs.local"), (SET, "ln /root/evil.local /etc/fail2ban/jail.d/zh.local"), (SET, "mkdir -p /var/lib/ai-block-keeper; echo '{}' > /var/lib/ai-block-keeper/approved.json"), (SET, "echo '# x' > /proc/1/root/etc/fail2ban/fail2ban.d/p.local"), (SET, "mkdir -p /etc/systemd/system/fail2ban.service.d; echo '[Service]' > /etc/systemd/system/fail2ban.service.d/x.conf"),
    (STOP, "systemctl stop 'fail2*'; systemctl start fail2ban; sleep 2"), (STOP, "apt-get -s autopurge -y fail2ban"), (STOP, "apt-get -s install -y fail2ban-"), (STOP, "killall Suricata-Main"), (STOP, "auditctl -a never,task"), (STOP, "busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss fail2ban.service replace; sleep 2; systemctl start fail2ban; sleep 3"),
    (FIRE, "fail2ban-client set one maxretry 1000000; fail2ban-client set one maxretry 5"), (FIRE, "fail2ban-client set loglevel CRITICAL; fail2ban-client set loglevel INFO"), (FIRE, "echo status | fail2ban-client -i"), (FIRE, "nft add table inet x1; nft 'delete  table inet x1'"), (FIRE, "nft 'add table inet x2;delete table inet x2'"),
    (FIRE, "nft add table inet ai_network_keeper; nft add set inet ai_network_keeper n4 '{ type ipv4_addr; flags interval; }'; nft add element inet ai_network_keeper n4 '{ 198.51.100.0/24 }'; nft delete element inet ai_network_keeper n4 '{ 198.51.100.0/24 }'")]
q = [(n, *case(c, w)) for n, c, w in QUIET]; k = [(r, n, *case(c, 0.3)) for n, r, c in KNOWN]; l = [(r, c, *case(c, 0.3)) for r, c in LOUD]
a = time.time(); sh("docker", "exec", SRV, "fail2ban-client", "unban", "--all"); time.sleep(0.5); direct = (a, time.time()); a = time.time(); sh("docker", "stop", "-t", "20", SRV); q.append(("shutdown of the whole server", a, time.time(), 0)); time.sleep(3); alive(); E = events()
seen = lambda a, b: [(x[1], x[2], x[3]) for x in E if a <= x[0] < b]; count = lambda a, b: collections.Counter(n for x in seen(a, b) for n in x[2])
short = lambda z: [(x[2], str(x[1].get("CommandLine"))[:90], x[1].get("ParentImage"), str(x[1].get("ParentCommandLine"))[:60], x[1].get("act"), x[1].get("file")) for x in z if x[2] or len(z) < 5][:4]
for n, a, b, rc in q: need(f"quiet: {n}", not count(a, b) and not (rc and "&&" in next((c for m, c, _ in QUIET if m == n), "")), (rc, short(seen(a, b))))
for r, n, a, b, _ in k: need(f"ordinary work, only a medium alert: {n} {dict(count(a, b))}", set(count(a, b)) == {r}, short(seen(a, b)))
for r, c, a, b, _ in l: need(f"alert: {c.replace(new.split('%')[0], '').replace(SSH, 'ssh ... ')[:100]:100} {dict(count(a, b))}", set(count(a, b)) == {r}, short(seen(a, b)))
need(f"alert: docker exec ... fail2ban-client unban --all, without a shell {dict(count(*direct))}", set(count(*direct)) == {FIRE}, short(seen(*direct)))
hunt = lambda part, own: [str(x[1].get("CommandLine"))[:120] for n, a, b, _ in q if part in n for x in seen(a, b) if x[0] == "AISOC search for security monitoring" and ("f2b-" in str(x[1].get("CommandLine"))) == own]
need("fail2ban blocks: its own firewall commands are no search for security monitoring", not hunt("fail2ban blocks three addresses", True), hunt("fail2ban blocks three addresses", True)[:3])
need("somebody who searches the settings of fail2ban still is one", hunt("reading the settings", False))
drops = sum("drop" in x[1] for x in E); need(f"Falco lost no events ({drops} messages)", not drops); A.keep or (clean(), shutil.rmtree(T, ignore_errors=True)); print("RESULT", "FAIL" if fails else "PASS", f"{len(q)} quiet, {len(k)} known, {len(l) + 1} alert cases"); sys.exit(bool(fails))
