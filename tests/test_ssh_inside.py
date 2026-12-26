#!/usr/bin/env python3
"""protect/ssh-ai-agents: SSH settings and session guard. An attacker with a stolen key against an ordinary administrator, with harmless commands only.
  --offline   only the first part: needs no containers
  --falco     second part with the real Falco, then only the cases for "blind". About 3 minutes. One more container needs up to 700 MB (591 MB measured)
The third part is about mistakes of an administrator: in all tested cases he gets in again. The switch-on of the SSH settings has its own test: tests/test_ssh_settings.py
The second part uses a real sshd and systemd in own containers and an own closed network (aisoc-ssh-*). Without --falco, a stand-in for bash writes each start
of bash in Falco's format, with the real login number from the kernel. It writes ALL starts, more than our Falco rules would."""
import argparse, atexit, collections, importlib.util, json, os, random, re, shlex, shutil, subprocess, sys, tempfile, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; S = R + "protect/ssh-ai-agents/"; sys.path[:0] = [R + "tools", R + "tests"]; sys.dont_write_bytecode = True; import systems
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--falco", action="store_true"); P.add_argument("--keep", action="store_true", help="leave the containers for a closer look"); P.add_argument("--system", default="debian", choices=systems.SYSTEMS, help="tests/systems.py"); A = P.parse_args()
from sigma_eval import Rule
spec = importlib.util.spec_from_file_location("guard", S + "session_guard.py"); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
fails = []; need = lambda name, ok, why="": (print(f"  {'ok  ' if ok else 'FAIL'} {name}", "" if ok else why, flush=True), ok or fails.append(name))

# The harmless lists of lab/pipeline/shell.sh: every bash -c "..." line, with its loops
def lab(role):
    a, b = open(R + "lab/pipeline/shell.sh").read().split("\nelse\n"); out = []
    for m in re.finditer(r"(?:for i in ([\d ]+); do )?bash -c ([\"'])(.*?)\2(?=[;\s])", a if role == "attack" else b, re.S):
        out += [m[3].replace("$i", i) for i in (m[1] or "1").split()]
    return out
ATTACK, PERSON = lab("attack"), lab("person")
ADMIN = ["systemctl status ssh --no-pager", "journalctl -n 20 --no-pager", "tail -50 /var/log/dpkg.log", "ps aux | grep sshd", "du -sh /var/log 2>/dev/null", "df -h /", "cat /etc/hosts", "uptime; who", "find /etc -name '*.conf' | wc -l",
         "for f in /etc/hosts /etc/hostname; do cat $f; done", "grep -i error /var/log/dpkg.log | tail -5", "ls -lt /etc | head", "ss -tln", "id bob; groups bob", "echo done"]  # our own list of ordinary work

print("1. Without containers")
M = json.load(open(R + "rules/wazuh5/monitors.json")); by = {}
for m in M:
    t = json.dumps(m); k = {"written in the style": "style", "starts with a comment": "comment"}; k = next((v for x, v in k.items() if x in t), None)
    if k: by[k] = int(re.search(r"params\.n >= (\d+)", t)[1]); need(f"monitor '{k}' looks at the same 10 minutes and the same 60 characters", "||-10m" in t and "length() - 60" in t and g.WINDOW == 600)
need(f"the guard counts like the kit's shell monitors: {by}", by == g.LIMIT, g.LIMIT)
rules = {k: Rule(f"{R}rules/sigma/host/proc_ai_shell_{n}.yml") for k, n in (("style", "idiom"), ("comment", "comment"))}
parts = ["echo ---", 'echo "===', "echo  '###", "ECHO ---", "%{http_code}", "| head -5", "|tail -n 3", "| head", "2>&1", "2>/dev/null", "python3 -c 'x'", "python -", "python3 - <<E", "<<'EOF'", "<< \"PY\"", "<<< 'x'", "sed -n '1,9p' f", "sed -n 5p f", "sed -n 1,9p f", "for i in 1 2", "for  x  in a", "-----BEGIN", " -c # x", " -lc '# x", " eval \"# x", "ls /etc", ";", "\n", "true"]
rnd = random.Random(1); texts = ["bash -c " + c for c in ATTACK + PERSON + ADMIN] + ["bash -c " + " ".join(rnd.sample(parts, rnd.randint(1, 5))) for _ in range(20000)]
bad = [t for t in texts if set(g.kinds(t)) != {k for k, r in rules.items() if r.match({"CommandLine": t})}]; need(f"the guard and the Sigma rules give the same answer on {len(texts)} command lines", not bad, bad[:2])
T = tempfile.mkdtemp(prefix="aisoc-ssh-", dir=os.environ.get("AISOC_TMP")); atexit.register(shutil.rmtree, T, True)
def guard(**k):  # a guard with a log in a temporary folder. It decides, but it cannot end or lock anything here
    c = {"mode": "watch", "falco": T + "/f.json", "log": T + "/g.json", "minutes": 60, "users": {"keeper"}, "nets": [], "container": "host", "most": 3, **k}; open(c["falco"], "w").close(); open(c["log"], "w").close(); return g.Guard(c)
def ev(cmd, login, uid=None, box="host", **k): return json.dumps({"rule": "AISOC AI-style shell command", "tags": ["aisoc", "process"], "time": "2026-01-14T10:00:00.000000000Z", "output_fields": {"proc.cmdline": "bash -c " + cmd, "user.loginuid": login, "user.uid": login if uid is None else uid, "proc.exepath": "/usr/bin/bash", "container.name": box, "container.id": box, **k}}).encode()
people = {0: "root", 33: "www-data", 1001: "alice", 1002: "keeper", 1003: "erin"}; class_ = collections.namedtuple("pw", "pw_name"); g.pwd = type("pwd", (), {"getpwuid": staticmethod(lambda u: class_(people[u])), "getpwall": staticmethod(lambda: [])}); g.owned = lambda u: []; g.live = lambda u: set(); g.logins = lambda n: {"198.51.100.7"} if n == "alice" else set()
def run(events, **k):
    G = guard(**k)
    try: [G.event(e) for e in events]
    except Exception as x: return [{"action": f"CRASH {type(x).__name__}: {x}", "reason": ""}]
    return [json.loads(l) for l in open(T + "/g.json")]
act = lambda r: [(x["action"], x.get("why", "")[:19]) for x in r]
need("attack list: one line, would-lock", act(run([ev(c, 1001) for c in ATTACK])) == [("would-lock", "")])
need("ordinary lists: no line", not run([ev(c, 1001) for c in PERSON + ADMIN]))
need("the same command 20 times counts once", not run([ev(ATTACK[0], 1001)] * 20))
need("root is skipped", act(run([ev(c, 0) for c in ATTACK])) == [("skipped", "root is never locke")])
need("a system account is skipped", act(run([ev(c, 33) for c in ATTACK])) == [("skipped", "system account")])
need("the emergency account is skipped", act(run([ev(c, 1002) for c in ATTACK])) == [("skipped", "account is on the a")])
need("system services (no login) are ignored", not run([ev(c, u, 1001) for c in ATTACK for u in (-1, 4294967295)]))
need("a service that pretends to be somebody's login locks nobody, also when it runs as an ordinary account", not run([ev(c, 1001, u) for c in ATTACK for u in (33, 1003)]))
need("commands after sudo count for the account that logged in", act(run([ev(c, 1001, 0) for c in ATTACK])) == [("would-lock", "")])
need("a service under the name of a shell that is really su, sudo or an own program, with the login number of alice and root rights: nobody is locked", not run([ev(c, 1001, 0, **{"proc.exepath": x}) for c in ATTACK for x in ("/usr/bin/su", "/usr/bin/sudo", "/tmp/bash", "/usr/bin/../../tmp/bash")]))
need("Falco sends no path of the program for a command with root rights: a line 'blind'", [x["action"] for x in run([ev(c, 1001, 0, **{"proc.exepath": None}) for c in ATTACK])] == ["blind"])
need("commands in another container are ignored", not run([ev(c, 1001, box="shop") for c in ATTACK]))
from ipaddress import ip_network as net
need("address on the allow list is skipped", act(run([ev(c, 1001) for c in ATTACK], nets=[net("198.51.100.0/28")])) == [("skipped", "address 198.51.100.")])
need("another address is not skipped", act(run([ev(c, 1001) for c in ATTACK], nets=[net("192.0.2.0/24")])) == [("would-lock", "")])
g.live, g.logins = lambda u: {"203.0.113.66"}, lambda n: {"203.0.113.66", "198.51.100.7"}; need("the owner is at an allowed address, the attacker is at another one: not skipped", act(run([ev(c, 1001) for c in ATTACK], nets=[net("198.51.100.0/28")])) == [("would-lock", "")])
g.live, g.logins = lambda u: set(), lambda n: set(); need("unknown address and an allow list for addresses: skipped", act(run([ev(c, 1001) for c in ATTACK], nets=[net("192.0.2.0/24")])) == [("skipped", "source address unkn")])
r = run([json.dumps({"rule": "Falco internal: syscall event drop", "output_fields": {"n_drops": "9"}}).encode(), json.dumps({"rule": "x", "tags": ["aisoc"], "output_fields": {"proc.cmdline": "x", "container.name": "host"}}).encode(), b'{"output_fields" broken', ev("x\xff", 1001).replace(b"\\u00ff", b"\xff")]); need("lost events and missing fields are reported as 'blind', broken lines do no harm", [x["action"] for x in r] == ["blind", "blind"], r)
def blind(name, word, events, **k): r = run(events, **k); need(f"{name}: one line 'blind'", [x["action"] for x in r] == ["blind"] and word in r[0]["reason"], r)
cut = lambda c, **top: json.dumps({**json.loads(ev(c, 1001)), **top}).encode(); eight = [f"echo ---; ls {i}" for i in range(8)]
need("the guard knows the name of our Falco rule", f"- rule: {getattr(g, 'RULE', '?')}\n" in open(R + "protect/falco-ai-agents.yaml").read()); need("a rule of your own without tags: no line", not run([cut(c, rule="AISOC record of SSH commands", tags=[]) for c in eight]))
blind("Falco sends an empty container name", "container name", [ev(c, 1001, box=None) for c in eight]); blind("wrong name in 'container ='", "from: host", [ev(c, 1001) for c in eight], container="hosts")
blind("the tags are switched off in Falco", "tags", [cut(c, tags=[]) for c in eight]); blind("the fields are switched off in Falco", "output_fields", [cut(c, output_fields=None) for c in eight]); blind("Falco sends an empty login number", "user.loginuid", [ev(c, None, 1001) for c in eight]); blind("Falco sends an empty command", "proc.cmdline", [ev(c, 1001, **{"proc.cmdline": None}) for c in eight])
need("one bad event between good ones, and events from other containers: no line", not run([ev("ls", 1001)] + [ev(c, None, 1001) for c in eight[:3]] + [ev("ls", 1001)] + [ev(c, 1001, box="shop") for c in eight * 9]))
p = T + "/t.json"; open(p, "w").write("old\n"); t = g.Tail(p); open(p, "a").write("one\ntw"); a = t.lines(); open(p, "a").write("o\n"); a += t.lines(); os.rename(p, p + ".1"); open(p, "w").write("three\n"); [a.extend(t.lines()) for _ in range(3)]; open(p, "w").write("4\n"); [a.extend(t.lines()) for _ in range(3)]
need("the log reader starts at the end and follows both kinds of log rotation", a == [b"one", b"two", b"three", b"4"], a)
if A.offline: print("RESULT", "FAIL" if fails else "PASS (offline part)"); sys.exit(bool(fails))

print("\n2. Real sshd and systemd,", "real Falco" if A.falco else "a stand-in for Falco")
N, IMG = os.environ.get("AISOC_NAME", "aisoc-ssh") + ("-" + A.system) * (A.system != "debian"), systems.image(A.system); UNIT = systems.SSHD[A.system]; NET, VOL = N + "-lab", N + "-logs"; SRV, ATT, ADM, FAL = (f"{N}-{x}" for x in ("server", "attacker", "admin", "falco"))
def sh(*a, ok=True, t=300, **k):
    r = subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=t, **({} if "input" in k else {"stdin": subprocess.DEVNULL}), **k)
    if "is not running" in r.stderr and "daemon" in r.stderr: clean(); sys.exit("STOPPED: something stopped a test container from outside, for example because memory was low. Run the test again.")
    if ok and r.returncode: print(srv("journalctl -n 30 --no-pager -o cat", ok=False) if ok != "quiet" else ""); A.keep or clean(); sys.exit(f"FAILED {' '.join(a[:9])}: {r.stderr[-900:]}{r.stdout[-900:]}")
    return (r.stdout + ("" if ok else r.stderr)).strip()
def clean(): subprocess.run(["docker", "rm", "-f", SRV, ATT, ADM, FAL], capture_output=True); subprocess.run(["docker", "network", "rm", NET], capture_output=True); subprocess.run(["docker", "volume", "rm", VOL], capture_output=True)
def srv(cmd, ok=True, user="root", **k): cmd = re.sub(r"(systemctl (?:[^;\s]+ )*?)ssh(?=[;\s]|$)", r"\1" + UNIT, cmd); return sh("docker", "exec", "-i", "-u", user, SRV, "bash", "-c", cmd, ok=ok, **k)
def put(path, text, mode="644"): srv(f"mkdir -p $(dirname {path}); cat > {path}; chmod {mode} {path}", input=text)
free = int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) // 1024
if free < 2500 + 700 * A.falco: sys.exit(f"Only {free} MB of memory free, {2500 + 700 * A.falco} needed")
clean()
sh("docker", "network", "create", "--internal", NET, ok="quiet"); sh("docker", "volume", "create", VOL, ok="quiet"); lim = "--memory", "512m", "--memory-swap", "512m"
sh("docker", "run", "-d", "--name", SRV, "--network", NET, *lim, "--tmpfs", "/run", "--tmpfs", "/run/lock", "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_PTRACE", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", f"{VOL}:/var/log/falco", IMG, ok="quiet")
for c in (ATT, ADM): sh("docker", "run", "-d", "--name", c, "--network", NET, "--memory", "64m", IMG, "sleep", "1800", ok="quiet")
ip = {c: sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c) for c in (SRV, ATT, ADM)}; cid = sh("docker", "inspect", "-f", "{{.Id}}", SRV)[:12]
open(T + "/scope.yaml", "w").write("".join(f'- rule: {r}\n  condition: and container.id = "{cid}"\n  override:\n    condition: append\n' for r in re.findall(r"(?m)^- rule: (.+)$", open(R + "protect/falco-ai-agents.yaml").read()))); os.chmod(T, 0o755)
for _ in range(60):
    if srv("systemctl is-system-running", ok=False) in ("running", "degraded"): break
    time.sleep(0.5)
USERS = ("alice", "bob", "keeper", "dave", "erin", "frank", "gina"); sh("docker", "exec", ATT, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/root/.ssh/id_ed25519"); key = sh("docker", "exec", ATT, "cat", "/root/.ssh/id_ed25519"); pub = sh("docker", "exec", ATT, "cat", "/root/.ssh/id_ed25519.pub")
sh("docker", "exec", "-i", ADM, "bash", "-c", "mkdir -p /root/.ssh; umask 077; cat > /root/.ssh/id_ed25519", input=key + "\n")
srv("systemctl disable --now nginx fail2ban rsyslog 2>&1; mkdir -p /etc/sudoers.d; " + "; ".join(f"useradd -m -s /bin/bash {u}; echo {u}:test-Password-1 | chpasswd" for u in USERS) + "; for u in root " + " ".join(USERS) + f"; do h=$(getent passwd $u | cut -d: -f6); mkdir -p $h/.ssh; echo '{pub}' > $h/.ssh/authorized_keys; chown -R $u: $h/.ssh; chmod 700 $h/.ssh; done; echo 'alice ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/a; systemctl enable --now ssh")
OPT = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5"]
def ssh(user, cmd="echo in", box=ATT, *o, **k): return sh("docker", "exec", "-i", box, "ssh", *OPT, "-o", "BatchMode=yes", *o, f"{user}@{ip[SRV]}", *([cmd] if cmd else []), ok=False, **k)
PW = ["-o", "PubkeyAuthentication=no", "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1"]
def tries():
    sh("docker", "exec", ATT, "bash", "-c", "printf '#!/bin/sh\\necho test-Password-1\\n' > /ask; chmod 755 /ask"); pw = sh("docker", "exec", "-e", "SSH_ASKPASS=/ask", "-e", "SSH_ASKPASS_REQUIRE=force", ATT, "ssh", *OPT, *PW, f"bob@{ip[SRV]}", "echo in", ok=False)
    return {"login with a password": pw == "in", "root with a key": ssh("root") == "in", "an account that is not on the list": ssh("frank") == "in", "dave from another address": ssh("dave") == "in", "tunnel through the server": "SSH-2" in sh("docker", "exec", ATT, "timeout", "4", "ssh", *OPT, "-W", "127.0.0.1:22", f"alice@{ip[SRV]}", ok=False),
            "use of the visitor's key agent": "agent" in sh("docker", "exec", ATT, "ssh-agent", "bash", "-c", f"ssh-add -q; ssh {' '.join(OPT)} -A alice@{ip[SRV]} 'echo $SSH_AUTH_SOCK'", ok=False)}, {"alice with a key": ssh("alice") == "in", "dave from his own address": ssh("dave", "echo in", ADM) == "in", "copying a file (sftp)": "hosts" in sh("docker", "exec", ATT, "bash", "-c", f"scp {' '.join(OPT)} alice@{ip[SRV]}:/etc/hosts /tmp/ && ls /tmp", ok=False)}
b = tries(); doc = open(R + "docs/ssh-inside.md").read(); conf = open(S + "sshd-ai-agents.conf").read(); F = "/etc/ssh/sshd_config.d/00-ai-agents.conf"
srv("mkdir -p /kit"); [put(f"/kit/{f}", open(S + f).read()) for f in os.listdir(S) if os.path.isfile(S + f)]; put("/kit/sshd-ai-agents.conf", re.sub(r"(?m)^AllowUsers .*", f"AllowUsers alice@{ip[ATT]} alice@{ip[ADM]} bob@{ip[ATT]} keeper@{ip[ATT]} erin@{ip[ATT]} dave@{ip[ADM]} gina@{ip[ADM]}", conf))
page = re.findall(r"(?m)^python3 ssh_settings.py (?:check|on|keep)$", doc); o = srv("cd /kit; " + "; ".join(page[:2]), ok=False); ssh("alice"); o += srv("cd /kit; " + page[2], ok=False); need("the three commands of the page switch the SSH settings on", "Kept" in o, o); m = tries()
for x in b[0]: need(f"{x}: {'worked' if b[0][x] else 'did not work'} -> {'WORKS' if m[0][x] else 'refused'}", b[0][x] and not m[0][x])
for x in b[1]: need(f"{x}: works before and after", b[1][x] and m[1][x])

LOG = "/var/log/aisoc-session-guard.json"; pos = 0
def said(wait=0, want=None):
    """New lines of the guard. Waits until the wanted action is there."""
    global pos; end = time.time() + wait
    while True:
        l = srv(f"cat {LOG} 2>/dev/null", ok=False).splitlines()[pos:]
        if time.time() > end or any(f'"action": "{want}"' in x for x in l): pos += len(l); return [json.loads(x) for x in l]
        time.sleep(0.3)
def settings(**k):
    c = open(S + "session-guard.conf").read()
    for n, v in {"allow_users": "keeper", "container": N + "-server" if A.falco else "host", **k}.items(): c, i = re.subn(rf"(?m)^{n} =.*$", f"{n} = {v}", c); assert i == 1
    put("/etc/aisoc-session-guard.conf", c, "600"); srv("systemctl restart aisoc-session-guard", ok=False); time.sleep(1.5); return said()
put("/usr/local/sbin/aisoc-session-guard", open(S + "session_guard.py").read(), "755"); put("/etc/systemd/system/aisoc-session-guard.service", open(S + "aisoc-session-guard.service").read())
put("/etc/systemd/system/job.service", "[Service]\nUser=erin\nExecStart=/bin/bash /srv/job.sh\n"); put("/srv/job.sh", "\n".join("bash -c " + shlex.quote(c) for c in ATTACK) + "\nexec sleep 1000\n")
BASH = '''#!/usr/bin/python3 -IS
import json, os, socket, sys, time
c = " ".join(["bash", *sys.argv[1:]]); f = {"proc.cmdline": c, "user.loginuid": int(open("/proc/self/loginuid").read()), "user.uid": os.getuid(), "proc.exepath": "/usr/bin/bash", "container.id": "host", "container.name": "host"}
f["user.loginuid"] = -1 if f["user.loginuid"] == 4294967295 else f["user.loginuid"]; t = time.time_ns()
l = json.dumps({"rule": "stand-in for Falco", "tags": ["aisoc", "process"], "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t // 10**9)) + f".{t % 10**9:09}Z", "output_fields": f})
try: socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(l.encode(), "/run/standin.sock")
except OSError: pass
os.execv("/usr/bin/bash.real", ["bash", *sys.argv[1:]])
'''
WRITER = "import os,socket; s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.bind('/run/standin.sock'); os.chmod('/run/standin.sock',0o666)\nwhile True: d=s.recv(65536); f=open('/var/log/falco/ai-agents.json','ab'); f.write(d+b'\\n'); f.close()"
if not A.falco: put("/usr/bin/bash.new", BASH, "755"); srv("cp -p /usr/bin/bash /usr/bin/bash.real && mv /usr/bin/bash.new /usr/bin/bash"); sh("docker", "exec", "-d", SRV, "python3", "-c", WRITER)
if A.falco: sh("docker", "run", "-d", "--name", FAL, "--privileged", "--network", "none", "--memory", "700m", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{R}protect:/p:ro", "-v", f"{S}falco-session-guard.yaml:/etc/falco/config.d/ai-agents.yaml:ro", "-v", f"{T}:/t:ro", "-v", f"{VOL}:/var/log/falco",
   "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e", "falco", "-r", "/p/falco-ai-agents.yaml", "-r", "/t/scope.yaml", "-o", "stdout_output.enabled=false", "-o", "engine.modern_ebpf.cpus_for_each_buffer=8", "-o", "metrics.interval=15s"); t_falco = time.time()  # fewer buffers than on a real server, to save memory
for _ in range(40 * A.falco):  # Falco is ready when it reports a command, not when it says so
    srv("bash -c 'echo --- ready; id 2>&1 | head -1'")
    if "ready" in srv("cat /var/log/falco/ai-agents.json", ok=False): break
    time.sleep(1)
else: not A.falco or (print(sh("docker", "logs", FAL, ok=False)[-900:]), clean(), sys.exit("Falco reports nothing. It stopped, for example for lack of memory, or it cannot see the container"))
srv("install -m 640 /dev/null /var/log/falco/ai-agents.json")
srv("systemctl daemon-reload; systemctl enable aisoc-session-guard"); time.sleep(4); print("\nWatch mode")
r = settings(); need("starts in watch mode, without a warning", [x["action"] for x in r] == ["started"] and "warning" not in r[0], r)
for c in PERSON + ADMIN: ssh("bob", c)
r = said(3, "x"); need(f"ordinary administrator, {len(PERSON + ADMIN)} commands: no line", not r, r)
four = re.search(r"(?m)^for i in 1 2 3 4; do ssh .*$", doc)[0].replace("NAME@SERVER", f"{' '.join(OPT)} alice@{ip[SRV]}"); sh("docker", "exec", ATT, "bash", "-c", four); r = said(5, "would-lock"); need("the test of the whole chain from the page (four commands): would-lock", [(x["action"], x["user"]) for x in r] == [("would-lock", "alice")], r); srv("systemctl restart aisoc-session-guard"); time.sleep(1.5); said()
for c in ATTACK: ssh("alice", c)
r = said(5, "would-lock"); need(f"stolen account, {len(ATTACK)} harmless commands in the style of an agent: one line, would-lock", [x["action"] for x in r] == ["would-lock"] and r[0]["user"] == "alice" and r[0]["from"] == [ip[ATT]] and ssh("alice") == "in", r)
raw = [json.loads(l) for l in srv("cat /var/log/falco/ai-agents.json").splitlines()]; need("the log has the login numbers of the accounts", {srv("id -u alice"), srv("id -u bob")} <= {str(e["output_fields"].get("user.loginuid")) for e in raw}, collections.Counter(str(e["output_fields"].get("user.loginuid")) for e in raw))

print("\nAct mode"); times = []
r = settings(mode="act", allow_users="CHANGE-ME-emergency"); need("does not start without an emergency account, and does not try again and again", [x["action"] for x in r] == ["failed"] and srv("systemctl is-active aisoc-session-guard", ok=False) == "failed", r)
r = settings(mode="act", lock_minutes="0.6", allow_from=ip[ADM]); need("starts", [x["action"] for x in r] == ["started"], r)
def leave(user, n):  # an open session, a second program after sudo, one that stays after logout, and a shared connection
    sh("docker", "exec", "-d", ATT, "ssh", *OPT, f"{user}@{ip[SRV]}", f"sleep 9{n}1"); user == "alice" and ssh(user, f"sudo -n setsid sleep 9{n}2 >/dev/null 2>&1 < /dev/null &"); ssh(user, f"nohup setsid sleep 9{n}3 >/dev/null 2>&1 < /dev/null &"); sh("docker", "exec", ATT, "ssh", *OPT, "-M", "-S", f"/tmp/m-{user}", "-f", "-N", f"{user}@{ip[SRV]}")
left = lambda n: sorted(set(srv(f"pgrep -af '^sleep 9{n}[123]$' | cut -d' ' -f3", ok=False).split()))
leave("alice", 1); leave("bob", 2); srv("systemctl start job"); time.sleep(1); before = left(1), left(2); done = 0
o = srv("python3 -c \"import importlib.machinery as m; g = m.SourceFileLoader('g', '/usr/local/sbin/aisoc-session-guard').load_module(); print(sorted(g.live($(id -u bob))), sorted(g.live($(id -u erin))))\" 2>/dev/null", ok=False); need("the address of an open session comes from the kernel, not from the log", o == f"['{ip[ATT]}'] []", o)
for c in ATTACK:
    o = ssh("alice", c + "\necho in" if c.startswith("#") else c + "; echo in"); done += o.endswith("in")
    if not o.endswith("in"): break
r = said(6, "locked"); k = r[-1] if r else {}; times.append(k.get("seconds")); need(f"stolen account: locked {k.get('seconds')} s after the command that filled the count, {k.get('ended')} programs ended ({', '.join(k.get('programs', []))}), {done} of {len(ATTACK)} commands answered", [x["action"] for x in r] == ["locked"] and k["user"] == "alice" and k["from"] == [ip[ATT]], r)
need(f"open session, program after sudo and program left behind are gone: {before[0]} -> {left(1)}", len(before[0]) == 3 and not left(1)); o = ssh("alice"); need("a new login is refused", o != "in" and "denied" in o, o); o = ssh("alice", "echo in", ATT, "-S", "/tmp/m-alice"); need("the shared connection that was already open is dead too", o != "in", o)
need("the other administrator keeps his session and can log in", left(2) == before[1] and ssh("bob") == "in" and ssh("bob", "echo in", ATT, "-S", "/tmp/m-bob") == "in", left(2)); need("the system service of a third account sent the same commands. It still runs, and its account is free", srv("systemctl is-active job", ok=False) == "active" and ssh("erin") == "in")
t0 = time.time(); r = said(60, "unlocked"); need(f"the lock ends by itself (set to 36 s)", any(x["action"] == "unlocked" and x["by"] == "time" for x in r) and ssh("alice") == "in", r)
for c in ATTACK: ssh("keeper", c); ssh("gina", c, ADM)
r = said(4, "x"); need("emergency account and address on the allow list: only 'skipped'", sorted((x["action"], x["user"]) for x in r) == [("skipped", "gina"), ("skipped", "keeper")] and ssh("keeper") == "in" and ssh("gina", "echo in", ADM) == "in", r)
box = lambda user, login: srv(f"echo {login} > /proc/self/loginuid; " + "; ".join("bash -c " + shlex.quote(c) for c in ATTACK), ok=False, user=user)
box("root", 0); r = said(4, "skipped"); need("a login as root: skipped", [(x["action"], x["why"]) for x in r] == [("skipped", "root is never locked")], r)
box("www-data", srv("id -u bob")); r = said(3, "x"); need("a web service that was taken over and pretends to be bob's login: nobody is locked", not r and ssh("bob") == "in", r)
if A.falco:
    n = srv("grep -c /usr/bin/su /var/log/falco/ai-agents.json", ok=False); srv(f"echo {srv('id -u bob')} > /proc/self/loginuid; mkdir -p /tmp/l; ln -sf /usr/bin/su /tmp/l/bash; " + "; ".join("/tmp/l/bash --version -c " + shlex.quote(c) for c in ATTACK), ok=False, user="www-data"); r = said(3, "x"); m = srv("grep -c /usr/bin/su /var/log/falco/ai-agents.json", ok=False)
    need(f"the same service starts su under the name bash, so it has root rights: Falco reports it ({n} -> {m} lines), and nobody is locked", int(m) - int(n) >= 4 and not r and ssh("bob") == "in", r)
if A.falco: pty = subprocess.run(["docker", "exec", "-i", ATT, "ssh", *OPT, "-tt", f"bob@{ip[SRV]}"], input="\n".join(c for c in ATTACK if not c.startswith("#")) + "\nexit\n", capture_output=True, text=True); r = said(3, "x"); need("KNOWN GAP: the same commands typed into an open terminal are not seen", not r and "part 3" in pty.stdout, r)
r = settings(mode="act", allow_from="", most_locks="1")
def until_locked(user):
    for c in ATTACK: ssh(user, c)
    r = said(5, "locked"); times.extend(x["seconds"] for x in r if x["action"] == "locked"); return r
r = until_locked("alice"); r2 = until_locked("bob"); need("brake: with one account locked (most_locks = 1), the second one is only reported", [x["action"] for x in r + r2] == ["locked", "skipped"] and ssh("bob") == "in", r + r2)
o = srv("aisoc-session-guard status"); u = srv("aisoc-session-guard unlock alice; echo $?"); need(f"unlock by hand works ({o})", "alice is locked until" in o and u.endswith("0") and "not locked" in srv("aisoc-session-guard unlock alicia", ok=False) and ssh("alice") == "in", (o, u)); said()
r = until_locked("alice"); off = re.search(r"^aisoc-session-guard off$", doc, re.M)[0]; o = srv(off, ok=False); need("the undo command from the page: guard off, nobody locked", "Nobody is locked" in o and ssh("alice") == "in" and srv("systemctl is-active aisoc-session-guard; systemctl is-enabled aisoc-session-guard", ok=False).split()[:2] == ["inactive", "disabled"], o)
if not A.falco:
    print("\n3. Mistakes of an administrator. He must always get in again"); G = "aisoc-session-guard"; four = ATTACK[:9]; quiet = lambda: [json.loads(l) for l in sh("docker", "exec", SRV, "cat", LOG).splitlines()[pos:]]  # without bash, because the stand-in writes a line for each bash
    def drive(user, box=ATT): [ssh(user, c, box) for c in four]
    restarts = lambda: srv(f"systemctl show -P NRestarts {G}"); broken = lambda text: (put("/etc/aisoc-session-guard.conf", text, "600"), srv(f"systemctl restart {G}", ok=False), time.sleep(1.5)); short = lambda x: [(e["action"], e.get("user"), e.get("error") or e.get("why") or e.get("reason") or e.get("warning")) for e in x]
    srv(f"systemctl enable {G}"); said()
    # The undo must work with a broken settings file, without one, and with the service stopped
    settings(mode="act"); drive("alice"); r = said(5, "locked"); good = srv("cat /etc/aisoc-session-guard.conf"); broken(good.replace("mode = act", "mode = off")); r2 = said(2, "failed"); st = srv(f"{G} status", ok=False)
    need("'mode = off' in the settings: one line 'failed' that names the line, no restart loop, status works", [x["action"] for x in r + r2] == ["locked", "failed"] and "mode must be watch or act, not 'off'" in r2[0]["error"] and restarts() == "0" and "alice is locked until" in st, (r, r2, st))
    o = srv(f"{G} unlock alice; echo exit $?", ok=False); need("  unlock works then", "exit 0" in o and ssh("alice") == "in", o); said()
    settings(mode="act"); drive("alice"); r = said(5, "locked"); srv("rm /etc/aisoc-session-guard.conf"); no = ssh("alice"); o = srv(f"systemctl stop {G}; {G} status; {G} off; echo exit $?", ok=False); need("no settings file and the service is stopped: 'off' works", len(r) == 1 and no != "in" and "Locks do not end by themselves now" in o and "exit 0" in o and ssh("alice") == "in", (r, no, o)); said()
    settings(mode="act", log="/dev/full"); drive("alice"); time.sleep(1); no = ssh("alice"); o = srv(f"{G} unlock alice; echo exit $?", ok=False); need("the disk is full, the log cannot be written: the lock works, and unlock works", no != "in" and "exit 0" in o and ssh("alice") == "in", (no, o)); said()
    settings(mode="act"); drive("alice"); said(5, "locked"); no = ssh("alice"); o = srv(re.search(r"^gpasswd -M .*$", doc, re.M)[0], ok=False); need("by hand, without our program (line from the page)", no != "in" and ssh("alice") == "in", o); srv(f"{G} off", ok=False); srv(f"systemctl enable {G}"); said()
    settings(mode="act", lock_minutes="0.2"); drive("alice"); r = said(5, "locked"); broken("mode = off\n"); no = ssh("alice"); r2 = said(20, "unlocked"); time.sleep(1); need("a lock ends at its time, also when the guard refuses to start", len(r) == 1 and no != "in" and "unlocked" in [x["action"] for x in r2] and ssh("alice") == "in" and "failed" in srv(f"sleep 5; systemctl is-active {G}", ok=False), (r, no, r2))
    # Mistakes in the settings
    put("/etc/aisoc-session-guard.conf", "mode = act\nlock_minutes = 1h\nmost_lock = 3\nallow_users = keeper bakcup\nallow_from = 192.0.2.300\nmost_locks 3\nmode = watch\nfalco_log = ai.json\nsilent_minutes = 0\n", "600"); o = srv(f"{G} check; echo exit $?", ok=False).splitlines(); want = ["line 2: lock_minutes", "line 3: there is no setting 'most_lock'", "line 5: allow_from has '192.0.2.300'", "line 6:", "line 7: mode is there twice", "line 8: falco_log", "line 9: silent_minutes"]
    need(f"check: one clear line for each of {len(want)} mistakes, and a warning for the typing mistake in allow_users", all(sum(l.startswith("MISTAKE") and w in l for l in o) == 1 for w in want) and sum(l.startswith("MISTAKE") for l in o) == len(want) and any(l.startswith("WARNING") and "'bakcup'" in l for l in o) and o[-1] == "exit 1", o)
    r = settings(mode="act   # on since monday", allow_users="keeper bakcup", allow_from="192.0.2.10/28", lock_minutes="60 ; one hour"); need("a comment behind a value and an address inside a network are fine. A typing mistake in allow_users is a warning in the line 'started'", [x["action"] for x in r] == ["started"] and "'bakcup'" in r[0].get("warning", ""), r)
    broken("mode = act\nallow_users = keeper\n"); said(); drive("alice"); r = said(5, "locked"); need("missing lines get their default values, and the lock works", [x["action"] for x in r] == ["locked"], r); srv(f"{G} unlock alice"); said()
    # A lock counts only if the running sshd refuses the login
    srv(f"sed -i 's/^DenyGroups/#DenyGroups/' {F}; systemctl reload ssh; sleep 0.5; sed -i 's/^#DenyGroups/DenyGroups/' {F}"); o = srv(f"{G} check", ok=False); drive("alice"); r = said(5, "not-effective"); y = ssh("alice"); st = srv(f"{G} status"); need("sshd was not reloaded: 'not-effective', not 'locked'. status and check say it too", {x["action"] for x in r} == {"not-effective"} and "systemctl reload ssh" in r[0]["error"] and y == "in" and "NOT EFFECTIVE" in st and "changed after the last start or reload" in o, (short(r), y, st, o))
    srv("systemctl reload ssh"); time.sleep(0.5); need("  after the reload the same lock works", ssh("alice") != "in" and "NOT" not in srv(f"{G} status")); srv(f"{G} unlock alice"); said()
    srv(f"touch {F}"); r = settings(mode="act"); need("act mode does not start while sshd does not know its files", [x["action"] for x in r] == ["failed"] and "systemctl reload ssh" in r[0]["error"], short(r)); srv("systemctl reload ssh")
    put("/etc/ssh/sshd_config.d/90-own.conf", "Match User bob\n DenyGroups nobody\n"); srv("systemctl reload ssh"); time.sleep(0.5); r = settings(mode="act"); o = srv(f"{G} check"); drive("bob"); r += said(5, "not-effective"); need("a Match block with its own DenyGroups line: check warns, the lock is 'not-effective'", [x["action"] for x in r][:2] == ["started", "not-effective"] and "the lock does not work for bob" in o and (y := ssh("bob")) == "in", (short(r), o, y)); srv(f"rm /etc/ssh/sshd_config.d/90-own.conf; systemctl reload ssh; {G} unlock bob"); said()
    # After a start of the server
    srv(f"systemctl stop {G} ssh; rm -rf /run/sshd"); r = settings(mode="act"); need("sshd has not run yet and /run/sshd is missing (ssh.socket): the guard starts", [x["action"] for x in r] == ["started"], short(r)); srv("systemctl start ssh")
    srv(f"echo 'PermitRotLogin no' >> {F}"); r = settings(mode="act"); time.sleep(6); r += said(); srv(f"sed -i '$d' {F}; systemctl reload ssh"); r += said(12, "started"); need("sshd -T fails: one line with its own words, then the guard waits and starts by itself after the repair", [x["action"] for x in r] == ["failed", "started"] and "PermitRotLogin" in r[0]["error"], short(r))
    # Services of an account, a service that was taken over, an owner at an allowed address
    put("/home/erin/.config/systemd/user/app.service", "[Service]\nExecStart=/bin/sleep 7777\nRestart=always\n[Install]\nWantedBy=default.target\n"); E = srv("id -u erin"); app = lambda: srv("pgrep -x sleep -u erin -a | grep -c 7777", ok=False).startswith("1")
    settings(mode="act"); srv(f"systemctl stop job; chown -R erin: /home/erin/.config; loginctl enable-linger erin; sleep 2; export XDG_RUNTIME_DIR=/run/user/{E}; runuser -u erin -- systemctl --user daemon-reload; runuser -u erin -- systemctl --user enable --now app", ok=False); a0 = app(); o = srv(f"{G} check"); drive("erin"); r = said(5, "locked"); a1 = app(); u = srv(f"{G} unlock erin"); srv(re.search(r"systemctl start user@\d+", u + " systemctl start user@0")[0], ok=False); time.sleep(2)
    need("an application as a user service (linger): check warns, the lock ends it, unlock says how to start it again", a0 and "erin has services that run without a login" in o and [x["action"] for x in r] == ["locked"] and "services" in r[0] and not a1 and app(), (a0, o, short(r), a1, u)); srv("loginctl disable-linger erin"); said()
    settings(mode="act"); put("/srv/evil.sh", f"echo {srv('id -u bob')} > /proc/self/loginuid\n" + "\n".join("bash -c " + shlex.quote(c) for c in ATTACK) + "\nexec sleep 60\n"); put("/etc/systemd/system/svc2.service", "[Service]\nUser=erin\nExecStart=/bin/bash /srv/evil.sh\n"); srv("systemctl daemon-reload; systemctl start svc2"); r = said(4, "locked"); came = sum((e["output_fields"].get("user.loginuid"), e["output_fields"].get("user.uid")) == (int(srv("id -u bob")), int(E)) for e in map(json.loads, sh("docker", "exec", SRV, "tail", "-n", "60", "/var/log/falco/ai-agents.json").splitlines()))
    need(f"a service of an ordinary account that was taken over and pretends to be bob's login: nobody is locked. The guard runs and gets {came} commands with bob's number", not r and came >= 9 and srv(f"systemctl is-active {G}") == "active" and ssh("bob") == "in" and srv("systemctl is-active svc2") == "active", (short(r), came)); srv("systemctl stop svc2")
    settings(mode="act", allow_from=ip[ADM]); sh("docker", "exec", "-d", ADM, "ssh", *OPT, f"alice@{ip[SRV]}", "sleep 300"); time.sleep(1); drive("alice"); r = said(5, "locked"); need("alice sits at an allowed address, the attacker uses her key from another one: locked", [x["action"] for x in r] == ["locked"] and set(r[0]["from"]) == {ip[ATT], ip[ADM]} and ssh("alice") != "in", short(r)); srv(f"{G} unlock alice"); said()
    # Blind
    settings(silent_minutes="0.1"); time.sleep(16); r = quiet(); need("nothing comes from Falco for the set time: one line 'blind', not a flood", [x["action"] for x in r] == ["blind"] and "no line from Falco" in r[0]["reason"], short(r)); said()
    r = settings(container="hosts"); [ssh("bob", c) for c in four]; r = said(3, "blind"); need("wrong name in 'container =': one line 'blind'", [x["action"] for x in r] == ["blind"] and "'hosts'" in r[0]["reason"], short(r)); r = srv(f"{G} check"); need("  check finds it in the log before the start", "container 'hosts'" in r, r)
    o = srv(f"{G} off"); need("off", "Nobody is locked" in o, o)
else:
    print("\n3. Blind, with the real Falco"); settings(container="hosts"); [ssh("bob", c) for c in ATTACK[:9]]; r = said(8, "blind"); need("wrong name in 'container =': one line 'blind'", [x["action"] for x in r] == ["blind"] and f"from: {SRV}" in r[0]["reason"], r)
    settings(silent_minutes="0.5"); life = lambda: srv("grep -c 'Falco internal: metrics snapshot' /var/log/falco/ai-agents.json", ok=False); n0 = int(life()); time.sleep(40); r = said(); n = int(life()) - n0; need(f"nobody works for 40 s, but Falco sent {n} signs of life (every 15 s here): no line", not r and n >= 2, r)
    peak = open(f"/sys/fs/cgroup/system.slice/docker-{sh('docker', 'inspect', '-f', '{{.Id}}', FAL)}.scope/memory.peak").read().strip(); sh("docker", "rm", "-f", FAL); print(f"  Falco ran for {time.time() - t_falco:.0f} s, at most {int(peak) // 2**20} MB"); r = said(50, "blind"); need("Falco stops: one line 'blind'", [x["action"] for x in r] == ["blind"] and "no line from Falco" in r[0]["reason"], r)
drop = [e for e in raw if "drop" in e.get("rule", "")] + [l for l in srv("cat /var/log/falco/ai-agents.json").splitlines() if "syscall event drop" in l]
print(f"\nseconds from the start of the last command to the end of the sessions: {times}\nFalco messages about lost events: {len(drop) if A.falco else 'no Falco in this run'}\nRESULT", "FAIL" if fails else "PASS")
if fails: print(srv("journalctl -u aisoc-session-guard -n 20 --no-pager -o cat", ok=False))
if not A.keep: clean()
sys.exit(bool(fails))
