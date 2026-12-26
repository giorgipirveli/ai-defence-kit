#!/usr/bin/env python3
"""The sign of life of docs/silence-alarm.md on a real system: real systemd, real cron, a real journal, fail2ban and nginx as services, and the log reader of the real Wazuh agent 5.0.0 with the entry of the guide.
Does the line of protect/watchdog/cron-ai-alive arrive at each interval, does it name what runs, is a stopped program missing in the next line, and does the agent read it in the form that our decoder knows? A Wazuh server is not needed: the test ends with the line that the agent sends.
For the test the line of cron runs every minute and not every 5 minutes. Nothing else in the file changes. One own container without a network. Needs docker, the images debian:12, debian:trixie-slim and wazuh/wazuh-agent:5.0.0, and for the first build the Debian package servers.

  test_alive_live.py [--base debian:12]     about 3 minutes. Default: debian:trixie-slim
  test_alive_live.py --as-it-is             the file as it is, every 5 minutes: waits for two lines, up to 10 minutes
  test_alive_live.py --clean                removes the container of a test that was killed"""
import argparse, atexit, os, re, shutil, signal, subprocess, sys, tempfile, time, ast
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
import check_silence as cs, json; from read_logs import Decoders
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--base", default="debian:trixie-slim"); P.add_argument("--as-it-is", action="store_true"); P.add_argument("--clean", action="store_true"); A = P.parse_args()
N = os.environ.get("AISOC_NAME", "aisoc-alive"); BOX, SOURCE = N + "-server", N + "-source"; IMG = "aisoc-alive:" + re.sub(r"[^a-z0-9]", "-", A.base); bad = 0; T0 = time.time()
def ok(name, good, note=""): global bad; bad += not good; print("ok  " if good else "FAIL", name, "" if good else "\n      " + str(note)[-1200:], flush=True)
def sh(*a, must=True, t=300, **k):
    r = subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=t, **({} if "input" in k else {"stdin": subprocess.DEVNULL}), **k)
    if must and r.returncode: sys.exit(f"FAILED {' '.join(a[:7])}: {(r.stderr + r.stdout)[-900:]}")
    return (r.stdout + ("" if must else r.stderr)).strip()
box = lambda *a, **k: sh("docker", "exec", "-i", BOX, *a, **k)
def clean(): sh("docker", "rm", "-f", "-v", BOX, SOURCE, must=False)
if A.clean: clean(); sys.exit("removed")
signal.signal(signal.SIGTERM, signal.default_int_handler); clean(); TOP = tempfile.mkdtemp(prefix="aisoc-alive-", dir=os.environ.get("AISOC_TMP")); T = TOP + "/t"; os.mkdir(T); os.chmod(T, 0o755); atexit.register(shutil.rmtree, TOP, True); atexit.register(clean)
if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", t=900, input=f'FROM {A.base}\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus cron fail2ban nginx-light python3-systemd procps >/dev/null && apt-get clean\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n')

# ---- the server
open(T + "/jail.local", "w").write("[DEFAULT]\nbackend = polling\n[sshd]\nenabled = false\n[quiet]\nenabled = true\nfilter = sshd\nlogpath = /var/log/quiet.log\naction =\n")
sh("docker", "run", "-d", "--name", BOX, "--network", "none", "--hostname", "web1", "--memory", "512m", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--cap-add", "SYS_ADMIN", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", "/var/log/journal", "-v", T + ":/t:ro", "-v", H + "/protect:/kit/protect:ro", IMG)
while box("systemctl", "is-system-running", must=False) not in ("running", "degraded"):
    if time.time() - T0 > 45: sys.exit("systemd does not start: " + sh("docker", "logs", BOX, must=False)[-900:])
    time.sleep(.5)
box("sh", "-c", "touch /var/log/quiet.log && cp /t/jail.local /etc/fail2ban/jail.local && systemctl restart fail2ban nginx cron"); time.sleep(1)
state = lambda *u: box("systemctl", "is-active", *u, must=False).split(); ok("systemd " + box("systemctl", "--version").split()[1] + f" on {A.base}: cron, fail2ban and nginx run as services", state("cron", "fail2ban", "nginx") == ["active"] * 3, box("systemctl", "--no-pager", "status", "cron", "fail2ban", "nginx", must=False))

# ---- the log reader of the agent, with the entry from the guide and the settings that Wazuh brings along
GUIDE = open(H + "/docs/silence-alarm.md", encoding="utf-8").read(); ENTRY = next(l for l in GUIDE.splitlines() if l.startswith("<localfile>")); open(T + "/ossec.conf", "w").write(f"<ossec_config>\n<agent><manager><endpoint>127.0.0.1</endpoint></manager></agent>\n{ENTRY}\n</ossec_config>\n")
# This stands for the part of the agent that speaks with the server: it answers "you may start", and writes down each message that it gets
open(T + "/queue.py", "w").write("""import os, socket, struct, threading
def start():
    s = socket.socket(socket.AF_UNIX); s.bind('/var/ossec/queue/sockets/agent'); os.chmod('/var/ossec/queue/sockets/agent', 0o660); s.listen(5)
    while True: c, _ = s.accept(); c.recv(struct.unpack('<I', c.recv(4))[0]); a = b'ok {"ready":true,"reason":"test"}'; c.sendall(struct.pack('<I', len(a)) + a); c.close()
threading.Thread(target=start, daemon=True).start(); s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind('/var/ossec/queue/sockets/queue'); os.chmod('/var/ossec/queue/sockets/queue', 0o660); print('ready', flush=True)
while True: print(ascii(s.recv(70000).decode('utf-8', 'replace')), flush=True)
""")
sh("docker", "create", "--name", SOURCE, "wazuh/wazuh-agent:5.0.0"); copy = subprocess.Popen(["docker", "cp", SOURCE + ":/var/ossec", "-"], stdout=subprocess.PIPE); subprocess.run(["docker", "cp", "-", BOX + ":/var"], stdin=copy.stdout, check=True, capture_output=True); copy.wait(); sh("docker", "rm", SOURCE)
box("sh", "-c", "groupadd -r wazuh && useradd -r -g wazuh wazuh && cp /t/ossec.conf /var/ossec/etc/ && cp /var/ossec/data_tmp/exclusion/var/ossec/etc/internal_options.conf /var/ossec/etc/")
sh("docker", "exec", "-d", BOX, "sh", "-c", "python3 -B /t/queue.py > /tmp/sent 2>&1"); time.sleep(1); sh("docker", "exec", "-d", BOX, "sh", "-c", "/var/ossec/bin/wazuh-logcollector -f > /tmp/reader 2>&1")
while "Startup completed" not in (log := box("cat", "/tmp/reader", must=False)):
    if time.time() - T0 > 60: sys.exit("the log reader of the agent does not start: " + log[-900:])
    time.sleep(.5)
time.sleep(3)  # it begins with the newest entry of the journal
def read(): return [m[1].rstrip("\0") for l in box("cat", "/tmp/sent").splitlines() if l[:1] in "'\"" and (m := re.match(r"1:journald:(.*)", ast.literal_eval(l), re.S))]  # exactly what the log reader of the agent hands over for the server

# ---- the file of the kit, as the guide installs it
STEP = next(l.strip() for l in GUIDE.splitlines() if l.strip().startswith("install -m 644 protect/watchdog/cron-ai-alive")); LOOK = next(l.strip() for l in GUIDE.splitlines() if l.strip().startswith("journalctl -t ai-watchdog"))
box("sh", "-c", "cd /kit && " + STEP + ("" if A.as_it_is else " && sed -i 's|^\\*/5 |* |' /etc/cron.d/ai-alive")); lines = lambda: [x for x in box("sh", "-c", LOOK.replace("-n 3", "-n 50") + " -o short-iso --no-pager", must=False).splitlines() if "item=alive" in x][::-1]  # journalctl shows the newest first
def wait(n, seconds):
    end = time.time() + seconds
    while time.time() < end and len(lines()) < n: time.sleep(1)
    return lines()
names = lambda l: l.split(" up:")[1].split(); clock = lambda l: time.mktime(time.strptime(l[:19], "%Y-%m-%dT%H:%M:%S"))
if A.as_it_is:
    got = wait(2, 620); ok("the file as it is: two lines, 5 minutes apart", len(got) == 2 and abs(clock(got[1]) - clock(got[0]) - 300) <= 3 and names(got[0]) == ["fail2ban", "nginx"], got); print("      " + "\n      ".join(got)); print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
got = wait(1, 75); ok("cron writes the first line, and it names what runs: " + (got[0].split(": ", 1)[1] if got else "nothing"), len(got) == 1 and names(got[0]) == ["fail2ban", "nginx"], (got, box("journalctl", "--no-pager", "-n", "20", must=False)))
box("systemctl", "stop", "fail2ban"); got = wait(2, 75); ok("fail2ban is stopped: the next line does not name it any more, nginx is still there", len(got) == 2 and names(got[1]) == ["nginx"], got); ok("one line for each interval of the test, 60 seconds apart", len(got) == 2 and abs(clock(got[1]) - clock(got[0]) - 60) <= 3, got)
box("systemctl", "start", "fail2ban"); pid = box("systemctl", "show", "-p", "MainPID", "--value", "nginx"); box("sh", "-c", f"kill -9 {pid}"); got = wait(3, 75); ok("fail2ban runs again and is named again. nginx was killed, not stopped: its name is missing", len(got) == 3 and names(got[2]) == ["fail2ban"], (got, state("nginx")))
box("systemctl", "stop", "cron"); n = len(lines()); time.sleep(max(3, 63 - time.time() % 60)); ok("cron is stopped: no line comes any more. The program on the other computer sees this", len(lines()) == n, lines())
D = Decoders(json.load(open(H + "/rules/wazuh5/bundle.json", encoding="utf-8"))["decoders"]); sent = read(); f = [D.fields(l) or {} for l in sent]
ok(f"the real agent read all {n} lines from the journal, and nothing else", len(sent) == n and all("ai-watchdog-ok item=alive" in l for l in sent), (sent, box("cat", "/tmp/reader", must=False)[-900:])); print("      the last line, as the agent sends it: " + (sent[-1] if sent else "none"))
ok("our decoder reads each of them as a sign of life with the names", len(f) == n and all(e.get("event.dataset") == "watchdog.ai" and e.get("rule.name") == cs.ALIVE for e in f) and [e["event.reason"].split("up:")[1].split() for e in f] == [["fail2ban", "nginx"], ["nginx"], ["fail2ban"]], f)
print(f"RESULT {'FAIL' if bad else 'PASS'} ({A.base}, {time.time() - T0:.0f} s)"); sys.exit(bool(bad))
