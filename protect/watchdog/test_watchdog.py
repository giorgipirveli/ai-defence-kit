#!/usr/bin/env python3
"""ai-watchdog.py with a real systemd, a real fail2ban and the real filters of the kit (outbound filter, closed door behind the web firewall, no calls from the server itself), in two own containers without a network (aixtest-watchdog-a and -b).
Two small network namespaces in each play the visitor and the outside world. Nothing leaves the containers. Part a: the timer. Part b: single cases. Both run at the same time. Needs docker and 2 GB of free memory. About 3 minutes.
  --system debian (default), ubuntu or rocky: tests/systems.py"""

import argparse, os, re, subprocess, sys, time

P = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(P), "tests"))
sys.dont_write_bytecode = True
import systems

Q = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
Q.add_argument("part", nargs="?", default="", choices=("", "a", "b"))
Q.add_argument("--system", default="debian", choices=systems.SYSTEMS)
A = Q.parse_args()
PART = A.part
IMG = systems.image(A.system)
ok_all = True
C = os.environ.get("AISOC_NAME", "aixtest") + "-watchdog-" + (A.system + "-") * (A.system != "debian") + PART


def sh(*a, ok=True, t=300, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, **k)
    if ok and r.returncode:
        subprocess.run(["docker", "rm", "-f", C], capture_output=True)
        sys.exit(f"FAILED {' '.join(a[:7])}: {r.stderr[-700:]}{r.stdout[-300:]}")
    return r.stdout.strip()


def box(cmd, ok=False):
    o = sh("docker", "exec", C, "sh", "-c", cmd, ok=ok)
    if not o and sh("docker", "inspect", "-f", "{{.State.Running}}", C, ok=False) != "true":
        sys.exit(
            "BROKEN RUN: something stopped the container (low memory?). This says nothing about the watchdog. Repeat the test"
        )
    return o


def check(name, good, note=""):
    global ok_all
    ok_all &= bool(good)
    print("ok   " if good else "WRONG", name, note, flush=True)


if PART:
    sh("docker", "rm", "-f", C, ok=False)
if not PART:
    both = [
        subprocess.Popen(
            [sys.executable, __file__, x, "--system", A.system],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for x in "ab"
    ]
    out = [x.communicate()[0] for x in both]
    print("".join(f"PART {n}\n{o}" for n, o in zip("ab", out)))
    bad = any(x.returncode for x in both)
    print("BOTH PARTS on", A.system, "FAIL" if bad else "PASS")
    sys.exit(bad)
sh(
    "docker",
    "run",
    "-d",
    "--name",
    C,
    "--network",
    "none",
    "--memory",
    "512m",
    "--cap-add",
    "SYS_ADMIN",
    "--cap-add",
    "NET_ADMIN",
    "--security-opt",
    "writable-cgroups=true",
    "--security-opt",
    "apparmor=unconfined",
    "-v",
    f"{P}:/kit:ro",
    IMG,
)
for _ in range(40):
    if box("systemctl is-system-running") in ("running", "degraded"):
        break
    time.sleep(0.5)
box("""systemctl disable --now nginx nftables fail2ban 2>/dev/null
for n in 1 2; do ip netns add n$n; ip link add v$n type veth peer name e netns n$n; ip addr add 10.9.$n.1/24 dev v$n; ip link set v$n up; ip -n n$n addr add 10.9.$n.2/24 dev e; ip -n n$n addr add 10.9.$n.3/24 dev e; ip -n n$n addr add 10.9.$n.4/24 dev e; ip -n n$n link set e up; done
cp /kit/fail2ban/action-ai-agents-nftables.conf /etc/fail2ban/action.d/ai-agents-nftables.conf; mkdir -p /srv/w; echo hello > /srv/w/index.html
systemd-run -q --unit=web python3 -m http.server 80 -d /srv/w; systemd-run -q --unit=app python3 -m http.server 3000 -d /srv/w; systemd-run -q --unit=outside ip netns exec n2 python3 -m http.server 80 -d /srv/w
cat > /etc/fail2ban/jail.d/t.conf <<'X'
[DEFAULT]
backend = polling
logpath = /var/log/t.log
filter = nginx-http-auth
bantime = 20m
[sshd]
enabled = false
[plain]
enabled = true
banaction = nftables[type=allports]
[early]
enabled = true
action = ai-agents-nftables[max=1000]
[watching]
enabled = true
action =
X
touch /var/log/t.log; systemctl enable --now fail2ban nftables""")
GET = "python3 -c \"import urllib.request as u,sys; print(u.urlopen('http://%s/',timeout=1).status)\" 2>/dev/null || echo no"
visitor = lambda src=2: box(
    f"ip netns exec n1 python3 -c \"import http.client as h; c=h.HTTPConnection('10.9.1.1',80,timeout=1,source_address=('10.9.1.{src}',0)); c.request('GET','/'); print(c.getresponse().status)\" 2>/dev/null || echo no"
)
outside = lambda: box(GET % "10.9.2.2")
direct = lambda: box("runuser -u nobody -- " + GET % "127.0.0.1:3000")
local = lambda: box("runuser -u worker -- " + GET % "127.0.0.1:80")
log = lambda: box("journalctl -t ai-watchdog -o cat --no-pager")


def once():
    n = len(log().splitlines())
    box("systemctl start ai-watchdog.service")
    return log().splitlines()[n:]


pid = lambda: box("systemctl show -p MainPID --value fail2ban")
for _ in range(20):
    if "Jail list" in box("fail2ban-client status"):
        break
    time.sleep(0.5)
box("useradd -u 1005 worker")
b = (visitor(), outside(), direct(), local())
check("before: visitor, outside, the application and a call from the server itself answer", b == ("200",) * 4, b)
# Install as the files say
box(
    "install -m 600 /kit/nftables-egress.nft /etc/nftables-egress.nft && sed -n 's/^#| //p' /etc/nftables-egress.nft > /etc/systemd/system/egress-guard.service && systemctl daemon-reload && systemctl enable --now egress-guard.service",
    ok=True,
)
box(
    "install -m 600 /kit/waf/app-port.nft /etc/nftables-app-port.nft && sed -n 's/^#| //p' /etc/nftables-app-port.nft > /etc/systemd/system/ai-app-port.service && systemctl daemon-reload && systemctl enable --now ai-app-port.service",
    ok=True,
)
box(
    "install -m 600 /kit/nftables-local.nft /etc/nftables-local.nft && sed -n 's/^#| //p' /etc/nftables-egress.nft | sed 's/egress_guard/local_guard/; s/nftables-egress/nftables-local/; s/Outbound/Local/' > /etc/systemd/system/local-guard.service && systemctl daemon-reload && systemctl enable --now local-guard.service",
    ok=True,
)
box("install -m 755 /kit/watchdog/ai-watchdog.py /usr/local/sbin/ai-watchdog && ai-watchdog --install", ok=True)
box(
    "fail2ban-client set plain banip 10.9.1.2; fail2ban-client set early banip 10.9.1.3; fail2ban-client set watching banip 10.9.1.9"
)
time.sleep(2)
b = (visitor(), visitor(3), outside(), direct(), local())
check("all blocks work", b == ("no",) * 5, b)
if PART == "a":
    time.sleep(max(0, 62 - time.time() % 60))
    time.sleep(8)
    check(
        "a healthy minute: four ok lines, no repair",
        len(re.findall("ai-watchdog-ok", log())) >= 4 and "repaired" not in log() and "failed" not in log(),
    )
    # The real case: somebody reloads the firewall of the system. Just after a run of the timer, so that the time below is the longest one
    box("systemctl reload nftables")
    t0 = time.time()
    gone = (visitor(), visitor(3), outside(), direct(), local(), "10.9.1.2" in box("fail2ban-client status plain"))
    check(
        "after 'systemctl reload nftables' all blocks are gone, but fail2ban still reports the address",
        gone == ("200",) * 5 + (True,),
        gone,
    )
    cut = {}
    while time.time() - t0 < 100 and len(cut) < 5:
        for k, f in (
            ("outbound filter", outside),
            ("door behind the web firewall", direct),
            ("calls from the server itself", local),
            ("jail on input", visitor),
            ("jail with the action of this kit", lambda: visitor(3)),
        ):
            if k not in cut and f() == "no":
                if visitor(4) != "200":
                    sys.exit(
                        "BROKEN RUN: a visitor who is not blocked gets no answer either"
                    )  # "no answer" alone is no proof of a block
                cut[k] = round(time.time() - t0)
    check("the timer brought all five back, after seconds:", len(cut) == 5, cut)
    time.sleep(8)
    print("  " + "\n  ".join(x for x in log().splitlines() if "repaired" in x))
    check("four repair lines in the log", log().count("ai-watchdog-repaired") == 4)
    sh("docker", "rm", "-f", C)
    print("RESULT", "PASS" if ok_all else "FAIL")
    sys.exit(not ok_all)
box("systemctl stop ai-watchdog.timer")  # from here one check at a time, in the same unit
once()
p = pid()
check("nothing to do: fail2ban is not restarted", not [l for l in once() if "ok" not in l] and pid() == p)
box("fail2ban-client set early unbanip 10.9.1.3")
once()
check("an address set free by hand stays free", visitor(3) == "200" and pid() == p, visitor(3))
box(
    "nft flush ruleset; systemctl restart egress-guard ai-app-port local-guard; fail2ban-client set plain banip 10.9.1.3"
)
time.sleep(2)
half = visitor()
r = once()
check(
    "the table is there again with a new address only: the older one is found missing and comes back",
    half == "200" and any("repaired item=fail2ban" in l for l in r) and visitor() == "no",
    (half, visitor()),
)
box("systemctl stop fail2ban")
r = once()
check(
    "fail2ban stopped by a person: a warning, not started",
    any("warning item=fail2ban" in l for l in r) and box("systemctl is-active fail2ban") == "inactive",
    r,
)
box("systemctl start fail2ban")
time.sleep(5)
box("sed '/# BLOCK/s/^/#/' /etc/nftables-egress.nft > /tmp/w.nft; nft -f /tmp/w.nft")
r = once()
check(
    "outbound filter in watch mode: a warning, not changed",
    any("warning item=outbound-filter" in l for l in r) and outside() == "200",
    r,
)
box(
    "cp /etc/nftables-egress.nft /tmp/good; echo nonsense >> /etc/nftables-egress.nft; nft delete table inet egress_guard"
)
a, b = once(), once()
check(
    "outbound filter with an error in its file: 'failed', and no new try in the next minute",
    any("failed" in l and "exit code 1" in l for l in a) and any("next try" in l for l in b) and not once(),
    a + b,
)
box("cp /tmp/good /etc/nftables-egress.nft; rm /run/ai-watchdog/state.json")
once()
check("repaired after the file was corrected", outside() == "no")
box(
    "sed -i 's/banaction = nftables.type=allports./banaction = nftables[type=allports, addr_type=\"ipv4_addr\\\\; size 2\"]/' /etc/fail2ban/jail.d/t.conf; systemctl restart fail2ban"
)
time.sleep(5)
box("for i in 21 22 23 24; do fail2ban-client set plain banip 10.8.0.$i; done")
time.sleep(3)
n = box("nft list table inet f2b-table | grep -c 'size 2'")
p = pid()
r = once()
check(
    "a jail with a limit of blocked addresses that is reached: no restart",
    n == "1" and pid() == p and not any("item=fail2ban" in l and "ok" not in l for l in r),
    (n, r),
)
# Faults that an independent check found
box("sed -i 's/, addr_type=[^]]*]/]/' /etc/fail2ban/jail.d/t.conf; systemctl restart fail2ban")
time.sleep(5)
box("fail2ban-client set plain unbanip 10.8.0.21 10.8.0.22 10.8.0.23 10.8.0.24")
time.sleep(1)
once()
box(
    "cp /etc/fail2ban/jail.d/t.conf /tmp/t.good; printf '[half]\\nenabled = true\\nlogpath = /var/log/none.log\\n' >> /etc/fail2ban/jail.d/t.conf; nft delete table inet f2b-table"
)
p = pid()
r = once()
check(
    "an error in the settings on the disk: fail2ban is NOT restarted and keeps running",
    pid() == p != "0" and any("failed item=fail2ban" in l and "NOT restarted" in l for l in r),
    (p, pid(), r),
)
box("cp /tmp/t.good /etc/fail2ban/jail.d/t.conf")
r = once()
check(
    "after the file is corrected the next run repairs the blocks",
    visitor() == "no" and visitor(4) == "200" and any("repaired item=fail2ban" in l for l in r),
    r,
)
box("cp /etc/nftables-egress.nft /tmp/good; grep -v 'reject.*# BLOCK' /tmp/good > /tmp/n.nft; nft -f /tmp/n.nft")
r = once()
check(
    "only the main rule of the outbound filter is gone: a warning, not 'ok'",
    outside() == "200" and any("warning item=outbound-filter" in l for l in r),
    r,
)
box("systemctl restart egress-guard")
box("systemctl disable local-guard")
r = once()
check(
    "a filter is loaded, but its unit is not enabled: a warning",
    any("warning item=local-guard" in l and "not enabled" in l for l in r),
    r,
)
box("systemctl enable local-guard")
box("printf '[other]\\nenabled = true\\naction = dummy\\n' >> /etc/fail2ban/jail.d/t.conf; systemctl restart fail2ban")
time.sleep(5)
box("fail2ban-client set other banip 10.9.1.8; rm -f /run/ai-watchdog/state.json")
r = once()
check("a jail that does not block with nftables is named", any("NOT CHECKED" in l and "other" in l for l in r), r)
box(
    "cp /tmp/t.good /etc/fail2ban/jail.d/t.conf; printf '[Definition]\\ndbfile = None\\n' > /etc/fail2ban/fail2ban.d/nodb.conf; systemctl restart fail2ban"
)
time.sleep(5)
box("fail2ban-client set plain banip 10.9.1.2")
time.sleep(2)
box("nft delete table inet f2b-table")
r = once()
check(
    "fail2ban without a database forgets its blocks at a restart: 'failed', not 'repaired'",
    visitor() == "200"
    and any("failed item=fail2ban" in l and "forgotten" in l for l in r)
    and not any("repaired" in l for l in r),
    r,
)
box("rm /etc/fail2ban/fail2ban.d/nodb.conf; systemctl restart fail2ban")
time.sleep(5)
box("fail2ban-client set plain banip 10.9.1.2")
time.sleep(2)
box("mv /usr/sbin/nft /usr/sbin/nft.off")
r = once()
check("the program nft is missing: 'failed'", sum("failed" in l and "nft does not answer" in l for l in r) == 4, r)
box("mv /usr/sbin/nft.off /usr/sbin/nft")
box("ai-watchdog --remove")
check(
    "remove leaves nothing",
    box(
        "ls /etc/systemd/system/ai-watchdog.* /usr/local/sbin/ai-watchdog 2>/dev/null; systemctl list-timers --no-legend ai-watchdog.timer"
    )
    == "",
)
sh("docker", "rm", "-f", C)
print("RESULT", "PASS" if ok_all else "FAIL")
sys.exit(not ok_all)
