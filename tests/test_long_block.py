#!/usr/bin/env python3
"""One attack that reaches several limits: how long is the address blocked, by fail2ban and by the block keeper?
  python3 tests/test_long_block.py --offline   the block keeper with a stand-in for the clock and the kernel. 2 seconds, no server
  python3 tests/test_long_block.py             also real fail2ban, real nftables and a second computer that sends packets all the time. About 2 minutes
Needs docker and an image with the name aisoc-target:1, which is NOT in this package: Debian 13 with python3, fail2ban, nftables, iproute2, procps and curl (docs/tested-with.md, "Can you repeat our tests?"). Own containers and an own network without internet only, 370 MB.
--kit FOLDER   test the files of another version      --name N   first part of the names of the containers"""
import argparse, collections, importlib.util, json, os, re, subprocess, sys, tempfile, time
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--name", default="aixtest-long")
P.add_argument("--kit", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); A = P.parse_args(); K = os.path.abspath(A.kit); bad = 0
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else str(info)[:420], flush=True)

print("1. The block keeper, with a stand-in for the clock and the kernel")
spec = importlib.util.spec_from_file_location("keeper", K + "/protect/block-keeper/ai-block-keeper.py"); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M); real_time = time; X = "198.51.100.7"; TMP = tempfile.TemporaryDirectory(prefix="aisoc-long-", dir=os.environ.get("AISOC_TMP"))
class World:
    """fail2ban, its log, the kernel and the clock. client: does fail2ban-client answer? Not if the block keeper runs in another container."""
    def __init__(w, client=False, log=True):
        w.d = tempfile.mkdtemp(dir=TMP.name); w.now = w.t0 = float(int(time.time())); w.client, w.log, w.blocks, w.sent, w.k = client, log, {}, [], None; open(w.d + "/f.log", "w").close()
        M.time = type("clock", (), {**{n: staticmethod(getattr(real_time, n)) for n in ("strftime", "gmtime", "mktime", "strptime")}, "sleep": staticmethod(lambda s: None), "time": staticmethod(lambda: w.now)})
        M.nft = lambda text: w.sent.append(text) or argparse.Namespace(returncode=0, stderr=""); M.loaded = lambda ports: {a: (None, 60) for a in (w.k.live() if w.k else ())}; M.counts = lambda: True; M.kernel = lambda: set(w.blocks)
        M.real = lambda jail: ({a for j, a in w.blocks if j == jail}, True); M.began = lambda jail, a=None: ({x: t for (j, x), t in w.blocks.items() if j == jail} if w.client else {}) if a is None else w.blocks[jail, a] if w.client else w.now
    def line(w, text):
        if w.log: open(w.d + "/f.log", "a").write(real_time.strftime("%Y-%m-%d %H:%M:%S", real_time.localtime(w.now)) + f",000 fail2ban.actions        [1]: NOTICE  {text}\n")
    def ban(w, jail, word="Ban"): w.blocks.setdefault((jail, X), w.now); w.line(f"[{jail}] {word} {X}")
    def unban(w, jail): w.blocks.pop((jail, X)); w.line(f"[{jail}] Unban {X}")
    def start(w):
        w.k = None; k = M.Keeper(argparse.Namespace(log=w.d + "/f.log", out=w.d + "/out", state=w.d, bantime=600, longest=3600, never="", open_ports="", jail_time="ai-agents-again=14400", still_trying=3000)); w.k = k
    def run(w, seconds, step=.5):
        end = w.now + seconds
        while w.now < end: [w.k.one(l) for l in w.k.lines()]; w.k.waiting(); w.k.watch(); w.k.fix(); w.now += step
    def end(w): return round(w.k.held[X][0] - w.t0) if X in w.k.live() else None
    def words(w): return [l.split()[2] for l in open(w.d + "/out") if " started " not in l]
def case(text, w, end, words, number=1): got = (w.end(), w.words(), w.k.held.get(X, [0, 0])[1]); ok(text, (got[0] is None if end is None else got[0] is not None and abs(got[0] - end) <= 3) and got[1:] == (words, number), f"{got}, expected {(end, words, number)}" if got[1:] != (words, number) or got[0] != end else "")
def world(*bans, run=5, **k):
    w = World(**k); w.start()
    for wait, jail in bans: w.run(wait) if wait else None; w.ban(jail)
    w.run(run); return w
w = world((0, "ai-agents-login"), (0, "ai-agents-waf"), (2, "ai-agents-again")); case("a real case: two filters, then the one with 4 hours: held for 4 hours, still block number 1", w, 14402, ["held", "longer"])
t = [x for x in w.sent if "delete element" in x]; ok("the new time reaches the kernel in one transaction that ends with the address in it", len(t) == 1 and t[0].index("delete element") < t[0].rindex("add element") and "timeout 14" in t[0].splitlines()[-1], t)
line = next((l for l in open(w.d + "/out") if " longer " in l), ""); ok("the line in the log says who, which filter, how long and until when", bool(re.search(rf"Z ai-block-keeper longer address={X} jail=ai-agents-again seconds=14400 block_number=1 until=\d{{4}}-\d\d-\d\dT[\d:]{{8}}Z$", line)), line)
w.blocks.clear(); w.line("[ai-agents-again] Flush ticket(s) with nftables"); w.run(3700, 5); case("\"unban --all\": still held after one hour", w, 14402, ["held", "longer", "lifted-all"])
case("4 hours and 10 minutes in the same moment: 4 hours", world((0, "ai-agents-again"), (0, "ai-agents-waf")), 14400, ["held"])
case("a shorter block later makes nothing shorter", world((0, "ai-agents-again"), (100, "ai-agents-waf")), 14400, ["held"])
case("two filters with the same time: one line, not two", world((0, "ai-agents-login"), (.5, "ai-agents-waf")), 600, ["held"])
w = world((0, "ai-agents-waf"), (300, "sshd")); case("a second block of 10 minutes, 5 minutes later: held until the end of the second", w, 900, ["held", "longer"])
w.run(395); w.unban("ai-agents-waf"); w.run(5); w.unban("sshd"); w.run(3); case("  ... and somebody lifts the second one in its last minutes: an alert", w, 900, ["held", "longer", "lifted-early"])
w = world((0, "ai-agents-waf"), (2, "ai-agents-again")); w.run(594); w.unban("ai-agents-waf"); w.run(13801, 5); w.unban("ai-agents-again"); w.run(5); case("both blocks end in the ordinary way: no alert, and the address is free", w, None, ["held", "longer"])
w = world((0, "ai-agents-again")); w.run(7200, 5); w.blocks.clear(); w.run(5); w.ban("ai-agents-again", "Restore Ban"); w.run(120); case("fail2ban starts again after 2 hours and sets its old block again: not longer than before", w, 14400, ["held"])
def before(client=False, log=True, later=600, released=False):
    """What the old block keeper left behind: held for one hour, although fail2ban blocks for four."""
    w = World(client=client); w.ban("ai-agents-waf"); w.now += 1; w.ban("ai-agents-again"); json.dump({X: [w.t0 + 3600, 9, w.t0]}, open(w.d + "/held.json", "w")); w.now += 599; w.unban("ai-agents-waf"); w.now = w.t0 + later
    if released: json.dump({X: [w.now - 60, 9, w.now - 60]}, open(w.d + "/held.json", "w"))
    if not log: open(w.d + "/f.log", "w").close()
    w.start(); w.run(5); return w
case("start of the new version while the address is held: the 4 hours are taken over", before(), 14401, ["longer"], 9)
case("start of the new version after the hour is over, fail2ban still blocks: held again until the end", before(later=7200), 14401, ["longer"], 9)
case("the same with a new, empty log: fail2ban-client knows the time", before(client=True, log=False), 14401, ["longer"], 9)
case("an empty log, and fail2ban-client does not answer: nothing is guessed, the hour stays", before(log=False), 3600, [], 9)
case("a person released the address: it stays free after a start", before(released=True), None, [], 9); case("  ... also if only fail2ban-client knows the block", before(released=True, client=True, log=False), None, [], 9)
w = world((0, "ai-agents-waf")); w.log = False; w.ban("ai-agents-again"); w.run(5); case("fail2ban writes its log to another file: the kernel shows the longer block, and an alert says so", w, 14405, ["held", "longer", "failed"])
if A.offline: print("RESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))

print("\n2. Real fail2ban with the files of this kit, real nftables, a second computer")
S, C, NET = A.name + "-s", A.name + "-c", A.name + "-net"; M.time = time
def sh(*a, t=90, **k): r = subprocess.run(a, capture_output=True, text=True, timeout=t, **k); return (r.stdout + r.stderr).strip()
def clean(): sh("docker", "rm", "-f", S, C); sh("docker", "network", "rm", NET)
srv = lambda c, **k: sh("docker", "exec", *(["-i"] if "input" in k else []), S, "bash", "-c", c, **k)
def wait(f, s=20):
    end = time.time() + s
    while time.time() < end:
        if f(): return True
        time.sleep(.3)
    return False
log = lambda: srv("cat /var/log/fail2ban.log"); keeper = lambda: srv("cat /var/log/ai-block-keeper.log")
points = lambda: collections.Counter(re.findall(r"\[ai-agents-again\] (?:Found|Attempt) (\S+)", log())); fail = lambda j: re.sub(r"(?s).*Banned IP list:", "", srv("fail2ban-client status " + j)).split()
THREE = ("ai-agents", "ai-agents-login", "ai-agents-waf"); many = lambda f: [f"198.51.100.{i}" if f == 4 else f"2001:db9::{i}" for i in range(1, 16)]
def together(addrs): srv(" & ".join(f"fail2ban-client set {j} banip {' '.join(addrs)}" for j in THREE) + "; wait")
SETUP = """mkdir -p /var/log/nginx /var/log/ai-waf /var/run/fail2ban; : > /var/log/nginx/ai.json.log; : > /var/log/ai-waf/ai.json.log; : > /var/log/fail2ban.log; rm -f /etc/fail2ban/jail.d/*; cd /p/fail2ban
cp filter-ai-agents.conf /etc/fail2ban/filter.d/ai-agents.conf; cp filter-ai-waf.conf /etc/fail2ban/filter.d/ai-waf.conf; for a in nftables nginx mark; do cp action-ai-agents-$a.conf /etc/fail2ban/action.d/ai-agents-$a.conf; done
cp jail-ai-agents.conf /etc/fail2ban/jail.d/ai-agents.conf; cp jail-ai-waf.conf /etc/fail2ban/jail.d/ai-waf.conf; printf '[Definition]\\nlogtarget = /var/log/fail2ban.log\\n' > /etc/fail2ban/fail2ban.d/log.conf
printf '[DEFAULT]\\nignoreip = 127.0.0.1/8 ::1\\n' > /etc/fail2ban/jail.local; fail2ban-client start; python3 /p/fail2ban/ai-block.py on --force ai-agents ai-agents-errors ai-agents-login ai-agents-waf ai-agents-again | tail -n 1"""
KEEP = lambda more="": sh("docker", "exec", "-d", S, "sh", "-c", f"python3 /p/block-keeper/ai-block-keeper.py run {more}")
def alone(): srv("pkill -f 'ai-block-keeper.py run'; sleep .5; nft delete table inet ai_block_keeper; mkdir -p /old; mv /var/lib/ai-block-keeper /var/log/ai-block-keeper.log /old/ -f --backup=numbered")
GAP = """import argparse, importlib.util, json, subprocess, time
p = importlib.util.spec_from_file_location("k", "/p/block-keeper/ai-block-keeper.py"); K = importlib.util.module_from_spec(p); p.loader.exec_module(K); a = "CLIENT"
k = K.Keeper(argparse.Namespace(log="/none", out="/tmp/out", state="/tmp/state", bantime=600, longest=3600, never="", open_ports="", jail_time="")); k.held[a] = [time.time() + 600, 1, time.time()]; k.add([a])
K.nft("table inet probe { chain p { type filter hook prerouting priority -300; ip saddr CLIENT udp dport 9999 counter; }; }")  # sees only what the block keeper lets through
nft = lambda *x: json.loads(subprocess.run(["nft", "-j", "list", *x], capture_output=True, text=True).stdout)["nftables"]
count = lambda table: sum(e["counter"]["packets"] for o in nft("table", "inet", table) if "rule" in o for e in o["rule"]["expr"] if isinstance(e.get("counter"), dict))
def flood(change):
    d, t, s = count("ai_block_keeper"), count("probe"), time.time(); [change() for i in range(300)]; return dict(dropped=count("ai_block_keeper") - d, through=count("probe") - t, seconds=round(time.time() - s, 1))
def new():
    k.held[a][0] += 60; r = k.renew(a)
    if r.returncode: raise SystemExit("nft: " + r.stderr)
def two(): K.nft("delete element inet ai_block_keeper v4 { CLIENT }"); K.nft("add element inet ai_block_keeper v4 { CLIENT timeout 600s }")
r = flood(new); left = [e["elem"]["expires"] for o in nft("set", "inet", "ai_block_keeper", "v4") if "set" in o for e in o["set"]["elem"]]; print(json.dumps(dict(new=r, left=left, two=flood(two))))
"""
clean()
try:
    sh("docker", "network", "create", "--internal", NET); sh("docker", "run", "-d", "--name", S, "--network", NET, "--cap-add", "NET_ADMIN", "--memory", "300m", "--memory-swap", "300m", "-v", K + "/protect:/p:ro", "aisoc-target:1", "sleep", "900")
    sh("docker", "run", "-d", "--name", C, "--network", NET, "--memory", "64m", "--memory-swap", "64m", "aisoc-target:1", "sleep", "900"); o = srv(SETUP); ok("the server runs, and ai-block says that blocking is on", "BLOCKING IS ON" in o, o[-300:])
    KEEP(); time.sleep(1.5)
    # one mistake of an honest program that three filters see in the same second
    a = "198.51.100.99"; together([a]); time.sleep(4); L = log()
    ok("one incident, three filters in the same second: all three block", all(f"[{j}] Ban {a}" in L for j in THREE)); ok("  ... it counts once", points()[a] == 1, points()); ok("  ... no block of 4 hours", a not in fail("ai-agents-again") and f"[ai-agents-again] Ban {a}" not in L)
    w = srv(f"for j in {' '.join(THREE)}; do fail2ban-client get $j banip --with-time; done"); ok("  ... fail2ban blocks for 10 minutes", len(re.findall(re.escape(a) + r"\s.*\+ 600 =", w)) == 3, w[-300:]); o = keeper(); ok("  ... the block keeper agrees: 600 seconds, block number 1, one line", re.findall(r"keeper (held|longer) address=\S+ jail=\S+ (seconds=\d+ block_number=\d+)", o) == [("held", "seconds=600 block_number=1")], o[-400:])
    o = srv("python3 /p/fail2ban/ai-block.py status"); ok("  ... ai-block agrees: three filters block one address, nobody is missing in the kernel", all(re.search(rf"(?m)^{j} +BLOCKS in kernel, blocked now: 1$", o) for j in THREE) and re.search(r"(?m)^ai-agents-again +BLOCKS in kernel, blocked now: 0$", o) and "NOT REALLY" not in o, o[:500])
    alone(); srv("fail2ban-client unban --all")
    def rounds(how):
        """30 addresses, three filters at the same moment, three times. "unban --all" ends each incident."""
        p0 = points()
        for n in (1, 2, 3):
            [together(many(f)) for f in (4, 6)]; wait(lambda: sum((points() - p0).values()) >= 30 * n); time.sleep(2.5); p = points() - p0; ok(f"{how}, incident {n}: 30 addresses, IPv4 and IPv6, three filters at the same moment: {n} point{'s' * (n > 1)} each", len(p) == 30 and set(p.values()) == {n}, sorted(p.values()))
            again = fail("ai-agents-again"); ok(f"  ... blocked for 4 hours: {30 if n == 3 else 0}", len(again) == (30 if n == 3 else 0), len(again)); n < 3 and srv("fail2ban-client unban --all")
        w = srv("fail2ban-client get ai-agents-again banip --with-time"); ok("  ... and it really is 4 hours", w.count("+ 14400 =") == 30, w[:200]); srv("fail2ban-client unban --all")
    rounds("in the kernel")
    # blocks that end by themselves, and an attacker who is back at once. Short times, so that nobody waits 30 minutes
    srv("; ".join(f"fail2ban-client set {j} bantime 4" for j in THREE)); KEEP("--bantime 4 --longest 4"); time.sleep(1.5); a = "198.51.100.77"; inside = lambda: a in srv("nft list ruleset | grep -A9 'set addr-set-'")
    for n in (1, 2, 3): together([a]); time.sleep(1); wait(lambda: not inside()) if n < 3 else time.sleep(3)
    ok("three incidents, each begins as soon as the one before is over: 4 hours", points()[a] == 3 and a in fail("ai-agents-again"), (points()[a], fail("ai-agents-again")))
    o = keeper(); ok("  ... the block keeper takes over the 4 hours, and it is its block number 3", re.search(rf" longer address={re.escape(a)} jail=ai-agents-again seconds=14400 block_number=3 until=", o), o[-600:])
    left = lambda: int((re.search(r"(\d+) s left", srv("python3 /p/block-keeper/ai-block-keeper.py list")) or [0, 0])[1]); core = lambda: srv("nft list set inet ai_block_keeper v4 | grep -o 'expires [0-9hms]*' | head -1"); ok("  ... in the kernel too", core().startswith("expires 3h59m"), core()); e = left()
    srv("fail2ban-client restart"); wait(lambda: f"Restore Ban {a}" in log()); time.sleep(4); o = keeper(); ok("fail2ban starts again and restores its block: not longer than before, and no alert about lifted blocks", f"[ai-agents-again] Restore Ban {a}" in log() and e - 30 <= left() <= e and "lifted" not in o and o.count(" longer ") == 1, (e, left(), o[-500:]))
    srv("pkill -f 'ai-block-keeper.py run'"); srv(f"""python3 - <<'X'
import json; f = "/var/lib/ai-block-keeper/held.json"; d = json.load(open(f)); v = d["{a}"]; v[0] = v[2] + 3600; json.dump(d, open(f, "w"))
X
nft delete table inet ai_block_keeper"""); KEEP("--bantime 4 --longest 4"); time.sleep(3); o = keeper(); ok("the block keeper starts with the wrong hour of the old version: 4 hours again", e - 60 <= left() <= e and core().startswith("expires 3h5") and o.count(" longer ") == 2, (e, left(), core(), o[-300:]))
    srv("fail2ban-client unban --all"); time.sleep(2); ok("\"unban --all\": fail2ban has forgotten it, the block keeper holds it for the 4 hours", not fail("ai-agents-again") and core().startswith("expires 3h5") and " lifted-all " in keeper(), core()); alone()
    # the change itself, while the held computer sends as many packets as it can
    ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", C); to = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", S)
    sh("docker", "exec", "-d", C, "python3", "-c", f"import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); e=time.time()+60\nwhile time.time()<e:\n try: s.sendto(b'x',('{to}',9999))\n except OSError: pass"); time.sleep(.5)
    o = srv("python3 -", input=GAP.replace("CLIENT", ip))
    try: o = json.loads(o.splitlines()[-1])
    except (ValueError, IndexError): o = {"error": o[-400:]}
    ok(f"300 changes of the time under a flood of packets: {o.get('new', {}).get('dropped')} dropped, {o.get('new', {}).get('through')} got through", o.get("new", {}).get("through") == 0 and o["new"]["dropped"] > 10000, o); ok("  ... the last new time is in the kernel", len(o.get("left", [])) == 1 and 18000 < o["left"][0] <= 18600, o.get("left")); ok(f"  ... the test can see a gap: with delete and add as two commands {o.get('two', {}).get('through')} got through", o.get("two", {}).get("through", 0) > 0)
    # nginx behind a proxy: the same count with folders
    o = srv("python3 /p/fail2ban/ai-block.py on --proxy --force ai-agents ai-agents-login ai-agents-waf ai-agents-again | tail -n 1; " + "; ".join(f"fail2ban-client set {j} bantime 600" for j in THREE)); srv("fail2ban-client unban --all"); srv("fail2ban-client set ai-agents-again findtime 86400")
    many = lambda f: [f"198.51.101.{i}" if f == 4 else f"2001:dba::{i}" for i in range(1, 11)]
    p0 = points()
    for n in (1, 2, 3):
        [together(many(f)) for f in (4, 6)]; wait(lambda: sum((points() - p0).values()) >= 20 * n); time.sleep(2.5); p = points() - p0; again = fail("ai-agents-again"); ok(f"in nginx, incident {n}: 20 addresses, three filters at the same moment: {n} point{'s' * (n > 1)} each, 4 hours for {20 if n == 3 else 0}", len(p) == 20 and set(p.values()) == {n} and len(again) == (20 if n == 3 else 0), (sorted(p.values()), len(again))); n < 3 and srv("fail2ban-client unban --all")
finally: clean()
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
