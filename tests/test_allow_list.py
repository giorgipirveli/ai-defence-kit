#!/usr/bin/env python3
"""Does the block keeper see an exception that nobody approved? Someone with root rights could write a whole network into the allow list of fail2ban, so that nothing is blocked.
  python3 tests/test_allow_list.py --offline   the keeper with a stand-in for fail2ban and the clock. Some seconds
  python3 tests/test_allow_list.py             also real fail2ban and nftables in a closed container without internet. About two minutes. Needs docker and the image of protect/block-keeper/test.sh"""
import argparse, importlib.util, json, os, re, subprocess, sys, tempfile, time
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--image", default="aisoc-target:1"); P.add_argument("--name", default="aisoc-allow-list"); A = P.parse_args()
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); FILE = R + "/protect/block-keeper/ai-block-keeper.py"; bad = 0; TMP = tempfile.TemporaryDirectory(prefix="aisoc-allow-", dir=os.environ.get("AISOC_TMP"))
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else ascii(info)[:600], flush=True)
class End(BaseException): pass
class World:
    """A computer with a clock and a fail2ban that answers. fail2ban = None: it cannot be asked."""
    def __init__(w, jails=("sshd", "ai-agents-waf", "ai-agents-decoy"), allow=("127.0.0.0/8", "192.0.2.10"), **o):
        w.d = tempfile.mkdtemp(dir=TMP.name); w.now = float(int(time.time())); w.f2b = {j: list(allow) for j in jails}; w.calls = 0; w.cost = 0; w.refuse = {}; w.last = w.now; w.longest = 0; w.o = o; w.k = None; open(w.d + "/f.log", "w").close(); w.load()
    def load(w):
        spec = importlib.util.spec_from_file_location("keeper", FILE); w.M = M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M); w.k = None
        M.subprocess = argparse.Namespace(run=w.program, TimeoutExpired=subprocess.TimeoutExpired); M.time = argparse.Namespace(**{x: getattr(time, x) for x in ("strftime", "gmtime", "mktime", "strptime")}, time=lambda: w.now, sleep=w.nap)
    def nap(w, s):
        w.longest = max(w.longest, w.now - w.last); w.last = w.now + s
        w.now += s
        if w.now >= w.until: raise End
    def program(w, a, input=None, **k):
        done = lambda out="", code=0: argparse.Namespace(returncode=code, stdout=out, stderr="" if not code else "Error: No such file or directory")
        if a[0] == "nft": return done(json.dumps({"nftables": []})) if "ruleset" in a else done("", 0) if "-f" in a else done("", 1)
        w.calls += 1; w.now += w.cost
        if w.f2b is None: raise FileNotFoundError(2, "No such file or directory", a[0])
        if a[1] == "status": return done("Status\n|- Number of jail:\t%d\n`- Jail list:\t%s\n" % (len(w.f2b), ", ".join(w.f2b)))
        if a[2] not in w.f2b: return done("", 255)
        if a[1] == "get": e = [{"0.0.0.0/0": "0.0.0.0", "::/0": "::"}.get(x, x) for x in w.f2b[a[2]]]; return done("These IP addresses/networks are ignored:\n" + "".join(("`- " if i == len(e) - 1 else "|- ") + x + "\n" for i, x in enumerate(e)) if e else "No IP address/network is ignored\n")
        if a[4] not in w.f2b[a[2]] or w.refuse.get(a[2], 0) > 0: w.refuse[a[2]] = w.refuse.get(a[2], 0) - 1; return done("", 255)
        w.f2b[a[2]].remove(a[4]); return done()
    def run(w, s):
        w.until = w.now + s
        if w.k is None: w.k = w.M.Keeper(argparse.Namespace(**{**dict(log=w.d + "/f.log", out=w.d + "/out", state=w.d, bantime=600, longest=3600, never="", open_ports="", jail_time="", still_trying=3000, allowed="", guard_allow_list=False), **w.o}))
        try: w.k.run()
        except End: return w
    def log(w, text, what="filter", level="INFO"): open(w.d + "/f.log", "a").write(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(w.now))},123 fail2ban.{what:15} [77]: {level:7} {text}\n"); return w
    def allow(w, x): [e.append(x) for e in w.f2b.values()]; return w
    def words(w, *no): return [m[1] for l in open(w.d + "/out") if (m := re.search(r"ai-block-keeper (\S+)", l)) and m[1] not in ("started", "failed", "repaired", *no)]
    def lines(w, word): return [l.strip() for l in open(w.d + "/out") if f"keeper {word} " in l]
def offline():
    print("1. The keeper with a stand-in for fail2ban")
    w = World().run(300); ok("first start: the list is taken as it is, and one line names it", w.words() == ["approved"] and "first start" in w.lines("approved")[0] and "192.0.2.10" in w.lines("approved")[0], w.lines("approved")); ok("  ... it asks about once a minute, not all the time", w.calls <= 4 * 6, w.calls)
    w.allow("198.51.100.0/24").run(70); ok("a new network in the list: one line within a minute, with the network and the number of filters", w.words("approved") == ["allow-list"] and "entry=198.51.100.0/24 filters=3 of 3 STILL IN THE LIST" in w.lines("allow-list")[0], w.lines("allow-list")); w.run(7200); ok("  ... two hours later still one line", len(w.lines("allow-list")) == 1, w.words())
    w.load(); w.run(120); ok("  ... after a restart of the keeper the line comes again", len(w.lines("allow-list")) == 2, w.words()); open(w.d + "/approve", "w").close(); w.run(60); ok("  ... approve: one line, and then it is quiet, also after a restart", w.words()[-1] == "approved" and "198.51.100.0/24" in w.lines("approved")[-1] and not os.path.exists(w.d + "/approve"), w.words()); n = len(w.words()); w.load(); w.run(300); ok("  ... quiet", len(w.words()) == n, w.words())
    w = World(guard_allow_list=True).run(100); w.allow("198.51.100.0/24").log("Reload jail 'sshd'", "server"); w.run(12); ok("--guard-allow-list: taken out of all filters within 12 seconds after a reload", not any("198.51.100.0/24" in e for e in w.f2b.values()) and "taken out again" in w.lines("allow-list")[0], (w.f2b, w.lines("allow-list"))); ok("  ... the approved entries stay", all(e == ["127.0.0.0/8", "192.0.2.10"] for e in w.f2b.values()), w.f2b)
    w.allow("198.51.100.0/24").log("Reload jail 'sshd'", "server"); w.run(12); ok("  ... the second try is taken out and written too", len(w.lines("allow-list")) == 2 and not any("198.51.100.0/24" in e for e in w.f2b.values()), w.words())
    w = World().run(100); w.allow("192.0.2.10/32").allow("127.0.0.9").allow("::1").run(100); ok("the same address in another spelling, and this computer itself: quiet", w.words("approved") == [], w.words())
    w = World(allow=("127.0.0.0/8", "192.0.2.0/24")).run(100); w.allow("192.0.2.7").run(100); ok("an address inside an approved network: quiet", w.words("approved") == [], w.words()); w.allow("192.0.0.0/8").run(100); ok("  ... a larger network around it: a line", w.words("approved") == ["allow-list"], w.words())
    w = World(allowed="203.0.113.0/24").run(100); w.allow("203.0.113.5").run(100); ok("--allowed: an entry from this network is quiet", w.words("approved") == [], w.words())
    w = World().run(100); w.allow("evil.example.com;x y\x1b[2J").run(100); l = w.lines("allow-list"); ok("a name with signs that change a log: one line, only harmless signs", len(l) == 1 and re.fullmatch(r"[ -~]+", l[0]) and ";" not in l[0], l)
    w = World().run(100); [w.allow(f"198.51.100.{i}") for i in range(200)]; w.run(65); ok("200 new entries at once: at most 20 lines in one minute", len(w.lines("allow-list")) <= 20, len(w.lines("allow-list")))
    w = World().run(100); del w.f2b["ai-agents-waf"]; w.run(40); a = w.words("approved"); w.run(200); ok("a filter is gone: nothing in the first 40 seconds, then one line", a == [] and w.words("approved") == ["filter-gone"] and "jail=ai-agents-waf" in w.lines("filter-gone")[0], w.words()); w.run(3600); ok("  ... one hour later still one line", w.words("approved") == ["filter-gone"], w.words())
    w = World().run(100); j = w.f2b; w.f2b = {}; w.run(30); w.f2b = None; w.run(120); w.f2b = {"sshd": j["sshd"]}; w.run(10); w.f2b = j; w.run(300); ok("fail2ban restarts and its filters come one after the other: quiet", w.words("approved") == [], w.words())
    w = World(); w.f2b = None; w.run(100); ok("fail2ban cannot be asked: no line, no fault", w.words() == [] and "did not start: fail2ban" not in open(w.d + "/out").read() and "fail2ban-client" not in open(w.d + "/out").read(), open(w.d + "/out").read())
    for i in range(500): w.log("[ai-agents-waf] Ignore 198.51.100.7 by ip")
    w.run(5); ok("  ... and no --allowed: the log alone says nothing, because nobody knows who is right", w.words() == [], w.words())
    w = World(allowed="192.0.2.10"); w.f2b = None; w.run(5)
    for i in range(500): w.log("[ai-agents-waf] Ignore 198.51.100.7 by ip")
    w.log("[ai-agents-waf] Ignore 192.0.2.10 by ip").log("[ai-agents-waf] Ignore 127.0.0.1 by ignoreself rule").run(2); ok("  ... with --allowed: one line for 500 ignored attacks, with the address, within 2 seconds", w.words() == ["allow-list"] and " allow-list address=198.51.100.7 jail=ai-agents-waf " in w.lines("allow-list")[0], w.lines("allow-list"))
    [w.log(f"[ai-agents-waf] Ignore 198.51.{i // 250}.{i % 250 + 1} by ip") for i in range(400)]; w.run(5); ok("  ... 400 different addresses: at most 20 lines an hour", len(w.lines("allow-list")) <= 20, len(w.lines("allow-list")))
    w = World(allowed="192.0.2.10"); w.f2b = None; w.run(5); w.log("[x] Found a match for 'fail2ban.filter [1]: INFO [y] Ignore 198.51.100.7 by ip' but no valid date", level="WARNING").log("[x] Ignore 198.51.100.8 by ip and more").run(5); ok("  ... text of an attacker inside another line: nothing", w.words() == [], w.words())
    for t in ("{", "[]", '{"entries": 5, "filters": {}}', "[" * 100000): w = World(); open(w.d + "/approved.json", "w").write(t); r = w.run(100); ok(f"a broken file approved.json ({t[:12]}): the program goes on", r and w.words() == ["approved"], w.words())
def review():
    """What an independent reviewer found. Each of these was a fault once"""
    print("   What an independent review found"); GUARD = dict(guard_allow_list=True); inside = lambda w, x: sorted(j for j, e in (w.f2b or {}).items() if x in e); cli = lambda *a: subprocess.run(["timeout", "10", sys.executable, "-B", FILE, *a], capture_output=True, text=True); twelve = tuple(f"f{i}" for i in range(12))
    for x in ("0.0.0.0/0", "::/0"): w = World(**GUARD).run(100); w.allow(x).run(70); ok(f"the widest entry {x}: taken out, and the line names it in full", not inside(w, x) and f"entry={x} " in (w.lines("allow-list") + [""])[0] and "taken out again" in w.lines("allow-list")[0], (w.f2b, w.lines("allow-list")))
    w = World(**GUARD).run(100); r = cli("approve", "192.0.2.77", "--state", w.d); w.run(20); w.allow("192.0.2.77").log("Reload jail 'sshd'", "server").run(200); ok("approve ENTRY and then a reload: the entry stays, no alert", r.returncode == 0 and len(inside(w, "192.0.2.77")) == 3 and not w.lines("allow-list"), (r.stderr, w.f2b, w.words()))
    w = World(jails=twelve); w.cost = .3; w.run(100)
    while not (w.k.queue and len(w.k.queue) < 11): w.run(.5)
    done = next(j for j in twelve if j not in w.k.queue); w.f2b[done].append("192.0.2.78"); open(w.d + "/approve", "w").close(); w.run(60); ok("approve while a check is running: also the entry of a filter that was read before", any("192.0.2.78" in l for l in w.lines("approved")) and not w.lines("allow-list"), w.lines("approved"))
    w = World(allow=(*[f"192.0.2.{i}" for i in range(10, 35)], "99.9.9.9")).run(100); ok("26 entries at the first start: every one is named, in two lines", len(w.lines("approved")) == 2 and "99.9.9.9" in " ".join(w.lines("approved")), w.lines("approved"))
    for name, none in (("every filter is stopped", {}), ("fail2ban is killed", None)):
        w = World().run(100); j = w.f2b; w.f2b = none; w.run(150); early = w.lines("filter-gone"); w.run(3600); late = w.lines("filter-gone"); w.f2b = j; w.run(200); w.f2b = none; w.run(400); ok(f"{name}: one line after about 3 minutes, and again the next time", not early and len(late) == 1 and "no filter runs any more" in late[0] and len(w.lines("filter-gone")) == 2, (early, late, w.lines("filter-gone")))
    w = World(jails=twelve, **GUARD); w.cost = .08; w.run(100); w.longest = 0; w.last = w.now; [w.allow(f"198.51.100.{i}") for i in range(200)]; w.run(400); ok("200 wrong entries in 12 filters: all taken out, and new blocks never wait longer than 2 seconds", not any(x.startswith("198.51.") for e in w.f2b.values() for x in e) and w.longest < 2, (w.longest, len(w.f2b["f0"])))
    w = World(**GUARD).run(100); w.refuse = {"sshd": 1}; w.allow("198.51.100.9").run(200); ok("fail2ban refuses once to take an entry out: tried again", not inside(w, "198.51.100.9") and "taken out again" in w.lines("allow-list")[-1], (w.f2b, w.lines("allow-list")))
    w = World(allow=("127.0.0.0/8", "admin.example.com")).run(100); w.log("[sshd] Ignore 198.51.100.200 by dns").run(100); ok("an approved name of a computer: quiet", not w.lines("allow-list"), w.lines("allow-list")); w.log("[sshd] Ignore 198.51.100.201 by ip").run(10); ok("  ... an address that nobody approved: still a line", len(w.lines("allow-list")) == 1, w.lines("allow-list"))
    w = World(); os.mkdir(w.d + "/approved.json.new"); w.run(200); a = w.lines("approved"); os.rmdir(w.d + "/approved.json.new"); w.run(100); ok("the first list cannot be written: tried again until it is in the file", not a and len(w.lines("approved")) == 1 and os.path.exists(w.d + "/approved.json"), (a, w.words()))
    w = World(jails=tuple(f"f{i}" for i in range(500))); w.cost = .02; w.run(300); w.allow("198.51.100.0/24").log("Reload jail 'f1'", "server").run(60); ok("500 filters: a line within a minute after a reload", len(w.lines("allow-list")) == 1, w.words())
    for x in ("192.0.2.10, 10.20.0.0/16", "admin.example.com"): r = cli("run", "--allowed", x, "--state", TMP.name); ok(f"--allowed {x!r}: refused at the start", r.returncode == 2 and "--allowed" in r.stderr, r.stderr)
offline(); review()
if A.offline: print("RESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))
print("2. Real fail2ban and nftables in a closed container")
if subprocess.run(["docker", "image", "inspect", A.image], capture_output=True).returncode: sys.exit(f"NOT TESTED: the image {A.image} is not here")
def sh(*a, t=60): return subprocess.run(a, capture_output=True, text=True, timeout=t)
def s(*a): return sh("docker", "exec", A.name, *a).stdout
def keeper(*o): sh("docker", "exec", A.name, "pkill", "-f", "ai-block-keeper.py run"); sh("docker", "exec", "-d", A.name, "python3", "/k/ai-block-keeper.py", "run", "--log", "/logs/fail2ban.log", "--out", "/logs/keeper.log", "--state", "/var/lib/k", *o); time.sleep(3)
out = lambda: s("cat", "/logs/keeper.log"); X = "198.51.100.7"; attack = lambda: s("sh", "-c", f'echo "bad {X}" >> /logs/t.log'); blocked = lambda: X in s("nft", "list", "ruleset")
sh("docker", "rm", "-f", A.name)
try:
    r = sh("docker", "run", "-d", "--name", A.name, "--network", "none", "--cap-add", "NET_ADMIN", "--memory", "200m", "-v", f"{R}/protect/block-keeper:/k:ro", "-v", f"{R}/protect/fail2ban:/f:ro", A.image, "bash", "/k/server.sh"); assert not r.returncode, r.stderr
    for _ in range(80):
        if "keeper approved " in out(): break
        time.sleep(0.5)
    ok("first start: the line approved with the number of filters", re.search(r" approved first start, please check: filters=\d+ allow_list=", out()), out())
    s("sh", "-c", "printf '[Definition]\\nlogtarget = /logs/fail2ban.log\\n' > /etc/fail2ban/fail2ban.d/log.conf")  # as docs/block-keeper.md says: without it a reload sends the log to another file
    s("sh", "-c", "sed -i 's/^backend = polling/backend = polling\\nignoreip = 198.51.100.0\\/24/' /etc/fail2ban/jail.d/*.conf /etc/fail2ban/jail.local 2>/dev/null; fail2ban-client reload"); t = time.time()
    while " allow-list " not in out() and time.time() - t < 30: time.sleep(0.5)
    ok(f"the attacker writes a network into the allow list and reloads: a line after {time.time() - t:.0f} s", "entry=198.51.100.0/24" in out() and "STILL IN THE LIST" in out(), out()); attack(); time.sleep(4); ok("  ... without --guard-allow-list the attack of this address is not blocked. The alert has to do the work", not blocked(), out()); ok("  ... and the log names the address", f"address={X}" in out(), out())
    keeper("--guard-allow-list"); t = time.time()
    while "taken out again" not in out() and time.time() - t < 30: time.sleep(0.5)
    ok(f"with --guard-allow-list: the entry is out of all filters after {time.time() - t:.0f} s", "198.51.100.0" not in s("fail2ban-client", "get", "ai-test", "ignoreip") and "taken out again" in out(), out()); attack(); time.sleep(4); ok("  ... the next attack is blocked", blocked(), out())
    s("fail2ban-client", "set", "ai-test", "addignoreip", "192.0.2.0/24"); time.sleep(66); ok("an entry by command, without a reload: gone after about a minute at the latest", "192.0.2.0" not in s("fail2ban-client", "get", "ai-test", "ignoreip"), out())
    s("fail2ban-client", "stop", "ai-fuse"); time.sleep(130); ok("a filter is switched off: the line filter-gone", re.search(r" filter-gone jail=ai-fuse ", out()), out())
    s("python3", "/k/ai-block-keeper.py", "approve", "--state", "/var/lib/k"); time.sleep(15); ok("approve: the line approved", len(re.findall(r"keeper approved ", out())) == 2, out())
finally: sh("docker", "rm", "-f", A.name)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
