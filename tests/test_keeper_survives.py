#!/usr/bin/env python3
"""Can a line in the log, a set in the kernel, a full disk or a short lack of memory stop the block keeper? It must go on, keep its blocks, take new ones, and write "failed" only once for each reason.
  python3 tests/test_keeper_survives.py --offline   invented and random lines, sets and faults, with a stand-in for nft and the clock. About 15 seconds
  python3 tests/test_keeper_survives.py             also real nftables with networks, ranges, pairs, ports and a map in the sets, and a disk that is really full. In an own namespace: no docker, no root, nothing on this computer changes. About 30 seconds
--kit FOLDER   test the block keeper of another version        --seed N   the random lines of an earlier run"""
import argparse, collections, importlib.util, json, os, random, re, subprocess, sys, tempfile, time
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--inside", action="store_true", help=argparse.SUPPRESS); P.add_argument("--seed", type=int, default=random.randrange(10 ** 6))
P.add_argument("--kit", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); A = P.parse_args(); FILE = os.path.abspath(A.kit) + "/protect/block-keeper/ai-block-keeper.py"; bad = 0
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else ascii(info)[:330], flush=True)
TMP = tempfile.TemporaryDirectory(prefix="aisoc-survive-", dir=os.environ.get("AISOC_TMP")); X, Y, Z = "198.51.100.7", "198.51.100.20", "198.51.100.33"  # held before, blocked in the middle of the trouble, blocked after it
SETS = lambda name, *e: [{"set": {"family": "inet", "name": name, "table": "f2b-table", "elem": list(e)}}, {"rule": {"expr": [{"match": {"op": "in", "right": "@" + name}}, {"drop": None}]}}]
class End(BaseException): pass
class World:
    """A computer with a clock, a log of fail2ban, a kernel and a disk. fault: every new program fails with this error. full: no file with this ending can be written."""
    def __init__(w, held=None, before=b""):
        w.d = tempfile.mkdtemp(dir=TMP.name); w.now = float(int(time.time())); w.own, w.f2b, w.extra, w.fault, w.raw, w.full, w.k, w.end = None, {}, [], None, None, None, None, None
        spec = importlib.util.spec_from_file_location("keeper", FILE); w.M = M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M); w.write(before); real_open = open
        with open(w.d + "/held.json", "w") as f: f.write(json.dumps({X: [w.now + 3000, 1, w.now - 100]}) if held is None else held)
        def guarded(f, *a, **k):
            if w.full and str(f).endswith(w.full): raise OSError(28, "No space left on device")
            return real_open(f, *a, **k)
        def nap(s):
            w.now += s; w.rounds -= 1
            if w.rounds < 0: raise End
        M.open = guarded; M.print = lambda *a, **k: None; M.subprocess = argparse.Namespace(run=w.program, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        M.time = argparse.Namespace(**{x: getattr(time, x) for x in ("strftime", "gmtime", "mktime", "strptime")}, time=lambda: w.now, sleep=nap)
    def write(w, b): open(w.d + "/f.log", "ab").write(b)
    def line(w, text, what="actions"): return f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(w.now))},123 fail2ban.{what:15} [77]: NOTICE  {text}\n".encode("utf-8", "surrogateescape")
    def program(w, a, input=None, **k):
        if w.fault: raise w.fault
        if a[0] != "nft": raise FileNotFoundError(2, "No such file or directory", a[0])
        done = lambda out="", code=0, err="": argparse.Namespace(returncode=code, stdout=out, stderr=err); missing = done("", 1, "Error: No such file or directory\n")
        if "-f" in a:
            for l in input.splitlines():
                if m := re.match(r"delete table inet ai_block_keeper", l): w.own = None
                elif l.startswith("table inet ai_block_keeper {") and not l.endswith("{}"): w.own = {}
                elif m := re.match(r"(add|delete) element inet ai_block_keeper v[46] \{ (\S+)", l):
                    if w.own is None: return missing
                    if m[1] == "add": w.own.setdefault(m[2], 1)
                    else: w.own.pop(m[2], None)
            return done()
        if "table" in a or "set" in a:
            if w.own is None: return missing
            if "set" in a: return done("table inet ai_block_keeper {\n\tset v4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\tcounter\n\t}\n}\n")
        own = [] if w.own is None else [{"chain": {"hook": "prerouting", "name": "first"}}, *[{"set": {"name": v, "elem": [{"elem": {"val": a, "expires": 60, "counter": {"packets": 0}}} for a in w.own if (":" in a) == (v == "v6")]}} for v in ("v4", "v6")], *[{"rule": {"expr": [{"drop": None}]}}] * 2]
        return done(w.raw if w.raw is not None else json.dumps({"nftables": [{"metainfo": {"version": "1.1.3"}}] + own + ([] if "table" in a else w.extra + [x for j, e in w.f2b.items() for x in SETS("addr-set-" + j, *e)])}))
    def run(w, rounds):
        """True: still running after so many rounds."""
        w.rounds = rounds
        try:
            if w.k is None: w.k = w.M.Keeper(argparse.Namespace(log=w.d + "/f.log", out=w.d + "/out", state=w.d, bantime=600, longest=3600, never="", open_ports="", jail_time="ai-agents-again=14400", still_trying=3000))
            w.k.run()
        except End: return True
        except Exception as e: w.end = f"STOPS: {type(e).__name__}: {e}"; return False
    def ban(w, a, jail="sshd"): w.f2b.setdefault(jail, []).append(a); w.write(w.line(f"[{jail}] Ban {a}"))
    def out(w): return open(w.d + "/out", errors="replace").read() if os.path.exists(w.d + "/out") else ""
    def reasons(w): return collections.Counter(re.sub(r"\S*\d\S*", "", l.split(" failed ")[1]) for l in w.out().splitlines() if " ai-block-keeper failed " in l)
    def holds(w, *a): return all(x in (w.own or {}) and x in w.k.held for x in a)

def lines():
    print("1. Lines in the log of fail2ban. An address was held before, a real block comes right after each line, and all lines come again after a restart")
    for name, text in (("a jail that blocks names of users", "[users] Ban admin"), ("a name of only hex letters", "[users] Ban deadbeef"), ("a name with one colon", "[users] Ban ::a:b::"), ("a cut address", "[x] Ban 198.51"), ("too many numbers", "[x] Ban 198.51.100.7.1"), ("a number above 255", "[x] Ban 198.51.100.300"), ("Unban of a name", "[users] Unban admin"),
      ("Restore Ban of a name", "[users] Restore Ban fade"), ("IPv6 with a zone", "[x] Ban fe80::1%eth0"), ("a network", "[x] Ban 198.51.0.0/16"), ("a network, Unban", "[x] Unban 198.51.0.0/16"), ("a name that begins with a held address", "[users] Unban " + X + " or not"), ("bytes that are no text", "[x] Ban \udcff\udcfe\udc80"), ("signs that other programs read as the end of a line", "[x] Ban a\x0b\x0c\x1c\x85\u2028b"), ("a jail with an odd name", "[-.-] Ban ::")):
        w = World(); w.run(1); w.write(w.line(text)); w.ban(Y); a = w.run(8) and w.holds(X, Y); n = w.out().count("lifted-early"); w.k = None; b = a and w.run(8) and w.holds(X, Y); ok(name, b and not w.reasons() and not n, w.end or w.out())
    for name, data in (("a line of 3 MB, then an ordinary one", b"a" * 3000000 + b"\n"), ("a line of 200 KB with a false line inside", b"a" * 65536 + b"2026-01-01 00:00:00,0 fail2ban.actions [1]: NOTICE  [x] Ban 192.0.2.9\n"), ("the year 1", b"0001-01-01 00:00:00,000 fail2ban.actions [1]: NOTICE  [sshd] Ban 192.0.2.9\n"), ("no real date", b"9999-99-99 99:99:99,000 fail2ban.actions [1]: NOTICE  [sshd] Ban 192.0.2.9\n"), ("null bytes, as after a power failure", b"\0" * 9000 + b"\n")):
        w = World(); w.run(1); w.write(data); w.ban(Y); a = w.run(8) and w.holds(X, Y); w.k = None; ok(name, a and w.run(8) and w.holds(X, Y) and "192.0.2.9" not in w.own and not w.reasons(), w.end or w.out())
    w = World(before=b"9998-01-01 00:00:00,000 fail2ban.actions        [1]: NOTICE  [sshd] Ban " + Y.encode() + b"\n"); w.f2b = {"sshd": [Y]}; ok("a block with a date in the future: held, but not until then", w.run(3) and w.holds(Y) and w.k.held[Y][0] <= w.now + 3600, w.end or w.k and w.k.held)
    w = World(); w.run(1); l = w.line("[sshd] Ban " + Y); w.write(l[:-6]); a = w.run(4) and not w.holds(Y); w.f2b = {"sshd": [Y]}; w.write(l[-6:]); ok("a line that comes in two halves is read as one", a and w.run(8) and w.holds(X, Y) and not w.reasons(), w.end or w.out())
    w = World(); w.run(1); w.write(b"b" * 5000000); a = w.run(4); t = time.time(); a = a and w.run(400); t = time.time() - t; w.write(b"\n"); w.ban(Y); ok("a line of 5 MB without an end is read once, not again and again", a and t < 5 and w.run(8) and w.holds(Y), w.end or round(t, 1))
    w = World(); w.run(1); w.write(w.line("[sshd] Found 192.0.2.1", "filter") * 60000); w.ban(Y); os.rename(w.d + "/f.log", w.d + "/f.log.1"); w.write(b""); w.ban(Z); ok("60,000 lines at once, and then a new log file: the last line of the old file counts too", w.run(12) and w.holds(X, Y, Z), w.end or w.out())
    r = random.Random(A.seed); w = World(); w.run(1); tokens = [b"Ban", b"Unban", b"Restore Ban", b"Increase Ban", b"[sshd]", b"[", b"]", b":", b"::", b"/", b"%", b".", b"0", b"255", b"fail2ban.actions", b"[1]:", b"NOTICE", b" ", b"  ", b"\t", b"\r", b"\0", b"\xff", b"\xc2\x85", b"f", b"ad", X.encode(), b"2001:db9::7", b"Flush ticket(s) with nftables", b"Exiting Fail2ban", b"1e9", b"-", b"\xd9\xa3"]; a = True
    for i in range(60):
        t = []
        for _ in range(400):
            l = w.line(r.choice(("[sshd] Ban ", "[users] Unban ", "[x] Restore Ban ", "[x] ", "")))[:-1] + b"".join(r.choice(tokens) for _ in range(r.randrange(9)))
            if r.random() < .3: l = l[:r.randrange(len(l) + 1)]
            if r.random() < .3 and l: p = r.randrange(len(l)); l = l[:p] + r.randbytes(r.randrange(1, 9)) + l[p + r.randrange(4):]
            t.append(l)
        w.write(b"\n".join(t) + b"\n" * r.randrange(2)); a = a and w.run(3)
        if i % 10 == 9 and a: w.k = None; a = w.run(3)  # a restart reads them all again
    a and w.write(b"\n"); a and w.ban(Y); ok(f"24,000 random lines and 6 restarts (--seed {A.seed}): the old and the new block are held, and nobody else", a and w.run(9) and w.holds(X, Y) and set(w.own) == {X, Y} and not w.reasons(), w.end or (w.own, w.reasons()))

def sets():
    print("2. Contents of the sets in the kernel"); net = {"prefix": {"addr": "192.0.2.0", "len": 24}}; T = lambda v: {"elem": {"val": v, "timeout": 600, "expires": 500}}
    for name, e in (("a network", [net]), ("a network with an end", [T(net)]), ("a range", [{"range": ["192.0.2.1", "192.0.2.9"]}]), ("a range with an end", [T({"range": ["192.0.2.1", "192.0.2.9"]})]), ("pairs of address and port", [T({"concat": ["192.0.2.1", 22]})]), ("ports", [22, 80, T(443)]), ("a map", [["192.0.2.1", {"drop": None}]]), ("names of interfaces", ["eth0", T("lo")]), ("other things", [None, True, 1.5, {}, [], {"elem": None}, {"elem": {}}, {"prefix": 1}, {"prefix": {}}, "", "%", "a" * 9999])):
        w = World(); w.extra = SETS("addr-set-x", *e); a = w.run(4); w.f2b["x2"] = []; w.extra = SETS("addr-set-sshd", *e, Y); w.write(w.line("[sshd] Ban " + Y)); ok(name + ": the address next to it is held", a and w.run(8) and w.holds(X, Y) and set(w.own) == {X, Y} and not w.reasons(), w.end or (w.out(), w.own))
    r = random.Random(A.seed); w = World(); a = w.run(1); atoms = [None, True, 0, -1, 22, 1.5, "", "eth0", "192.0.2.0", "::", "fe80::1%eth0", "ad"]
    def any_(d=0): return r.choice(atoms) if d > 3 or r.random() < .4 else [any_(d + 1) for _ in range(r.randrange(4))] if r.random() < .3 else {k: any_(d + 1) for k in r.sample(["elem", "val", "prefix", "addr", "len", "range", "concat", "set", "expires", "counter"], r.randrange(1, 4))}
    for _ in range(1500): w.extra = SETS(r.choice(("addr-set-x", "addr6-set-x", "addr-set-", "other")), *[e for _ in range(6) if "192.0.2.0" not in str(e := any_()) and '"::"' not in json.dumps(e)]); a = a and w.run(2)
    w.extra = []; a and w.ban(Y); ok(f"1,500 random contents (--seed {A.seed}): nobody else is held, and the new block is", a and w.run(8) and w.holds(X, Y) and set(w.own) == {X, Y} and not w.reasons(), w.end or (w.own, w.reasons()))

def faults():
    print('3. The computer itself. After the trouble all blocks are there, and "failed" came at most once for each reason'); no_memory = BlockingIOError(11, "Resource temporarily unavailable")
    def case(name, during, after=lambda w: None, start=False, held=None, one=True, x=True):
        w = World(held); a = start or w.run(2); during(w); w.now += 5; w.write(w.line("[sshd] Ban " + Y)); w.f2b["sshd"] = [Y]; a = a and w.run(400); after(w); a = a and w.run(6); a and w.ban(Z); a = a and w.run(8); f = w.reasons()
        ok(name, a and w.holds(*[X] * x, Y, Z) and max(f.values(), default=0) <= 1 and len(f) <= 4 and bool(f) == one and " repaired " not in w.out(), w.end or (dict(f), w.own, w.out()[-150:])); return w
    def put(**k): return lambda w: [setattr(w, a, b) for a, b in k.items()]
    for s in (False, True):
        t = " at the start of the program" if s else ""; case("no memory for a new program" + t, put(fault=no_memory), put(fault=None), s); case("nft gives no answer" + t, put(fault=subprocess.TimeoutExpired("nft", 20)), put(fault=None), s); case("nft gives half an answer" + t, put(raw='{"nftables": [{"set": {'), put(raw=None), s); case("nft gives another answer" + t, put(raw='[]'), put(raw=None), s)
        w = case("no room on the disk for our file" + t, put(full="held.json.new"), put(full=None), s); a = os.path.exists(w.d + "/held.json") and json.load(open(w.d + "/held.json")); ok("  ... and as soon as there is room, the file knows all blocks", a and {X, Y, Z} <= set(a), a)
        case("no room on the disk for our log" + t, put(full="/out"), put(full=None), s, one=False)
    case("somebody removed the folder for releases", lambda w: os.path.isdir(w.d + "/release") and os.rename(w.d + "/release", w.d + "/gone"), one=False)
    def stray(w): os.makedirs(w.d + "/release/a-folder", exist_ok=True); open(w.d + "/release/admin", "w").close(); open(w.d + "/release/192.0.2.99", "w").close()
    case("odd files in the folder for releases", stray)
    def back(w): w.now -= 7200
    case("somebody sets the clock back by two hours", back, one=False)
    for name, text, x in (("half a file", '{"198.51.100.7": [9', False), ("a list", "[1, 2]", False), ("a number", "7", False), ("wrong values", json.dumps({X: [time.time() + 3000, 1, time.time() - 100], "192.0.2.5": "x", "192.0.2.6": [1], "192.0.2.7": [None] * 3, "192.0.2.8": {"a": 1}}), True), ("names", json.dumps({X: [time.time() + 3000, 1, time.time() - 100], "admin": [9e9, 1, 1], "": [9e9, 1, 1], "192.0.2.0/24": [9e9, 1, 1]}), True), ("endless", '{"192.0.2.5": [Infinity, 1, 1], "192.0.2.6": [NaN, 1, 1], "192.0.2.7": [1e400, 1, 1]}', False), ("a very deep file", "[" * 200000, False), ("a block with the number 10,000,000", json.dumps({X: [time.time() + 3000, 1, time.time() - 100], Y: [time.time() - 9, 10 ** 7, time.time() - 99]}), True)): case("held.json: " + name, lambda w: None, start=True, held=text, one=False, x=x)

RULES = """table inet f2b-table {
  set addr-set-net { type ipv4_addr; flags interval; elements = { 192.0.2.0/25, 192.0.2.200-192.0.2.210, 198.51.100.20 }; }
  set addr-set-timed { type ipv4_addr; flags interval, timeout; elements = { 203.0.114.0/24 timeout 1h, 198.51.100.21 timeout 1h }; }
  set addr6-set-net { type ipv6_addr; flags interval; elements = { 2001:db9:1::/48, 2001:db9::20 }; }
  set addr-set-pair { type ipv4_addr . inet_service; flags timeout; elements = { 192.0.2.1 . 22 timeout 1h }; }
  set addr-set-port { type inet_service; elements = { 22, 80 }; }
  set addr-set-name { type ifname; elements = { "eth0" }; }
  chain c { type filter hook input priority -1; policy accept; ip saddr @addr-set-net drop; ip saddr @addr-set-timed drop; ip6 saddr @addr6-set-net drop; ip saddr . tcp dport @addr-set-pair drop; tcp dport @addr-set-port drop; iifname @addr-set-name drop; }
}
"""
def inside():
    """Runs as root of an own user, network and mount namespace. The folder is a disk with 64 KB."""
    d = tempfile.mkdtemp(dir=TMP.name); keep = None; sh = lambda *a, **k: subprocess.run(a, capture_output=True, text=True, **k); r = sh("mount", "-t", "tmpfs", "-o", "size=64k", "none", d); r.returncode and sys.exit("NOT TESTED: " + r.stderr)
    held = lambda *a: (o := sh("nft", "list", "table", "inet", "ai_block_keeper").stdout) and all(re.search(re.escape(x) + r"[ ,]", o) for x in a); out = lambda: open(d + "/out").read() if os.path.exists(d + "/out") else ""; line = lambda t: open(d + "/f.log", "a").write(time.strftime("%Y-%m-%d %H:%M:%S,0 fail2ban.actions        [1]: NOTICE  ") + t + "\n")
    def wait(f, s=25):
        e = time.time() + s
        while time.time() < e and keep.poll() is None and not f(): time.sleep(.2)
        return keep.poll() is None and bool(f())
    start = lambda: subprocess.Popen([sys.executable, FILE, "run", "--log", d + "/f.log", "--out", d + "/out", "--state", d, "--never", "", "--open-ports", ""], stderr=subprocess.PIPE, text=True); why = lambda: keep.poll() is not None and "STOPS: " + keep.stderr.read()[-200:] or out()
    try:
        r = sh("nft", "-f", "-", input=RULES); r.returncode and sys.exit("NOT TESTED: " + r.stderr); json.dump({X: [time.time() + 3000, 1, time.time() - 100]}, open(d + "/held.json", "w")); line("[users] Ban admin"); keep = start()
        four = (X, "198.51.100.20", "198.51.100.21", "2001:db9::20"); ok("real sets with networks, ranges, pairs, ports and names: the single addresses are held", wait(lambda: held(*four)), why()); n = sh("nft", "list", "table", "inet", "ai_block_keeper").stdout; ok("  ... and nothing else", n and not re.search(r"192\.0\.2\.|203\.0\.114\.|2001:db9:1:", n), n)
        for t in ("[users] Ban deadbeef", "[users] Unban admin", "[x] Ban fe80::1%eth0", "[x] Ban 192.0.2.0/25"): line(t)
        sh("nft", "add element inet f2b-table addr-set-net { 198.51.100.22 }"); line("[net] Ban 198.51.100.22"); ok("a real block after four such lines is held", wait(lambda: held(*four, "198.51.100.22")), why())
        with open(d + "/filler", "wb", buffering=0) as f:
            try:
                while True: f.write(b"x" * 4096)
            except OSError: pass
        size = len(out()); sh("nft", "add element inet f2b-table addr-set-net { 198.51.100.23 }"); ok("the disk is full: a new block is held all the same, found in the kernel", wait(lambda: held(*four, "198.51.100.23")), why()); time.sleep(3)
        ok("  ... and it goes on", keep.poll() is None, why()); os.truncate(d + "/filler", 0); ok("the disk has room again: the file knows the new block", wait(lambda: "198.51.100.23" in open(d + "/held.json").read()), why())
        c = collections.Counter(re.sub(r"\S*\d\S*", "", l.split(" failed ")[1]) for l in out().splitlines() if " failed " in l); ok('"failed" at most once for each reason', keep.poll() is None and max(c.values(), default=0) <= 1, c); keep.terminate(); keep.wait(); keep = start(); ok("a restart reads the same lines again: all six are held", wait(lambda: held(*four, "198.51.100.22", "198.51.100.23") and out().count(" started ") == 2), why())
    finally: keep and keep.poll() is None and keep.terminate(); sh("umount", d)

if A.inside: inside(); sys.exit(bool(bad))
lines(); sets(); faults()
if A.offline: print("RESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))
print("4. Real nftables and a real disk without room, in an own namespace", flush=True)
if subprocess.run(["unshare", "-rnm", "true"]).returncode: print("NOT TESTED: this system does not allow such namespaces for ordinary users\nRESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))
r = subprocess.run(["unshare", "-rnm", sys.executable, "-B", os.path.abspath(__file__), "--inside", "--kit", A.kit]); print("RESULT", "FAIL" if bad or r.returncode else "PASS"); sys.exit(bool(bad or r.returncode))
