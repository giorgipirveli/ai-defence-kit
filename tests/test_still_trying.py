#!/usr/bin/env python3
"""A blocked address that goes on all the same: does the block keeper say so, once and not a thousand times?
  python3 tests/test_still_trying.py --offline   with a stand-in for the clock and the kernel. 2 seconds
  python3 tests/test_still_trying.py             also real nftables and real packets, in an own user and network namespace: no docker, no root, nothing on this computer changes. About 90 seconds
--kit FOLDER   test the block keeper of another version"""
import argparse, importlib.util, json, os, re, subprocess, sys, tempfile, time
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--offline", action="store_true"); P.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
P.add_argument("--kit", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); A = P.parse_args(); FILE = os.path.abspath(A.kit) + "/protect/block-keeper/ai-block-keeper.py"; bad = 0
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else str(info)[:420], flush=True)
def module(): spec = importlib.util.spec_from_file_location("keeper", FILE); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
TMP = tempfile.TemporaryDirectory(prefix="aisoc-trying-", dir=os.environ.get("AISOC_TMP")); X, Y = "198.51.100.7", "2001:db9::7"; old_table = 'table inet ai_block_keeper {\n  set v4 { type ipv4_addr; flags timeout; }\n  set v6 { type ipv6_addr; flags timeout; }\n  chain first { type filter hook prerouting priority -350; policy accept; iif lo accept; ip saddr @v4 counter drop; ip6 saddr @v6 counter drop; }\n}\n'
args = lambda d, **k: argparse.Namespace(**{**dict(log=d + "/f.log", out=d + "/out", state=d, bantime=600, longest=3600, never="", open_ports="", jail_time="ai-agents-again=14400", still_trying=3000), **k})

def offline():
    print("1. With a stand-in for the clock and the kernel"); M = module()
    class World:
        """n: the numbers of packets in the kernel. refuse: this kernel knows no counter for each address."""
        def __init__(w, held={X: 14400}, n=None, refuse=False, table=True, **k):
            w.d = tempfile.mkdtemp(dir=TMP.name); w.now = w.t0 = 1.8e9; w.n = {a: 0 for a in held} if n is None else n; w.sent, w.refuse, w.table, w.k = [], refuse, table, None; open(w.d + "/f.log", "w").close(); json.dump({a: [w.now + s, 1, w.now] for a, s in held.items()}, open(w.d + "/held.json", "w"))
            M.time = type("clock", (), {**{x: staticmethod(getattr(time, x)) for x in ("strftime", "gmtime", "mktime", "strptime")}, "sleep": staticmethod(lambda s: None), "time": staticmethod(lambda: w.now)})
            M.nft = w.nft; M.loaded = lambda ports: {a: (None if w.refuse else c, 60) for a, c in w.n.items()} if w.table else None; M.counts = lambda: not w.refuse; M.kernel = lambda: set(); w.a = args(w.d, **k); w.start()
        def nft(w, text):
            w.sent.append(text); no = w.refuse and "timeout; counter;" in text; w.table = w.table or not no; return argparse.Namespace(returncode=int(no), stderr="Error: syntax error, unexpected counter" * no)
        def start(w): w.k = M.Keeper(w.a)
        def run(w, seconds, rate, step=5):
            """rate: packets of each address in a minute"""
            for _ in range(int(seconds / step)):
                w.now += step; w.n = {a: c + rate.get(a, 0) * step / 60 if isinstance(rate, dict) else c + rate * step / 60 for a, c in w.n.items()}; w.k.fix()
            return w
        def lines(w): return [l.strip() for l in open(w.d + "/out") if " still-trying " in l]
    num = lambda l: tuple(map(int, re.search(r"packets=(\d+)\.?\d* minutes=(\d+)", l).groups()))
    w = World().run(3600 * 3, 5000); l = w.lines(); ok("a program with 5,000 packets a minute, 3 hours long: 3 lines, not more", len(l) == 3 and re.search(rf"Z ai-block-keeper still-trying address={X} packets=\d+", l[0]), l)
    ok("  ... the first after half a minute, the next ones with all packets since the line before", len(l) == 3 and 3000 <= num(l[0])[0] <= 4000 and num(l[0])[1] == 1 and 295000 <= num(l[1])[0] <= 310000 and num(l[1])[1] in (60, 61), l)
    ok("a browser that was blocked by mistake (155 packets a minute, see part 2), 4 hours long: no line", not (l := World().run(14000, 155).lines()), l)
    ok("just below the limit, 299 packets a minute: no line", not (l := World().run(14000, 299).lines()), l); ok("just above it, 310 packets a minute: a line within 10 minutes", len(World().run(600, 310).lines()) == 1)
    many = {f"10.{i >> 8}.{i & 255}.9": 14400 for i in range(5000)}; w = World(many).run(3600, 9000, 20); l = w.lines(); ok("faked packets of 5,000 held addresses: 21 lines in the first hour, the last one says that there are more", len(l) == 21 and "more than 20 held addresses" in l[-1] and "address=" not in l[-1], (len(l), l[-1:]))
    ok("  ... and the memory does not grow: only held addresses, and 21 times", len(w.k.tries) == 5000 and len(w.k.told) == 21, (len(w.k.tries), len(w.k.told))); w.n["192.0.2.1"] = 9e9; w.run(40, 9000, 20); ok("an address that is in the table, but not in our file: nothing is kept about it", "192.0.2.1" not in w.k.tries)
    w = World().run(300, 450); w.n[X] = 0; w.run(300, 450); l = w.lines(); ok("a longer block starts the counter of the kernel again: the sum goes on", len(l) == 1 and 3000 <= num(l[0])[0] <= 3100, l)
    w = World({X: 600}).run(500, 5000); w.now += 200; w.k.fix(); gone = X not in w.k.tries; w.k.held[X] = [w.now + 1200, 2, w.now]; w.n[X] = 0; w.run(1000, 5000); ok("the block ends and the next one begins within the hour: still only one line", gone and len(w.lines()) == 1, w.lines())
    w = World(n={X: 150000}); w.run(600, 10); ok("start of the program while the kernel has old numbers: they do not count again", not w.lines(), w.lines())
    ok("--still-trying 0: no line", not World(still_trying=0).run(3600, 5000).lines())
    w = World(refuse=True).run(3600, 5000); o = open(w.d + "/out").read(); ok("a kernel without such counters: no line, no error, and the first line in the log says so", not w.lines() and " failed " not in o and "started holding 1 address(es). No line still-trying" in o, o)
    w = World(refuse=True, table=False); last = w.sent[-1]; ok("  ... and without a table: it is built without the counters, and the address is held", w.table and "counter;" not in last.split("chain")[0] and f"{{ {X} timeout 14400s }}" in last and " failed " not in open(w.d + "/out").read(), w.sent)

SEND = "import socket,sys,time\na,n,s=sys.argv[1],int(sys.argv[2]),float(sys.argv[3]); u=socket.socket(socket.AF_INET6 if ':' in a else socket.AF_INET,socket.SOCK_DGRAM); u.bind((sys.argv[4],0)); e=time.time()+s; i=0\nwhile time.time()<e and i<n:\n i+=1\n try: u.sendto(b'x',(a,443))\n except OSError: pass"
# As a browser: 6 connections at the same time, each one again as soon as the system gives up, or after 21 seconds as on Windows
BROWSER = "import socket,sys,threading,time\ne=time.time()+float(sys.argv[2])\ndef go():\n while time.time()<e:\n  s=socket.socket(); s.settimeout(21); s.bind((sys.argv[3],0))\n  try: s.connect((sys.argv[1],443))\n  except OSError: pass\n  s.close()\n[threading.Thread(target=go,daemon=True).start() for _ in range(6)]; time.sleep(float(sys.argv[2]))"
def inside():
    """Runs as root of an own user namespace. This side is the server, the other side the visitors."""
    M, d = module(), tempfile.mkdtemp(dir=TMP.name); run = lambda *a, **k: subprocess.run(a, capture_output=True, text=True, **k); peer = subprocess.Popen(["unshare", "-n", "sleep", "300"]); time.sleep(.5); there = ("nsenter", "-t", str(peer.pid), "-n"); keep = None; B = "198.51.100.8"
    def need(*a): r = run(*a); r.returncode and sys.exit(f"NOT TESTED: {' '.join(a)}: {r.stderr.strip()}")
    try:
        need("ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1", "netns", str(peer.pid)); need("ip", "addr", "add", "198.51.100.1/24", "dev", "v0"); need("ip", "addr", "add", "2001:db9::1/64", "dev", "v0", "nodad"); need("ip", "link", "set", "v0", "up")
        for a in (X + "/24", B + "/24"): need(*there, "ip", "addr", "add", a, "dev", "v1")
        need(*there, "ip", "addr", "add", Y + "/64", "dev", "v1", "nodad"); need(*there, "ip", "link", "set", "v1", "up"); time.sleep(1); need(*there, "ping", "-c1", "-W2", "198.51.100.1")
        need(*there, "ip", "neigh", "replace", "2001:db9::1", "lladdr", open("/sys/class/net/v0/address").read().strip() if os.path.exists("/sys/class/net/v0/address") else re.search(r"link/ether (\S+)", run("ip", "link", "show", "v0").stdout)[1], "dev", "v1", "nud", "permanent")  # a held neighbour cannot ask for our hardware address. Behind a router nobody needs to
        send = lambda n, s, a=X, to="198.51.100.1": subprocess.Popen([*there, sys.executable, "-I", "-c", SEND, to, str(n), str(s), a])
        M.nft(old_table + "".join(f"add element inet ai_block_keeper {v} {{ {a} timeout 3600s }}\n" for v, a in (("v4", X), ("v4", B), ("v6", Y)))); M.nft("table inet probe { chain p { type filter hook prerouting priority -300; udp dport 443 counter; }; }")
        json.dump({a: [time.time() + 3600, 1, time.time()] for a in (X, B, Y)}, open(d + "/held.json", "w")); open(d + "/f.log", "w").close(); through = lambda: int(re.search(r"udp dport 443 counter packets (\d+)", run("nft", "list", "table", "inet", "probe").stdout)[1]); out = lambda: open(d + "/out").read() if os.path.exists(d + "/out") else ""
        # the table of the old version is in the kernel, and the held computer sends as fast as it can: does a packet come through while the new version changes the table?
        f = send(10 ** 9, 20); time.sleep(1); n = through(); keep = subprocess.Popen([sys.executable, FILE, "run", "--log", d + "/f.log", "--out", d + "/out", "--state", d, "--never", "", "--open-ports", ""]); time.sleep(5); now = M.loaded(""); dropped = (now or {}).get(X, (0, 0))[0]
        ok(f"start of the new version on the table of the old one, under a flood: {dropped} packets dropped and counted, {through() - n} got through", dropped and dropped > 10000 and through() == n, now); t = [l for l in out().splitlines() if " still-trying " in l]
        ok("  ... the line comes within 5 seconds, once", len(t) == 1 and re.search(rf"^\S+Z ai-block-keeper still-trying address={re.escape(X)} packets=\d+ minutes=1$", t[0]), out()); ok("  ... no other word: no failed, no repaired", re.findall(r"keeper (\S+)", out()) == ["started", "still-trying"] or re.findall(r"keeper (\S+)", out()) == ["still-trying", "started"], out())
        for i in range(100): M.Keeper.renew(argparse.Namespace(held={X: [time.time() + 3600 + i, 1, 0]}), X)
        ok("100 new ends for the block at the same time: nothing gets through, and the counter goes on", through() == n and M.loaded("")[X][0] is not None, (through() - n, M.loaded(""))); f.wait()
        send(2000, 5, Y, "2001:db9::1").wait(); time.sleep(1); c = M.loaded("")[Y][0]; ok(f"IPv6, below the limit: {c} packets counted, no line", 1900 <= c <= 2100 and f"address={Y}" not in out(), out()); send(2000, 5, Y, "2001:db9::1").wait(); time.sleep(1.5); ok("  ... above the limit: a line", f"still-trying address={Y} packets=" in out(), out())
        c0 = M.loaded("")[B][0]; subprocess.run([*there, sys.executable, "-I", "-c", BROWSER, "198.51.100.1", "63", B]); c = M.loaded("")[B][0] - c0; ok(f"6 connections at the same time, all the time, as an open page of a browser: {c} packets in 63 seconds, so {c * 600 // 63} in 10 minutes. The limit is 3000", 30 < c and c * 600 / 63 < 2000 and f"address={B}" not in out(), (c, out()))
    finally: [p.terminate() for p in (peer, keep) if p]

if A.inside: inside(); sys.exit(bool(bad))
offline()
if A.offline: print("RESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))
print("\n2. Real nftables and real packets, in an own namespace", flush=True)
if subprocess.run(["unshare", "-rn", "true"]).returncode: print("NOT TESTED: this system does not allow network namespaces for ordinary users\nRESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))
r = subprocess.run(["unshare", "-rn", sys.executable, "-B", os.path.abspath(__file__), "--inside", "--kit", A.kit])
print("RESULT", "FAIL" if bad or r.returncode else "PASS"); sys.exit(bool(bad or r.returncode))
