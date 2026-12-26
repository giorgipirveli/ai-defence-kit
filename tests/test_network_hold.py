#!/usr/bin/env python3
"""Option --networks of the block keeper: one attacker with many addresses of one network. Is the network held, does a neighbour network stay free, and is everything as before without the option?
  python3 tests/test_network_hold.py          the counting, with a stand-in for nftables and the clock. One second
  python3 tests/test_network_hold.py --live   real nginx, fail2ban and nftables in a container of its own, and a second one with 8 addresses of one network and a neighbour. Closed networks, only harmless requests. About 100 seconds
The live part needs Docker and an image with nginx, fail2ban, nftables, iproute2, curl and Python (AISOC_IMAGE, default aisoc-target:1)."""
import argparse, importlib.util, json, os, re, signal, subprocess, sys, tempfile, time
K = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; bad = 0; TMP = tempfile.TemporaryDirectory(prefix="aisoc-nethold-", dir=os.environ.get("AISOC_TMP"))
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else ascii(info)[:700], flush=True)
class World:
    """A block keeper with a stand-in for the kernel and the clock"""
    def __init__(w, folder=None, now=None, log="", own=(), **o):
        w.d = folder or tempfile.mkdtemp(dir=TMP.name); w.now = now or float(int(time.time())); w.nets, w.calls, w.broken = None, [], False
        spec = importlib.util.spec_from_file_location("keeper", K + "protect/block-keeper/ai-block-keeper.py"); w.M = M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
        M.time = argparse.Namespace(**{x: getattr(time, x) for x in ("strftime", "gmtime", "mktime", "strptime", "localtime")}, time=lambda: w.now, sleep=lambda s: None); M.nft = w.nft; M.own_addresses = lambda: list(own); M.kernel = lambda: set(); M.counts = lambda: True; M.loaded = lambda p: {}
        M.ask = lambda *a: w.table() if a[-1] == M.NT else None; open(w.d + "/f.log", "a").write(log)
        w.k = M.Keeper(argparse.Namespace(**{**dict(log=w.d + "/f.log", out=w.d + "/out", state=w.d, bantime=600, longest=3600, never="203.0.113.0/24", open_ports="22", jail_time="", still_trying=0), **o})); w.step()
    def nft(w, text):
        w.calls.append(text)
        if w.broken: return argparse.Namespace(returncode=1, stderr="Error: no")
        if "delete table inet ai_network_keeper" in text: w.nets = None
        if "hook prerouting priority -190" in text: w.nets = set()
        for do, n in re.findall(r"(add|delete) element inet ai_network_keeper n[46] \{ (\S+)", text):
            if w.nets is None: return argparse.Namespace(returncode=1, stderr="No such file")
            (w.nets.add if do == "add" else w.nets.discard)(n)
        return argparse.Namespace(returncode=0, stderr="")
    def table(w):
        if w.nets is None: return None
        r = lambda *x: {"rule": {"expr": [{y: None} if y == "drop" else {"match": {"left": y}} for y in x]}}; return [{"chain": {"hook": "prerouting"}}, r("dport"), r("drop"), r("drop")] + [{"set": {"name": n, "elem": [{"elem": {"val": a}} for a in sorted(w.nets) if (":" in a) == (n == "n6")]}} for n in ("n4", "n6")]
    def step(w):
        for f in (w.k.begin, w.k.read, w.k.released, *[w.k.nets.fix] * w.k.nets.on): w.k.safe(f)
    def stamp(w, ago=0): return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(w.now - ago))
    def ban(w, *addresses, jail="network-mark", word="Ban", wait=1):
        for a in addresses: w.now += wait; open(w.d + "/f.log", "a").write(f"{w.stamp()},123 fail2ban.actions        [77]: NOTICE  [{jail}] {word} {a}\n"); w.step()
    def words(w, word): return [l for l in open(w.d + "/out").read().splitlines() if f" ai-block-keeper {word} " in l]
A = lambda *n, net="198.51.100.": [f"{net}{x}" for x in n]; HOLD = dict(networks="hold", network_never="10.0.0.0/8")
def unit():
    w = World(); w.ban(*A(1, 2, 3, 4, 5)); ok("without the option: no table, no file and no line for networks", w.nets is None and not os.path.exists(w.d + "/networks.json") and not any("ai_network_keeper" in c for c in w.calls) and not w.words("network-held"), w.calls)
    w = World(**HOLD); w.ban(*A(1, 2, 3)); ok("three addresses of one network: not held", w.nets == set(), w.nets); w.ban(*A(3, 2, 1)); ok("the same three again: still three", w.nets == set()); w.ban(*A(4)); l = w.words("network-held")
    ok("the fourth address: the network is held, one line", w.nets == {"198.51.100.0"} and len(l) == 1 and "network=198.51.100.0/24 addresses=4 seconds=3600 block_number=1" in l[0], (w.nets, l)); w.ban(*A(5, 6, 7, 8, 9)); ok("more signs while it is held: no second line, not longer", len(w.words("network-held")) == 1)
    w.now += 3700; w.ban(*A(11, 12, 13)); ok("it ended, three new addresses: not held", len(w.words("network-held")) == 1 and not w.k.nets.live()); w.nets = set(); w.ban(*A(14)); ok("the fourth one: held again, block number 2, not longer than before", "seconds=3600 block_number=2" in (w.words("network-held") + [""])[1], w.words("network-held"))
    w = World(**HOLD); w.ban(*A(1), "198.51.101.1", "198.51.102.1", "198.51.103.1", "192.0.2.1"); ok("five networks with one address each: nothing is held", w.nets == set())
    w = World(**HOLD); w.ban(*A(1, 2, 3, 4), wait=601); ok("one address every 10 minutes: too slow for 30 minutes", w.nets == set())
    w = World(**HOLD); w.ban(*[f"2001:db9:1:2:{x}::1" for x in range(1, 4)], "2001:db9:1:3::1"); ok("IPv6: three addresses in one /64 and one in the next one: not held", w.nets == set()); w.ban("2001:db9:1:2::ffff"); ok("IPv6: the fourth one of the same /64: held", w.nets == {"2001:db9:1:2::"}, w.nets)
    w = World(**HOLD); w.ban(*A(1, 2, 3, 4), word="Restore Ban"); ok("fail2ban restarts and sets its old list again: no new signs", w.nets == set())
    w = World(**HOLD); w.ban(*A(1, 2, 3, 4), jail="ai-agents-near"); ok("a filter in watch mode, whose blocks never reach the kernel: does not count", w.nets == set()); [w.k.hold(a, "sshd", w.now) for a in A(1, 2, 3)]; ok("three real blocks of other filters", w.nets == set()); w.ban(*A(9)); ok("  ... and one mark: held", w.nets == {"198.51.100.0"}, w.nets)
    w = World(**{**HOLD, "networks": "watch"}); w.ban(*A(1, 2, 3, 4)); ok("watch mode: a line, and no table", w.nets is None and len(w.words("network-watch")) == 1 and "it would be held now" in w.words("network-watch")[0] and not w.words("network-held")); w.ban(*A(5, 6, 7, 8, 9)); ok("  ... one line for the time that it would be held", len(w.words("network-watch")) == 1, w.words("network-watch")); w.now += 3700; w.ban(*A(5, 6, 7, 8)); ok("  ... then the next one", len(w.words("network-watch")) == 2)
    for name, o, own, net in (("a network of --never", dict(never="198.51.100.77/32"), (), "198.51.100."), ("a network of --network-never", dict(network_never="198.51.0.0/16"), (), "198.51.100."), ("the network of this server", {}, ("198.51.100.200",), "198.51.100."), ("a network with an IPv6 address of this server", {}, ("2001:db9:7:7::1",), "2001:db9:7:7::"), ("addresses that were translated from IPv4 (NAT64)", {}, (), "64:ff9b::"), ("the local network of IPv6", {}, (), "fe80::")):
        w = World(own=own, **{**HOLD, **o}); w.ban(*A(1, 2, 3, 4, 5, net=net)); ok(f"never held: {name}", w.nets == set() and len(w.words("not-held")) == 1, (w.nets, w.words("not-held")))
    w = World(**{**HOLD, "network_max": 2}); [w.ban(*A(1, 2, 3, 4, net=f"198.51.{n}.")) for n in (1, 2, 3, 4)]; ok("limit of two networks: the third and fourth are not held, one line failed", len(w.nets) == 2 and len(w.words("failed")) == 1, (w.nets, w.words("failed"))); w.now += 3500; w.ban(*A(5, 6, 7, 8, net="198.51.3.")); w.now += 400; w.ban(*A(9, net="198.51.3.")); ok("  ... as soon as there is room again, it is held", "198.51.3.0/24" in w.k.nets.live(), w.k.nets.live())
    w = World(**HOLD); w.ban(*A(1, 2, 3, 4)); r = World(w.d, w.now + 60, **HOLD); ok("a restart: held for the rest of the time, no second line", r.nets == {"198.51.100.0"} and len(r.words("network-held")) == 1 and 3500 < r.k.nets.held["198.51.100.0/24"][0] - r.now < 3560 and "Networks: hold, holding 1" in r.words("started")[-1], (r.nets, r.k.nets.held, r.words("started")))
    os.makedirs(w.d + "/release", exist_ok=True); open(w.d + "/release/net-198.51.100.0", "w").close(); r.now += 5; r.step(); ok("release: free, and it is in the log", r.nets == set() and "network=198.51.100.0/24" in (r.words("released") + [""])[0], r.words("released")); r = World(w.d, r.now + 5, **HOLD); ok("  ... a restart after it reads the old signs again: still free", r.nets == set() and not r.k.nets.live(), r.k.nets.held); r.ban(*A(21, 22, 23, 24)); ok("  ... four new signs: held again", r.nets == {"198.51.100.0"})
    r = World(w.d, r.now + 5, networks="watch"); ok("restart with watch: the table is gone, nobody is held", r.nets is None and not r.k.nets.live() and any("because --networks is watch" in l for l in r.words("released")), r.words("released")); r.ban(*A(31, 32, 33, 34)); ok("  ... four new signs a moment later: a line of watch mode", len(r.words("network-watch")) == 1, r.words("network-watch")); r = World(w.d, r.now + 5); ok("restart without the option: the file is gone too", not os.path.exists(w.d + "/networks.json"))
    w = World(**HOLD); w.ban(*A(1, 2, 3)); r = World(w.d, w.now + 60, **HOLD); r.ban(*A(4)); ok("three signs, a restart, the fourth sign: held", r.nets == {"198.51.100.0"}, r.nets); r = World(w.d, w.now + 9000, **HOLD); ok("a restart after the end: nothing is held", r.nets == set(), r.nets)
    w = World(**HOLD); w.ban(*A(1, 2, 3, 4)); w.nets = None; w.now += 1; w.step(); ok("the table was deleted: it is back, with a line", w.nets == {"198.51.100.0"} and len(w.words("repaired")) == 1); w.nets = set(); w.now += 61; w.step(); ok("the network was taken out of the table: it is back, with a line", w.nets == {"198.51.100.0"} and len(w.words("repaired")) == 2, w.words("repaired"))
    w.broken = True; w.ban(*A(1, 2, 3, 4, net="192.0.2.")); w.broken = False; w.now += 1; w.step(); ok("nftables refuses once: the network is held a moment later", w.nets == {"198.51.100.0", "192.0.2.0"}, w.nets)
    d = tempfile.mkdtemp(dir=TMP.name) + "/new"; w = World(**{**HOLD, "state": d}); ok("the folder of the program is not there yet: it is made, no line failed", os.path.exists(d + "/networks.json") and not w.words("failed"), w.words("failed"))
    for text in ("[1, 2]", '{"198.51.100.0/24": [1', '{"198.51.100.0/24": "x", "198.51.100.0/16": [9e9, 1, 1], "admin": [9e9, 1, 1], "192.0.2.1": [9e9, 1, 1]}'):
        d = tempfile.mkdtemp(dir=TMP.name); open(d + "/networks.json", "w").write(text); w = World(d, **HOLD); w.ban(*A(1, 2, 3, 4)); ok(f"a damaged file {text[:24]}...: the program goes on", w.nets == {"198.51.100.0"}, w.nets)
    w = World(**HOLD); t = time.time(); [w.k.nets.mark(f"2001:db9:{x >> 12:x}:{x & 4095:x}::1", w.now) for x in range(60000)]; ok(f"60,000 networks with one sign each: the memory keeps at most 20,000 ({time.time() - t:.1f} s)", len(w.k.nets.marks) <= 20000)
    # what an independent review found
    w = World(**HOLD); w.M.real = lambda jail: (set(A(1, 2, 3, 4)), True); w.ban(*A(1, 2, 3, 4), jail="sshd", word="Restore Ban"); w.k.safe(w.k.waiting); ok("fail2ban restarts with four old blocks in one network: the addresses are held, the network is not", w.nets == set() and len(w.k.live()) == 4, (w.nets, w.k.held))
    w = World(**HOLD); w.k.right = {"entries": {"198.51.100.77"}, "filters": set()}; w.ban(*A(1, 2, 3, 4)); ok("an approved exception in this network: never held as a whole, and one line says why", w.nets == set() and "approved exception" in (w.words("not-held") + [""])[0], w.words("not-held"))
    w = World(**{**HOLD, "network_max": 2}); [w.ban(*[f"2001:db9:1:{n}::{x}" for x in range(1, 5)]) for n in (1, 2, 3)]; w.ban(*A(1, 2, 3, 4)); ok("the limit counts IPv4 and IPv6 each: the owner of many IPv6 networks cannot use up all places", w.nets == {"2001:db9:1:1::", "2001:db9:1:2::", "198.51.100.0"}, w.nets)
    w = World(); w.ban(*A(7), jail="ai-watch"); w.now += 4; w.k.safe(w.k.waiting); w.now += 90; w.k.hold(*A(7), "sshd", w.now); w.now += 500; w.ban(*A(7), jail="ai-watch", word="Unban"); ok("a filter in watch mode ends its time: no alert that somebody lifts blocks", not w.words("lifted-early"), w.words("lifted-early")); w.k.last[A(7)[0]] = "sshd"; w.ban(*A(7), jail="sshd", word="Unban"); w.k.hold(*A(8), "sshd", w.now); w.now += 5; w.ban(*A(8), jail="sshd", word="Unban"); ok("  ... a real block that ends too early: a line", len(w.words("lifted-early")) == 1, w.words("lifted-early"))
    w = World(**HOLD); w.k.hold(*A(7), "sshd", w.now); w.ban(*A(1, 2, 3, 4)); w.now -= 3600 * 24 * 365; w.k.fix(); w.k.nets.fix(); left = [v[0] - w.now for v in (w.k.held[A(7)[0]], w.k.nets.held["198.51.100.0/24"])]; ok("somebody sets the clock back by a year: nobody is held for longer than before", 0 < left[0] <= 601 and 0 < left[1] <= 3601, left)
    old = [f"10.{i >> 8}.{i & 255}.9" for i in range(3000)]; w = World(); w.M.kernel = lambda: {("sshd", a) for a in old}; w.M.began = lambda jail: {a: w.now - 7200 for a in old}; w.calls.clear(); w.now += 60; w.k = w.M.Keeper(w.k.a); w.step(); w.k.safe(w.k.watch); w.now += 2; w.k.safe(w.k.watch); n = sum("add element" in c for c in w.calls)
    ok(f"3,000 blocks from before the start, of a filter with a longer time than we know: all held for some minutes, with few calls ({n}) and no line failed", len(w.k.live()) == 3000 and min(v[0] - w.now for v in w.k.held.values()) > 60 and n <= 5 and not w.words("failed"), (len(w.k.live()), n, w.words("failed")[:2]))
    run = lambda *a: subprocess.run([sys.executable, "-B", K + "protect/block-keeper/ai-block-keeper.py", *a], capture_output=True, text=True); r = run("release", "198.51.100.0/16", "--state", TMP.name); ok("release of a /16: refused", r.returncode and "/24 (IPv4)" in r.stderr, r.stderr); r = run("run", "--networks", "hold", "--network-addresses", "1"); ok("--network-addresses 1: refused", r.returncode == 2, r.stderr)
print("1. The counting, with a stand-in for nftables and the clock"); unit()
if "--live" not in sys.argv: print("RESULT", "FAIL" if bad else "PASS (offline part)"); sys.exit(bool(bad))

# ---- 2. real nginx, fail2ban and nftables
print("2. Real nginx, fail2ban and nftables: an attacker with 8 addresses, and a neighbour network", flush=True)
P, IMG = f"aixtest-net-{os.getpid()}", os.environ.get("AISOC_IMAGE", "aisoc-target:1"); S, C, D = P + "-s", P + "-c", TMP.name + "/live"; V6 = "fd5a:1c2e:9b40:"; ATT, NEXT, SRV = "10.232.20.", "10.232.30.20", "10.232.10.10"; A6 = lambda *n: [f"{V6}20::{x}" for x in n]; NEXT6 = V6 + "30::20"
def sh(*a, must=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=60)
    if must and r.returncode: raise RuntimeError(f"FAILED {' '.join(a[:6])}: {r.stderr[-500:]}")
    return r.stdout.strip()
srv = lambda c, must=False: sh("docker", "exec", S, "sh", "-c", c, must=must); KEEP = "python3 -B /p/block-keeper/ai-block-keeper.py"
def ask(src, path="/", port="", ua="curl/8.18.0"):
    """The status of one request from this address, or 000: no answer"""
    to = f"[{V6}10::10]" if ":" in src else SRV; return sh("docker", "exec", C, "curl", "-sk", "-m", "2", "-A", ua, "-o", "/dev/null", "-w", "%{http_code}", "--interface", src, f"http{'' if port else 's'}://{to}{port}{path}", must=False)
def wait(f, s=15):
    e = time.time() + s
    while time.time() < e:
        if f(): return True
        time.sleep(.3)
    return bool(f())
words = lambda w: [l for l in srv("cat /var/log/ai-block-keeper.log").splitlines() if f" ai-block-keeper {w} " in l]
def keeper(*o): srv("pkill -f 'ai-block-keeper.py run'; sleep .5"); n = len(words("started")); sh("docker", "exec", "-d", S, "sh", "-c", f"{KEEP} run --never '' --network-never '' --network-time 60 {' '.join(o)}"); return wait(lambda: len(words("started")) > n)
def live():
    os.makedirs(D); subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab.test", "-keyout", D + "/k.pem", "-out", D + "/c.pem"], check=True, capture_output=True); os.chmod(D + "/k.pem", 0o644)  # throwaway test certificate
    open(D + "/nginx.conf", "w").write('events{} http{ include /p/nginx-ai-agents.conf; server{ listen 443 ssl; listen [::]:443 ssl; ssl_certificate /t/c.pem; ssl_certificate_key /t/k.pem; access_log /var/log/nginx/ai.json.log ai_json; location / { return 200 "ok"; } location /closed { return 403; } } }')
    open(D + "/other.conf", "w").write("[other]\nenabled = true\nfilter = other\nbackend = polling\nlogpath = /var/log/other.log\nmaxretry = 1\nbantime = 10m\nbanaction = nftables[type=allports]\n"); open(D + "/filter.conf", "w").write("[Definition]\nfailregex = ^bad <HOST>$\ndatepattern = {NONE}\n")
    sh("docker", "network", "create", "--internal", "--ipv6", "--subnet", "10.232.0.0/16", "--subnet", V6 + ":/48", P); run = lambda name, ip, ip6, *a: sh("docker", "run", "-d", "--name", name, "--network", P, "--ip", ip, "--ip6", ip6, "--cap-add", "NET_ADMIN", "--memory", "256m", "-v", f"{D}:/t:ro", "-v", f"{K}protect:/p:ro", IMG, *a)
    run(S, SRV, V6 + "10::10", "sh", "-c", "rm -f /etc/fail2ban/jail.d/* /var/log/nginx/ai.json.log; mkdir -p /var/log/nginx /var/run/fail2ban; touch /var/log/nginx/ai.json.log /var/log/other.log /var/log/fail2ban.log; cp /p/fail2ban/filter-ai-agents.conf /etc/fail2ban/filter.d/ai-agents.conf; cp /p/fail2ban/jail-network-mark.conf /etc/fail2ban/jail.d/network-mark.conf; cp /t/other.conf /etc/fail2ban/jail.d/other.conf; cp /t/filter.conf /etc/fail2ban/filter.d/other.conf; nginx -c /t/nginx.conf; python3 -m http.server 22 -d /srv >/dev/null 2>&1 & exec fail2ban-server -xf --logtarget /var/log/fail2ban.log start")
    run(C, NEXT, NEXT6, "sleep", "600"); sh("docker", "exec", C, "sh", "-c", " && ".join([f"ip addr add {a}/16 dev eth0" for a in A(*range(11, 25), net=ATT)] + [f"ip -6 addr add {a}/48 dev eth0 nodad" for a in A6(1, 2, 3, 4, 5)])); sh("docker", "exec", "-d", C, "python3", "-m", "http.server", "8080", "-d", "/srv")
    if not wait(lambda: "network-mark" in srv("fail2ban-client status") and ask(NEXT) == "200", 30): raise RuntimeError("the server did not start: " + sh("docker", "logs", S, must=False)[-600:])
    ok("the keeper starts with --networks hold", keeper("--networks", "hold")); a = [ask(x, "/closed") for x in A(11, 12, 13, net=ATT)]; time.sleep(3); ok("three addresses ask for a closed folder: refused, the network is free", a == ["403"] * 3 and ask(ATT + "15") == "200" and not words("network-held"), (a, words("network-held")))
    ok("a browser name with a wrong path, a crawler and a neighbour cause no mark", [ask(ATT + "16", "/nothing"), ask(ATT + "17", "/closed", ua="Example/1.0 (+https://crawler.example/bot)")] == ["200", "403"] and not wait(lambda: len(words("network-held")), 3), srv("grep Ban /var/log/fail2ban.log")); t = time.time(); srv(f"echo 'bad {ATT}14' >> /var/log/other.log"); h = wait(lambda: words("network-held")); ok(f"the fourth address is blocked by another filter: the network is held after {time.time() - t:.1f} s", h and "addresses=4" in words("network-held")[0], (words("network-held"), srv("tail -5 /var/log/fail2ban.log")))
    a = [ask(x) for x in A(15, 16, 17, 18, net=ATT)]; ok("four more addresses of this network, which did nothing yet: no answer", a == ["000"] * 4, a); ok("the neighbour network gets its page", ask(NEXT) == "200"); ok("port 22 stays open for the held network", ask(ATT + "15", port=":22") == "200", ask(ATT + "15", port=":22"))
    r = srv(f"curl -s -m 3 -o /dev/null -w '%{{http_code}}' http://{ATT}15:8080/"); ok("the server itself can still call somebody in the held network", r == "200", r); l = srv(f"{KEEP} list"); ok("list shows the network", ATT + "0/24" in l, l)
    a = [ask(x, "/closed") for x in A6(1, 2, 3, 4)]; h6 = time.time(); ok("IPv6: four addresses of one /64: held", a[:3] == ["403"] * 3 and wait(lambda: any(V6 + "20::/64" in x for x in words("network-held"))) and ask(A6(5)[0]) == "000", (a, words("network-held"))); ok("IPv6: the next /64 gets its page", ask(NEXT6) == "200")
    srv("nft delete table inet ai_network_keeper"); ok("the table is deleted: back within seconds, with a line", wait(lambda: words("repaired"), 5) and ask(ATT + "15") == "000" and ask(NEXT) == "200", words("repaired"))
    srv("pkill -f 'ai-block-keeper.py run'"); time.sleep(1); ok("the keeper is stopped: the network stays held", ask(ATT + "15") == "000"); keeper("--networks", "hold"); ok("after its restart it knows both networks", "Networks: hold, holding 2" in words("started")[-1] and ask(ATT + "15") == "000", words("started"))
    r = srv(f"{KEEP} release {ATT}15"); ok("release of one address says that its network is held", "BUT the whole network" in r, r); srv(f"{KEEP} release {ATT}0/24"); ok("release of the network: free again", wait(lambda: ask(ATT + "15") == "200", 5) and any("network=" in x for x in words("released")), words("released")); ok("  ... the address that another filter blocked stays blocked", ask(ATT + "14") == "000")
    ok("IPv6: the network is free again by itself after 60 seconds", ask(A6(5)[0]) == "000" and wait(lambda: ask(A6(5)[0]) == "200", max(5, h6 + 68 - time.time())) and time.time() - h6 > 50, time.time() - h6)
    keeper("--networks", "watch"); ok("restart with watch: no table", "ai_network_keeper" not in srv("nft list tables"), srv("nft list tables")); [ask(x, "/closed") for x in A(18, 19, 20, 21, net=ATT)]; ok("watch mode: four new addresses, one line", wait(lambda: len(words("network-watch")) == 1), words("network-watch")); ok("  ... and nobody is shut out", ask(ATT + "22") == "200" and ask(ATT + "18") == "200")
    keeper(); ok("restart without the option: no table, no file, addresses are still held", "ai_network_keeper" not in srv("nft list tables") and not srv("ls /var/lib/ai-block-keeper/networks.json") and ask(ATT + "14") == "000"); ok("no line failed in the whole test", not words("failed"), words("failed"))
def clean(): sh("docker", "rm", "-f", "-v", S, C, must=False); sh("docker", "network", "rm", P, must=False)
t0 = time.time(); signal.signal(signal.SIGTERM, lambda *a: sys.exit("stopped from outside"))  # so that "finally" removes the containers
try: live()
except (RuntimeError, OSError, subprocess.SubprocessError) as e: ok("the live part runs to its end", False, e)
finally: clean()
print("RESULT", "FAIL" if bad else "PASS", f"after {time.time() - t0:.0f} s"); sys.exit(bool(bad))
