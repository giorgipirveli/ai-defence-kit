#!/usr/bin/python3
"""Holds the blocks of fail2ban in an own nftables table, so that "fail2ban-client unban" does not end them.

Why: an attacker on the server may find the unblock command and run it again and again, so that all blocks are gone.

  ai-block-keeper run                 the service. Reads the fail2ban log and holds every new block for the full time
  ai-block-keeper list                who is held, and for how long
  ai-block-keeper release ADDRESS     set one address free. This is the only right way, and it is written to the log. Or a whole network: release 198.51.100.0/24
  ai-block-keeper approve             the allow list and the filters of fail2ban are right as they are now. Run it after your own change
  ai-block-keeper approve ENTRY       the same, and this address, network or name is right too. With --guard-allow-list: run it BEFORE you load fail2ban again

Options for "run":  --log FILE  --out FILE  --state DIR  --bantime SECONDS (bantime of the jails)  --longest SECONDS  --never NET,NET (never hold these. Default: the test addresses of ai-block)
                    --jail-time NAME=SECONDS,NAME=SECONDS (jails with another bantime. Default: ai-agents-again=14400,ai-agents-waf-slow=14400)
                    --open-ports 22 (these ports stay open, so that a wrong block never locks out an administrator. Close all: --open-ports "")
                    --still-trying 3000 (packets of one held address in 10 minutes. From this number on the log says so. 0: never)
                    --networks off|watch|hold   ONE ATTACKER WITH MANY ADDRESSES. Several addresses of one network (/24 for IPv4, /64 for IPv6) were blocked or marked in a short time?
                                 watch: only write it down. hold: hold the whole network for a limited time. Default: off. READ docs/block-keeper.md FIRST: honest neighbours are shut out too
                    --network-addresses 4   --network-window 1800 (seconds)   --network-time 3600 (seconds)   --network-max 20 (networks at the same time)
                    --network-never NET,NET (never hold these as a whole. Default: the private networks. The networks of --never and of this server are never held either)
                    --network-marks network-mark (filters of fail2ban that only mark, see protect/fail2ban/jail-network-mark.conf. An address of theirs counts, but is not blocked)
                    --allowed NET,NET (addresses and networks that may stand in the allow list "ignoreip" of fail2ban, besides those that you approved)
                    --guard-allow-list (take an entry that nobody approved out of the allow list again, within seconds. Default: only write it to the log)
It holds an address only if fail2ban has really put it into nftables (set addr-set-JAIL). A line "Ban" alone is not enough:
in watch mode, for "decoy-mark" and when the fuse max=... is full, fail2ban writes "Ban" and blocks nobody. Blocks inside nginx or iptables are not held.
A second block of the same address within a day holds twice as long, up to --longest. A jail with a longer bantime keeps its own time.
Another jail blocks an address that is already held, and its block ends later? Then the address is held until this later end, never shorter. This is no new block.
At the start it also takes over blocks from the last lines of the log that are still running.

Log lines, one word after "ai-block-keeper". All except "held", "longer", "not-held", "started" and the two about networks need an alert:
  held          a new block is held here too
  longer        another jail blocks the same address for longer: held until its end. The number of the block stays the same
  not-held      fail2ban wrote "Ban", but blocks nobody: watch mode, a helper jail or a full fuse
  lifted-early  somebody ended one block before its time. It is still held
  lifted-all    somebody emptied the block list of fail2ban (unban --all, or a reload with --unban). All blocks are still held
  stopped       fail2ban was stopped, by a person or because the server stops or starts again. Old blocks are held, but there are no new ones.
                fail2ban empties its lists by itself then. That is no lifted-all and no lifted-early
  repaired      the table of this program was changed or deleted. It is back
  failed        the table is missing and the repair did not work, or the log cannot be read, or fail2ban writes its log to another file, or something
                unexpected happened, for example no free memory. The program goes on, tries again, and writes each unexpected reason only once a day
  released      a person set an address free with "release"
  allow-list    an entry stands in the allow list of fail2ban (ignoreip) that nobody approved: no filter counts this address or network any more.
                Someone with root rights could add a whole network this way, so that nothing is blocked
  filter-gone   a filter that was approved does not run any more, for a minute or longer
  approved      a person ran "approve", or this is the first start: the entries of the allow list and the filters that count as right from now on
  still-trying  a held address sends on all the same: 3,000 packets or more in 10 minutes, and all of them were dropped. A program is still running there.
                At most one line an hour for each address, and at most 20 addresses an hour. Needs nftables 0.9.5 and kernel 5.7 or newer
  network-held  enough addresses of one network were blocked or marked: the whole network is held. LOOK AT IT: who else uses this network?
  network-watch the same with --networks watch: it would be held, nothing was blocked

Why 3,000: a browser that was blocked by mistake stays below it. It opens at most 6 connections to one website at the same time, and each system repeats an
unanswered first packet a few times and then gives up. The worst mixture that we measured (6 connections, the quick repeats of Linux, a new try after 21 seconds
as on Windows, all the time) made about 1,550 packets in 10 minutes, so 3,000 is about two times that. Many people behind one address can reach it.

What it does not do: root can stop this program as well. A block is only safe on ANOTHER machine (firewall, router, load balancer),
and this log must leave the server at once. Do not use it behind a proxy: all visitors have one address there."""

import argparse, ipaddress, json, math, os, re, subprocess, sys, time

T = "ai_block_keeper"
ALL = f"inet {T}"
LINE = re.compile(
    r"^\S+ \S+ fail2ban\.(?:actions|server|jail)\s+\[\d+\]: \w+\s+(?:\[(?P<jail>[\w.-]+)\] (?:(?:(?P<ban>(?:Restore |Increase )?Ban) (?P<a>\S+)|Unban (?P<u>\S+))(?=\s*$| \(\d+ #)|(?P<flush>Flush ticket))|(?P<stop>Exiting Fail2ban|Shutdown in progress))"
)
RULES = lambda ports, count="": (
    f"""table {ALL} {{
  set v4 {{ type ipv4_addr; flags timeout; {count}}}
  set v6 {{ type ipv6_addr; flags timeout; {count}}}
  chain first {{ type filter hook prerouting priority -350; policy accept; iif lo accept; {f"tcp dport {{ {ports} }} accept; " if ports else ""}ip saddr @v4 counter drop; ip6 saddr @v6 counter drop; }}
}}
"""
)


class Fault(Exception):
    """The computer did not do what we asked: no memory, too slow, disk full. That says nothing about our table, and the next round tries again."""


def call(*a, text=None, t=20):
    try:
        return subprocess.run(
            a,
            input=text,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=t,
            env={**os.environ, "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired:
        raise Fault(f"{a[0]} gave no answer in {t} seconds") from None
    except OSError as e:
        raise Fault(f"{a[0]} did not start: {e.strerror}") from None


def nft(text):
    try:
        return call("nft", "-f", "-", text=text)
    except Fault as e:
        return argparse.Namespace(
            returncode=-1, stderr=str(e)
        )  # below 0: nft did not work at all, so ask again later. Above 0: nft or the kernel refused the text


def ask(*a):
    """A list of nft, or None if there is no such table."""
    r = call("nft", "-j", "list", *a)
    if r.returncode:
        if "No such file" in r.stderr:
            return None
        raise Fault(
            "nft: " + r.stderr.strip()[:160].replace("\n", " ")
        )  # for example no memory: that does not mean that somebody deleted our table
    try:
        o = json.loads(r.stdout)["nftables"]
    except (ValueError, KeyError, TypeError):
        raise Fault("nft gave an answer that nobody can read") from None
    return o


def addr(x):
    """One address in the spelling of Python, or None. The kernel, fail2ban and an attacker write other things too: names of users, networks, ranges, ports, addresses with a zone, cut lines."""
    try:
        ip = ipaddress.ip_address(x) if isinstance(x, str) and len(x) < 46 and "%" not in x else None
    except ValueError:
        return None
    return None if ip is None else str(getattr(ip, "ipv4_mapped", None) or ip)


def item(e):
    """An element of a set as text: an address, a network (with "/"), or None for everything else."""
    e = e.get("elem", e) if isinstance(e, dict) else e
    e = e.get("val", e) if isinstance(e, dict) else e
    if isinstance(e, dict) and isinstance(p := e.get("prefix"), dict):
        return f"{p.get('addr')}/{p.get('len')}"
    return addr(e)


def loaded(ports):
    """The addresses in the kernel: {address: (dropped packets, seconds left)}, or None if the table is not complete. An old table has no numbers of packets."""
    o = ask("table", "inet", T)
    if o is None:
        return None
    drops = sum('"drop"' in json.dumps(x["rule"]["expr"]) for x in o if "rule" in x)
    hook = any(x["chain"].get("hook") == "prerouting" for x in o if "chain" in x)
    ways = sum('"dport"' in json.dumps(x["rule"]["expr"]) for x in o if "rule" in x)
    if drops != 2 or not hook or ways != bool(ports):
        return None  # also after a change of --open-ports
    es = [
        (a, e["elem"] if isinstance(e, dict) and isinstance(e.get("elem"), dict) else {})
        for x in o
        if "set" in x and x["set"]["name"] in ("v4", "v6")
        for e in x["set"].get("elem", [])
        if (a := item(e)) and "/" not in a
    ]
    return {a: ((e.get("counter") or {}).get("packets"), e.get("expires")) for a, e in es}


def counts():
    """Does the table in the kernel count the packets of each address? The old one does not."""
    r = call("nft", "list", "set", "inet", T, "v4")
    return bool(re.search(r"(?m)^\s*counter\b", r.stdout.split("elements =")[0]))


def real(jail):
    """The addresses that fail2ban blocks in the kernel for this jail, and whether its set has room for more. None: this jail does not block with nftables."""
    o = ask("ruleset")
    if o is None:
        return None
    names = (f"addr-set-{jail}", f"addr6-set-{jail}")
    used = json.dumps([x["rule"]["expr"] for x in o if "rule" in x])
    sets = [x["set"] for x in o if "set" in x and x["set"]["name"] in names and f'"@{x["set"]["name"]}"' in used]
    if not sets:
        return None
    return {a for x in sets for e in x.get("elem", []) if (a := item(e))}, all(
        len(x.get("elem", [])) < x.get("size", 1 << 30) for x in sets
    )


IGNORED = re.compile(
    r"^\S+ \S+ fail2ban\.filter\s+\[\d+\]: INFO\s+\[(?P<jail>[\w.-]+)\] Ignore (?P<a>\S+) by (?P<by>ip|dns)\s*$"
)
AGAIN = re.compile(
    r"^\S+ \S+ fail2ban\.(?:server|jail)\s+\[\d+\]: \w+\s+(?:Reload jail|Jail '[^']*' (?:reloaded|started|stopped))"
)


def client(*a):
    """fail2ban may be in another container, or restart at this moment. That is no fault of this program."""
    try:
        return call("fail2ban-client", *a, t=10)
    except Fault:
        return argparse.Namespace(returncode=-1, stdout="")


def filters():
    """The names of all filters that run in fail2ban, or None if it does not answer."""
    r = client("status")
    m = re.search(r"Jail list:[ \t]*(.*)", r.stdout) if r.returncode == 0 else None
    return None if m is None else [x for x in re.split(r"[,\s]+", m[1]) if x]


def exceptions(jail):
    """The allow list of one filter, or None."""
    r = client("get", jail, "ignoreip")
    return (
        None
        if r.returncode
        else {{"0.0.0.0": "0.0.0.0/0", "::": "::/0"}.get(x, x) for x in re.findall(r"(?m)^[|`]- (.+?)\s*$", r.stdout)}
    )  # fail2ban shows the two widest networks without "/0", and does not find them again by that name


def net(x):
    try:
        return ipaddress.ip_network(x, strict=False)
    except ValueError:
        return None  # the name of a computer, for example


def inside(x, nets):
    """Is this address or network a part of one of these?"""
    n = net(x)
    return n is not None and any(m is not None and m.version == n.version and n.subnet_of(m) for m in map(net, nets))


def kernel():
    """Everybody whom fail2ban blocks in the kernel, as (jail, address), or None. This also works when its log goes to another file."""
    o = ask("ruleset")
    if o is None:
        return None
    used = json.dumps([x["rule"]["expr"] for x in o if "rule" in x])
    return {
        (m[1], a)
        for x in o
        if "set" in x and (m := re.match(r"addr6?-set-(.+)", x["set"]["name"])) and f'"@{x["set"]["name"]}"' in used
        for e in x["set"].get("elem", [])
        if (a := item(e))
    }


def began(jail):
    """When fail2ban started the blocks of this jail: {address: time}. Empty if it does not answer. Without this, the ordinary end of a block that we found late would look as if somebody had lifted it."""
    try:
        r = call("fail2ban-client", "get", jail, "banip", "--with-time", t=10).stdout
    except Fault:
        r = ""
    return {
        addr(a): when(t) or time.time() for a, t in re.findall(r"(?m)^(\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+", r)
    }


def when(text):
    """The time at the beginning of a log line, never later than now. None: this is no time."""
    try:
        return min(time.time(), time.mktime(time.strptime(text[:19], "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return None


def memory(file):
    """{address: [end, times, start]}. Leaves out everything that is no address with three ordinary numbers: one wrong entry would stop the program at every start."""
    try:
        d = json.load(open(file, encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        d = {}
    good = lambda v: (
        isinstance(v, list)
        and len(v) == 3
        and all(type(x) in (int, float) and math.isfinite(x) and 0 <= x < 1e11 for x in v)
    )
    return {a: v for x, v in d.items() if (a := addr(x)) and good(v)} if isinstance(d, dict) else {}


NT = "ai_network_keeper"
NALL = f"inet {NT}"  # whole networks have an own table. So nothing changes for the addresses, and without --networks this table does not exist
# After the connection tracking (-200), before the redirects of Docker (-100). "ct direction original": only what the network itself starts. When this server calls somebody in that network, the answers still come in
NET_RULES = lambda ports: (
    f"""table {NALL} {{
  set n4 {{ type ipv4_addr; flags timeout; }}
  set n6 {{ type ipv6_addr; flags timeout; }}
  chain first {{ type filter hook prerouting priority -190; policy accept; iif lo accept; {f"tcp dport {{ {ports} }} accept; " if ports else ""}ct direction original ip saddr & 255.255.255.0 @n4 counter drop; ct direction original ip6 saddr & ffff:ffff:ffff:ffff:: @n6 counter drop; }}
}}
"""
)


def network(x):
    """The network of an address: /24 for IPv4, /64 for IPv6. Or None, for example for the text "198.51.100.0/16"."""
    try:
        n = ipaddress.ip_network(x if "/" in x else f"{x}/{32 if ':' not in x else 128}", strict=False)
    except ValueError:
        return None
    want = 24 if n.version == 4 else 64
    return None if "/" in x and n.prefixlen != want else str(n if n.prefixlen == want else n.supernet(new_prefix=want))


def own_addresses():
    """The addresses of this server, from the kernel. In the same network stand its gateway, its name server or its database: it must never be held."""
    out = []
    try:
        last = ""
        for l in open("/proc/net/fib_trie"):
            if "|-- " in l:
                last = l.split("|-- ")[1].strip()
            elif "/32 host LOCAL" in l:
                out.append(last)
    except OSError:
        pass
    try:
        out += [str(ipaddress.IPv6Address(bytes.fromhex(l.split()[0]))) for l in open("/proc/net/if_inet6")]
    except (OSError, ValueError, IndexError):
        pass
    return sorted(set(out))


class Networks:
    """One attacker with many addresses of one network. It counts different addresses that were blocked (every filter) or marked (a filter that blocks nobody, protect/fail2ban/jail-network-mark.conf)."""

    def __init__(s, k):
        g = lambda name, d: getattr(k.a, name, d)
        s.k = k
        s.mode = g("networks", "off")
        s.least, s.window, s.time, s.max = (
            g("network_addresses", 4),
            g("network_window", 1800),
            g("network_time", 3600),
            g("network_max", 20),
        )
        s.jails = set(g("network_marks", "network-mark").split(",")) - {""}
        s.never = [ipaddress.ip_network(n) for n in g("network_never", "").split(",") if n] + [
            ipaddress.ip_network(n)
            for n in (
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "0.0.0.0/8",
                "::/64",
                "fe80::/10",
                "ff00::/8",
                "64:ff9b::/96",
                "64:ff9b:1::/48",
                "2001::/32",
            )
        ]  # the last three hold translated addresses: ALL visitors with IPv4 can stand in one /64 there
        s.file = os.path.join(k.a.state, "networks.json")
        s.on = s.mode != "off"
        s.held, s.marks, s.there, s.fresh, s.unsaved = (
            networks(s.file),
            {},
            set(),
            True,
            False,
        )  # held: {network: [end, times, start]}. An entry stays for a day: a sign that is older than its end does not count again

    def live(s):
        return {n: v for n, v in s.held.items() if v[0] > time.time()}

    def begin(s):
        """At the start. What is still running goes on, everything else goes away: also the table, if networks are not held any more."""
        if not s.on and not os.path.exists(s.file):
            return
        now = time.time()
        if s.mode != "hold":
            if s.live():
                s.k.say("released", f"{len(s.live())} network(s), because --networks is {s.mode} now")
            nft(f"table {NALL} {{}}\ndelete table {NALL}\n")
            s.held = {n: [min(v[0], now), *v[1:]] for n, v in s.held.items()}
            if not s.on:
                os.remove(s.file)
                return
        for n in s.live():
            if why := s.spared(n):
                s.held[n][0] = now
                s.k.say("released", f"network={n} {why}")
        for a, v in list(s.k.held.items()):  # addresses that were blocked in the last minutes
            if v[0] > v[2] and v[2] > now - s.window and not s.k.spared(a) and a not in s.k.old_ones:
                s.mark(a, v[2])
        try:
            f = open(s.k.a.log, "rb")
            b = max(0, os.fstat(f.fileno()).st_size - 4000000)
            f.seek(b)
            text = f.read(8000000).decode(errors="replace")
        except OSError:
            text, b = "", 0
        for l in text.split("\n")[b > 0 :]:
            m = LINE.match(l)
            a = addr(m["a"]) if m and m["ban"] == "Ban" and m["jail"] in s.jails else None
            t = when(l) if a else None
            if t and not s.k.spared(a) and t > (s.k.free(a) or 0):
                s.mark(a, t)
        s.k.safe(s.save)

    def spared(s, n):
        """Why this network is never held, or None."""
        x = ipaddress.ip_network(n)
        hit = lambda l: any(x.version == y.version and x.overlaps(y) for y in l)
        return (
            "holds an address of --never"
            if hit(s.k.never)
            else "holds an approved exception of fail2ban (ignoreip)"
            if hit(
                [
                    y
                    for e in [*(s.k.right or {}).get("entries", ()), *getattr(s.k.a, "allowed", "").split(",")]
                    if (y := net(e))
                ]
            )
            else "stands in --network-never, or is a special network"
            if hit(s.never)
            else "holds an address of this server"
            if hit([ipaddress.ip_network(a) for a in own_addresses()])
            else None
        )

    def mark(s, a, t):
        """A sign of an attack from this address at the time t."""
        now = time.time()
        n = network(a)
        v = s.held.get(n)
        if not s.on or t <= now - s.window or v and t <= v[0] + (s.time if s.mode == "watch" and v[0] == v[2] else 0):
            return  # also while the network is held. In watch mode (end = start) as long as it would be held
        m = s.marks.pop(n, {})
        m = {x: y for x, y in {**m, a: max(t, m.get(a, 0))}.items() if y > now - s.window}
        if len(m) > 200:
            m.pop(next(iter(m)))
        while s.marks and (
            len(s.marks) >= 20000 or max(next(iter(s.marks.values())).values(), default=0) <= now - s.window
        ):
            s.marks.pop(
                next(iter(s.marks))
            )  # the oldest stands first. An attacker with very many networks must not fill the memory or keep us busy
        s.marks[n] = m
        if len(m) >= s.least:
            s.enough(n, m, now)

    def enough(s, n, m, now):
        times = s.held.get(n, [0, 0, 0])[1] + 1
        text = f"network={n} addresses={len(m)} seconds={s.time}"
        who = " ".join(sorted(m)[:10])
        if why := s.spared(n):
            s.k.often("not-held", f"network={n} addresses={len(m)} is never held as a whole: it {why}")
            del s.marks[n]
            return
        if s.mode == "watch":
            s.held[n] = [now, times, now]
            del s.marks[n]
            s.k.say("network-watch", f"{text} it would be held now, but --networks is watch: {who}")
            s.save()
            return
        if sum((":" in x) == (":" in n) for x in s.live()) >= s.max:
            s.k.often(
                "failed",
                f"network={n} is not held: the limit --network-max is reached. A large attack, or a fault of your own website?",
            )
            return
        if s.fresh:
            s.fix()  # the table is not there yet
        s.held[n] = [now + s.time, times, now]
        del s.marks[n]
        s.k.safe(s.save)
        r = nft(s.element("add", n))
        s.k.say("network-held", f"{text} block_number={times}: {who}") if r.returncode == 0 else s.k.often(
            "failed", f"cannot hold the network {n}: {r.stderr.strip()[:160]}"
        )
        if r.returncode == 0:
            s.there.add(n)

    def element(s, do, n):
        return (
            f"{do} element {NALL} n{4 if '.' in n else 6} {{ {n.split('/')[0]}"
            + (f" timeout {max(1, int(s.held[n][0] - time.time()))}s" if do == "add" else "")
            + " }\n"
        )

    def forget(s, a):
        s.marks.get(network(a), {}).pop(a, None)

    def save(s):
        s.held = {n: v for n, v in s.held.items() if v[0] > time.time() - 86400}
        try:
            os.makedirs(s.k.a.state, mode=0o700, exist_ok=True)
            with open(s.file + ".new", "w") as f:
                json.dump(s.held, f)
            os.replace(s.file + ".new", s.file)
            s.unsaved = False
        except OSError as e:
            s.unsaved = True
            raise Fault(
                f"cannot write {s.file}: {e.strerror}. The networks are held, but this program would not know them after a restart"
            ) from None

    def release(s, n):
        if n in s.live():
            s.held[n][0] = time.time()
            s.there.discard(n)
            s.k.safe(s.save)
            nft(s.element("delete", n))
            s.k.say("released", f"network={n}")
        s.marks.pop(n, None)

    def fix(s):
        """Is the table whole, and is everybody in it? At the start it is made new, in one step."""
        if s.unsaved:
            s.k.safe(s.save)
        if s.mode != "hold":
            return
        o = None if s.fresh else ask("table", "inet", NT)
        want = s.live()
        rules = [json.dumps(x["rule"]["expr"]) for x in o or () if "rule" in x]
        whole = (
            sum('"drop"' in r for r in rules) == 2
            and sum('"dport"' in r for r in rules) == bool(s.k.a.open_ports)
            and any(x["chain"].get("hook") == "prerouting" for x in o if "chain" in x)
        )
        if not whole:
            r = nft(
                f"table {NALL} {{}}\ndelete table {NALL}\n"
                + NET_RULES(s.k.a.open_ports)
                + "".join(s.element("add", n) for n in want)
            )
            if r.returncode:
                s.k.often("failed", "the table for networks is missing: " + r.stderr.strip()[:200].replace("\n", " "))
                return
            if not s.fresh:
                s.k.often(
                    "repaired", f"the table for networks was changed or deleted, {len(want)} network(s) are held again"
                )
            s.fresh = False
            s.there = set(want)
            return
        have = {
            network(a)
            for x in o
            if "set" in x and x["set"]["name"] in ("n4", "n6")
            for e in x["set"].get("elem", [])
            if (a := item(e)) and "/" not in a
        }
        gone = [n for n, v in want.items() if n not in have and v[0] - time.time() > 3]
        out = [n for n in gone if n in s.there]
        s.there = have & set(want)
        if gone and (r := nft("".join(s.element("add", n) for n in gone))).returncode:
            s.k.often("failed", f"cannot hold {len(gone)} network(s): {r.stderr.strip()[:160]}")
        elif out:
            s.k.often(
                "repaired", f"{len(out)} network(s) were taken out of the table and are back: {' '.join(out[:5])}"
            )


def networks(file):
    """{network: [end, times, start]}. Leaves out everything else, as memory() does."""
    try:
        d = json.load(open(file, encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        d = {}
    good = lambda v: (
        isinstance(v, list)
        and len(v) == 3
        and all(type(x) in (int, float) and math.isfinite(x) and 0 <= x < 1e11 for x in v)
    )
    return {n: v for n, v in d.items() if "/" in n and network(n) == n and good(v)} if isinstance(d, dict) else {}


def some(addresses):
    return " ".join(sorted(addresses)[:20]) + " ..." * (len(addresses) > 20) or "none"


def at_once(f):
    """Many blocks in one step, for example 3,000 at the first start: one call of nft and one file for all of them, not 3,000. A new block must not wait for them."""

    def g(s, *a):
        s.many = []
        try:
            return f(s, *a)
        finally:
            s.send()
            s.many = None

    return g


class Keeper:
    helpers = frozenset()  # filters whose "Ban" never reaches nftables: watch mode, a filter that only marks, a filter for names of users. Their "Unban" lifts nothing

    def __init__(s, a):
        s.a = a
        s.never = [ipaddress.ip_network(n) for n in a.never.split(",") if n]
        s.file = os.path.join(a.state, "held.json")
        s.quiet = {}
        s.wait = {}
        s.stopping = 0
        s.last = {}
        s.back = {}
        s.tries = {}
        s.told = {}
        s.count = True
        s.jail = {k: int(v) for k, v in (x.split("=") for x in a.jail_time.split(",") if x)}
        s.list = os.path.join(a.state, "approved.json")
        s.right = s.approved()
        s.queue = []
        s.out = []
        s.stay = set()
        s.found = {}
        s.asked = 0
        s.hint = True
        s.wanted = False
        s.mute = None
        s.gone = {}
        s.known = set()
        s.ignored = {}
        s.held = memory(s.file)
        s.there = set()
        s.unsaved = False
        s.f = None
        s.many = None
        s.skip = False
        s.seen = set()
        s.old_ones = set()
        s.born = time.time()
        s.new = {}
        s.look = s.gap = 0
        s.check = s.fresh = True
        s.nets = Networks(s)
        s.todo = [s.old, s.late, s.nets.begin]
        s.safe(s.open, end=True)
        s.safe(s.fix)
        s.safe(s.begin)
        s.say(
            "started",
            f"holding {len(s.live())} address(es)"
            + (
                ""
                if s.count
                else ". No line still-trying: this nftables or kernel cannot count the packets of an address"
            )
            + (f". Networks: {s.nets.mode}, holding {len(s.nets.live())}" if s.nets.on else ""),
        )

    def safe(s, what, *a, **k):
        """The program must go on, whatever stands in a log or in the kernel, and also without free memory or disk. The reasons are places in this program, so an attacker cannot invent new ones."""
        try:
            return what(*a, **k)
        except Exception as e:
            t = e.__traceback__
            while t.tb_next:
                t = t.tb_next
            try:
                s.often(
                    "failed",
                    "the program goes on, but: "
                    + (
                        str(e)
                        if isinstance(e, Fault)
                        else f"{type(e).__name__} in line {t.tb_lineno}: " + re.sub(r"[^ -~]", "?", str(e))[:120]
                    ),
                    None if isinstance(e, Fault) else (type(e).__name__, t.tb_lineno),
                )
            except Exception:
                pass  # no memory for the text either

    def begin(s):
        """What we do once at the start. If the computer has no memory at that moment, we do it later: otherwise an old block would look as if fail2ban hides it."""
        while s.todo:
            try:
                s.todo[0]()
            except Fault:
                raise
            except Exception:
                s.todo.pop(0)
                raise
            s.todo.pop(0)

    @at_once
    def late(s):
        """Also a longer block that is no longer in the log."""
        k = {x for x in kernel() or () if x[1] in s.held}
        for j in {j for j, a in k if not s.free(a)}:
            t = began(j)
            [s.hold(a, j, t[a]) for i, a in k if i == j and t.get(a, 0) + s.time(j) > time.time() and not s.free(a)]
        s.seen = k

    def say(s, word, text):
        try:
            with open(s.a.out, "a", encoding="utf-8", errors="replace") as f:
                f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} ai-block-keeper {word} {text}\n")
        except OSError as e:
            print(f"cannot write to {s.a.out}: {e.strerror}. {word} {text}", file=sys.stderr, flush=True)

    def often(s, word, text, reason=None):
        """First event at once, then one line a minute with the number of events. "failed": one line a day for each reason. Addresses and numbers do not make a new reason."""
        key = (word, reason or re.sub(r"\S*[0-9:]\S*", "", text)) if word == "failed" else word
        t, n = s.quiet.get(key, (0, 0))
        n += 1
        if not 0 <= time.time() - t < (86400 if word == "failed" else 60):
            s.say(word, f"times={n} {text}")
            t, n = time.time(), 0
        s.quiet[key] = (t, n)

    def free(s, a):
        """When a person released this address and it was not held again, or None. A block that only ended has its start before its end."""
        v = s.held.get(a)
        return v[2] if v and v[0] <= v[2] else None

    def live(s):
        return {a: v for a, v in s.held.items() if v[0] > time.time()}

    def save(s):
        s.held = {a: v for a, v in s.held.items() if v[0] > time.time() - 86400}
        s.last = {a: j for a, j in s.last.items() if a in s.held}
        try:
            os.makedirs(os.path.join(s.a.state, "release"), mode=0o700, exist_ok=True)
            with open(s.file + ".new", "w") as f:
                json.dump(s.held, f)
            os.replace(s.file + ".new", s.file)
            s.unsaved = False
        except OSError as e:
            s.unsaved = True
            raise Fault(
                f"cannot write {s.file}: {e.strerror}. The blocks are held, but this program would not know them after a restart"
            ) from None

    def add(s, addrs):
        now = time.time()
        t = "".join(
            f"add element {ALL} v{ipaddress.ip_address(a).version} {{ {a} timeout {max(1, int(s.held[a][0] - now))}s }}\n"
            for a in addrs
        )
        r = nft(t) if t else None
        if r and r.returncode == 0:
            s.there |= set(addrs)
        return r

    def renew(s, a):
        """A new end for a held address. One transaction: the kernel knows the address before and after it, and there is no moment without it. The first line is for an address that is just not there: without it "delete" would fail."""
        e = f"element {ALL} v{ipaddress.ip_address(a).version} {{ {a}"
        t = f"add {e} timeout {max(1, int(s.held[a][0] - time.time()))}s }}\n"
        return nft(t + f"delete {e} }}\n" + t)

    def build(s, have, count):
        """A new table with all addresses in it, in ONE step. No held address is free for a moment, and if the kernel refuses it, the old table stays. An address that is only in the kernel, and not in our file, keeps its time."""
        now = time.time()
        left = {**{a: v[1] for a, v in have.items() if v[1]}, **{a: v[0] - now for a, v in s.live().items()}}
        r = nft(
            f"table {ALL} {{}}\ndelete table {ALL}\n"
            + RULES(s.a.open_ports, "counter; " * count)
            + "".join(
                f"add element {ALL} v{ipaddress.ip_address(a).version} {{ {a} timeout {max(1, int(t))}s }}\n"
                for a, t in left.items()
            )
        )
        if r.returncode == 0:
            s.there = set(left)
        return r

    def trying(s, have):
        """Who is held and goes on all the same? Somebody can fake packets of a held address, or of all of them. So there is a limit for the lines of one address and for all lines together, and the memory holds only held addresses and at most 21 times of lines."""
        now = time.time()
        live = s.live()
        s.told = {a: t for a, t in s.told.items() if now - t < 3600}
        s.tries = {a: v for a, v in s.tries.items() if a in live}
        for a, (n, _) in have.items():
            if n is None or a not in live:
                continue
            v = s.tries.setdefault(a, [n, now, 0, now, 0])
            new = n - v[0] if n >= v[0] else n
            v[0] = (
                n  # the last number, start and packets of these 10 minutes, start and packets since the last line. A new end for the block starts the counter again
            )
            if now - v[1] >= 600:
                v[1:3] = now, 0
            v[2] += new
            v[4] += new
            if v[2] < s.a.still_trying or a in s.told:
                continue
            if len(s.told) < 20:
                s.say("still-trying", f"address={a} packets={v[4]} minutes={max(1, round((now - v[3]) / 60))}")
                s.told[a] = now
                v[3:] = now, 0
            elif "" not in s.told:
                s.say("still-trying", "more than 20 held addresses in one hour. There is no line for the others")
                s.told[""] = now

    def clock(s):
        """Somebody has set the clock back. A block that begins in the future would last for hours, or for years."""
        now = time.time()
        for a, v in [*s.held.items(), *s.nets.held.items()]:
            if v[2] > now + 5:
                v[0] -= v[2] - now
                v[2] = now
                s.unsaved = s.nets.unsaved = True
                v[0] > now and "/" not in a and s.renew(a)

    def fix(s):
        s.clock()
        have = loaded(s.a.open_ports)
        want = s.live()
        first = s.fresh
        s.fresh = False
        if s.check and have is not None:
            r = None if counts() else s.build(have, True)
            s.count = r is None or r.returncode <= 0
            s.check = r is not None and r.returncode < 0  # once: the table of an older version of this program
        if have is None:
            r = s.build({}, s.count)
            if r.returncode > 0 and s.count:
                s.count = False
                r = s.build({}, False)
            if r.returncode > 0:
                nft(f"table {ALL} {{}}\ndelete table {ALL}\n" + RULES(s.a.open_ports))
                [s.add([a]) for a in want]  # better one address missing than all of them
            ok = loaded(s.a.open_ports) is not None
            if not ok:
                s.fresh = first
                s.often("failed", "the table is missing: " + r.stderr.strip()[:200].replace("\n", " "))
            elif not first:
                s.often(
                    "repaired",
                    f"the table was changed or deleted, {len(want)} address(es) are held again: {some(want)}",
                )
        else:
            gone = [a for a, v in want.items() if a not in have and v[0] - time.time() > 3]
            out = [a for a in gone if a in s.there]
            s.there = set(
                have
            )  # an address that never came into the kernel, because nft had no memory, was not taken out by anybody
            if gone and (r := s.add(gone)).returncode:
                r.returncode > 0 and [s.add([a]) for a in gone]
                s.often("failed", f"cannot hold {len(gone)} address(es): {r.stderr.strip()[:160]}")
            elif out and not first:
                s.often("repaired", f"{len(out)} address(es) were taken out of the table and are back: {some(out)}")
            if s.count and s.a.still_trying > 0:
                s.safe(s.trying, have)

    def open(s, end=False):
        try:
            s.f = open(s.a.log, "rb")
            s.ino = os.fstat(s.f.fileno()).st_ino
            s.skip = False
            end and s.f.seek(0, 2)
        except OSError:
            s.f = None

    def time(s, jail):
        return s.jail.get(jail, s.a.bantime)

    @at_once
    def old(s):
        """Blocks that fail2ban made while this program was not running. A block that a person released stays free: the time of the release is in our file."""
        try:
            f = open(s.a.log, "rb")
            begin = max(0, os.fstat(f.fileno()).st_size - 4000000)
            f.seek(begin)
            text = f.read(8000000).decode(errors="replace")
        except OSError:
            return
        k = kernel() or ()
        for l in text.split("\n")[
            begin > 0 :
        ]:  # not splitlines(): it also cuts at signs that a visitor can send. The first line can be cut
            m = LINE.match(l)
            a = addr(m["a"]) if m and m["ban"] else None
            t = when(l) if a else None
            v = s.held.get(a)
            if t is None or (m["jail"], a) not in k:
                continue
            if (s.free(a) or 0) >= t - 3 or v and v[0] > t and m["ban"].startswith("Restore"):
                continue
            if t + s.time(m["jail"]) > max(time.time(), v[0] + 5 if v else 0):
                s.hold(a, m["jail"], t, not m["ban"].startswith("Restore"))

    def lines(s):
        if s.f is None:
            s.open()
        if s.f is None:
            s.often("failed", f"cannot read {s.a.log}: no new blocks are held")
            return
        if os.fstat(s.f.fileno()).st_size < s.f.tell():
            s.f.seek(0)
            s.skip = False
        for _ in range(
            50000
        ):  # after so many lines the other work comes first. Only "\n" ends a line, and nobody can make us read an endless one: the rest of a line above 64 KB is thrown away, it never looks like a new line
            p = s.f.tell()
            l = s.f.readline(65536)
            whole = l.endswith(b"\n")
            if not whole and len(l) < 65536:
                s.f.seek(p + len(l) * s.skip)
                break
            skip, s.skip = s.skip, not whole
            if whole and not skip:
                yield l.decode(errors="replace")
        else:
            return  # not at the end of this file, so do not look for a new one yet
        try:
            if os.stat(s.a.log).st_ino != s.ino:
                s.open()
        except OSError:
            s.f = None

    def send(s):
        """Brings the new blocks into the kernel and writes the lines. nft refuses all of them if it refuses one, so then each one alone."""
        m, s.many = s.many, [] if s.many is not None else None
        if not m:
            return
        s.safe(s.save)
        r = s.add([a for a, *_ in m])
        for a, text, now, sign in m:
            x = s.add([a]) if r.returncode and len(m) > 1 else r
            s.say("held", text) if x.returncode == 0 else s.often(
                "failed", f"cannot hold {a}: {x.stderr.strip()[:160]}"
            )
            sign and s.safe(s.nets.mark, a, now)

    def hold(s, a, jail, now, sign=True):
        """A block that started at the time "now". True: something changed. sign: False for a block that is older than it looks. It says nothing about an attack from this network now."""
        s.old_ones.discard(a) if sign else s.old_ones.add(a)
        end, times, start = s.held.get(a, [0, 0, 0])
        if (
            end > now
        ):  # a second jail blocks the same address, which is already held: never shorter, and longer only if this block ends later. The start and the number stay: it is the same attack
            new = now + s.time(jail)
            if new <= max(end + 5, time.time()):
                return False
            s.many and s.send()
            s.held[a] = [new, times, start]
            s.last[a] = jail
            s.safe(s.save)
            r = s.renew(a)
            s.say(
                "longer",
                f"address={a} jail={jail} seconds={s.time(jail)} block_number={times} until={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(new))}",
            ) if r.returncode == 0 else s.often("failed", f"cannot hold {a} for longer: {r.stderr.strip()[:160]}")
            return True
        times = times + 1 if now - end < 86400 else 1
        hold = max(s.time(jail), min(s.a.bantime * 2 ** min(times - 1, 30), s.a.longest))
        s.held[a] = [now + hold, times, now]
        one = s.many is None
        s.many = [] if one else s.many
        s.many.append((a, f"address={a} jail={jail} seconds={hold} block_number={times}", now, sign))
        if one:
            s.send()
            s.many = None
        return True

    @at_once
    def waiting(s):
        """fail2ban writes "Ban" first and blocks then. So look for up to 3 seconds whether the address reaches the kernel."""
        asked = {}
        for (a, jail), end in list(s.wait.items()):  # several jails can block one address in the same moment
            k = asked[jail] = asked[jail] if jail in asked else real(jail)
            s.helpers = s.helpers - {jail} if k else s.helpers | {jail}
            if k and a in k[0]:
                del s.wait[a, jail]
                s.hold(a, jail, time.time(), (jail, a) not in s.back)
                s.seen.add((jail, a))
            elif time.time() > end:
                del s.wait[a, jail]
                s.often("not-held", f"address={a} jail={jail} fail2ban wrote Ban, but did not block it with nftables")

    def lifted(s, a, jail):
        """Lifted before we could look: hold it if this jail really blocks and its fuse is not full."""
        for x, j in list(s.wait):
            if j == jail and a in (x, None):
                k = real(jail)
                if k and k[1]:
                    del s.wait[x, j]
                    s.hold(x, jail, time.time())

    @at_once
    def watch(s):
        """Do not trust the log alone. A reload can send it to another file, and an attacker can do that on purpose. So also look into the kernel."""
        t = time.time()
        if s.todo or 0 <= t - s.look < s.gap:
            return  # below 0: somebody has set the clock back
        k = kernel()
        now = time.time()
        s.look = now
        s.gap = max(1, 20 * (now - t))  # a very long rule set is read less often
        if k is None:
            return
        s.seen &= k
        s.new = {x: v for x, v in s.new.items() if x in k}
        s.back = {x: v for x, v in s.back.items() if now - v < 60}
        asked = {}
        for x in k - s.seen:
            jail, a = x
            v = s.held.get(a)
            if "/" in a or s.spared(a) or now - (s.free(a) or 0) < s.time(jail) or x in s.back and a in s.live():
                s.seen.add(
                    x
                )  # never to be held, set free by a person, or an old block that fail2ban sets again after its restart
            elif now - s.new.setdefault(x, now) > 1.5:
                asked[jail] = began(jail) if jail not in asked else asked[jail]
                t = asked[jail].get(a, s.new[x])
                s.seen.add(x)
                del s.new[x]
                known = t < s.born - 5  # a block from before our start: its line can stand in an older log
                sign = a in asked[jail]
                if t + s.time(jail) <= now:
                    t = max(t, v[0]) if v else now
                    sign = False  # fail2ban blocks for longer than --jail-time says
                if s.hold(a, jail, t, sign) and not known:
                    s.often(
                        "failed",
                        f"address={a} jail={jail} is blocked, but {s.a.log} says nothing about it. Does fail2ban write to another file? (fail2ban-client get logtarget)",
                    )

    def one(s, l):
        m = LINE.match(l)
        now = time.time()
        if not m:
            return
        orderly = (
            now < s.stopping
        )  # fail2ban is stopping: it writes "Shutdown in progress", empties every list, then writes "Exiting". A real stop took one second
        if m["ban"]:
            a = addr(m["a"])
            if a is None:
                s.often(
                    "not-held",
                    f"jail={m['jail']} fail2ban blocked something that is no single address, for example a network or a name. Only fail2ban holds it",
                )
                return
            if s.spared(a):
                return
            if (
                s.nets.on and m["jail"] in s.nets.jails
            ):  # this filter blocks nobody. After a restart it writes "Restore Ban": no new sign
                s.helpers |= {m["jail"]}
                if m["ban"] == "Ban":
                    s.nets.mark(a, when(l) or now)
                return
            if m["ban"].startswith(
                "Restore"
            ):  # after its restart fail2ban sets its old blocks again. That is no reason to hold them for longer
                s.back[m["jail"], a] = now
                if a in s.live():
                    return
            s.wait[a, m["jail"]] = now + 3
        elif m["u"]:
            a = addr(m["u"])
            v = s.held.get(a)
            if a is None:
                return
            s.lifted(a, m["jail"])
            if (
                v
                and not orderly
                and v[0] > now
                and m["jail"] not in s.helpers
                and (now - v[2] < s.time(m["jail"]) - 15 or s.last.get(a) == m["jail"] and now < v[0] - 15)
            ):
                s.often("lifted-early", f"address={a} jail={m['jail']} still_held={int(v[0] - now)}s")
        elif m["flush"]:
            s.lifted(None, m["jail"])
            if not orderly and now - s.quiet.get("flush", (0, 0))[0] > 1.5:
                s.quiet["flush"] = (now, 0)
                s.often(
                    "lifted-all", f"the block list of fail2ban was emptied, {len(s.live())} address(es) are still held"
                )
        elif m["stop"]:
            s.stopping = 0 if m["stop"].startswith("Exiting") else now + 30
            s.often("stopped", "fail2ban was stopped: there are no new blocks")

    def approved(s):
        """{"entries": [...], "filters": [...]} that a person approved, or None before the first look."""
        try:
            d = json.load(open(s.list, encoding="utf-8"))
            return {k: {x for x in d[k] if isinstance(x, str)} for k in ["entries", "filters"]}
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def fine(s, x):
        n = net(x)
        return (
            x in s.right["entries"]
            if s.right and n is None
            else n is not None
            and (n.is_loopback or inside(x, [*(s.right or {}).get("entries", ()), *s.a.allowed.split(",")]))
        )

    def guard(s):
        """Every minute, and within 5 seconds after a reload: who is an exception, and which filters run? One question each round, because it takes about 0.1 seconds and a new block must not wait."""
        now = time.time()
        word = os.path.join(s.a.state, "approve")
        ask = os.path.exists(word)
        if ask and not s.wanted:
            s.queue, s.out, s.asked = (
                [],
                [],
                0,
            )  # a person approves the list as it is NOW. What we read before that is old
        s.wanted = ask
        if s.out:
            s.take()
            return
        if s.queue:
            while s.queue and time.time() - now < 0.5:  # several filters in one round, but a new block must not wait
                j = s.queue.pop(0)
                e = exceptions(j)
                if e is not None:
                    s.found[j] = e
            if not s.queue:
                s.judge(ask)
        elif not 0 <= now - s.asked < (5 if s.hint or ask else 60):
            s.found = {}
            s.asked, s.hint = now, False
            s.queue = [j for j in filters() or [] if not j.startswith("-")]
            s.silent(now)

    def silent(s, now):
        """fail2ban answered before, and now no filter runs at all: killed, or stopped after its log was sent away. mute: 0 all is well, a time: since when, None: never heard, or already written."""
        if s.queue:
            s.mute = 0
        elif s.mute == 0:
            s.mute = now
        elif s.mute and now - s.mute > 170:
            s.say("filter-gone", "no filter runs any more, or fail2ban gives no answer. There are no new blocks")
            s.mute = None

    def judge(s, wanted):
        now = time.time()
        every = {x for e in s.found.values() for x in e}
        tidy = lambda xs: " ".join(re.sub(r"[^\w.:/%-]", "?", x)[:80] for x in sorted(xs)[:20]) or "none"
        if not s.found:
            return
        if s.right is None or wanted:
            if wanted:
                every |= set(
                    open(os.path.join(s.a.state, "approve"), errors="replace").read().split()
                )  # "approve ENTRY": the guard may have taken it out already
            first = s.right is None
            right = {"entries": every, "filters": set(s.found)}
            with open(s.list + ".new", "w") as f:
                json.dump({k: sorted(v) for k, v in right.items()}, f)
            os.replace(s.list + ".new", s.list)
            s.right = right
            s.known = set()
            s.gone = {}
            wanted and os.remove(os.path.join(s.a.state, "approve"))
            for i in range(0, len(every) or 1, 20):
                s.say(
                    "approved",
                    f"{'first start, please check: ' * first}filters={len(s.found)} allow_list={tidy(sorted(every)[i : i + 20])}",
                )  # all of them: the one of an attacker can be the last one
            return
        bad = {x for x in every if not s.fine(x)}
        s.known &= bad
        where = {x: [j for j, e in s.found.items() if x in e] for x in bad}

        def tell(x, out):
            if out or x not in s.known:
                s.say(
                    "allow-list",
                    f"entry={tidy([x])} filters={len(where[x])} of {n} {'taken out again' if out else 'STILL IN THE LIST'}. Nobody approved it",
                )
            s.known.discard(x) if out else s.known.add(x)

        n = len(s.found)
        s.tell = tell
        if s.a.guard_allow_list:
            s.stay = set()
            s.out = [
                (x, j) for x in sorted(bad) for j in where[x]
            ]  # also an entry that could not be taken out the last time
        else:
            [tell(x, False) for x in sorted(bad - s.known)[:20]]
        missing = s.right["filters"] - set(s.found)
        s.gone = {j: s.gone.get(j, now) for j in missing}  # a reload and a start need some seconds
        for j in sorted(missing):
            isinstance(s.gone[j], float) and now - s.gone[j] >= 50 and (
                s.say("filter-gone", f"jail={tidy([j])} does not run any more. Nobody approved it"),
                s.gone.update({j: math.inf}),
            )

    def take(s):
        """Takes entries out of the filters, for about one second in each round: a new block must not wait until 20 entries have left 12 filters."""
        end = time.time() + 1
        while s.out and time.time() < end:
            x, j = s.out.pop(0)
            if client("set", j, "delignoreip", x).returncode:
                s.stay.add(x)
            if not s.out or s.out[0][0] != x:
                s.tell(x, x not in s.stay)

    def exception(s, l):
        """The log names everybody whom a filter would have counted. This also works when this program cannot ask fail2ban, for example in another container."""
        if AGAIN.match(l):
            s.hint = True
        m = IGNORED.match(l)
        a = addr(m["a"]) if m else None
        now = time.time()
        if a is None or s.right is None and not s.a.allowed or s.fine(a):
            return
        if m["by"] == "dns" and s.right and any(net(x) is None for x in s.right["entries"]):
            return  # an approved name of a computer. A name that nobody approved is found in the list itself
        s.hint = True
        s.ignored = {x: t for x, t in s.ignored.items() if now - t < 3600}
        if a not in s.ignored and len(s.ignored) < 20:
            s.ignored[a] = now
            s.say(
                "allow-list",
                f"address={a} jail={m['jail']} matches a filter, but fail2ban lets it go: it stands in the allow list. Nobody approved it",
            )

    def spared(s, a):
        ip = ipaddress.ip_address(a)
        return ip.is_loopback or any(ip in n for n in s.never)

    def read(s):
        for l in s.lines():
            s.safe(s.one, l)
            "fail2ban." in l[:60] and s.safe(s.exception, l)

    def released(s):
        os.makedirs(os.path.join(s.a.state, "release"), mode=0o700, exist_ok=True)
        for n in os.listdir(os.path.join(s.a.state, "release")):
            s.safe(s.release, n)

    def release(s, n):
        os.remove(os.path.join(s.a.state, "release", n))
        if n.startswith("net-"):
            (x := addr(n[4:].replace("_", ":"))) and s.nets.release(network(x))
            return
        a = addr(n.replace("_", ":"))
        a and s.nets.forget(a)
        if a in s.live():
            s.held[a][0] = s.held[a][2] = time.time()
            s.safe(s.save)
            nft(f"delete element {ALL} v{ipaddress.ip_address(a).version} {{ {a} }}\n")
            s.there.discard(a)
            s.say("released", f"address={a}")

    def run(s):
        while True:
            for step in (
                s.begin,
                s.read,
                s.waiting,
                s.watch,
                s.released,
                s.fix,
                s.guard,
                *[s.nets.fix] * s.nets.on,
                *[s.save] * s.unsaved,
            ):
                s.safe(step)
            time.sleep(0.2 if s.wait else 0.5)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("do", choices=("run", "list", "release", "approve"))
    p.add_argument("address", nargs="?")
    p.add_argument("--log", default="/var/log/fail2ban.log")
    p.add_argument("--out", default="/var/log/ai-block-keeper.log")
    p.add_argument("--state", default="/var/lib/ai-block-keeper")
    p.add_argument("--bantime", type=int, default=600)
    p.add_argument("--longest", type=int, default=3600)
    p.add_argument("--never", default="203.0.113.0/24,2001:db8::/32")
    p.add_argument("--open-ports", default="22")
    p.add_argument("--allowed", default="")
    p.add_argument("--guard-allow-list", action="store_true")
    p.add_argument("--jail-time", default="ai-agents-again=14400,ai-agents-waf-slow=14400")
    p.add_argument("--still-trying", type=int, default=3000)
    p.add_argument("--networks", choices=("off", "watch", "hold"), default="off")
    p.add_argument("--network-addresses", type=int, default=4)
    p.add_argument("--network-window", type=int, default=1800)
    p.add_argument("--network-time", type=int, default=3600)
    p.add_argument("--network-max", type=int, default=20)
    p.add_argument("--network-never", default="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7")
    p.add_argument("--network-marks", default="network-mark")
    a = p.parse_args()
    if not 2 <= a.network_addresses <= 200:
        p.error("--network-addresses: 2 to 200. One address is no network")
    if not (60 <= a.network_window <= 86400 and 60 <= a.network_time <= 86400 and a.network_max >= 1):
        p.error("--network-window and --network-time: 60 to 86400 seconds. --network-max: 1 or more")
    if wrong := [n for n in a.allowed.split(",") if n and net(n) is None]:
        p.error(
            f"--allowed: {wrong[0]!r} is no address and no network. Write no spaces. The name of a computer cannot stand here: use approve"
        )
    if a.do == "run":
        Keeper(a).run()
    held = memory(os.path.join(a.state, "held.json"))
    nets = {n: v for n, v in networks(os.path.join(a.state, "networks.json")).items() if v[0] > time.time()}
    if a.do == "list":
        print(
            "\n".join(
                f"{x}  {int(v[0] - time.time())} s left, block number {v[1]}"
                for x, v in [*held.items(), *nets.items()]
                if v[0] > time.time()
            )
            or "nobody is held"
        )
    elif "/" in (a.address or ""):
        n = network(a.address) or sys.exit("give one address, or a network with /24 (IPv4) or /64 (IPv6)")
        if n not in nets:
            sys.exit(f"the network {n} is not held")
        open(os.path.join(a.state, "release", "net-" + n.split("/")[0].replace(":", "_")), "w").close()
        print(f"free within a second. Addresses of {n} that are held alone stay held: ai-block-keeper list")
    elif a.do == "approve":
        open(os.path.join(a.state, "approve"), "w").write(a.address or "")
        print(
            "within some seconds the log of the block keeper shows the line approved, with all entries of the allow list. Read them"
        )
    else:
        ip = addr(a.address) or sys.exit("give one address")
        open(os.path.join(a.state, "release", ip.replace(":", "_")), "w").close()
        print("free within a second. Also needed: fail2ban-client unban", ip)
        if network(ip) in nets:
            print(
                f"BUT the whole network {network(ip)} is held too, so this address is still shut out. If you want that: ai-block-keeper release {network(ip)}"
            )


if __name__ == "__main__":
    main()
