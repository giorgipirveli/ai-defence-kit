#!/usr/bin/python3
"""Watch, switch on and PROVE the fail2ban block of this kit. Run it as root on the server where fail2ban runs.

  ai-block [status]                 is it on, does it work, and who was (or would have been) blocked? Changes nothing
  ai-block on [JAIL ...]            switch to blocking: nginx on this server, or in a container with a published port
  ai-block on --proxy [JAIL ...]    the same for nginx behind a proxy or load balancer
  ai-block off [JAIL ...]           back to watch mode
  ai-block prove ADDRESS            prove it with real requests from a test computer. ADDRESS: how the internet sees this computer

Install:  install -m 755 ai-block.py /usr/local/sbin/ai-block
"on" without names switches on all ai-agents jails except ai-agents-login, ai-agents-waf and ai-agents-waf-slow. It stops if something is not ready. --force: go on in spite of that.
Set one address free:  fail2ban-client unban ADDRESS      Everybody:  fail2ban-client unban --all"""

import collections as C, glob, gzip, ipaddress, json, os, random, re, subprocess, sys, time

LOCAL, NGINX, TEST = "/etc/fail2ban/jail.d/ai-agents.local", "/run/ai-blocked", "/ai-block-test-"
LOG = "/var/log/fail2ban.log"  # the guides for Wazuh, Splunk and the block keeper read this file
KEEPER = "ai_block_keeper"  # table of the block keeper of this kit. It throws packets away before our tables see them, so its counter is needed too
LATER = {
    "ai-agents-login",
    "ai-agents-waf",
    "ai-agents-waf-slow",
}  # only by name. login: we have no false alarm number for ordinary websites. waf: a week in its own blocking mode first (docs/install-waf.md). waf-slow: blocks for 4 hours, so some weeks of watching


def run(*a, both=True):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=60, errors="replace")
        return r.returncode, (r.stdout + (r.stderr if both or r.returncode else "")).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


f2b = lambda *a: run("fail2ban-client", *a)[1]
listed = lambda text: [x for l in text.splitlines()[1:] for x in l.lstrip("|`- ").split()]


def same(a, b):
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a == b


def jails():
    return [j for j in re.sub(r"(?s).*Jail list:", "", f2b("status")).replace(",", " ").split() if j.startswith("ai-")]


banned = lambda j: re.sub(r"(?s).*Banned IP list:", "", f2b("status", j)).split()


def mode(j):
    a = f2b("get", j, "actions")
    return (
        "proxy"
        if "ai-agents-nginx" in a
        else "kernel"
        if "nftables" in a
        else "watch"
        if "No actions" in a
        else "another action"
    )


def kernel():
    """Every address that the kernel really throws away: [address, jail, place, packets]. A set without a rule, or a rule without "drop", does not count."""
    c, o = run("nft", "-j", "list", "ruleset", both=False)
    out = []  # older nft writes notes about the rules of Docker to the error output
    if c:
        sys.exit("nft gives no answer. Is nftables installed, and are you root?  " + o[:200])
    o = json.loads(o)["nftables"]
    hook = {(v["family"], v["table"], v["name"]): v.get("hook") for x in o for k, v in x.items() if k == "chain"}
    rules = [v for x in o for k, v in x.items() if k == "rule"]
    for s in (
        v
        for x in o
        for k, v in x.items()
        if k == "set" and (re.match(r"addr6?-set-", v["name"]) or v["table"] == KEEPER)
    ):
        for r in rules:
            e = json.dumps(r["expr"])
            if (
                (r["family"], r["table"]) == (s["family"], s["table"])
                and f'"@{s["name"]}"' in e
                and ('"drop"' in e or '"reject"' in e)
            ):
                n = next((x["counter"]["packets"] for x in r["expr"] if isinstance(x.get("counter"), dict)), 0)
                out += [
                    [
                        x["elem"]["val"] if isinstance(x, dict) and "elem" in x else str(x),
                        KEEPER if s["table"] == KEEPER else re.sub(r"^addr6?-set-", "", s["name"]),
                        hook.get((r["family"], r["table"], r["chain"])),
                        n,
                    ]
                    for x in s.get("elem", [])
                ]
    return out


def held(j, a, how):
    """Where jail j really blocks address a now. None: nowhere, whatever fail2ban says."""
    if how == "proxy":
        return (
            NGINX
            if os.path.exists(f"{NGINX}/{a}/{j}") and all(os.stat(p).st_mode & 5 == 5 for p in (NGINX, f"{NGINX}/{a}"))
            else None
        )  # 5: nginx may look into it
    return next((f"{h}, {n} packets thrown away" for x, i, h, n in kernel() if i == j and same(x, a)), None)


class Log:
    """New lines of the nginx logs that our jails read."""

    def __init__(self, js, back=0):
        self.pos = {
            p: max(0, os.path.getsize(p) - back)
            for j in js
            for p in listed(f2b("get", j, "logpath"))
            if os.path.exists(p)
        }

    def new(self):
        out = []
        for p, at in self.pos.items():
            if os.path.getsize(p) < at:
                at = 0  # log rotation
            with open(p, "rb") as f:
                f.seek(at)
                d = f.read()
                d = d[: d.rfind(b"\n") + 1]
                self.pos[p] = at + len(d)
            for l in d.splitlines():
                try:
                    x = json.loads(l)
                    out += [x] if "src_ip" in x else []
                except ValueError:
                    pass
        return out


def allowed(j):
    return [
        x
        for x in listed(f2b("get", j, "ignoreip"))
        if re.match(r"[0-9a-fA-F:.]+(/\d+)?$", x) and not x.startswith("127.") and not x.startswith("::1")
    ]


def example():
    """The end of the example names of the kit, in the filter that is live here. Only the end: tools/set_decoys.py would change a whole name in this file too."""
    try:
        return (
            "CHANGE THIS: the decoy names in /etc/fail2ban/filter.d/ai-agents.conf are still the PUBLIC EXAMPLES of the kit. Everybody knows them. Choose your own: tools/set_decoys.py"
            if re.search(r"(?m)^_decoy *=.*-7f3a", open("/etc/fail2ban/filter.d/ai-agents.conf").read())
            else ""
        )
    except OSError:
        return ""


def ready(js):
    """What would make the block useless or dangerous."""
    bad = []
    L = Log(js, 20_000_000).new()
    n = C.Counter(x["src_ip"] for x in L)
    none = [j for j in js if not allowed(j)]
    if none:
        bad.append(
            f'the allow list is empty for {", ".join(none)}. Put administrators, offices, mail gateway, monitoring and your proxies into "ignoreip" in [DEFAULT] of /etc/fail2ban/jail.local, then: fail2ban-client reload'
        )
    if not L:
        bad.append("nginx has written no request into the log yet: is the ai_json line in each server { }?")
    elif not any(x.get("scheme") == "https" for x in L):
        bad.append(
            "the log shows no request over HTTPS, so nothing is counted. Behind a proxy see part 0 of nginx-ai-agents.conf"
        )
    if len(L) >= 100 and n.most_common(1)[0][1] > len(L) / 2:
        a, k = n.most_common(1)[0]
        if not any(ipaddress.ip_address(a) in ipaddress.ip_network(x, False) for x in allowed(js[0]) if a):
            bad.append(
                f"{a} sent {100 * k // len(L)}% of all requests. If this is your proxy or an address of Docker, a block hits everybody: see part 0 of nginx-ai-agents.conf. If it is an attacker or one busy program, use --force"
            )
    return bad


def log_file():
    """-> (file, warning). "fail2ban-client reload" and a restart take the value of the settings file, not the one of the command line."""
    now = (listed(f2b("get", "logtarget")) or ["unknown"])[0]
    m = re.search(r"'logtarget', '([^']*)'|set logtarget (\S+)", run("fail2ban-client", "-d")[1])
    later = (m[1] or m[2]) if m else now
    fix = f"Write it into /etc/fail2ban/fail2ban.d/ai-agents.conf:  [Definition]  and in the next line  logtarget = {LOG}   Then: fail2ban-client reload"
    return (
        now,
        f"WARNING: fail2ban writes its log to {now}, not to {LOG}. Wazuh, Splunk and the block keeper do not see these blocks. {fix}"
        if now != LOG
        else f"WARNING: after the next reload fail2ban writes its log to {later}. {LOG} was set only on the command line. {fix}"
        if later != LOG
        else "",
    )


def write(state):
    old = open(LOCAL).read() if os.path.exists(LOCAL) else None
    if state:
        open(LOCAL, "w").write(
            "# Written by ai-block. Jails that really block. Back to watch mode: ai-block off\n"
            + "".join(f"[{j}]\naction = %({h})s\n" for j, h in state.items())
        )
    elif old is not None:
        os.remove(LOCAL)
    c, o = run("fail2ban-client", "-t")
    if c:
        if old is None:
            os.path.exists(LOCAL) and os.remove(LOCAL)
        else:
            open(LOCAL, "w").write(old)
        sys.exit(
            "NOTHING CHANGED. fail2ban does not accept the settings:\n"
            + "\n".join(l for l in o.splitlines() if "WARNING" not in l)[-900:]
        )


def switch(js, how):
    """how: kernel, proxy or None (watch). A plain reload does not start a new action, --restart does. --unban: nobody is blocked for what he did before."""
    state = (
        dict(re.findall(r"(?m)^\[(.+)\]\naction = %\((\w+)\)s", open(LOCAL).read())) if os.path.exists(LOCAL) else {}
    )
    write({**{j: h for j, h in state.items() if j not in js}, **({j: how for j in js} if how else {})})
    for j in js:
        f2b("reload", "--restart", "--unban", j)


def on(js, how, force):
    bad = ready(js)
    for b in bad:
        print("NOT READY:", b)
    if bad and not force:
        sys.exit("Still in watch mode. Repair this first. To go on in spite of it: --force")
    switch(js, how)
    bad = []
    start = random.randrange(
        250
    )  # not always the same addresses: the third time within a day the jail for repeat offenders would hold them for 4 hours
    for i, j in enumerate(
        js, 1
    ):  # one harmless address for documentation in each jail, IPv4 and IPv6: does it reach the kernel, and does it leave it again?
        if mode(j) != how:
            bad.append(f"{j}: the action was not started")
            continue
        for a in (f"203.0.113.{(start + i) % 250 + 1}", f"2001:db8::{(start + i) % 250 + 1}"):
            f2b("set", j, "banip", a)
            t = time.time()
            while not (w := held(j, a, how)) and time.time() - t < 5:
                time.sleep(0.2)
            f2b("set", j, "unbanip", a)
            t = time.time()
            while (still := held(j, a, how)) and time.time() - t < 5:
                time.sleep(0.2)
            if not w:
                bad.append(f'{j}: fail2ban says "Ban {a}", but the address is not blocked')
            elif still:
                bad.append(f"{j}: {a} stays blocked after the end")
            elif how == "kernel" and not w.startswith("prerouting"):
                bad.append(
                    f'{j}: the block hooks at "{w.split(",")[0]}". Containers with a published port are not protected'
                )
        print(
            f"{j:20} {'FAILED' if any(b.startswith(j + ':') for b in bad) else 'on: the test addresses were in ' + ('the kernel' if how == 'kernel' else NGINX) + ', and out again'}",
            flush=True,
        )
    if bad:
        switch(js, None)
        sys.exit("\n".join(bad) + "\nBACK IN WATCH MODE. Look for ERROR lines in the log of fail2ban")
    if (
        how == "proxy"
        and (c := run("nginx", "-T"))[0] == 0
        and not re.search(r"(?m)^[^#\n]*-d " + NGINX + r"/\$remote_addr", c[1])
    ):
        print(f"WARNING: nginx has no line  if (-d {NGINX}/$remote_addr) {{ return 429; }}  so it blocks nobody yet")
    for w in (log_file()[1], example()):
        if w:
            print(w)
    print("BLOCKING IS ON. Now prove it with a real connection:  ai-block prove ADDRESS")


def prove(a):
    js = jails()
    log = Log(js)
    t0 = time.time()
    hits, other, by = [], C.Counter(), []
    print(
        f"On the test computer, not in your office network, run this and let it run until the end:\n  while true; do curl -sk -m 2 -o /dev/null https://YOUR-SITE{TEST}$RANDOM; sleep 0.5; done\nWaiting for {a} ...",
        flush=True,
    )
    if any(ipaddress.ip_address(a) in ipaddress.ip_network(x, False) for x in allowed(js[0])):
        sys.exit(f"NOT PROVED: {a} is on your allow list and is never blocked. Take a computer outside of it")
    while not by:
        time.sleep(0.5)
        L = log.new()
        hits += [x for x in L if same(x["src_ip"], a)]
        other.update(x["src_ip"] for x in L if TEST in x["uri"] and not same(x["src_ip"], a))
        by = [j for j in js if any(same(a, b) for b in banned(j))]
        if time.time() - t0 > 90 and not by:
            why = (
                f"the log shows the test requests, but from {other.most_common(1)[0][0]}. nginx does not know the real address of visitors: it is behind a proxy or Docker hides them"
                if other and not hits
                else f"no request from {a} is in the log. Another address, another website, or no ai_json line in nginx"
                if not hits
                else 'the log says "http". HTTPS ends on another server: part 0 of nginx-ai-agents.conf'
                if hits[-1].get("scheme") != "https"
                else f"the website answered {hits[-1]['status']} for a page that does not exist. Use an address that is really refused"
                if hits[-1]["status"] < 400
                else "the requests were not counted. Do they carry browser headers?"
            )
            sys.exit("NOT PROVED: " + why)
    t = time.time()
    how = {j: mode(j) for j in by}
    real = [j for j in by if how[j] != "watch"]
    print(f'after {len(hits)} requests fail2ban wrote "Ban": {", ".join(by)}')
    if not real:
        f2b("unban", a)
        print("WATCH MODE: the counting works, but nobody is blocked. Switch on: ai-block on")
        return 0
    place = {j: held(j, a, how[j]) for j in real}
    time.sleep(3)
    log.new()
    packets = lambda: sum(n for x, i, h, n in kernel() if same(x, a))
    p = packets() if "kernel" in how.values() else 0
    time.sleep(10)
    late = [x["status"] for x in log.new() if same(x["src_ip"], a)]
    q = packets() if "kernel" in how.values() else 0
    f2b("unban", a)
    if not all(place.values()):
        sys.exit(
            f'NOT BLOCKED: fail2ban says "Ban", but the address is not really blocked by {", ".join(j for j, w in place.items() if not w)}. Look for ERROR lines in the log of fail2ban'
        )
    if [s for s in late if s != 429]:
        sys.exit(
            f'NOT BLOCKED: {len([s for s in late if s != 429])} requests of {a} still came through in 10 seconds, although fail2ban says "Ban" ({", ".join(f"{j}: {w}" for j, w in place.items())}). '
            + (
                "Is the line with 429 in this server { }?"
                if "proxy" in how.values()
                else 'Behind a proxy use: ai-block on --proxy. "input" does nothing for a container with a published port'
            )
        )
    if q == p and not late:
        sys.exit("NOT PROVED: nothing came from the test computer during the block. Did it stop?")
    t = time.time()
    print(
        f"blocked in {'the kernel (' + str(q - p) + ' packets thrown away in 10 seconds)' if not late else f'nginx ({len(late)} requests refused with 429 in 10 seconds)'}. Set free again ...",
        flush=True,
    )
    keeper = run("nft", "list", "table", "inet", KEEPER)[0] == 0
    limit = 180 if keeper else 40  # it holds blocks on purpose, so only a person may end them
    if keeper:
        print(
            f"The block keeper of this kit runs here and still holds the address. Run this in a second window now:  ai-block-keeper release {a}",
            flush=True,
        )
    while time.time() - t < limit:
        time.sleep(0.5)
        if any(same(x["src_ip"], a) and x["status"] != 429 for x in log.new()):
            print(f"PROVED: {a} was cut off, and is connected again. Stop the test computer now")
            f2b("unban", a)
            return 0
    sys.exit(
        f"HALF PROVED: {a} was cut off, but did not come back within {limit} seconds. Did the test computer stop? If not: fail2ban-client status"
    )


def status():
    js = jails()
    K = kernel() if any(mode(j) == "kernel" for j in js) else []
    bad = 0
    for j in js:
        m, b = mode(j), banned(j)
        lost = [
            a
            for a in b
            if m == "kernel" and not any(i == j and same(a, x) for x, i, *_ in K) or m == "proxy" and not held(j, a, m)
        ]
        bad += bool(lost)
        print(
            f"{j:20} {'WATCH, blocks nobody' if m == 'watch' else 'BLOCKS in ' + ('nginx' if m == 'proxy' else m)}, {'would block' if m == 'watch' else 'blocked'} now: {len(b)}"
            + (f"   NOT REALLY BLOCKED: {', '.join(lost[:5])}" if lost else "")
        )
    print("allow list:", ", ".join(allowed(js[0])) or "EMPTY")
    target, w = log_file()
    print("log file:", target)
    w and print(w)
    (w := example()) and print(w)
    for b in ready(js):
        print("NOTE:", b)
    seen, no = {}, C.defaultdict(set)
    for p in glob.glob(target + "*") if target.startswith("/") else []:
        for l in (gzip.open if p.endswith(".gz") else open)(p, "rt", errors="replace"):
            if m := re.search(r"^(\S+ \S+?),.*\[(ai-[\w-]+)\] (?:Increase )?Ban (\S+)", l):
                seen.setdefault((m[3], m[2]), []).append(m[1])
            elif m := re.search(r"NOT BLOCKED: (\S+) in jail (\S+?)\.", l):
                no[m[2]].add(m[1])
    seen = {k: v for k, v in seen.items() if not re.match(r"203\.0\.113\.|2001:db8::", k[0])}
    print(
        f'\n"Ban" lines in {target}* since {min((min(v) for v in seen.values()), default="the beginning")}. In watch mode they mean: would have been blocked'
    )
    for (a, j), v in sorted(seen.items(), key=lambda x: -len(x[1]))[:40]:
        print(f"  {len(v):4} x {a:40} {j:20} last {max(v)}")
    for j, n in no.items():
        print(
            f'NOT BLOCKED: {len(n)} addresses, because {j} was full: a large attack, or a fault of your own website. See "max" in the jail file'
        )
    return bad


if __name__ == "__main__":
    a = [x for x in sys.argv[1:] if not x.startswith("--")]
    opt = {x for x in sys.argv[1:] if x.startswith("--")}
    if (
        opt - {"--proxy", "--force"}
        or a[:1] not in ([], ["status"], ["on"], ["off"], ["prove"])
        or a[:1] == ["prove"]
        and len(a) != 2
    ):
        sys.exit(__doc__)
    if "pong" not in f2b("ping"):
        sys.exit("fail2ban does not run, or you are not root")
    js = [j for j in jails() if j.startswith("ai-agents")]
    if not js:
        sys.exit(
            "fail2ban knows no jail of this kit. Copy the files (docs/behaviour-block.md), then: fail2ban-client -t && fail2ban-client reload"
        )
    if wrong := [j for j in a[1:] if a[0] in ("on", "off") and j not in js]:
        sys.exit(f"no such jail: {', '.join(wrong)}. There are: {', '.join(js)}")
    if not a or a[0] == "status":
        sys.exit(status())
    if a[0] == "on":
        sys.exit(
            on(a[1:] or [j for j in js if j not in LATER], "proxy" if "--proxy" in opt else "kernel", "--force" in opt)
        )
    if a[0] == "off":
        switch(a[1:] or js, None)
        left = [j for j in js if mode(j) != "watch"]
        print(
            "in watch mode:",
            ", ".join(j for j in js if j not in left),
            "| still blocking: " + ", ".join(left) if left else "",
        )
        sys.exit(bool(set(left) & set(a[1:] or js)))
    ipaddress.ip_address(a[1])
    sys.exit(prove(a[1]))
