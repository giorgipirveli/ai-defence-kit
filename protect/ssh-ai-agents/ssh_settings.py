#!/usr/bin/env python3
"""Switches the SSH settings of this kit on, but never over something that is stricter today. How to use it: docs/ssh-inside.md
  python3 ssh_settings.py check           only looks. One line for each problem
  python3 ssh_settings.py on [MINUTES]    looks again, then switches on FOR 5 MINUTES. After that the settings from before come back by themselves
  python3 ssh_settings.py keep            after a login in a second window: keep the new settings
  python3 ssh_settings.py off             UNDO: the settings from before
It reads sshd-ai-agents.conf from its own folder. It asks sshd itself (sshd -T) for every account and address that matters, without and with our file."""

import collections, fnmatch, functools, glob, grp, ipaddress, json, os, pwd, re, shlex, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, H)
sys.dont_write_bytecode = True
from session_guard import FIRST, GROUP, account, config_files, do, read, sshd, stale

OURS, LIVE, OFF, BEFORE, UNDO, MAIN = (
    H + "/sshd-ai-agents.conf",
    "/etc/ssh/sshd_config.d/00-ai-agents.conf",
    "/etc/ssh/sshd_config.d/00-ai-agents.off",
    "/etc/ssh/sshd_config.d/00-ai-agents.before",
    "ssh-undo",
    "/etc/ssh/sshd_config",
)
OTP = re.compile(
    r"^\s*-?auth\b.*\bpam_\w*(authenticator|oath|duo|yubi|u2f|radius|privacyidea|otp|securid|rsa|mfa|okta|azure|2fa)\w*\.so",
    re.M,
)
OUTSIDE = "203.0.113.77"  # stands for "any address in the world"


def variant(ours, to):
    """Writes the settings of this server to a file: without our file, or with the new one in the place where it will be."""
    out = []
    for l in read(MAIN).splitlines():
        m = re.match(r"\s*include[\s=]+(.+)", l, re.I)
        for x in shlex.split(m[1], comments=True) if m else []:
            x = os.path.join("/etc/ssh", x)
            files = set(glob.glob(x)) - {LIVE} | ({LIVE} if ours and fnmatch.fnmatch(LIVE, x) else set())
            out += [f"Include {ours if f == LIVE else f}" for f in sorted(files)]
        if not m:
            out.append(l)
    open(to, "w").write("\n".join(out) + "\n")
    return to


class Table(dict):
    def __missing__(self, k):
        return []


def ask(user, addr, laddr, lport, conf):
    """sshd -T as a table: name -> list of values."""
    t, err = sshd(user, addr, "-C", f"laddr={laddr},lport={lport}", "-f", conf)
    c = Table()
    [c.setdefault(k, []).append(v) for k, _, v in (l.partition(" ") for l in t.splitlines())]
    return c, err


def fits(text, pattern):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), text) is not None


def from_here(addr, hosts):
    """Does this address belong to the part behind @? Like sshd: a list with commas, * and ?, networks, and ! for 'not'."""
    ok = False
    for h in hosts.split(","):
        no, h = h.startswith("!"), h.lstrip("!")
        try:
            hit = ipaddress.ip_address(addr) in ipaddress.ip_network(h, strict=False)
        except ValueError:
            hit = fits(addr, h)
        if hit and no:
            return False
        ok = ok or hit
    return ok


def names(patterns, user, addr):
    return any(
        fits(user, p.partition("@")[0]) and ("@" not in p or from_here(addr, p.partition("@")[2])) for p in patterns
    )


@functools.lru_cache(None)
def groups(user):
    p = account(user)
    try:
        return {grp.getgrgid(g).gr_name for g in os.getgrouplist(user, p.pw_gid)} if p else set()
    except KeyError:
        return {g.gr_name for g in grp.getgrall() if user in g.gr_mem}


def allowed(c, user, addr):
    """May this account log in from this address? The same four lists as in sshd."""
    g = groups(user)
    in_ = lambda k: any(fits(x, p) for x in g for p in c[k])
    return (
        not names(c["denyusers"], user, addr)
        and (not c["allowusers"] or names(c["allowusers"], user, addr))
        and not in_("denygroups")
        and (not c["allowgroups"] or in_("allowgroups"))
        and not (user == "root" and c["permitrootlogin"] == ["no"])
    )


def covered(entry, plan):
    """Is this AllowUsers entry a part of the plan? admin1@192.0.2.5 is a part of admin1@192.0.2.0/28."""
    u, at, h = entry.partition("@")
    for p in plan:
        pu, pat, ph = p.partition("@")
        if pu != u:
            continue
        if not pat or ph == h:
            return True
        try:
            if at and ipaddress.ip_network(h, strict=False).subnet_of(ipaddress.ip_network(ph, strict=False)):
                return True
        except (ValueError, TypeError):
            pass
    return False


def ways(c):
    """Every way to log in, as the steps that are needed. Without AuthenticationMethods, each method that is switched on is enough alone."""
    on = [
        m
        for m, *k in (
            ("publickey", "pubkeyauthentication"),
            ("password", "passwordauthentication"),
            ("keyboard-interactive", "kbdinteractiveauthentication", "challengeresponseauthentication"),
            ("gssapi-with-mic", "gssapiauthentication"),
            ("hostbased", "hostbasedauthentication"),
        )
        if any(c[x] == ["yes"] for x in k)
    ]
    a = " ".join(c["authenticationmethods"]).split()
    return [collections.Counter(s.split(":")[0] for s in w.split(",")) for w in (on if a in ([], ["any"]) else a)]


def pam(f="sshd", depth=0):
    t = read(f"/etc/pam.d/{f}")
    return (
        t
        + "".join(
            "\n" + pam(m, depth + 1) for m in re.findall(r"^(?:@include|\S+\s+(?:include|substack))\s+(\S+)", t, re.M)
        )
        if depth < 5
        else ""
    )


def where(word, value=""):
    """FILE:LINE of the lines with this word, without our own file."""
    return (
        ", ".join(
            f"{f}:{i}"
            for f in config_files()
            if f != LIVE
            for i, l in enumerate(read(f).splitlines(), 1)
            if re.match(rf"\s*{word}[\s=]", l, re.I) and value in l
        )
        or "another file"
    )


def numbers(c):
    """Limits as numbers: smaller is stricter."""
    n = lambda k: int((c[k] or ["0"])[0].split(":")[0] or 0)
    start = [int(x) for x in re.findall(r"\d+", (c["maxstartups"] or ["10:30:100"])[0])]
    idle = n("clientaliveinterval") * n("clientalivecountmax")
    return {
        "MaxAuthTries": n("maxauthtries"),
        "MaxSessions": n("maxsessions"),
        "LoginGraceTime": n("logingracetime") or 10**9,
        "ClientAliveInterval x ClientAliveCountMax": idle or 10**9,
        "MaxStartups": start[-1],
    }


def sample(h):
    """One address for a pattern: the first of a network, or the text with a number in place of * and ?."""
    try:
        n = ipaddress.ip_network(h, strict=False)
        return str(n[1] if n.num_addresses > 2 else n[0])
    except ValueError:
        return re.sub(r"[*?]", "7", h)


def check():
    """(problems, hints). A problem stops the switch-on."""
    stop, hint = {}, {}
    bad = lambda k, t: stop.setdefault(k, t)
    note = lambda k, t: hint.setdefault(k, t)
    ours = [l.split("#")[0].split() for l in re.split(r"(?im)^\s*match\s", read(OURS))[0].splitlines()]
    plan = [x for l in ours if l and l[0].lower() == "allowusers" for x in l[1:]]
    if not any(
        fnmatch.fnmatch(LIVE, os.path.join("/etc/ssh", x))
        for l in read(MAIN).splitlines()
        for m in [re.match(r"\s*include[\s=]+(.+)", l, re.I)]
        if m
        for x in shlex.split(m[1], comments=True)
    ):
        return [
            f"{MAIN} does not read our file. Put this line at the top of it: Include /etc/ssh/sshd_config.d/*.conf"
        ], []
    if not plan:
        return ["sshd-ai-agents.conf has no line AllowUsers. Then every account may log in from everywhere"], []
    for p in plan:
        u, at, h = p.partition("@")
        if h.startswith("192.0.2."):
            bad(
                "example",
                "sshd-ai-agents.conf still has the example addresses 192.0.2.x in the line AllowUsers. Write your own accounts and addresses there",
            )
        elif not at or h in ("*", "0.0.0.0/0", "::/0"):
            note(
                p,
                f"'{p}' in your AllowUsers line has no address behind @. This account may log in from the whole world",
            )
        if not account(u) and not re.search(r"[*?]", u):
            note(u, f"your AllowUsers line names '{u}', but this server has no such account")
    if not any(account(p.partition("@")[0]) or re.search(r"[*?]", p.partition("@")[0]) for p in plan):
        bad("nobody", "no account in your AllowUsers line exists on this server. Nobody could log in")
    with tempfile.TemporaryDirectory(dir="/run") as T:
        old, new = variant("", T + "/old"), variant(OURS, T + "/new")
        files = [f for f in config_files() if f != LIVE] + [OURS]
        # Match blocks: which accounts, addresses and ports can make a difference?
        users, addrs, laddrs, ports = (
            {p.partition("@")[0] for p in plan if not re.search(r"[*?]", p.partition("@")[0])},
            {OUTSIDE} | {sample(h) for p in plan for h in [p.partition("@")[2]] if h},
            {"127.0.0.1"},
            {"22"},
        )
        match = False
        for f in files:
            for i, l in enumerate(read(f).splitlines(), 1):
                m = re.match(r"\s*match\s+(.+)", l, re.I)
                if not m:
                    continue
                match = True
                w = shlex.split(m[1].replace("=", " "), comments=True)
                for k, v in zip(w[::2], w[1::2]) if w[0].lower() != "all" else []:
                    v = [x.lstrip("!") for x in v.split(",")]
                    k = k.lower()
                    if k in ("address", "host"):
                        addrs |= {sample(x) for x in v}
                    elif k == "localaddress":
                        laddrs |= {sample(x) for x in v}
                    elif k == "localport":
                        ports |= {sample(x) for x in v}
                    elif k == "user":
                        users |= {sample(x) for x in v}
                    elif k != "group":
                        bad(
                            (f, i),
                            f"{f}:{i}: this script cannot test 'Match {k}'. Switch on by hand, after you have read this block",
                        )
        if match:
            users |= {
                p.pw_name
                for p in pwd.getpwall()
                if p.pw_uid == 0 or FIRST <= p.pw_uid < 65534 or not re.search(r"(nologin|false|sync)$", p.pw_shell)
            }
        else:
            users, addrs = {sorted(users)[0] if users else "root"}, {OUTSIDE}
        cases = [
            (u, a, la, lp)
            for u in sorted(users)
            for a in sorted(addrs)
            for la in sorted(laddrs)
            for lp in sorted(ports)
        ]
        with ThreadPoolExecutor(8) as ex:
            got = list(ex.map(lambda x: (x, ask(*x, old), ask(*x, new)), cases))
    check.expect = got[0][0], got[0][2]
    code = OTP.search(pam())
    want = {l[0].lower(): l[1].lower() for l in ours if len(l) == 2 and l[1].lower() in ("yes", "no")}
    people, lose = (
        {
            p.pw_name
            for p in pwd.getpwall()
            if (p.pw_uid == 0 or FIRST <= p.pw_uid < 65534) and not re.search(r"(nologin|false|sync)$", p.pw_shell)
        },
        set(),
    )
    for (u, a, *_), (c0, e0), (c1, e1) in got:
        who = f"{u} from {a}" if match else "everybody"
        if e0:
            bad("old", f"sshd cannot read your settings of today: {e0}")
            continue
        if e1:
            bad(e1, f"sshd refuses the new settings (for {who}): {e1}")
            continue
        # 1. Who may log in, and from where?
        more = [x for x in c1["allowusers"] if not covered(x, plan)]
        for x in more:
            bad(
                x,
                f"AllowUsers lines ADD UP. '{x}' in {where('AllowUsers', x)} stays allowed"
                + (", from the whole world" if "@" not in x else "")
                + ". Delete it there, or write it into sshd-ai-agents.conf with the right address",
            )
        for y, b in (
            [(u, a)]
            if match
            else [(y, b) for y in people for b in {OUTSIDE} | {sample(p.partition("@")[2]) for p in plan if "@" in p}]
        ):
            may, planned = allowed(c1, y, b), names(plan, y, b)
            if may and not planned and not more:
                bad(
                    y,
                    f"{y} could log in from {'any address' if b == OUTSIDE else b}. This is not in your plan. Look at {where('(?:Match|AllowUsers)')}",
                )
            if planned and not may and account(y):
                k = next(
                    (
                        k
                        for k in ("DenyUsers", "AllowGroups", "DenyGroups", "AllowUsers")
                        if allowed(Table({**c1, k.lower(): []}), y, b)
                    ),
                    "PermitRootLogin",
                )
                bad(
                    (y, "out"),
                    f"{y} is in your plan, but {k} refuses this account ({'our file: root never logs in' if k == 'PermitRootLogin' else where(k)})",
                )
            if (
                b == OUTSIDE
                and y in people
                and allowed(c0, y, b)
                and not any(names([p.partition("@")[0]], y, b) for p in plan)
            ):
                lose.add(y)
        if GROUP not in c1["denygroups"]:
            note(
                (u, "group"),
                f"the session guard cannot lock {u}: a Match block has its own DenyGroups line. Add {GROUP} there",
            )
        # 2. Is a second factor, or anything else that is stricter today, lost?
        w0, w1 = ways(c0), ways(c1)
        asks = "kbdinteractive" if any(w["keyboard-interactive"] for w in w0) else ""
        now = " ".join(c0["authenticationmethods"]) or "any"
        keep = "write your own methods into sshd-ai-agents.conf, for example: AuthenticationMethods publickey,keyboard-interactive and KbdInteractiveAuthentication yes"
        for w in w1:
            if not any(all(w[k] >= n for k, n in x.items()) for x in w0):
                bad(
                    "way",
                    f"this server is stricter today (for {who}): AuthenticationMethods {now}"
                    + (f" in {where('AuthenticationMethods')}" if now != "any" else ", and PubkeyAuthentication no")
                    + f". With our file, '{','.join(w)}' alone would be enough. If this is a second factor, {keep}. If you want keys only, change your own line first",
                )
                break
            if (asks or code) and not (w["keyboard-interactive"] or code and w["password"]):
                bad(
                    "way",
                    "this server asks questions at the login"
                    + (
                        f" (KbdInteractiveAuthentication yes, {where('(?:KbdInteractive|ChallengeResponse)Authentication')})"
                        if asks
                        else ""
                    )
                    + (f" and /etc/pam.d/sshd uses {re.search(r'pam_[a-z0-9_]+', code[0])[0]}" if code else "")
                    + f". This is how one-time codes work. With our file a key alone is enough. If you use codes, {keep}. If not: "
                    + (
                        "write KbdInteractiveAuthentication no into your own settings and reload sshd"
                        if asks
                        else "take the module out of /etc/pam.d/sshd"
                    )
                    + ". Then start this script again",
                )
                break
        if any(w["gssapi-with-mic"] for w in w0) and not any(w["gssapi-with-mic"] for w in w1):
            note(
                "gss",
                "logins with Kerberos (GSSAPIAuthentication) stop. See the line AuthenticationMethods in sshd-ai-agents.conf",
            )
        for p in {account(x.partition("@")[0]) for x in plan} - {None}:  # the most common way to lock yourself out
            if (
                c1["authorizedkeyscommand"] in ([], ["none"])
                and c1["trustedusercakeys"] in ([], ["none"])
                and not any(
                    os.path.exists(
                        os.path.join(
                            p.pw_dir, f.replace("%h", p.pw_dir).replace("%u", p.pw_name).replace("%U", str(p.pw_uid))
                        )
                    )
                    for f in " ".join(c1["authorizedkeysfile"]).split()
                )
            ):
                note(
                    (p.pw_name, "key"),
                    f"{p.pw_name} has no key on this server (authorized_keys) and cannot log in after the switch-on",
                )
        if c0["usepam"] == ["no"] and c1["usepam"] == ["yes"]:
            bad(
                "pam",
                "this server has UsePAM no. With UsePAM yes, sshd lets accounts in that were locked with 'usermod -L', if they have a key. Change it yourself first, and test it",
            )
        for k, n in numbers(c0).items():
            if n < numbers(c1)[k]:
                bad(
                    k,
                    f"{k} is stricter today ({n}) than in our file ({numbers(c1)[k]}). Write your value into sshd-ai-agents.conf",
                )
        for k, v in want.items():
            if c1[k] and c1[k] != [v]:
                (note if match else bad)(
                    k,
                    f"'{k} {c1[k][0]}' wins over our '{v}' for {who} ({where(k)})"
                    + (". Is this what you want?" if match else f". Move the line Include to the top of {MAIN}"),
                )
    if lose:
        note("lose", "these accounts can log in today and cannot any more: " + ", ".join(sorted(lose)))
    return list(stop.values()), list(hint.values())


def reload():
    return do("systemctl", "try-reload-or-restart", unit())


def unit():
    return next(
        (
            u
            for u in ("ssh", "sshd")
            if do("systemctl", "show", "-p", "LoadState", f"{u}.service").stdout.strip() == "LoadState=loaded"
        ),
        "sshd",
    )


def back():
    """The settings from before: an older version of our file, or none."""
    do("systemctl", "stop", UNDO + ".timer")
    os.replace(BEFORE, LIVE) if os.path.exists(BEFORE) else os.path.exists(LIVE) and os.replace(LIVE, OFF)
    return reload()


def waiting():
    return do("systemctl", "is-active", UNDO + ".timer").stdout.strip() == "active"


if __name__ == "__main__":
    a = sys.argv[1:] or ["help"]
    if a[0] not in ("check", "on", "keep", "off") or len(a) > 1 + (a[0] == "on"):
        sys.exit(__doc__)
    if os.geteuid():
        sys.exit("Please run as root.")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    if a[0] in ("check", "on"):
        if waiting() and a[0] == "on":
            sys.exit("The 5 minutes of the last start are still running. First: keep, or off")
        stop, hint = check()
        [print("HINT ", x) for x in hint]
        [print("STOP ", x) for x in stop]
        if stop:
            sys.exit("Nothing was changed.")
        if a[0] == "check":
            sys.exit(print("No problem found. Next: python3 ssh_settings.py on"))
        minutes = float(a[1]) if len(a) > 1 else 5
        S = unit()
        do("groupadd", "-rf", GROUP)
        os.path.exists(LIVE) and shutil.copy2(LIVE, BEFORE)
        shutil.copyfile(OURS, LIVE + ".new")
        os.chmod(LIVE + ".new", 0o644)
        os.replace(LIVE + ".new", LIVE)
        r = do("/usr/sbin/sshd", "-t")
        if not r.returncode and ask(*check.expect[0], MAIN) != check.expect[1]:
            r.returncode, r.stderr = 1, "sshd reads its files in another order than expected"
        if not r.returncode:
            r = do(
                "systemd-run",
                f"--on-active={minutes * 60:.0f}s",
                "--timer-property=AccuracySec=1s",
                f"--unit={UNDO}",
                "sh",
                "-c",
                f"if [ -e {BEFORE} ]; then mv {BEFORE} {LIVE}; else mv {LIVE} {OFF}; fi; systemctl try-reload-or-restart {S}",
            )
        if not r.returncode:
            r = reload()
        if not r.returncode and stale():
            r.returncode, r.stderr = 1, stale()
        if r.returncode:
            back()
            sys.exit(f"NOT switched on, the settings from before are active: {(r.stderr or r.stdout).strip()[-400:]}")
        print(
            f"The new SSH settings are active FOR {minutes:g} MINUTES. Do not close this window.\nNow open a SECOND window and test every kind of login. If all is well:  python3 ssh_settings.py keep\nIf you do nothing, the settings from before come back."
        )
    if a[0] == "keep":
        if not waiting():
            sys.exit(
                "Nothing to keep: the test time is over, or the settings are kept already. Look: ls -l "
                + os.path.dirname(LIVE)
            )
        t = os.stat(LIVE).st_ctime
        log = do(
            "journalctl",
            "-q",
            "-o",
            "json",
            f"--since=@{int(t)}",
            "_UID=0",
            "_COMM=sshd",
            "+",
            "_UID=0",
            "_COMM=sshd-session",
        ).stdout.splitlines()
        if not any(
            str(e.get("MESSAGE")).startswith("Accepted ") and int(e["__REALTIME_TIMESTAMP"]) > t * 1e6
            for e in map(json.loads, log)
        ):
            sys.exit("NOT kept: nobody has logged in since the switch-on. Open a second window and log in first")
        do("systemctl", "stop", UNDO + ".timer")
        os.path.exists(BEFORE) and os.remove(BEFORE)
        print("Kept. Undo at any time:  python3 ssh_settings.py off")
    if a[0] == "off":
        r = back()
        sys.exit(r.stderr.strip()[-400:] if r.returncode else print("The settings from before are active again."))
