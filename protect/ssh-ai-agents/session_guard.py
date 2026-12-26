#!/usr/bin/python3 -I
"""Ends the sessions of an account when an AI agent drives its shell, and locks its SSH login for some time. How to use it: docs/ssh-inside.md
ONLY for servers where no AI assistant is allowed: ordinary coding assistants match too. The default is watch mode: it only writes down what it would do.
  aisoc-session-guard check          run this before every start: one line for each mistake
  aisoc-session-guard run            the service starts this
  aisoc-session-guard status         who is locked, until when, and whether sshd really refuses him
  aisoc-session-guard unlock NAME    let this account in again
  aisoc-session-guard off            UNDO: stop the guard now and at every start, and unlock everybody
status, unlock and off also work when the settings file is broken or missing, and when the service is stopped.
It reads the Falco log of this kit and counts like the two shell monitors in rules/wazuh5/monitors.json. Settings: /etc/aisoc-session-guard.conf"""

import collections, datetime, glob, grp, ipaddress, json, os, pwd, re, shlex, signal, socket, subprocess, sys, time

CONF, STATE, GROUP, UNIT = (
    "/etc/aisoc-session-guard.conf",
    "/var/lib/aisoc-session-guard",
    "aisoc-locked",
    "aisoc-session-guard",
)
KEYS = {
    "mode": "watch",
    "lock_minutes": 60,
    "allow_users": "",
    "allow_from": "",
    "most_locks": 3,
    "silent_minutes": 30,
    "falco_log": "/var/log/falco/ai-agents.json",
    "log": "/var/log/aisoc-session-guard.json",
    "container": "host",
}  # used when a line is missing
WINDOW = 600  # seconds, as in the monitors
LIMIT = {"style": 4, "comment": 2}  # different commands of one account in this time, as in the monitors
SHELLS = {f"{d}/{n}" for d in ("/bin", "/usr/bin", "/usr/local/bin") for n in ("bash", "sh", "zsh", "dash", "ash", "busybox")}
SAY = {"style": "agent-style commands", "comment": "commands that start with a comment"}
LABEL = [f"echo{s}{q}{c}" for c in ("---", "===", "###") for s in (" ", "  ") for q in ("", '"', "'")]
BLOCK = [f"<<{s}{q}{w}" for w in ("py", "eof", "patch") for s in ("", " ") for q in ("'", '"')]
COMMENT = [f" -{x}c {q}# " for x in ("", "l") for q in ("", "'", '"')] + [" eval '# ", ' eval "# ']


def kinds(cmd):
    """The two Sigma rules proc_ai_shell_idiom and _comment. tests/test_ssh_inside.py checks that the answers are the same."""
    c = cmd.lower()
    sep = any(x in c for x in LABEL)
    code = "%{http_code}" in c
    merge = "2>&1" in c or "2>/dev/null" in c
    trim = re.search(r"[|] *(head|tail) +-(n *|c *)?[0-9]+", cmd)
    inl = re.search(r"python3? +(-c|- *<<|<<)", cmd)
    loop = re.search(r"for +[a-zA-Z_]+ +in ", cmd)
    lines = re.search(r"sed +-n +.?[0-9]+,[0-9]+p", cmd, re.S)
    label = sep and "-----begin" not in c and "-----end" not in c
    if (
        inl
        or lines
        or label
        or any(x in c for x in BLOCK)
        or sep
        and (code or trim or merge or loop)
        or code
        and (trim or merge or loop)
        or trim
        and merge
        or loop
        and (trim or merge)
    ):
        yield "style"
    if any(x in c for x in COMMENT):
        yield "comment"


class Tail:
    """New complete lines of a file. Follows log rotation. Starts at the end: old events never lock anybody."""

    def __init__(self, path):
        self.path, self.f, self.rest = path, None, b""
        self.open(True)

    def open(self, end=False):
        try:
            self.f = open(self.path, "rb")
            end and self.f.seek(0, 2)
        except OSError:
            self.f = None

    def lines(self):
        if not self.f:
            self.open()
            return []
        data = self.rest + self.f.read()
        *out, self.rest = data.split(b"\n")
        try:
            s = os.stat(self.path)
            new = s.st_ino != os.fstat(self.f.fileno()).st_ino or s.st_size < self.f.tell()
        except OSError:
            new = False  # between rename and create
        if new and not out:
            self.f.close()
            self.rest = b""
            self.open()
        return out


def read(p):
    try:
        return open(p, errors="replace").read()
    except OSError:
        return ""  # the process has ended


def do(*a, t=60):
    """Runs a program. An error becomes a return code: nothing here may stop the guard or the undo command."""
    try:
        return subprocess.run(
            a, capture_output=True, text=True, errors="replace", timeout=t, env={**os.environ, "LC_ALL": "C"}
        )
    except (OSError, subprocess.SubprocessError) as e:
        return subprocess.CompletedProcess(a, 127, "", str(e))


FIRST = int(
    (re.search(r"^UID_MIN\s+(\d+)", read("/etc/login.defs"), re.M) or [0, 1000])[1]
)  # smaller numbers are system accounts


def owned(uid):
    """All processes of this login, also after sudo or su. The kernel keeps loginuid from the login, and an ordinary user cannot change it any more. Services have none."""
    return [
        int(p)
        for p in os.listdir("/proc")
        if p.isdigit()
        and int(p) not in (1, os.getpid())
        and read(f"/proc/{p}/loginuid").strip() == str(uid)
        and not re.search(r"\) Z ", read(f"/proc/{p}/stat"))
    ]


def is_sshd(p):
    try:
        return re.search(r"/sshd(-session)?( \(deleted\))?$", os.readlink(f"/proc/{p}/exe")) and re.search(
            r"^Uid:\s+0\s", read(f"/proc/{p}/status"), re.M
        )
    except OSError:
        return False


def live(uid):
    """Where this account is connected from right now: the other end of the connections of its sshd processes that run as root. An ordinary account cannot fake this."""
    out = set()
    for p in owned(uid):
        if not is_sshd(p):
            continue
        try:
            inodes = {
                os.readlink(f"/proc/{p}/fd/{x}")[8:-1]
                for x in os.listdir(f"/proc/{p}/fd")
                if os.readlink(f"/proc/{p}/fd/{x}").startswith("socket:")
            }
        except OSError:
            continue
        for l in (read(f"/proc/{p}/net/tcp") + read(f"/proc/{p}/net/tcp6")).splitlines():
            r = l.split()
            if len(r) > 9 and r[9] in inodes and r[3] != "0A":
                h = r[2].split(":")[0]
                b = b"".join(bytes.fromhex(h[i : i + 8])[::-1] for i in range(0, len(h), 8))
                out.add(address(socket.inet_ntop(socket.AF_INET if len(b) == 4 else socket.AF_INET6, b)))
    return out


def address(s):
    a = ipaddress.ip_address(s.split("%")[0])
    return str(getattr(a, "ipv4_mapped", None) or a)


def logins(name):
    """Addresses of the logins of the last 10 minutes, or else of the newest login of the last 24 hours. Only lines that sshd itself wrote as root."""
    now, got = time.time(), []
    for l in do(
        "journalctl",
        "-q",
        "-r",
        "-n",
        "200",
        "-o",
        "json",
        "--since=-24h",
        "-g",
        f"^Accepted \\S+ for {re.escape(name)} from ",
        "_UID=0",
        "_COMM=sshd",
        "+",
        "_UID=0",
        "_COMM=sshd-session",
        t=5,
    ).stdout.splitlines():
        try:
            e = json.loads(l)
            m = re.match(r"Accepted \S+ for (\S+) from (\S+) port \d+ ssh2", e["MESSAGE"])
            m and m[1] == name and got.append((int(e["__REALTIME_TIMESTAMP"]) / 1e6, address(m[2])))
        except (ValueError, KeyError, TypeError):
            continue
    return {a for t, a in got if t > now - WINDOW} or {a for _, a in got[:1]}


# ---------- What would the RUNNING sshd do? ----------
def members():
    try:
        return set(grp.getgrnam(GROUP).gr_mem)
    except KeyError:
        return set()


def config_files(path="/etc/ssh/sshd_config", depth=0):
    """This file and all files that it includes."""
    out = [path]
    for l in read(path).splitlines() if depth < 16 else []:
        if m := re.match(r"\s*include[\s=]+(.+)", l, re.I):
            out += [
                y
                for x in shlex.split(m[1], comments=True)
                for f in sorted(glob.glob(os.path.join("/etc/ssh", x)))
                for y in config_files(f, depth + 1)
            ]
    return out


def sshd(user="nobody", addr="192.0.2.1", *more):
    """(settings that sshd finds in its files for this account and address, error text). Match blocks are included."""
    for _ in range(2):
        r = do("/usr/sbin/sshd", "-T", "-C", f"user={user},host={addr},addr={addr},laddr=127.0.0.1,lport=22", *more)
        m = re.search(r"Missing privilege separation directory: (/run/\S+)", r.stderr)
        if not m:
            break
        os.makedirs(
            m[1], 0o755, exist_ok=True
        )  # after a start of the server this folder can be missing until the first connection (ssh.socket)
    return (
        (r.stdout, "")
        if not r.returncode
        else ("", " ".join((r.stderr or r.stdout or "no answer").strip().splitlines()[-2:])[-300:])
    )


def stale():
    """Why the running sshd may not know its files, or nothing. sshd reads them only at a start or a reload, but sshd -T always reads the disk."""
    t, new = max(((os.stat(f).st_ctime, f) for f in config_files() if os.path.exists(f)), default=(0, ""))
    for u in ("ssh", "sshd"):
        o = do(
            "busctl",
            "get-property",
            "org.freedesktop.systemd1",
            f"/org/freedesktop/systemd1/unit/{u}_2eservice",
            "org.freedesktop.systemd1.Unit",
            "LoadState",
            "ActiveState",
            "StateChangeTimestamp",
        ).stdout.split()
        if len(o) == 6 and o[1] == '"loaded"' and o[3] not in ('"inactive"', '"failed"'):
            return (
                f"{new} was changed after the last start or reload of sshd. Run: systemctl reload {u}"
                if int(o[5]) / 1e6 < t
                else ""
            )
    if any(is_sshd(p) and re.search(r"\) \S 1 ", read(f"/proc/{p}/stat")) for p in os.listdir("/proc") if p.isdigit()):
        return "cannot find out when sshd read its files: it does not run as ssh.service or sshd.service, or D-Bus is missing"
    return ""  # sshd does not run now. It will read the files when it starts


def still_open(name, addrs=()):
    """Why a new login of this account would NOT be refused, or nothing."""
    if name not in members():
        return f"{name} is not in the group {GROUP}"
    for a in sorted(addrs) or ["192.0.2.1"]:
        c, err = sshd(name, a)
        if err:
            return "sshd -T says: " + err
        if not re.search(rf"^denygroups (.* )?{GROUP}( |$)", c, re.M):
            return f"sshd does not refuse the group {GROUP} for {name} from {a}. A Match block with its own DenyGroups line does this"
    return stale()


# ---------- Settings ----------
def settings():
    """(values, mistakes, warnings), one line each. It never stops: the undo command must work with every file. A line with a mistake keeps the default value."""
    C, bad, warn, at = dict(KEYS), [], [], {}
    try:
        text = open(CONF, errors="replace").read().replace("\0", "")
    except OSError as e:
        text = ""
        bad.append(f"cannot read {CONF}: {e.strerror}")
    for i, l in enumerate(text.splitlines(), 1):
        l = re.sub(r"(^|\s)[#;].*", "", l).strip()
        k, eq, v = (x.strip() for x in l.partition("="))
        k = k.lower()
        if not l:
            continue
        if not eq:
            bad.append(f"line {i}: '{l[:40]}' is not NAME = VALUE")
        elif k not in KEYS:
            bad.append(f"line {i}: there is no setting '{k}'. Known: {', '.join(KEYS)}")
        elif k in at:
            bad.append(f"line {i}: {k} is there twice, first in line {at[k]}")
        else:
            at[k] = i
            C[k] = v.strip("\"'")

    def wrong(k, text):
        bad.append(f"line {at.get(k, '?')}: {k} {text}")
        return KEYS[k]

    def number(k, low, high, kind):
        try:
            n = kind(C[k])
            ok = low <= n <= high
        except ValueError:
            ok = False
        return (
            n
            if ok
            else wrong(k, f"must be a {'whole ' if kind is int else ''}number from {low} to {high}, not '{C[k]}'")
        )

    mode = (
        C["mode"]
        if C["mode"] in ("watch", "act")
        else wrong(
            "mode", f"must be watch or act, not '{C['mode']}'. To switch the guard off, run: aisoc-session-guard off"
        )
    )
    users, nets = set(C["allow_users"].replace(",", " ").split()), []
    for x in C["allow_from"].replace(",", " ").split():
        try:
            n = ipaddress.ip_network(x, strict=False)
            nets.append(n)
            n.prefixlen or wrong("allow_from", f"{x} is the whole world: the guard would never lock anybody")
        except ValueError:
            wrong("allow_from", f"has '{x}'. This is no address and no network such as 192.0.2.64/28")
    for k in ("falco_log", "log"):
        if not C[k].startswith("/"):
            C[k] = wrong(k, f"must be a full path, not '{C[k]}'")
    if not C["container"]:
        C["container"] = wrong("container", "is empty. The normal value is host")
    known = {u for u in users if account(u)}
    warn += [
        f"line {at['allow_users']}: allow_users names '{u}', but this server has no such account. It is NOT protected"
        for u in sorted(users - known)
    ]
    return (
        {
            "mode": mode,
            "falco": C["falco_log"],
            "log": C["log"],
            "minutes": number("lock_minutes", 0.1, 10080, float),
            "users": users,
            "nets": nets,
            "container": C["container"],
            "most": number("most_locks", 1, 1000, int),
            "silent": number("silent_minutes", 0.1, 10080, float),
        },
        bad,
        warn,
    )


def account(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def lingering(C):
    """Accounts whose own services run without a login. The guard ends these services too."""
    return [
        u
        for u in sorted(os.listdir("/var/lib/systemd/linger") if os.path.isdir("/var/lib/systemd/linger") else [])
        if u not in C["users"] and account(u) and account(u).pw_uid >= FIRST
    ]


def cannot_act(C):
    """Reasons why act mode would be dangerous or useless, one line each. The guard then does not start."""
    if not os.path.isdir("/run/systemd/system"):
        return [
            "systemd does not run here. Without it, services that somebody restarted by hand would look like his session"
        ]
    out = []
    c, err = sshd()
    if err:
        out.append(SSHD_ERROR + err)
    else:
        try:
            grp.getgrnam(GROUP)
        except KeyError:
            out.append(f"the group {GROUP} is missing: groupadd -r {GROUP}")
        if not re.search(rf"^denygroups (.* )?{GROUP}( |$)", c, re.M):
            out.append(f"sshd does not refuse the group {GROUP}. Switch on sshd-ai-agents.conf first")
        if re.search(r"^usepam no", c, re.M):
            out.append(
                "sshd has UsePAM no. Then the server does not know which login a program belongs to, and the guard sees nothing"
            )
        if s := stale():
            out.append(s)
    if not any(account(u) for u in C["users"]):
        out.append("allow_users names no account of this server. At least one emergency account must always get in")
    for p in (CONF, C["falco"], os.path.dirname(C["falco"])):
        if os.path.exists(p) and (os.stat(p).st_uid or os.stat(p).st_mode & 0o022):
            out.append(f"other users can write to {p}. They could get anybody locked")
    return out


RULE = "AISOC AI-style shell command"  # the rule in protect/falco-ai-agents.yaml that this program lives from
SSHD_ERROR, NOTHING = "sshd -T says: ", (None, "", "<NA>")


class Guard:
    def __init__(self, C):
        self.C, self.seen, self.quiet, self.good, self.gaps, self.other = (
            C,
            collections.defaultdict(lambda: collections.defaultdict(dict)),
            {},
            False,
            collections.Counter(),
            collections.Counter(),
        )

    def say(self, action, **k):
        """One line for each action. No command text: it can hold passwords. The commands are in the Falco log."""
        l = json.dumps(
            {
                "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
                "program": UNIT,
                "action": action,
                "mode": self.C["mode"],
                **k,
            }
        )
        try:
            fd = os.open(self.C["log"], os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o640)
            os.write(fd, l.encode() + b"\n")
            os.close(fd)
        except OSError as e:
            print(
                f"cannot write to {self.C['log']} ({e.strerror}): {l}", file=sys.stderr, flush=True
            )  # a full disk must not stop the undo command

    def once(self, key, action, quiet=None, **k):
        if time.time() > self.quiet.get(key, 0):
            self.quiet[key] = time.time() + (quiet or self.C["minutes"]) * 60
            self.say(action, **k)

    def gap(self, key, reason, n=1):
        """Falco sends too little. A wrong setting shows in every event, so one bad event between good ones is not reported. One line a day."""
        self.gaps[key] += 1
        if self.gaps[key] >= (20 if self.good else n):
            self.once(key, "blind", 1440, reason=reason)

    def event(self, line):
        try:
            e = json.loads(line.decode(errors="replace"))
            rule, tags, f = str(e.get("rule")), e.get("tags") or [], e.get("output_fields") or {}
        except (ValueError, AttributeError):
            return
        if rule == "Falco internal: syscall event drop":
            return self.once("drop", "blind", reason=f"Falco lost {f.get('n_drops', '?')} events in one second")
        if "aisoc" not in tags:
            return (
                self.gap("tags", "Falco sends no tags. It needs json_include_tags_property: true")
                if rule == RULE and not tags
                else None
            )  # your own rules may have no tags
        if not f:
            return self.gap(
                "fields", "Falco sends no output_fields. It needs json_include_output_fields_property: true"
            )
        box, mine = (
            [str(f[k]) for k in ("container.name", "container.id") if f.get(k) not in NOTHING],
            self.C["container"],
        )
        if not box:
            return self.gap(
                "box", "Falco sends an empty container name. Its container plugin is missing or cannot work"
            )
        if mine not in box:
            self.other[box[0]] += (
                1  # on a server with containers this is normal, as long as the guard looks at the host
            )
            return (
                self.gap(
                    "name",
                    f"no event comes from the container '{mine}', only from: {', '.join(n for n, _ in self.other.most_common(5))}. Is the line 'container =' right?",
                    5,
                )
                if mine != "host" and not self.good
                else None
            )
        lack = [k for k in ("proc.cmdline", "user.loginuid", "user.uid") if f.get(k) in NOTHING]
        try:
            uid, runs = int(f["user.loginuid"]), int(f["user.uid"])
        except (KeyError, TypeError, ValueError):
            lack = lack or ["user.loginuid"]
        if not lack and runs == 0 and f.get("proc.exepath") in NOTHING:
            lack = ["proc.exepath"]
        if lack:
            return self.gap(
                "empty",
                f"Falco sends nothing in {' and '.join(lack)}. Install falco-session-guard.yaml and restart Falco",
            )
        self.good = True
        self.gaps.clear()
        now, cmd = time.time(), f["proc.cmdline"]
        if uid in (-1, 4294967295):
            return  # not from a login: a system service
        # A service that was taken over can write any loginuid into its own process, once. So only commands count that run as this login itself, or as root after sudo
        if runs not in (0, uid):
            return
        # su and sudo also run as root, for everybody, and a link can give them the name of a shell. So with root rights only a real shell counts
        if runs == 0 and uid != 0 and f["proc.exepath"] not in SHELLS:
            return
        try:
            born = datetime.datetime.fromisoformat(e["time"][:26].rstrip("Z") + "+00:00").timestamp()
        except (KeyError, ValueError):
            born = now
        for k in kinds(cmd):
            s = self.seen[uid][k]
            s[cmd.strip()[-60:]] = now
            [s.pop(t) for t, at in list(s.items()) if at < now - WINDOW]
            if len(s) >= LIMIT[k]:
                n = len(s)
                self.seen.pop(uid)
                return self.decide(uid, k, n, born)

    def locked(self):
        out = {}
        for n in os.listdir(STATE) if os.path.isdir(STATE) else []:
            try:
                out[n] = float(read(f"{STATE}/{n}"))
            except ValueError:
                out[n] = 0  # a broken file must not keep anybody out: the lock ends now
        return out

    def decide(self, uid, kind, n, t0):
        C = self.C
        what = {"uid": uid, "reason": f"{n} different {SAY[kind]} in {WINDOW // 60} minutes"}
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            return self.once(uid, "skipped", why="unknown account", **what)
        here = live(uid)
        what = {"user": name, **what}
        why = (
            "root is never locked"
            if uid == 0
            else "system account"
            if uid < FIRST or uid == 65534
            else "account is on the allow list"
            if name in C["users"]
            else ""
        )
        if (
            not why and C["nets"]
        ):  # every address must be on the list. Otherwise an attacker would be safe while the owner works at his desk
            here |= logins(name)
            on = [a for a in sorted(here) if any(ipaddress.ip_address(a) in x for x in C["nets"])]
            why = (
                f"address {on[0]} is on the allow list"
                if on and len(on) == len(here)
                else ""
                if here
                else "source address unknown, and there is an allow list for addresses"
            )
        if not why and C["mode"] == "act" and len(set(self.locked()) - {name}) >= C["most"]:
            why = f"{C['most']} accounts are locked already (most_locks). A person must look now"
        if why:
            return self.once(uid, "skipped", why=why, **{"from": sorted(here)}, **what)
        progs = sorted({read(f"/proc/{p}/comm").strip() for p in owned(uid)} - {""})
        until = time.time() + C["minutes"] * 60
        end = datetime.datetime.fromtimestamp(until, datetime.timezone.utc).isoformat(timespec="seconds")
        if C["mode"] == "watch":
            return self.once(
                uid, "would-lock", **{"from": sorted(here | logins(name))}, programs=progs, until=end, **what
            )
        os.makedirs(STATE, 0o700, True)
        open(f"{STATE}/{name}", "w").write(str(until))
        r = do("gpasswd", "-a", name, GROUP)
        gone = set()  # first the lock, then the end of the sessions
        for _ in range(100):  # again and again: a program can start new ones while we look
            left = owned(uid)
            for p in left:
                try:
                    os.kill(p, signal.SIGKILL)
                    gone.add(p)
                except ProcessLookupError:
                    pass
            if not left:
                break
            time.sleep(0.05)
        took = round(time.time() - t0, 2)
        here |= logins(name)
        error = f"gpasswd: {r.stderr.strip()[-200:]}" if r.returncode else "some programs did not end" if left else ""
        hole = "" if error else still_open(name, here)
        self.say(
            "failed" if error else "not-effective" if hole else "locked",
            **{"from": sorted(here)},
            programs=progs,
            ended=len(gone),
            seconds=took,
            until=end,
            **({"error": error or f"THE ACCOUNT CAN LOG IN AGAIN. {hole}"} if error or hole else {}),
            **self.services(name, uid),
            **what,
        )

    def services(self, name, uid):
        return (
            {
                "services": f"the services of this account (systemctl --user) were ended. After the unlock: systemctl start user@{uid}"
            }
            if os.path.exists(f"/var/lib/systemd/linger/{name}")
            else {}
        )

    def unlock(self, name, by):
        r = do("gpasswd", "-d", name, GROUP)
        if name in members():
            err = r.stderr.strip()[-200:]
            self.once(("unlock", name), "failed", user=name, by=by, error=err) if by == "time" else self.say(
                "failed", user=name, by=by, error=err
            )
            return False
        try:
            os.path.exists(f"{STATE}/{name}") and os.remove(f"{STATE}/{name}")
        except OSError as e:
            print(e, file=sys.stderr)
        p = account(name)
        more = self.services(name, p.pw_uid) if p else {}
        self.say("unlocked", user=name, by=by, **more)
        by == "command" and print(f"{name} can log in again.", *more.values())
        return True

    def expire(self):
        for n, t in self.locked().items():
            if t < time.time():
                self.unlock(n, "time") or time.sleep(5)
        return self.locked()

    def run(self, bad, warn):
        C = self.C
        while (stop := cannot_act(C)) and C["mode"] == "act" and not bad and stop[0].startswith(SSHD_ERROR):
            self.once("sshd", "failed", 1440, error=f"waiting, not watching: {stop[0]}")
            self.expire()
            time.sleep(5)  # for example a server that is still starting
        bad = bad + stop if C["mode"] == "act" else bad
        if bad:
            self.say("failed", error="not started: " + "; ".join(bad))
            print("Not started:", *bad, sep="\n  ", file=sys.stderr, flush=True)
            while self.expire():
                time.sleep(5)  # locks from before must still end
            sys.exit(3)
        warn = (
            warn
            + ["act mode would not start: " + x for x in stop]
            + [f"{u} has services that run without a login (linger). A lock ends them" for u in lingering(C)]
        )
        self.say("started", **({"warning": "; ".join(warn)} if warn else {}))
        print(f"watching {C['falco']}, mode {C['mode']}", flush=True)
        tail = Tail(C["falco"])
        heard = time.monotonic()
        while True:
            for l in tail.lines():
                self.event(l)
                heard = time.monotonic()
                self.quiet.pop("silent", None)
            self.expire()
            if not tail.f:
                self.once("file", "blind", 1440, reason=f"{C['falco']} is missing")
            elif time.monotonic() - heard > C["silent"] * 60:
                self.once(
                    "silent",
                    "blind",
                    1440,
                    reason=f"no line from Falco for {C['silent']:g} minutes. It should send a sign of life every 15 minutes (metrics in falco-session-guard.yaml). Look: systemctl status 'falco*'",
                )
            time.sleep(0.3)


def check(C, bad, warn):
    """Everything that can be found before the start."""
    stop = cannot_act(C)
    bad, warn = (
        (bad + stop, warn) if C["mode"] == "act" else (bad, warn + ["act mode would not start: " + x for x in stop])
    )
    warn += [
        f"{u} has services that run without a login (linger). A lock ends them, and nobody starts them again. Put {u} into allow_users"
        for u in lingering(C)
    ]
    if any(re.match(r"\s*match\b", l, re.I) for f in config_files() for l in read(f).splitlines()):
        warn += [
            f"the lock does not work for {p.pw_name}: a Match block of sshd has its own DenyGroups line. Add {GROUP} there"
            for p in pwd.getpwall()[:500]
            if FIRST <= p.pw_uid < 65534
            and p.pw_name not in C["users"]
            and not re.search(rf"^denygroups (.* )?{GROUP}( |$)", sshd(p.pw_name)[0], re.M)
        ]
    if not os.path.isdir(os.path.dirname(C["log"])):
        bad.append(f"the folder of log = {C['log']} is missing")
    if not os.path.isfile(C["falco"]):
        warn.append(f"{C['falco']} is missing. Falco does not write there yet")
    else:
        G = Guard({**C, "mode": "watch"})
        got = []
        G.say = lambda action, **k: got.append(k.get("reason")) if action == "blind" else None
        age = (time.time() - os.stat(C["falco"]).st_mtime) / 60
        with open(C["falco"], "rb") as f:
            f.seek(max(0, os.stat(C["falco"]).st_size - 500000))
            [G.event(l) for l in f.read().split(b"\n")]
        warn += [f"in the last lines of the Falco log: {x}" for x in got]
        if age > C["silent"]:
            warn.append(f"the last line in the Falco log is {age:.0f} minutes old. Does Falco run?")
        if not G.good and G.other and C["container"] == "host":
            warn.append(
                f"the Falco log has only events from containers ({', '.join(n for n, _ in G.other.most_common(5))}), none from the server itself. If people log in to one of them, write its name into 'container ='"
            )
    [print("MISTAKE ", x) for x in bad]
    [print("WARNING ", x) for x in warn]
    print(
        f"The guard does NOT start: {len(bad)} mistake(s)"
        if bad
        else f"The guard can start in {C['mode']} mode" + (f", with {len(warn)} warning(s)" if warn else "")
    )
    return bool(bad)


if __name__ == "__main__":
    a = sys.argv[1:] or ["help"]
    if a[0] not in ("check", "run", "status", "unlock", "off") or (a[0] == "unlock") != (len(a) == 2):
        sys.exit(__doc__)
    if os.geteuid():
        sys.exit("Please run as root.")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    C, bad, warn = settings()
    G = Guard(C)
    state = lambda: do("systemctl", "is-active", UNIT).stdout.strip() or "unknown"
    if a[0] == "check":
        sys.exit(check(C, bad, warn))
    if a[0] == "run":
        G.run(bad, warn)
    if a[0] == "unlock":
        if a[1] not in set(G.locked()) | members():
            sys.exit(f"{a[1]} is not locked. See: aisoc-session-guard status")
        sys.exit(0 if G.unlock(a[1], "command") else f"STILL LOCKED. By hand: gpasswd -d {a[1]} {GROUP}")
    if a[0] == "off":
        r = do("systemctl", "disable", "--now", UNIT)
        left = [
            n for n in sorted(set(G.locked()) | members()) if not G.unlock(n, "command")
        ]  # first the guard, so that it cannot lock again
        if left:
            sys.exit(f"STILL LOCKED: {', '.join(left)}. By hand: gpasswd -M '' {GROUP}")
        sys.exit(
            f"Nobody is locked, but the guard still runs: {r.stderr.strip()[-200:]}"
            if state() in ("active", "activating")
            else print("The guard is off. Nobody is locked.")
        )
    L = G.locked()
    for n, t in L.items():
        print(f"{n} is locked until {datetime.datetime.fromtimestamp(t):%d.%m.%Y %H:%M}")
        h = still_open(n)
        h and print("  NOT EFFECTIVE, the account can log in:", h)
    [
        print(
            f"{n} is in the group {GROUP}, and no time is set. This does not end by itself: aisoc-session-guard unlock {n}"
        )
        for n in sorted(members() - set(L))
    ]
    L or members() or print("Nobody is locked.")
    print(
        f"The guard is {state()}, mode {C['mode']}."
        + ("" if state() == "active" else " Locks do not end by themselves now.")
    )
    [print("MISTAKE in the settings, ", x) for x in bad]
