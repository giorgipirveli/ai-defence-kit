#!/usr/bin/python3
"""Checks every minute that the blocks are really in the kernel, and repairs them:
  - the outbound filter of nftables-egress.nft (only if egress-guard.service is enabled)
  - the closed door behind the web firewall, waf/app-port.nft (only if ai-app-port.service is enabled)
  - the filter against calls from the server itself, nftables-local.nft (only if local-guard.service is enabled, see AT BOOT in nftables-egress.nft)
  - the addresses that fail2ban has blocked with nftables

Why: "systemctl reload nftables" deletes all of them without a message. fail2ban still reports the address as banned, but it can connect again.

Install (as root):   install -m 755 ai-watchdog.py /usr/local/sbin/ai-watchdog && ai-watchdog --install
Only look:           ai-watchdog --dry-run           Read the log:   journalctl -t ai-watchdog
Pause:               systemctl stop ai-watchdog.timer              Remove:   ai-watchdog --remove

PAUSE IT FIRST when you switch off a block by hand. Otherwise the block comes back within about a minute.
To set one address free, use "fail2ban-client unban ADDRESS". The watchdog accepts that.
Together with the block keeper (docs/block-keeper.md): both work side by side. But when the watchdog restarts fail2ban, the block keeper reports
"stopped", and that alert (medium) comes too. An ai-watchdog-repaired line in the same minute explains it. Still find out who removed the block.

Log lines start with one of these words. Make an alert for the first three:
  ai-watchdog-repaired   a block was missing and is back. Find out who removed it
  ai-watchdog-failed     a block is missing and the repair did not help
  ai-watchdog-warning    something needs a person: fail2ban does not run, or a filter is loaded but does not block, or nobody would bring it back
  ai-watchdog-ok         all is well. Written once a day, after a restart and after a problem. No line for a day: the watchdog does not run
The lines "ai-watchdog-ok item=alive" are not from this program. cron writes them as a sign of life of the server: docs/silence-alarm.md

What it does not do: it does not start fail2ban if somebody stopped it, and it does not restart it if "fail2ban-client -t" finds an error in the settings.
It does not check blocks inside nginx or made with iptables (it names these jails). sshd often blocks with iptables: set "banaction = nftables" for it.
It cannot see that a block has no effect, for example behind a proxy. Only a real connection that fails proves a block. Root can stop it."""

import json, os, re, subprocess, sys, time

STATE, UNITS, SELF = "/run/ai-watchdog/state.json", "/etc/systemd/system/ai-watchdog.", "/usr/local/sbin/ai-watchdog"
FILTERS = {
    "outbound-filter": ("egress-guard.service", "egress_guard", "output", ("reject",)),
    "app-port": ("ai-app-port.service", "ai_app_port", "prerouting", ("drop", "reject")),
    "local-guard": ("local-guard.service", "local_guard", "output", ("reject",)),
}  # name: unit, table, hook
SERVICE = f"""[Unit]
Description=Check that the filters and the fail2ban blocks of this kit are in the kernel
[Service]
Type=oneshot
ExecStart={SELF}
SyslogIdentifier=ai-watchdog
RuntimeDirectory=ai-watchdog
RuntimeDirectoryPreserve=yes
TimeoutStartSec=170
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
"""
TIMER = """[Unit]
Description=Run ai-watchdog every minute
[Timer]
OnCalendar=minutely
AccuracySec=5s
[Install]
WantedBy=timers.target
"""


def run(*a):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def kernel():
    """(all nftables objects, the same as text). Stops if nft gives no answer: then nobody knows what is blocked."""
    c, o = run("nft", "-j", "list", "ruleset")
    if c:
        raise RuntimeError("nft does not answer: is the package nftables installed, and are you root?")
    return json.loads(o)["nftables"], o


def filter_in_kernel(unit, table, hook, words):
    on = run("systemctl", "is-enabled", unit)[1].strip() == "enabled"
    try:
        mine = [v for o in kernel()[0] for v in o.values() if isinstance(v, dict) and v.get("table") == table]
    except RuntimeError:
        if on:
            raise
        mine = []
    if not on:
        return (
            ("warning", f"table {table} is loaded, but {unit} is not enabled: nobody brings it back")
            if mine
            else ("skip", f"{unit} is not enabled")
        )
    if not any(v.get("hook") == hook for v in mine):
        return "missing", f"table {table} is not in the kernel"
    if all(any(w in e for v in mine for e in v.get("expr", [])) for w in words):
        return (
            "ok",
            f"table {table} is in the kernel (not checked: is it the right port?)"
            if table == "ai_app_port"
            else f"table {table} is in the kernel",
        )
    return "warning", f"table {table} is loaded but does not block: watch mode, or its blocking rules were removed"


def fail2ban():
    if run("fail2ban-client", "ping")[0]:
        return (
            ("warning", "fail2ban is enabled but does not run")
            if run("systemctl", "is-enabled", "fail2ban")[1].strip() == "enabled"
            else ("skip", "fail2ban is not in use")
        )
    jails = {
        j: set(re.sub(r".*Banned IP list:", "", run("fail2ban-client", "status", j)[1], flags=re.S).split())
        for j in re.sub(r".*Jail list:", "", run("fail2ban-client", "status")[1], flags=re.S).replace(",", " ").split()
    }
    # A jail in watch mode has no action, and some jails block at another place. Only blocks made with nftables are compared.
    rest = {j: b for j, b in jails.items() if b}
    jails = {j: b for j, b in rest.items() if "nftables" in run("fail2ban-client", "get", j, "actions")[1]}
    rest = ", ".join(sorted(set(rest) - set(jails)))
    rest = f". NOT CHECKED, because they do not block with nftables (or only watch): jails {rest}" if rest else ""
    if not jails:
        return "ok", "fail2ban runs, it blocks no address with nftables now" + rest
    (objects, text), sets = kernel(), {}  # sets: jail, then [addresses in the kernel, is a set full?]
    for s in (o["set"] for o in objects if "set" in o):
        m = re.match(r"addr6?-set-(.+)", s["name"])
        if not m or f'"@{s["name"]}"' not in text:
            continue  # a set without a rule blocks nobody
        e = [x["elem"]["val"] if isinstance(x, dict) and "elem" in x else x for x in s.get("elem", [])]
        have = sets.setdefault(m[1], [set(), False])
        have[0] |= {
            x if isinstance(x, str) else f"{x['prefix']['addr']}/{x['prefix']['len']}" if "prefix" in x else str(x)
            for x in e
        }
        have[1] |= len(e) >= s.get("size", 1 << 30)
    lost, total, all_sets = {}, 0, set().union(*(h for h, _ in sets.values()))
    for jail, banned in jails.items():
        have, full = sets.get(jail) or [all_sets, False]
        total += len(banned & have)  # a jail with its own set name: look in all sets
        if banned - have and not full:
            lost[jail] = len(banned - have)  # full: the limit "max" of the jail is reached, that is on purpose
    if lost:
        return "missing", "blocked addresses are not in the kernel: " + ", ".join(
            f"{j} {n}" for j, n in sorted(lost.items())
        )
    return "ok", f"{total} fail2ban blocks are in the kernel" + rest


CHECKS = {
    **{k: (lambda v=v: filter_in_kernel(*v), v[0]) for k, v in FILTERS.items()},
    "fail2ban": (fail2ban, "fail2ban.service"),
}


def main():
    dry = "--dry-run" in sys.argv
    try:
        old = json.load(open(STATE))
    except (OSError, ValueError):
        old = {}
    new, bad = dict(old), False

    def say(word, item, text):
        """Every repair and failure is written. The other words only when something changed, and once a day."""
        key = [word, text if word != "ok" else "", time.strftime("%F")]
        if dry or word == "repaired" or old.get(item) != key:
            print(
                ("<5>" if word == "ok" else "<4>") * ("JOURNAL_STREAM" in os.environ)
                + f"ai-watchdog-{word} item={item} {text}",
                flush=True,
            )
        new[item] = key

    for item, (check, unit) in CHECKS.items():
        try:
            state, text = check()
            if state == "missing" and not dry:
                time.sleep(3)
                state, text = check()  # a block may be on its way right now
            if state == "missing" and not dry:
                bad = True
                if time.time() - old.get(item + "-failed", 0) < 900:
                    say("failed", item, f"{text}. The last repair did not help, next try after 15 minutes")
                    continue
                # "restart", not "reload": a reload of fail2ban does not bring lost blocks back. systemctl, because a fail2ban started from here would end together with this check.
                if item == "fail2ban" and run("fail2ban-client", "-t")[0]:
                    say(
                        "failed",
                        item,
                        f"{text}. NOT restarted: its settings on the disk have an error (see fail2ban-client -t), and most errors stop it from starting again. Correct them, then the next run repairs the blocks",
                    )
                    continue
                run("systemctl", "reset-failed", unit)
                code = run("systemctl", "restart", unit)[0]
                time.sleep(4)
                t = time.time()  # fail2ban needs a moment to read its blocks from the disk
                while (now := check())[0] != "ok" and time.time() - t < 10:
                    time.sleep(1)
                if now[0] == "ok" and "no address with nftables" in now[1]:
                    say(
                        "failed",
                        item,
                        f"{text}. Restarted {unit}, but fail2ban has forgotten these addresses (is dbfile switched off?). They are free",
                    )
                elif now[0] == "ok":
                    say("repaired", item, f"{text}. Restarted {unit}: {now[1]}")
                    new.pop(item + "-failed", None)
                else:
                    say("failed", item, f"{text}. Restarted {unit} (exit code {code}), but: {now[1]}")
                    new[item + "-failed"] = time.time()
            elif state != "skip" or dry:
                say(state, item, text)
                bad |= state != "ok" and state != "skip"
        except Exception as e:
            say("failed", item, f"the check itself failed: {e}")
            bad = True
    if not dry:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        json.dump(new, open(STATE, "w"))
    return bad and dry


def setup(on):
    if os.path.realpath(__file__) != SELF and on:
        sys.exit(f"First: install -m 755 {__file__} {SELF}   Then: ai-watchdog --install")
    if on:
        for k, t in (("service", SERVICE), ("timer", TIMER)):
            open(UNITS + k, "w").write(t)
        return max(run("systemctl", "daemon-reload")[0], run("systemctl", "enable", "--now", "ai-watchdog.timer")[0])
    run("systemctl", "disable", "--now", "ai-watchdog.timer")
    for f in (UNITS + "service", UNITS + "timer", SELF):
        if os.path.exists(f):
            os.remove(f)
    return run("systemctl", "daemon-reload")[0]


if __name__ == "__main__":
    if set(sys.argv[1:]) - {"--dry-run", "--install", "--remove"}:
        sys.exit(__doc__)
    sys.exit(setup("--install" in sys.argv) if {"--install", "--remove"} & set(sys.argv) else main())
