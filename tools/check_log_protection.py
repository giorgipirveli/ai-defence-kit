#!/usr/bin/env python3
"""Who could read, change or delete the logs and the protection settings of this server? Changes nothing. Run as root on the server:
  python3 check_log_protection.py [--log FILE_OR_FOLDER ...] [--user NAME ...]
It asks the kernel, once for every account: "may this user open or delete this file?" So folders, groups, access lists (ACL) and equal user numbers all count.
It looks at everything below the log folders, and at every folder above them up to "/": whoever may write into /srv can replace /srv/logs, even if /srv/logs is closed.
Each line begins with OK or FIX ("--" is only information). Exit code: 0 = nothing to fix, 1 = something to fix.
--root FOLDER looks at a server in a folder, for example a mounted disk or a container. It then leaves out the services and the running programs.
Not seen: accounts that come only from a directory service (LDAP), rights given by sudo rules, and what happens on the server that receives the logs.
So also look by hand: "id NAME" for such an account, and "sudo -l -U NAME" for everybody who may use sudo."""
import argparse, collections, fnmatch, glob, json, os, re, stat, subprocess, sys
a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
a.add_argument("--log", action="append", default=[], help="one more log file or folder"); a.add_argument("--user", action="append", default=[], help="look at these accounts only"); a.add_argument("--root", default=""); A = a.parse_args()
if os.geteuid(): sys.exit("Please run as root: only root can ask for other users.")
ROOT = A.root.rstrip("/"); P = lambda p: ROOT + p; read = lambda p: open(p, errors="replace").read(); bad = 0
# The logs of this kit first: name of the log -> usual places. Section 2 says which of them it did not find
KIT = {"web server": ["/var/log/nginx", "/var/log/apache2", "/var/log/httpd"], "web firewall": ["/var/log/ai-waf", "/var/log/modsecurity"], "fail2ban": ["/var/log/fail2ban.log"], "block keeper": ["/var/log/ai-block-keeper.log"], "session guard": ["/var/log/aisoc-session-guard.json"], "Falco": ["/var/log/falco"], "logins": ["/var/log/auth.log", "/var/log/secure"]}
LOGS = ["/var/log", *(p for v in KIT.values() for p in v), "/var/log/suricata", "/var/log/audit", "/var/log/journal", "/var/log/syslog", "/var/log/messages", "/var/log/kern.log", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/ossec/logs", *A.log]
SETTINGS = ["/etc/fail2ban", "/etc/falco", "/etc/audit", "/etc/suricata", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/nftables.conf", "/etc/nftables-egress.nft", "/etc/logrotate.conf", "/etc/logrotate.d", "/etc/systemd/system", "/etc/ssh", "/etc/cron.d", "/var/ossec/etc", "/usr/local/sbin", "/opt/splunkforwarder/etc/system/local"]
SECRET = ["/var/log/auth.log", "/var/log/secure", "/var/log/audit/*", "/var/log/falco/*", "/var/log/nginx/*", "/var/log/apache2/*", "/var/log/httpd/*", "/var/log/ai-waf/*", "/var/log/modsecurity/*", "/var/log/ai-block-keeper.log", "/var/log/aisoc-*", "/etc/fail2ban/filter.d/ai-*", *A.log, *(x + "/*" for x in A.log)]  # command lines, addresses, decoy names: not for every user
READERS = {"adm", "systemd-journal", "wazuh", "ossec", "splunk", "splunkfwd"}; LIKE_ROOT = {"docker", "lxd", "incus-admin", "disk"}; WEB = {"www-data", "nginx", "apache", "http", "httpd", "node", "tomcat"}
def line(ok, text, todo=""):
    global bad; bad += ok is False; print("OK  " if ok else "FIX " if ok is False else "--  ", text + (f"\n       -> {todo}" if todo and ok is False else ""))

# ---- accounts
users = [l.split(":") for l in read(P("/etc/passwd")).splitlines() if l.count(":") == 6]; groups = [l.split(":") for l in read(P("/etc/group")).splitlines() if l.count(":") == 3]
gname = {int(g[2]): g[0] for g in groups}; uname = collections.defaultdict(list); [uname[int(u[2])].append(u[0]) for u in users]
mine = lambda u: {int(u[3])} | {int(g[2]) for g in groups if u[0] in g[3].split(",")}
login = lambda u: u[6].rsplit("/", 1)[-1] not in ("nologin", "false", "sync", "halt", "shutdown", "git-shell")
who = [u for u in users if int(u[2]) and (u[0] in A.user if A.user else login(u) or u[0] in WEB)]; EVERY = ["every user", "", "65534", "65534", "", "", ""]
if set(A.user) - {u[0] for u in who}: sys.exit("no such account: " + ", ".join(sorted(set(A.user) - {u[0] for u in who})))
print("1. Accounts"); line(None, f"looked at: {', '.join(u[0] for u in who) or 'no account with a login'}, and a user without any rights")
for n, names in sorted(uname.items()):
    if len(names) > 1: line(False, f"the accounts {' and '.join(names)} have the same user number {n}. For the server they are one user", "give one of them another number, and change the owner of its files")
for u in who:
    g = sorted({gname.get(x, "") for x in mine(u)} & LIKE_ROOT)
    if g: line(False, f"{u[0]} is in the group {', '.join(g)}. This is the same as root: it can delete every log", f"gpasswd -d {u[0]} {g[0]}")

# ---- files
def real(p):  # where a link leads to, inside of --root
    for _ in range(40):
        parts = p[len(ROOT):].split("/"); done = ROOT
        for n, x in enumerate(parts[1:], 1):
            q = done + "/" + x
            if os.path.islink(q): t = os.readlink(q); p = os.path.normpath((ROOT + t if t.startswith("/") else os.path.join(done, t)) + "".join("/" + y for y in parts[n + 1:])); break
            done = q
        else: return p
    return p
def above(p): return [ROOT + "/".join(x[:n]) for x in [p[len(ROOT):].split("/")] for n in range(2, len(x))]  # /srv/a/b.log -> /srv, /srv/a
def tree(paths):
    """(the files and folders below these paths, all folders above them)"""
    out = []
    for p in paths:
        for q in glob.glob(P(p)) if any(c in p for c in "*?[") else [P(p.rstrip("/"))]:
            if os.path.lexists(q): out.append(q)
            t = real(q)
            if t != q and os.path.lexists(t): out.append(t)
            if os.path.isdir(t) and p != "/var/log": out += [os.path.join(d, x) for d, sub, files in os.walk(t) for x in sub + files]  # of /var/log only the listed files
    out += [t for q in out if os.path.islink(q) for t in [real(q)] if os.path.isfile(t) and t.startswith(ROOT + "/")]
    out = list(dict.fromkeys(out)); return out, [q for q in dict.fromkeys(x for p in out for x in above(p)) if q not in set(out)]
def ask(u, paths):
    """In a child process that gives up root and becomes this user: may I read, write, delete?"""
    r, w = os.pipe(); pid = os.fork()
    if not pid:
        try:
            os.close(r); os.setgroups(sorted(mine(u) if u is not EVERY else {65534})); os.setgid(int(u[3])); os.setuid(int(u[2])); out = []
            for p in paths:
                s = None
                try: s = os.lstat(p); top = os.stat(os.path.dirname(p) or "/")
                except OSError: out.append(0); continue  # not even visible
                kill = (os.access(os.path.dirname(p) or "/", os.W_OK | os.X_OK) or top.st_uid == int(u[2])) and (not top.st_mode & stat.S_ISVTX or int(u[2]) in (s.st_uid, top.st_uid)); link = stat.S_ISLNK(s.st_mode)
                out.append((not link and os.access(p, os.R_OK)) | (not link and (os.access(p, os.W_OK) or s.st_uid == int(u[2]))) * 2 | kill * 4)  # the owner can always give himself the right to write
            f = os.fdopen(w, "w"); f.write(json.dumps([int(x) for x in out])); f.close()
        finally: os._exit(0)
    os.close(w); t = os.fdopen(r).read(); os.waitpid(pid, 0)
    if not t: sys.exit(f"could not ask for {u[0]}")
    return json.loads(t)
def why(u, p):  # through which right: owner, group, everyone
    s = os.lstat(p)
    if u is not EVERY and s.st_uid == int(u[2]): return f"it is the owner, user number {s.st_uid}", f"chown root {p[len(ROOT):]}"
    if s.st_mode & 0o002: return "open to everyone", f"chmod o-w {p[len(ROOT):]}"
    if s.st_mode & 0o020 and u is not EVERY and s.st_gid in mine(u): return f"through the group {gname.get(s.st_gid, s.st_gid)}", f"chmod g-w {p[len(ROOT):]}"
    return "through an access list (ACL)", f"look with: getfacl {p[len(ROOT):]}"
def check(title, paths):
    print(f"\n{title}"); files, parents = tree(paths); found = collections.defaultdict(list); start = bad
    if not files: return line(None, "none of the usual places exists here. Name yours with --log")
    asked = files + parents; place = {p: i for i, p in enumerate(asked)}; everyone = ask(EVERY, asked); rights = [(EVERY, everyone)] + [(u, ask(u, asked)) for u in who]
    webdirs = tuple({x + "/" for p in KIT["web server"] for x in (p, real(P(p))[len(ROOT):])})
    for u, r in rights:
        for i, p in enumerate(asked):
            n = r[i] & ~everyone[i] if u is not EVERY else r[i]; short = p[len(ROOT):]; folder = os.path.isdir(p) and not os.path.islink(p); top = os.path.dirname(p)
            if i >= len(files):  # a folder above the logs. Only one question counts: may this account put another folder in its place?
                if n & 4: reason, todo = why(u, top or "/"); found["bad", u[0], "move away or replace the whole folder", f"folder {top[len(ROOT):] or '/'}: {reason}", todo].append(short)
                continue
            if n & 2:
                reason, todo = why(u, p); own = u[0] in WEB and short.startswith(webdirs) and not folder
                found["web" if own else "bad", u[0], "add and delete files in" if folder else "change", reason, todo].append(short)
            if n & 4 and not (place.get(top, len(files)) < len(files) and r[place[top]] & 2): reason, todo = why(u, top or "/"); found["bad", u[0], "delete", f"folder {top[len(ROOT):] or '/'}: {reason}", todo].append(short)
            if n & 1 and not n & 2 and not folder and any(fnmatch.fnmatch(short, x) for x in SECRET) and not {gname.get(g) for g in (mine(u) if u is not EVERY else ())} & READERS and not (u[0] in WEB and "/ai-" not in short): found["bad", u[0], "read", "passwords, addresses or decoy names can be in it", f"chmod o-r {short}"].append(short)
    for (kind, name, verb, reason, todo), ps in found.items():
        if len(ps) > 1 and todo.startswith("ch"): todo = todo.rsplit(" ", 1)[0] + " " + " ".join(ps[:3] if not verb.startswith(("delete", "move")) else [todo.rsplit(" ", 1)[1]]) + (" ..." if len(ps) > 3 and not verb.startswith(("delete", "move")) else "")
        text = f"{name} can {verb} {', '.join(ps[:3])}{f' and {len(ps) - 3} more' if len(ps) > 3 else ''} ({reason})"
        if kind == "web": line(None, f"{text}. The web server sets this itself, so only a copy on another server is safe")
        else: line(False, text, todo)
    if bad == start: line(True, f"{len(files)} files and folders, and {len(parents)} folders above them: no checked account can change, delete or replace them, or read the secret ones")
check("2. Log files", LOGS)
gone = [n for n, v in KIT.items() if not any(os.path.isfile(real(P(p))) or any(f for _, _, f in os.walk(real(P(p)))) for p in v)]
if gone: line(None, f"not found in the usual place, so NOT looked at: the log of {', '.join(gone)}. You use it, but it is in another folder? Name it with --log")
check("3. Settings of the protection", SETTINGS)
for f in glob.glob(P("/etc/logrotate.d/*")) + [P("/etc/logrotate.conf")]:  # wrong rights would come back with the next rotation
    m = re.search(r"^\s*create\s+0?\d?\d([2367])\b.*", read(f), re.M) if os.path.isfile(f) else None
    if m: line(False, f"{f[len(ROOT):]}: '{m[0].strip()}' makes every new log file writable for all users", "write: create 0640 root adm")

# ---- does a copy leave the server?
print("\n4. Copy on another server")
if ROOT: active = lambda unit: None
else:
    def active(unit):
        s = dict(l.split("=", 1) for l in subprocess.run(["systemctl", "show", unit, "-p", "LoadState,ActiveState,UnitFileState"], capture_output=True, text=True).stdout.splitlines() if "=" in l)
        return None if s.get("LoadState") in (None, "not-found", "masked") and s.get("LoadState") != "masked" else s.get("ActiveState") == "active"
sent, senders = [], []
for f in glob.glob(P("/var/ossec/etc/ossec.conf")) + glob.glob(P("/var/ossec/etc/shared/agent.conf")):
    t = re.sub(r"<!--.*?-->", "", read(f), flags=re.S); sent += [x.strip() for x in re.findall(r"<location>([^<]+)</location>", t)]
    m = re.search(r"<address>([^<]+)</address>", t)
    if m: senders.append(("wazuh-agent", f"the Wazuh agent sends to {m[1].strip()}"))
t = "\n".join(re.sub(r"^\s*#.*", "", read(f), flags=re.M) for f in [P("/etc/rsyslog.conf"), *glob.glob(P("/etc/rsyslog.d/*.conf"))] if os.path.isfile(f))
if re.search(r"^\s*[^\s#]+\s+(-?@@?|:omrelp:)[\w\[(]|type=\"om(fwd|relp)\"", t, re.M): senders.append(("rsyslog", "rsyslog sends system logs to another server")); sent += ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/kern.log"]
sent += re.findall(r'File="([^"]+)"', t) if "imfile" in t else []
for f in glob.glob(P("/opt/splunkforwarder/etc/**/inputs.conf"), recursive=True): sent += re.findall(r"^\[monitor://([^\]]+)\]", read(f), re.M)
if os.path.exists(P("/opt/splunkforwarder/etc/system/local/outputs.conf")): senders.append(("SplunkForwarder", "the Splunk forwarder has a target"))
other = [n for n in ("filebeat", "vector", "fluent-bit", "promtail", "alloy", "elastic-agent", "systemd-journal-upload") if os.path.exists(P(f"/etc/{n}")) or os.path.exists(P(f"/etc/systemd/{n.removeprefix('systemd-')}.conf")) and active(n)]
if not senders and not other: line(False, "no program that sends logs to another server was found. Somebody who becomes root can delete everything", "install the Wazuh agent, or send with rsyslog or a Splunk forwarder")
for unit, text in senders: x = active(unit); line(x is not False, text + (", but it does not run" if x is False else ""), f"systemctl enable --now {unit}")
for n in other: line(None, f"{n} is installed. Check by hand which files it sends")
covers = lambda pat, f: fnmatch.fnmatch(f, pat) or f.startswith(pat.rstrip("/") + "/")
if senders and not other:
    for p in ["/var/log/nginx/*.json*", "/var/log/falco/*.json", "/var/log/suricata/eve.json", "/var/log/fail2ban.log", "/var/log/auth.log", "/var/log/secure", "/var/log/audit/audit.log", "/var/log/aisoc-session-guard.json", "/var/log/ai-waf/*.json*", "/var/log/modsecurity/audit.json", "/var/log/ai-block-keeper.log", *A.log]:
        for f in glob.glob(P(p)):
            if os.path.isfile(f): short = f[len(ROOT):]; ok = any(covers(s, short) for s in sent); line(ok, f"{short} is {'' if ok else 'NOT '}in the list of files that are sent", f"add it to the settings of {senders[0][0]}")

# ---- services and running programs
if not ROOT:
    print("\n5. Services")
    for n, units in {"fail2ban": ["fail2ban"], "Falco": ["falco-modern-bpf", "falco-bpf", "falco-kmod", "falco"], "auditd": ["auditd"], "rsyslog": ["rsyslog"], "Suricata": ["suricata"], "Wazuh agent": ["wazuh-agent"], "outbound filter": ["egress-guard"], "watchdog of the blocks": ["ai-watchdog.timer"], "session guard": ["aisoc-session-guard"], "block keeper": ["ai-block-keeper"], "closed application port": ["ai-app-port"], "filter against calls from the server itself": ["local-guard"]}.items():
        st = [(u, active(u)) for u in units]; run = [u for u, x in st if x]; have = [u for u, x in st if x is not None]
        line(True, f"{n} runs") if run else line(False, f"{n} is installed but does not run", f"systemctl status {have[0]}") if have else line(None, f"{n} is not installed as a service")
    gone = collections.Counter()
    for f in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            t = os.readlink(f)
            if t.endswith(" (deleted)") and any(covers(x, t[:-10]) for x in LOGS): gone[t[:-10], read(f"/proc/{f.split('/')[2]}/comm").strip()] += 1
        except OSError: pass  # the program has ended
    for (f, prog) in gone: line(False, f"{prog} still writes into {f}, but this file was deleted", f"find out who deleted it. The content is still in /proc/PID/fd until {prog} restarts: copy it first")
    if not gone: line(True, "no program writes into a deleted log file")
print(f"\n{bad} to fix." if bad else "\nNothing to fix in what this program checks. What it does not see: --help"); sys.exit(bad > 0)
