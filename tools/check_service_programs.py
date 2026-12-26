#!/usr/bin/env python3
"""Which programs does a web service start? Reads only, changes nothing. Run as root on the server.
BEFORE you switch on protect/no-shell:   check_service_programs.py nginx.service [--days 14] [--watch MINUTES] [--code /var/www/html]
AFTER you switched it on:                check_service_programs.py nginx.service --after
Exit code: 0 = nothing in the way (or: protection is on), 1 = read the report first (or: protection is NOT on)."""
import argparse, collections, glob, gzip, os, re, socket, subprocess, sys, time
a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
a.add_argument("unit"); a.add_argument("--days", type=float, default=14); a.add_argument("--watch", type=float, default=0, metavar="MINUTES"); a.add_argument("--code", action="append", default=[])
a.add_argument("--after", action="store_true"); a.add_argument("--audit-log", default="/var/log/audit/audit.log*"); A = a.parse_args()
read = lambda p: open(p, errors="replace").read()
def show(*props): return dict(l.split("=", 1) for l in subprocess.run(["systemctl", "show", A.unit, "-p", ",".join(props)], capture_output=True, text=True).stdout.splitlines() if "=" in l)
def tryread(f, *x):
    try: return f(*x)
    except OSError: return None  # the process has ended
if os.geteuid(): sys.exit("Please run as root: other users cannot see the programs of a service.")
U = show("MainPID", "ControlGroup", "IPAddressDeny", "IPAddressAllow", "ExecStartPost"); MAIN = U.get("MainPID", "0"); CG = "/sys/fs/cgroup" + U.get("ControlGroup", "")
if MAIN == "0": sys.exit(f"{A.unit} is not running. Start it first.")
version = int(re.search(r"\d+", subprocess.run(["systemctl", "--version"], capture_output=True, text=True).stdout)[0])
def pids(): return {p for d, _, f in os.walk(CG) if "cgroup.procs" in f for p in (tryread(read, d + "/cgroup.procs") or "").split()}
uid = lambda p: (re.search(r"^Uid:\s+\d+\s+(\d+)", tryread(read, f"/proc/{p}/status") or "", re.M) or [0, None])[1]
OWN = os.readlink(f"/proc/{MAIN}/exe").replace(" (deleted)", ""); LIBDIR = r"/usr/lib64|/usr/lib/[a-z0-9_]+-linux-gnu|/usr/lib/php|/usr/lib/python3[.\d]*"

if A.after:
    # A program can start only from a mount without noexec. The kernel lists the mounts of the service in mountinfo
    mounts = {}
    for l in read(f"/proc/{MAIN}/mountinfo").splitlines(): f = l.split(); mounts[f[4].replace("\\040", " ")] = "noexec" not in f[5].split(",")
    def startable(path):
        while path not in mounts: path = os.path.dirname(path)
        return mounts[path]
    left, own, me = [], [], {uid(p) for p in pids()} - {None, "0"}
    def mine(p): s = os.lstat(p); return not os.path.islink(p) and (str(s.st_uid) in me and s.st_mode & 0o200 or s.st_mode & 0o002)
    for m, ok in mounts.items():
        if not ok or m.startswith(("/proc", "/sys", "/dev")): continue
        if m == "/": print("The whole disk can still start programs."); break
        top = f"/proc/{MAIN}/root{m}"
        own += [m] if mine(top) else [x.split("/root", 1)[1] for x, _, _ in os.walk(top) if mine(x)][:3]  # the service could put a program there
        for p in [top] if os.path.isfile(top) else (os.path.join(d, x) for d, _, fs in os.walk(top) for x in fs):
            real = p.split("/root", 1)[1]
            if ".so" not in real and os.path.isfile(p) and not os.path.islink(p) and os.stat(p).st_mode & 0o111 and startable(real):
                h = open(p, "rb").read(4096)
                if h[:2] == b"#!" and startable(os.path.realpath(h[2:].split()[0].decode(errors="replace"))) or h[:4] == b"\x7fELF" and (b"/ld-" in h or h[16] == 2): left.append(real)
    # A process of the same user without protection is a side door around the protection, because both have the same rights
    def opened(p): r = [l.split()[5] for l in (tryread(read, f"/proc/{p}/mountinfo") or "").splitlines() if l.split()[4] == "/"]; return r and "noexec" not in r[-1].split(",")
    doors = sorted({re.sub(r".*/", "", (tryread(read, f"/proc/{p}/cgroup") or "").strip()) for p in os.listdir("/proc") if p.isdigit() and uid(p) in me and p not in pids() and opened(p)})
    st = read(f"/proc/{MAIN}/status"); shells = [x for x in ("/bin/sh", "/bin/bash", "/usr/bin/perl", "/usr/bin/python3", "/usr/bin/curl", "/usr/bin/wget") if os.path.exists(x)]
    bad = [x for x in shells if startable(os.path.realpath(x)) and os.path.realpath(x) != OWN] + [x for x in left if re.search(r"/(sh|dash|bash|busybox|perl|curl|wget)$", x)]
    checks = {"Shells and download tools cannot start": not bad and not mounts["/"], "Files that the service writes cannot start" + (f": NOT true for {', '.join(own[:5])}" if own else ""): not own and not any(map(startable, ("/tmp", "/var/tmp", "/dev/shm"))), "No other process of the same user is unprotected" + (f": NOT true for {', '.join(doors)}" if doors else ""): not doors, "No new rights (NoNewPrivileges)": "NoNewPrivs:\t1" in st, "System call filter is on": "Seccomp:\t2" in st}
    if "noexec" in U.get("ExecStartPost", ""): checks[f"The lock line works: {OWN} cannot start again" + (". NOT true: compare the path in that line with this one" if startable(OWN) else "")] = not startable(OWN)
    if "192.0.2.10" in U.get("IPAddressAllow", ""): checks["IPAddressAllow has your own addresses: NOT true, the example 192.0.2.10 is still there. The database may be cut off"] = False
    for k, v in checks.items(): print("  yes " if v else "  NO  ", k)
    print("  yes " if U.get("IPAddressDeny") else "  -   ", "Address filter in the settings (this is the second step. nginx has none)")
    if mounts["/"] and version < 248: print(f"systemd {version} is too old. It ignores NoExecPaths without an error.")
    if bad: print("Can still start:", ", ".join(sorted(set(bad))))
    if not mounts["/"]: print(f"Programs that this service can still start: {len(left)}" + "".join(f"\n    {x}" for x in left[:15]))
    if startable(OWN) and not mounts["/"]: print(f"Its own program {OWN} can start again. Normal for nginx and PHP-FPM. For Python and Node, the lock lines are missing or did not work.")
    print("RESULT", "protection is ON" if all(checks.values()) else "protection is NOT ON"); sys.exit(not all(checks.values()))

todo, users = [], {uid(p) for p in pids()} - {None}; workers = users - {"0"} or users
print(f"{A.unit}: program {OWN}, users {', '.join(sorted(users))}, systemd {version}")
if version < 248: todo.append("systemd is older than 248: it ignores NoExecPaths. Do not use protect/no-shell here.")
if workers == {"0"}: todo.append("The whole service runs as root. Give it its own user first.")

def servers():
    """Other computers that the user of the service is connected to right now. Connections to a port that is open here come from visitors."""
    rows = [l.split() for f in ("tcp", "tcp6") for l in (tryread(read, f"/proc/{MAIN}/net/{f}") or "").splitlines()[1:]]; here = {r[1].split(":")[1] for r in rows if r[3] == "0A"}; out = set()
    for r in rows:
        h, port = r[2].split(":"); b = b"".join(bytes.fromhex(h[i:i+8])[::-1] for i in range(0, len(h), 8)); b = b[12:] if b[:12] == b"\0" * 10 + b"\xff\xff" else b
        ip = socket.inet_ntop(socket.AF_INET if len(b) == 4 else socket.AF_INET6, b)
        if r[3] in ("01", "02") and r[7] in workers and r[1].split(":")[1] not in here and not ip.startswith("127.") and ip != "::1": out.add(f"{ip} port {int(port, 16)}")
    return out
peers = servers()

print("\n1. Lines in the unit that start other programs")  # the drop-ins for nginx and PHP already replace these
paths = lambda *names: {re.search(r"path=(\S+)", v)[1] for v in re.findall(r"\{[^}]*\}", " ".join(show(*[f"Exec{x}" for x in names]).values())) if "path=" in v}
unit = paths("StartPre", "StartPost", "Reload", "Stop", "StopPost"); script = [x for x in paths("Start") if re.search(r"/(npm|npx|yarn|pnpm)$", x) or (tryread(lambda p: open(p, "rb").read(2), x) or b"") == b"#!" and re.search(r"/(ba|da|z|k)?sh\b|/env (ba|da)?sh\b", (tryread(read, x) or "").split("\n")[0])]
if script: todo.append(f"The service starts through a script or npm ({script[0]}). That is blocked later. Write the real program into ExecStart, for example {OWN}. Do not allow /bin/sh.")
[print("  ", x) for x in sorted(unit) if os.path.realpath(x) != OWN] or print("   none")
print("   The drop-ins for nginx and PHP already replace the usual lines. For your own service put a + in front of the program, but never in front of ExecStart.")

print(f"\n2. Programs in the audit log, last {A.days:g} days, for user {', '.join(sorted(workers))}")
seen, first, total, since = collections.Counter(), None, 0, time.time() - A.days * 86400
for f in sorted(glob.glob(A.audit_log)):
    for l in (gzip.open(f, "rt", errors="replace") if f.endswith(".gz") else open(f, errors="replace")):
        if not l.startswith(("type=SYSCALL", "node=")) or "type=SYSCALL" not in l: continue
        g = dict(re.findall(r"(\w+)=(\"[^\"]*\"|\S+)", l.split("\x1d")[0])); t = float(re.search(r"audit\((\d+\.\d+)", l)[1])
        if (g.get("arch"), g.get("syscall")) not in {("c000003e", "59"), ("c000003e", "322"), ("c00000b7", "221"), ("c00000b7", "281")} and not re.search(r"SYSCALL=execve", l): continue
        total += 1; first = min(first or t, t)
        if t < since or g.get("success") != "yes" or g.get("euid") not in workers: continue
        exe = g.get("exe", "?"); exe = exe.strip('"') if exe[0] == '"' else bytes.fromhex(exe).decode(errors="replace") if re.fullmatch(r"([0-9A-F]{2})+", exe) else exe
        seen[exe, g.get("comm", "").strip('"')] += 1
if not total:
    todo.append("The audit log knows nothing about program starts, so this check cannot look back. Do step 2 of the report, wait, run it again.")
    print("   No program starts in the log. Switch recording on (package auditd), wait one or two weeks, then run this again:")
    for u in sorted(workers): print(f"     auditctl -a always,exit -F arch=b64 -S execve,execveat -F euid={u} -k web-programs    (until the next restart)")
else: print(f"   The log reaches back {(time.time() - first) / 86400:.1f} days. Jobs that run less often are not in it.")
for (exe, comm), n in seen.most_common(30): print(f"   {n:6}  {exe}  ({comm})")

live = collections.Counter({tryread(os.readlink, f"/proc/{p}/exe"): 1 for p in pids()})
if A.watch:
    known, end, tick = pids(), time.time() + A.watch * 60, 0
    while time.time() < end:
        if time.time() > tick: peers |= servers(); tick = time.time() + 1
        for p in pids() - known:
            e = tryread(os.readlink, f"/proc/{p}/exe")
            if e and e != OWN: live[e] += 1; known.add(p)
        time.sleep(0.005)
live = {k: v for k, v in live.items() if k and k != OWN}
print("\n3. Programs that run inside the service now" + (f", watched for {A.watch:g} minutes. Many very short programs are missed" if A.watch else "")); [print(f"   {n:6}  {e}") for e, n in live.items()] or print("   none")
progs = sorted({e for e, _ in seen} - {OWN} | set(live))
if progs: todo.append("Programs were started: " + ", ".join(progs) + ". Find out why before you switch on.")
if seen and any(e == OWN for e, _ in seen): todo.append(f"The user of the service started {OWN} itself. If this is not only a service restart, delete the lock lines (Python, Node).")

if A.code:
    print("\n4. Places in the code that start programs"); n = 0
    PAT = {".php": r"(?<![>:\w$])(shell_exec|exec|system|passthru|proc_open|popen|pcntl_exec|mail)\s*\(", ".py": r"\bsubprocess\b|\bos\.(system|popen|exec\w+|spawn\w+)\s*\(|\bmultiprocessing\b|ProcessPoolExecutor", ".js": r"child_process|require\(.(node:)?cluster.\)"}
    PAT.update({".inc": PAT[".php"], ".mjs": PAT[".js"], ".cjs": PAT[".js"], ".ts": PAT[".js"]})
    for top in A.code:
        for d, _, fs in os.walk(top):
            for x in fs:
                if os.path.splitext(x)[1] in PAT:
                    for i, l in enumerate((tryread(read, os.path.join(d, x)) or "").splitlines(), 1):
                        if re.search(PAT[os.path.splitext(x)[1]], l) and not l.lstrip().startswith(("//", "#", "*")):
                            n += 1
                            if n <= 25: print(f"   {os.path.join(d, x)}:{i}: {l.strip()[:110]}")
    print(f"   {n} places" + (", 25 shown" if n > 25 else "")); n and todo.append(f"The code has {n} places that can start programs. Test these functions first.")

print("\n5. What to write into the drop-in")
maps = {l.split(None, 5)[5] for p in pids() for l in (tryread(read, f"/proc/{p}/maps") or "").splitlines() if "x" in l.split()[1] and re.search(r" /.*\.(so\b|node$)", l)}
libs = {re.match(LIBDIR, d)[0] if re.match(LIBDIR, d) else d for d in map(os.path.dirname, maps)}
print("   ExecPaths=" + " ".join([OWN, *sorted(libs)]))
def wfd(p):
    for x in tryread(os.listdir, f"/proc/{p}/fd") or []:
        t, i = tryread(os.readlink, f"/proc/{p}/fd/{x}"), tryread(read, f"/proc/{p}/fdinfo/{x}")
        if t and i and t[0] == "/" and not t.startswith(("/dev", "/proc", "/memfd")) and int(re.search(r"flags:\s+(\d+)", i)[1], 8) & 3: yield os.path.dirname(t)
wrote = {d for p in pids() for d in wfd(p)}
for top in {"/var", "/srv", "/opt", *A.code}:
    for d, ds, fs in os.walk(top):
        if d in ("/var/lib/docker", "/var/lib/containers", "/var/lib/containerd"): ds[:] = []; continue
        for x in fs:
            s = tryread(os.lstat, os.path.join(d, x))
            if s and str(s.st_uid) in workers - {"0"} and s.st_mtime > since: wrote.add(d); break
wrote = {d for d in wrote if not d.startswith(("/tmp", "/var/tmp", "/dev"))}
print(f"   ReadWritePaths={' '.join(sorted(wrote))}\n   This user wrote files there in {A.days:g} days. Add what is missing in the drop-in, in ReadWritePaths AND in NoExecPaths. Leave out the folder with the code.")
print(f"   For IPAddressAllow (second step), this user is connected to: {', '.join(sorted(peers)) or 'no other computer right now'}\n   Short connections are missed. Read the settings of the application too: database, mail, login server, DNS.")

same = collections.Counter(re.sub(r".*/", "", (tryread(read, f"/proc/{p}/cgroup") or "").strip()) for p in os.listdir("/proc") if p.isdigit() and p not in pids() and uid(p) in workers - {"0"})
if same: print(f"\n6. The same user also runs: {', '.join(same)}. These are not protected. Give them the drop-in too, or their own user.")
print("\nRESULT", "nothing in the way" if not todo else "look at this first:"); [print("  -", t) for t in todo]; sys.exit(bool(todo))
