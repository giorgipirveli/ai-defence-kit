#!/usr/bin/env python3
"""Which containers of this server open a way out, to the server itself? Only reads: it starts, stops and changes nothing.

  sudo python3 check_containers.py             all running containers, with docker, or with podman if there is no docker
  check_containers.py --all                    also the stopped ones
  check_containers.py --file inspect.json      the saved output of "docker inspect NAME ..." ("-" reads it from a pipe). It holds passwords: delete it afterwards
  check_containers.py --except containers.txt  your exceptions
  check_containers.py --level medium           only from this level on the exit code is 1. All others are still shown

HIGH: whoever controls this container can take over the server.   MEDIUM: an important wall is missing.
LOW: makes the next step easier.                                  HINT: no danger alone, never changes the exit code.

It never prints variables, commands, labels or folders of your own: only names of containers and of settings.
The exception file has one line for each container: exact name | settings | reason. A new danger in the same container is still reported:
  falco | privileged, docker-socket | Reads the events of the kernel. Owner: security team

Exit code: 0 = nothing dangerous without an exception, 1 = something dangerous, 2 = could not check.
Not seen: Kubernetes, containers of other users (podman), volumes that are a folder of the server in disguise (driver options), settings of the Docker service itself, what the program inside does, and old holes in the kernel."""
import argparse, collections, json, os, posixpath, re, shutil, subprocess, sys

HIGH, MEDIUM, LOW, HINT = 3, 2, 1, 0
WORD = {HIGH: "HIGH", MEDIUM: "MEDIUM", LOW: "LOW", HINT: "HINT"}
# ---- folders of the server. OPEN: dangerous also if the container may only read. CLOSED: dangerous if it may write. A folder above one of them counts too
OPEN = {"/": "the whole disk", "/etc": "settings and password hashes", "/etc/shadow": "password hashes", "/etc/ssh": "the keys of the SSH service", "/etc/kubernetes": "keys of the cluster", "/root": "the folder of the administrator", "/home": "the home folder of one user or of all: keys and start files",
        "/proc": "all programs of the server and settings of the kernel", "/run": "the doors (sockets) of Docker and systemd. The same as /var/run", "/run/systemd": "the door of systemd", "/run/dbus": "the door of systemd and other services", "/dev": "the devices",
        "/var/lib/docker": "the disks and variables of all containers", "/var/lib/docker/containers": "the variables and logs of all containers", "/var/lib/containerd": "the disks of all containers", "/var/lib/containers": "the disks of all containers", "/var/lib/kubelet": "secrets of the cluster"}
CLOSED = ["/etc/" + x for x in "cron.d cron.hourly cron.daily cron.weekly cron.monthly crontab systemd init.d sudoers sudoers.d passwd group pam.d profile profile.d ld.so.preload ld.so.conf.d docker".split()] + ["/var/spool/cron", "/boot", "/sys", "/proc", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib"]
NOT_READONLY = ("/", "/run")  # here "read only" does not help: a program can still talk to a socket in the folder
KEYS = (".ssh", ".aws", ".azure", ".kube", ".docker", ".gnupg")
SOCKET = re.compile(r"(?:^|/)(?:docker|docker\.proxy|docker\.raw|containerd|podman|crio|cri-dockerd|buildkitd)\.sock$|^/run(?:/user/\d+)?/(?:containerd|podman|docker)$")
DISK = re.compile(r"/dev/?$|/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|dm-|md|loop|mapper/|disk/|mem$|kmem$|port$)")
# ---- added rights (capabilities) that matter. All others are not reported
RIGHTS = {"ALL": (HIGH, "all rights at once"), "SYS_ADMIN": (HIGH, "can mount disks and leave the container"), "SYS_MODULE": (HIGH, "can load a module into the kernel"), "SYS_RAWIO": (HIGH, "can write directly to memory and disks"), "DAC_READ_SEARCH": (HIGH, "can read every file of the server"),
          "SYS_PTRACE": (MEDIUM, "can read and change other programs"), "NET_ADMIN": (MEDIUM, "can change network and firewall"), "BPF": (MEDIUM, "can load programs into the kernel"), "PERFMON": (MEDIUM, "can watch the kernel"), "SYS_BOOT": (MEDIUM, "can restart the server"), "SYS_TIME": (MEDIUM, "can change the clock of the server, and so the times in all logs"),
          "SYSLOG": (MEDIUM, "can read the messages of the kernel"), "AUDIT_CONTROL": (MEDIUM, "can switch the audit log off"), "MAC_ADMIN": (MEDIUM, "can change AppArmor or SELinux"), "MAC_OVERRIDE": (MEDIUM, "can go around AppArmor or SELinux")}
# ---- the settings without a folder, right or port behind the "="
PLAIN = "privileged docker-socket disk host-network host-processes host-ipc seccomp-off apparmor-off kernel-paths-open root-writable no-memory-limit no-process-limit".split()
KEY = re.compile(r"(?:" + "|".join(PLAIN) + r"|(?:read-)?folder=/?[\w./-]+|folder=/|read-folder=/|right=[A-Z_]+|open-port=(?:random|\d+)(?:/udp|/sctp)?)")
Finding = collections.namedtuple("Finding", "level key text repair")


def folder(src, writes):
    """-> (level, setting, what is in it) or None. Names only folders from our own lists, never one of yours."""
    p = posixpath.normpath("/" + src.strip("/")); p = "/run" + p[8:] if p == "/var/run" or p.startswith("/var/run/") else p; below = lambda top: p == top or p.startswith(top + "/")
    above = lambda x: p == "/" or x == p or x.startswith(p + "/")
    hit = next((k for k in KEYS if k in p.split("/")), None); what = "a folder with keys"
    if not hit:
        if re.fullmatch(r"/home/[^/]+", p): hit = "/home"
        elif p in OPEN: hit = p
        elif any(above(x) for x in OPEN): hit = p  # /var/lib holds /var/lib/docker
        elif below("/etc/ssh") or below("/etc/kubernetes") or below("/proc/1"): hit = "/" + "/".join(p.split("/")[1:3]) if not below("/proc/1") else "/proc"
        elif writes: hit = next((x for x in CLOSED if below(x)), p if any(above(x) for x in CLOSED) else None)
        if not hit: return None
        what = OPEN.get(hit) or next((w for x, w in OPEN.items() if x != "/" and above(x)), "programs, start files or settings of the server")
    if writes: return HIGH, "folder=" + hit, what
    return HIGH if hit in NOT_READONLY else MEDIUM, "read-folder=" + hit, what


def mounts(c, h):
    """(folder of the server, folder inside, may it write)"""
    if c.get("Mounts"): return [(m.get("Source") or "", m.get("Destination") or "", m.get("RW") is not False) for m in c["Mounts"] if m.get("Type", "bind") == "bind"]
    out = [(m.get("Source") or "", m.get("Target") or "", not m.get("ReadOnly")) for m in h.get("Mounts") or [] if m.get("Type") == "bind"]
    for b in h.get("Binds") or []:
        x = b.split(":")
        if x[0].startswith("/") and len(x) > 1: out.append((x[0], x[1], not (len(x) > 2 and "ro" in x[2].split(","))))
    return out


def shares(c, field, every, seen=()):
    """True if the container uses this part of the server, also through another container ("container:ID")."""
    v = str((c.get("HostConfig") or {}).get(field) or "")
    if not v.startswith("container:"): return v == "host"
    other = v[10:]; o = next((x for x in every if str(x.get("Id") or "-").startswith(other) or str(x.get("Name") or "").lstrip("/") == other), None)
    return bool(o) and other not in seen and shares(o, field, every, (*seen, other))


def look(c, every):
    """All findings of one container."""
    h, out = c["HostConfig"], []; add = lambda *a: out.append(Finding(*a)) if a[1] not in {f.key for f in out} else None
    privileged, net = h.get("Privileged") is True, shares(c, "NetworkMode", every)
    if privileged: add(HIGH, "privileged", "All walls are off: it has all rights, sees all disks, and seccomp and AppArmor do not count.", "Take \"privileged\" away. Add only the one right or device that the program really needs.")
    for src, dst, writes in mounts(c, h):
        plain = re.sub(r"^/var/run(?=/|$)", "/run", posixpath.normpath(src or "."))
        if SOCKET.search(plain) or SOCKET.search(dst): add(HIGH, "docker-socket", "The socket of Docker or containerd is inside. Whoever may use it is administrator of the server. \"Read only\" does not help.", "Take the socket out. If the program needs it, put a filter in between that allows only the questions it must ask."); continue
        f = folder(src, writes) if src else None
        if f: add(f[0], f[1], f"It can {'change' if writes else 'read'} a folder of the server: {f[2]}.", "Give it only the one subfolder or file that it needs" + (", and only for reading (\":ro\")." if writes else "."))
    if not privileged and (any(DISK.match(str(d.get("PathOnHost") or "")) for d in h.get("Devices") or []) or any(str(r).strip()[:1] in "ab" for r in h.get("DeviceCgroupRules") or [] if str(r).strip())): add(HIGH, "disk", "A disk or the memory of the server is given to it as a device. It can read and change everything there, past all rights.", "Take the device away. Give it a folder or a volume instead.")
    for r in [] if privileged else h.get("CapAdd") or []:
        r = re.sub(r"^CAP_", "", str(r).upper())
        if r in RIGHTS: level, text = RIGHTS[r]; hard = r == "NET_ADMIN" and net; add(HIGH if hard else level, "right=" + r, f"Added right {r}: {text}{', here those of the server itself, also the blocks of this kit' if hard else ''}.", f"Take {r} out of \"cap_add\". Best: \"cap_drop: ALL\", then add only what is missing.")
    if shares(c, "PidMode", every): add(HIGH, "host-processes", "It sees all programs of the server. In a published test, AI agents got out through this.", "Take \"pid: host\" away.")
    if net: add(MEDIUM, "host-network", "It uses the network of the server directly. It reaches services that listen only on 127.0.0.1.", "Take \"network_mode: host\" away, and publish only the ports that you need.")
    if shares(c, "IpcMode", every): add(MEDIUM, "host-ipc", "It shares memory with the programs of the server.", "Take \"ipc: host\" away. If it needs more shared memory, set \"shm_size\".")
    options = [str(s).lower().replace(":", "=", 1) if "=" not in str(s) else str(s).lower() for s in h.get("SecurityOpt") or []]
    if not privileged:
        if "seccomp=unconfined" in options: add(MEDIUM, "seccomp-off", "The filter for system calls (seccomp) is off.", "Take \"seccomp=unconfined\" away. If something then fails, allow only the missing call in an own profile.")
        if "apparmor=unconfined" in options or c.get("AppArmorProfile") == "unconfined" or "label=disable" in options: add(MEDIUM, "apparmor-off", "AppArmor or SELinux is off for it.", "Take \"apparmor=unconfined\" or \"label=disable\" away, or load an own profile.")
        if h.get("MaskedPaths") == [] or "systempaths=unconfined" in options: add(MEDIUM, "kernel-paths-open", "The closed parts of /proc and /sys are open.", "Take \"systempaths=unconfined\" away.")
    user = str((c.get("Config") or {}).get("User") or "").split(":")[0]; own_numbers = str(h.get("UsernsMode") or "").split(":")[0] in ("private", "auto", "keep-id", "nomap")
    if user in ("", "0", "root") and h.get("ReadonlyRootfs") is not True and not own_numbers: add(LOW, "root-writable", "Its program runs as root and can change every file inside.", "Set a user with a number above 0 (\"user:\"), or \"read_only: true\" with own volumes for the data.")
    ports = {(p, str(b.get("HostPort") or "")) for source in (h.get("PortBindings"), (c.get("NetworkSettings") or {}).get("Ports")) for p, bs in (source or {}).items() for b in bs or [] if str(b.get("HostIp") or "") in ("", "0.0.0.0", "::")}
    ports = {(p, n) for p, n in ports if n not in ("", "0") or not any(q == p and m not in ("", "0") for q, m in ports)}
    for p, n in sorted(ports, key=lambda x: (int(x[1]) if x[1].isdigit() else 0, x[0])):
        inside, _, kind = p.partition("/"); key = "open-port=" + (n if n.isdigit() and n != "0" else "random") + ("" if kind in ("", "tcp") else "/" + kind)
        if inside == "2375": add(HIGH, key, "The control port of Docker without encryption is open on all addresses. Whoever reaches it is administrator.", "Close it at once.")
        elif n in ("80", "443"): add(HINT, key, "Open on all addresses, as usual for a website.", "")
        else: add(LOW, key, "Open on all addresses of the server. Docker opens it past a firewall made with ufw.", "Write 127.0.0.1 or the inner address in front of the port: \"127.0.0.1:8080:80\".")
    if not h.get("Memory"): add(HINT, "no-memory-limit", "", "")
    if (h.get("PidsLimit") or 0) <= 0: add(HINT, "no-process-limit", "", "")
    return sorted(out, key=lambda f: -f.level)


def exceptions(path):
    """{name: {setting: reason}}. Stops at every line that is not clear: a wrong line must not hide anything."""
    out = collections.defaultdict(dict)
    try: lines = open(path, encoding="utf-8").read().splitlines(); mode = os.stat(path).st_mode
    except (OSError, UnicodeDecodeError) as e: stop(f"the exception file {path} cannot be read ({type(e).__name__}).")
    if mode & 0o022: print(f"CAREFUL: other users can change {path}, and so hide a container. Close it: chmod 644 {path}\n")
    for i, l in enumerate(lines, 1):
        if not l.strip() or l.strip()[0] == "#": continue
        part = [x.strip() for x in l.split("|", 2)]; where = f"{path}, line {i}: "
        if len(part) < 3 or len(part[2]) < 10: stop(where + "needs three parts: exact name | settings | reason. The reason needs at least 10 letters.")
        if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", part[0]): stop(where + "the first part must be the exact name of one container. Signs such as * do not work.")
        for k in filter(None, (x.strip() for x in part[1].split(","))):
            if not KEY.fullmatch(k): stop(where + "one of the settings is unknown. Copy them from the output of this program, with a comma between them.")
            out[part[0]][k] = part[2]
        if not part[1].strip(" ,"): stop(where + "names no setting.")
    return out


def stop(text): sys.stdout.flush(); print("COULD NOT CHECK: " + text, file=sys.stderr); sys.exit(2)


def ask(program, everything):
    """The output of "docker inspect". Its messages are not passed on: they could hold more than names."""
    def run(*a):
        try: return subprocess.run([program, *a], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as e: stop(f"{program} does not answer ({type(e).__name__}).")
    r = run("ps", "-q", "--no-trunc", *(["-a"] if everything else []))
    if r.returncode: stop(f"\"{program} ps\" gave an error. Does {program} run, and do you use sudo? Look yourself: {program} ps")
    ids, out = r.stdout.split(), []
    for i in range(0, len(ids), 100):
        t = run("inspect", "--type", "container", *ids[i:i + 100]).stdout  # an error code is normal if a container has just ended
        out += parse(t or "[]", f"the answer of \"{program} inspect\"")
    if len(out) < len(ids): print(f"--  {len(ids) - len(out)} of {len(ids)} containers were not looked at: they ended in this moment, or {program} did not answer for them")
    if ids and not out: stop(f"\"{program} inspect\" gave no answer.")
    return out


def parse(text, what):
    try: d = json.loads(text)
    except ValueError: stop(f"{what} is no valid JSON. Save it with: docker inspect NAME ... > FILE")
    d = [d] if isinstance(d, dict) else d
    if not isinstance(d, list) or not all(isinstance(c, dict) and isinstance(c.get("HostConfig"), dict) and "Privileged" in c["HostConfig"] for c in d): stop(f"{what} is not the output of \"docker inspect\" for containers.")
    return d


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--file"); p.add_argument("--all", action="store_true"); p.add_argument("--program", choices=("docker", "podman")); p.add_argument("--except", dest="allowed", metavar="FILE"); p.add_argument("--level", choices=("high", "medium", "low"), default="low"); a = p.parse_args()
    allowed = exceptions(a.allowed) if a.allowed else {}; limit = {"high": HIGH, "medium": MEDIUM, "low": LOW}[a.level]
    if a.file:
        try: text = sys.stdin.read() if a.file == "-" else open(a.file, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError) as e: stop(f"the file cannot be read ({type(e).__name__}).")
        every = parse(text, "this file")
    else:
        program = a.program or next((x for x in ("docker", "podman") if shutil.which(x)), None)
        if not program: stop("neither docker nor podman is on this computer.")
        every = ask(program, a.all)
    if not every:
        if a.file: stop("this file names no container.")
        print("No container " + ("exists here." if a.all else "runs here. Look also at the stopped ones: --all")); sys.exit(0)
    raw = lambda c: str(c.get("Name") or c.get("Id") or "without a name").lstrip("/"); name = lambda c: re.sub(r"[^A-Za-z0-9_. -]", "?", raw(c))[:80]
    found = [(c, look(c, every)) for c in every]; is_ok = lambda c, f: f.key in allowed.get(raw(c), {})
    bad = [(c, [f for f in fs if f.level and not is_ok(c, f)]) for c, fs in found]; bad = sorted(((c, fs) for c, fs in bad if fs), key=lambda x: ([-sum(f.level == l for f in x[1]) for l in (HIGH, MEDIUM, LOW)], name(x[0])))
    print(f"Looked at the settings of {len(every)} container{'' if len(every) == 1 else 's'}" + ("" if a.file or a.all else ", only the running ones (--all: also the stopped ones)") + ". The most dangerous first.")
    for i, (c, fs) in enumerate(bad, 1):
        print(f"\n{i}. {name(c)}" + ("" if (c.get("State") or {}).get("Running", True) else "  (stopped)")); groups = {}
        for f in fs: groups.setdefault((f.level, f.text, f.repair), []).append(f.key)
        for (level, text, repair), keys in groups.items(): print(f"   {WORD[level]:7} {', '.join(keys[:12])}{f' and {len(keys) - 12} more ports' if len(keys) > 12 else ''}\n           {text}\n           -> {repair}")
    good = [(c, f) for c, fs in found for f in fs if f.level and is_ok(c, f)]
    if good:
        print("\nYour exceptions:"); by = collections.defaultdict(list); [by[name(c), allowed[raw(c)][f.key]].append(f.key) for c, f in good]
        for (n, reason), keys in sorted(by.items()): print(f"--  {n}: {', '.join(keys)}. Reason: {re.sub(r'[^ -~]', '?', reason)}")
    old = [f"{n}: {k}" for n, ks in sorted(allowed.items()) for k in ks if not any(raw(c) == n and f.key == k for c, fs in found for f in fs)]
    if old: print("\n--  These exceptions fit nothing today. Take them out if nobody needs them: " + "; ".join(old))
    hints = {k: sum(any(f.key == k for f in fs) for _, fs in found) for k in ("no-memory-limit", "no-process-limit")}; web = sum(any(f.level == HINT and f.key.startswith("open-port=") for f in fs) for _, fs in found)
    if any(hints.values()): print(f"\nHINT  Without a limit for memory: {hints['no-memory-limit']}, for the number of processes: {hints['no-process-limit']}. One such container can stop the whole server.\n      -> Set \"mem_limit\" and \"pids_limit\".")
    if web: print(f"\nHINT  {web} container{' has' if web == 1 else 's have'} port 80 or 443 open on all addresses. Right for a public website, wrong for everything else.")
    n = sum(f.level >= limit for _, fs in bad for f in fs); quiet = sum(f.level < limit for _, fs in bad for f in fs)
    print(f"\n{len(bad)} of {len(every)} containers have dangerous settings. " + (f"{n} to fix." if n else "Nothing to fix.") + (f" {quiet} below the level {a.level}." if quiet else "") if bad else "\nNo dangerous setting without an exception. What this program does not see: --help"); sys.exit(1 if n else 0)


if __name__ == "__main__": main()
