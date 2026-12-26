#!/usr/bin/env python3
"""tools/check_containers.py with invented containers: 9 with one wrong setting each and 2 good ones, near misses, exceptions, and a stand-in for docker. No container is started, no real docker is asked. About 20 seconds."""
import copy, json, os, shutil, subprocess, sys, tempfile
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); TOOL = H + "/tools/check_containers.py"; T = tempfile.mkdtemp(prefix="aisoc-containers-", dir=os.environ.get("AISOC_TMP")); fails = n = 0
def check(ok, what, more=""): global fails, n; n += 1; fails += not ok; print("ok  " if ok else "FAIL", what, "" if ok else f"| {str(more)[-900:]}", flush=True)

# ---- what "docker inspect" says, shortened. With secrets in every place where people put them
HIDDEN = "Sampleword-7Kq2"
def box(name="shop", config=None, **host):
    c = {"Id": (name.encode().hex() + "0" * 64)[:64], "Name": "/" + name, "Path": "/run.sh", "Args": ["--password", HIDDEN], "State": {"Running": True}, "AppArmorProfile": "docker-default",
         "Config": {"User": "1000:1000", "Env": ["DB_PASS=" + HIDDEN], "Cmd": ["start", "--token=" + HIDDEN], "Entrypoint": ["/run.sh", HIDDEN], "Labels": {"note": HIDDEN}, "Image": "registry.example.org/" + HIDDEN, **(config or {})}, "Mounts": [], "NetworkSettings": {"Ports": {}},
         "HostConfig": {"Privileged": False, "NetworkMode": "shop_default", "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": "", "CapAdd": None, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"], "ReadonlyRootfs": True, "Memory": 268435456, "PidsLimit": 200,
                        "Devices": [], "DeviceCgroupRules": None, "PortBindings": {}, "Binds": None, "MaskedPaths": ["/proc/kcore"], "ReadonlyPaths": ["/proc/sys"], **host}}
    return c
def bind(src, dst="/x", rw=True): return {"Type": "bind", "Source": src, "Destination": dst, "Mode": "" if rw else "ro", "RW": rw, "Propagation": "rprivate"}
def with_(c, **top): c.update(top); return c
def volume(*m, name="shop", **host): return with_(box(name, **host), Mounts=list(m))
def port(n, ip="", inside="8080/tcp"): return {"PortBindings": {inside: [{"HostIp": ip, "HostPort": n}]}}

def run(boxes, *a, text=None, env=None):
    """-> (exit code, output). The invented secret must never be in it."""
    p = T + "/inspect.json"; open(p, "w").write(text if text is not None else json.dumps(boxes)); r = subprocess.run([sys.executable, "-B", TOOL, "--file", p, *a], capture_output=True, text=True, env=env); out = r.stdout + r.stderr
    if HIDDEN in out or "Traceback" in out: check(False, "no secret and no crash in the output", out)
    return r.returncode, out
def settings(out): return [k.strip() for l in out.splitlines() if l.startswith(("   HIGH ", "   MEDIUM ", "   LOW ")) for k in l.split(None, 1)[1].split(",")]
def one(c, want, what, level=None):
    code, out = run([c]); got = settings(out); want = [want] if isinstance(want, str) else want or []; ok = sorted(got) == sorted(want) and code == (1 if want else 0) and (not level or f"   {level} " in out); check(ok, f"{'reports' if want else 'quiet'}: {what}", (code, got, out))

try:
    # ---- 9 bad and 2 good ones, all in one file
    GOOD = [box("good-web", **port("8080", "127.0.0.1")), with_(box("good-database", CapAdd=["CAP_NET_BIND_SERVICE", "CHOWN"]), Mounts=[{"Type": "volume", "Name": "data", "Source": "/var/lib/docker/volumes/data/_data", "Destination": "/var/lib/data", "RW": True}, bind("/srv/shop/settings", "/etc/shop", False)])]
    BAD = [("privileged", with_(box("bad-1", Privileged=True, SecurityOpt=["label=disable"], MaskedPaths=None, ReadonlyPaths=None), AppArmorProfile="unconfined")), ("docker-socket", volume(bind("/var/run/docker.sock", "/var/run/docker.sock"), name="bad-2")), ("folder=/etc", volume(bind("/etc", "/host/etc"), name="bad-3")),
           ("host-network", box("bad-4", NetworkMode="host")), ("host-processes", box("bad-5", PidMode="host")), ("host-ipc", box("bad-6", IpcMode="host")), ("right=SYS_ADMIN", box("bad-7", CapAdd=["SYS_ADMIN"])), ("seccomp-off", box("bad-8", SecurityOpt=["seccomp=unconfined"])), ("root-writable", box("bad-9", {"User": ""}, ReadonlyRootfs=False))]
    code, out = run([c for _, c in BAD] + GOOD); names = [l.split(". ")[1].split()[0] for l in out.splitlines() if l[:1].isdigit() and ". " in l and l.split(".")[0].isdigit()]
    check(code == 1 and sorted(names) == [f"bad-{i}" for i in range(1, 10)] and "9 of 11 containers have dangerous settings. 9 to fix." in out, "9 bad containers and 2 good ones: 9 and 0", (names, out))
    check(sorted(settings(out)) == sorted(k for k, _ in BAD), "each of the 9 has exactly its own setting", settings(out)); code, out = run(GOOD); check(code == 0 and not settings(out) and "HINT" not in out, "the 2 good ones alone: exit code 0 and no hint", out)
    code, out = run([BAD[8][1], BAD[3][1], BAD[0][1], volume(bind("/root", "/r"), bind("/run/containerd/containerd.sock", "/c"), name="worst")]); order = [l.split(". ")[1] for l in out.splitlines() if l[:2] in ("1.", "2.", "3.", "4.")]; check(order == ["worst", "bad-1", "bad-4", "bad-9"], "the most dangerous container stands first", order)
    for k, c in BAD: one(c, k, k)

    # ---- sockets and folders of the server
    for s in ("/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/user/1000/docker.sock", "/run/crio/crio.sock", "/var/run/cri-dockerd.sock", "/run/containerd"): one(volume(bind(s, "/s", False)), "docker-socket", f"{s}, only for reading", "HIGH")
    one(volume(bind("/srv/odd-name", "/var/run/docker.sock")), "docker-socket", "a socket under another name outside"); one(volume(bind("/run/mysqld/mysqld.sock")), None, "the socket of a database"); one(volume(bind("/srv/docs/docker.sock.md")), None, "a file that only looks like the socket"); one(volume(bind("/srv/docker", "/srv/docker")), None, "a folder of your own with the name docker")
    for s, k, level in (("/", "folder=/", "HIGH"), ("//", "folder=/", "HIGH"), ("/etc/", "folder=/etc", "HIGH"), ("/srv/../etc", "folder=/etc", "HIGH"), ("/root", "folder=/root", "HIGH"), ("/proc", "folder=/proc", "HIGH"), ("/var/run", "folder=/run", "HIGH"), ("/var", "folder=/var", "HIGH"), ("/var/lib", "folder=/var/lib", "HIGH"), ("/usr", "folder=/usr", "HIGH"), ("/etc/cron.d", "folder=/etc/cron.d", "HIGH"), ("/etc/systemd/system/x.service", "folder=/etc/systemd", "HIGH"), ("/etc/passwd", "folder=/etc/passwd", "HIGH"), ("/sys/fs/cgroup", "folder=/sys", "HIGH"), ("/home/alice", "folder=/home", "HIGH"), ("/home/alice/.ssh", "folder=.ssh", "HIGH")):
        one(volume(bind(s)), k, f"{s}, also for writing", level)
    for s, k, level in (("/", "read-folder=/", "HIGH"), ("/run", "read-folder=/run", "HIGH"), ("/etc", "read-folder=/etc", "MEDIUM"), ("/etc/shadow", "read-folder=/etc/shadow", "MEDIUM"), ("/proc", "read-folder=/proc", "MEDIUM"), ("/root/.aws/credentials", "read-folder=.aws", "MEDIUM"), ("/var/lib/docker", "read-folder=/var/lib/docker", "MEDIUM")): one(volume(bind(s, rw=False)), k, f"{s}, only for reading", level)
    for s in ("/etc/localtime", "/etc/timezone", "/etc/passwd", "/etc/nginx", "/etc/letsencrypt", "/usr/share/zoneinfo", "/sys", "/usr", "/lib/modules", "/var/log/nginx", "/root/shop/data", "/home/alice/shop", "/etcetera", "/processing"): one(volume(bind(s, rw=False)), None, f"{s}, only for reading")
    for s in ("/srv/shop", "/etc/nginx/conf.d", "/home/alice/shop", "/root/shop/data", "/opt/data", "/etcetera", "/rootfs", "/usr/local/share/shop", "/var/run/shop", "/devices"): one(volume(bind(s)), None, f"{s}, also for writing")
    code, out = run([volume(bind("/home/" + HIDDEN), bind("/home/alice/" + HIDDEN + "/.ssh"), bind("/etc/cron.d/" + HIDDEN))]); check(sorted(settings(out)) == ["folder=.ssh", "folder=/etc/cron.d", "folder=/home"], "names of your own folders are not printed", out)
    one(volume(Binds=["/etc:/e:ro,rslave", "data:/d", "/srv/a:/a"]), "read-folder=/etc", "a container without the list Mounts: the line in Binds counts"); one(volume(Mounts=[{"Type": "bind", "Source": "/root", "Target": "/r"}]), "folder=/root", "the same with the setting --mount")

    # ---- rights, filters, devices
    for r in ("CAP_SYS_ADMIN", "sys_admin", "ALL", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"): one(box(CapAdd=[r]), "right=" + r.upper().replace("CAP_", ""), f"right {r}", "HIGH")
    for r in ("SYS_PTRACE", "CAP_NET_ADMIN", "BPF", "SYS_TIME", "SYSLOG", "AUDIT_CONTROL"): one(box(CapAdd=[r]), "right=" + r.replace("CAP_", ""), f"right {r}", "MEDIUM")
    one(box(CapAdd=["CAP_CHOWN", "SETUID", "NET_BIND_SERVICE", "NET_RAW", "IPC_LOCK", "SYS_NICE"], CapDrop=None), None, "ordinary rights"); code, out = run([box(CapAdd=["NET_ADMIN"], NetworkMode="host")]); check("HIGH    right=NET_ADMIN" in out and "blocks of this kit" in out, "NET_ADMIN with the network of the server is HIGH: it can delete our blocks", out)
    for s in ("seccomp:unconfined", "seccomp=unconfined"): one(box(SecurityOpt=[s]), "seccomp-off", s)
    one(box(SecurityOpt=['seccomp={"defaultAction":"SCMP_ACT_ERRNO","note":"' + HIDDEN + ' unconfined"}']), None, "an own seccomp profile"); one(box(SecurityOpt=["apparmor=unconfined"]), "apparmor-off", "AppArmor off"); one(with_(box(), AppArmorProfile="unconfined"), "apparmor-off", "AppArmor off, seen only in the profile"); one(box(SecurityOpt=["label:disable"]), "apparmor-off", "SELinux off")
    one(box(Privileged=True, CapAdd=["SYS_ADMIN", "NET_ADMIN"], SecurityOpt=["seccomp=unconfined"]), "privileged", "privileged holds all rights: they are not named again"); one(box(MaskedPaths=None, ReadonlyPaths=None), None, "docker or podman says nothing about the closed parts of /proc")
    one(with_(box(SecurityOpt=["label=type:shop_t"]), AppArmorProfile=""), None, "a computer without AppArmor, with SELinux"); one(box(MaskedPaths=[], ReadonlyPaths=[]), "kernel-paths-open", "systempaths=unconfined")
    one(box(Devices=[{"PathOnHost": "/dev/sda1", "PathInContainer": "/dev/x", "CgroupPermissions": "rwm"}]), "disk", "a disk as a device", "HIGH"); one(box(DeviceCgroupRules=["b 8:* rmw"]), "disk", "all disks by a rule", "HIGH"); one(box(Devices=[{"PathOnHost": d} for d in ("/dev/dri", "/dev/net/tun", "/dev/ttyUSB0", "/dev/snd")], DeviceCgroupRules=["c 81:* rmw"]), None, "graphics, tunnel, serial port and sound")

    # ---- network and processes through another container, users, ports
    a, b, c = box("vpn", NetworkMode="host"), box("app", NetworkMode="container:" + box("vpn")["Id"]), box("x", NetworkMode="container:" + box("quiet")["Id"]); code, out = run([a, b, c, box("quiet")]); check(settings(out) == ["host-network"] * 2 and "\n2. vpn" in out, "the network of the server through a second container", out)
    one(box(NetworkMode="container:gone"), None, "the network of a container that is not in the list"); a, b = box("a", NetworkMode="container:b"), box("b", NetworkMode="container:a"); check(run([a, b])[0] == 0, "two containers that point to each other: no endless loop")
    for u, ro, ns, bad in (("0", False, "", 1), ("root:root", False, "", 1), ("0:1000", False, "", 1), ("0", True, "", 0), ("1000", False, "", 0), ("nginx", False, "", 0), ("", False, "keep-id", 0), ("rootless", False, "", 0)): one(box(config={"User": u}, ReadonlyRootfs=ro, UsernsMode=ns), "root-writable" if bad else None, f"user {u or 'not set'}, {'read-only' if ro else 'writable'}{', own user numbers' if ns else ''}")
    for ip in ("", "0.0.0.0", "::"): one(box(**port("8080", ip)), "open-port=8080", f"port open on {ip or 'no address'}", "LOW")
    for ip in ("127.0.0.1", "::1", "192.0.2.5"): one(box(**port("8080", ip)), None, f"port only on {ip}")
    one(with_(box(PublishAllPorts=True), NetworkSettings={"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "49153"}, {"HostIp": "::", "HostPort": "49153"}], "9000/tcp": None}}), "open-port=49153", "a random port, known only while it runs"); one(box(**port("5353", inside="53/udp")), "open-port=5353/udp", "a UDP port"); one(box(**port("2375", inside="2375/tcp")), "open-port=2375", "the control port of Docker", "HIGH")
    code, out = run([box(**port("443"))]); check(code == 0 and "1 container has port 80 or 443 open" in out, "port 443 is only a hint", out); code, out = run([box(PortBindings={f"{p}/tcp": [{"HostIp": "", "HostPort": str(p)}] for p in range(10000, 10030)})]); check(code == 1 and "and 18 more ports" in out and out.count("LOW ") == 1, "30 ports are one entry", out)
    for m, p in ((0, 200), (268435456, None), (0, -1), (0, 0)): code, out = run([box(Memory=m, PidsLimit=p)]); check(code == 0 and "HINT  Without a limit" in out and not settings(out), f"no limit (memory {m}, processes {p}): only a hint", out)

    # ---- exceptions
    def allowed(text, boxes, *a, mode=0o600): p = T + "/allowed.txt"; open(p, "w").write(text); os.chmod(p, mode); return run(boxes, "--except", p, *a)
    F = with_(box("falco", Privileged=True), Mounts=[bind("/etc", "/host/etc", False)]); WHY = "Reads the events of the kernel"
    code, out = allowed(f"# our exceptions\n\nfalco | privileged, read-folder=/etc | {WHY}\n", [F]); check(code == 0 and not settings(out) and WHY in out, "exception with name, settings and reason: exit code 0, and the reason is shown", out)
    code, out = allowed(f"falco | privileged | {WHY}\n", [F]); check(code == 1 and settings(out) == ["read-folder=/etc"], "a second danger in the same container is still reported", out)
    code, out = allowed(f"falco | read-folder=/etc | {WHY}\n", [volume(bind("/etc"), name="falco")]); check(code == 1 and settings(out) == ["folder=/etc"] and "fit nothing today" in out, "allowed was reading, now it may write: reported", out)
    for other in ("falco2", "Falco", "my-falco"): code, out = allowed(f"falco | privileged | {WHY}\n", [box(other, Privileged=True)]); check(code == 1 and settings(out) == ["privileged"], f"the exception for falco does not count for {other}", out)
    for bad, what in (("falco | privileged |\n", "no reason"), ("falco | privileged\n", "only two parts"), ("falco | privileged | ok\n", "a reason of two letters"), (f"falco* | privileged | {WHY}\n", "a sign for many names"), (f"* | privileged | {WHY}\n", "all containers"), (f"falco | all | {WHY}\n", "all settings"), (f"falco | privilegd | {WHY}\n", "a setting that does not exist"), (f"falco | , | {WHY}\n", "no setting")):
        code, out = allowed(bad, [F]); check(code == 2 and "COULD NOT CHECK" in out and "line 1" in out, f"stops at an exception with {what}", (code, out))
    code, out = allowed(f"old-box | privileged | {WHY}\n", [box()]); check(code == 0 and "fit nothing today" in out and "old-box: privileged" in out, "an exception that nobody needs any more is named", out); code, out = allowed(f"falco | privileged | {WHY}\n", [F], mode=0o666); check("CAREFUL: other users can change" in out, "warns if everybody may change the exceptions", out)
    keys = {k for c in [x for _, x in BAD] + [box(SecurityOpt=["apparmor=unconfined"]), box(MaskedPaths=[]), box(DeviceCgroupRules=["a *:* rwm"]), volume(bind("/")), volume(bind("/", rw=False)), volume(bind("/root/.ssh")), box(**port("53", inside="53/udp"))] for k in settings(run([c])[1])}; code, out = allowed(f"none | {', '.join(sorted(keys))} | {WHY}\n", [box()]); check(code == 0 and len(keys) == 16, f"every printed setting can be copied into the file ({len(keys)})", (keys, out))

    # ---- levels, wrong files
    mix = [BAD[8][1], BAD[3][1]]
    for level, want in (("low", 1), ("medium", 1), ("high", 0)): code, out = run(mix, "--level", level); check(code == want and len(settings(out)) == 2, f"--level {level}: exit code {want}, and all is still shown", (code, out))
    for text, what in (("", "an empty file"), ("no json", "no JSON"), ("[]", "an empty list"), ('[{"Id":"sha256:1","RepoTags":["x"]}]', "the output for an image"), ('[{"HostConfig":{}}]', "settings without content"), (json.dumps([box()])[:-40], "a cut file")): code, out = run(None, text=text); check(code == 2 and "COULD NOT CHECK" in out, f"{what}: exit code 2, not 'all is well'", (code, out))
    check(run(box())[0] == 0, "one container without the list around it"); evil = box("x\x1b[2J\nOK all is well"); code, out = run([with_(evil, HostConfig={**evil["HostConfig"], "Privileged": True})]); check("\x1b" not in out and "\nOK all" not in out, "control signs in a name are not printed", out)
    r = subprocess.run([sys.executable, "-B", TOOL, "--file", "-"], input=json.dumps([BAD[0][1]]), capture_output=True, text=True); check(r.returncode == 1 and settings(r.stdout) == ["privileged"], "reads from a pipe", r)

    # ---- a stand-in for docker: it writes down how it was called
    os.mkdir(T + "/bin"); os.mkdir(T + "/empty")
    def live(boxes, *a, ps=0, lost=0, program="docker"):
        shutil.rmtree(T + "/bin"); os.mkdir(T + "/bin")
        open(T + "/data.json", "w").write(json.dumps(boxes)); open(T + "/calls", "w").close(); p = f"{T}/bin/{program}"
        open(p, "w").write(f"#!{sys.executable} -B\n" + f"""import json, sys
a = sys.argv[1:]; open({T + '/calls'!r}, "a").write(" ".join(a)[:40] + "\\n"); d = json.load(open({T + '/data.json'!r}))
if a[0] == "ps": print("\\n".join(c["Id"] for c in d if "-a" in a or c["State"]["Running"])) if not {ps} else print("error: {HIDDEN}", file=sys.stderr); sys.exit({ps})
if a[0] == "inspect": x = [c for c in d if c["Id"] in a][{lost}:]; print(json.dumps(x)); print("Error: {HIDDEN}", file=sys.stderr); sys.exit({1 if lost else 0})
sys.exit("forbidden")
"""); os.chmod(p, 0o755)
        r = subprocess.run([sys.executable, "-B", TOOL, *a], capture_output=True, text=True, env={"PATH": T + "/bin"}); return r.returncode, r.stdout + r.stderr, open(T + "/calls").read().splitlines()
    off = with_(box("asleep", Privileged=True), State={"Running": False})
    code, out, calls = live([box(), off]); check(code == 0 and "1 container, only the running ones" in out and [c.split()[0] for c in calls] == ["ps", "inspect"], "docker is asked only with ps and inspect", (out, calls)); code, out, _ = live([box(), off], "--all"); check(code == 1 and "asleep  (stopped)" in out, "--all: also the stopped ones", out)
    code, out, _ = live([box(f"c{i}") for i in range(230)] + [BAD[1][1]]); check(code == 1 and "231 containers" in out and settings(out) == ["docker-socket"], "231 containers, asked in three parts", out[-300:]); code, out, _ = live([box(), BAD[0][1], box("z")], lost=1); check(code == 1 and "1 of 3 containers were not looked at" in out and HIDDEN not in out, "a container that ends in between is named", out)
    code, out, _ = live([box()], ps=1); check(code == 2 and HIDDEN not in out and "sudo" in out, "docker gives an error: exit code 2, and its message is not passed on", (code, out)); code, out, _ = live([box()], lost=1); check(code == 2, "docker answers for no container: exit code 2", (code, out)); code, out, _ = live([]); check(code == 0 and "No container runs here" in out, "no container at all", out)
    code, out, calls = live([BAD[4][1]], program="podman"); check(code == 1 and settings(out) == ["host-processes"] and calls, "podman, if there is no docker", (code, out)); r = subprocess.run([sys.executable, "-B", TOOL], capture_output=True, text=True, env={"PATH": T + "/empty"}); check(r.returncode == 2 and "neither docker nor podman" in r.stderr, "neither docker nor podman: exit code 2", r)
finally: shutil.rmtree(T, ignore_errors=True)
print("RESULT", "FAIL" if fails else "PASS", f"{n - fails} of {n}"); sys.exit(bool(fails))
