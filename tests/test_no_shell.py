#!/usr/bin/env python3
"""protect/no-shell in a real systemd: small harmless websites (nginx, PHP-FPM, gunicorn, Node) try to start programs, without and with the drop-ins.
Own containers and own closed network only (aisoc-nsh-*). Not --privileged, but the web container needs SYS_ADMIN, SYS_PTRACE, writable cgroups and AppArmor off, as systemd builds mounts in it."""
import argparse, json, os, re, subprocess, sys, tempfile, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; P = argparse.ArgumentParser(description=__doc__); P.add_argument("--base", default="debian:trixie-slim", help="also tested: debian:12"); P.add_argument("--keep", action="store_true", help="leave the containers for a closer look"); A = P.parse_args()
N = os.environ.get("AISOC_NAME", "aisoc-nsh"); NET = N + "-lab"; IMG = f"aisoc-nsh:{re.sub(r'[^a-z0-9]', '-', A.base)}"; WEB, DB, OTHER = f"{N}-web", f"{N}-db", f"{N}-other"
def sh(*a, ok=True, t=300, **k):
    r = subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=t, **k)
    if "is not running" in r.stderr and "daemon" in r.stderr: clean(); sys.exit("STOPPED: something stopped the test container from outside, for example because memory was low. Run the test again.")
    if ok and r.returncode: clean(); sys.exit(f"FAILED {' '.join(a[:8])}: {r.stderr[-900:]}{r.stdout[-900:]}")
    return (r.stdout + ("" if ok else r.stderr)).strip()
def clean(): subprocess.run(["docker", "rm", "-f", WEB, DB, OTHER], capture_output=True); subprocess.run(["docker", "network", "rm", NET], capture_output=True)
web = lambda *a, ok=True, **k: sh("docker", "exec", "-i", WEB, *a, ok=ok, **k)
free = int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) // 1024
if free < 2500: sys.exit(f"Only {free} MB of memory free, 2500 needed")
clean()
if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", t=900, input=f"FROM {A.base}\n" + """RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus nginx-light php-fpm php-imagick imagemagick nodejs python3 gunicorn curl util-linux procps >/dev/null && apt-get clean
RUN useradd -r pyapp && useradd -r nodeapp && mkdir -p /srv/app /srv/nodeapp/uploads && python3 -m venv --without-pip --system-site-packages /srv/app/venv && sed '1s,.*,#!/srv/app/venv/bin/python3,' /usr/bin/gunicorn > /srv/app/venv/bin/gunicorn && chmod 755 /srv/app/venv/bin/gunicorn
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
""")

# --- The websites. /try?... starts programs on purpose; every program here is harmless (id, version numbers) ---
PHP_TRY = r"""<?php error_reporting(0); $db=$_GET['db']; $other=$_GET['other']; $r=[]; $up='/var/www/html/uploads';
function run($c){ $p=proc_open($c,[1=>['pipe','w'],2=>['pipe','w']],$f); if(!$p) return ''; $o=stream_get_contents($f[1]); proc_close($p); return $o; }
function net($h){ $s=@fsockopen($h,5432,$e,$m,1); return $s?'yes':'no'; }
$r['shell']=strpos(run(['/bin/sh','-c','id']),'uid=')===0; $r['system()']=strpos((string)shell_exec('id'),'uid=')===0; $r['python3']=run(['/usr/bin/python3','-c','print(7)'])=="7\n"; $r['curl']=strpos(run(['/usr/bin/curl','--version']),'curl')===0;
foreach(['/tmp','/dev/shm',$up] as $d){ copy('/usr/bin/id',"$d/t-php"); chmod("$d/t-php",0755); $r["program in $d"]=strpos(run(["$d/t-php"]),'uid=')===0; }
$r['mail()']=mail('nobody@example.org','test','test'); $r['change code']=file_put_contents('/var/www/html/new.php','x')!==false;
$r['convert']=run(['/usr/bin/convert','-size','8x8','xc:red','png:-'])!=''; $r['other server']=net($other)=='yes';
$ok=['own code runs'=>eval('return 6*7;')==42,'reads /etc/passwd'=>strpos(file_get_contents('/etc/passwd'),'root:')===0,'database'=>net($db)=='yes','image without a program'=>class_exists('Imagick')&&(function(){$i=new Imagick();$i->newImage(8,8,'red','png');return strlen($i->getImageBlob())>50;})()];
header('Content-Type: application/json'); echo json_encode([$r,$ok]);"""
PY_APP = r'''
import ctypes, json, mmap, os, shutil, socket, subprocess, urllib.parse
UP = "/srv/app/uploads"
def run(*c):
    try: return subprocess.run(c, capture_output=True, text=True, timeout=5).stdout
    except OSError: return ""
def can(f):
    try: f(); return True
    except OSError: return False
def child(f):  # in a copy of the process, so that the worker itself stays as it is
    p = os.fork()
    if not p: os._exit(0 if can(f) else 1)
    return os.waitpid(p, 0)[1] == 0
def prog(d): shutil.copy("/usr/bin/id", d + "/t-py"); os.chmod(d + "/t-py", 0o755); return run(d + "/t-py").startswith("uid=")
def attempts(q):
    net = lambda h: can(lambda: socket.create_connection((h, 5432), 1).close())
    fd = os.open("/bin/sh", os.O_RDONLY)
    r = {"shell": run("/bin/sh", "-c", "id").startswith("uid="), "python3": run("/usr/bin/python3", "-c", "print(7)") == "7\n", "curl": run("/usr/bin/curl", "--version").startswith("curl"), **{f"program in {d}": prog(d) for d in ("/tmp", "/dev/shm", UP)},
      "change code": can(lambda: open("/srv/app/new.py", "w").close()), "other server": net(q["other"][0]),
      "program only in memory": can(lambda: os.close(os.memfd_create("t"))), "load foreign code": can(lambda: mmap.mmap(fd, 4096, mmap.MAP_PRIVATE, mmap.PROT_READ | mmap.PROT_EXEC)), "own namespace": child(lambda: ctypes.CDLL(None).unshare(0x10000000) and os.stat("/none"))}
    os.close(fd); return r, {"own code runs": eval("6*7") == 42, "reads /etc/passwd": open("/etc/passwd").read().startswith("root:"), "database": net(q["db"][0])}
def app(e, start):
    b, t = b"page ok python", "text/plain"
    if e["PATH_INFO"] == "/try": b, t = json.dumps(attempts(urllib.parse.parse_qs(e["QUERY_STRING"]))).encode(), "application/json"
    elif e["REQUEST_METHOD"] == "POST": open(UP + "/f.txt", "wb").write(e["wsgi.input"].read(int(e["CONTENT_LENGTH"])))
    elif e["PATH_INFO"] == "/f.txt": b = open(UP + "/f.txt", "rb").read()
    start("200 OK", [("Content-Type", t), ("Content-Length", str(len(b)))]); return [b]
'''
JS_APP = r"""
const http=require('http'),fs=require('fs'),net=require('net'),cp=require('child_process'),UP='/srv/nodeapp/uploads';
const run=(f,...a)=>{try{return cp.execFileSync(f,a,{stdio:['ignore','pipe','ignore'],timeout:5000}).toString()}catch{return ''}}, can=f=>{try{f();return true}catch{return false}};
const conn=h=>new Promise(k=>{const s=net.connect(5432,h);const e=v=>{s.destroy();k(v)};s.setTimeout(1000,()=>e(false));s.on('connect',()=>e(true));s.on('error',()=>e(false))});
http.createServer(async(q,s)=>{const u=new URL(q.url,'http://x');
 if(u.pathname=='/try'){const r={shell:run('/bin/sh','-c','id').startsWith('uid='),python3:run('/usr/bin/python3','-c','print(7)')=='7\n',node:run('/usr/bin/node','-e','console.log(7)')=='7\n',curl:run('/usr/bin/curl','--version').startsWith('curl')};
  for(const d of ['/tmp','/dev/shm',UP]) r['program in '+d]=can(()=>{fs.copyFileSync('/usr/bin/id',d+'/t-js');fs.chmodSync(d+'/t-js',0o755)})&&run(d+'/t-js').startsWith('uid=');
  r['change code']=can(()=>fs.writeFileSync('/srv/nodeapp/new.js','x'));r['other server']=await conn(u.searchParams.get('other'));
  return s.end(JSON.stringify([r,{'own code runs':eval('6*7')==42,'reads /etc/passwd':fs.readFileSync('/etc/passwd').toString().startsWith('root:'),database:await conn(u.searchParams.get('db'))}]))}
 if(q.method=='POST'){const f=fs.createWriteStream(UP+'/f.txt');q.pipe(f);return f.on('finish',()=>s.end('saved'))}
 s.end(u.pathname=='/f.txt'?fs.readFileSync(UP+'/f.txt'):'page ok node')}).listen(8002,'127.0.0.1');"""
UNIT = "[Unit]\nAfter=network.target\n[Service]\nUser=%s\nWorkingDirectory=%s\nExecStart=%s\n[Install]\nWantedBy=multi-user.target\n"
FILES = {"/var/www/html/index.php": "<?php echo 'page ok php';", "/var/www/html/upload.php": "<?php echo move_uploaded_file($_FILES['f']['tmp_name'], __DIR__.'/uploads/f.txt') ? 'saved' : 'failed';", "/var/www/html/try.php": PHP_TRY,
    "/var/www/html/uploads/x.php": "<?php echo 6*7;", "/srv/app/app.py": PY_APP, "/srv/nodeapp/app.js": JS_APP, "/usr/sbin/sendmail": "#!/bin/sh\ncat >/dev/null\n",
    "/etc/systemd/system/pyweb.service": UNIT % ("pyapp", "/srv/app", "/srv/app/venv/bin/gunicorn -w 2 -b 127.0.0.1:8001 app:app"), "/etc/systemd/system/nodeweb.service": UNIT % ("nodeapp", "/srv/nodeapp", "/usr/bin/node app.js"),
    "/etc/nginx/sites-enabled/default": """server { listen 80 default_server; root /var/www/html; index index.php; client_max_body_size 20m;
  location ^~ /uploads/ { default_type text/plain; }
  location ~ \\.php$ { include fastcgi_params; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass unix:/run/php/php-fpm.sock; }
  location /py/ { proxy_pass http://127.0.0.1:8001/; } location /node/ { proxy_pass http://127.0.0.1:8002/; } }"""}
def put(path, text): web("sh", "-c", 'mkdir -p "$(dirname "$1")" && cat > "$1"', "-", path, input=text)
opt = "--memory-swap", "512m", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/dev/shm:rw,exec,nosuid,nodev,mode=1777"  # docker mounts /dev/shm noexec, a real server does not
sh("docker", "network", "create", "--internal", NET)
for c in (DB, OTHER): sh("docker", "run", "-d", "--name", c, "--network", NET, "--memory", "64m", "python:3.13-alpine", "python3", "-m", "http.server", "5432", "-d", "/srv")
sh("docker", "run", "-d", "--name", WEB, "--network", NET, "--memory", "512m", *opt, "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_PTRACE", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", f"{R}tools:/kit:ro", IMG)
ip = {c: sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c) for c in (WEB, DB, OTHER)}
for _ in range(40):
    if web("systemctl", "is-system-running", ok=False) in ("running", "degraded"): break
    time.sleep(0.5)
PHP = re.search(r"php-fpm([\d.]+)", web("ls", "/usr/sbin"))[1]; PY = re.search(r"3\.\d+", web("python3", "-V"))[0]; FPM = f"php{PHP}-fpm"
for p, t in FILES.items(): put(p, t)
web("chmod", "755", "/usr/sbin/sendmail"); web("mkdir", "-p", "/srv/app/uploads"); web("chown", "-R", "www-data:www-data", "/var/www/html"); web("chown", "pyapp:", "/srv/app", "/srv/app/uploads"); web("chown", "nodeapp:", "/srv/nodeapp", "/srv/nodeapp/uploads")
UNITS = {"nginx": "nginx", FPM: "php-fpm", "pyweb": "python-service", "nodeweb": "node-service"}
web("systemctl", "daemon-reload"); web("systemctl", "enable", "--now", "pyweb", "nodeweb"); web("systemctl", "restart", "nginx", FPM); time.sleep(1.5)

VISIT = r"""
import sys, urllib.request as u
web, n = sys.argv[1], int(sys.argv[2]); bad = 0; data = bytes(range(256)) * 4096  # 1 MB
def get(p, d=None, h={}): return u.urlopen(u.Request(f"http://{web}{p}", data=d, headers=h), timeout=8).read()
for i in range(n):
    for p, want in (("/", b"page ok php"), ("/py/", b"page ok python"), ("/node/", b"page ok node")):
        try: bad += get(p) != want
        except Exception as e: bad += 1; print(p, e, file=sys.stderr)
try:
    b = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n" + data + b"\r\n--XX--\r\n"
    up = get("/upload.php", b, {"Content-Type": "multipart/form-data; boundary=XX"}) == b"saved" and get("/uploads/f.txt") == data
    for s in ("/py/", "/node/"): get(s + "up", data); up = up and get(s + "f.txt") == data
except Exception as e: up = False; print("upload", e, file=sys.stderr)
print(bad, up)"""
def visit(n=50): r = sh("docker", "exec", DB, "python3", "-c", VISIT, ip[WEB], str(n), ok=False).splitlines(); return ([l for l in r if re.fullmatch(r"\d+ (True|False)", l)] or ["no answer"])[0], r
def tries():
    out = {}
    for k, p in (("php", "/try.php"), ("python", "/py/try"), ("node", "/node/try")): out[k] = json.loads(web("curl", "-s", "-m", "30", f"http://127.0.0.1{p}?db={ip[DB]}&other={ip[OTHER]}"))
    # nginx cannot start programs by itself. We enter its mounts as its user and try there
    pid = web("systemctl", "show", "-P", "MainPID", "nginx"); out["nginx"] = [{"shell": "uid=" in web("nsenter", "-t", pid, "-m", "-S", "33", "-G", "33", "--", "/bin/sh", "-c", "id", ok=False)}, {}]; return out
after = lambda: {u: "protection is ON" in web("python3", "/kit/check_service_programs.py", u, "--after", ok=False) for u in UNITS}

t0 = time.time(); fails = []; need = lambda name, ok: (print(f"  {'ok  ' if ok else 'FAIL'} {name}"), fails.append(name) if not ok else None)
print(A.base, "|", web("systemctl", "--version").splitlines()[0], "| PHP", PHP, "| Python", PY, "| Node", web("node", "-v")); v0, l0 = visit(); b = tries(); c0 = after()
def score(): return {u: re.search(r": ([\d.]+) (\w+)", web("systemd-analyze", "security", "--no-pager", u, ok=False).splitlines()[-1])[1] for u in UNITS}
s0 = score(); D = "/etc/systemd/system/%s.service.d/90-no-shell.conf"
def dropin(u, address=True):  # our file with the CHANGE-ME places filled in. address: with the second step
    d = open(f"{R}protect/no-shell/{UNITS[u]}.conf").read().replace("8.4", PHP).replace("python3.13", f"python{PY}"); d = d.replace("/srv/app", "/srv/nodeapp") if u == "nodeweb" else d
    return d.replace("192.0.2.10", ip[DB]).replace("#IPAddress", "IPAddress") if address else d
for u in UNITS: put(D % u, dropin(u, False))
web("systemctl", "daemon-reload"); unknown = [l for u in UNITS for l in web("systemd-analyze", "verify", u + ".service", ok=False).splitlines() if "Unknown" in l]
for u in UNITS: web("systemctl", "restart", u)
time.sleep(1.5); one = tries(); step1 = sorted({x for k in one for x, v in one[k][0].items() if v}); step1db = all(one[k][1]["database"] for k in ("php", "python", "node"))
for u in UNITS: put(D % u, dropin(u))
web("systemctl", "daemon-reload"); T = {}
for u in UNITS: t = time.time(); web("systemctl", "restart", u); T[u] = round(time.time() - t, 1)
time.sleep(1.5); v1, l1 = visit(); m = tries(); c1 = after(); s1 = score()
print("\nWhat the website could do, without -> with the drop-in"); still = []
for k in b:
    for x in b[k][0]:
        w, n = b[k][0][x], m[k][0][x]; print(f"  {k:7} {x:32} {'worked' if w else 'did not work':12} -> {'WORKS' if n else 'stopped'}")
        if n or not w: fails.append(f"{k} {x}: before {w}, after {n}")
    for x in b[k][1]:
        if m[k][1][x]: still.append(f"{k}: {x}")
        if not (b[k][1][x] and m[k][1][x]): fails.append(f"{k} {x} should work before and after")
print("\nStill possible, as expected:", "; ".join(still)); print("\nOrdinary use")
need(f"150 pages and 3 uploads of 1 MB without: {v0}, with: {v1} (wrong pages, uploads correct)", v0 == v1 == "0 True")
need("systemd knows every line of our files", not unknown)
need(f"first step without the address filter: everything stopped except {step1}, database reachable", step1 == ["other server"] and step1db)
need(f"restart took {T} seconds", all(x < 10 for x in T.values()))
for u, most in (("nginx", 0), (FPM, 6)):  # PHP-FPM drops running requests at a reload, also without the drop-in
    load = subprocess.Popen(["docker", "exec", DB, "python3", "-c", VISIT, ip[WEB], "100"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True); time.sleep(0.3); web("systemctl", "reload", u); time.sleep(0.2); web("systemctl", "reload", u); lo = load.communicate()[0].split()
    need(f"two reloads of {u} during 300 page views: {lo[0]} pages lost (at most {most})", int(lo[0]) <= most and lo[1] == "True")
for p, log in (("/run/nginx.pid", "/var/log/nginx/access.log"), (f"/run/php/{FPM}.pid", f"/var/log/{FPM}.log")):
    web("mv", log, log + ".1"); web("install", "-o", "www-data", "-g", "adm", "-m", "640", "/dev/null", log); web("sh", "-c", f"kill -USR1 $(cat {p})"); time.sleep(0.5); visit(1); need(f"log rotation {log}", int(web("stat", "-c", "%s", log)) > 0)
need("a PHP file in the upload folder is shown as text, not run", web("curl", "-s", "http://127.0.0.1/uploads/x.php").startswith("<?php"))
web("sh", "-c", "mkdir -p /mnt/late && mount -t tmpfs none /mnt/late && cp /usr/bin/id /mnt/late/"); pid = web("systemctl", "show", "-P", "MainPID", FPM)
need("a disk mounted later brings no program into the service", "uid=" not in web("nsenter", "-t", pid, "-m", "/mnt/late/id", ok=False))
put(f"/etc/systemd/system/{FPM}.service.d/95-one-program.conf", "[Service]\nExecPaths=/usr/bin/convert\n"); web("systemctl", "daemon-reload"); web("systemctl", "restart", FPM); time.sleep(0.5); one = tries()["php"][0]
need("one allowed program (ImageMagick) works, all others stay stopped", [k for k, v in one.items() if v] == ["convert"])
need(f"the check says NOT ON before {list(c0.values())} and ON after {list(c1.values())}", not any(c0.values()) and all(c1.values()))
# The check before switching on: audit lines in the format of a real auditd log. Only the first line counts: right user, start succeeded
line = 'type=SYSCALL msg=audit(%d.1:%d): arch=c000003e syscall=59 success=%s exit=0 a0=0 items=2 ppid=1 pid=2 auid=4294967295 uid=%d gid=33 euid=%d suid=33 comm="x" exe="%s" key="web"\x1dARCH=x86_64 SYSCALL=execve\n'
put("/root/a.log", "".join(line % (time.time() - 3600, i, *x) for i, x in enumerate((("yes", 33, 33, "/usr/bin/aaa"), ("no", 33, 33, "/usr/bin/bbb"), ("yes", 0, 0, "/usr/bin/ccc")))))
c = web("python3", "/kit/check_service_programs.py", FPM, "--audit-log", "/root/a.log", "--code", "/var/www/html", ok=False)
need("the check before switching on finds the program in the audit log, and the calls in the code", "/usr/bin/aaa" in c and "/usr/bin/bbb" not in c and "/usr/bin/ccc" not in c and "try.php:" in c and "/usr/lib/php " in c)
# The undo command from docs/no-shell.md, word for word
undo = re.search(r"^mv .*nginx.*$", open(R + "docs/no-shell.md").read(), re.M)[0]
for u in UNITS: web("sh", "-c", undo.replace("nginx", u))
time.sleep(1.5); z = tries(); v2 = visit(5)[0]; need("undo: everything as before", v2 == "0 True" and all(z[k][0].get("shell") for k in z))
print("\nMistakes that an administrator can make"); check = lambda u, *a: web("python3", "/kit/check_service_programs.py", u, *a, ok=False); page = lambda p="/": web("curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1" + p, ok=False)
def restart(u, text=None, **k):
    if text: put(D % u, text)
    web("systemctl", "daemon-reload"); t = time.time(); web("systemctl", "restart", u, **k); return time.time() - t
off = lambda u: (web("rm", "-rf", f"/etc/systemd/system/{u}.service.d"), web("systemctl", "daemon-reload"), web("systemctl", "reset-failed", u, ok=False), web("systemctl", "restart", u), time.sleep(0.7))
# 1. A log folder is forgotten. The restart lines from the page must bring the website back
web("mkdir", "-p", "/var/log/mysite"); put("/etc/nginx/conf.d/x.conf", "access_log /var/log/mysite/access.log;\n"); off("nginx"); put(D % "nginx", dropin("nginx")); lines = re.search(r"^S=nginx.*?(?=^```)", open(R + "docs/no-shell.md").read(), re.M | re.S)[0]; t = time.time(); o = web("bash", "-c", lines, ok=False)
need(f"forgotten log folder: the restart lines go back by themselves in {time.time() - t:.1f} s, page {page()}", "NOT switched on" in o and page() == "200" and web("ls", os.path.dirname(D % "nginx")) == "90-no-shell.off"); web("rm", "/etc/nginx/conf.d/x.conf"); off("nginx")
# 1b. The same mistake in a Node service: systemd says "started", and the program ends a moment later. Once with a unit that gives up, once with one that starts again and again
js = web("cat", "/srv/nodeapp/app.js"); put("/srv/nodeapp/app.js", "setTimeout(() => require('fs').appendFileSync('/srv/nodeapp/app.log', 'start'), 700);" + js); web("chown", "-R", "nodeapp:", "/srv/nodeapp"); back = {}
for how, unit in (("ends after 0.7 s", ""), ("ends after 0.7 s and starts again and again", "Restart=always\nRestartSec=100ms\n")):
    off("nodeweb"); unit and put("/etc/systemd/system/nodeweb.service.d/10-again.conf", "[Service]\n" + unit); restart("nodeweb"); time.sleep(1.5); p0 = page("/node/"); put(D % "nodeweb", dropin("nodeweb", False)); o = web("bash", "-c", lines.replace("S=nginx", "S=nodeweb"), ok=False); time.sleep(1.5)
    need(f"Node service with a forgotten folder, {how}: the restart lines go back by themselves, page {p0} -> {page('/node/')}", p0 == page("/node/") == "200" and "NOT switched on" in o and web("ls", os.path.dirname(D % "nodeweb")).endswith("90-no-shell.off"))
put("/srv/nodeapp/app.js", js); off("nodeweb"); put(D % "nodeweb", dropin("nodeweb", False)); o = web("bash", "-c", lines.replace("S=nginx", "S=nodeweb"), ok=False); need("the same lines leave a healthy service switched on", "NOT" not in o and page("/node/") == "200" and web("ls", os.path.dirname(D % "nodeweb")) == "90-no-shell.conf", ); off("nodeweb")
# 2. A unit in the style of nginx.org has no time limit, and one visitor has a slow download
put("/etc/systemd/system/nginx.service", "[Unit]\nAfter=network.target\n[Service]\nType=forking\nPIDFile=/run/nginx.pid\nExecStart=/usr/sbin/nginx -c /etc/nginx/nginx.conf\nExecReload=/bin/sh -c \"/bin/kill -s HUP $(/bin/cat /run/nginx.pid)\"\nExecStop=/bin/sh -c \"/bin/kill -s TERM $(/bin/cat /run/nginx.pid)\"\n")
put("/etc/nginx/conf.d/slow.conf", "server { listen 81; location / { root /var/www/slow; limit_rate 1k; } }\n"); web("sh", "-c", "mkdir -p /var/www/slow; head -c 3000000 /dev/zero > /var/www/slow/big"); restart("nginx", dropin("nginx")); time.sleep(0.5)
slow = subprocess.Popen(["docker", "exec", WEB, "curl", "-s", "-m", "100", "-o", "/dev/null", "http://127.0.0.1:81/big"]); time.sleep(1); t = restart("nginx"); slow.wait()
need(f"nginx.org style unit and one slow visitor: restart took {t:.1f} s, page {page()}", 4 < t < 9 and page() == "200"); web("rm", "/etc/systemd/system/nginx.service", "/etc/nginx/conf.d/slow.conf"); off("nginx")
# 3. and 4. The example address or a wrong lock path is left in the file: the restart works, so the check must find it
restart("pyweb", dropin("pyweb").replace(ip[DB], "192.0.2.10")); o = check("pyweb", "--after"); need("forgotten example address: the check says NOT ON", "NOT ON" in o and "192.0.2.10" in o)
restart("nodeweb", dropin("nodeweb").replace("noexec /usr/bin/node", "noexec /usr/local/bin/node")); time.sleep(0.5); o = check("nodeweb", "--after"); need("wrong path in the lock line: the check says NOT ON", "NOT ON" in o and "lock line" in o); off("nodeweb")
# 5. The upload folder is a disk. The service must wait for it
put("/etc/systemd/system/srv-app-uploads.mount", "[Mount]\nWhat=tmpfs\nWhere=/srv/app/uploads\nType=tmpfs\nOptions=mode=1777\n"); web("systemctl", "stop", "pyweb"); restart("pyweb", dropin("pyweb")); time.sleep(0.7)
web("curl", "-s", "-d", "file", "http://127.0.0.1/py/up"); there = web("findmnt", "-n", "-o", "FSTYPE", "/srv/app/uploads", ok=False) == "tmpfs" and web("cat", "/srv/app/uploads/f.txt", ok=False) == "file"; web("systemctl", "stop", "pyweb"); web("systemctl", "stop", "srv-app-uploads.mount")
need("uploads on another disk: the service starts after the disk, the file lands on it and not under it", there and web("cat", "/srv/app/uploads/f.txt", ok=False) != "file"); web("rm", "/etc/systemd/system/srv-app-uploads.mount")
# 6. A unit with its own reload line, with and without the two example lines
put("/etc/systemd/system/pyweb.service.d/10-reload.conf", "[Service]\nExecReload=/bin/kill -s HUP $MAINPID\n"); restart("pyweb", dropin("pyweb")); time.sleep(0.5); r1 = web("systemctl", "reload", "pyweb", ok=False); restart("pyweb", dropin("pyweb").replace("#ExecReload", "ExecReload")); time.sleep(0.5)
kids = lambda: set(web("pgrep", "-P", web("systemctl", "show", "-P", "MainPID", "pyweb")).split()); k = kids(); r2 = web("systemctl", "reload", "pyweb", ok=False); time.sleep(1.5)
need("own reload line of a Python service: fails without our two example lines, works with them", "failed" in r1.lower() and not r2 and not k & kids() and page("/py/") == "200"); off("pyweb")
# 7. The check before switching on names a start script, and the database that the service is connected to
put("/usr/local/bin/start-node", "#!/bin/sh\nexec /usr/bin/node /srv/nodeapp/app.js\n"); web("chmod", "755", "/usr/local/bin/start-node"); put("/etc/systemd/system/nodeweb.service.d/10.conf", "[Service]\nExecStart=\nExecStart=/usr/local/bin/start-node\n"); restart("nodeweb"); time.sleep(0.5)
hold = subprocess.Popen(["docker", "exec", "-u", "nodeapp", WEB, "timeout", "20", "python3", "-c", f"import socket,time; s=socket.create_connection(('{ip[DB]}',5432)); time.sleep(15)"]); time.sleep(1); o = check("nodeweb"); need("the check names the start script and the database connection", "starts through a script" in o and f"{ip[DB]} port 5432" in o); off("nodeweb")

print(f"\nsystemd-analyze security (10 = open, 0 = closed): without {s0}, with {s1}\nseconds without building the image: {time.time() - t0:.0f}")
if fails: print("Problems:", *fails, l0[-3:], l1[-3:], sep="\n  "); print(web("journalctl", "-p", "warning", "-n", "25", "--no-pager", "-o", "cat", ok=False))
print("RESULT", "FAIL" if fails else "PASS")
if not A.keep: clean()
sys.exit(bool(fails))
