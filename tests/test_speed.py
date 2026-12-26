#!/usr/bin/env python3
"""What do the settings of this kit cost in speed? Real nginx, the real web firewall image, the real fail2ban. A measurement, no pass or fail.
  python3 tests/test_speed.py nginx [--system ubuntu|rocky]   nginx without our files, then with the log, the closed paths and the write list added one after the other. 90 seconds
  python3 tests/test_speed.py waf                             the web firewall with the settings of protect/waf: switched off, watching, blocking, and the image without our settings. 3 minutes
  python3 tests/test_speed.py fail2ban [--system ...]         how many log lines a second can fail2ban read with the jails of this kit? 1 minute
Program "wrk" sends ordinary requests of a browser without encryption, so our part stands out. Every variant runs several times, in turns, and the middle value counts.
"processor time" is what the kernel counted for the container, divided by the requests. Other work on the computer changes it less than the other numbers.
Own containers without a network. Needs docker, 1 GB of free memory and 6 processors."""
import argparse, json, os, re, shutil, statistics, subprocess, sys, tempfile, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tests"); sys.dont_write_bytecode = True; import systems
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("part", choices=("nginx", "waf", "fail2ban")); P.add_argument("--system", default="debian", choices=systems.SYSTEMS); P.add_argument("--rounds", type=int, default=3); P.add_argument("--seconds", type=int, default=3); P.add_argument("--cpus", default="2,4", help="the two processors for the server"); P.add_argument("--load-cpus", default="8-11", help="the processors for the program that sends"); A = P.parse_args()
N = os.environ.get("AISOC_NAME", "aixtest") + "-speed-" + A.part; TOP = tempfile.mkdtemp(prefix="speed-", dir=os.environ.get("AISOC_TMP")); T = TOP + "/t"; os.mkdir(T); os.chmod(T, 0o755); names = []; HOST = "shop.example"
def docker(*a, ok=True, t=300, **k):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, errors="replace", timeout=t, **k)
    if ok and r.returncode: end(f"BROKEN RUN: {' '.join(a[:6])}: {(r.stderr + r.stdout)[-900:]}")
    return (r.stdout + ("" if ok else r.stderr)).strip()
def end(text=0): names and docker("rm", "-f", *names, ok=False); shutil.rmtree(TOP, ignore_errors=True); sys.exit(text)
def run(name, img, *cmd, x=()): names.append(f"{N}-{name}"); docker("rm", "-f", f"{N}-{name}", ok=False); docker("run", "-d", "--name", f"{N}-{name}", *x, img, *cmd)
def put(name, text): open(f"{T}/{name}", "w").write(text); os.chmod(f"{T}/{name}", 0o644)
on = lambda f: re.sub(r"(?m)^  # www\.example\.org  1;.*$", f"  {HOST} 1;", open(R + "protect/" + f).read())
if not docker("images", "-q", "aisoc-load:1"): docker("build", "-t", "aisoc-load:1", "-", t=600, input="FROM debian:trixie-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends wrk >/dev/null && apt-get clean\n")
# Four ordinary requests of a browser, in turns. {body}: also a JSON text of 1 KB with POST, as an application sends it
LUA = 'local h = {["Host"]="%s",["User-Agent"]="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",["Accept"]="text/html,application/json",["Accept-Language"]="en-US,en;q=0.9",["Sec-Fetch-Mode"]="navigate",["Referer"]="https://shop.example/list"}\nlocal j = {}; for k, v in pairs(h) do j[k] = v end; j["Content-Type"] = "application/json"\nlocal body = \'{"text":"\' .. string.rep("ordinary words of a customer ", 35) .. \'"}\'\nlocal p = {%s}; local n = 0\nrequest = function() n = n + 1; local x = p[n %% #p + 1]; if x == "POST" then return wrk.format("POST", "/api/orders", j, body) end; return wrk.format("GET", x, h) end\n'
def load(path_name, port, conns, threads=2):
    """-> (requests a second, average time of an answer in microseconds, answers that were refused)"""
    o = docker("run", "--rm", "--network", f"container:{N}-server", "--cpuset-cpus", A.load_cpus, "--memory", "256m", "-v", f"{T}:/t:ro", "aisoc-load:1", "wrk", "-t", str(min(threads, conns)), "-c", str(conns), "-d", f"{A.seconds}s", "-s", f"/t/{path_name}.lua", f"http://127.0.0.1:{port}/")
    for c in [x for x in names if not x.endswith("-target")]: docker("exec", c, "sh", "-c", "for f in /var/log/nginx/*.log /var/log/ai-waf/*; do [ ! -f $f ] || : > $f; done", ok=False)  # the logs are in memory here
    lat, unit = re.search(r"Latency\s+([\d.]+)(us|ms|s)", o).groups(); n = int(re.search(r"(\d+) requests in", o)[1]); bad = re.search(r"Non-2xx or 3xx responses: (\d+)", o); return float(re.search(r"Requests/sec:\s+([\d.]+)", o)[1]), float(lat) * {"us": 1, "ms": 1e3, "s": 1e6}[unit], int(bad[1]) if bad else 0, n
def cpu(): cid = docker("inspect", "-f", "{{.Id}}", f"{N}-server"); return int(re.search(r"usage_usec (\d+)", open(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope/cpu.stat").read())[1])
def table(variants, script):
    """variants: name -> port. Runs them in turns."""
    got = {v: [] for v in variants}; [load(script, p, 10) for p in variants.values()]
    for _ in range(A.rounds):
        for v, p in variants.items(): u = cpu(); rps, _, bad, n = load(script, p, 50); c = (cpu() - u) / n; _, lat, b2, _ = load(script, p, 1); got[v].append((rps, lat, c)); (bad or b2) and end(f"BROKEN RUN: {v}: {bad + b2} ordinary requests were refused")
    print(f"{'':44} requests/s   one answer (microseconds)   processor time per request (microseconds)"); first = None
    for v, g in got.items():
        m = [statistics.median(x) for x in zip(*g)]; first = first or m; print(f"{v:44} {m[0]:10,.0f}   {m[1]:10.0f} ({m[1] - first[1]:+.0f}){'':12} {m[2]:8.1f} ({m[2] - first[2]:+.1f})", flush=True)

if A.part == "nginx":
    IMG = systems.image(A.system); inc = "include /p/nginx-ai-agents.conf; "; own = "access_log /var/log/nginx/ai.json.log ai_json; "; lim = "limit_req_status 429; limit_req_dry_run on; limit_req zone=ai_general burst=40 nodelay; "
    put("closed.conf", on("nginx-closed-paths.conf")); put("write.conf", on("nginx-write-list.conf").replace('  # "~*^POST /api/orders/*$"', '  "~*^POST /api/orders/*$"')); put("page.html", "<html>" + "x" * 1000 + "</html>\n"); put("web.lua", LUA % (HOST, '"/item?id=17&page=2", "/", "/list?sort=price&q=apple%%20juice", "/item?id=99&token=abc"'.replace("%%", "%")))
    C1 = "access_log /var/log/nginx/ai-closed.log ai_closed if=$ai_closed_log; if ($ai_closed_block) { return 403; } "; W1 = "access_log /var/log/nginx/ai-write.log ai_write if=$ai_write_log; if ($ai_write_block) { return 403; } "
    stages = {"nginx with its ordinary log": ("", "access_log /var/log/nginx/access.log; "), "+ nginx-ai-agents.conf (log, limits watching)": (inc, own + lim), "+ nginx-closed-paths.conf": (inc + "include /t/closed.conf; ", own + lim + C1), "+ nginx-write-list.conf": (inc + "include /t/closed.conf; include /t/write.conf; ", own + lim + C1 + W1)}
    # One nginx for each variant, so that no variant carries the settings of another one
    for i, (http, srv) in enumerate(stages.values()): put(f"n{i}.conf", f"user {systems.WEB[A.system]}; worker_processes 2; pid /run/n{i}.pid; error_log /dev/null crit; events {{ worker_connections 1024; }} http {{ include /etc/nginx/mime.types; access_log off; {http} server {{ listen {8000 + i}; server_name {HOST}; {srv} root /srv; location / {{ default_type text/html; try_files /page.html =404; }} }} }}")
    run("server", IMG, "sh", "-c", "mkdir -p /srv; cp /t/page.html /srv/; " + "".join(f"nginx -c /t/n{i}.conf; " for i in range(4)) + "sleep 600", x=("--network", "none", "--cpuset-cpus", A.cpus, "--memory", "1g", "--tmpfs", "/var/log/nginx", "-v", f"{T}:/t:ro", "-v", f"{R}protect:/p:ro")); time.sleep(2)
    if docker("exec", f"{N}-server", "sh", "-c", "ls /run/n*.pid | wc -l") != "4": end("BROKEN RUN: " + docker("logs", f"{N}-server", ok=False)[-900:])
    print(docker("exec", f"{N}-server", "nginx", "-v", ok=False), "on", A.system + ", 2 processors, a page of 1 KB, 50 connections that stay open"); table({v: 8000 + i for i, v in enumerate(stages)}, "web"); end()

if A.part == "waf":
    put("target.conf", 'worker_processes 2; events{} http{ access_log off; server{ listen 3000; client_max_body_size 0; default_type text/plain; location / { return 200 "ok"; } } }'); put("pages.lua", LUA % (HOST, '"/item?id=17&page=2", "/list?sort=price&q=apple%20juice"')); put("json.lua", LUA % (HOST, '"POST"'))
    s = json.loads(docker("compose", "-f", R + "protect/waf/compose.yaml", "config", "--format", "json"))["services"]["waf"]; os.mkdir(T + "/none")
    for i, (n, mode) in enumerate((("off", "Off"), ("watch", "DetectionOnly"), ("on", "On"), ("stock", "On"))):
        x = ["--memory", "768m", "--cpuset-cpus", A.cpus] + (["--network", "none"] if i == 0 else ["--network", f"container:{N}-server"])
        # Exactly the settings of compose.yaml. Changed: the switch, the target, the ports, and 2 processes for 2 processors
        for k, v in {**(s["environment"] if n != "stock" else {"MODSEC_AUDIT_LOG": "/dev/null", "ACCESSLOG": "/dev/null"}), "MODSEC_RULE_ENGINE": mode, "BACKEND": "http://127.0.0.1:3000", "NGINX_WORKER_PROCESSES": "2", "PORT": str(8080 + i), "SSL_PORT": str(8443 + i), "SERVER_NAME": HOST}.items(): x += ["-e", f"{k}={v}"]
        for v in s["volumes"] if n != "stock" else []: x += ["--tmpfs", v["target"] + ":uid=101,mode=755"] if v["target"] == "/var/log/ai-waf" else ["-v", {"/run/ai-blocked": T + "/none"}.get(v["target"], v["source"]) + ":" + v["target"] + (":ro" if v.get("read_only") else "")]  # the logs are in memory here, 101 is the user of the image
        for v in s["tmpfs"]: x += ["--tmpfs", v]
        run("server" if i == 0 else n, s["image"], x=x)
        for _ in range(60):
            if docker("exec", names[-1], "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"http://127.0.0.1:{8080 + i}/healthz", ok=False).startswith("200"): break
            time.sleep(.5)
        else: end("BROKEN RUN: the web firewall did not start: " + docker("logs", names[-1], ok=False)[-900:])
        if i == 0: run("target", "nginx:alpine", x=("--network", f"container:{N}-server", "--cpuset-cpus", A.load_cpus, "--memory", "64m", "-v", T + "/target.conf:/etc/nginx/nginx.conf:ro")); time.sleep(1)
    cid = {n: docker("inspect", "-f", "{{.Id}}", f"{N}-{n}") for n in ("server", "watch", "on", "stock")}; total = lambda: sum(int(re.search(r"usage_usec (\d+)", open(f"/sys/fs/cgroup/system.slice/docker-{c}.scope/cpu.stat").read())[1]) for c in cid.values()); cpu = total
    o = docker("exec", f"{N}-server", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8082/?q=%3Cscript%3Ealert(1)%3C/script%3E", "-H", "Host: " + HOST, ok=False); o == "403" or end(f"BROKEN RUN: the blocking firewall answered {o} to an attack text")
    print("web firewall in front of a target that answers at once, 2 processors, 50 connections")
    for script, text in (("pages", "pages with two parameters (GET)"), ("json", "1 KB of JSON (POST)")): print("\n" + text); table({"the same image, firewall switched off": 8080, "watching (DetectionOnly)": 8081, "blocking (On)": 8082, "the image as it comes, blocking": 8083}, script)
    end()

# fail2ban: real log lines of an ordinary browser, written by nginx with our format, then one line with a tool name at the end. When does fail2ban report it?
IMG = systems.image(A.system); LINES = 30000; F = R + "protect/fail2ban/"; fmt = re.search(r"log_format ai_json escape=json '([^']*)';", open(R + "protect/nginx-ai-agents.conf").read())[1]
def line(i, ip, ua, st=200, person=True): v = {"time_iso8601": "@TIME@", "remote_addr": ip, "request_method": "GET", "ai_path": f"/item/{i % 500}", "ai_path_plain": f"/item/{i % 500}", "ai_args": f"id={i}&page=2", "status": str(st), "ai_host": HOST, "ai_http_host": HOST, "server_protocol": "HTTP/2.0", "ai_agent": ua, "ai_scheme": "https", "ai_referer": "https://shop.example/list", **({"ai_lang": "en-US,en;q=0.9", "ai_mode": "navigate", "ai_ch": '\\"Chromium\\";v=\\"149\\"'} if person else {})}; return re.sub(r"\$(\w+)", lambda x: v.get(x[1], ""), fmt) + "\n"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"; put("people", "".join(line(i, f"198.18.{i % 200}.{i % 250 + 1}", UA) for i in range(LINES))); put("tool", line(0, "198.19.0.1", "PentAGI/1.0", person=False)); put("tool2", line(0, "198.19.0.2", "PentAGI/1.0", person=False))
run("server", IMG, "sh", "-c", f"cd /p; cp filter-ai-agents.conf /etc/fail2ban/filter.d/ai-agents.conf; for a in nftables nginx mark; do cp action-ai-agents-$a.conf /etc/fail2ban/action.d/ai-agents-$a.conf; done; cp jail-ai-agents.conf /etc/fail2ban/jail.d/ai-agents.conf; mkdir -p /run/fail2ban /var/log/nginx; : > /var/log/nginx/ai.json.log; exec fail2ban-server -xf --logtarget /var/log/fail2ban.log start", x=("--network", "none", "--cpuset-cpus", A.cpus, "--memory", "512m", "-v", f"{T}:/t:ro", "-v", F + ":/p:ro"))
ex = lambda c: docker("exec", f"{N}-server", "sh", "-c", c, ok=False)
def until(ip, t=120):
    s = time.time()
    while time.time() - s < t:
        if f"[ai-agents] Ban {ip}" in ex("cat /var/log/fail2ban.log"): return time.time() - s
        time.sleep(.1)
    end("BROKEN RUN: fail2ban did not report the line: " + ex("tail -5 /var/log/fail2ban.log"))
for _ in range(60):
    if "ai-agents-again" in ex("fail2ban-client status"): break
    time.sleep(.5)
add = lambda f: ex(f"sed \"s/@TIME@/$(date +%Y-%m-%dT%H:%M:%S%:z)/\" /t/{f} >> /var/log/nginx/ai.json.log"); time.sleep(2); u = cpu(); add("tool"); alone = until("198.19.0.1"); time.sleep(1); u = cpu(); add("people"); add("tool2"); s = time.time(); until("198.19.0.2")
last = cpu(); quiet = 0
while quiet < 3: time.sleep(1); now = cpu(); quiet = quiet + 1 if now - last < 60000 else 0; last = now
used = (last - u) / 1e6; took = time.time() - s - 3; mem = int(open(f"/sys/fs/cgroup/system.slice/docker-{docker('inspect', '-f', '{{.Id}}', N + '-server')}.scope/memory.peak").read())
print(f"fail2ban {ex('fail2ban-server --version')} on {A.system}, 7 jails that read the log of nginx: {LINES:,} ordinary lines were read in {took:.0f} s with {used:.1f} s of processor time. That is {LINES / took:,.0f} lines a second and {used / LINES * 1e6:.0f} microseconds per line. Memory at most {mem / 2**20:.0f} MB. One line alone was reported after {alone:.1f} s"); end()
