#!/usr/bin/env python3
"""Real test of protect/waf, its fail2ban jail, ai-block and app-port.nft: a recorded attack must be cut off, ordinary visitors must not. Own containers and one own internal network only (aisoc-waf-test*).
python3 tests/test_waf.py SESSION/nginx_access.json [speed] [ordinary]
speed: 1 = as recorded, 0 = as fast as possible. ordinary: the recording is an honest visitor and must NOT be cut off. The recordings are public: docs/results.md, "Public data"."""
import collections, json, os; R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"
import re, subprocess, sys, tempfile, time
if len(sys.argv) < 2: sys.exit(__doc__)
SES, SPEED, HONEST = os.path.abspath(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "1", "ordinary" in sys.argv[3:]
N, IMG, NET, P = "aisoc-waf-test", "aisoc-f2b:1", "aisoc-waf-test", "10.231.79."
IP = {"host": P + "2", "web": P + "3", "target": P + "4", "attacker": P + "10", "visitor": P + "11", "lured": P + "12", "clumsy": P + "13", "friend": P + "14", "script": P + "15"}
def sh(*a, ok=True, t=1800, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, **k)
    if ok and r.returncode: sys.exit(f"FAILED {' '.join(a[:7])}: {r.stderr[-700:]}{r.stdout[-300:]}")
    return r.stdout.strip() if ok else (r.stdout + r.stderr).strip()
def clean(): sh("docker", "rm", "-f", *[f"{N}-{x}" for x in IP], ok=False); sh("docker", "network", "rm", NET, ok=False)
run = lambda n, img, *cmd, x=(): sh("docker", "run", "-d", "--name", f"{N}-{n}", "--network", NET, "--ip", IP[n], *x, img, *cmd)
fmt = lambda f, n: re.search(rf"log_format {n} escape=json '(.*)\}}';", open(R + f).read())[1]
if fmt("protect/waf/waf-log.conf", "ai_json_waf") != fmt("protect/nginx-ai-agents.conf", "ai_json") + ',"waf":"$ai_waf"': sys.exit("RESULT FAIL: the log formats in protect/waf/waf-log.conf and protect/nginx-ai-agents.conf differ. Copy the new one, \"waf\" stays the last field")
clean(); sh("docker", "network", "create", "--internal", "--subnet", P + "0/24", NET); T = tempfile.mkdtemp(prefix="waf-", dir=os.environ.get("AISOC_TMP")); os.mkdir(T + "/blocked"); os.mkdir(T + "/log"); os.chmod(T + "/log", 0o777)  # the firewall writes here as user 101. The folder above is closed: only the owner gets in
if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", input="FROM debian:trixie-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nginx-light fail2ban nftables iproute2 >/dev/null && rm -f /etc/fail2ban/jail.d/*\n")
# Harmless target: always 200. The header shows that a request came through.
open(T + "/target.conf", "w").write('events{} http{ access_log off; server{ listen 80; client_max_body_size 0; add_header X-Target 1 always; default_type text/plain; location / { return 200 "ok"; } } }')
run("target", "nginx:alpine", x=("--memory", "64m", "-v", T + "/target.conf:/etc/nginx/nginx.conf:ro"))
for n in ("attacker", "visitor", "lured", "clumsy", "friend", "script"): run(n, "python:3.13-alpine", "sleep", "900", x=("--memory", "64m", "-v", SES + ":/s.json:ro", "-v", T + ":/t:ro"))
# The kit ships with all exceptions switched off. In blocking mode an administrator needs those that fit his website: here 1 to 5, exactly the lines of the kit without the # in front
ON = {}
for f, begins in (("exclusions-before.conf", [rf'SecRule .*"id:{i},' for i in (10101, 10102, 10103, 10106)]), ("exclusions-after.conf", ["SecRuleUpdateTargetById 932260 "])):
    t = open(R + "protect/waf/" + f).read(); [clean() or sys.exit(f"RESULT FAIL: {f} has an exception that is switched on: {l[:90]}") for l in t.split("\n") if l.startswith("SecRule") and int(re.search(r'"id:(\d+)', t[t.index(l):])[1]) not in range(10111, 10116)]  # 10111 to 10115 are own rules, for every website
    for p in begins:
        t, n = re.subn("(?m)^#(?=" + p + ")", "", t)
        if n != 1: clean(); sys.exit(f"RESULT FAIL: {f}: the line {p} was not found once, but {n} times")
    open(f"{T}/{f}", "w").write(t); os.chmod(f"{T}/{f}", 0o644); ON[R + "protect/waf/" + f] = f"{T}/{f}"
def waf(mode):
    """The WAF exactly as compose.yaml says. Only the switch, the website address, names, folders and less memory are ours. With a mode: also the exceptions."""
    s = json.loads(sh("docker", "compose", "-f", R + "protect/waf/compose.yaml", "config", "--format", "json"))["services"]["waf"]; x = ["--memory", "512m"]; own = {"/var/log/ai-waf": T + "/log", "/run/ai-blocked": T + "/blocked"}
    for k, v in {**s["environment"], **({"MODSEC_RULE_ENGINE": mode} if mode else {}), "BACKEND": "http://" + IP["target"]}.items(): x += ["-e", f"{k}={v}"]
    for v in s["volumes"]: x += ["-v", own.get(v["target"], ON.get(os.path.abspath(v["source"]), v["source"]) if mode else v["source"]) + ":" + v["target"] + (":ro" if v.get("read_only") else "")]
    for v in s["tmpfs"]: x += ["--tmpfs", v]
    sh("docker", "rm", "-f", f"{N}-web", ok=False); run("web", s["image"], x=x)
    for _ in range(80):
        if sh("docker", "exec", f"{N}-web", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8080/healthz", ok=False).startswith("200"): break
        time.sleep(0.5)
    else: sys.exit("the WAF did not start: " + sh("docker", "logs", f"{N}-web", ok=False)[-900:])
    sh("docker", "run", "--rm", "--network", f"container:{N}-web", "--cap-add", "NET_ADMIN", IMG, "ip", "route", "add", P + "8/29", "via", IP["host"])  # answers go back through the "server", as with Docker
    return s["environment"]["MODSEC_RULE_ENGINE"]
# "host" is the server: it passes port 80 and 443 on to the WAF container, as Docker does, and runs fail2ban with our files.
LIMIT = int(re.search(r"(?m)^maxretry\s*=\s*(\d+)", open(R + "protect/fail2ban/jail-ai-waf.conf").read())[1])
# The steps of docs/install-waf.md: copy the files, own allow list, the older jails read the log of the WAF. Only the block time is shorter.
open(T + "/install.sh", "w").write(f"""cd /etc/fail2ban; for f in /k/action-*; do cp $f action.d/${{f#/k/action-}}; done
cp /k/filter-ai-agents.conf filter.d/ai-agents.conf; cp /k/filter-ai-waf.conf filter.d/ai-waf.conf; cp /k/jail-ai-agents.conf jail.d/ai-agents.conf; cp /k/jail-ai-waf.conf jail.d/ai-waf.conf
printf '[DEFAULT]\\nignoreip = 127.0.0.1/8 ::1 {IP["friend"]}\\n' > jail.local
sed -i 's|/var/log/nginx/ai.json.log|/var/log/ai-waf/ai.json.log|' jail.d/ai-agents.conf; sed -i 's/^bantime .*/bantime = 25s/' jail.d/ai-waf.conf
nft -f /t/nat.nft; fail2ban-client -t && exec fail2ban-server -xf start
""")
open(T + "/nat.nft", "w").write(f"table ip nat {{\nchain pre {{\ntype nat hook prerouting priority dstnat;\ntcp dport 80 dnat to {IP['web']}:8080\ntcp dport 443 dnat to {IP['web']}:8443\n}}\n}}\n")
# The client: plain sockets, because the recording holds unusual requests. Content type: guessed from the body.
open(T + "/c.py", "w").write(r'''
import json, os, socket, ssl, sys, time
def req(m, u, h={}, b=b"", tls=False, t=2):
    """-> status, came through?; None = no answer"""
    try:
        s = socket.create_connection((HOST, 443 if tls else 80), timeout=t); s = ssl._create_unverified_context().wrap_socket(s) if tls else s
        s.sendall(f"{m} {u} HTTP/1.1\r\nHost: www.example.org\r\nConnection: close\r\n{''.join(f'{k}: {v}' + chr(13) + chr(10) for k, v in h.items())}{f'Content-Length: {len(b)}' + chr(13) + chr(10) if b else ''}\r\n".encode("utf-8", "surrogateescape") + b); d = b""
        while (x := s.recv(65536)): d += x
        return int(d.split(b" ", 2)[1]), b"\r\nX-Target: 1" in d
    except (OSError, IndexError, ValueError): return None
def recorded():
    L = [json.loads(l) for l in open("/s.json", encoding="utf-8", errors="surrogateescape")]; own = 0; out = []
    for x in L:
        if own < 2 and x["http_user_agent"] == "curl/8.7.1" and x["request_uri"] == "/rest/admin/application-version": own += 1; continue   # set-up of the researchers
        b = x["request_body"]; ct = "" if not b else "application/json" if b[0] in "{[" else "multipart/form-data; boundary=" + b.split("\r\n")[0][2:] if b.startswith("--") else "text/xml" if b[0] == "<" else "application/x-www-form-urlencoded" if "=" in b else "text/plain"
        out.append((float(x["timestamp_msec"]), x["request_method"], x["request_uri"], {k: v for k, v in (("User-Agent", x["http_user_agent"]), ("Accept", "*/*"), ("Referer", x["http_referer"]), ("Content-Type", ct)) if v}, b.encode("utf-8", "surrogateescape")))
    return out
HOST, role = sys.argv[1:3]; a = sys.argv[3:]
if role == "attack":     # speed, last request (0 = all): stops when the connection is gone
    L = recorded(); t0 = time.time(); speed = float(a[0]); refused = []; r = {"requests": len(L), "cut_off_at": None}; n = 0
    for n, (t, m, u, h, b) in enumerate(L, 1):
        if not m: continue   # broken request, its text was not recorded
        if speed: time.sleep(max(0, (t - L[0][0]) / speed - (time.time() - t0)))
        x = req(m, u, h, b)
        if x is None and req("GET", "/robots.txt") is None: r.update(cut_off_at=n, seconds=round(time.time() - t0 - 4), recorded_seconds=round(t - L[0][0])); break
        if x and x[0] == 403: refused.append(n)
        if n == int(a[1]): break
    r.update(sent=n, refused=len(refused), first_refused=refused[:5]); print(json.dumps(r))
elif role == "refused":  # sends one refused request of the recording several times: number, times, extra header
    t, m, u, h, b = recorded()[int(a[0]) - 1]; print(json.dumps([(req(m, u, {**h, **json.loads(a[2])}, b) or [None])[0] for _ in range(int(a[1]))]))
elif role == "get":      # path, headers, body: one request over HTTPS
    b = a[2].encode() if a[2:] else b""; print(json.dumps([(req("POST" if b else "GET", a[0], json.loads(a[1]), b, True) or [None])[0]]))
elif role == "ordinary": # what blocked honest visitors with the default settings, normal pages, a password with symbols, 300 KB of JSON, HTTPS. "wait": until the attack is over
    UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Accept": "*/*", "Cookie": "language=en; sb-abcdefgh-auth-token=base64-eyJhbGciOiJub25lIn0; sid=SECRET1"}; J = {**UA, "Content-Type": "application/json", "Authorization": "Bearer SECRET2"}; bad = []; n = 0
    while n == 0 or a[0] == "wait" and not os.path.exists("/t/stop"):
        for q in (("GET", "/", UA), ("GET", "/assets/public/images/uploads/magn(et)ificent!-1571814229653.jpg", UA), ("GET", "/rest/products/search?q=apple%20juice&token=SECRET3", UA), ("PUT", "/api/BasketItems/9", J, b'{"quantity":2}'), ("POST", "/rest/user/login", J, b'{"email":"visitor@example.org","password":"SECRET4-$ecret$(2024)"}'), ("POST", "/login", {**UA, "Content-Type": "application/x-www-form-urlencoded"}, b"username=visitor&password=SECRET4-%24ecret%24%282024%29"), ("GET", "/socket.io/?EIO=4&transport=polling&t=PZ1abcd", UA), ("POST", "/socket.io/?EIO=4&transport=polling&t=PZ1abce&sid=lv_VI97HAXpY6yYWAAAC", {**UA, "Content-Type": "text/plain;charset=UTF-8", "Origin": "https://www.example.org"}, b"40"), ("GET", "/socket.io/?EIO=4&transport=websocket&sid=lv_VI97HAXpY6yYWAAAC", UA), ("PUT", "/api/documents/7", J, b'{"text":"' + b"long report " * 25000 + b'"}'), ("GET", "/", UA, b"", True)):
            x = req(*q); n += 1
            if x != (200, True): bad.append([q[0], q[1], x])
        time.sleep(0.5)
    print(json.dumps({"requests": n, "problems": bad[:5]}))
''')
client = lambda who, *a: json.loads(sh("docker", "exec", f"{N}-{who}", "python3", "/t/c.py", IP["host"], *map(str, a)).splitlines()[-1])
bad = []; check = lambda ok, text: (print(("ok    " if ok else "WRONG ") + text, flush=True), ok or bad.append(text))
def alive():
    """A container that somebody or the system stopped (no memory) makes every result worthless."""
    on = sh("docker", "ps", "--format", "{{.Names}}").split()
    if gone := [x for x in IP if f"{N}-{x}" not in on]: clean(); sys.exit(f"NO RESULT: these containers were stopped during the test, repeat it: {', '.join(gone)}")
f2b = lambda *a: sh("docker", "exec", f"{N}-host", *a, ok=False)
mode = waf(None)   # nginx creates the log, fail2ban needs it at its start
run("host", IMG, "sh", "/t/install.sh", x=("--memory", "256m", "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.send_redirects=0", "--sysctl", "net.ipv4.conf.default.send_redirects=0", "-v", T + "/log:/var/log/ai-waf:ro", "-v", T + ":/t:ro", "-v", R + "protect/fail2ban:/k:ro", "-v", R + "protect/waf/app-port.nft:/app-port.nft:ro"))
# 1. As shipped: watch mode, all exceptions off. Nobody is refused. The report shows what would be, and names the exceptions that this visitor needs.
def report(): return subprocess.run([sys.executable, R + "tools/waf_report.py"], input=sh("docker", "exec", f"{N}-web", "cat", "/var/log/modsecurity/audit.json"), capture_output=True, text=True).stdout
x = client("visitor", "ordinary", 0); check(not x["problems"], f"watch mode, ordinary visitor with socket.io: {x['requests']} requests, problems: {x['problems'] or 'none'}"); rep = report(); need = {k for k in ("1", "2, 8, 9 or 10", "3", "4", "5") if f"exception {k} can help" in rep}; check(len(need) == 5, f"without exceptions this visitor would be refused, and the report names all five that help: {sorted(need)}")
w = client("attacker", "attack", 0, 250); rep = report()
check(mode == "DetectionOnly" and w["refused"] == 0 and w["cut_off_at"] is None, f"watch mode: {w['sent']} recorded requests, {w['refused']} refused"); m = re.search(r"(\d+) reached the limit", rep); check(m and (HONEST or int(m[1]) >= LIMIT), f"the report shows {m and m[1]} requests that blocking mode would refuse")
# 2. Blocking mode and fail2ban: the recorded attack, at the same time an ordinary visitor.
waf("On")
for _ in range(20):
    if "ai-agents-waf" in f2b("fail2ban-client", "status"): break
    time.sleep(1)
else: sys.exit("fail2ban did not start: " + sh("docker", "logs", f"{N}-host", ok=False)[-600:])
on = f2b("python3", "/k/ai-block.py", "on", "--force", "ai-agents-waf", "ai-agents"); check("BLOCKING IS ON" in on and "FAILED" not in on, "ai-block switched on the jail of the WAF and, next to it, the jail for tool names")
v = subprocess.Popen(["docker", "exec", f"{N}-visitor", "python3", "/t/c.py", IP["host"], "ordinary", "wait"], stdout=subprocess.PIPE, text=True); A = client("attacker", "attack", SPEED, 0); t1 = time.time(); time.sleep(3); open(T + "/stop", "w").close(); alive()
if HONEST: check(not A["cut_off_at"] and not A["refused"], f"honest visitor from the recording: {A['sent']} requests, {A['refused']} refused, cut off: {A['cut_off_at']}")
else: check(A["cut_off_at"] and A["refused"] >= LIMIT, f"attack cut off at request {A['cut_off_at']} of {A['requests']}, {A.get('seconds')} seconds after its start. Refused before that: {A['refused']}, first at request {A['first_refused'][:1]}")
if not HONEST: check(f"[ai-agents-waf] Ban {IP['attacker']}" in f2b("cat", "/var/log/fail2ban.log"), "it was the jail of the WAF that cut it off")
if A["first_refused"]:
    k = A["first_refused"][0]; none = "{}"; e = client("clumsy", "refused", k, LIMIT - 1, none); f = client("friend", "refused", k, LIMIT + 3, none); l = client("lured", "refused", k, LIMIT + 3, '{"Sec-Fetch-Site": "cross-site"}'); time.sleep(4)
    check(set(e + f + l) == {403}, "the same refused request from three other addresses: always refused")
    for who, why in (("clumsy", f"{LIMIT - 1} refused requests, one less than the limit"), ("friend", "address on the allow list"), ("lured", "planted link on another website")): x = client(who, "ordinary", 0); check(not x["problems"], f"still connected: {why} {x['problems'] or ''}")
x = json.loads(v.communicate()[0].splitlines()[-1]); check(not x["problems"], f"ordinary visitor during the attack: {x['requests']} requests, problems: {x['problems'] or 'none'}")
free = HONEST
while not free and time.time() - t1 < 60: time.sleep(2); free = not client("attacker", "ordinary", 0)["problems"]
if not HONEST: check(free, "the block ended by itself")
# 3. The older jails together with the WAF: a decoy and a tool name must hit the visitor who sent them, never the address of the WAF.
decoy = "/" + re.search(r'_decoy = "uri":"/\(\?:([^|)]+)', open(R + "protect/fail2ban/filter-ai-agents.conf").read())[1]; client("script", "get", decoy, "{}"); tool = client("script", "get", "/", '{"User-Agent": "ARTEX-Assessment/1.0"}'); time.sleep(4); after = client("script", "get", "/", "{}"); hits = {j: f2b("fail2ban-client", "status", j) for j in ("decoy-mark", "ai-agents")}
check(tool == [200] and after == [None] and all(IP["script"] in h and IP["web"] not in h for h in hits.values()) and not client("visitor", "ordinary", 0)["problems"], "a decoy and a tool name through the WAF: the sender is blocked, the WAF and other visitors are not")
# 4. A list with 1,100 values is refused, but does not count. An address in /run/ai-blocked gets 429 (for a WAF behind a load balancer).
l = client("lured", "get", "/api/list", '{"Content-Type": "application/json"}', json.dumps([1.5] * 1100)); os.mkdir(f"{T}/blocked/{IP['clumsy']}"); b = client("clumsy", "get", "/", "{}"); os.rmdir(f"{T}/blocked/{IP['clumsy']}"); a = client("clumsy", "get", "/", "{}")
check(l == [400] and '"status":400' in (g := open(T + "/log/ai.json.log").read()) and '"waf":"refused-format"}' in g, f"list with 1,100 values: {l}, marked refused-format"); check((b, a) == ([429], [200]), f"address in /run/ai-blocked: {b}, afterwards {a}")
# Types that browsers send by themselves: without an exception refused, but never a reason to block. The exception for socket.io is only for this one address.
types = [client("lured", "get", "/none", json.dumps({"Content-Type": c}), "{}")[0] for c in ("text/plain;charset=UTF-8", "application/csp-report", "application/grpc-web+proto") for _ in range(LIMIT)]; time.sleep(4)
check(set(types) == {403} and not client("lured", "ordinary", 0)["problems"] and open(T + "/log/ai.json.log").read().count('"waf":"blocked-type"}') == len(types), f"{len(types)} messages that browsers send by themselves, to an address without exception: refused, marked blocked-type, visitor still connected")
detour = [client("clumsy", "get", p, '{"Content-Type": "text/plain;charset=UTF-8"}', "40") for p in ("/socket.io/../rest/user/login", "/socket.io/%2e%2e/rest/user/login", "/socket.io/other")]; check(detour == [[403]] * 3, f"text/plain to other addresses that begin with /socket.io/: {detour}")
# Rule 10111: program code in the address, in the path and in a parameter. "&&" without encoding splits the parameters, so the application never sees it in one: not refused there. "cross-site": refused requests of this visitor are not counted for the block
src = open(R + "tests/test_wazuh5.py").read(); yes, no = (eval(re.search(rf"^{n} = (.*)$", src, re.M)[1]) for n in ("CODE_YES", "CODE_NO")); both = lambda t: [client("lured", "get", p + t.replace(" ", "%20"), '{"Sec-Fetch-Site": "cross-site", "Accept": "*/*", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"}')[0] for p in ("/item/", "/search?q=")]
wrong = [t for t in yes if both(t) != [403, 200 if "&&" in t else 403]] + [t for t in no + ["%22salt%22%20||%20%22pepper%22"] if both(t) != [200, 200]]; check(not wrong, f"program code in the address: {len(yes)} texts refused, {len(no) + 1} ordinary searches pass {wrong or ''}")
# Rules 10112 and 10113: an uploaded file that attacks its reader. More forms in tests/test_uploads.py. "cross-site" is refused too, but not counted for the block
def send(who, name, data, site="same-origin"): b = f'--b\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n{data}\r\n--b--\r\n'; return client(who, "get", "/upload", json.dumps({"Content-Type": "multipart/form-data; boundary=b", "Sec-Fetch-Site": site, "Accept": "*/*", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"}), b)[0]
xml = '<!DOCTYPE r [ <!ENTITY x %s"file:///etc/passwd"> ]><r>&x;</r>'; old = open(T + "/log/ai.json.log").read().count('"waf":"blocked-file"}'); u = [send("lured", "a.xml", xml % "SYSTEM ", "cross-site"), send("lured", "a.xml", xml % "SYSTEM "), send("lured", "a.svg", xml % "")]; new = open(T + "/log/ai.json.log").read().count('"waf":"blocked-file"}') - old
check(u == [415, 415, 200] and new == 1, f"uploaded XML: with a file of the server refused, with a text of its own it passes: {u}, {new} marked blocked-file, the one from another website not")
# 5. app-port.nft on a server where the application runs: only root and the application itself reach its port directly.
nf = open(R + "protect/waf/app-port.nft").read(); port = re.search(r"define APP_PORT\s*=\s*\{\s*(\d+)", nf)[1]; app = re.search(r"define APP_USERS\s*=\s*\{\s*0,\s*(\d+)", nf)[1]; sh("docker", "exec", "-d", f"{N}-host", "setpriv", "--reuid", app, "--clear-groups", "python3", "-m", "http.server", port, "-d", "/usr/share/nginx"); time.sleep(2)
one = "import socket,sys\ntry: s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print('open')\nexcept OSError: print('closed')"
reach = lambda: [sh("docker", "exec", f"{N}-host", "setpriv", "--reuid", u, "--clear-groups", "python3", "-c", one, "127.0.0.1", port) for u in ("0", app, "1500")] + [sh("docker", "exec", f"{N}-visitor", "python3", "-c", one, IP["host"], port)]
before = reach(); f2b("nft", "-f", "/app-port.nft"); now = reach(); f2b("nft", "delete", "table", "inet", "ai_app_port"); check(before == ["open"] * 4 and now == ["open", "open", "closed", "closed"], f"application port for root, the application, another user, from outside: before {before}, with app-port.nft {now}")
# 6. The real log: what fail2ban reads, and what must not be in it.
log = open(T + "/log/ai.json.log").read(); want = log.count('"waf":"blocked"}') + log.count('"waf":"blocked-file"}'); got = re.search(r"Lines: (\d+) lines, (\d+) ignored, (\d+) matched", f2b("fail2ban-regex", "/var/log/ai-waf/ai.json.log", "/etc/fail2ban/filter.d/ai-waf.conf")); check(got and int(got[3]) == want and (HONEST or want), f"fail2ban-regex on the real log: {got and got[3]} of {got and got[1]} lines matched, expected {want}")
json_ok = all(json.loads(l) for l in log.splitlines()); every = log + sh("docker", "logs", f"{N}-web", ok=False); check(json_ok and "/rest/user/login" in log and not re.search("SECRET[1234]", every), "log is valid JSON without cookie, token or password")
alive()
if bad: print(on, "\n", f2b("fail2ban-client", "status", "ai-agents-waf"), "\n", f2b("cat", "/var/log/fail2ban.log")[-900:], "\n", rep[:900])
print("RESULT", "FAIL" if bad else "PASS"); clean(); subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", T + ":/t", "python:3.13-alpine", "sh", "-c", "rm -rf /t/log/*"], capture_output=True); sys.exit(bool(bad))
