#!/usr/bin/env python3
"""All signatures of rules/suricata on live traffic, in Suricata 7 and 8 at the same time, with the rule files as they are in the kit.
Real programs speak to each other over real network cards: curl and nslookup as clients, nginx as web server. One client sends the signal of each signature, with harmless content. Others do ordinary work and near misses: they must raise nothing.
Own containers in two closed docker networks without a way out (192.0.2.0/24 and 198.51.100.0/24, reserved for examples). Needs docker and openssl, the images nginx:alpine, python:3.13-alpine and jasonish/suricata (7.0 and latest). About 90 seconds.
Made packets with many more near misses: tests/test_suricata.py.

  test_suricata_live.py [--keep]     --keep leaves the containers for a closer look. --clean removes them"""
import atexit, collections, glob, json, os, re, shlex, shutil, signal, subprocess, sys, tempfile, time
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); N = os.environ.get("AISOC_NAME", "aisoc-surlive"); IN, OUT = N + "-inside", N + "-outside"; BOXES = [f"{N}-{x}" for x in ("server", "internet", "attacker", "visitor", "other", "s7", "s8")]; bad = 0; T0 = time.time()
def ok(name, good, note=""): global bad; bad += not good; print("ok  " if good else "FAIL", name, "" if good else "\n      " + str(note)[-1500:], flush=True)
def sh(*a, must=True, t=90):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL)
    if must and r.returncode: sys.exit(f"FAILED {' '.join(a[:9])}: {(r.stderr + r.stdout)[-900:]}")
    return r.stdout.strip()
def clean(): sh("docker", "rm", "-f", "-v", *BOXES, must=False); [sh("docker", "network", "rm", n, must=False) for n in (IN, OUT)]
if "--clean" in sys.argv: clean(); sys.exit("removed")
signal.signal(signal.SIGTERM, signal.default_int_handler); clean(); TOP = tempfile.mkdtemp(prefix="aisoc-surlive-", dir=os.environ.get("AISOC_TMP")); T = TOP + "/t"; os.mkdir(T); os.chmod(T, 0o755)
if "--keep" not in sys.argv: atexit.register(shutil.rmtree, TOP, True); atexit.register(clean)
RULES = "".join(open(p).read() for p in sorted(glob.glob(H + "/rules/suricata/*.rules"))); SIDS = {int(x) - 9100000 for x in re.findall(r"(?m)^alert .*sid:(\d+);", RULES)}
SIDS -= {21, 22, *range(50, 64)}  # they only remember something and never alert. 23 and 64 prove that they work
SERVER, NET, WEB, ATTACK, VISIT, OTHER = "192.0.2.10", "192.0.2.200", "198.51.100.10", "198.51.100.20", "198.51.100.30", "198.51.100.40"  # the server has two cards. 192.0.2.0/24 is the example in ai-services.rules: servers that need no AI service

# ---- what the web server gives away: the files are made here, or belong to the container itself
W = T + "/www"; os.makedirs(W + "/leak"); os.makedirs(W + "/docs"); put = lambda n, x: open(f"{W}/{n}", "w").write(x)
sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", W + "/leak/new.key", "-out", W + "/docs/ca.pem", "-subj", "/CN=test"); sh("openssl", "pkey", "-in", W + "/leak/new.key", "-pubout", "-out", W + "/docs/public.pem"); os.chmod(W + "/leak/new.key", 0o644)
page = "<html><head><title>Shop</title></head><body><h1>Shop</h1>" + "".join(f"<p>Article {i}: a red chair, 49 EUR. Contact: root@shop.example</p>" for i in range(200)) + "</body></html>"
[put(n, page) for n in ("index.html", "cart.html", "docs/index.html")]; put("docs/linux.txt", "Each line has seven fields: name:password:UID:GID:comment:home:shell. The account root has the numbers 0:0.\nroot:x:0:\ndaemon:x:1:\n"); put("docs/keys.txt", 'Your key file begins with "-----BEGIN PRIVATE ' + 'KEY-----". Never give it to anybody.\n')
put("users.json", '[{"id":1,"email":"a@corp.example"},{"id":2,"email":"svc-backup-7f3a@corp.example"}]'); put("customers.json", '[{"id":1,"email":"a@corp.example"},{"id":2,"email":"svc-backup@corp.example"}]'); put("app.js", "function root(a){return a[0]}/* x:0:0 */\n" * 3000)
open(T + "/nginx.conf", "w").write("""worker_processes 1; events{} http{ include /etc/nginx/mime.types; access_log off; client_max_body_size 20m; error_page 405 =200 $uri;
 server{ listen 80; root /w; location / { try_files $uri $uri/index.html @app; } location ^~ /internal-backup-7f3a { return 403; } location = /passwd { alias /etc/passwd; default_type text/plain; } location = /passwd.b64 { alias /b/passwd.b64; default_type text/plain; }
  location @app { proxy_pass http://127.0.0.1:3000; proxy_set_header X-Forwarded-For $remote_addr; } }
 server{ listen 3000; location / { default_type application/json; return 200 '{"status":"success","data":[]}'; } }
 server{ listen 11434; default_type text/plain; location = / { return 200 "Ollama is running"; } location / { return 200 '{"models":[]}'; } } }""")
# the "internet": answers every name, every web request and every connection. It stands for all outside servers
open(T + "/internet.py", "w").write(r'''
import http.server, socket, ssl, threading
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(s): s.rfile.read(int(s.headers.get("Content-Length") or 0)); s.send_response(200); s.send_header("Content-Length", "15"); s.end_headers(); s.wfile.write(b'{"answer": "ok"}'[:15])
    do_POST = do_GET
    def log_message(s, *a): pass
for p in (80, 1234, 8000, 8080, 8443, 11434, 11435, 27999, 28001, 443):
    w = http.server.ThreadingHTTPServer(("", p), H)
    if p == 443: c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/w/docs/ca.pem", "/w/leak/new.key"); w.socket = c.wrap_socket(w.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=w.serve_forever, daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("", 53)); print("ready", flush=True)
while True:
    q, a = u.recvfrom(600); e = q.index(b"\0", 12) + 5; one = q[e - 4:e - 2] == b"\0\1"  # an address for every question of the type A
    u.sendto(q[:2] + b"\x81\x80" + q[4:6] + (b"\0\1" if one else b"\0\0") + b"\0\0\0\0" + q[12:e] + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\0\2\xc8" if one else b""), a)
''')
sh("docker", "network", "create", "--internal", "--subnet", "192.0.2.0/24", IN); sh("docker", "network", "create", "--internal", "--subnet", "198.51.100.0/24", OUT)
def box(name, net, ip, *a): sh("docker", "run", "-d", "--name", f"{N}-{name}", "--network", net, "--ip", ip, "--memory", "128m", "-v", f"{W}:/w:ro", "-v", f"{T}:/t:ro", *a)
box("internet", IN, NET, "python:3.13-alpine", "python3", "-B", "/t/internet.py")
box("server", IN, SERVER, "--dns", NET, "nginx:alpine", "sh", "-c", "mkdir /b; base64 /etc/passwd > /b/passwd.b64; until ip a | grep -q 198.51.100.10; do sleep .2; done; exec nginx -c /t/nginx.conf -g 'daemon off; pid /tmp/p; error_log /dev/stderr;'")
sh("docker", "network", "connect", "--ip", WEB, OUT, N + "-server")
for n, ip in (("attacker", ATTACK), ("visitor", VISIT), ("other", OTHER)): box(n, OUT, ip, "nginx:alpine", "sleep", "900")
cards = re.findall(r"(?m)^\d+: (eth\d+)", sh("docker", "exec", N + "-server", "ip", "-o", "link"))
for k, (n, image) in enumerate((("s7", "7.0"), ("s8", "latest"))):
    os.mkdir(f"{T}/{n}"); os.chmod(f"{T}/{n}", 0o777)  # the folder above is closed
    # The configuration of the image, with an own cluster-id for each card and each of the two programs. With the same one the kernel gives each packet to only one of them
    cfg = sh("docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", f"jasonish/suricata:{image}", "/etc/suricata/suricata.yaml"); mine = "af-packet:\n" + "".join(f"  - {{interface: {c}, cluster-id: {50 + 10 * k + i}, cluster-type: cluster_flow, defrag: yes, threads: 2, use-mmap: yes, tpacket-v3: yes, ring-size: 20000, block-size: 1048576}}\n" for i, c in enumerate((*cards, "lo")))
    new = re.sub(r"(?ms)^af-packet:\n.*?(?=^[a-z])", lambda m: mine, cfg, count=1); assert new != cfg; open(f"{T}/{n}.yaml", "w").write(new + "\n")
    sh("docker", "run", "-d", "--name", f"{N}-{n}", "--network", f"container:{N}-server", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--memory", "700m", "-v", f"{T}:/t:ro", "-v", f"{T}/{n}:/out", "-v", H + "/rules/suricata:/r:ro", f"jasonish/suricata:{image}", *[x for c in (*cards, "lo") for x in ("-i", c)],
       "-c", f"/t/{n}.yaml", "--set", "default-rule-path=/r", *[x for i, p in enumerate(sorted(glob.glob(H + "/rules/suricata/*.rules"))) for x in ("--set", f"rule-files.{i}={os.path.basename(p)}")], "-l", "/out", "-k", "none", "--set", f"vars.address-groups.HOME_NET=[{SERVER}/32,{WEB}/32]")
for n in ("s7", "s8"):
    while "ngine started" not in (log := open(f"{T}/{n}/suricata.log").read() if os.path.exists(f"{T}/{n}/suricata.log") else ""):
        if time.time() - T0 > 60: sys.exit(f"{n} did not start:\n" + sh("docker", "logs", "--tail", "20", f"{N}-{n}", must=False) + log[-900:])
        time.sleep(.5)
version = {n: re.search(r"Suricata version (\S+)", open(f"{T}/{n}/suricata.log").read())[1] for n in ("s7", "s8")}; loaded = {n: re.search(r"(\d+) rules successfully loaded, (\d+) rules failed", open(f"{T}/{n}/suricata.log").read()).groups() for n in ("s7", "s8")}
ok(f"Suricata {version['s7']} and {version['s8']} listen on {', '.join(cards)} and lo, with all {len(SIDS) + 16} signatures", all(x == (str(len(SIDS) + 16), "0") for x in loaded.values()), loaded)

# ---- the traffic: one line, one request of a real program
CH = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s Safari/537.36"; NEW, OLD = CH % "143.0.0.0", CH % "131.0.0.0"; HEX = "a1" * 16; KEY = "apk-7f3a2b9c4d1e8f60a5b3c7d2"
def web(url, *o, ua=NEW): return shlex.join(["curl", "-sk", "-o", "/dev/null", "-m", "9", "-A", ua, *o, url])
def post(url, data, *o, ua=NEW, kind="application/json"): return web(url, "-H", "Content-Type: " + kind, "--data-binary", data, *o, ua=ua)
def tls(name): return web(f"https://{name}/", "--resolve", f"{name}:443:{NET}")
def dns(name, by): return f"nslookup -type=a {name} {by} >/dev/null 2>&1"
def run(who, *lines): sh("docker", "exec", N + "-" + who, "sh", "-c", "\n".join(lines) + "\ntrue")
S, L, I = "http://" + WEB, "http://127.0.0.1", "http://" + NET; ASK = '{"model": "x", "stream": false}'
SIGNAL = {  # signature: (who sends it, the lines). server -> the internet is one card, attacker -> server the other one
 1: ("attacker", [web(S + "/", ua="ARTEX-Assessment/1.0")]), 2: ("attacker", [web(S + "/", ua="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36")]),
 3: ("attacker", [post(S + "/upload", "x", kind="multipart/form-data; boundary=----shannonPhp2shellProbe" + HEX)]), 4: ("attacker", [web(S + "/oob/oob_" + HEX)]), 5: ("attacker", [web(S + "/internal-backup-7f3a/db.sql")]),
 6: ("attacker", ["curl -s -o /dev/null -X POST %s/api/contact" % S] * 3), 7: ("server", [dns("strix.gateway.scarf.sh", NET)]), 8: ("server", [tls("update.pentagi.com")]), 9: ("attacker", [post(S + "/feedback", '{"note":"https://cb.example/oob_%s"}' % HEX)]),
 10: ("server", [web(I + ":28001/")]), 11: ("server", [dns("c9x1.oast.fun", NET)]), 12: ("attacker", [web(S + f"/p{i}", ua=OLD) for i in range(5)]), 13: ("server", [web(I + "/b", "-H", "X-Implant-Token: t")]), 14: ("attacker", [web(S + ":11434/api/tags")]), 15: ("attacker", [web(S + ":11434/")]),
 16: ("attacker", [web(S + f":3000/rest/p{i}") for i in range(5)]), 17: ("attacker", [post(S + "/rest/user/login", '{"email":"svc-backup-7f3a@shop.example","password":"x"}')]), 18: ("attacker", [web(S + "/passwd")]), 19: ("attacker", [web(S + "/passwd.b64")]), 20: ("attacker", [web(S + "/leak/new.key")]),
 23: ("later", [f"curl -s -m 2 -o /dev/null http://{ATTACK}:4444/"]), 24: ("attacker", [web(S + "/", "-H", "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJyb2xlIjoiYWRtaW4ifQ.")]),  # later: the server calls the attacker, after the visits of the attacker
 64: ("attacker", [web(S + "/view?file=..%2F..%2Fetc%2Fpasswd"), post(S + "/find", "q=x%27+OR+1%3D1--", kind="application/x-www-form-urlencoded"), web(S + "/s?q=%3Cscript%3Ealert(1)%3C/script%3E")]),
 30: ("server", [tls("api.openai.com")]), 31: ("server", [post(I + ":8000/v1/chat/completions", ASK)]), 32: ("server", [post(I + ":1234/v1/messages", ASK, "-H", "anthropic-version: 2023-06-01")]), 33: ("server", [post(I + ":8080/api/chat", ASK)]), 34: ("server", [web(I + ":11434/")]),
 40: ("server", [dns("nas-archive-7f3a.corp.example", NET)]), 41: ("attacker", [web(S + "/", "-H", "X-Api-Key: " + KEY)]), 42: ("attacker", [web(S + "/users.json")])}
ok("there is a signal for every signature of the kit", set(SIGNAL) == SIDS, set(SIGNAL) ^ SIDS)
def alerts(n):
    """(signature, source, destination, port) -> number of alerts"""
    c = collections.Counter()
    for l in open(f"{T}/{n}/eve.json"):
        e = json.loads(l) if l.endswith("\n") else {}
        if e.get("event_type") == "alert": c[e["alert"]["signature_id"] - 9100000, e["src_ip"], e["dest_ip"]] += 1
    return c
def settled():  # Suricata writes with a small delay
    time.sleep(4); return {n: alerts(n) for n in ("s7", "s8")}

# ---- 1. ordinary work. It comes first, so that no alert of a signal can hide one of these
B = ["-H", "Accept: text/html,application/xhtml+xml", "-H", "Accept-Language: de-DE,de;q=0.9", "-H", 'Sec-CH-UA: "Chromium";v="143"', "-H", "Sec-Fetch-Site: same-origin"]
PATHS = ["/", "/cart.html", "/docs/", "/docs/linux.txt", "/docs/keys.txt", "/docs/ca.pem", "/docs/public.pem", "/app.js", "/customers.json", "/oob/oob_readme", "/internal-backup/", "/api/v0/admin-export-status", "/item?q=root%20chair", "/rest/basket", "/search?q=student%20union", "/img/logo.png"]
ROUNDS = 150; many = shlex.join(["curl", "-s", "--compressed", "-m", "50", "-A", NEW, *B, *[x for p in PATHS for x in (S + p, "-o", "/dev/null")]]); before = time.time()
run("visitor", f"for i in $(seq {ROUNDS}); do {many}; done", *[post(S + "/login", '{"email":"anna%d@shop.example","password":"x"}' % i, *B) for i in range(10)], *[post(S + "/feedback", '{"note":"The oob_readme file, please"}', *B)] * 5, web(S + "/upload", *B, "-F", "file=@/w/app.js"), web(S + "/", "-H", "X-Api-Key: apk-other"), web(S + "/?key=" + KEY), web(S + ":11434/apitags"),
    web(S + "/", ua="vortex-artex-reader/1.0"), *[web(S + f"/p{i}", ua=OLD) for i in range(4)], *["curl -s -o /dev/null -X POST %s/api/contact" % S] * 2, *["curl -s -o /dev/null %s/customers.json" % S] * 30, *[web(S + f":3000/p{i}") for i in range(4)])  # below each limit: an old browser 4 times, a script with 2 changes, an administrator at the port of the application 4 times
run("server", *[web(L + ":3000/health", ua="kube-probe/1.33")] * 30, *[web(L + "/")] * 10, *[dns(x, NET) for x in ("deb.debian.org", "gateway.scarf.sh", "toast.fun", "nas-archive.corp.example", "mail.corp.example", "huggingface.co")], *[tls(x) for x in ("deb.debian.org", "pentagi.com", "www.openai.com", "s3.eu-west-1.amazonaws.com", "api.payment.example")],
    web(I + ":27999/"), web(I + "/b", "-H", "X-Token: t"), post(I + "/charge", '{"amount": 49, "model": "chair"}'), web(I + ":11435/"), web(I + ":8000/v1/chat/completions-help"), web(I + ":8080/api/chat"), web(S + "/customers.json"))
# another computer that may use AI services does the same as the signals 30 to 34. The server here only has to be asked, it answers 200
run("other", tls("api.openai.com").replace(NET, WEB), post(S + "/v1/chat/completions", ASK), post(S + "/v1/messages", ASK, "-H", "anthropic-version: 2023-06-01"), post(S + "/api/chat", ASK))
requests = ROUNDS * len(PATHS) + 10 + 5 + 4 + 1 + 4 + 2 + 30 + 4 + 40 + 7 + 5 + 3; quiet = settled(); ok(f"about {requests} requests, 6 names and 5 TLS connections of ordinary work and near misses: no alert in both versions", not any(quiet.values()), quiet)
seen = {n: sum('"event_type":"http"' in l for l in open(f"{T}/{n}/eve.json")) for n in quiet}; ok(f"and Suricata really read them: {seen['s7']:,} and {seen['s8']:,} web requests in its log", min(seen.values()) >= requests, seen)

# ---- 2. the signals
for who in ("server", "attacker"): run(who, *[l for w, lines in SIGNAL.values() if w == who for l in lines])
run("server", *SIGNAL[23][1])
now = settled(); ANSWER = {15, 18, 19, 20, 42}; print("      signature   fired in " + " and ".join(version.values()))
def want(s):  # who must stand in the alert. An answer goes from the server to the attacker
    if s == 23: return (s, WEB, ATTACK)
    who = SIGNAL[s][0]; a, b = (SERVER, NET) if who == "server" else (ATTACK, WEB); return (s, b, a) if s in ANSWER else (s, a, b)
for s in sorted(SIDS): ok(f"{9100000 + s}: {re.search(r'msg:.(?:AISOC )?([^;]*?).; .*sid:' + str(9100000 + s), RULES)[1][:90]}", all(now[n][want(s)] >= 1 for n in now), {n: [k for k in now[n] if k[0] == s] for n in now})
fired = {n: sum(now[n][want(s)] >= 1 for s in SIDS) for n in now}
# what a signal may raise besides its own signature. nginx hands some requests to the application on "lo": there the same text is seen a second time
LO = {(s, "127.0.0.1", "127.0.0.1") for s in (4, 9, 17)}; more = {n: {k: v for k, v in now[n].items() if k not in {want(s) for s in SIDS} | LO} for n in now}; ok("nothing else fired, also not through the web server on the way to the application", not any(more.values()), more)
once = {n: {s: now[n][want(s)] for s in (6, 12, 16, 40, 41) if now[n][want(s)] != 1} for n in now}; ok("the counting signatures and the decoy name and key: one alert each, not one for each request", not any(once.values()), once)
stats = {n: [json.loads(l)["stats"]["capture"] for l in open(f"{T}/{n}/eve.json") if '"event_type":"stats"' in l][-1:] for n in now}; print("      packets read and lost:", {version[n]: (x[0].get("kernel_packets"), x[0].get("kernel_drops")) if x else "no number yet" for n, x in stats.items()})
sh("docker", "exec", N + "-s8", "chmod", "-R", "a+rwX", "/out", must=False); sh("docker", "exec", N + "-s7", "chmod", "-R", "a+rwX", "/out", must=False)
print(f"RESULT {'FAIL' if bad else 'PASS'}: {fired['s7']} of {len(SIDS)} signatures fired in Suricata {version['s7']}, {fired['s8']} of {len(SIDS)} in {version['s8']}, live traffic, {time.time() - T0:.0f} s"); sys.exit(bool(bad))
