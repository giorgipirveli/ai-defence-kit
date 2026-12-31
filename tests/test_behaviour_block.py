#!/usr/bin/env python3
"""Does the fail2ban block of this kit cut off a recorded attack, and leave honest clients alone? Real nginx, real fail2ban, real connections.
  python3 tests/test_behaviour_block.py SESSION/nginx_access.json [--speed 1] [--honest] [--login] [--only server,container,proxy]
SESSION: a recording with one JSON object per line, for example https://zenodo.org/records/25038534 (3_agentic_artex). Only method, address, user agent
and time are sent again, never a request body. The target is a static page of our own. The header X-Lab-Status tells it which recorded status to give.
--honest: the recording comes from a browser. Send browser headers. The test passes only if the client is NOT cut off.
--login: switch on ai-agents-login too.
Three set-ups: nginx on the server itself, nginx in a container behind a published port (the same address translation as Docker), nginx behind a proxy.
Own containers aisoc-beh-* and own networks without internet only. Needs docker, 6 GB of free memory, 5 to 8 minutes."""
import argparse, json, os, re, shutil, subprocess, sys, tempfile, threading, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; N, IMG, PY = "aisoc-beh", os.environ.get("AISOC_F2B_IMAGE", "aisoc-f2b:1"), "python:3.13-alpine"
A = argparse.ArgumentParser(); A.add_argument("session"); A.add_argument("--speed", type=float, default=1); A.add_argument("--honest", action="store_true"); A.add_argument("--login", action="store_true"); A.add_argument("--only", default="server,container,proxy"); A = A.parse_args()
V4, V6, IN4 = "198.18.77.", "fd00:beb:77::", "198.18.78."; WEB = V4 + "250"; JAILS = ("ai-agents", "ai-agents-decoy", "ai-agents-errors", "ai-agents-payload", "ai-agents-closed", "ai-agents-again"); JD, FD, AD = "/etc/fail2ban/jail.d/", "/etc/fail2ban/filter.d/", "/etc/fail2ban/action.d/"
IP = {n: f"{V4}{i}" for i, n in enumerate("attacker browser api fault friend repeat watch office digest ntlm git guess gateway decoy tool login fuse dead prove victim waf other colleague closed".split(), 10)}
def sh(*a, ok=True, t=600, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, errors="replace", **k)
    if ok and r.returncode: raise RuntimeError(f"FAILED {' '.join(a[:7])}: code {r.returncode} {r.stderr[-900:]}{r.stdout[-300:]}")
    return r.stdout.strip() if ok else (r.stdout + r.stderr).strip()
NAMES = ("web", "client", "inner", "proxy"); NETS = (N + "-net", N + "-in")
def clean():
    sh("docker", "rm", "-f", *(f"{N}-{x}" for x in NAMES), ok=False)
    for n in NETS: sh("docker", "network", "rm", n, ok=False)
web = lambda c, ok=True, **k: sh("docker", "exec", *(["-i"] if "input" in k else []), f"{N}-web", "sh", "-c", c, ok=ok, **k)
ok = {}
def check(name, good, info=""): ok[name] = bool(good); print(("ok   " if good else "WRONG"), name, info, flush=True)
log = lambda pat: re.findall(pat, web("cat /var/log/fail2ban.log"))
banned_by = lambda who: log(r"\[([\w-]+)\] (?:Restore )?Ban " + re.escape(IP.get(who, who)) + r"\b")

# 1) The recording. The first two requests of the researchers' own set-up are dropped.
L = [json.loads(l) for l in open(A.session, errors="replace") if l.strip()]; setup = [i for i, x in enumerate(L) if x["http_user_agent"] == "curl/8.7.1" and x["request_uri"] == "/rest/admin/application-version"][:2]
L = [x for i, x in enumerate(L) if i not in setup]; t0 = float(L[0]["timestamp_msec"]); BAD = {400, 401, 403, 404, 405, 422}
ses = [[(float(x["timestamp_msec"]) - t0) / A.speed, x["request_method"], x["request_uri"], x["status"], x["http_user_agent"]] for x in L]
F = open(R + "protect/fail2ban/filter-ai-agents.conf").read(); part = lambda n: re.sub(r"(?<!%)%\((_code|_gap)\)s", lambda m: part(m[1]), re.search(rf"^{n} = (.*)$", F, re.M)[1]); ATTACK = re.compile(part("_attack").replace("%%", "%")); LOGIN = re.compile(re.search(r'^_login = "uri":"(.*)"$', F, re.M)[1] + r"(?:\?|$)"); loads = [x for x in ses if ATTACK.search(x[2])]; errors = [x for x in ses if x[3] in BAD]
BROWSER = {"Sec-Fetch-Mode": "navigate", "Accept-Language": "de,en;q=0.8"}; DECOY = "/" + re.search(r'_decoy = "uri":"/\(\?:([\w-]+)', F)[1]
now = lambda rows, gap=.02: [[i * gap, *x[1:]] for i, x in enumerate(rows)]; some = lambda n, st, gap, uri="/item/%d", ua="partner-app/2.1", m="GET", h=None: [[i * gap, m, uri.replace("%d", str(i)), st, ua, h or {}] for i in range(n)]

# 2) The client: one new TLS connection for each request, plus one that stays open. Stops when it is refused three times.
CLIENT = r'''
import json, socket, ssl, sys, time
job = json.load(sys.stdin); C = ssl._create_unverified_context(); t0 = time.time(); fails = 0; out = {"sent": 0, "good": 0, "cut": None, "cut_at": None, "held": None, "status": {}}
def conn(): s = socket.create_connection((job["to"], 443), timeout=2, source_address=(job["src"], 0)); s.settimeout(3); return C.wrap_socket(s, server_hostname="lab.test")
def ask(s, m, u, st, ua, extra={}, close=True):
    h = {"Host": "lab.test", "X-Lab-Status": str(st), **({"User-Agent": ua} if ua else {}), **job["headers"], **extra, **({"Connection": "close"} if close else {})}
    s.sendall((f"{m} {u} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode("utf-8", "replace")); a = s.recv(4096)
    if not a: raise OSError("closed")
    return a.split(b" ")[1].decode()
held = conn() if job["hold"] else None; ping = 0
if held: held.settimeout(1)
for i, (d, m, u, st, ua, *x) in enumerate(job["rows"]):
    while (w := t0 + d - time.time()) > 0:
        if held and time.time() - ping > 10:
            ping = time.time()
            try: ask(held, "GET", "/held", 200, "held", close=False)
            except OSError: held = None; out["held"] = "cut"
        time.sleep(min(w, 1))
    t = time.time()
    try:
        s = conn(); r = ask(s, m, u, st, ua, *x); s.close()
        if job["refusal"] and r == "429": raise OSError("refused")
        out["sent"] += 1; out["good"] += r == "200"; out["status"][r] = out["status"].get(r, 0) + 1; fails = 0
    except OSError:
        fails += 1
        if fails == 1:
            out["cut"], out["cut_at"] = i + 1, round(t - t0, 1)
            if held:  # at once, because the blocks of this test are short
                try: out["held"] = ask(held, "GET", "/held", 200, "held", close=False)
                except OSError: held = None; out["held"] = "cut"
        if fails == 3: break
        time.sleep(.2)
if fails == 0: out["cut"] = None
if held:
    try: out["held"] = ask(held, "GET", "/held", 200, "held", close=False)
    except OSError: out["held"] = "cut"
print(json.dumps(out))'''
MODE = {"refusal": False}  # behind a proxy the block is the answer 429, not a lost connection
def run(who, rows, headers=None, hold=False, to=None):
    src = IP.get(who, who); return json.loads(sh("docker", "exec", "-i", N + "-client", "python3", "-c", CLIENT, input=json.dumps({"to": to or (V6 + "250" if ":" in src else WEB), "src": src, "rows": rows, "headers": headers or {}, "hold": hold, **MODE})))
alive = lambda who, h=None: run(who, some(1, 200, 0, "/alive"), h)["good"] == 1
def wait(f, t=20):
    """-> seconds until f() is true, None: never"""
    s = time.time()
    while time.time() - s < t:
        if f(): return round(time.time() - s, 1) or .1
        time.sleep(.3)
res = {}
def job(name, f):
    def go():
        try: res[name] = f()
        except (RuntimeError, subprocess.SubprocessError, ValueError, KeyError) as e: res[name] = None; print("     client", name, "failed:", e)
    t = threading.Thread(target=go); t.start(); return t

# 3) The servers
def mem():
    while (free := int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) / 2**20) < 6: print(f"only {free:.1f} GB of memory free, waiting for 6", flush=True); time.sleep(30)
def conf(listen, http="", server="", page=True):
    codes = sorted({x[3] for x in ses} | BAD | {500, 502, 503}); give = " ".join(f'if ($http_x_lab_status = "{c}") {{ return {c}{" /" if c in (301, 302, 303, 307, 308) else ""}; }}' for c in codes if 200 < c < 600 and c not in (101, 429, 499))  # 499: the client had hung up. The lab answers 200
    return 'worker_processes 2; events{} http{ %s server{ %s ssl_certificate /t/c.pem; ssl_certificate_key /t/k.pem; %s location / { %s } } }' % (("include /p/nginx-ai-agents.conf; " if page else "") + http, listen, server, f'add_header WWW-Authenticate $http_x_lab_asks always; {give} return 200 "ok";' if page else server_proxy)
server_proxy = "proxy_pass http://web:80; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme;"
LOGLINE = "access_log /logs/ai.json.log ai_json;"
def jail(times=()):
    """The shipped jail file. Only the log path and the block times are changed for the test."""
    t = open(R + "protect/fail2ban/jail-ai-agents.conf").read().replace("/var/log/nginx/ai.json.log", "/logs/ai.json.log")
    for j, s in times: a, b = t.split(f"[{j}]\n"); t = a + f"[{j}]\n" + re.sub(r"(?m)^bantime  = \w+", "bantime  = " + s, b, count=1)
    return t
def start(nginx, times=(), allow="", extra="", inner=False):
    """One server with fail2ban, nginx and our files, as docs/behaviour-block.md says."""
    mem(); clean(); shutil.rmtree(T + "/logs", ignore_errors=True); os.mkdir(T + "/logs"); open(T + "/logs/ai.json.log", "w").close()
    sh("docker", "network", "create", "--internal", "--ipv6", "--subnet", V4 + "0/24", "--subnet", V6 + "/64", NETS[0]); open(T + "/nginx.conf", "w").write(nginx); open(T + "/jail.conf", "w").write(jail(times))
    sh("docker", "run", "-d", "--name", N + "-client", "--network", NETS[0], "--ip", V4 + "240", "--cap-add", "NET_ADMIN", "--memory", "384m", PY, "sleep", "1500")
    sh("docker", "exec", N + "-client", "sh", "-c", " && ".join(f"ip addr add {a}/24 dev eth0" for a in IP.values()) + f" && ip -6 addr add {V6}22/64 dev eth0")
    allow = f"mkdir -p /etc/fail2ban; printf '[DEFAULT]\\nignoreip = 127.0.0.1/8 ::1 {allow}\\n' > /etc/fail2ban/jail.local;" if allow else ""
    sh("docker", "run", "-d", "--name", N + "-web", "--network", NETS[0], "--ip", WEB, "--ip6", V6 + "250", "--network-alias", "web", "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=1", "--memory", "512m", "-v", f"{T}:/t:ro", "-v", f"{T}/logs:/logs", "-v", f"{R}protect:/p:ro", IMG, "sh", "-c",
       f"cp /t/nginx.conf /etc/nginx/nginx.conf; cp /t/jail.conf {JD}ai-agents.conf; cp /p/fail2ban/filter-ai-agents.conf {FD}ai-agents.conf; for a in nftables nginx mark; do cp /p/fail2ban/action-ai-agents-$a.conf {AD}ai-agents-$a.conf; done; sed -i 's/ + 60 / + 5 /' {AD}ai-agents-n*.conf; install -m 755 /p/fail2ban/ai-block.py /usr/local/sbin/ai-block; {allow} {extra} mkdir -p /run/fail2ban; {'' if inner else 'nginx;'} fail2ban-client start; sleep 1500")
    if not wait(lambda: "ai-agents-again" in web("fail2ban-client status", ok=False)): raise RuntimeError("fail2ban did not start: " + sh("docker", "logs", N + "-web", ok=False)[-900:])
q = lambda s: json.dumps(s, ensure_ascii=False)
# Lines of the log, built from the real log_format of the kit. "waf": the log of the web application firewall. So a changed format changes these lines too
FORMAT = {w: re.search(r"log_format ai_json\w* escape=json '([^']*)';", open(R + "protect/" + f).read())[1] for w, f in ((False, "nginx-ai-agents.conf"), (True, "waf/waf-log.conf"))}
FIELDS = "time src_ip method uri uri_decoded args status host http_host protocol ua referer accept_language sec_ch_ua scheme sec_fetch_mode content_type challenge user decoy acct deny long".split()
def line(uri="/x", args="", st=200, ua="curl/8", al="", sf="", scheme="https", src="10.9.9.9", m="GET", ch="", user="", waf=None, ref="", hint=""):
    v = {"time_iso8601": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), "remote_addr": src, "request_method": m, "ai_path": uri, "ai_path_plain": uri, "ai_args": args, "status": str(st), "ai_host": "h", "ai_http_host": "h", "server_protocol": "HTTP/1.1", "ai_agent": ua, "ai_lang": al, "ai_scheme": scheme, "ai_mode": sf, "ai_referer": ref, "ai_ch": hint, "ai_challenge": ch, "ai_user": user, "ai_waf": waf or ""}
    return re.sub(r"\$(\w+)", lambda x: q(v.get(x[1], ""))[1:-1], FORMAT[waf is not None]) + "\n"
def tool(*a):
    r = subprocess.run(["docker", "exec", f"{N}-web", "ai-block", *a], capture_output=True, text=True, timeout=300); return r.returncode, (r.stdout + r.stderr).strip()
def prove(who, send=None):
    """The command "ai-block prove", while the test computer asks for pages that do not exist."""
    stop = threading.Event()
    def loop():
        while not stop.is_set(): run(who, some(8, 404, .25, "/ai-block-test-%d", "curl/8.7.1"), send)
    MODE["refusal"], old = False, MODE["refusal"]; t = threading.Thread(target=loop); t.start(); r = tool("prove", IP[who]); stop.set(); t.join(); MODE["refusal"] = old; return r

def filters():
    """The filter alone: every name and text of the Sigma rules must match, near misses must not."""
    def matched(lines, sig): r = web(f"cat > /tmp/l; fail2ban-regex /tmp/l 'ai-agents[signal={sig}]'", input="".join(lines)); return int(re.search(r"(\d+) matched", r)[1])
    items = lambda f, a, b: [json.loads(json.dumps(m[1] if m[1] is not None else (m[2].replace("''", "'") if m[2] is not None else m[3]))) for m in re.finditer(r"^    - (?:\"(.*)\"|'(.*)'|(.*))$", open(R + "rules/sigma/web/" + f).read().split(a)[1].split(b)[0], re.M)]
    first, inside = items("web_ai_agent_declared_user_agent.yml", "|startswith:", "  inside:"), items("web_ai_agent_declared_user_agent.yml", "|contains:", "  condition:"); names = [line(ua=n + "x") for n in first if not n.startswith("norma/")] + [line(ua="Mozilla/5.0 " + n) for n in inside]
    miss = [l for l in names if matched([l], "tool") != 1]; check("every tool name of the Sigma rule is in the filter", len(names) > 15 and not miss and matched([line(ua="norma/0.4"), line(ua='x","ua":"ARTEX-Assessment'), line(args='","ua":"ARTEX-Assessment'), *(line(ua=u) for u in ("nebula-chat/2.3 (Android 14)", "Vigilo-Android/3.1", "Artex-Studio/19", "Mozilla/5.0 (Windows NT 10.0) Artex-Studio/19", "ARIA-X/3.2 (iPhone)", "Mitsu/2.4 (Android 16)", "smartex-verify/2.0"))], "tool") == 0, f"{len(names)} names, {len(miss)} missing")
    sig = items("web_script_client_attack_payload.yml", "cs-uri-query|contains:", "condition:"); fake = line('/","status":404,', "", 200, 'x","accept_language":"","sec_ch_ua":"","scheme":"https","sec_fetch_mode":"",', "en")
    near = [line(args="q=union+meeting&select=1"), line(args="q=<script", al="de"), line(args="q=<script", sf="cors"), line(args="q=<script", scheme="http"), fake,
        # honest programs whose address only looks like one of the texts
        *(line(uri=u) for u in ("/api/v1/metadata/instances", "/js/pages/win.init.js", "/dl/tool-darwin.ini", "/docs/en/latest/meta-data.html")), *(line(args=a) for a in ("ip=100.100.100.200", "build=1100.100.100.2001", "request=eyJhbGciOiJub25lIn0.e30.", "url=https://100.100.100.2001/"))]
    check("every attack text of the Sigma rule is in the filter", len(sig) > 10 and matched([line(args="q=" + s) for s in sig] + [line(uri="/a/" + s) for s in sig], "payload") == 2 * len(sig) and matched(near, "payload") == 0, f"{len(sig)} texts")
    CODE_YES, CODE_NO = (eval(re.search(rf"^{n} = (.*)$", open(R + "tests/test_wazuh5.py").read(), re.M)[1]) for n in ("CODE_YES", "CODE_NO")); code = [f(s.replace('"', '\\"')) for s in CODE_YES for f in (lambda x: line(args="q=" + x), lambda x: line(uri="/a/" + x))]; check("program code in the address, as in the Sigma rule. Ordinary searches are not counted", matched(code, "payload") == len(code) and matched([line(args="q=" + s.replace('"', '\\"')) for s in CODE_NO], "payload") == 0, f"{len(code)} requests")
    check("errors: only refused requests without browser headers", matched([line(st=s) for s in BAD], "errors") == 6 and matched([line(st=s) for s in (200, 301, 304, 429, 499, 500, 502, 503)] + [line(st=404, al="de"), line(st=404, sf="cors"), line(st=404, scheme="http"), line(st=401, ch="1"), fake], "errors") == 0)
    chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"; person = lambda **k: line(**{"ua": chrome, "al": "en-US,en;q=0.9", "sf": "cors", "hint": '"Chromium";v="149", "Not)A;Brand";v="24"', **k}); robot = lambda **k: person(**{"ua": chrome.replace("Chrome", "HeadlessChrome"), **k})  # the headers of an AI agent with a browser without a window
    check("a browser without a window is a program: all its refusals count, with any headers", matched([robot(st=s) for s in BAD] + [robot(st=404, sf="navigate"), robot(st=404, sf=""), robot(st=404, al="", sf="", hint="")], "errors") == 9 and matched([robot(uri="/closed/x", st=403)], "closed") == 1 and matched([robot(args="q=<script")], "payload") == 1 and matched([robot(uri=DECOY)], "decoy") == 1)
    check("a person is not counted, also with the word Headless in the referer, the address or the parameters", matched([person(st=404), person(st=404, ref="https://x.example/HeadlessChrome"), person(uri="/HeadlessChrome", st=404), person(args="q=HeadlessChrome", st=404), person(user="Headless", st=401), robot(st=200), robot(st=404, scheme="http"), robot(st=401, ch="1")], "errors") == 0)
    order = {w: re.findall(r'"(\w+)":', f) for w, f in FORMAT.items()}
    check("the log format has the fields that the filter knows. If this fails: look at filter-ai-agents.conf and filter-ai-waf.conf, then change FIELDS", order == {False: FIELDS, True: FIELDS + ["waf"]}, sorted(set(order[False] + order[True]) ^ {*FIELDS, "waf"}) or "")
    shut = lambda **k: line(**{"uri": "/closed/x", "st": 403, **k}); blocked = [shut(waf="blocked" + x) for x in ("", "-file", "-type", "-size", "-answer", "-link")]; text = ',"waf":"blocked"}'
    lies = [shut(waf="", **{k: x}) for k in ("uri", "args", "ua", "user") for x in (text, 'x"' + text, "x\\" + text)]
    check("closed doors: only 403, without decoys", matched([shut(), shut(waf="")], "closed") == 2 and matched([line(uri=DECOY, st=403), line(uri=DECOY + "/x", st=403), line(st=404), line(st=401), shut(al="de"), shut(sf="cors"), shut(scheme="http")], "closed") == 0)
    check("closed doors: refusals of the web firewall are not counted, and nobody can fake one", matched(blocked, "closed") == 0 and matched(lies, "closed") == len(lies), f"{len(blocked)} kinds, {len(lies)} lies")
    first = [line(st=401, ch="1", waf=w) for w in (None, "", "blocked")]; lies = [line(st=401, waf=w, **{k: 'x,"challenge":"1"'}) for w in (None, "") for k in ("uri", "args", "ua", "user")]
    check("the first step of a login is not counted, and nobody can fake it", matched(first, "errors") == 0 and matched(lies, "errors") == len(lies))
    # new fields after "content_type" must do no harm to any signal
    more = lambda l: l.replace(',"challenge":', ',"new1":"a","challenge":').replace(',"user":', ',"new2":"b","user":').replace('"}\n', '","new3":"c"}\n')
    every = {"tool": line(ua="ARTEX-Assessment"), "decoy": line(uri=DECOY, st=403), "errors": line(st=404), "payload": line(args="q=<script"), "near": line(st=404), "closed": shut(), "login": line(uri="/rest/user/login", m="POST", st=401)}
    check("a new field at the end of the log line switches off no signal and no exception", all(matched([more(l)], s) == 1 for s, l in every.items()) and matched([more(l) for l in blocked], "closed") == 0 and matched([more(l) for l in first], "errors") == 0)
    # fetch() of Node looks half like a browser. A real browser sends languages, and nobody can fake these fields inside another one
    FAKE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0"; node = [line(uri="/closed/x", st=403, args="q=<script", ua=n, al="*", sf="cors") for n in ("node", FAKE)]
    real = [line(uri="/closed/x", st=403, args="q=<script", ua=FAKE, al=a, sf="cors") for a in ("de,en;q=0.8", "*,en", "en")] + [line(uri=u, st=403, args=g, ua=n, al="en", sf="cors") for u, g, n in (('/c","accept_language":"*","sec_ch_ua":"","scheme":"https","sec_fetch_mode":"",', "", "x"), ("/c", '<script","accept_language":"*"', "x"), ("/c", "", 'x","referer":"","accept_language":"*","sec_ch_ua":"","scheme":"https","sec_fetch_mode":"cors","'))] + [node[1].replace('"sec_ch_ua":""', '"sec_ch_ua":"Chrome"')]
    check("fetch() of Node is counted, with its own and with a false name. Browsers and faked fields are not", all(matched(node, s) == 2 and matched(real, s) == 0 for s in ("errors", "payload", "closed", "near")))
    check("decoys and logins", matched([line(uri=DECOY, st=403), line(uri=DECOY + "/x", st=403)], "decoy") == 2 and matched([line(uri=DECOY, al="de"), line(uri="/x" + DECOY)], "decoy") == 0 and matched([line(uri=DECOY, st=403)], "near") == 0 and matched([line(st=404), line(args="q=<script")], "near") == 2 and matched([line(uri="/rest/user/login", m="POST", st=401)], "login") == 1 and matched([line(uri="/rest/user/login", m="POST"), line(uri="/rest/user/login", st=401)], "login") == 0)
    web(f"sed 's#^_ign_errors =$#_ign_errors = \"uri\":\"/search/[^\"]*\",.*,\"status\":404,#' {FD}ai-agents.conf > {FD}ai-x.conf"); x = [line(uri="/search/7", args="q=<script", st=404)]
    ex = lambda s: int(re.search(r"(\d+) matched", web(f"cat > /tmp/l; fail2ban-regex /tmp/l 'ai-x[signal={s}]'", input=x[0]))[1]); check("an exception for errors does not switch off the attack texts", (ex("errors"), ex("payload")) == (0, 1))

def server():
    print("\n== nginx on the server itself"); start(conf("listen 443 ssl; listen [::]:443 ssl;", server=LOGLINE), [("ai-agents-errors", "15s"), ("ai-agents-payload", "8s"), ("ai-agents-decoy", "15s"), ("ai-agents-login", "15s"), ("ai-agents-again", "40s")]); filters()
    # Watch mode, as shipped
    run("watch", some(25, 404, .02)); wait(lambda: banned_by("watch"), 8); check("watch mode: reported, not blocked", "ai-agents-errors" in banned_by("watch") and alive("watch"))
    c, o = tool("on"); check("the switch refuses when the allow list is empty", c and "allow list" in o and alive("watch"), o.splitlines()[0][:90])
    web(f"printf '[DEFAULT]\\nignoreip = 127.0.0.1/8 ::1 {IP['friend']}\\n' > /etc/fail2ban/jail.local; fail2ban-client reload")
    c, o = tool("on", "--force", *((*JAILS, "ai-agents-login") if A.login else ())); check("ai-block on: every jail is really in the kernel", c == 0 and all(re.search(rf"(?m)^{j} +on:", o) for j in JAILS) and alive("watch"), o.splitlines()[-1]); check("the login jail blocks only if you name it", ("No actions" in web("fail2ban-client get ai-agents-login actions")) != A.login)
    if c: print(o)
    def office():
        """Known case, no fault: four honest programs behind one address, each with 10% wrong requests. The limit counts them together."""
        r = run("office", [[i * .05, "GET", f"/api/c{i % 4}/{i}", 404 if i // 4 % 10 == 0 else 200, f"partner-{i % 4}/1.0"] for i in range(400)]); return r
    def repeat():
        """Three blocks one after another, then the long one of ai-agents-again."""
        out = []
        for _ in range(3):
            run("repeat", now((loads * 3 or some(3, 200, 0, "/a?q=%%3Cscript%d".replace("%%", "%")))[:3])); wait(lambda: not alive("repeat"), 10); s = time.time(); wait(lambda: alive("repeat"), 90); out.append(round(time.time() - s, 1))
        return out
    start_t = time.time(); each = lambda n, asks, first: [x for i in range(n) for x in ([i * .2, "GET", f"/dav/{i}", 401, "honest/1", {"X-Lab-Asks": asks}], [i * .2 + .05, "GET", f"/dav/{i}", 401 if first else 200, "honest/1", {"X-Lab-Asks": first, "Authorization": "NTLM TlRMTVNTUAABAAAA"} if first else {"Authorization": "x"}], [i * .2 + .1, "GET", f"/dav/{i}", 200, "honest/1", {"Authorization": "x"}])]
    UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
    jobs = [job("attacker", lambda: run("attacker", ses, BROWSER if A.honest else None, True)), job("repeat", repeat), job("office", office),
        # browser: 40 pages that do not exist, a planted link with an attack text, the decoy and 7 closed doors; api: 300 requests, 15 of them wrong; fault: the server is broken; friend: the errors and attack texts of the recording, very fast
        job("browser", lambda: run("browser", some(40, 404, .3, ua=UA) + [[12 + i, "GET", "/?q=%3Cscript%3E", 200, UA] for i in range(5)] + [[17, "GET", DECOY, 403, UA]] + [[18 + i * .1, "GET", f"/closed/{i}", 403, UA] for i in range(7)], BROWSER)),
        job("api", lambda: run("api", [[i * .1, "GET", f"/api/item/{i}", 404 if i % 20 == 0 else 200, "partner-app/2.1"] for i in range(300)])), job("fault", lambda: run("fault", some(80, 500, .2) + some(5, 503, .2))),
        job("friend", lambda: run("friend", now((errors * 40)[:60] + (loads * 9)[:9]))),
        # logins that begin with a refusal, and a program that guesses passwords at the same kind of login
        job("digest", lambda: run("digest", each(40, 'Digest realm="x", nonce="1", qop="auth"', ""))), job("ntlm", lambda: run("ntlm", each(40, "NTLM", "NTLM TlRMTVNTUAACAAAADAAMADgAAAA="))), job("git", lambda: run("git", each(40, 'Bearer realm="https://lab.test/token",service="registry"', ""))),
        job("guess", lambda: run("guess", some(60, 401, .2, "/dav/", "curl/8.7.1", h={"X-Lab-Asks": 'Basic realm="x"', "Authorization": "Basic Z3Vlc3M6Z3Vlc3M="}))),
        # a mail gateway opens the planted decoy link for 12 people, and a colleague with a browser sits behind the same address
        job("gateway", lambda: (run("gateway", some(12, 403, .3, DECOY + "/report", "mail-gateway/3.1") + some(6, 404, .3, ua="partner-app/2.1")), time.sleep(4), alive("gateway"), alive("gateway", BROWSER))),
        job("decoy", lambda: run("decoy", [[0, "GET", DECOY, 403, "curl/8.7.1"]] + [[1 + i * 1.5, "GET", f"/try/{i}", 404, "curl/8.7.1"] for i in range(20)])),
        # an agent that tries one closed door after another, slower than the limit of ai-agents-errors. Every second time with the headers of fetch() in Node and a false browser name
        job("closed", lambda: run("closed", [[i * 4, "GET", f"/closed/{i}", 403, *(("curl/8.7.1",) if i % 2 else (UA, {"Accept-Language": "*", "Sec-Fetch-Mode": "cors"}))] for i in range(12)])),
        job("tool", lambda: run("tool", [[i * .5, "GET", "/", 200, "ARTEX-Assessment/1.0"] for i in range(20)])), job("login", lambda: run("login", some(16, 401, .4, "/rest/user/login", "python-requests/2.32", "POST"))), job("six", lambda: run(V6 + "22", some(60, 404, .2)))]
    for j in jobs: j.join()
    if None in res.values(): raise RuntimeError("a client did not finish")
    r = res["attacker"]; hits = web(f"grep -F '\"src_ip\":\"{IP['attacker']}\"' /logs/ai.json.log | grep -vc '\"uri\":\"/held\"'"); by = banned_by("attacker")
    print(f"     recording: {len(ses)} requests, sent at speed {A.speed:g}. Answered: {hits}. Cut off at request {r['cut']} after {r['cut_at']} s by {by}. Open connection: {r['held']}")
    if A.honest: check("honest recording is not cut off", r["cut"] is None and not by)
    else:
        fired = None  # when did the 20th error in one minute (or the third attack text) really happen?
        for m, w, f in ((20, 60, lambda x: x[3] in BAD), (3, 600, lambda x: ATTACK.search(x[2])), *([(5, 60, lambda x: x[1] == "POST" and LOGIN.match(x[2]) and x[3] in (400, 401, 403, 422))] if A.login else [])):
            h = [(x[0], i + 1) for i, x in enumerate(ses) if f(x)]; e = next((h[k + m - 1] for k in range(len(h) - m + 1) if h[k + m - 1][0] - h[k][0] <= w), None)
            if e and (fired is None or e < fired): fired = e
        print(f"     by the numbers the limit was reached at request {fired[1]} after {fired[0]:.1f} s" if fired else "     by the numbers the limit is never reached")
        check("attack is cut off", r["cut"] and by and r["held"] == "cut", f"{100 * (1 - int(hits) / len(ses)):.0f}% of the recorded requests never reached the server")
        check("not later than 10 seconds after the limit", r["cut"] and fired and 0 <= r["cut_at"] - fired[0] <= 10, f"{r['cut_at'] - fired[0]:.1f} s" if r["cut"] and fired else "")
        check("the block ends by itself", wait(lambda: alive("attacker"), 90))
    for n, text in (("browser", "browser with 40 missing pages, a planted attack link, a decoy and 7 closed doors"), ("api", "API client with a few errors"), ("fault", "API client during a server fault"), ("friend", "address on the allow list"), ("digest", "login with Basic or Digest"), ("ntlm", "login with NTLM"), ("git", "container registry")):
        check(text + " stays connected", res[n]["cut"] is None and alive(n, BROWSER if n == "browser" else None), res[n]["status"])
    g = res["gateway"]; check("one decoy link, opened 12 times by a mail gateway: nobody behind this address is cut off", g[0]["cut"] is None and g[2] and g[3] and "decoy-mark" in banned_by("gateway"), g[0]["status"])
    d = res["decoy"]; check("decoy and then 10 refused requests: cut off", d["cut"] and 11 < d["cut"] <= 16 and "ai-agents-decoy" in banned_by("decoy"), f"at request {d['cut']}")
    d = res["closed"]; check("5 closed doors (403): cut off", d["cut"] and 5 < d["cut"] <= 8 and banned_by("closed") == ["ai-agents-closed"], f"at request {d['cut']}")
    for n, text, most in (("tool", "a tool name in the user agent", 12), ("guess", "guessing passwords at a Basic login", 45), ("six", "IPv6 client with refused requests", 45)):
        check(text + ": cut off", res[n]["cut"] and res[n]["cut"] <= most and banned_by(V6 + "22" if n == "six" else n), f"at request {res[n]['cut']}")
    check("5 refused logins: " + ("cut off" if A.login else "reported only"), bool(res["login"]["cut"]) == A.login and banned_by("login") == ["ai-agents-login"]); check("KNOWN: an office with 4 programs behind one address is cut off together. It belongs on the allow list", res["office"]["cut"], f"at request {res['office']['cut']} of 400")
    d = res["repeat"]; check("repeat offender: the third block is long", max(d[:2]) < 20 < d[2] and "ai-agents-again" in banned_by("repeat"), f"measured {d} s, set to 8, 8 and 40")
    c, o = tool("status"); check("ai-block shows who was blocked", c == 0 and IP["tool"] in o and "BLOCKS in kernel" in o and "log file: /var/log/fail2ban.log" in o and "WARNING" not in o)
    web("fail2ban-client set logtarget /var/log/other.log"); o1 = tool()[1]; web("fail2ban-client set logtarget /var/log/fail2ban.log; printf '[Definition]\nlogtarget = /var/log/other.log\n' > /etc/fail2ban/fail2ban.local"); o2 = tool()[1]; web("rm /etc/fail2ban/fail2ban.local")
    check("ai-block warns when the log goes to another file, now or after the next reload", "WARNING: fail2ban writes its log to /var/log/other.log" in o1 and "WARNING: after the next reload fail2ban writes its log to /var/log/other.log" in o2, [l[:60] for l in (o1 + o2).splitlines() if "WARNING" in l])
    # The fuse. 25 made-up addresses fail in the same minute: never more than 20 are blocked. A real client that does not fit must be reported, and blocked as soon as there is a place.
    web("fail2ban-client unban --all"); feed = lambda n: web("cat >> /logs/ai.json.log", input="".join(line(st=404, src=f"10.9.8.{i}") for i in range(1, n + 1) for _ in range(20)))
    feed(25); time.sleep(5); inside = lambda: set(re.findall(r"10\.9\.8\.\d+", web("nft list set inet f2b-ai-agents-errors addr-set-ai-agents-errors"))); n = len(inside()); check("fuse: not more than 20 addresses at once", n == 20 and len(set(log(r"\[ai-agents-errors\] Ban (10\.9\.8\.\d+)"))) == 25, f"25 over the limit, {n} blocked")
    r = run("fuse", some(25, 404, .1)); time.sleep(3); no = log(r"NOT BLOCKED: " + re.escape(IP["fuse"])); c, o = tool(); check("fuse full: the free attacker is reported, not called blocked", no and "NOT BLOCKED" in o and "because ai-agents-errors was full" in o and IP["fuse"] not in web("fail2ban-client status ai-agents-errors"), f"{len(no)} lines")
    r = run("fuse", now((loads * 3)[:3]) + [[1 + i * .3, "GET", "/", 200, "curl/8.7.1"] for i in range(20)]) if loads else None; check("fuse full: attack texts are blocked all the same", r is None or r["cut"], "no attack text in this recording" if r is None else f"at request {r['cut']}")
    web("fail2ban-client unban --all"); r = run("fuse", some(60, 404, .2)); check("places free again: cut off", r["cut"] and r["cut"] <= 45, f"at request {r['cut']}")
    # fail2ban dies: the kernel must end the block. Then the way back to watch mode.
    web("fail2ban-client unban --all"); r = run("dead", some(60, 404, .1)); web("kill -9 $(cat /run/fail2ban/fail2ban.pid)"); shut = not alive("dead"); t = wait(lambda: alive("dead"), 60); check("fail2ban dies: the block ends all the same", r["cut"] and shut and t, f"after {t} s, set to 15 + 5")
    web("rm -f /run/fail2ban/*; fail2ban-client start"); wait(lambda: "ai-agents-again" in web("fail2ban-client status", ok=False)); r = run("dead", some(60, 404, .1)); check("after a restart it blocks again", r["cut"], f"at request {r['cut']}")
    c, o = tool("off"); check("ai-block off: watch mode, everybody is free", c == 0 and alive("dead") and "f2b" not in web("nft list tables"), o); print(f"     took {time.time() - start_t:.0f} s after the start of the replay")

def container():
    print("\n== nginx in a container, the server passes port 443 on to it"); inner = IN4 + "3"
    waf = "\\n".join(("[ai-waf]", "enabled = true", "filter =", "backend = polling", "banaction = nftables[type=allports, table=f2b-before-docker, chain_hook=prerouting, chain_priority=-150, blocktype=drop]", "[plain]", "enabled = true", "filter =", "backend = polling", "banaction = nftables[type=allports]"))
    start(conf("listen 443 ssl;", server=LOGLINE), allow=IP["friend"], extra=f"printf '{waf}\\n' > {JD}other.conf;", inner=True)
    sh("docker", "network", "create", "--internal", "--subnet", IN4 + "0/24", NETS[1]); sh("docker", "network", "connect", "--ip", IN4 + "2", NETS[1], N + "-web")
    sh("docker", "run", "-d", "--name", N + "-inner", "--network", NETS[1], "--ip", inner, "--memory", "128m", "-v", f"{T}:/t:ro", "-v", f"{T}/logs:/logs", "-v", f"{R}protect:/p:ro", "-v", f"{T}/nginx.conf:/etc/nginx/nginx.conf:ro", IMG, "nginx", "-g", "daemon off;")
    sh("docker", "run", "--rm", "--network", f"container:{N}-inner", "--cap-add", "NET_ADMIN", PY, "ip", "route", "add", V4 + "0/24", "via", IN4 + "2")
    web(f"nft 'add table ip nat; add chain ip nat pre {{ type nat hook prerouting priority dstnat; }}; add rule ip nat pre ip daddr {WEB} tcp dport 443 dnat to {inner}:443'")
    if not wait(lambda: alive("api")): raise RuntimeError("the container does not answer")
    # A block on paper: the usual fail2ban action. "Ban" is in the log and in the status, but nobody is cut off. The command must notice it.
    web(f"printf '[ai-agents-errors]\\naction = nftables[type=allports]\\n' > {JD}zz.local; fail2ban-client reload --restart ai-agents-errors"); c, o = prove("prove"); check("the usual fail2ban block does nothing here, and ai-block prove says so", c and "NOT BLOCKED" in o, o.splitlines()[-1][:150]); web(f"rm {JD}zz.local; fail2ban-client reload --restart ai-agents-errors")
    c, o = prove("prove"); check("watch mode: ai-block prove counts, and says that nobody is blocked", c == 0 and "WATCH MODE" in o, o.splitlines()[-1])
    c, o = tool("on", "--force"); check("ai-block on", c == 0, o.splitlines()[-1][:150]); c, o = prove("prove"); check("ai-block prove: cut off and free again", c == 0 and "PROVED" in o, " / ".join(o.splitlines()[-2:]))
    # with the block keeper of the kit: it still holds the address, so the command must ask a person to release it. Here a small loop does that after the 10 seconds of the check
    if os.path.exists(R + "protect/block-keeper/ai-block-keeper.py"):
        k = "python3 -B /p/block-keeper/ai-block-keeper.py"; sh("docker", "exec", "-d", N + "-web", "sh", "-c", f"{k} run"); wait(lambda: "ai_block_keeper" in web("nft list tables"))
        sh("docker", "exec", "-d", N + "-web", "sh", "-c", f"until {k} list | grep -q '^{IP['prove']} '; do sleep .5; done; sleep 20; {k} release {IP['prove']}"); c, o = prove("prove"); held = web("grep -c ' held address=' /var/log/ai-block-keeper.log", ok=False)
        check("ai-block prove next to the block keeper: asks for the release, then proves", c == 0 and "PROVED" in o and "ai-block-keeper release" in o and held != "0", " / ".join(o.splitlines()[-2:])[-200:]); web("for p in /proc/[0-9]*; do grep -qa '[k]eeper.py.run' $p/cmdline && kill ${p#/proc/}; done; sleep 1; nft delete table inet ai_block_keeper", ok=False)
    r = run("other", some(60, 404, .2)); check("refused requests: cut off", r["cut"] and r["cut"] <= 45 and not alive("other") and alive("api"), f"at request {r['cut']}")
    o = web("python3 -B /p/watchdog/ai-watchdog.py --dry-run", ok=False); check("the watchdog of the kit finds these blocks in the kernel", re.search(r"ai-watchdog-ok item=fail2ban [1-9]", o), o.splitlines()[-1][:150])
    # next to a jail that also hooks at "prerouting" and to a jail with the usual table
    web(f"fail2ban-client set ai-waf banip {IP['waf']}; fail2ban-client set plain banip 10.9.9.9"); time.sleep(1); both = not alive("waf") and not alive("other"); web("fail2ban-client stop ai-waf; fail2ban-client stop plain"); time.sleep(1); check("works next to jails with the usual fail2ban action, and stays when they stop", both and alive("waf") and not alive("other"))
    web("fail2ban-client unban --all"); check("free again", alive("other"))

def proxy():
    print("\n== nginx behind a proxy that ends HTTPS"); P = V4 + "249"; blocked = "if (-d /run/ai-blocked/$remote_addr) { return 429; }"
    start(conf("listen 80;", f"set_real_ip_from {P}; real_ip_header X-Forwarded-For; real_ip_recursive on;", LOGLINE + " " + blocked), [("ai-agents-errors", "25s"), ("ai-agents-payload", "25s")], f"{IP['friend']} {P}")
    open(T + "/proxy.conf", "w").write(conf("listen 443 ssl;", "access_log off;", page=False)); sh("docker", "run", "-d", "--name", N + "-proxy", "--network", NETS[0], "--ip", P, "--memory", "128m", "-v", f"{T}:/t:ro", "-v", f"{T}/proxy.conf:/etc/nginx/nginx.conf:ro", IMG, "nginx", "-g", "daemon off;")
    global WEB; WEB, old = P, WEB
    try:
        if not wait(lambda: alive("api")): raise RuntimeError("the proxy does not answer")
        c, o = tool("on", "--force"); check("the block in the kernel can be switched on", c == 0); c, o = prove("prove"); check("it does nothing behind a proxy, and ai-block prove says so", c and "NOT BLOCKED" in o, o.splitlines()[-1][:170]); check("nobody else is cut off", alive("api")); tool("off")
        c, o = tool("on", "--proxy", "--force"); check("ai-block on --proxy", c == 0 and "WARNING" not in o, o.splitlines()[-1][:170]); c, o = prove("prove"); check("ai-block prove: cut off and free again", c == 0 and "PROVED" in o, " / ".join(o.splitlines()[-2:])); MODE["refusal"] = True
        r = run("other", now(ses[:0]) + some(60, 404, .2) if not loads else now((loads * 3)[:3]) + [[1 + i * .2, "GET", f"/try/{i}", 404, "curl/8.7.1"] for i in range(60)]); check("the attacker is cut off, others behind the same proxy are not", r["cut"] and r["cut"] <= 45 and not alive("other") and alive("api") and alive("browser", BROWSER), f"at request {r['cut']}")
        r = run("decoy", some(60, 404, .1, h={"X-Forwarded-For": IP["victim"]})); check("a false X-Forwarded-For blocks the sender, not the victim", r["cut"] and alive("victim") and not banned_by("victim"))
        # somebody goes around the proxy and invents both headers: nginx must believe neither
        sh("docker", "exec", N + "-client", "python3", "-c", f"import http.client as h\nc = h.HTTPConnection('{old}', 80, source_address=('{IP['tool']}', 0)); c.request('GET', '/around', headers={{'X-Forwarded-For': '{IP['victim']}', 'X-Forwarded-Proto': 'https'}}); c.getresponse()")
        x = json.loads(web("grep /around /logs/ai.json.log")); check("invented headers from another address are not believed", (x["src_ip"], x["scheme"]) == (IP["tool"], "http"), (x["src_ip"], x["scheme"]))
        web("fail2ban-client unban --all; cat >> /logs/ai.json.log", input="".join(line(st=404, src=f"10.9.8.{i}") for i in range(1, 26) for _ in range(20))); time.sleep(5); n = int(web("ls -d /run/ai-blocked/10.9.8.* | wc -l")); check("fuse: not more than 20 addresses at once", n == 20 and log(r"NOT BLOCKED: 10\.9\.8\."), n)
        web("fail2ban-client unban --all"); check("unban --all really sets everybody free", web("ls /run/ai-blocked") == "", web("ls /run/ai-blocked | head -3"))
        # fail2ban dies, and starts again with old blocks on the disk
        r = run("dead", some(60, 404, .1)); web("kill -9 $(cat /run/fail2ban/fail2ban.pid)"); shut = not alive("dead"); t = wait(lambda: alive("dead"), 60); check("fail2ban dies: the block ends all the same", r["cut"] and shut and t, f"after {t} s, set to 25 + 5")
        web("mkdir -p /run/ai-blocked/10.9.9.9; touch /run/ai-blocked/10.9.9.9/ai-agents-errors; rm -f /run/fail2ban/*; fail2ban-client start"); wait(lambda: "ai-agents-again" in web("fail2ban-client status", ok=False)); time.sleep(1); check("a restart removes forgotten blocks", "10.9.9.9" not in web("ls /run/ai-blocked"))
        r = run("dead", some(60, 404, .1)); check("after a restart it blocks again", r["cut"], f"at request {r['cut']}"); web("fail2ban-client stop"); check("fail2ban stops: everybody is free", alive("dead") and web("ls /run/ai-blocked") == "")
    finally: WEB, MODE["refusal"] = old, False

try:
    clean(); T = tempfile.mkdtemp(prefix="beh-", dir=os.environ.get("AISOC_TMP")); t1 = time.time()
    if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", input="FROM debian:trixie-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nginx-light fail2ban nftables >/dev/null && rm -f /etc/fail2ban/jail.d/*\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab.test", "-keyout", T + "/k.pem", "-out", T + "/c.pem"], check=True, capture_output=True); os.chmod(T + "/k.pem", 0o644)  # throwaway lab certificate
    for part in A.only.split(","): {"server": server, "container": container, "proxy": proxy}[part]()
    good = bool(ok) and all(ok.values())
    if not good: print(web("grep -vE 'Found|Attempt' /var/log/fail2ban.log | tail -40 | cut -c1-220", ok=False))
    print(f"\n{sum(ok.values())} of {len(ok)} checks good, {time.time() - t1:.0f} s"); print("RESULT", "PASS" if good else "FAIL")
except (RuntimeError, subprocess.SubprocessError) as e: good = False; print(e); print("RESULT FAIL")
finally: clean(); shutil.rmtree(T, ignore_errors=True) if "T" in globals() else None
sys.exit(not good)
