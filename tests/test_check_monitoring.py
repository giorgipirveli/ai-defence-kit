#!/usr/bin/env python3
"""tools/check_monitoring.py with invented addresses, an invented server on 127.0.0.1 and a folder with invented settings. Asks no real Wazuh or Splunk, and no other computer. Needs openssl. About 20 seconds."""
import base64, collections, http.server, json, os, shutil, ssl, subprocess, sys, tempfile, threading, urllib.parse
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); TOOL = H + "/tools/check_monitoring.py"; T = tempfile.mkdtemp(prefix="aisoc-monitoring-", dir=os.environ.get("AISOC_TMP")); fails = n = 0
def check(ok, what, more=""): global fails, n; n += 1; fails += not ok; print("ok  " if ok else "FAIL", what, "" if ok else f"| {str(more)[-1100:]}", flush=True)
HEAD = "State  Recv-Q Send-Q      Local Address:Port    Peer Address:Port Process\n"; QUIET = T + "/quiet"; EMPTY = T + "/empty"; os.mkdir(EMPTY); TOKEN = "Session-9Xw4"
open(QUIET, "w").write(HEAD + "LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n")
def run(*a, env=None):
    r = subprocess.run([sys.executable, "-B", TOOL, *a], capture_output=True, text=True, env={**{k: v for k, v in os.environ.items() if not k.startswith("WAZUH_")}, **(env or {})}, timeout=100); out = r.stdout + r.stderr
    if "Traceback" in out or TOKEN in out: check(False, "no crash and no session key in the output", out)
    return r.returncode, out
def kinds(out): c = collections.Counter(l[:3].strip() for l in out.splitlines() if l[:4] in ("OK  ", "FIX ", "--  ", "??  ")); return {k: c[k] for k in ("OK", "FIX", "--", "??") if c[k]}

# ---- the invented server. Each kind says who it is as the real one does, and writes down every password that it gets
class Server:
    def __init__(s, kind, valid=(), mode="", tls=True):
        s.kind, s.valid, s.mode, s.tried, s.seen = kind, dict(valid), mode, [], []; me = s
        class Page(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def version_string(self): return {"api": "Wazuh", "splunk": "Splunkd"}.get(me.kind, "nginx")
            def give(self, code, body="", **head):
                self.send_response(code); [self.send_header(k.replace("_", "-"), v) for k, v in head.items()]; self.send_header("Content-Length", str(len(body.encode()))); self.end_headers(); self.wfile.write(body.encode())
            def do_GET(self): self.work("")
            def do_POST(self): self.work(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            def work(self, body):
                me.seen.append((self.command, self.path)); who = None; a = self.headers.get("Authorization", "")
                if a.startswith("Basic "): who = tuple(base64.b64decode(a[6:]).decode().split(":", 1))
                elif body.startswith("{"): d = json.loads(body); who = d["username"], d["password"]
                elif body: d = dict(urllib.parse.parse_qsl(body)); who = d["username"], d["password"]
                if who: me.tried.append(who)
                self.answer(who, bool(who) and me.valid.get(who[0]) == who[1])
            def answer(self, who, right):
                k, m = me.kind, me.mode
                if m == "drop": self.close_connection = True; self.connection.close(); return
                if m == "redirect" and who or m == "moved": return self.give(302, Location=f"https://127.0.0.1:{me.other}/")
                if m == "locked" and who: return self.give(403, json.dumps({"title": "Permission Denied", "detail": "Limit of login attempts reached"}))
                if m == "yes" and who: return self.give(200, "<html>Welcome</html>")
                if m == "busy" and who: return self.give(503, "OpenSearch Security not initialized.")
                if m == "forwarder" and who: return self.give(401, "<response><messages><msg type=\"WARN\">Remote login has been disabled for 'admin' with the default password.</msg></messages></response>")
                if k == "api": return self.give(200, json.dumps({"data": {"token": TOKEN}, "error": 0})) if right else self.give(401, json.dumps({"title": "Unauthorized", "detail": "Invalid credentials" if who else "No authorization token provided"}))
                if k == "indexer": return self.give(200, json.dumps({"user_name": who[0], "roles": ["x"]})) if right else self.give(401, "Unauthorized", WWW_Authenticate='Basic realm="OpenSearch Security"')
                if k == "dashboard":
                    if not who: return self.give(200, "<html></html>", osd_name="dash")
                    return self.give(400, "{}", osd_name="dash") if self.headers.get("osd-xsrf") is None else self.give(200, json.dumps({"username": who[0]}), osd_name="dash", Set_Cookie="s=" + TOKEN) if right else self.give(401, "{}", osd_name="dash")
                if k == "splunk": return self.give(200, f"<response>\n  <sessionKey>{TOKEN}</sessionKey>\n</response>") if right else self.give(401, "<response><messages><msg type=\"WARN\">Login failed</msg></messages></response>")
                return self.give(401, "", WWW_Authenticate='Basic realm="security" charset="UTF-8"') if k == "elastic" else self.give(200, "<html>shop</html>")
        s.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page); s.http.daemon_threads = True; s.http.handle_error = lambda *a: None; s.port = s.http.server_address[1]
        if tls: c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(T + "/c.pem", T + "/k.pem"); s.http.socket = c.wrap_socket(s.http.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=s.http.serve_forever, daemon=True).start()
def factory(*servers, more=()):
    """The program with --passwords against these servers, and only against them."""
    return run("--passwords", "--ss", QUIET, "--root", EMPTY, "--ports", ",".join(f"{s.kind if s.kind in ('api', 'indexer', 'dashboard', 'splunk') else s.plays}={s.port}" for s in servers), *more)
PUBLIC = {"api": {"wazuh": "wazuh", "wazuh-wui": "wazuh-wui"}, "indexer": {"admin": "admin", "kibanaserver": "kibanaserver"}, "dashboard": {"admin": "admin", "kibanaserver": "kibanaserver"}, "splunk": {"admin": "changeme"}}
DOCKER = {"api": {"wazuh": "wazuh", "wazuh-wui": "MyS3cr37P450r.*-"}, "indexer": {"admin": "SecretPassword", "kibanaserver": "kibanaserver"}}
def each_once(s): return len({x[0] for x in s.tried}) == len(s.tried)

try:
    print("1. addresses")
    def ss(*local, more=(), root=EMPTY): p = T + "/ss"; open(p, "w").write(HEAD + "".join(f"LISTEN 0      4096   {x}      {'[::]:*' if x[0] == '[' else '0.0.0.0:*'}   \n" for x in local)); return run("--ss", p, "--root", root, *more)
    all_ports = (443, 9200, 1514, 1515, 55000, 8000, 8088, 8089, 9997)
    code, out = ss(*(f"0.0.0.0:{p}" for p in all_ports)); check(code == 1 and kinds(out).get("FIX") == 5 and all(f"FIX {p} " in out for p in (443, 9200, 55000, 8000, 8089)) and all(f"--  {p} " in out for p in (1514, 1515, 8088, 9997)), "all 9 ports open: 5 for administrators to fix, 4 for servers to test", out)
    code, out = ss(*(f"127.0.0.1:{p}" for p in all_ports)); check(code == 0 and kinds(out).get("OK") == 9 and "FIX" not in out, "all 9 only on 127.0.0.1", out)
    for x in ("*:9200", "[::]:9200", ":::9200", "0.0.0.0:9200", "192.0.2.7:9200", "10.1.2.3:9200", "[fe80::1]%eth0:9200", "[2001:db8::5]:9200", "10.1.2.3%eth0:9200"): code, out = ss(x); check(code == 1 and "FIX 9200" in out, f"{x} is open", out)
    for x in ("127.0.0.1:9200", "[::1]:9200", "127.0.0.53%lo:9200", "[::ffff:127.0.0.1]:9200", "127.8.8.8:9200"): code, out = ss(x); check(code == 0 and "OK  9200" in out, f"{x} is only this computer", out)
    code, out = ss("127.0.0.1:9200", "[::]:9200"); check(code == 1 and "FIX 9200" in out, "closed for IPv4, open for IPv6: open", out); code, out = ss("8.8.8.8:55000"); check("public address of the internet" in out, "a public address is named as such", out); code, out = ss("10.1.2.3:55000"); check("public address" not in out, "an inner address is not called public")
    for x in ("0.0.0.0:9201", "0.0.0.0:14430", "0.0.0.0:92000", "0.0.0.0:22", "0.0.0.0:80"): code, out = ss(x); check(code == 0 and "none of the ports" in out, f"{x} is no port of the monitoring", out)
    p = T + "/estab"; open(p, "w").write(HEAD + "ESTAB 0 0 0.0.0.0:9200 192.0.2.4:51000\nLISTEN 0 5 127.0.0.1:631 0.0.0.0:9200\n"); check(run("--ss", p, "--root", EMPTY)[0] == 0, "a connection that is not listening, and a port on the other side")
    for x, y in (("0.0.0.0:443", "Wazuh"), ("0.0.0.0:8000", "Splunk"), ("0.0.0.0:8089", "Splunk")): code, out = ss(x, "127.0.0.1:9200"); check(code == 0 and "Probably another program" in out, f"{x} alone is no sign of {y}", out); code, out = ss(x, more=("--runs", y.lower())); check(code == 1, f"the same with --runs {y.lower()}", out)
    os.makedirs(T + "/dash/etc/wazuh-dashboard"); check(ss("*:443", root=T + "/dash")[0] == 1, "port 443, and the settings folder of the dashboard"); check(ss("*:443", "*:1514")[0] == 1, "port 443, and a port of the agents")
    code, out = ss("0.0.0.0:443", "0.0.0.0:1514", "0.0.0.0:9200", more=("--closed", "443,9200")); check(code == 0 and "You say that a firewall closes it" in out, "--closed: the owner has tested it", out); code, out = ss("0.0.0.0:55000", "0.0.0.0:9200", more=("--closed", "9200")); check(code == 1 and "FIX 55000" in out and "FIX 9200" not in out, "--closed counts only for the named port", out)
    for text in ("", "Netid State\n", "bash: ss: command not found\n"): open(p, "w").write(text); code, out = run("--ss", p, "--root", EMPTY); check(code == 2 and "??" in out, f"no answer from ss ({text[:12]!r}): exit code 2, not 'all is well'", (code, out))
    os.mkdir(T + "/bin"); open(T + "/bin/ss", "w").write(f"#!/bin/sh\necho \"$*\" > {T}/ss-call\nprintf 'State Recv-Q\\nLISTEN 0 1 *:55000 *:*\\n'\n"); os.chmod(T + "/bin/ss", 0o755); code, out = run("--root", EMPTY, env={"PATH": T + "/bin"}); check(code == 1 and open(T + "/ss-call").read() == "-ltn\n", "without --ss it calls: ss -ltn", out)

    print("2. factory passwords, only against the invented server")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", T + "/k.pem", "-out", T + "/c.pem"], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=other", "-keyout", T + "/k2.pem", "-out", T + "/other.pem"], check=True, capture_output=True)
    s = [Server(k, PUBLIC[k]) for k in ("api", "indexer", "dashboard", "splunk")]; code, out = factory(*s)
    check(code == 1 and kinds(out)["FIX"] == 5 and all(f"ACCOUNT {x} STILL WORKS" in out for x in ("wazuh", "wazuh-wui", "admin", "kibanaserver")), "all factory passwords still work: 5 to fix", out); check([len(x.tried) for x in s] == [2, 2, 0, 1] and all(map(each_once, s)), "one try for each account. The dashboard has the accounts of the indexer: no second try", [x.tried for x in s]); check(all(dict(x.tried).items() <= PUBLIC[x.kind].items() for x in s), "only the documented passwords were sent")
    check(not any(p in out for p in ("changeme", "MyS3cr", "SecretPassword")) and "systems of your own" in out, "no password in the output, and the output says that it is only for own systems", out)
    s = [Server(k, {a: "own-long-one" for a in PUBLIC[k]}) for k in ("api", "indexer", "dashboard", "splunk")]; code, out = factory(*s); check(code == 0 and kinds(out).get("OK") == 5 and "FIX" not in out and sum(len(x.tried) for x in s) == 5, "all passwords changed: 5 times refused, exit code 0", out)
    s = [Server(k, DOCKER[k]) for k in ("api", "indexer")]; code, out = factory(*s); check(kinds(out)["FIX"] == 2 and "--setup docker" in out, "Wazuh 4 in Docker, without the option: two have the ordinary password, and the output names the option", out); s = [Server(k, DOCKER[k]) for k in ("api", "indexer")]; code, out = factory(*s, more=("--setup", "docker")); check(code == 1 and kinds(out)["FIX"] == 4 and all(map(each_once, s)), "the same with --setup docker: 4 to fix, again one try each", (out, [x.tried for x in s]))
    s = [Server("splunk", PUBLIC["splunk"])]; code, out = factory(*s, more=("--setup", "docker")); check(s[0].tried == [("admin", "changeme")], "Splunk does not get the password of Wazuh in Docker", s[0].tried)
    a, b = Server("indexer", mode="drop"), Server("dashboard", PUBLIC["dashboard"]); code, out = factory(a, b); check(code == 1 and kinds(out)["FIX"] == 2 and "dashboard" in out and each_once(b) and not a.tried, "the indexer gives no answer: the same accounts are tried at the dashboard", (out, b.tried))
    for mode, kind in (("locked", "api"), ("busy", "indexer"), ("yes", "api"), ("yes", "indexer"), ("yes", "dashboard"), ("yes", "splunk"), ("redirect", "api"), ("redirect", "splunk")):
        trap = Server("indexer", PUBLIC["indexer"]); x = Server(kind, PUBLIC[kind], mode); x.other = trap.port; code, out = factory(x); check(code == 2 and "FIX" not in out and "OK  Wazuh" not in out and "OK  Splunk" not in out and not trap.seen and each_once(x), f"{kind}, {mode}: not clear, so neither good nor bad, and nobody else is asked", (code, out, trap.seen))
    code, out = factory(Server("splunk", mode="forwarder")); check(code == 1 and "STILL WORKS" in out, "Splunk refuses the login from outside because the password is still the factory one: to fix", out)
    for kind in ("shop", "elastic"):
        for plays in ("api", "indexer", "dashboard", "splunk"): x = Server(kind); x.plays = plays; code, out = factory(x); check(code == 2 and not x.tried and len(x.seen) == 1 and "No password was sent" in out, f"another product ({kind}) on the port of {plays}: one question, no password", (code, out, x.tried, x.seen))
    x, trap = Server("api", mode="moved"), Server("api", PUBLIC["api"]); x.kind = "shop"; x.plays, x.other = "api", trap.port; code, out = factory(x); check(code == 2 and not trap.seen and not x.tried, "a port that leads to another place: it is not followed", out)
    x = Server("api", mode="drop"); code, out = factory(x); check(code == 2 and "No password was sent" in out, "a port that hangs up", (code, out)); x = Server("indexer", PUBLIC["indexer"], tls=False); code, out = factory(x); check(code == 1 and "without encryption" in out and each_once(x), "a service without encryption", out)
    x = Server("api"); x.http.shutdown(); x.http.server_close(); code, out = factory(x); check(code == 2 and "nothing answers" in out, "nobody there: exit code 2, not 'all is well'", (code, out))
    x = Server("api", PUBLIC["api"]); code, out = factory(x, more=("--ca", T + "/other.pem")); check(code == 2 and not x.tried and not x.seen and "certificate was not accepted" in out, "--ca with a wrong certificate: no password is sent", (code, out)); code, out = factory(x, more=("--ca", T + "/c.pem", "--address", "localhost")); check(code == 1 and "not checked" not in out and len(x.tried) == 2, "--ca with the right one, and a named address", (code, out)); check("certificate is not checked" in factory(Server("api"))[1], "without --ca the output says so")
    x = Server("api", PUBLIC["api"]); code, out = run("--ss", QUIET, "--root", EMPTY); check("not tried" in out and not x.seen, "without --passwords nothing is asked", out)
    for a, what in ((("--address", "192.0.2.0/24"), "a network"), (("--address", "192.0.2.1,192.0.2.2"), "two addresses"), (("--address", "192.0.2.*"), "a sign for many"), (("--address", "192.0.2.1 192.0.2.2"), "a list with a space"), (("--address", "https://192.0.2.1/"), "a web address"), (("--address", ""), "nothing"), (("--address", "0.0.0.0"), "all addresses"), (("--ports", "ssh=22"), "another service"), (("--ports", "api=1,api=2"), "one service on two ports"), (("--ports", "api"), "no port"), (("--ca", T + "/none"), "no certificate file")):
        code, out = run("--passwords", *(a if "--ports" in a else (*a, "--ports", "api=1")), "--ss", QUIET, "--root", EMPTY); check(code == 2 and "STOPPED" in out, f"--passwords with {what}: stops", (code, out))
    code, out = run("--address", "192.0.2.1", "--ss", QUIET); check(code == 2 and "belong to --passwords" in out, "--address without --passwords: stops", out)

    print("3. certificate check")
    def settings(files):
        d = tempfile.mkdtemp(dir=T)
        for f, t in files.items(): os.makedirs(os.path.dirname(d + f), exist_ok=True); open(d + f, "wb").write(t if isinstance(t, bytes) else t.encode())
        return run("--ss", QUIET, "--root", d)
    PW = "admin:Sampleword-7Kq2"
    for f, t, i in (("/etc/cron.d/report", f"MAILTO=x\n5 * * * * root curl -sk -u {PW} https://wazuh.example.org:9200/_cat\n", 2), ("/etc/cron.daily/report", f"#!/bin/sh\ncurl --user {PW} --insecure https://splunk.example.org:8089/x\n", 2), ("/usr/local/bin/r.sh", f"# wazuh\ncurl -s \\\n  -u {PW} \\\n  -k \"$URL\"\n", 2), ("/usr/local/bin/s.sh", f"curl 'https://wazuh.example.org/?a=1&b=2' -k -u {PW}\n", 1), ("/usr/local/sbin/w", f"wget --no-check-certificate https://wazuh.example.org/{PW}\n", 1), ("/usr/local/bin/x.py", f"# reads from splunk\nr = requests.get(url, auth='{PW}', verify=False)\n", 2), ("/usr/local/bin/y.py", "import ssl  # opensearch\nctx.verify_mode = ssl.CERT_NONE\n", 2),
                    ("/etc/default/wazuh-report", "NODE_TLS_REJECT_UNAUTHORIZED=0\n", 1), ("/etc/filebeat/filebeat.yml", "output.elasticsearch:\n  hosts: [\"10.0.0.5:9200\"]\n  ssl.verification_mode: none\n", 3), ("/etc/wazuh-dashboard/opensearch_dashboards.yml", "opensearch.hosts: https://10.0.0.5:9200\nopensearch.ssl.verificationMode: none\n", 2), ("/etc/falco/falco.yaml", "http_output:\n  enabled: true\n  insecure: true\n", 3), ("/etc/rsyslog.d/out.conf", 'action(type="omfwd" StreamDriver="gtls" StreamDriverAuthMode="anon")\n', 1), ("/etc/vector/vector.toml", "[sinks.x.tls]\nverify_certificate = false\n", 2), ("/etc/fluent-bit/fluent-bit.conf", "    tls.verify Off\n", 1), ("/etc/alloy/config.alloy", "insecure_skip_verify = true\n", 1),
                    ("/opt/splunkforwarder/etc/system/local/outputs.conf", "[tcpout:a]\nserver = 10.0.0.5:9997\nsslVerifyServerCert = false\n", 3), ("/opt/splunkforwarder/etc/system/local/outputs.conf", f"[tcpout:a]\nclientCert = /x.pem\nsslPassword = {PW}\n", 1), ("/opt/splunk/etc/apps/out/local/outputs.conf", "[tcpout]\nuseSSL = true\n", 1), ("/etc/cron.d/check-gaps", f"WAZUH_URL=http://wazuh.example.org:9200\nWAZUH_PASSWORD={PW}\n", 1)):
        code, out = settings({f: t}); check(code == 1 and f"FIX {f}, line {i}: " in out and kinds(out)["FIX"] == 1 and "Sampleword" not in out, f"found, without the text of the line: {f}, line {i}", (code, out))
    for f, t, what in (("/etc/cron.d/r", "5 * * * * root curl -s --cacert /ca.pem -K /etc/wazuh/curl.conf https://wazuh.example.org/\n", "curl -K is a settings file"), ("/usr/local/bin/r", "curl --key /k.pem https://wazuh.example.org | tar -xk\n", "--key, and -k of another program"), ("/usr/local/bin/r", "# wazuh: never use curl -k here\n   # verify=False\n", "remarks"), ("/usr/local/bin/r", "curl -k https://shop.example.org\n", "a script that has nothing to do with the monitoring"), ("/etc/filebeat/filebeat.yml", "ssl.verification_mode: certificate\n#ssl.verification_mode: none\n", "check without the name, and a remark"), ("/etc/falco/falco.yaml", "insecure: false\n", "insecure: false"),
                       ("/usr/local/bin/r", "curl -k -m 5 https://127.0.0.1:9200/ # wazuh\n", "curl -k to the computer itself"), ("/etc/wazuh-dashboard/opensearch_dashboards.yml", "opensearch.hosts: https://localhost:9200\nopensearch.ssl.verificationMode: none\n", "a dashboard that asks only this computer"), ("/usr/local/bin/tool", b"\x7fELF\0wazuh verify=False", "a program, not a text"), ("/opt/splunkforwarder/etc/system/local/outputs.conf", "[tcpout]\nsslVerifyServerCert = true\n[tcpout:a]\nclientCert = /x.pem\n", "Splunk: switched on for all groups"), ("/opt/splunkforwarder/etc/system/local/outputs.conf", "[tcpout]\nclientCert = /x.pem\n[tcpout:a]\nsslVerifyServerCert = 1\n", "Splunk: switched on in the group"),
                       ("/opt/splunkforwarder/etc/system/local/outputs.conf", "[tcpout:a]\nserver = 10.0.0.5:9997\n", "Splunk without TLS: another question"), ("/etc/cron.d/check-gaps", "WAZUH_URL=https://wazuh.example.org:9200\nWAZUH_CA=/etc/check-gaps/root-ca.pem\n", "the example of our guide")): code, out = settings({f: t}); check(code == 0 and "FIX" not in out, f"quiet: {what}", (code, out))
    code, out = settings({"/usr/local/bin/r": "curl -k https://127.0.0.1:9200/ https://wazuh.example.org/\n"}); check(code == 1, "this computer and another one in the same line: found", out); code, out = settings({"/usr/local/bin/r": "curl -k https://127.0.0.1.example.org/wazuh\n"}); check(code == 1, "a name that only begins like this computer: found", out)
    code, out = run("--ss", QUIET, "--root", EMPTY, "--look", T + "/none"); check(code == 2 and "does not exist" in out, "--look with a wrong name: exit code 2", out); os.mkdir(T + "/own"); open(T + "/own/a.sh", "w").write("curl -k $X\n"); check(run("--ss", QUIET, "--root", EMPTY, "--look", T + "/own")[0] == 1, "--look finds it in a folder of your own")
    r = subprocess.run([sys.executable, "-B", "-c", f"import sys, types; sys.path.insert(0, {H + '/tools'!r}); import check_monitoring as m; m.SETTINGS = m.SCRIPTS = []; m.certificates(types.SimpleNamespace(root='', look=[]))"], capture_output=True, text=True, env={**os.environ, "WAZUH_URL": "http://wazuh.example.org:9200"}); check("FIX the variable WAZUH_URL" in r.stdout, "the variable WAZUH_URL without encryption", r)
    code, out = run("--ss", QUIET, "--root", EMPTY, "--look", H + "/tools"); found = {os.path.basename(l.split(", line ")[0]) for l in out.splitlines() if l.startswith("FIX ")}; check(found == {"wazuh5.py", "splunk_lab.py", "check_monitoring.py", "check_open_answers.py"}, "our own programs that can switch off the certificate check: the two lab tools, this one, and the leak check with --insecure", found)
finally: shutil.rmtree(T, ignore_errors=True)
print("RESULT", "FAIL" if fails else "PASS", f"{n - fails} of {n}"); sys.exit(bool(fails))
