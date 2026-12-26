#!/usr/bin/env python3
"""Tests tools/check_open_answers.py: planted leaks must be found, harmless answers must stay quiet, no value may be printed, and nothing may be asked that changes something.
python3 tests/test_open_answers.py          small websites on this computer, made for the test. No root, no container
python3 tests/test_open_answers.py --shop   also the real training shop behind a real nginx: finds the open page by itself, closes it with the line that the check prints, and looks again. Needs docker"""
import gzip, hashlib, http.server, json, os, re, subprocess, sys, tempfile, threading, time; R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tools")
import check_open_answers as C
bad = n = 0
def need(name, ok, more=""):
    global bad, n
    n += 1; bad += not ok; print(f"  {'ok  ' if ok else 'FAIL'} {name} {'' if ok else str(more)[:600]}")
MD5, SHA2, BC = hashlib.md5(b"kit").hexdigest(), hashlib.sha256(b"kit").hexdigest(), "$2b$12$" + "Ab./9" * 10 + "xyz"; ARGON = "$argon2id$v=19$m=65536,t=3,p=4$" + "c2FsdHNhbHQ" + "$" + "aGFzaGhhc2g" * 3
PK = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"  # built in pieces so the package scanner does not read a real key marker in the test
J = json.dumps; people = [{"id": i, "email": f"person{i}@mail{i}.example"} for i in range(6)]
# name, answer, level that must come out ("" = quiet)
LOOK = [("record with an MD5 hash", J({"data": [{"id": 1, "User": {"email": "a@b.example", "password": MD5}}]}), "HIGH"), ("SHA-256 in passwordHash", J([{"passwordHash": SHA2}]), "HIGH"), ("bcrypt under another name", J({"x": {"cred": BC}}), "HIGH"), ("argon2", J({"pw": ARGON}), "HIGH"),
        ("bcrypt in a web page", f"<td>{BC}</td>", "HIGH"), ("crypt line of a system", "root:$6$saltsalt$" + "a" * 86 + ":19000:0", "HIGH"), ("LDAP hash", "userPassword: {SSHA}" + "Q" * 32, "HIGH"), ("password in plain text next to an address", J([{"email": "a@b.example", "password": "winter-2026"}]), "HIGH"),
        ("second factor", J({"user": {"id": 4, "totpSecret": "IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH"}}), "HIGH"), ("API key", J({"config": {"api_key": "k9" * 12}}), "HIGH"), ("reset token", J([{"resetToken": "Zz81" * 6}]), "HIGH"), ("private key", PK + "\nMIIE", "HIGH"),
        ("deep inside", J({"a": [[{"b": {"c": [{"pwd": MD5}]}}]]}), "HIGH"), ("broken JSON with a hash", '{"password":"' + BC + '", ', "HIGH"), ("six addresses of other domains", J(people), "LOOK"), ("addresses in a web page", " ".join(p["email"] for p in people), "LOOK"),
        ("empty password field", J([{"id": 1, "email": "a@b.example", "password": ""}]), ""), ("null", J([{"id": 1, "password": None, "totpSecret": None}]), ""), ("masked with stars", J([{"id": 1, "password": "********"}]), ""), ("masked with dots", J([{"id": 1, "password": "••••••••"}]), ""), ("[redacted]", J([{"id": 1, "password": "[redacted]"}]), ""),
        ("translation of a website", J({"email": "E-Mail", "password": "Password", "login": "", "PASSWORD_HINT": "At least eight signs"}), ""), ("rule for passwords", J({"password": {"min": 8}, "passwordPolicy": "strong"}), ""), ("checksum of a file", J([{"id": 3, "md5": MD5, "etag": SHA2}]), ""), ("next page", J({"id": 1, "nextToken": "abcdefabcdefabcdef", "csrfToken": "q" * 5 + "w" * 12}), ""),
        ("two addresses", J(people[:2]), ""), ("contact page, own domain", "a1@shop.example b2@shop.example c3@shop.example d4@mail.shop.example", ""), ("masked addresses", "***in@x1.example ***am@x2.example ***er@x3.example ***ay@x4.example", ""), ("same address five times", "a@b.example " * 5, ""), ("picture size", "icon@2x.png logo@3x.png pic@4x.png", ""),
        ("price list", J([{"id": i, "name": "Juice", "price": 1.99} for i in range(50)]), ""), ("empty", "", ""), ("very deep JSON", "[" * 3000 + "]" * 3000, "")]
for name, text, want in LOOK:
    f = C.look(text, "www.shop.example"); need(f"{want or 'quiet':5} {name}", (f[0][0] if f else "") == want, f)
need("no finding holds a value", not any(v in J(C.look(t, "")) for _, t, _ in LOOK for v in (MD5, SHA2, BC, ARGON, "winter-2026", "person1@", "IFTXE3", "k9k9", "Zz81")))
log = [J({"method": "GET", "uri": u, "status": s}) for u, s in (("/api/a", 200), ("/api/b", 404), ("/x/1", 200), ("/x/2", 200), ("/x/3", 200), ("/x/4", 200), ("/reset?token=abc", 200))] + [J({"method": "POST", "uri": "/api/p", "status": 200}), '192.0.2.1 - - [01/Jan/2027:10:00:00 +0000] "GET /classic?q=secret HTTP/1.1" 200 12 "-" "x"', "{broken", ""]
need("log: only what was answered, without parameters, three of the same kind", C.from_log(log) == ["/api/a", "/x/1", "/x/2", "/x/3", "/reset", "/classic"], C.from_log(log))
asked = []
class Web(http.server.BaseHTTPRequestHandler):
    def log_message(s, *a): pass
    def do_GET(s):
        p = s.path; asked.append((s.server.server_port, s.command, p, dict(s.headers))); other = s.server.other; code, kind, h = 200, "application/json", {}; closed = s.server.closed
        b = {"/": '<script src="main.js"></script><script src="https://cdn.example/evil.js"></script><a href="/api/logout">x</a>', "/main.js": 'a(this.host+"/api/memories");b(`${h}/api/users/${id}`);c("/api/logout");d("/api/delete-all");e("/img/logo.png");f("/api/moved");g("/api/away");h("/api/gz");i("/api/clean")',
             "/api/memories": J({"data": [{"User": {"email": "a@b.example", "password": MD5}}]}), "/api/users": J(people), "/api/clean": J([1]), "/api/gz": J({"pw": BC}), "/new": J({"pw": BC}), "/only-in-list": J({"client_secret": "s3" * 10}), "/own path": J({"pw": BC})}.get(p.replace("%20", " "))
        if p in ("/", "/main.js"): kind = "text/html" if p == "/" else "application/javascript"
        if p == "/api/moved": code, b, h = 302, "", {"Location": "/new"}
        if p == "/api/away": code, b, h = 302, "", {"Location": f"http://127.0.0.2:{other}/stolen"}
        if b is None: code, b = 404, "{}"
        if closed and p.startswith("/api"): code, b = 403, "no"
        b = b.encode()
        if p == "/api/gz" and "gzip" in s.headers.get("Accept-Encoding", ""): b = gzip.compress(b); h["Content-Encoding"] = "gzip"
        s.send_response(code); [s.send_header(*x) for x in {"Content-Type": kind, "Content-Length": len(b), **h}.items()]; s.end_headers(); s.wfile.write(b)
    do_POST = do_PUT = do_DELETE = do_HEAD = do_GET
def web(ip="127.0.0.1", closed=False, other=0): s = http.server.ThreadingHTTPServer((ip, 0), Web); s.closed, s.other = closed, other; threading.Thread(target=s.serve_forever, daemon=True).start(); return s
away = web("127.0.0.2"); site = web(other=away.server_port); shut = web(closed=True); T = tempfile.mkdtemp(prefix="open-", dir=os.environ.get("AISOC_TMP"))
def tool(srv, *a, name="127.0.0.1"): r = subprocess.run([sys.executable, "-B", R + "tools/check_open_answers.py", f"http://{name}:{srv.server_port}", "--pause", "0", *a], capture_output=True, text=True, timeout=60); return r.returncode, r.stdout + r.stderr
open(T + "/p", "w").write("# my list\n/only-in-list\n/own path\n"); open(T + "/e", "w").write("/api/users\n")
code, out = tool(site); mine = [a for a in asked if a[0] == site.server_port]
need("finds the open page from the script alone", code == 1 and "HIGH  /api/memories" in out and "data.User.password" in out, out); need("prints the line that closes it", '"~*^/api/memories(?:[/;%]|$)"  own;' in out, out)
need("list of people is a LOOK", "LOOK  /api/users" in out, out); need("follows a redirect on the same website", "HIGH  /api/moved" in out, out); need("never follows to another server", not [a for a in asked if a[0] == away.server_port], asked)
need("asks only with GET, and without a login", {a[1] for a in mine} == {"GET"} and not any({"cookie", "authorization"} & {k.lower() for k in a[3]} for a in mine)); need("leaves logout and delete out, and says so", not any(re.search("logout|delete", a[2]) for a in mine) and "/api/logout" in out and "/api/delete-all" in out, out)
need("does not load pictures", not any(".png" in a[2] for a in mine)); need("prints no value", not any(v in out for v in (MD5, BC, "a@b.example", "person1@")), out)
code, out = tool(site, "--paths", T + "/p"); need("own list, also with a space", "HIGH  /only-in-list" in out and "HIGH  /own path" in out and "s3s3" not in out, out)
code, out = tool(site, "--except", T + "/e"); need("a page that somebody has checked is left out", "/api/users " not in out and "HIGH  /api/memories" in out, out)
code, out = tool(site, "--json"); d = json.loads(out); need("--json", code == 1 and {f["path"] for f in d["found"]} == {"/api/memories", "/api/users", "/api/moved", "/api/gz"}, out)
code, out = tool(site, "--max", "3"); need("--max says what it did not ask", "NOT ASKED because of --max" in out and len([a for a in asked if a[0] == site.server_port]) > 3, out)
k = len(asked); code, out = tool(shut, "--address", "127.0.0.1"); need("everything closed: quiet, ends with 0", code == 0 and "0 with a finding" in out, (code, out))
C.REFUSED = 4; k = len(asked); s = C.Site(f"http://localhost:{shut.server_port}", None, pause=0); res, problem, info = C.check(s, ["/api/%d" % i for i in range(20)], 300); need("stops after the fourth refusal, before a block", problem and "4 refusals" in problem and sum(a[2].startswith("/api") for a in asked[k:]) == 4, (problem, len(asked) - k))
shut.shutdown(); shut.server_close(); code, out = tool(shut); need("no answer: ends with 2 and does not say that all is well", code == 2 and "COMPLETE" in out, (code, out))
code, out = tool(site, "--log", T + "/nothing"); need("a missing file: ends with 2", code == 2 and "COULD NOT CHECK" in out, (code, out))
if "--shop" in sys.argv:
    def sh(*a, ok=True): r = subprocess.run(a, capture_output=True, text=True, timeout=300); return r.stdout.strip() if not r.returncode or not ok else sys.exit(f"FAILED {a[:6]}: {r.stderr[-500:]}")
    N = "aixtest-open"; clean = lambda: (sh("docker", "rm", "-f", N + "-shop", N + "-web", ok=False), sh("docker", "network", "rm", N, ok=False)); clean()
    conf = lambda line: open(T + "/closed.conf", "w").write(open(R + "protect/nginx-closed-paths.conf").read().replace('  # "~*^/(?:ftp|internal)(?:[/;%]|$)"  own;', "  " + line).replace("  # www.example.org  1;", "  shop.example  1;"))
    open(T + "/site.conf", "w").write("server { listen 80; server_name shop.example; if ($ai_closed_block) { return 403; } location / { proxy_pass http://" + N + "-shop:3000; proxy_set_header Host $host; } }"); os.chmod(T, 0o755); conf("")
    try:
        sh("docker", "network", "create", "--internal", N); sh("docker", "run", "-d", "--name", N + "-shop", "--network", N, "--memory", "700m", "bkimminich/juice-shop:v19.0.0")
        for _ in range(90):
            if "listening" in sh("docker", "logs", N + "-shop", ok=False): break
            time.sleep(1)
        sh("docker", "run", "-d", "--name", N + "-web", "--network", N, "--memory", "64m", "-v", T + "/closed.conf:/etc/nginx/conf.d/a.conf:ro", "-v", T + "/site.conf:/etc/nginx/conf.d/default.conf:ro", "nginx:alpine"); time.sleep(2); ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", N + "-web")
        def shop(): r = subprocess.run([sys.executable, "-B", R + "tools/check_open_answers.py", "http://shop.example", "--address", ip, "--pause", "0.05", "--json"], capture_output=True, text=True, timeout=200); return r.returncode, json.loads(r.stdout)
        C1, d1 = shop(); found = {f["path"]: f for f in d1["found"]}; print("  ", d1["asked"], "requests,", d1["scripts"], "scripts, found:", {p: [(x["level"], x["what"], x["count"]) for x in f["findings"]] for p, f in found.items()}, "|", d1["problem"], "| left out", d1["left_out"][:8])
        need("real shop: finds /rest/memories by itself", C1 == 1 and any(x["level"] == "HIGH" for x in found.get("/rest/memories", {"findings": []})["findings"]), d1)
        high = [p for p, f in found.items() if f["findings"][0]["level"] == "HIGH"]; conf("\n  ".join(C.nginx_line(p) for p in high)); need("nginx takes the printed lines", "successful" in subprocess.run(["docker", "exec", N + "-web", "nginx", "-t"], capture_output=True, text=True).stderr); sh("docker", "restart", "-t", "1", N + "-web"); time.sleep(2)
        ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", N + "-web"); s = C.Site("http://shop.example", ip, pause=0); ways = ["/rest/memories", "/rest/memories/", "//rest/memories", "/REST/Memories", "/rest/./memories", "/rest/%6demories", "/rest/memories;x", "/x/../rest/memories", "/rest/memories?x=1"]
        got = {w: s.get(w)[0] for w in ways}; need(f"after the line: closed in {len(ways)} spellings", set(got.values()) == {403}, got); s2 = C.Site("http://shop.example", ip, pause=0); need("visitors still get the start page and the products", s2.get("/")[0] == 200 and s2.get("/rest/products/search?q=")[0] == 200)
        C2, d2 = shop(); need("second look: no page with password hashes any more", not [f for f in d2["found"] if f["findings"][0]["level"] == "HIGH"], (d2["found"], d2["problem"]))
    finally: clean()
print(f"RESULT {'FAIL' if bad else 'PASS'} {n - bad} of {n}"); sys.exit(bool(bad))
