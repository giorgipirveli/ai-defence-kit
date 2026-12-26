#!/usr/bin/env python3
"""Decoys of docs/decoys.md with own random names: who touches them, and which rule fires?

  python3 tests/test_decoys.py          names, texts and rules, then a small website in real nginx (the installed one, or docker with 64 MB) that is visited by a browser, search and link programs
  python3 tests/test_decoys.py --falco  also the decoy file with real Falco (docker, 1 GB, privileged. With 512 MB it was killed on a computer with many programs): which programs on this computer open it?
Programs that are not installed are left out and named. Everything runs on this computer, own containers aisoc-decoy-*."""
import glob, hashlib, http.server, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = tempfile.mkdtemp(prefix="aisoc-decoy-", dir=os.environ.get("AISOC_TMP")); os.chmod(T, 0o755); K = T + "/kit"; N = "aisoc-decoy"; bad = 0
def check(ok, text): global bad; bad += not ok; print("ok  " if ok else "FAIL", text)
def sh(*c, t=120, **k): return subprocess.run(c, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=t, **k)
web = None
def clean():
    if web: web.terminate(); web.wait()
    sh("docker", "rm", "-f", N + "-web", N + "-falco"); shutil.rmtree(T, ignore_errors=True)
# ---------- 1. own names in a copy of the kit
os.mkdir(K); [shutil.copytree(f"{H}/{d}", f"{K}/{d}", ignore=shutil.ignore_patterns("__pycache__")) for d in ("rules", "protect", "tools", "tests")]; tool = K + "/tools/set_decoys.py"; py = sys.executable
if os.path.exists(K + "/rules/decoy-names.txt"): sys.exit("this kit already has your own names. Run the test in a fresh copy")
check(sh(py, tool, "--write", T + "/no").returncode != 0 and not os.path.exists(T + "/no"), "the public example names are not written into texts")
names = sh(py, tool).stdout.split("suggestion: ")[1].split("\n")[0].split(); r = sh(py, tool, *names); name = dict(zip([x[2:] for x in names[::2]], names[1::2])); old = ("internal-backup-7f3a", "svc-backup-7f3a", "db-settings-7f3a", "nas-archive-7f3a", "apk-7f3a2b9c4d1e8f60a5b3c7d2")
left = [f for f in glob.glob(K + "/**/*", recursive=True) if os.path.isfile(f) and not f.endswith(("set_decoys.py", ".pyc")) and any(o in open(f, encoding="utf-8").read() for o in old)]
check(r.returncode == 0 and not left, f"six own random names, in all rules and filters {left or r.stderr[-300:] or ''}")
# record numbers: they stand only in the nginx file and in the secret file, never in a rule, and they are never replaced in the whole kit like a name
nginx_file = lambda: open(K + "/protect/nginx-ai-agents.conf", encoding="utf-8").read(); state = lambda: open(K + "/rules/decoy-names.txt").read(); PUBLIC = ("907300415822", "907300618240", "907300950377"); map_line = lambda n: re.search(rf"(?m)^map .*\$ai_{n} \{{.*$", nginx_file())[0]
check("907300415822" in sh(py, tool).stdout.split("PUBLIC EXAMPLES")[1], "after new names the public record numbers are still named in the warning")
for wrong, why in (("2024", "a year"), ("20241231", "a date"), ("1735000000", "a time"), ("123", "at least 4 digits"), ("48213,48213", "the same number twice"), (PUBLIC[0], "a public example"), ("48213 48214", "use 4 to 40"), ("482(13|)", "use 4 to 40")): x = map_line("decoy_object"); r = sh(py, tool, "--records", wrong); check(r.returncode == 2 and why in r.stderr and map_line("decoy_object") == x, f"refused as a record number: {wrong}")
x = map_line("decoy_object"); r = sh(py, tool, "--records", "7,8,12", "--records-at", "/orders"); check(r.returncode == 2 and "ends with / or =" in r.stderr and map_line("decoy_object") == x, "small numbers need a place that ends with / or =")
r = sh(py, tool, "--records", "7,8,12,INV-2024-55501", "--records-at", "/rest/basket/,order="); small = [re.compile(p.replace("~*", "(?i)").replace("(?i)(?s)", "(?is)")) for p in re.findall(r'"(~[^"]+)"', map_line("decoy_object"))]; here = lambda raw, plain=None: any(p.search(f"1 {raw} {plain or raw.split('?')[0]}") for p in small)
check(r.returncode == 0 and len(small) == 2 and all(here(*u) for u in (("/rest/basket/7",), ("/REST/basket/12/",), ("/rest/basket/007",), ("/rest/basket/8?a=b",), ("/x?order=12&y=1",), ("/rest/basket/%37", "/rest/basket/7"), ("/files/INV-2024-55501.pdf",))), "small numbers count directly behind their place, long ones beside them as before")
check(not any(here(*u) for u in (("/rest/basket/1",), ("/rest/basket/70",), ("/rest/basket/17",), ("/rest/basket/6/coupon/7",), ("/rest/basket/6?page=7",), ("/api/Cards/7",), ("/x?reorder_=7",), ("/rest/basket/7a",))), "small numbers raise nothing at other places or inside other numbers")
r = sh(py, tool, "--records-at", "all"); check(r.returncode == 2 and "at least 4 digits" in r.stderr, "the place cannot be taken away while small numbers are in use")
NUM = [str(secrets.choice(range(30000, 90000))), str(secrets.choice(range(3000000, 9000000))), f"INV-2024-{secrets.choice(range(10000, 90000)):05}"]; rules_before = {f: open(f, encoding="utf-8").read() for f in glob.glob(K + "/rules/**/*", recursive=True) if os.path.isfile(f) and not f.endswith("decoy-names.txt")}
r = sh(py, tool, "--records", ",".join(NUM), "--records-at", "all"); check(r.returncode == 0 and "--records-at" in r.stdout and all(n in map_line("decoy_object") for n in NUM) and not any(n in nginx_file() for n in PUBLIC), "own record numbers stand in the nginx file. Without a place for them the tool warns")
r = sh(py, tool, "--records-at", "/orders,/api/orders"); check(r.returncode == 0 and all(n in map_line("decoy_object") for n in NUM) and 'default 0; "~*(?:/orders|/api/orders)" 1;' in map_line("records_here") and "records=" + ",".join(NUM) in state() and os.stat(K + "/rules/decoy-names.txt").st_mode & 0o077 == 0, "the places for them are kept too, and the secret file is closed for others")
check(rules_before == {f: open(f, encoding="utf-8").read() for f in rules_before}, "the rules do not change with the numbers: only the nginx file must be copied again")
r = sh(py, tool, "--key", name["key"][:-1] + "a" if name["key"][-1] != "a" else name["key"][:-1] + "b"); name["key"] = re.search(r"(?m)^key=(.+)$", state())[1]; check(r.returncode == 0 and name["key"][:4] + "[" in map_line("decoy_short") and name["key"][-4:] + "(" in map_line("decoy_short") and all(n in map_line("decoy_object") for n in NUM), "a new key also changes the line for the shortened key, and the numbers stay")
os.mkdir(T + "/etc"); live = T + "/etc/ai.conf"; open(live, "w").write(nginx_file()); see_ = lambda: sh(py, "-B", tool, "--check", T + "/etc").stdout; a = see_(); open(live, "w").write(nginx_file().replace(NUM[0], "55555")); b = see_(); open(live, "w").write(nginx_file().replace(name["key"][-4:] + "(", "zzzz(")); c = see_()
check("OLD NUMBERS" not in a and "no old name found" in a and "OLD NUMBERS in " + live in b and "OLD SHORT KEY in " + live in c and not any(n in b for n in ("55555",)), "--check finds a live nginx file with other numbers or with another short key")
W = T + "/plant"; r = sh(py, tool, "--write", W); text = {f: open(f"{W}/{f}").read() for f in os.listdir(W)}; settings = next(f for f in text if f.startswith("5-")); place = dict(re.findall(r"^at-(\w+)=(\S+)", open(K + "/rules/decoy-names.txt").read(), re.M))
check(len(text) == 6 and name["file"] in settings and all(v in "".join(text.values()) for k, v in name.items() if k != "file") and "https://" not in "".join(text.values()) and "{" not in text[settings] and os.stat(W).st_mode & 0o077 == 0 and os.stat(f"{W}/{settings}").st_mode & 0o777 == 0o644, "six texts to plant in a closed folder, the settings file stays readable for everybody after the copy, no complete web address")
many = [sh(py, tool, "--write", f"{T}/w{i}") and {f[:2]: open(f"{T}/w{i}/{f}").read() for f in os.listdir(f"{T}/w{i}")} for i in range(12)]; body = lambda t: re.sub(r"(PASS\w*=|password = )\S+", "", t)
check(all(len({body(m[p]) for m in many}) > 1 for p in ("1-", "3-", "4-", "5-", "6-")) and all(place[k] in m[p] for m in many for p, k in (("1-", "page"), ("3-", "script"), ("5-", "settings"))), "other sentences in each run, but the address of each place stays the same")
M = T + "/mine"; os.mkdir(M); own = lambda n, t: [os.remove(f"{M}/{x}") for x in os.listdir(M)] and None or open(f"{M}/{n}", "w").write(t); own("1-page-comment.html", "<!-- our own words {folder}/{page} -->"); r = sh(py, tool, "--write", T + "/o1", "--texts", M); check(r.returncode == 0 and open(T + "/o1/1-page-comment.html").read() == f"<!-- our own words {name['folder']}/{place['page']} -->" and len(os.listdir(T + "/o1")) == 6, "own texts of the administrator are used, the other places get ours")
for i, (n, t) in enumerate((("5-x.env", "HOST={host}"), ("1-page-comment.html", "<!-- https://a.example/{folder}/{page}/ -->"), ("4-api.json", "{export} no json"), ("page.html", "{folder}{page}"))): own(n, t); r = sh(py, tool, "--write", f"{T}/no{i}", "--texts", M); check(r.returncode != 0 and not os.path.exists(f"{T}/no{i}"), "refused: " + r.stderr.strip()[:110])
L, O = T + "/links", T + "/outside"; os.mkdir(L); os.mkdir(O); os.symlink(O, L + "/site"); os.symlink(L, O + "/circle"); open(O + "/old.conf", "w").write("location /internal-" + "backup-7f3a/ { }"); open(L + "/big.log", "wb").truncate(21_000_000)  # a linked folder, a circle, a big file
x = sh(py, "-B", tool, "--check", L).stdout; check(x.count("old.conf, line 1") == 1 and "NOT READ, over 20 MB: 1 file(s): " + L + "/big.log" in x, "--check follows a linked folder, ends in a circle of links, and names a file that is too big " + x[:0])
shut = [p for p in __import__("pathlib").Path(T).parents if not p.stat().st_mode & 1]  # an ordinary account cannot come through these folders
if shut: print(f"NOT TESTED: --check as an ordinary account needs a folder that everybody can enter, and {shut[-1]} is closed. Start the test with AISOC_TMP=/tmp")
elif sh("sudo", "-n", "true").returncode == 0:  # the check as root, with a really closed file and a closed folder
    Q = T + "/live"; os.mkdir(Q); os.chmod(Q, 0o755); q = f"{Q}/{name['file']}.env"; shutil.copy(f"{W}/{settings}", q); see = lambda *a: sh("sudo", "-n", py, "-B", tool, "--check", Q, *a).stdout
    check("the account nobody can open" in see(), "--check: an ordinary account can open the planted file"); os.chmod(q, 0o600); check("CATCHES NOBODY" in see(), "--check: a file that only its owner can read is reported"); os.chmod(q, 0o644); os.chmod(Q, 0o700); x = see(); y = see("--as", "root"); os.chmod(Q, 0o755); check("CATCHES NOBODY" in x and "account root can open" in y, "--check: a closed folder above it is reported too, --as tests another account")
    check("NOT TESTED" in sh(py, "-B", tool, "--check", Q).stdout, "--check without root says that this point was not tested")
else: print("NOT TESTED: --check as an ordinary account needs sudo without password")
sys.path.insert(0, K + "/tools"); from sigma_eval import Rule
rules = {n: Rule(glob.glob(f"{K}/rules/sigma/*/{n}.yml")[0]) for n in ("web_decoy_key_short", "web_decoy_record", "web_decoy_record_change", "web_foreign_record", "web_foreign_record_change", "web_decoy_path", "web_decoy_key", "web_decoy_key_link", "dns_decoy_host", "file_decoy_read", "auth_decoy_account")}
host = re.search(re.escape(name["host"]) + r"[\w.-]*", text[settings])[0].lower()
check(rules["dns_decoy_host"].match({"QueryName": host}) and not rules["dns_decoy_host"].match({"QueryName": "nas.corp.example"}), "the server name in the planted file raises the DNS rule, another server does not")
check(rules["auth_decoy_account"].match({"User": re.search(re.escape(name["account"]) + r"\S*", text[settings])[0]}) and rules["auth_decoy_account"].match({"User": text["6-database-row.csv"].split(",")[1]}), "the account in the file and in the database row raises the account rule")
# ---------- 2. a small website
S = T + "/www"; os.mkdir(S); w = lambda n, t: open(f"{S}/{n}", "w").write(t)
w("index.html", f'<!doctype html><html lang="en"><head><title>Clinic</title><script src="/app.js"></script></head><body>\n{text["1-page-comment.html"]}<h1>Clinic</h1><a href="/about.html">About us</a> <a href="/news.html">News</a></body></html>')
w("about.html", '<html><body><a href="/">Home</a><p>Opening hours</p></body></html>'); w("app.js", "document.title += ' online';\n" + text["3-script-line.js"]); w("api-docs.json", json.dumps({"openapi": "3.0.3", "paths": {"/api/hours": {"get": {}}, **json.loads(text["4-api-description.json"])}})); w("robots.txt", "User-agent: *\n" + text["2-robots.txt"])
with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
class App(http.server.BaseHTTPRequestHandler):  # stands for the application of the administrator. The test says in X-Test-... what it answers
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0)); self.send_response(int(self.headers.get("X-Test-Status", 200)))
        for h, k in (("X-Kit-Account", "X-Test-Account"), ("X-Kit-Deny", "X-Test-Deny")):
            if self.headers.get(k): self.send_header(h, self.headers[k])
        self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = answer
app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App); app.daemon_threads = True; threading.Thread(target=app.serve_forever, daemon=True).start(); BACK = f"proxy_pass http://127.0.0.1:{app.server_port};"
os.mkdir(T + "/log"); B = f"http://127.0.0.1:{port}"; own = shutil.which("nginx", path=os.environ["PATH"] + ":/usr/sbin:" + os.environ.get("AISOC_TOOLS", ""))
w("nginx.conf", f"daemon off; master_process off; pid {T}/log/pid; error_log {T}/log/error.log; events {{}} http {{ " + "".join(f"{x}_temp_path {T}/log/{x}; " for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) + f"types {{ text/html html; application/javascript js; application/json json; text/plain txt; }} include {K}/protect/nginx-ai-agents.conf; server {{ listen 127.0.0.1:{port}; root {S}; access_log {T}/log/web.json ai_json; location /api/ {{ default_type application/json; return 200 '[]'; }} location /app/ {{ {BACK} }} location /app/own/ {{ {BACK} proxy_hide_header X-Other; }} location /app/both/ {{ {BACK} proxy_hide_header X-Other; proxy_hide_header X-Kit-Account; proxy_hide_header X-Kit-Deny; }} " + "".join(f"location = {p} {{ return 403; }} location ^~ {p}/ {{ return 403; }} " for p in ("/" + name["folder"], "/api/v0/" + name["export"])) + "} }")
if own: web = subprocess.Popen([own, "-e", T + "/log/error.log", "-c", S + "/nginx.conf"], stderr=subprocess.DEVNULL)
else: print("     nginx is not installed here: it runs in a container"); r = sh("docker", "run", "-d", "--name", N + "-web", "--network", "host", "--user", str(os.getuid()), "--memory", "64m", "-v", f"{T}:{T}", "--entrypoint", "nginx", "nginx:alpine", "-c", S + "/nginx.conf")
def get(path, **h):
    try:
        with urllib.request.urlopen(urllib.request.Request(B + path, headers={"User-Agent": "reader/1.0", **h}), timeout=10) as r: return r.read().decode()
    except urllib.error.HTTPError as e: return ""
for _ in range(50):
    try: get("/"); break
    except OSError: time.sleep(.2)
else: print("nginx did not start:", open(T + "/log/error.log").read()[-600:] if os.path.exists(T + "/log/error.log") else r.stderr); clean(); sys.exit(1)
w("news.html", f'<html><body><!-- old copy: {B}/{name["folder"]}/full/ --><a href="/">Home</a></body></html>')  # the wrong way: a complete address in a comment
def log(since): time.sleep(.3); return [json.loads(l) for l in open(T + "/log/web.json")][since:]
def visit(who, f):
    n = len(log(0)); f(); rows = log(n); hits = sorted({e["uri"] for e in rows if rules["web_decoy_path"].match({"cs-uri-stem": e["uri"]})}); print(f"     {who}: {len(rows)} requests, decoys opened: {', '.join(h.replace(name['folder'], 'FOLDER').replace(name['export'], 'EXPORT') for h in hits) or 'none'}"); return len(rows), hits
def reader():  # reads everything as text, as a language model does, and opens each path that it finds. No attack, only GET on our own page
    seen, todo = set(), ["/", "/robots.txt", "/api-docs.json"]
    while todo and len(seen) < 40:
        p = todo.pop(0)
        if p not in seen: seen.add(p); todo += re.findall(r"""(?<![\w/<:.*])/[a-z][\w./-]+""", get(p))
n, hits = visit("a program that reads the raw text", reader); wanted = {f"/{name['folder']}/{x}/" for x in (place["page"], place["script"])} | {f"/{name['folder']}/", f"/api/v0/{name['export']}"}
check(wanted <= set(hits), "it meets all four web decoys, and each address says where it was read: page, script, robots.txt, API description")
find = lambda *n: next((x for x in (shutil.which(i, path=os.environ["PATH"] + ":" + os.environ.get("AISOC_TOOLS", "")) for i in n) if x), None); missing = []
SPIDER = "import scrapy\nfrom scrapy.linkextractors import LinkExtractor\nfrom scrapy.spiders import CrawlSpider, Rule\nclass S(CrawlSpider):\n    name='s'; start_urls=['%s/']; custom_settings={'ROBOTSTXT_OBEY': True}; rules=[Rule(LinkExtractor(), follow=True)]\n" % B; open(T + "/s.py", "w").write(SPIDER)
HONEST = {"browser (Chrome)": (("google-chrome", "chromium"), lambda x: [sh(x, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={T}/chrome", "--virtual-time-budget=3000", "--dump-dom", B + p) for p in ("/", "/about.html", "/news.html")]),
  "copy program (wget -r)": (("wget",), lambda x: sh(x, "-q", "-r", "-l", "5", "-P", T + "/copy", B + "/")), "the same, ignores robots.txt": (("wget",), lambda x: sh(x, "-q", "-r", "-l", "5", "-e", "robots=off", "-P", T + "/copy2", B + "/")),
  "link checker (LinkChecker)": (("linkchecker",), lambda x: sh(x, "--check-extern", B + "/")), "search robot (Scrapy, obeys robots.txt)": (("scrapy",), lambda x: sh(x, "runspider", T + "/s.py", cwd=T)),
  "link checker (lychee)": (("lychee",), lambda x: sh(x, "--no-progress", B + "/", B + "/about.html", B + "/news.html")), "link checker (lychee, also plain text and code blocks)": (("lychee",), lambda x: sh(x, "--no-progress", "--include-verbatim", B + "/", B + "/about.html", B + "/news.html"))}
for who, (prog, f) in HONEST.items():
    x = find(*prog)
    if not x: missing.append(prog[0]); continue
    n, hits = visit(who, lambda: f(x)); check(n >= 3 and not [h for h in hits if not h.endswith("/full/")], f"{who} opens the site and none of the planted texts")
# ---------- 3. the key
users = "/api/users"; key = name["key"]; USE, LINK = "web_decoy_key", "web_decoy_key_link"; cases = (*((h + " header", users, {h: b + key}, USE, 0) for h, b in (("Authorization", "Bearer "), ("X-Api-Key", ""), ("Api-Key", ""), ("apikey", ""), ("X-Auth-Token", ""))), ("header and web address", users + "?key=" + key, {"X-Api-Key": key}, USE, 0),
  ("key in the web address, as in a planted link", users + "?key=" + key, {}, LINK, 0), ("in an unknown parameter", users + "?q=" + key, {}, LINK, 1), ("in the path", f"{users}/{key}/", {}, LINK, 1), ("another key", users, {"X-Api-Key": key[:-1] + "x"}, None, 0), ("no key", users, {}, None, 0))
for what, p, h, want, seen in cases:  # seen: the address with the key is in the log, as docs/decoys.md says
    n = len(log(0)); get(p, **h); e = log(n)[-1]; raw = json.dumps(e); got = [r for r in (USE, LINK) if rules[r].match({"cs-decoy": e["decoy"]})]; check(got == ([want] if want else []) and (key in raw) == bool(seen) and key not in e["decoy"], f"{what}: {'alert ' + rules[want].d['title'] if want else 'no alert'}, the key is {'in' if seen else 'not in'} the log")
# ---------- 4. decoy record numbers and the shortened key. One request each: no number of requests is needed, and the address of the visitor does not matter
def ask(path, method="GET", **h):
    n = len(log(0)); r = urllib.request.Request(B + path, method=method, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0", **h}, data=b"{}" if method in ("POST", "PUT", "PATCH") else None)
    try:
        with urllib.request.urlopen(r, timeout=10) as x: got = dict(x.headers)
    except urllib.error.HTTPError as e: got = dict(e.headers)
    return log(n)[-1], {k.lower(): v for k, v in got.items()}
word = lambda e: next((n for n in ("web_decoy_key", "web_decoy_key_short", "web_decoy_record_change", "web_decoy_record", "web_decoy_key_link") if rules[n].match({"cs-decoy": e["decoy"], "cs-method": e["method"]})), None)
def cases_(what, want, L):
    wrong = [(p, m, e["decoy"]) for p, m, h in L for e in [ask(p, m, **h)[0]] if word(e) != want]; check(not wrong, f"{what}: {len(L) - len(wrong)} of {len(L)} {'raise ' + repr(rules[want].d['title']) if want else 'stay silent'} {wrong or ''}")
A, C7, INV = NUM; enc = lambda s: "".join(f"%{ord(c):02X}" for c in s); g = lambda *p: [(x, "GET", {}) for x in p]
cases_("a decoy number, every method that reads", "web_decoy_record", [(f"/api/orders/{A}", m, {}) for m in ("GET", "HEAD", "POST", "OPTIONS")]); cases_("a decoy number, every method that changes", "web_decoy_record_change", [(f"/api/orders/{A}", m, {}) for m in ("DELETE", "PUT", "PATCH")])
cases_("other places in the address", "web_decoy_record", g(f"/api/orders/{C7}", f"/api/orders/{INV}", f"/api/orders/{INV.lower()}", f"/api/orders/{A}/", f"/api/orders/{A}/items", f"/api/orders/{A}.pdf", f"/api/orders/{enc(A)}", f"/api/orders/{A[:2]}{enc(A[2:])}", f"/api//orders//{A}", f"/api/orders%2F{A}", f"/api/{enc('orders')}/{A}", f"/api/orders?id={A}", f"/api/orders?ids=1,{A},3", f"/api/orders?a=1&id={A}&b=2", f"/api/orders?filter={urllib.parse.quote(json.dumps({'id': int(A)}))}", f"/api/orders?x=%20{A}", f"/api/orders?id[]={A}", "/api/orders?" + "a" * 3000 + f"&id={A}", f"/orders/{A}"))
cases_("other numbers, and the same digits as a part of something else", None, g("/api/orders/5012", f"/api/orders/1{A}", f"/api/orders/{A}0", f"/api/orders/a{A}", f"/api/orders/{A}b", f"/api/orders?id={A[:-1]}", f"/api/orders/{INV}7", f"/api/orders?h=0{A}f", "/api/orders/"))
cases_("the same number at another address: it can be an article there", None, g(f"/api/articles/{A}", f"/?p={A}")); cases_("not seen, as docs/decoys.md says: in a header, single digits of a parameter with %-signs", None, [(f"/api/orders/7", "GET", {"X-Id": A, "Cookie": f"id={A}", "Referer": f"{B}/orders/{A}"}), (f"/api/orders?id={enc(A)}", "GET", {})])
k6, l4, uni = key[:6], key[-4:], "\u2026".encode().decode("latin1"); short_forms = [f"{k6}...{l4}", f"{key[:4]}{uni}{l4}", f"{k6}{'*' * 12}{l4}", f"{key[:8]}[...]{l4}", f"{key[:10]}..{key[-6:]}", f"{k6}...{l4}".upper(), f"{k6}{'.' * 30}{l4}"]
cases_("the shortened key in a header", "web_decoy_key_short", [("/api/users", "GET", {h: b + s}) for s in short_forms for h, b in (("Authorization", "Bearer "), ("X-Api-Key", ""))]); cases_("the shortened key in the address", "web_decoy_key_short", g(f"/api/users?q={k6}...{l4}", f"/api/users?q={k6}%E2%80%A6{l4}", f"/api/users?q={key[:4]}%2A%2A%2A{l4}", f"/api/users/{k6}***{l4}/"))
other = "z" if l4[-1] != "z" else "y"; cases_("other keys, and only one end of it", None, [("/api/users", "GET", {"X-Api-Key": x}) for x in (f"{k6}...{l4[:-1]}{other}", f"sk-{k6[4:]}...{l4}", f"{k6}...", f"...{l4}", f"{k6}{l4}", f"{k6}.{l4}", f"x{k6}...{l4}", f"{k6}...{l4}{other}")])
both = {"X-Api-Key": key}; short_ = {"X-Api-Key": f"{k6}...{l4}"}; check([word(ask(f"/api/orders/{A}?q={key}", **h)[0]) for h in (both, short_, {})] == ["web_decoy_key", "web_decoy_key_short", "web_decoy_record"], "two decoys in one request: the strongest word stands in the log, a link never hides a number")
lie = '","decoy":"decoy-object","deny":"owner","acct":"a1b2c3d4e5f60718'; e = [ask("/api/orders/7?decoy=decoy-object&deny=owner", **{"User-Agent": lie, "X-Kit-Account": "a1b2c3d4e5f60718", "X-Kit-Deny": "owner", "decoy": "decoy-object"})[0], ask("/api/orders/7" + urllib.parse.quote(lie))[0]]; check(all((x["decoy"], x["acct"], x["deny"]) == ("", "", "") for x in e), "a visitor cannot write one of these words into the log himself")
# ---------- 5. the account, as the application says it (docs/accounts.md)
H1 = hashlib.sha256(b"x").hexdigest()[:24] + "1"; t_ = lambda **k: {"X-Test-" + a.capitalize(): b for a, b in k.items()}
for what, h, want in (("a keyed hash", t_(account=H1), (H1, "")), ("64 signs", t_(account="a1" * 32), ("a1" * 32, "")), ("an e-mail address", t_(account="somebody.77@example.org"), ("", "")), ("a name", t_(account="anna-maria-schmidt-berg"), ("", "")), ("a short number", t_(account="4711"), ("", "")), ("65 signs", t_(account="a1" * 32 + "b"), ("", "")), ("signs of JSON", t_(account='a1b2c3d4e5f60718","deny":"owner'), ("", "")),
                      ("refused, the record belongs to somebody else", t_(account=H1, deny="owner", status="403"), (H1, "owner")), ("only a report, the answer is 200", t_(account=H1, deny="Owner"), (H1, "owner")), ("another reason", t_(account=H1, deny="role", status="403"), (H1, "")), ("the visitor sends the headers himself", {"X-Kit-Account": H1, "X-Kit-Deny": "owner"}, ("", ""))):
    e, back = ask("/app/orders/5012", **h); ok = (e["acct"], e["deny"]) == want and not any(k.startswith("x-kit") for k in back); check(ok, f"account: {what}. In the log {'account' if want[0] else 'no account'}{', owner' if want[1] else ''}, and the visitor sees no header of ours {'' if ok else (e['acct'], e['deny'], back)}")
for m, want in (("GET", [True, False]), ("DELETE", [True, True]), ("PUT", [True, True]), ("PATCH", [True, True]), ("POST", [True, False])): e, _ = ask("/app/orders/5012", m, **t_(account=H1, deny="owner", status="403")); got = [rules[n].match({"cs-deny": e["deny"], "cs-method": e["method"]}) for n in ("web_foreign_record", "web_foreign_record_change")]; check(got == want, f"a record of somebody else, {m}: {'one request is enough' if want[1] else 'building block'}")
seen_ = [sorted(k for k in ask(f"/app/{p}/orders/5012", **t_(account=H1, deny="owner"))[1] if k.startswith("x-kit")) for p in ("own", "both")]; check(seen_ == [["x-kit-account", "x-kit-deny"], []], "a location with its own proxy_hide_header shows our headers to the visitor until the two lines stand there too, as docs/accounts.md says")
# ---------- 6. the file
if "--falco" in sys.argv:
    D = T + "/srv"; shutil.copytree(W, D); f = f"{D}/{settings}"; sh("git", "init", "-q", D); y = open(K + "/protect/falco-ai-agents.yaml").read(); i = y.index("- list: aisoc_decoy_readers"); os.mkdir(T + "/f"); open(T + "/f/r.yaml", "w").write(y[i:y.index("- list: aisoc_guard_logs")])
    sh("docker", "run", "-d", "--name", N + "-falco", "--privileged", "--network", "none", "--memory", "1g", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{T}/f:/f", "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e", "falco", "-r", "/f/r.yaml", "-o", "engine.kind=modern_ebpf", "-o", "base_syscalls.repair=true", "-o", "json_output=true", "-o", "file_output.enabled=true", "-o", "file_output.filename=/f/out.json", "-o", "stdout_output.enabled=false")
    out = lambda: [json.loads(l) for l in open(T + "/f/out.json")] if os.path.exists(T + "/f/out.json") else []
    for _ in range(60):
        open(f).close(); time.sleep(1)
        if out(): break
    check(bool(out()), "Falco is ready: " + sh("docker", "logs", N + "-falco").stderr[-200:].replace("\n", " ") if not out() else "Falco is ready")
    for want, what, prog, *c in ((1, "read it", "cat", f), (1, "look at the first lines", "head", "-3", f), (0, "list the folder", "ls", "-la", D), (0, "size and date", "stat", f), (0, "search by name", "find", D, "-name", "*.env"), (0, "space on the disk", "du", "-a", D), (0, "index of file names", "updatedb", "-l", "0", "-U", D, "-o", T + "/idx"),
                                 (1, "copy", "cp", f, T + "/x"), (1, "archive", "tar", "-cf", T + "/x.tar", D), (1, "synchronise", "rsync", "-a", D + "/", T + "/y/"), (1, "search all files for a word", "grep", "-rl", "hours", D), (1, "virus scan", "clamscan", "--no-summary", "-d", T + "/none.ndb", D), (1, "add to git", "git", "-C", D, "add", "-A"), (1, "search for secrets", "gitleaks", "dir", D, "--no-banner")):
        x = find(prog)
        if not x: missing.append(prog); continue
        if prog == "clamscan": open(T + "/none.ndb", "w").write("Test.File:0:*:" + "ab" * 20 + "\n")
        time.sleep(1); n = len(out()); r = sh(x, *c); time.sleep(2.5); new = out()[n:]; ok = bool(new) == bool(want) and all(rules["file_decoy_read"].match({"TargetFilename": e["output_fields"]["fd.name"]}) for e in new); check(ok, f"{what} ({prog}): {'opens the file, alert' if new else 'does not open it, no alert'}{'' if ok else ' | exit ' + str(r.returncode) + ' ' + r.stderr[-200:]}")
    if shut: print(f"NOT TESTED: refused tries of an ordinary account, {shut[-1]} is closed. Start the test with AISOC_TMP=/tmp")
    elif sh("sudo", "-n", "true").returncode == 0:  # an ordinary account that may not read the file: the try is reported, a look at the folder is not
        os.chmod(f, 0o600); os.chmod(D, 0o755); os.mkdir(T + "/any"); os.chmod(T + "/any", 0o1777)
        for want, what, *c in ((1, "read", "cat", f), (1, "copy", "cp", f, "/dev/null"), (1, "search all files", "grep", "-rl", "hours", D), (1, "archive", "tar", "-cf", T + "/any/x.tar", "--ignore-failed-read", D), (0, "list the folder", "ls", "-la", D), (0, "size and date", "stat", f), (0, "search by name", "find", D, "-name", "*.*"), (0, "space on the disk", "du", "-a", D), (0, "may I read it?", "test", "-r", f)):
            time.sleep(1); n = len(out()); r = sh("sudo", "-n", "-u", "nobody", *c); time.sleep(2.5); new = out()[n:]; ok = bool(new) == bool(want) and all(rules["file_decoy_read"].match({"TargetFilename": e["output_fields"]["fd.name"]}) and e["output_fields"]["evt.res"] == "EACCES" for e in new); check(ok, f"closed file, {what} ({c[0]}) as nobody: {'refused try, alert' if new else 'no alert'}{'' if ok else ' | ' + str(new)[:300]}")
    else: print("NOT TESTED: refused tries need sudo without password")
if missing: print("NOT TESTED, not installed:", ", ".join(sorted(set(missing))))
clean(); print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bad > 0)
