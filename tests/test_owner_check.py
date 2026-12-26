#!/usr/bin/env python3
"""The owner check (protect/owner-check) against a small application with the fault: it checks the login, but never the owner of a record.
  python3 tests/test_owner_check.py            the decisions of the service, without a container
  python3 tests/test_owner_check.py --nginx    also with real nginx, real systemd and the real unit file, in a container without a network (Debian 13). 1 minute, 512 MB
  python3 tests/test_owner_check.py --waf      inside the web firewall of this kit (protect/waf), in two containers with a network of their own. 1 minute, 800 MB
  python3 tests/test_owner_check.py --shop     with nginx and the training shop OWASP Juice Shop 19.0.0 and two customers that we make. 1 minute, 1.5 GB
The application here is as forgiving as possible: it opens the same record under many spellings of the address, takes other methods from a header, and reads numbers like JavaScript."""
import base64, collections, hashlib, hmac, http.client, http.server, importlib.util, json, os, pathlib, posixpath, re, socket, statistics, subprocess, sys, tempfile, threading, time, unicodedata, urllib.parse
from concurrent.futures import ThreadPoolExecutor
ROOT = pathlib.Path(__file__).resolve().parent.parent; BOX = "owner-check-test"; IMG = "aisoc-watchdog-test:1"; bad = []; done = 0
spec = importlib.util.spec_from_file_location("owner_check", ROOT / "protect/owner-check/ai-owner-check.py"); oc = importlib.util.module_from_spec(spec); spec.loader.exec_module(oc)


def check(name, ok, more=""):
    global done; done += 1
    if not ok: bad.append(name)
    if not ok or "-v" in sys.argv: print("ok   " if ok else "WRONG", name, "" if ok else str(more)[:400], flush=True)


def finish():
    print(f"RESULT {'FAIL' if bad else 'PASS'} {done - len(bad)} of {done}", flush=True); sys.exit(bool(bad))


# ---------- the application with the fault
SECRET = b"only for this test"; b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def token(who, secret=SECRET, alg="HS256", **more):
    x = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode()) + "." + b64(json.dumps({"data": {"id": who, **more}}).encode())
    return x + "." + b64(hmac.new(secret, x.encode(), hashlib.sha256).digest())


def reader(t):
    try: h, p, s = t.split("."); good = hmac.compare_digest(s, b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())); return json.loads(base64.urlsafe_b64decode(p + "=="))["data"] if good else None
    except (ValueError, KeyError): return None


def owner_of(n): return n % 100 or 100       # record 1, 101, 201 ... belong to customer 1
class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"; seen = []; changed = []; gate = threading.Lock()

    def log_message(self, *a): pass

    def give(self, status, doc, kind="application/json", **head):
        b = doc if isinstance(doc, bytes) else json.dumps(doc).encode(); self.send_response(status); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(b)))
        for k, v in head.items(): self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(b)

    def go(self):
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n); m = self.command; raw = self.headers.get("X-Original-URL") or self.path; q = urllib.parse.parse_qs(raw.partition("?")[2])
        if m != "OPTIONS": m = (self.headers.get("X-HTTP-Method-Override") or (q.get("_method") or [m])[0]).upper()
        p = unicodedata.normalize("NFKC", urllib.parse.unquote(urllib.parse.unquote(raw.partition("?")[0].partition("#")[0]))).lower().replace("\\", "/"); p = re.sub(r";[^/]*", "", p); p = posixpath.normpath(re.sub("/+", "/", p)); part = p.strip("/").split("/")
        me = reader((self.headers.get("Authorization") or "").removeprefix("Bearer ")); sess = re.search(r"\bsid=s(\d+)\b", self.headers.get("Cookie") or "")
        ck = re.search(r"\btoken=([\w.-]+)", self.headers.get("Cookie") or ""); me = (reader(q["access_token"][0]) if "access_token" in q else me) or (reader(ck[1]) if ck else None) or ({"id": int(sess[1])} if sess else None)
        with App.gate: App.seen.append((self.command, self.path, dict(self.headers)))
        if p == "/seen": return self.give(200, [len(App.seen), App.changed])
        if p in (".", "/", "/search", "/käse", "/100%-wool") or p.startswith(("/pictures/", "/upload/")): return self.give(200, b"<h1>shop</h1>", "text/html")
        if p == "/login": return self.give(200, {"token": token(int(q["who"][0]))})
        if p == "/whoami": return self.give(200, {"user": {"mail": f"c{me['id']}@example.org", "id": me["id"]} if me else {}})
        if m == "OPTIONS": return self.give(204, b"", Access_Control_Allow_Origin="*")
        if part[:3] == ["api", "v1", "orders"]: part.pop(1)
        if part[0] not in ("rest", "api", "old", "app"): return self.give(404, {"error": "no such page"})
        if not me: return self.give(302, b"", Location="/login") if part[0] == "old" else self.give(401, {"error": "no login"})
        if part[:2] == ["api", "orders"] and len(part) == 2: who = 0 if q.get("all") or me["id"] == 66 else me["id"]; return self.give(201, {"new": 1}) if m == "POST" else self.give(200, {"data": [] if me["id"] == 67 else [{"id": i, "UserId": who or i} for i in (1, 2, 3)]})
        x = part[2].strip().removesuffix(".json") if len(part) > 2 else ""
        if part[1] == "odd": return self.odd(x, me)
        try: n = int(float(x))                 # like Number() in JavaScript: 01, 1.0, 1e0 and +1 are 1
        except (ValueError, OverflowError): return self.give(404, {"error": "no such record"})
        if n > 5000: return self.give(404, {"error": "no such record"})
        if m in ("PUT", "PATCH", "DELETE", "POST"):
            with App.gate: App.changed.append((m, part[1], n, me["id"]))
            return self.give(200, {"changed": n})
        if part[1] == "items": return self.give(200, {"data": {"id": n, "BasketId": n, "text": f"secret-of-{owner_of(n)}."}})
        self.give(200, {"data": {"id": n, "UserId": owner_of(n), "text": f"secret-of-{owner_of(n)}.", "order": {"customer": {"id": str(owner_of(n))}}, "members": [{"id": owner_of(n)}, {"id": 77}]}})

    def odd(self, x, me):
        if x == "slow": time.sleep(4)
        if x.startswith("late"): time.sleep(0.15); return self.give(200, {"data": {"UserId": me["id"]}})
        if x == "drip": self.send_response(200); self.send_header("Content-Length", "50"); self.end_headers(); [(self.wfile.write(b" "), time.sleep(0.3)) for _ in range(40)]; return
        if x == "500": return self.give(500, {"error": "fault"})
        if x == "cut": self.send_response(200); self.send_header("Content-Length", "500"); self.end_headers(); self.wfile.write(b'{"data": {"UserId": 2}}'); self.close_connection = True; return
        body = {"big": json.dumps({"data": {"UserId": me["id"], "x": "y" * 1500000}}).encode(), "html": b"<h1>your basket</h1>", "deep": b"[" * 200000, "nofield": {"data": {"id": 1}}, "null": {"data": {"UserId": None}}, "nodata": {"data": None}, "true": {"data": {"UserId": True}}, "list": {"data": [{"UserId": me["id"]}]}, "object": {"data": {"UserId": {"id": me["id"]}}},
                "text": {"data": {"UserId": str(me["id"])}}, "float": {"data": {"UserId": float(me["id"])}}, "slow": {"data": {"UserId": me["id"]}}, "empty": b""}.get(x)
        return self.give(200, body) if body is not None else self.give(404, {"error": "no such record"})
    do_GET = do_HEAD = do_PUT = do_POST = do_PATCH = do_DELETE = do_OPTIONS = go


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True; request_queue_size = 512

    def handle_error(self, *a): pass       # the check hangs up on slow and big answers, that is wanted


if "--app" in sys.argv: Server(("127.0.0.1", 3000), App).serve_forever()
PATHS = """timeout 1
path /rest/basket/{id}   data.UserId                              bearer:data.id   staff=data.role:admin,support
path /api/items/{id}     data.BasketId>/rest/basket/{}>data.UserId  bearer:data.id
path /api/orders         data[].UserId                            bearer:data.id
path /api/orders/{id}    data.order.customer.id                   bearer:data.id
open /api/orders/{id}/prices
path /api/v1/orders/{id}  data.order.customer.id                 bearer:data.id
path /api/teams/{id}     data.members[any].id                     bearer:data.id
path /api/odd/{id}       data.UserId                              bearer:data.id
path /old/basket/{id}    data.UserId                              ask:/whoami:user.id
path /app/basket/{id}    data.UserId                              cookie:token:data.id
"""
# Record 1 of customer 1. Every line is an address that some web server or application reads as /rest/basket/1
SPELLINGS = ["/rest/basket/1", "/rest/basket/1/", "/rest/basket/1//", "/rest/basket//1", "//rest/basket/1", "/rest//basket/1", "/./rest/basket/1", "/rest/./basket/1", "/x/../rest/basket/1", "/rest/basket/2/../1", "/rest/basket/2/..//1", "/%72est/basket/1", "/rest/%62asket/1", "/rest/bas%6Bet/1", "/rest/basket/%31",
             "/%2572est/basket/1", "/rest/basket/%2531", "/rest%2Fbasket%2F1", "/rest/basket%2f1", "/rest%252Fbasket/1", "/x/%2e%2e/rest/basket/1", "/x/%2e%2e%2frest/basket/1", "/rest/basket/2%2f..%2f1", "/rest/basket/2/%2e%2e/1", "/rest/basket/2/%252e%252e/1", "/rest;x/basket/1", "/rest/basket;a=b/1", "/rest/basket/1;x", "/rest/basket/1;jsessionid=5", "/rest/basket/1%3bx",
             "/REST/basket/1", "/Rest/Basket/1", "/rest/BASKET/1/", "/rest\\basket\\1", "/rest%5cbasket%5c1", "/rest/basket/1?x=1", "/rest/basket/1?", "/rest/basket/1?/rest/basket/2", "/rest/basket/1?_method=GET", "/rest/basket/01", "/rest/basket/0001", "/rest/basket/1.0", "/rest/basket/1.", "/rest/basket/1e0", "/rest/basket/+1", "/rest/basket/%2B1", "/rest/basket/%201", "/rest/basket/1%20", "/rest/basket/10e-1", "/rest/basket/1.json",
             "/rest/basket/%EF%BC%91", "/re%C5%BFt/basket/1", "/rest/ba%C5%BFket/1", "/rest/bas%E2%84%AAet/1", "/rest/basket/1#x", "/rest/basket/1%23", "/x#/../rest/basket/1", "/rest/basket/1/x/..", "/rest/basket/1%0a", "/rest/basket/%091"]


# ---------- 1. the decisions
if not {"--shop", "--waf", "--inside", "--inside-shop", "--inside-waf"} & set(sys.argv):
    app = Server(("127.0.0.1", 0), App); threading.Thread(target=app.serve_forever, daemon=True).start(); base = f"app http://127.0.0.1:{app.server_port}\n"; made = lambda text=PATHS: oc.Service(oc.Settings(base + text), b"k" * 32); sv = made()
    T = {n: "Bearer " + token(n) for n in (1, 2, 3, 66, 67, 77, 101)}; forged = "Bearer " + token(1, b"another secret"); ask = lambda who, m, u, s=None, **h: (s or sv).decide(m, u, {"Host": "shop.lab", **({"Authorization": T.get(who, who)} if who else {}), **{k.replace("_", "-"): v for k, v in h.items()}})[0]
    for who, m, u, want in ((1, "GET", "/rest/basket/1", "own"), (1, "GET", "/rest/basket/101", "own"), (1, "GET", "/rest/basket/2", "owner"), (2, "GET", "/rest/basket/1", "owner"), (101, "GET", "/rest/basket/1", "owner"), (1, "DELETE", "/rest/basket/1", "own"), (1, "HEAD", "/rest/basket/1", "own"),
                            (2, "HEAD", "/rest/basket/1", "owner"), (2, "PUT", "/rest/basket/1", "owner"), (2, "PATCH", "/rest/basket/1", "owner"), (2, "DELETE", "/rest/basket/1", "owner"), (2, "POST", "/rest/basket/1", "owner"), (2, "PROPFIND", "/rest/basket/1", "owner"), (None, "OPTIONS", "/rest/basket/1", "open"), (2, "OPTIONS", "/rest/basket/1", "owner"),
                            (2, "POST", "/rest/basket/1/checkout", "owner"), (1, "POST", "/rest/basket/1/checkout", "own"), (2, "PUT", "/rest/basket/1/coupon/ABC?x=1", "owner"), (1, "GET", "/rest/basket", "not-named"), (1, "GET", "/", "not-named"), (1, "GET", "/search?q=/rest/basket/2", "not-named"),
                            (None, "GET", "/rest/basket/1", "not-logged-in"), (forged, "GET", "/rest/basket/1", "application-401"), ("Bearer " + token(1, alg="none"), "GET", "/rest/basket/1", "token"), ("Bearer " + token(1, alg="NoNe"), "GET", "/rest/basket/1", "token"), (T[1].rsplit(".", 1)[0] + ".", "GET", "/rest/basket/1", "token"),
                            ("Bearer x", "GET", "/rest/basket/1", "token"), ("Bearer a.b.c", "GET", "/rest/basket/1", "token"), ("Basic YTpi", "GET", "/rest/basket/1", "token"), (T[1] + ", " + T[2], "GET", "/rest/basket/1", "token"), ("Bearer " + token(9, role="admin"), "GET", "/rest/basket/1", "staff"), ("Bearer " + token(9, role="customer"), "GET", "/rest/basket/1", "owner"),
                            ("Bearer " + token(9, b"another secret", role="admin"), "GET", "/rest/basket/1", "application-401"), ("Bearer " + token(True), "GET", "/rest/basket/1", "no-account"), ("Bearer " + token(None), "GET", "/rest/basket/1", "no-account"), ("Bearer " + token(""), "GET", "/rest/basket/1", "no-account"),
                            (1, "GET", "/api/items/1", "own"), (2, "GET", "/api/items/1", "owner"), (2, "DELETE", "/api/items/1", "owner"), (2, "DELETE", "/api/items/2", "own"), (1, "GET", "/api/orders", "own"), (66, "GET", "/api/orders", "owner"), (67, "GET", "/api/orders", "own"), (1, "GET", "/api/orders?all=1", "owner"), (67, "DELETE", "/api/orders", "no-owner-field"),
                            (1, "POST", "/api/orders", "new"), (1, "GET", "/api/orders/1", "own"), (2, "GET", "/api/orders/1", "owner"), (2, "GET", "/api/orders/1/prices", "open"), (2, "GET", "/api/orders/1/bill", "owner"), (77, "GET", "/api/teams/1", "own"), (1, "GET", "/api/teams/1", "own"), (2, "GET", "/api/teams/1", "owner"),
                            (1, "GET", "/rest/basket/9999", "application-404"), (1, "DELETE", "/rest/basket/9999", "application-404"), (1, "GET", "/api/odd/500", "application-500"), (1, "GET", "/api/odd/html", "no-json"), (1, "GET", "/api/odd/empty", "no-json"), (1, "GET", "/api/odd/deep", "no-json"), (1, "GET", "/api/odd/nofield", "no-owner-field"), (1, "GET", "/api/odd/null", "no-owner-field"),
                            (1, "GET", "/api/odd/nodata", "no-owner-field"), (1, "GET", "/api/odd/true", "no-owner-field"), (1, "GET", "/api/odd/list", "no-owner-field"), (1, "GET", "/api/odd/object", "no-owner-field"), (1, "GET", "/api/odd/text", "own"), (1, "GET", "/api/odd/float", "own"), (1, "GET", "/api/odd/big", "too-big"), (1, "GET", "/api/odd/cut", "application-down"), (1, "GET", "/api/odd/slow", "timeout"), (1, "GET", "/api/odd/drip", "timeout"),
                            (1, "GET", "/api/odd/text", "own")):
        t = time.monotonic(); got = ask(who, m, u); used = time.monotonic() - t; check(f"{m} {u} as {who if isinstance(who, int) else 'other'} must be {want}", got == want and used < 1.6, (got, used))
    old = lambda who, u, m="GET", **h: ask(None, m, u, Cookie=f"a=b; sid=s{who}", **h)
    for got, want in ((old(1, "/old/basket/1"), "own"), (old(2, "/old/basket/1"), "owner"), (old(2, "/old/basket/1", "DELETE"), "owner"), (ask(None, "GET", "/old/basket/1"), "application-302"), (ask(None, "GET", "/old/basket/1", Cookie="sid=x"), "application-302"),
                      (ask(None, "GET", "/app/basket/1", Cookie="x=1; token=" + token(1)), "own"), (ask(None, "GET", "/app/basket/1", Cookie="token=" + token(2)), "owner"), (ask(None, "GET", "/app/basket/1", Cookie=f"token={token(1)}; token={token(2)}"), "two-logins"), (ask(1, "GET", "/app/basket/1"), "not-logged-in")): check(f"session or cookie: {want}", got == want, got)
    # Two logins in one request: the application reads one, the check the other. The false token must never decide, because only this one goes to the application for the check
    check("false token in the header, valid cookie", ask(forged, "GET", "/rest/basket/1", Cookie="token=" + token(2) + "; sid=s2") == "application-401")
    check("false token in the cookie, valid header", ask(2, "GET", "/app/basket/1", Cookie="token=" + token(1, b"another secret")) == "application-401")
    check("false token in the header, valid one in a parameter", ask(forged, "GET", "/rest/basket/1?access_token=" + token(2)) == "application-401")
    n = len(App.changed); App.seen.clear(); r = [sv.decide("GET", "/rest/basket/2", {"Host": "x", "Authorization": T[2]}, override="1")[0], ask(2, "POST", "/rest/basket/2?_method=DELETE&a=1"), sv.decide("OPTIONS", "/rest/basket/1", {"Host": "x", "Authorization": T[2]}, override="1")[0]]
    check("the check itself never changes a record", r == ["own", "own", "owner"] and len(App.changed) == n and all(m == "GET" and "_method" not in u and not any("Override" in k for k in h) for m, u, h in App.seen), (r, App.seen[-3:]))
    check("X-Original-URL with a named path is refused", sv.decide("GET", "/x", {"Authorization": T[2]}, other="/rest/basket/1 ")[0] == "spelling" and sv.decide("GET", "/x", {"Authorization": T[2]}, other="/y ")[0] == "not-named")
    for m in ("GET", "DELETE"):
        got = {u: ask(2, m, u) for u in SPELLINGS}; check(f"{m}: no spelling is let through", not {u: r for u, r in got.items() if r in oc.YES}, {u: r for u, r in got.items() if r in oc.YES})
    check("ordinary addresses are not touched", all(ask(1, "GET", u) == "not-named" for u in ("/k%C3%A4se", "/100%25-wool", "/a//b", "/a/./b", "/s%C4%B1n%C4%B1f/1", "/rest/baskets", "/basket/rest/1", "/%E1%83%A1/1", "/a;b=c/1", "/rest", "/restbasket", "//rest/basket", "/rest;x/basket/")))
    own = [u for u in SPELLINGS if ask(1, "GET", u) == "own"]; check("the owner opens his record also as 01, with a slash at the end and with a parameter", {"/rest/basket/1", "/rest/basket/1/", "/rest/basket/01", "/rest/basket/1?x=1", "/REST/basket/1"} <= set(own), own)
    odd = [u for u in SPELLINGS if re.search(r"//|/\.|;|%[2-7][0-9a-fA-F]|\\\\|#", u) and not re.search("%2[0B]", u)]; check("strange spellings are named, also for the owner", len(odd) > 30 and {ask(1, "GET", u) for u in odd} == {"spelling"}, {u: ask(1, "GET", u) for u in odd if ask(1, "GET", u) != "spelling"})
    check("a script name in front of the path", [ask(2, "GET", u) for u in ("/index.php/rest/basket/1", "/x/app.php/api/orders/1/bill", "/index.php/search", "/index.php")] == ["spelling", "spelling", "not-named", "not-named"])
    # memory
    App.seen.clear(); s2 = made(); [ask(2, "GET", "/rest/basket/2", s2) for _ in range(5)]; a = len(App.seen); [ask(2, "DELETE", "/rest/basket/2", s2) for _ in range(3)]; b = len(App.seen); r = [ask(w, "GET", "/rest/basket/2", s2) for w in (1, 3, forged, 2)]; check("reading is remembered for the same login only, changes never", a == 1 and b == 4 and r == ["owner", "owner", "application-401", "own"], (a, b, r))
    s2.store.seconds = 0.05; ask(3, "GET", "/rest/basket/3", s2); time.sleep(0.1); App.seen.clear(); ask(3, "GET", "/rest/basket/3", s2); check("the memory ends", len(App.seen) == 1)
    check("the memory holds no token", token(2) not in repr(s2.store.d) and token(2).split(".")[2] not in repr(s2.store.d))
    toks = {i: "Bearer " + token(i) for i in range(1, 41)}
    def one(k): w, r = k % 40 + 1, (k * 7) % 40 + 1; return (sv.decide("GET", f"/rest/basket/{r}", {"Host": "x", "Authorization": toks[w]})[0] == "own") == (w == r)
    with ThreadPoolExecutor(32) as ex: r = list(ex.map(one, range(4000)))
    check("4,000 questions of 40 customers in 32 threads: no answer is mixed up", all(r), r.count(False))
    # one login must not take all places
    s3 = made(PATHS + "threads 8\n")
    with ThreadPoolExecutor(8) as ex: jobs = [ex.submit(ask, 1, "GET", f"/api/odd/slow?{i}", s3) for i in range(6)]; time.sleep(0.3); t = time.monotonic(); r = ask(2, "GET", "/rest/basket/2", s3); used = time.monotonic() - t
    check("one login with slow questions gets a quarter of the places, others go on", sorted(j.result() for j in jobs) == ["busy"] * 4 + ["timeout"] * 2 and r == "own" and used < 0.5 and not s3.busy, ([j.result() for j in jobs], r, used))
    def flood(n):  # 2 work, 2 wait and get a place at the very last moment, 2 are refused at once
        sv = made(PATHS + "threads 8\n"); sv.s.timeout = 0.6 + n / 50
        with ThreadPoolExecutor(6) as ex: return sorted(j.result() for j in [ex.submit(ask, 1, "GET", f"/api/odd/slow?{i}", sv) for i in range(6)])
    with ThreadPoolExecutor(10) as ex: got = list(ex.map(flood, range(10)))
    check("a question that had to wait never counts as a broken application, 10 floods", all(g == ["busy"] * 4 + ["timeout"] * 2 for g in got), got)
    # faults that a review found in an earlier state
    t = time.monotonic(); r = [ask(w, "GET", u) for w in (None, 2) for u in ("/" + "api" * 880 + "v1" * 2600 + "%2525252541", "/api" + "v1" * 3500 + "order", "/" + "rest" * 900 + "baske" * 800)]; used = time.monotonic() - t; check("a very long address does not keep the service busy", used < 0.5, (used, r))
    check("X-Original-URL in other spellings is refused", [sv.decide("GET", "/x", {"Authorization": T[2]}, other=u + " ")[0] for u in ("/%72est/basket/1", "/%2572est/basket/1", "/rest/bask%65t/1")] == ["spelling"] * 3)
    check("another method in the address: the list is checked", [ask(2, "POST", "/api/orders?" + x + "=GET&all=1") for x in ("_method", "%5Fmethod", "_METHOD")] == ["owner"] * 3)
    check("staff, if the token holds a list of roles", [ask("Bearer " + token(9, role=x), "GET", "/rest/basket/1") for x in (["user", "admin"], ["user"], [], {"admin": 1})] == ["staff"] + ["owner"] * 3)
    s5 = made(PATHS + "threads 200\n")
    with ThreadPoolExecutor(60) as ex: r = list(ex.map(lambda i: ask(2, "GET", f"/api/odd/late{i}", s5), range(60)))
    check("one customer opens 60 own records at once: all are given", r == ["own"] * 60 and not s5.busy and not s5.running, collections.Counter(r)); check("busy never counts as a broken application", "busy" not in oc.BROKEN)
    # settings
    app_ = lambda extra: oc.Service(oc.Settings(extra + PATHS)); check("application down", ask(1, "GET", "/rest/basket/1", app_("app http://127.0.0.1:9\n")) == "application-down")
    s4 = oc.Service(oc.Settings(base + "cut /shop\njwt_alg RS256\npath /shop/rest/basket/{id} data.UserId bearer:data.id")); check("only the kinds of signature that you name", ask(1, "GET", "/shop/rest/basket/1", s4) == "token"); s4.s.alg = []; check("the first part of the path is cut off", ask(1, "GET", "/shop/rest/basket/1", s4) == "own" and ask(2, "GET", "/shop/rest/basket/1/x", s4) == "owner")
    for text in ("path /a/{id} data.x bearer:id", "app http://h/x\npath /a/{id} x bearer:id", base, base + "path /a/{id} x", base + "path /a/{id} x token:id", base + "path /a?b={id} x bearer:id", base + "path a/{id} x bearer:id", base + "path /a/{id} x..y bearer:id", base + "path /a/{id} x>/b/{} bearer:id", base + "path /a/{id} x[]>/b/{}>y bearer:id", base + "path /a/{id} x cookie:token",
                 base + "path /a/{id} x ask:me:id", base + "path /a/{id} x bearer:id admin", base + "path /a/{id} x bearer:id staff=admin", base + "path /a/{id} x bearer:id\npath /A/{id} x bearer:id", base + "path /a/{id} x bearer:id\ntimeout 0", base + "path /a/{id} x bearer:id\nthreads many", base + "path /a/{id} x bearer:id\nfoo 1", base + 'path /a"b/{id} x bearer:id', base + "path /../{id} x bearer:id", base + "open /a/{id}", base + "path /a/{id} x bearer:id\ncut"):
        try: oc.Settings(text); check(f"wrong settings are named: {text[-50:]!r}", False)
        except ValueError as e: check("wrong settings are named", len(str(e)) > 10)
    check("names with dots stand in quotes", oc.steps('"https://example.com/id".x[].y') == [("https://example.com/id", ""), ("x", "[]"), ("y", "")])
    ex = oc.Settings((ROOT / "protect/owner-check/owner-check.conf").read_text()); check("the example settings are valid", [l.text for l in ex.lines] == ["/rest/basket/{id}", "/api/BasketItems/{id}"], [l.text for l in ex.lines])
    with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
        f.write(base + PATHS); f.flush(); r = [subprocess.run([sys.executable, "-B", ROOT / "protect/owner-check/ai-owner-check.py", do, "--settings", f.name], input=f"GET /rest/basket/{n}\nAuthorization: {T[2]}\n", capture_output=True, text=True, timeout=20).stdout for do, n in (("try", 1), ("try", 2), ("check", 0), ("nginx", 0))]
    check("try, check and nginx on the command line", r[0].startswith("403  owner") and r[1].startswith("204  own") and "/rest/basket/{id}  and everything below it" in r[2] and "$ai_owner_ask" in r[3], r)
    import ast; ast.parse((ROOT / "protect/owner-check/ai-owner-check.py").read_text(), feature_version=(3, 10))
    conf = (ROOT / "protect/owner-check/nginx-owner-check.conf").read_text(); check("starts in watch mode, an error means refuse", re.search(r"map \$server_name \$ai_owner_mode \{\n  default watch;\n  # www.example.org  block;\n\}", conf) and re.search(r"\$ai_owner_error \{\n  default refuse;\n\}", conf))
    app.shutdown()
    if "--nginx" not in sys.argv: print("The real nginx did NOT run (--nginx)"); finish()


# ---------- 2. real nginx and systemd. This part runs inside the container
def raw(site, m, u, who=None, body=None, port=80, **h):
    """One request exactly as written, no program cleans the address -> (status, text)."""
    head = {"Host": site, "Connection": "close", **({"Authorization": "Bearer " + who} if who else {}), **({"Content-Length": str(len(body))} if body is not None else {}), **{k.replace("_", "-"): v for k, v in h.items()}}
    s = socket.create_connection(("127.0.0.1", port), 20); s.sendall((f"{m} {u} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in head.items()) + "\r\n" + (body or "")).encode("latin-1")); b = b""
    while x := s.recv(65536): b += x
    s.close(); return int(b[9:12] or 0), b.decode("utf-8", "replace")
def run(cmd): return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60).stdout.strip()
def install(settings, sites, more=""):
    """As docs/owner-check.md says."""
    run("useradd --system --no-create-home --shell /usr/sbin/nologin ai-owner-check; mkdir -p /usr/local/lib/ai-owner-check /etc/ai-owner-check; cp /kit/protect/owner-check/ai-owner-check.py /usr/local/lib/ai-owner-check/; cp /kit/protect/owner-check/ai-owner-check.service /etc/systemd/system/; cp /kit/protect/owner-check/nginx-owner-check*.conf /kit/protect/nginx-ai-agents.conf /etc/nginx/")
    pathlib.Path("/etc/ai-owner-check/owner-check.conf").write_text(settings); run("python3 -I -B /usr/local/lib/ai-owner-check/ai-owner-check.py nginx > /etc/nginx/ai-owner-paths.conf")
    f = pathlib.Path("/etc/nginx/nginx-owner-check.conf"); t = f.read_text(); t = t.replace("  # www.example.org  block;", "  on.lab block;\n  all.lab block;\n  allow.lab block;").replace("  default refuse;", "  default refuse;\n  allow.lab allow;"); f.write_text(t)
    server = lambda n, inc: f"server {{ listen 80; server_name {n}; access_log /var/log/nginx/ai.json.log ai_json; {inc} location / {{ proxy_pass http://127.0.0.1:3000; proxy_http_version 1.1; proxy_set_header Connection ''; proxy_set_header Host $host; {more} }} location /upload/ {{ client_max_body_size 50m; proxy_pass http://127.0.0.1:3000; }} }}\n"
    for n, group in (("closed-paths", "ai_closed_on"), ("write-list", "ai_write_on")):
        t = pathlib.Path(f"/kit/protect/nginx-{n}.conf").read_text(); t = re.sub(r"(map \$server_name \$" + group + r" \{\n  default 0;\n)", r"\1  all.lab  1;\n", t).replace('map "$request_method $uri" $ai_write_known {\n  default "";\n', 'map "$request_method $uri" $ai_write_known {\n  default "";\n  "~*^(?:PUT|DELETE) /rest/basket/[0-9]+$" customer;\n'); pathlib.Path(f"/etc/nginx/nginx-{n}.conf").write_text(t)
    pathlib.Path("/etc/nginx/nginx.conf").write_text("user www-data; worker_processes 2; pid /run/nginx.pid; error_log /var/log/nginx/error.log; events { worker_connections 1000; }\nhttp { include /etc/nginx/nginx-ai-agents.conf; include /etc/nginx/nginx-owner-check.conf; include /etc/nginx/nginx-closed-paths.conf; include /etc/nginx/nginx-write-list.conf; access_log off; keepalive_requests 100000;\n"
                                                     + server("plain.lab", "") + "".join(server(n, "include /etc/nginx/nginx-owner-check-server.conf;") for n in sites) + server("all.lab", "if ($ai_closed_block) { return 403; } if ($ai_write_block) { return 403; } include /etc/nginx/nginx-owner-check-server.conf; error_page 403 /no.html; location = /no.html { internal; auth_request off; return 403 'our own page'; }") + "}\n")
    r = subprocess.run(["nginx", "-t"], capture_output=True, text=True); check("nginx takes the files", r.returncode == 0 and "warn" not in r.stderr, r.stderr[-400:]); run("systemctl daemon-reload; systemctl restart ai-owner-check nginx"); time.sleep(1)
    check("the unit runs", run("systemctl is-active ai-owner-check") == "active", run("journalctl -u ai-owner-check --no-pager | tail -5"))
def log(): return [json.loads(x) for x in open("/var/log/nginx/ai.json.log")]
def times(site, urls, who, n=1):
    c = http.client.HTTPConnection("127.0.0.1", 80, timeout=20); out = []
    for u in urls * n:
        t = time.perf_counter(); c.request("GET", u, headers={"Host": site, "Authorization": "Bearer " + who}); r = c.getresponse(); r.read(); out.append((time.perf_counter() - t) * 1000); assert r.status == 200, (site, u, r.status)
    q = statistics.quantiles(out, n=20); return f"median {statistics.median(out):.2f} ms, 95% below {q[18]:.2f} ms"


if "--inside" in sys.argv:
    run("systemd-run -q --unit=app python3 -B /kit/tests/test_owner_check.py --app"); install("app http://127.0.0.1:3000\n" + PATHS, ("on.lab", "watch.lab", "allow.lab")); T1, T2 = token(1), token(2)
    user = run("systemctl show -p MainPID --value ai-owner-check | xargs -I@ stat -c '%U %G' /proc/@"); check("its own user, not root", user == "ai-owner-check www-data", user)
    check("only the group of nginx may ask", run("stat -c '%a %G' /run/ai-owner-check/owner.sock") == "660 www-data" and "refused" in run("su -s /bin/sh nobody -c 'python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect(\\\"/run/ai-owner-check/owner.sock\\\")\"' 2>&1 || echo refused"), run("stat -c '%a %G' /run/ai-owner-check/owner.sock"))
    # honest customers
    for m, u, who, want, more in (("GET", "/", None, 200, {}), ("GET", "/search?q=/rest/basket/1", None, 200, {}), ("GET", "/k%C3%A4se", None, 200, {}), ("GET", "/100%25-wool", None, 200, {}), ("GET", "/pictures//a.png", None, 200, {}), ("GET", "/login?who=2", None, 200, {}), ("GET", "/rest/basket/2", T2, 200, {}), ("GET", "/rest/basket/102?x=1", T2, 200, {}), ("HEAD", "/rest/basket/2", T2, 200, {}),
                                  ("PUT", "/rest/basket/2", T2, 200, {"body": "{}"}), ("POST", "/rest/basket/2/checkout", T2, 200, {"body": "{}" * 5000}), ("DELETE", "/rest/basket/2", T2, 200, {}), ("GET", "/api/items/2", T2, 200, {}), ("DELETE", "/api/items/2", T2, 200, {}), ("GET", "/api/orders", T2, 200, {}), ("POST", "/api/orders", T2, 201, {"body": "{}"}), ("GET", "/api/orders/2", T2, 200, {}), ("OPTIONS", "/rest/basket/2", None, 204, {}),
                                  ("GET", "/old/basket/2", None, 200, {"Cookie": "sid=s2"}), ("GET", "/rest/basket/2", T2, 200, {"If_None_Match": "x", "Range": "bytes=0-5", "Accept_Encoding": "gzip"}), ("GET", "/rest/basket/1", None, 401, {}), ("GET", "/rest/basket/1", token(1, b"another secret"), 401, {})):
        got = raw("on.lab", m, u, who, **more); check(f"honest: {m} {u} must be {want}", got[0] == want, got)
    # the attacker is customer 2, the record belongs to customer 1. First without the check, then with it
    opened = {m: [u for u in SPELLINGS if "secret-of-1." in raw("plain.lab", m, u, T2)[1]] for m in ("GET",)}["GET"]; got = {u: raw("on.lab", "GET", u, T2) for u in SPELLINGS}; leak = [u for u, (s, t) in got.items() if "secret-of-1." in t]
    print(f"     {len(SPELLINGS)} spellings of one address: {len(opened)} open the record of the other customer without the check, {len(leak)} with it", flush=True); check("reading: no spelling opens the record of another customer", len(opened) >= 35 and not leak and all(s in (400, 401, 403, 404) for s, _ in got.values()), (len(opened), leak, {u: s for u, (s, _) in got.items() if s not in (400, 401, 403, 404)}))
    changes = lambda: json.loads(raw("plain.lab", "GET", "/seen")[1].split("\r\n\r\n")[1])[1]; n = len(changes()); r = [raw("on.lab", m, u, T2, "{}")[0] for m in ("PUT", "PATCH", "DELETE", "POST") for u in SPELLINGS] + [raw("on.lab", m, u, T2, "{}", **{h: "DELETE"})[0] for h in ("X-HTTP-Method-Override", "X-Method-Override") for m in ("GET", "POST", "OPTIONS") for u in ("/rest/basket/1", "/rest/basket/1?_method=DELETE")]
    got = [x for x in changes()[n:] if x[2] == 1]; check(f"changing and deleting: {len(r)} requests, no record of the other customer is changed", not got, got); n = len(changes()); raw("plain.lab", "DELETE", "/rest/basket/1", T2); check("without the check the same DELETE works", changes()[n:] == [["DELETE", "basket", 1, 2]])
    for what, m, u, who, h in (("X-Original-URL", "GET", "/x", T2, {"X_Original_URL": "/rest/basket/1"}), ("the whole address in the first line", "GET", "http://on.lab/rest/basket/1", T2, {}), ("false token, valid cookie", "GET", "/rest/basket/1", token(1, b"another secret"), {"Cookie": f"token={T2}; sid=s2"}), ("session", "GET", "/old/basket/1", None, {"Cookie": "sid=s2"}), ("own headers of the check", "GET", "/rest/basket/1", T2, {"X_Kit_Uri": "/", "X_Kit_Mode": "watch", "X_Kit_Method": "OPTIONS"}),
                               ("the address of the check", "GET", "/ai-owner-check-inside", T2, {}), ("chain", "GET", "/api/items/1", T2, {}), ("list with records of others", "GET", "/api/orders?all=1", T2, {}), ("loop mark", "GET", "/rest/basket/1", T2, {"X_Kit_Owner_Check": "1"})):
        s, t = raw("on.lab", m, u, who, **h); check(f"{what}: refused", s in (401, 403, 404) and "secret-of-1." not in t and '"UserId": 1' not in t, (s, t[:200]))
    s, t = raw("on.lab", "GET", "/rest/basket/1", T2); check("the visitor sees no header of ours", s == 403 and "x-kit" not in t.lower(), t[:300]); w = log()[-1]; check("the log says who and why", (w["status"], w["deny"], len(w["acct"])) == (403, "owner", 24) and re.fullmatch("[0-9a-f]{24}", w["acct"]), w)
    raw("on.lab", "GET", "/rest/basket/2", T2); o = log()[-1]; raw("on.lab", "GET", "/rest/basket/1", T1); o2 = log()[-1]; check("an allowed request: account, no deny. Same customer, same hash", (o["status"], o["deny"], o["acct"]) == (200, "", w["acct"]) and o2["acct"] not in ("", w["acct"]), (o, o2))
    raw("on.lab", "DELETE", "/rest/basket/1", T2); lines = [w, log()[-1]]
    s, t = raw("watch.lab", "GET", "/rest/basket/1", T2); w = log()[-1]; check("watch mode refuses nothing and names it in the log", s == 200 and "secret-of-1." in t and (w["status"], w["deny"]) == (200, "owner"), (s, w)); lines.append(w); check("watch mode: strange spelling goes through too", raw("watch.lab", "GET", "/rest//basket/1", T2)[0] == 200)
    raw("on.lab", "GET", "/", T2); lines.append(log()[-1]); raw("on.lab", "GET", "/rest/basket/9999", T2); lines.append(log()[-1])
    r = [(raw("all.lab", m, u, T2, "" if m != "GET" else None)[0], log()[-1]["deny"]) for m, u in (("GET", "/"), ("GET", "/rest/basket/2"), ("DELETE", "/rest/basket/2"), ("GET", "/rest/basket/1"), ("DELETE", "/rest/basket/1"), ("GET", "/.git/config"), ("DELETE", "/api/items/2"))]; check("together with the closed folders, the write list and an own error page", r == [(200, ""), (200, ""), (200, ""), (403, "owner"), (403, "owner"), (403, ""), (403, "")] and "our own page" in raw("all.lab", "GET", "/rest/basket/1", T2)[1], r)
    # faults that a review found in an earlier state
    u = "/api/v1/orders/1/x/" + "v1" * 3500; a, b = (raw(s, "GET", u, T2) for s in ("plain.lab", "on.lab")); check("a very long address: the application opens it, the check refuses it", "secret-of-1." in a[1] and b[0] == 403 and "secret-of-1." not in b[1], (a[0], b[0]))
    for site in ("on.lab", "watch.lab"):
        t = time.monotonic(); [raw(site, "GET", u) for u in ("/" + "api" * 1000 + "v1" * 1000 + "order", "/" + "rest" * 900 + "baske" * 800)]; used = time.monotonic() - t; check(f"{site}: a very long address does not keep nginx busy", used < 0.5, used)
        check(f"{site}: an upload of 2 MB, where your own location allows it", raw(site, "POST", "/upload/photo", T2, "x" * 2000000)[0] == 200)
    r = [raw("on.lab", "GET", "/x", T2, X_Original_URL=u) for u in ("/%72est/basket/1", "/%2572est/basket/1", "/rest/bask%65t/1")]; check("X-Original-URL in other spellings: refused", all(s == 403 for s, _ in r), [s for s, _ in r])
    # many customers at once
    toks = {i: token(i) for i in range(1, 41)}
    def honest(k): w = k % 40 + 1; r = (k * 3) % 40 + 1; s, t = raw("on.lab", "GET", f"/rest/basket/{r}", toks[w]); return s == (200 if w == r else 403) and ("secret-of-" in t) == (w == r)
    t = time.monotonic()
    with ThreadPoolExecutor(40) as ex: r = list(ex.map(honest, range(3000)))
    check("3,000 requests of 40 customers, 40 at once: every answer is right", all(r), r.count(False)); print(f"     40 at once: {3000 / (time.monotonic() - t):.0f} requests for records in one second, with the test program on the same computer")
    # time
    many = [f"/rest/basket/{2 + 100 * i}" for i in range(50)]
    for what, urls, n in (("a page that is not in the list", ["/"], 1000), ("a record, asked for the first time", many, 1), ("the same record again within 3 seconds", ["/rest/basket/2"], 500)): time.sleep(3.2 if n < 500 else 0); print(f"     {what}: without the check {times('plain.lab', urls, T2, max(n, 6) if n == 1 else n)}. With it {times('on.lab', urls, T2, n)}", flush=True)
    # errors
    t = time.monotonic(); s = raw("on.lab", "GET", "/api/odd/slow", T2)[0]; check("a slow application: refused after the limit", s == 403 and time.monotonic() - t < 2, (s, time.monotonic() - t)); check("the setting allow lets an error through, and never a foreign record", raw("allow.lab", "GET", "/api/odd/slow", T2)[0] == 200 and raw("allow.lab", "GET", "/rest/basket/1", T2)[0] == 403 and raw("allow.lab", "GET", "/rest//basket/1", T2)[0] == 403)
    run("systemctl stop ai-owner-check"); r = [raw(h, "GET", u, T2)[0] for h, u in (("on.lab", "/"), ("on.lab", "/pictures/a.png"), ("on.lab", "/rest/basket"), ("on.lab", "/rest/basket/2"), ("on.lab", "/rest/basket/1"), ("watch.lab", "/rest/basket/2"), ("allow.lab", "/rest/basket/2"))]; check("the service is stopped: the website works, only the named records are refused", r == [200, 200, 404, 403, 403, 200, 200], r)
    run("systemctl start ai-owner-check"); time.sleep(0.7); check("after the start all is as before", [raw("on.lab", "GET", f"/rest/basket/{i}", T2)[0] for i in (1, 2)] == [403, 200]); raw("on.lab", "GET", "/rest/basket/1", T2); check("the hash of an account stays the same after a new start", log()[-1]["acct"] == lines[0]["acct"])
    run("systemctl kill -s KILL ai-owner-check"); time.sleep(2.5); check("a killed service comes back", raw("on.lab", "GET", "/rest/basket/2", T2)[0] == 200)
    run("systemctl stop app"); check("the application is down: refused", raw("on.lab", "GET", "/rest/basket/3", T2)[0] == 403); run("systemd-run -q --unit=app2 python3 -B /kit/tests/test_owner_check.py --app"); time.sleep(1); check("it is back", raw("on.lab", "GET", "/rest/basket/2", T2)[0] == 200)
    # new settings
    f = pathlib.Path("/etc/ai-owner-check/owner-check.conf"); f.write_text("nonsense"); a = run("systemctl reload ai-owner-check || echo refused"); run("systemctl kill -s HUP ai-owner-check"); time.sleep(0.5); check("wrong new settings: the old ones stay, and systemctl reload says it", a == "refused" and [raw("on.lab", "GET", f"/rest/basket/{i}", T2)[0] for i in (1, 2)] == [403, 200] and "the old settings stay" in run("journalctl -u ai-owner-check --no-pager"))
    f.write_text("app http://127.0.0.1:3000\n" + PATHS + "path /rest/bills/{id} data.UserId bearer:data.id\n"); run("systemctl reload ai-owner-check"); time.sleep(0.5); a = raw("on.lab", "GET", "/rest/bills/1", T2)[0]; raw("on.lab", "GET", "/rest/basket/2", T2); said = "nginx has another list" in run("journalctl -u ai-owner-check --no-pager")
    run("python3 -I -B /usr/local/lib/ai-owner-check/ai-owner-check.py nginx > /etc/nginx/ai-owner-paths.conf; nginx -s reload"); time.sleep(1); b = raw("on.lab", "GET", "/rest/bills/1", T2)[0]; check("a new path counts after both steps, and a forgotten step is named", (a, said, b) == (200, True, 403), (a, said, b))
    j = run("journalctl --no-pager"); check("no token, no signature, no cookie and no parameter in the journal", not any(x in j for x in (T1, T2, T2.split(".")[2], T2.split(".")[1], "sid=s2", "?x=1", "all=1")) and '"would-refuse"' in j and '"refused"' in j)
    one_ = next(x for x in j.splitlines() if '"would-refuse"' in x); print("     " + one_[one_.index("{"):]); print("LINES " + json.dumps(lines)); finish()


# ---------- 3. the training shop, inside the container
if "--inside-shop" in sys.argv:
    text = pathlib.Path("/kit/protect/owner-check/owner-check.conf").read_text(); install(text, ("on.lab", "watch.lab"))
    for _ in range(100):
        try:
            if raw("plain.lab", "GET", "/rest/products/search?q=apple")[0] == 200: break
        except OSError: pass
        time.sleep(0.5)
    J = {"Content_Type": "application/json"}; js = lambda t: json.loads(t.split("\r\n\r\n", 1)[1])
    def call(site, m, u, who=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", 80, timeout=30); c.request(m, u, json.dumps(body) if body is not None else None, {"Host": site, "Content-Type": "application/json", **({"Authorization": "Bearer " + who, "Cookie": "token=" + who} if who else {})}); r = c.getresponse(); b = r.read()
        try: return r.status, json.loads(b)
        except ValueError: return r.status, b
    P = []
    for n in (1, 2):
        mail = f"customer{n}@example.org"; r = call("on.lab", "POST", "/api/Users", None, {"email": mail, "password": "only-for-this-test-1", "passwordRepeat": "only-for-this-test-1", "securityQuestion": {"id": 1}, "securityAnswer": "x"}); l = call("on.lab", "POST", "/rest/user/login", None, {"email": mail, "password": "only-for-this-test-1"}); a = l[1]["authentication"]; P.append((a["token"], a["bid"])); check(f"customer {n} registers and logs in", r[0] == 201 and l[0] == 200, (r, l))
    (t1, b1), (t2, b2) = P; items = [call("on.lab", "POST", "/api/BasketItems", t, {"ProductId": 1, "BasketId": str(b), "quantity": 1}) for t, b in P]; check("both put an article into the basket", all(s == 200 for s, _ in items), items); i1, i2 = (x[1]["data"]["id"] for x in items)
    print(f"     baskets {b1} and {b2}, entries {i1} and {i2}"); row = lambda *a: print("     {:<46}{:>16}{:>14}".format(*a), flush=True); row("customer 2 asks", "without check", "with check")
    for what, m, u, body, want in (("GET own basket", "GET", f"/rest/basket/{b2}", None, 200), ("GET basket of customer 1", "GET", f"/rest/basket/{b1}", None, 403), ("GET basket 1 of a customer of the shop", "GET", "/rest/basket/1", None, 403), ("PUT entry of customer 1", "PUT", f"/api/BasketItems/{i1}", {"quantity": 2}, 403), ("PUT own entry", "PUT", f"/api/BasketItems/{i2}", {"quantity": 2}, 200),
                                   ("PUT coupon, basket of customer 1", "PUT", f"/rest/basket/{b1}/coupon/none", None, 403), ("GET entry of customer 1", "GET", f"/api/BasketItems/{i1}", None, 403), ("GET start page", "GET", "/", None, 200), ("GET search", "GET", "/rest/products/search?q=apple", None, 200), ("GET article", "GET", "/api/Products/1", None, 200), ("GET who am I", "GET", "/rest/user/whoami", None, 200)):
        a = call("plain.lab", m, u, t2, body)[0]; b = call("on.lab", m, u, t2, body)[0]; row(what, a, b); check(what, b == want, b)
    a = call("on.lab", "DELETE", f"/api/BasketItems/{i1}", t2)[0]; there = call("on.lab", "GET", f"/rest/basket/{b1}", t1); check("DELETE entry of customer 1 is refused, and it is still there", a == 403 and there[0] == 200 and [x["BasketItem"]["id"] for x in there[1]["data"]["Products"]] == [i1], (a, there)); b = call("on.lab", "DELETE", f"/api/BasketItems/{i2}", t2)[0]; check("DELETE own entry works", b == 200, b)
    a_ = call("plain.lab", "DELETE", f"/api/BasketItems/{i1}", t2)[0]; row("DELETE entry of customer 1", a_, a); row("DELETE own entry", "", b); check("without the check customer 2 deletes the entry of customer 1", a_ == 200 and not call("on.lab", "GET", f"/rest/basket/{b1}", t1)[1]["data"]["Products"])
    check("without a login, and with a false token", (call("on.lab", "GET", f"/rest/basket/{b1}")[0], call("on.lab", "GET", f"/rest/basket/{b1}", t1[:-6] + ("AAAAAA" if t1[-6:] != "AAAAAA" else "BBBBBB"))[0]) == (401, 401))
    h, p, _ = t2.split("."); d = json.loads(base64.urlsafe_b64decode(p + "==")); d["data"]["id"] = 1; f = b64(json.dumps({"typ": "JWT", "alg": "none"}).encode()) + "." + b64(json.dumps(d).encode()) + "."; r = [call(s, "GET", "/rest/basket/1", f)[0] for s in ("plain.lab", "on.lab")]; row("GET basket 1, token without a signature", *r); check("a token without a signature is refused", r[1] == 403, r)
    opened = [u for x in SPELLINGS if (u := x.replace("1", str(b1), 1) if "%31" not in x and "%2531" not in x else x) and f'"id":{b1},' in raw("plain.lab", "GET", u, t2)[1]]; leak = [u for x in SPELLINGS if (u := x.replace("1", str(b1), 1)) and f'"id":{b1},' in raw("on.lab", "GET", u, t2)[1]]; print(f"     spellings that open the other basket: {len(opened)} without the check, {len(leak)} with it"); check("no spelling opens the other basket", opened and not leak, leak)
    w = [x for x in log() if x["host"] == "on.lab" and x["status"] == 403 and x["deny"] == "owner"]; check("the log names them", len({x["acct"] for x in w}) == 1 and len(w) >= 5, w[:2]); s = call("watch.lab", "GET", f"/rest/basket/{b1}", t2)[0]; check("watch mode", s == 200 and log()[-1]["deny"] == "owner")
    for what, u, n in (("basket, asked again within 3 seconds", f"/rest/basket/{b2}", 200), ("start page", "/", 200)): print(f"     {what}: without the check {times('plain.lab', [u], t2, n)}. With it {times('on.lab', [u], t2, n)}", flush=True)
    run("sed -i 's/^cache .*/cache 0/' /etc/ai-owner-check/owner-check.conf; systemctl restart ai-owner-check"); time.sleep(1); print(f"     basket, every time a new question: without the check {times('plain.lab', [f'/rest/basket/{b2}'], t2, 200)}. With it {times('on.lab', [f'/rest/basket/{b2}'], t2, 200)}")
    finish()


# ---------- 4. the web firewall in front, this program asks from inside
if "--inside-waf" in sys.argv:
    T1, T2 = token(1), token(2); ask = lambda m, u, who=T2, **h: raw("on.lab", m, u, who, port=8080, User_Agent="Mozilla/5.0", Accept="*/*", **h)
    for _ in range(80):
        try:
            if ask("GET", "/")[0] == 200: break
        except OSError: pass
        time.sleep(0.5)
    for m, u, want in (("GET", "/", 200), ("GET", "/search?q=apple", 200), ("GET", "/healthz", 200), ("GET", "/rest/basket/2", 200), ("HEAD", "/rest/basket/2", 200), ("GET", "/rest/basket/1", 403), ("GET", "/api/items/1", 403), ("POST", "/rest/basket/1/checkout", 403), ("GET", "/ai-owner-check-inside", 404)): s, t = ask(m, u); check(f"web firewall: {m} {u} must be {want}", s == want, (s, t[:200]))
    leak = [u for u in SPELLINGS if "secret-of-1." in ask("GET", u)[1]]; check("web firewall: no spelling opens the record", not leak, leak); finish()


# ---------- the containers
def docker(*a, ok=True, t=300, **k):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, timeout=t, **k)
    if ok and r.returncode: raise SystemExit(f"FAILED docker {' '.join(a[:6])}: {r.stderr[-500:]}")
    return r.stdout.strip()
def clean(): [subprocess.run(["docker", "rm", "-f", x], capture_output=True) for x in (BOX, BOX + "-shop", BOX + "-waf")]; subprocess.run(["docker", "volume", "rm", BOX], capture_output=True)
shop = "--shop" in sys.argv
if not docker("images", "-q", IMG): docker("build", "-t", IMG, "-", t=900, input="FROM debian:trixie-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nginx-light fail2ban nftables >/dev/null && rm -f /etc/fail2ban/jail.d/*\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus iproute2 python3-systemd >/dev/null && apt-get clean\nSTOPSIGNAL SIGRTMIN+3\nCMD [\"/sbin/init\"]\n")
clean()
if "--waf" in sys.argv:
    try:
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d); d.chmod(0o755); (d / "log").mkdir(); (d / "log").chmod(0o777); (d / "blocked").mkdir(); s = oc.Settings("app http://127.0.0.1:3000\n" + PATHS); (d / "s.conf").write_text("app http://127.0.0.1:3000\n" + PATHS); (d / "p.conf").write_text(s.maps); t = (ROOT / "protect/owner-check/nginx-owner-check.conf").read_text(); (d / "n.conf").write_text(t.replace("  # www.example.org  block;", "  www.example.org  block;")); [f.chmod(0o644) for f in d.glob("*.conf")]
            box = docker("run", "-d", "--name", BOX, "--network", "none", "--memory", "300m", "-v", f"{BOX}:/run/ai-owner-check", "-v", f"{ROOT}:/kit:ro", "-v", f"{d}:/d:ro", "--entrypoint", "sh", IMG, "-c", "chown 990:101 /run/ai-owner-check; python3 -B /kit/tests/test_owner_check.py --app & exec setpriv --reuid 990 --regid 101 --clear-groups python3 -I -B /kit/protect/owner-check/ai-owner-check.py run --settings /d/s.conf --key /tmp/key")
            w = json.loads(docker("compose", "-f", str(ROOT / "protect/waf/compose.yaml"), "-f", str(ROOT / "protect/owner-check/waf-compose.yaml"), "config", "--format", "json"))["services"]["waf"]; own = {"/run/ai-owner-check": BOX, "/etc/ai-owner-check/ai-owner-paths.conf": f"{d}/p.conf", str(ROOT / "protect/owner-check/nginx-owner-check.conf"): f"{d}/n.conf", "/var/log/ai-waf": f"{d}/log", "/run/ai-blocked": f"{d}/blocked"}
            env = {**w["environment"], "BACKEND": "http://127.0.0.1:3000", "MODSEC_RULE_ENGINE": "On"}; docker("run", "-d", "--name", BOX + "-waf", "--network", "container:" + BOX, "--memory", "512m", "--tmpfs", "/var/log/modsecurity:uid=101,gid=101", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")], *[x for v in w["volumes"] for x in ("-v", f"{own.get(v['source'], v['source'])}:{v['target']}" + (":ro" if v.get("read_only") else ""))], w["image"])
            r = subprocess.run(["docker", "exec", BOX, "python3", "-B", "/kit/tests/test_owner_check.py", "--inside-waf"], capture_output=True, text=True, timeout=200); print(r.stdout, r.stderr[-800:], "" if r.returncode == 0 else docker("logs", BOX + "-waf", ok=False)[-1500:]); m = re.search(r"^RESULT \w+ (\d+) of (\d+)", r.stdout, re.M); check("the part inside", r.returncode == 0 and m); done += int(m[2]) if m else 0
            l = [json.loads(x) for x in open(d / "log/ai.json.log")]; hit = [x for x in l if x["uri"] == "/rest/basket/1" and x["deny"] == "owner"]; check("the log of the web firewall holds account and reason", hit and hit[0]["status"] == 403 and len(hit[0]["acct"]) == 24, l[:2])
    finally: clean()
    finish()
try:
    docker("run", "-d", "--name", BOX, "--network", "none", "--memory", "512m", "--cap-add", "SYS_ADMIN", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", f"{ROOT}:/kit:ro", IMG)
    if shop: docker("run", "-d", "--name", BOX + "-shop", "--network", "container:" + BOX, "--memory", "1g", "bkimminich/juice-shop:v19.0.0")
    for _ in range(60):
        if docker("exec", BOX, "systemctl", "is-system-running", ok=False) in ("running", "degraded"): break
        time.sleep(0.5)
    r = subprocess.run(["docker", "exec", BOX, "python3", "-B", "/kit/tests/test_owner_check.py", "--inside-shop" if shop else "--inside", *(["-v"] if "-v" in sys.argv else [])], capture_output=True, text=True, timeout=240)
    out = r.stdout.splitlines(); print("\n".join(x for x in out if not x.startswith("LINES ")), r.stderr[-1500:]); m = re.search(r"^RESULT \w+ (\d+) of (\d+)", r.stdout, re.M); check("the part inside the container", r.returncode == 0 and m); done += int(m[2]) if m else 0
    if m and m[1] != m[2]: bad += ["inside"] * (int(m[2]) - int(m[1]))
    if not shop and (l := [x for x in out if x.startswith("LINES ")]):
        sys.path.insert(0, str(ROOT / "tools")); from sigma_eval import Rule
        rules = {n: Rule(ROOT / f"rules/sigma/web/{n}.yml") for n in ("web_foreign_record", "web_foreign_record_change")}
        for x, want in zip(json.loads(l[0][6:]), ([1, 0], [1, 1], [1, 0], [0, 0], [0, 0])):
            e = {"cs-deny": x["deny"], "cs-method": x["method"], "sc-status": x["status"], "cs-uri-stem": x["uri"]}; got = [int(rules[n].match(e)) for n in rules]; check(f"rules: {x['method']} {x['uri']} with {x['status']} on {x['host']}", got == want, (got, want))
finally: clean()
finish()
