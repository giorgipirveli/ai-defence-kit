#!/usr/bin/env python3
"""The alarm "One attacker with several addresses". Short stories of many addresses go through the monitor for Wazuh and through the search for Splunk, exactly as they are in rules/.

  python3 tests/test_many_addresses.py             no server needed. Both are read by small interpreters here: this checks the logic, NOT that the products accept the text
  python3 tests/test_many_addresses.py --indexer   the monitor in a real indexer of Wazuh 5.0.0 (own container without a network, removed at the end, about one minute, 2.5 GB of memory)
  SPLUNK_ACCEPT=yes python3 tests/test_many_addresses.py --splunk   the search in a real Splunk (own container, about five minutes, 4 GB of memory). You must accept Splunk's licence terms yourself"""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import collections, configparser, fnmatch, ipaddress, json, re, subprocess, sys, time; sys.path.insert(0, H + "/tools")
from build_wazuh5 import MANY, MANY_BROWSERS, MANY_MIN, MANY_N
M = next(m for m in json.load(open(H + "/rules/wazuh5/monitors-optional.json")) if m["name"] == MANY); bad = 0
def ok(text, good, info=""):
    global bad; bad += not good; print("  ok   " if good else "  FAIL ", text, "" if good else str(info)[:600], flush=True)
# ---- the stories
CH, FF, CURL, PY = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", "curl/8.18.0", "python-requests/2.32"
BOT = "Mozilla/5.0 (compatible; ExampleBot/3.0; +http://example.com/bots)"; LOGIN = ("POST", "/rest/user/login", 401); CLOSED = ("GET", "/.git/config", 403); CHANGE = ("DELETE", "/api/Feedbacks/2", 403); PAGE = ("GET", "/", 200)
WAF = {"waf": "blocked"}; OWNER = {"deny": "owner"}
def s(ip, what, ua=CURL, browser=False, **more): return {"src_ip": ip, "method": what[0], "uri": what[1], "status": what[2], "ua": ua, "browser": browser, **more}
A = lambda i: f"198.51.100.{10 + i}"; FAR = lambda i: f"198.51.{100 + i}.7"  # one network, and a new network each time
SHOP = [[s(A(0), PAGE), s(A(0), LOGIN), s(A(0), LOGIN), s(A(0), ("POST", "/rest/user/login", 403), **WAF)], [s(A(1), LOGIN), s(A(1), ("GET", "/rest/basket/1", 200)), s(A(1), ("PUT", "/api/BasketItems/1", 400))],
        [s(A(2), ("POST", "/api/Feedbacks", 403), **WAF), s(A(2), CHANGE)], [s(A(3), ("GET", "/rest/basket/5", 200))], [s(A(4), ("DELETE", "/rest/user/del", 403))]]
SSH = lambda ip, user="admin": {"src_ip": ip, "ssh": user}  # a refused SSH login
def many(n, make, gap=60): return [(k * gap, make(k)) for k in range(n)]
names = lambda k: (CURL, PY, "Go-http-client/1.1", "node", "Wget/1.25", "Mozilla/5.0")[k]
STORIES = [  # what happens, alarm for (part of the key, or None), events
 ("a blocked address, then five new addresses with five requests or fewer each", {"same network: 198.51.100.0/24", "same program: curl/8.18.0"}, [(k * 2, e) for k, es in enumerate(SHOP) for e in es]),
 ("the same from a new network each time: the program name stays", {"same program: curl/8.18.0"}, [(k * 2, {**e, "src_ip": FAR(k)}) for k, es in enumerate(SHOP) for e in es]),
 ("four addresses of one network, each with another name", {"same network"}, many(4, lambda k: s(A(k), CLOSED, names(k)))),
 ("four networks and four names: nothing stays the same, not seen", set(), many(4, lambda k: s(FAR(k), CLOSED, names(k)))),
 ("only three addresses", set(), many(3, lambda k: s(A(k), CLOSED))),
 ("one address, fifty refusals", set(), many(50, lambda k: s(A(0), CLOSED), 5)),
 ("one new address every nine minutes", {"same network", "same program"}, many(4, lambda k: s(A(k), CLOSED), 540)),
 ("one new address every sixteen minutes: too slow for 30 minutes", set(), many(8, lambda k: s(A(k), CLOSED), 960)),
 ("a false browser name without the headers of a browser", {"same program: mozilla/5.0"}, many(4, lambda k: s(FAR(k), CLOSED, CH))),
 ("one account from four addresses asks for records of others, with real browsers", {"same account"}, many(4, lambda k: s(FAR(k), ("GET", f"/api/orders/{k}", 403), (CH, FF)[k % 2] + str(k), True, acct="a1b2c3d4e5f6a7b8c9d0", **OWNER))),
 ("IPv6: four addresses of one /64, each with another name", {"same network: 2001:db8:7:1::/64"}, many(4, lambda k: s(("2001:db8:7:1::5", "2001:db8:7:1:0:1:0:9", "2001:db8:7:1:aaaa:bbbb:cccc:dddd", "2001:db8:7:1:1::")[k], CLOSED, names(k)))),
 ("IPv6 with zeros in the network", {"same network: 2001:db8:0:0::/64"}, many(4, lambda k: s(("2001:db8::5", "2001:db8::1:0:0:9", "2001:db8::aaaa:bbbb:cccc:dddd", "2001:db8:0:0:1::")[k], CLOSED, names(k)))),
 ("IPv6: four networks, four names", set(), many(4, lambda k: s(f"2001:db8:7:{k}::5", CLOSED, names(k)))),
 ("decoy record numbers by programs", {"same program"}, many(4, lambda k: s(FAR(k), ("GET", "/api/orders/7", 404), decoy="decoy-object"))),
 ("a crawler with a web address in its name asks for closed pages", set(), many(12, lambda k: s(A(k), CLOSED, BOT))),
 ("the firewall refuses attacks of somebody who uses the name of a crawler", {"same network", "same program"}, many(4, lambda k: s(A(k), ("GET", "/x", 403), BOT, **WAF))),
 ("twenty phones with an old password, same app", set(), many(20, lambda k: s(FAR(k), LOGIN, "ExampleApp/3 CFNetwork/1500"))),
 ("people with browsers open a closed page, in one office network", set(), many(20, lambda k: s(A(k), CLOSED, CH, True))),
 ("people with browsers and wrong passwords, in one office network", set(), many(20, lambda k: s(A(k), LOGIN, CH, True))),
 ("somebody planted the decoy link, five people click it", set(), many(5, lambda k: s(FAR(k), ("GET", "/internal-backup-7f3a/", 404), CH, True))),
 ("the firewall refuses seven people with the same browser", set(), many(7, lambda k: s(FAR(k), ("POST", "/search", 403), CH, True, **WAF))),
 ("the same with eight: a rule that fits badly looks like this too", {"same program: mozilla/5.0"}, many(8, lambda k: s(FAR(k), ("POST", "/search", 403), CH, True, **WAF))),
 ("SSH passwords tried from a new address of one network after every three tries", {"same network: 198.51.100.0/24"}, [(k * 9 + j * 2, SSH(A(k), ("operator", "admin", "shop")[k % 3])) for k in range(19) for j in range(3)]),
 ("SSH passwords guessed from three addresses of one network", set(), many(9, lambda k: SSH(A(k % 3)))),
 ("SSH passwords guessed from twenty networks: nothing stays the same, not seen", set(), many(20, lambda k: SSH(FAR(k)))),
 ("one address guesses fifty SSH passwords", set(), many(50, lambda k: SSH(A(0)), 5)),
 ("two addresses guess SSH passwords, two more of this network open closed pages", {"same network"}, [(0, SSH(A(0))), (60, SSH(A(1))), (120, s(A(2), CLOSED)), (180, s(A(3), CLOSED, PY))]),
 ("programs that find nothing (404), and good answers", set(), many(20, lambda k: s(A(k), ("GET", f"/w{k}", (404, 200)[k % 2])))),
]
def fields(e):  # the line of our nginx log
    b = e["browser"]; return {"src_ip": e["src_ip"], "method": e["method"], "uri": e["uri"], "status": e["status"], "ua": e["ua"], "accept_language": "de" if b else "", "sec_ch_ua": '"Chromium";v="143"' if b else "", "scheme": "https", "sec_fetch_mode": "navigate" if b else "", "acct": e.get("acct", ""), "decoy": e.get("decoy", ""), "deny": e.get("deny", ""), "waf": e.get("waf", "")}
def doc(e):  # what the decoder ai-web makes of it, for SSH the decoder system-auth of Wazuh itself
    if "ssh" in e: return {"source.ip": e["src_ip"], "event.dataset": "system-auth", "event.outcome": "failure", "event.type": "info", "process.name": "sshd-session", "user.name": e["ssh"]}
    d = {"source.ip": e["src_ip"], "http.request.method": e["method"], "url.path": e["uri"].lower(), "http.response.status_code": e["status"], "user_agent.original": e["ua"].lower()}
    if not e["browser"]: d["tags"] = ["no-browser-headers", "headers-empty"]
    if e.get("acct"): d["user.hash"] = e["acct"]
    r = e.get("decoy") or ("deny-owner" if e.get("deny") else "waf-denied" if e.get("waf") else None)
    return {**d, **({"rule.name": r} if r else {})}
fits = lambda want, got: (not want and not got) or len(got) == len(want) and all(any(w in g for g in got) for w in want)
S = M["inputs"][0]["search"]["query"]; T = M["triggers"][0]["bucket_level_trigger"]["condition"]; KEY = S["aggregations"]["by"]["composite"]["sources"][0]["same"]["terms"]["script"]["source"]
if "--indexer" in sys.argv:
    N = f"aixtest-many-{os.getpid()}"; IMAGE = "wazuh/wazuh-indexer:5.0.0"
    START = """C=/usr/share/wazuh-indexer/config; mkdir -p /etc/sysconfig; : > /etc/sysconfig/wazuh-indexer
printf 'network.host: 127.0.0.1\\ndiscovery.type: single-node\\npath.data: /var/lib/wazuh-indexer\\npath.logs: /var/log/wazuh-indexer\\nplugins.security.disabled: true\\ncluster.default_number_of_replicas: 0\\n' > $C/opensearch.yml
chown -R wazuh-indexer $C /var/lib/wazuh-indexer /var/log/wazuh-indexer; cd /usr/share/wazuh-indexer; export OPENSEARCH_PATH_CONF=$C OPENSEARCH_JAVA_OPTS="-Xms900m -Xmx900m"; exec setpriv --reuid wazuh-indexer --regid wazuh-indexer --clear-groups bin/opensearch"""
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode: print(f"NOT TESTED: the image {IMAGE} is not here"); sys.exit(2)
    def call(method, path, body=None):
        text = body if isinstance(body, str) else json.dumps(body) if body is not None else None
        r = subprocess.run(["docker", "exec", "-i", N, "curl", "-s", "-m", "30", "-X", method, "-H", "Content-Type: application/json", *(["--data-binary", "@-"] if text else []), "http://127.0.0.1:9200" + path], input=text, capture_output=True, text=True).stdout
        try: return json.loads(r)
        except ValueError: return {"error": r[:300] or "no answer"}
    subprocess.run(["docker", "run", "-d", "--rm", "--name", N, "--network", "none", "--memory", "2500m", "--user", "root", "--entrypoint", "bash", IMAGE, "-c", START], check=True, stdout=subprocess.DEVNULL)
    try:
        for _ in range(90):
            if call("GET", "/_cluster/health").get("status") in ("green", "yellow"): break
            time.sleep(1)
        else: sys.exit("NOT TESTED: the indexer did not start in 90 seconds")
        call("PUT", "/_cluster/settings", {"persistent": {"script.max_compilations_rate": "100000/1m"}})  # each time of this test is a new text for the indexer. A real monitor uses the same text every minute
        flat = lambda t: {"properties": t}; kw = {"type": "keyword", "ignore_above": 4096}; index, second = "wazuh-events-v5-security-many", "wazuh-events-v5-system-activity-many"
        for name in (index, second): r = call("PUT", "/" + name, {"mappings": flat({"event": flat({"dataset": kw, "outcome": kw, "type": kw}), "process": flat({"name": kw}), "@timestamp": {"type": "date"}, "tags": kw, "source": flat({"ip": {"type": "ip"}}), "user": flat({"hash": kw, "name": kw}), "rule": flat({"name": kw}), "user_agent": flat({"original": kw}), "url": flat({"path": kw}), "http": flat({"request": flat({"method": kw}), "response": flat({"status_code": {"type": "short"}})})})}); assert r.get("acknowledged"), r
        t0 = int(time.time()) - 86400 * 20; lines = []; ends = []
        for i, (_, _, ev) in enumerate(STORIES):  # each story has its own four hours in the past
            base = t0 + i * 14400
            for t, e in ev:
                o = {"@timestamp": (base + t) * 1000}
                for k, v in doc(e).items():
                    x = o; *up, last = k.split(".")
                    for u in up: x = x.setdefault(u, {})
                    x[last] = v
                lines += [json.dumps({"index": {"_index": second} if "ssh" in e else {}}), json.dumps(o)]
            ends.append((base, base + max(t for t, _ in ev)))
        # a line of the error log of an own nginx: only an address and rule.name. It must not break the script, and counts for its network
        lines += ['{"index":{}}', json.dumps({"@timestamp": ends[0][0] * 1000, "source": {"ip": "192.0.2.1"}, "rule": {"name": "waf-denied"}}), '{"index":{}}', json.dumps({"@timestamp": ends[0][0] * 1000, "rule": {"name": "waf-denied"}})]
        r = call("POST", f"/{index}/_bulk?refresh=true", "\n".join(lines) + "\n"); assert r.get("errors") is False, str(r)[:500]
        for (name, want, ev), (a, b) in zip(STORIES, ends):
            got = set(); err = None; steps = sorted({b, *range(a + 60, b, 540)})[-6:]
            for end in steps:
                r = call("POST", f"/_plugins/_alerting/monitors/_execute?dryrun=true&period_end={(end + 1) * 1000}ms", M); tr = next(iter((r.get("trigger_results") or {"": {}}).values())); err = err or r.get("error") or (r.get("input_results") or {}).get("error") or tr.get("error"); got |= set(tr.get("agg_result_buckets") or {})
            ok(name, not err and fits(want, got), err or got)
        print("RESULT", "FAIL" if bad else f"PASS ({len(STORIES)} stories in a real indexer of Wazuh 5.0.0)")
    finally: subprocess.run(["docker", "rm", "-f", N], capture_output=True)
    sys.exit(bool(bad))
if "--splunk" in sys.argv:
    from splunk_lab import APP, Splunk
    sp = Splunk(f"aixtest-many-splunk-{os.getpid()}"); print(f"Splunk {sp.version} ready after {time.time() - sp.t0:.0f} s", flush=True); t0 = int(time.time()) - 86400 * 5; n = 0; d = sp.d + "/many"
    for i, (_, _, ev) in enumerate(STORIES):
        os.makedirs(f"{d}/story{i}"); n += len(ev)
        with open(f"{d}/story{i}/auth.log", "w") as f: f.writelines(time.strftime("%b %d %H:%M:%S", time.gmtime(t0 + i * 14400 + t)) + f" web1 sshd-session[812]: Failed password for invalid user {e['ssh']} from {e['src_ip']} port 40022 ssh2\n" for t, e in ev if "ssh" in e)
        with open(f"{d}/story{i}/waf.json", "w") as f: f.writelines(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t0 + i * 14400 + t)), **fields(e)}, separators=(",", ":")) + "\n" for t, e in ev if "ssh" not in e)
    sp.load(d); end = time.time() + 120
    while (c_ := sp.count('source="/opt/splunk/lab/*"', earliest="-7d")) < n and time.time() < end: time.sleep(2)
    ok(f"{n} events indexed", c_ == n, c_); q = next(v["search"] for k, v in sp.saved().items() if "One attacker with several addresses" in k)
    for i, (name, want, ev) in enumerate(STORIES):
        rows, msgs = sp.search(q, t0 + i * 14400 - 60, t0 + i * 14400 + 14000); got = {r["same"] for r in rows}; ok(name, fits(want, got) and not msgs, (got, msgs))
    print("RESULT", "FAIL" if bad else f"PASS ({len(STORIES)} stories in Splunk {sp.version})"); sys.exit(bool(bad))
# ---- Wazuh, calculated: filters, groups and the trigger
def hit(q, d):
    (k, v), = q.items()
    if k == "bool": return all(hit(x, d) for x in v.get("filter", [])) and not any(hit(x, d) for x in v.get("must_not", [])) and (not v.get("should") or any(hit(x, d) for x in v["should"]))
    if k == "exists": return d.get(v["field"]) is not None
    (f, x), = v.items(); have = d.get(f); have = [h for h in (have if isinstance(have, list) else [have]) if h is not None]
    if k == "prefix": return any(h.startswith(x) for h in have)
    if k == "wildcard": return any(fnmatch.fnmatchcase(h.lower(), x["value"].lower()) for h in have)
    return any(h in (x if k == "terms" else [x]) for h in have)
def keys(d):
    """The same as the script of the monitor, in Python. The real script runs with --indexer."""
    ip = ipaddress.ip_address(d["source.ip"]); out = ["same network: " + (d["source.ip"].rsplit(".", 1)[0] + ".0/24" if ip.version == 4 else ":".join(f"{int(x, 16):x}" for x in ip.exploded.split(":")[:4]) + "::/64")]
    if "user_agent.original" in d: out.append("same program: " + (d["user_agent.original"][:200] or "(no name)") + (" (sends no browser headers)" if "tags" in d else ""))
    return out + (["same account: " + d["user.hash"]] if "user.hash" in d else [])
def wazuh(ev):
    docs = [(t, doc(e)) for t, e in ev]; rest = S["query"]["bool"]["filter"][1:]; got = set(); near = S["aggregations"]["by"]["aggregations"]["near"]["filter"]; other = S["aggregations"]["by"]["aggregations"]["other"]["filter"]
    cond = re.sub(r"params\.(\w+)", r"P['\1']", T["script"]["source"]).replace("&&", "and").replace("||", "or")
    for end in range(0, int(max(t for t, _ in ev)) + 61, 60):
        g = collections.defaultdict(list)
        for t, d in docs:
            if end - 60 * MANY_MIN <= t <= end and all(hit(q, d) for q in rest): [g[k].append(d) for k in keys(d)]
        for k, ds in g.items():
            n = lambda f: len({d["source.ip"] for d in ds if f is None or hit(f, d)})
            if eval(cond, {"P": {"near": n(near), "other": n(other), "all": n(None)}}): got.add(k)
    return got
# ---- Splunk, calculated: a small reader for the expressions of the search
TOK = re.compile(r'\s*(?:("(?:\\.|[^"\\])*")|(\d+)|([A-Za-z_]\w*)|(!=|>=|<=|[-+*(),.=<>]))')
class Expr:
    FN = {"coalesce": lambda *a: next((x for x in a if x is not None), None), "match": lambda v, p: v is not None and re.search(p, str(v)) is not None, "null": lambda: None, "isnotnull": lambda x: x is not None, "lower": lambda x: x and x.lower() if x is not None else None,
          "substr": lambda v, i, n=None: None if v is None or i < 0 and len(v) < -i else (lambda b: v[b:] if n is None else v[b:b + n])(i - 1 if i > 0 else len(v) + i), "split": lambda v, x: v.split(x), "mvcount": len, "mvjoin": lambda v, x: x.join(v), "mvindex": lambda v, a, b=None: (v[a] if a < len(v) else None) if b is None else v[a:b + 1],
          "mvappend": lambda *a: [x for x in a if x is not None], "replace": lambda v, p, r: re.sub(p, r, v)}
    def __init__(x, text, e): x.t = [m.groups() for m in TOK.finditer(text)]; x.i = 0; x.e = e
    def peek(x): g = x.t[x.i] if x.i < len(x.t) else (None,) * 4; return g[3] or g[2] or g[1] or g[0]
    def next(x): p = x.peek(); x.i += 1; return p
    def value(x): v = x.any_(); assert x.i == len(x.t), x.t[x.i:x.i + 4]; return v
    def any_(x):
        v = x.all_()
        while x.peek() == "OR": x.next(); w = x.all_(); v = bool(v) or bool(w)
        return v
    def all_(x):
        v = x.not_()
        while x.peek() == "AND": x.next(); w = x.not_(); v = bool(v) and bool(w)
        return v
    def not_(x):
        if x.peek() == "NOT": x.next(); return not x.not_()
        a = x.sum_()
        if x.peek() in ("=", "!=", ">=", "<=", ">", "<"):
            o = x.next(); b = x.sum_()
            if a is None or b is None: return False
            return {"=": a == b, "!=": a != b, ">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[o] if type(a) is type(b) or o in "=!=" else False
        return a
    def sum_(x):
        v = x.mul()
        while x.peek() in ("+", "-", "."): o = x.next(); w = x.mul(); v = (None if v is None or w is None else str(v) + str(w)) if o == "." else v + w if o == "+" else v - w
        return v
    def mul(x):
        v = x.one()
        while x.peek() == "*": x.next(); v *= x.one()
        return v
    def one(x):
        g = x.t[x.i]; p = x.next()
        if g[0]: return re.sub(r'\\(["\\])', r"\1", p[1:-1])
        if g[1]: return int(p)
        if p == "-": return -x.one()
        if p == "(": v = x.any_(); assert x.next() == ")"; return v
        if x.peek() != "(": return x.e.get(p)
        x.next(); a = []
        while x.peek() != ")":
            a.append(x.any_())
            if x.peek() == ",": x.next()
        x.next(); return (a[1] if a[0] else a[2]) if p == "if" else x.FN[p](*a)
c = configparser.RawConfigParser(strict=True, delimiters=("=",)); c.optionxform = str; c.read(H + "/rules/splunk/TA-ai-attack-agents/default/savedsearches.conf"); Q = next(v["search"] for k, v in c.items() if "One attacker with several addresses" in k)
def cut(q, sign):  # at a sign outside quotes and brackets
    out, depth, cur = [], 0, ""
    for t in re.findall(r'"(?:\\.|[^"\\])*"|.', q):
        depth += (t == "(") - (t == ")")
        if t == sign and not depth: out.append(cur.strip()); cur = ""
        else: cur += t
    return out + [cur.strip()]
def splunk(ev):
    rows = [{"_time": t, "src": e["src_ip"], "app": "sshd", "_raw": ""} if "ssh" in e else {"_time": t, "src": e["src_ip"], "http_method": e["method"], "uri_path": e["uri"], "status": e["status"], "http_user_agent": e["ua"], "_raw": json.dumps(fields(e), separators=(",", ":"))} for t, e in ev]
    m = re.fullmatch(r"\| multisearch \[search `ai_web` (.*?)\] \[search `ai_auth` action=failure (.*?)\] (\| eval ai_h=.*)", Q); web = run(m[1], [r for r in rows if "app" not in r]); return run(m[3], web + run(m[2], [r for r in rows if "app" in r]))
def run(q, rows):
    for x in cut(q, "|")[1:]:
        cmd, _, x = x.partition(" ")
        if cmd == "rex": p = re.fullmatch(r'field=_raw "(.*)"', x)[1]; p = re.sub(r'\\(["\\])', r"\1", p).replace("(?<", "(?P<"); [r.update((m := re.search(p, r["_raw"])) and m.groupdict() or {}) for r in rows]
        elif cmd == "eval":
            for r in rows:
                for a in cut(x, ","): k, _, v = a.partition("="); r[k.strip()] = Expr(v, r).value()
        elif cmd == "where": rows = [r for r in rows if Expr(x, r).value()]
        elif cmd == "mvexpand": rows = [{**r, x: v} for r in rows for v in r[x]]
        elif cmd == "sort": rows.sort(key=lambda r: r["_time"])
        elif cmd == "streamstats":
            sec = 60 * int(re.search(r"time_window=(\d+)m", x)[1]); assert x.endswith(" by same"); new = []
            for r in rows: w = [q for q in rows if q["same"] == r["same"] and r["_time"] - sec < q["_time"] <= r["_time"]]; new.append({n: len({q[f] for q in w if q[f] is not None}) for f, n in re.findall(r"dc\((\w+)\) as (\w+)", x)})
            for r, n in zip(rows, new): r.update(n)
        elif cmd == "stats": return {r["same"] for r in rows}
    return rows
print("1. Stories, calculated for Wazuh and for Splunk")
for name, want, ev in STORIES:
    w, p = wazuh(ev), splunk(ev); ok(name, fits(want, w) and w == p, f"Wazuh {sorted(w)}  Splunk {sorted(p)}")
print("2. Both products use the same numbers, and the script has no capital letters in a text"); n = dict(re.findall(r"(near_all|addresses|others)>=(\d+)", Q))
ok("limits", n == {"others": "2", "near_all": str(MANY_N), "addresses": str(MANY_BROWSERS)} and f"time_window={MANY_MIN}m" in Q and f"params.near >= {MANY_N} || params.all >= {MANY_BROWSERS}" in T["script"]["source"], n)
print("RESULT", "FAIL" if bad else "PASS (calculated)"); sys.exit(bool(bad))
