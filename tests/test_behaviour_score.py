#!/usr/bin/env python3
"""The alarm "Behaviour of an automated attacker that adapts". Short stories of one address go through the monitor for Wazuh and through the search
for Splunk, exactly as they are in rules/. Both are read by small interpreters here: this checks the logic, NOT that the products accept the text.

  python3 tests/test_behaviour_score.py                                no server needed
  python3 tests/test_behaviour_score.py --server 2026-01-14T18:51:00   the monitor in your own Wazuh test server (top of tools/wazuh5.py), dry run at a past time (UTC). Changes nothing"""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, datetime as dt, fnmatch, json, re, sys; sys.path.insert(0, HOME_DIR + "/tools")
from build_wazuh5 import ADAPTS
M = next(m for m in json.load(open(HOME_DIR + "/rules/wazuh5/monitors-optional.json")) if m["name"] == ADAPTS); APP = HOME_DIR + "/rules/splunk/TA-ai-attack-agents/default/"
if "--server" in sys.argv:
    from wazuh5 import Wazuh
    w = Wazuh(); bad = 0
    for t in sys.argv[sys.argv.index("--server") + 1:]:
        ms = int(dt.datetime.fromisoformat(t).replace(tzinfo=dt.timezone.utc).timestamp() * 1000); c, r = w.call("POST", f"/_plugins/_alerting/monitors/_execute?dryrun=true&period_end={ms}ms", M)
        tr = next(iter(r["trigger_results"].values())) if c == 200 else {}; err = (r.get("input_results") or {}).get("error") or tr.get("error") if c == 200 else r; bad += bool(err)
        print(t, f"ERROR {str(err)[:300]}" if err else f"alarm for {sorted(tr.get('agg_result_buckets') or {}) or 'nobody'}")
    sys.exit(bad > 0)
# ---- Wazuh: filters, counts and the trigger of the monitor
def hit(q, d):
    (k, v), = q.items()
    if k == "bool": return all(hit(x, d) for x in v.get("filter", [])) and not any(hit(x, d) for x in v.get("must_not", [])) and (not v.get("should") or any(hit(x, d) for x in v["should"]))
    if k == "exists": return d.get(v["field"]) is not None
    (f, x), = v.items(); have = d.get(f)
    if k == "prefix": return have is not None and have.startswith(x)
    have = have if isinstance(have, list) else [have]
    if k == "range": return any(h is not None and x["gte"] <= h <= x["lte"] for h in have)
    if k == "wildcard": return any(h is not None and fnmatch.fnmatchcase(h.lower(), x["value"].lower()) for h in have)  # ours have no [ or ?
    return any(h in (x if k == "terms" else [x]) for h in have)
ternary = lambda s: re.sub(r"\(([^()?]+) \? ([^():]+) : ([^():]+)\)", r"(\2 if \1 else \3)", s)
painless = lambda s, names: eval(re.sub(r"\bparams\.(\w+)", r"P['\1']", re.sub(r"doc\[('[^']+')\]\.value", r"P[\1]", ternary(s))).replace("&&", "and").replace("||", "or"), {"P": names})
def aggregate(a, docs):
    if "filter" in a: docs = [d for d in docs if hit(a["filter"], d)]
    c = a.get("cardinality"); out = {"_count": len(docs)}
    if c: return len({painless(c["script"]["source"], d) if "script" in c else d[c["field"]] for d in docs if "script" in c or d.get(c["field"]) is not None})
    return {**out, **{k: aggregate(x, docs) for k, x in a.get("aggregations", {}).items()}}
S = M["inputs"][0]["search"]["query"]; T = M["triggers"][0]["bucket_level_trigger"]["condition"]; time, *rest = S["query"]["bool"]["filter"]; MIN = int(re.search(r"-(\d+)m$", time["range"]["@timestamp"]["gte"])[1])
assert [x for s in S["aggregations"]["by"]["composite"]["sources"] for x in s] == ["source.ip"]
# The tags come from the decoder itself: every step that only compares fields of the log with a text
STEPS = [([(k[3:], v) for c in s["check"] for k, v in c.items()], x["tags"][len("array_append("):-1]) for d in json.load(open(HOME_DIR + "/rules/wazuh5/bundle.json"))["decoders"] if d["name"] == "decoder/ai-web/0" for s in d["normalize"] if isinstance(s.get("check"), list) for x in s["map"] if "tags" in x and not any("(" in v for c in s["check"] for v in c.values())]
asked = set(re.findall(r"no-browser-headers|headers-empty|login-challenge", json.dumps(M))); assert asked == {"no-browser-headers", "headers-empty", "login-challenge"} and asked <= {t for _, t in STEPS}, "the monitor asks for a tag that the decoder does not write"
HEADERS = {False: ("", ""), True: ("de-DE,de;q=0.9,*;q=0.5", "navigate"), "node": ("*", "cors"), "deno": ("*", ""), "no window": ("en-US,en;q=0.9", "navigate")}  # accept_language and sec_fetch_mode: a program, a browser, fetch() of Node 24.17 and of Deno 2.1.4, and Chrome without a window, which sends everything
def line(uri, st, br, ua, https):  # a negative status: the first step of a login, which our log marks
    return {"ua": ua, "accept_language": HEADERS[br][0], "sec_ch_ua": '"Chromium";v="149"' if br == "no window" else "", "scheme": "https" if https else "http", "sec_fetch_mode": HEADERS[br][1], "challenge": "1" if st < 0 else ""}
def wazuh(ev):
    docs = []
    for t, m, uri, st, br, ua, https in ev:  # as our decoder writes them
        j = line(uri, st, br, ua, https); tags = [t_ for c, t_ in STEPS if all(j.get(k) == v for k, v in c)]
        docs.append((t, {"http.request.method": m, "url.path": uri.lower(), "http.response.status_code": abs(st), "user_agent.original": ua.lower(), "tags": tags}))
    for end in range(60, int(ev[-1][0]) + 120, 60):  # once a minute, like the server
        b = aggregate(S["aggregations"]["by"], [d for t, d in docs if end - 60 * MIN <= t <= end and all(hit(q, d) for q in rest)]); P = {}
        for k, path in T["buckets_path"].items():
            v = b
            for part in re.split(r"[>.]", path): v = v[part]
            P[k] = v
        if painless(T["script"]["source"], P): return True
    return False
# ---- Splunk: the steps of the search up to the alarm
def conf(f): c = configparser.RawConfigParser(strict=True, delimiters=("=",)); c.optionxform = str; c.read(APP + f); return c
Q = next(v["search"] for k, v in conf("savedsearches.conf").items() if "attacker that adapts" in k); macro = conf("macros.conf")["ai_web_script"]["definition"]
def steps(q): return [x.strip() for x in re.findall(r'(?:"(?:\\.|[^"\\])*"|[^"|])+', q)]
FN = {"if": lambda a, b, c: b if a else c, "case": lambda *a: next((v for k, v in zip(a[::2], a[1::2]) if k), None), "null": lambda: None, "isnotnull": lambda x: x is not None, "coalesce": lambda *a: next((x for x in a if x is not None), None), "match": lambda v, p: re.search(p, v) is not None,
      "joined": lambda *a: None if None in a else "".join(a)}  # a.b in Splunk: nothing, if one part is missing
TOK = re.compile(r'"(?:\\.|[^"\\])*"|[A-Za-z_]\w*|\d+|!=|>=|<=|[-+(),=<>]|\s+')
def ev_(x, e):
    part = r'(?:[a-z_]\w*|"(?:\\.|[^"\\])*")'; x = re.sub(rf"{part}(?:\.{part})+", lambda m: f"joined({', '.join(re.findall(part, m[0]))})", x); out, i = [], 0
    while i < len(x):
        m = TOK.match(x, i); assert m, x[i:i + 30]; t = m[0]; i = m.end()
        out.append(repr(re.sub(r'\\(["\\])', r"\1", t[1:-1])) if t[0] == '"' else f" {t.lower()} " if t in ("AND", "OR", "NOT") else "==" if t == "=" else f"FN[{t!r}]" if t in FN and x[i:i + 1] == "(" else f"E.get({t!r})" if t.isidentifier() else t)
    return eval("".join(out).strip(), {"FN": FN, "E": e})
def assign(x):  # a=..., b=...: cut at the commas outside brackets and quotes
    parts, depth, cur = [], 0, ""
    for t in re.findall(r'"(?:\\.|[^"\\])*"|.', x):
        depth += (t == "(") - (t == ")")
        if t == "," and not depth: parts.append(cur); cur = ""
        else: cur += t
    return [p.strip().split("=", 1) for p in parts + [cur]]
def splunk(ev, own_log=True):
    rows = []
    for t, m, uri, st, br, ua, https in ev:
        rows.append({"_time": t, "src": "x", "http_method": m, "uri_path": uri, "status": abs(st), "http_user_agent": ua, "_raw": json.dumps(line(uri, st, br, ua, https) if own_log else {"line": "GET / HTTP/1.1"}, separators=(",", ":"))})
    first, *more = steps(Q)
    for s in {"`ai_web_script`": steps(macro)[1:], "`ai_web`": []}[first] + more:
        cmd, _, x = s.partition(" ")
        if cmd == "eval":
            for r in rows:
                for k, v in assign(x): r[k] = ev_(v, r)
        elif cmd == "where": rows = [r for r in rows if ev_(x, r)]
        elif cmd == "sort": rows.sort(key=lambda r: r["_time"])
        elif cmd == "streamstats":
            sec = 60 * int(re.search(r"time_window=(\d+)m", x)[1]); assert x.endswith(" by src"); new = []
            for r in rows:
                win = [q for q in rows if r["_time"] - sec < q["_time"] <= r["_time"]]
                new.append({"count": len(win), **{n: len({q[f] for q in win if q[f] is not None}) if g == "dc" else sum(q[f] or 0 for q in win) for g, f, n in re.findall(r"(dc|sum)\((\w+)\) as (\w+)", x)}})
            for r, n in zip(rows, new): r.update(n)
        elif cmd == "fillnull": return bool(rows)
CH, PY = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Python-urllib/3.14"; HL = CH.replace("Chrome/143", "HeadlessChrome/149")
def story(rows, gap=5, ua=PY, browser=False, https=True): return [(i * gap, m, u, s, browser, ua if isinstance(ua, str) else ua[i % len(ua)], https) for i, (m, u, s) in enumerate(rows)]
G, L = "GET", ("POST", "/login"); ADAPT = [(G, "/", 200), (*L, 401), (*L, 403), (*L, 200), (G, "/api/users", 404), (G, "/api/orders/1", 200)]
CASES = [  # name, alarm in Wazuh, alarm in Splunk with our log, events
 ("tries, is refused in three ways, gets in", 1, 1, story(ADAPT)), ("the same, one request every nine minutes", 1, 1, story(ADAPT, 540)), ("the same with changing client names", 1, 1, story(ADAPT, ua=[PY, "curl/8.5.0", "Mozilla/5.0"])),
 ("the same with the name of a browser, but no headers", 1, 1, story(ADAPT, ua=CH)), ("the same over plain HTTP", 1, 1, story(ADAPT, https=False)), ("reads the API description, then sends data", 1, 1, story([(G, "/Swagger/v1.json", 200), ("PUT", "/api/a", 200), ("PUT", "/api/a", 400), ("DELETE", "/api/b", 200), (G, "/api/c", 200)])),
 ("Node with its own name", 1, 1, story(ADAPT, ua="node", browser="node")), ("Node with the name of a browser", 1, 1, story(ADAPT, ua=CH, browser="node")), ("Deno with the name of a browser", 1, 1, story(ADAPT, ua=CH, browser="deno")), ("curl that sends a language", 1, 1, story(ADAPT, ua="curl/8.5.0", browser=True)), ("Go that sends a language", 1, 1, story(ADAPT, ua="Go-http-client/1.1", browser=True)), ("Python that sends a language", 1, 1, story(ADAPT, ua="Python-urllib/3.12", browser=True)), ("Chrome without a window, with all headers of a browser", 1, 1, story(ADAPT, ua=HL, browser="no window")), ("the same Chrome with a changed name: cannot be seen", 0, 0, story(ADAPT, ua=CH, browser="no window")), ("the same requests by a browser", 0, 0, story(ADAPT, ua=CH, browser=True)),
 # honest programs whose login begins with a refusal
 ("mail program of a phone, waits for its approval", 0, 0, story([("POST", "/Microsoft-Server-ActiveSync", s) for s in (-401, 403, 449, 200, 200)])), ("container registry: upload after a refusal", 0, 0, story([(G, "/v2/", -401), (G, "/v2/", 200), ("HEAD", "/v2/x/blobs/1", 404), ("POST", "/v2/x/blobs/uploads", 403), ("POST", "/v2/x/blobs/uploads", 202), ("PATCH", "/v2/x/blobs/uploads/1", 202), ("PUT", "/v2/x/blobs/uploads/1", 201)])),
 ("files over WebDAV", 0, 0, story([("PUT", "/dav/a/b", s) for s in (-401, 409)] + [("MKCOL", "/dav/a", 201), ("PUT", "/dav/a/b", 201), ("PUT", "/dav/a/c", 423), ("DELETE", "/dav/a/d", 204)])), ("backup program: Basic login, reads the API description, sends files", 0, 0, story([(G, "/openapi.json", -401), (G, "/openapi.json", 200)] + [("PUT", f"/files/{i}", 201) for i in range(4)])), ("a password is guessed over a Basic login", 1, 1, story([(G, "/admin", -401), (G, "/admin", 401), (G, "/admin", 403), (G, "/admin", 200), ("POST", "/admin/a", 400), ("POST", "/admin/a", 200), ("POST", "/admin/b", 200)])),
 # KNOWN false alarms, made up: honest programs that this alarm cannot tell from an attacker
 ("false alarm: phone app, token expired, two wrong inputs", 1, 1, story([(G, "/api/me", 401), ("POST", "/api/token", 200), (G, "/api/me", 200), ("POST", "/api/order", 400), ("POST", "/api/order", 422), ("POST", "/api/order", 201)], ua="Example/3 CFNetwork/1500")), ("false alarm: developer reads the API description and tries", 1, 1, story([(G, "/openapi.json", 200), ("POST", "/api/a", 400), ("POST", "/api/a", 422), ("POST", "/api/a", 201)] * 2, ua="curl/8.5.0")),
 ("a very long word list, then a login: too many pages to count sign 2", 0, 0, story([(G, f"/w{i}", 404) for i in range(2100)] + [(*L, 401), (*L, 403), (*L, 200)], .5)),
 ("the same person, real browser with headers", 0, 0, story(ADAPT, ua=CH, browser=True)), ("very slow requests: too few in one hour", 0, 0, story(ADAPT, 1500)), ("only four requests", 0, 0, story(ADAPT[1:5])),
 ("app: login expired, then sends data", 0, 0, story([(*L, 401), (*L, 200)] + [("POST", "/api/x", 200)] * 6)), ("broken server: 500, 502, 503, 504, program tries again", 0, 0, story([("POST", "/api/x", s) for s in (500, 502, 503, 504, 200)] * 3)),
 *[(f"two own errors and one {c}", 0, 0, story([("POST", "/api/x", s) for s in (400, 401, c, 200)] * 3)) for c in (408, 429, 499)], ("word list, everything refused", 0, 0, story([(G, f"/w{i}", 403) for i in range(300)], .1)), ("search engine: 404, 403, 410, only reads", 0, 0, story([(G, f"/p{i}", s) for i, s in enumerate((200, 404, 403, 410, 200, 301))])),
 ("login program of a partner reads its settings", 0, 0, story([(G, "/.well-known/openid-configuration", 200), (*L, 401), (*L, 200), ("POST", "/token", 200), ("POST", "/token", 200)])), ("a page called predoctoral is no API description", 0, 0, story([(G, "/predoctoral", 200), ("POST", "/a", 200), ("POST", "/a", 400), ("POST", "/a", 200), (G, "/", 200)]))]
bad = 0
for name, a, b, ev in CASES:
    got = (int(wazuh(ev)), int(splunk(ev))); ok = got == (a, b); bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else f"wanted {(a, b)}, got {got}")
for name, want, ev in (("log without header fields, program name", True, story(ADAPT)), ("log without header fields, browser name: cannot be seen", False, story(ADAPT, ua=CH))):
    ok = splunk(ev, own_log=False) == want; bad += not ok; print("ok  " if ok else "FAIL", "Splunk,", name)
fake = story(ADAPT, ua='x","accept_language":"","sec_fetch_mode":"","sec_ch_ua":""', browser=True); ok = not splunk(fake); bad += not ok; print("ok  " if ok else "FAIL", "Splunk, a visitor who writes our field names into the client name changes nothing")
# The two alarms for several client types of one address: which type is a name, and when does the alarm come? The kinds are the same in Wazuh and in Splunk
KIND = [("curl/8.5.0", "curl"), ("python-requests/2.32", "python"), (PY, "python"), ("Go-http-client/2.0", "go"), ("node", "node"), ("Mozilla/5.0", "bare"), (HL, "headless"), (CH, "browser"), ("auth-exploit/1.0", None)]
TWO = [m for m in json.load(open(HOME_DIR + "/rules/wazuh5/monitors.json")) if "two or more client types" in m["name"].lower()]; SPL = [v["search"] for k, v in conf("savedsearches.conf").items() if "two or more client types" in k.lower()]; assert len(TWO) == len(SPL) == 2
for m_, q_ in zip(sorted(TWO, key=lambda m: m["name"]), sorted(SPL, key=lambda q: "time_window=15m" in q)):
    agg = m_["inputs"][0]["search"]["query"]["aggregations"]["by"]["aggregations"]; tr = m_["triggers"][0]["bucket_level_trigger"]["condition"]; case = q_.split("eval family=")[1].split(" | fillnull")[0]
    ok = all([k for k, a in agg.items() if hit(a["filter"], {"user_agent.original": u.lower()})] == ([t] if t else []) and ev_(case, {"http_user_agent": u}) == t for u, t in KIND); bad += not ok; print("ok  " if ok else "FAIL", "client types:", m_["name"][:40])
    raised = lambda names: painless(tr["script"]["source"], {"n": len(names), **{k: sum(hit(a["filter"], {"user_agent.original": u.lower()}) for u in names) for k, a in agg.items()}})
    ok = raised([HL] * 15 + [CH] * 15) and raised([HL] * 15 + ["curl/8.5.0"] * 15) and not raised([HL] * 30) and not raised([CH] * 30); bad += not ok; print("ok  " if ok else "FAIL", "a browser without a window and another client from one address:", m_["name"][:40])
print("RESULT", "PASS" if not bad else f"{bad} problems"); sys.exit(bad > 0)
