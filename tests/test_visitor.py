#!/usr/bin/env python3
"""Suricata behind our own web server: does a finding name the visitor, and can nobody choose the address in it? See tools/visitor.py.
No server needed, some seconds. --engine: also in the real engine of Wazuh 5.0.0, in an own container without a network (docker, 512 MB, about a minute).
The forms of src_ip and http.xff are the ones that the real Suricata 7 and 8 wrote for these requests (invented addresses). Only in_iface is added: it stands in every event of a running Suricata, but not when it reads a file."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, glob, ipaddress, json, random, re, sys, tempfile
sys.path[:0] = [H + "/tools"]
import check_gaps, enable_blocking, read_logs, visitor
LO, LO6, V, V6 = "127.0.0.1", "0000:0000:0000:0000:0000:0000:0000:0001", "198.51.100.7", "2001:db8::7"
CASES = [  # name, src_ip, interface, http.xff (None: no such field), source.ip that must come out
 ("our proxy, one address", LO, "lo", V, V), ("our proxy, no header", LO, "lo", None, LO), ("another address of this computer", "127.8.9.1", "lo", V, V),
 ("from outside, forged header", "203.0.113.9", "eth0", V, "203.0.113.9"), ("from outside, no header", "203.0.113.9", "eth0", None, "203.0.113.9"), ("from outside, header says 127.0.0.1", "203.0.113.9", "eth0", LO, "203.0.113.9"),
 ("forged packet from the network: 127.0.0.1 on eth0", LO, "eth0", V, LO), ("no interface in the event", LO, None, V, LO), ("own address of the server, not loopback", "10.0.0.10", "lo", V, "10.0.0.10"), ("a container", "172.18.0.2", "br-1a2b", V, "172.18.0.2"),
 ("list", LO, "lo", "1.2.3.4, 5.6.7.8", LO), ("list without a blank", LO, "lo", "1.2.3.4,5.6.7.8", LO), ("list, last part wrong", LO, "lo", "1.2.3.4, unknown", LO), ("list from outside", "203.0.113.9", "eth0", "1.2.3.4, 5.6.7.8", "203.0.113.9"),
 ("a word", LO, "lo", "unknown", LO), ("address with a port", LO, "lo", "1.2.3.4:5678", LO), ("number too big", LO, "lo", "999.1.1.1", LO), ("text behind the address", LO, "lo", "1.2.3.4 x", LO), ("signs of JSON", LO, "lo", '1.2.3.4"}', LO), ("empty", LO, "lo", "", LO), ("only a part", LO, "lo", "1.2.3", LO), ("numbers with a zero in front", LO, "lo", "01.2.3.4", LO), ("a line break", LO, "lo", "1.2.3.4\n5.6.7.8", LO), ("a list of JSON", LO, "lo", [V, "1.2.3.4"], LO), ("a number", LO, "lo", 1234, LO),
 ("visitor with IPv6", LO, "lo", V6, V6), ("IPv6 loopback, visitor with IPv4", LO6, "lo", V, V), ("IPv6 loopback, visitor with IPv6", LO6, "lo", V6, V6), ("IPv6 loopback, short form", "::1", "lo", V, V), ("IPv6 loopback, no header", LO6, "lo", None, LO6), ("IPv6 from outside, forged header", "2001:0db8:0000:0000:0000:0000:0000:0009", "eth0", V, "2001:0db8:0000:0000:0000:0000:0000:0009"),
 ("IPv6 in brackets", LO, "lo", "[2001:db8::7]", LO), ("IPv6 with an interface", LO, "lo", "fe80::1%eth0", LO), ("IPv4 written as IPv6", LO, "lo", "::ffff:1.2.3.4", "::ffff:1.2.3.4"), ("IPv6 with two gaps", LO, "lo", "2001::db8::7", LO), ("IPv6 too short", LO, "lo", "1:2", LO)]
def line(src, iface, xff, sig="AISOC ARTEX or related framework names itself in user agent", **more):
    e = {"timestamp": "2026-01-15T10:46:15.000000+0000", "flow_id": 1, **({"in_iface": iface} if iface else {}), "event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": LO, "dest_port": 8081, "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": 9100001, "signature": sig, "severity": 1}, "http": {"hostname": "shop.test", "url": "/x", "http_user_agent": "artex-test", **({} if xff is None else {"xff": xff}), "http_method": "GET"}, "app_proto": "http", "direction": "to_server", **more}
    return json.dumps(e, separators=(",", ":"))
WANT = lambda src, out: {"source.ip": out, "source.nat.ip": src if out != src else None, "tag": out != src}
seen = lambda f: {"source.ip": f.get("source.ip"), "source.nat.ip": f.get("source.nat.ip"), "tag": visitor.VISITOR_TAG in (f.get("tags") or [])}
def main():
    bad = n = 0
    def check(good, text, detail=""):
        nonlocal bad, n; n += 1; bad += not good; print("ok  " if good else "FAIL", text, "" if good else detail)
    B = json.load(open(H + "/rules/wazuh5/bundle.json")); D = read_logs.Decoders(B["decoders"])
    # ---- the pattern against Python's own reader. A wrong address in source.ip would cost the whole event
    r = random.Random(7); one = lambda x: re.search(visitor.ONE_ADDRESS, x) is not None; loop = lambda x: re.search(visitor.LOOPBACK, x) is not None
    def real(x):
        try: ipaddress.ip_address(x); return "%" not in x
        except ValueError: return False
    good = [str(ipaddress.IPv4Address(r.getrandbits(32))) for _ in range(20000)]
    for _ in range(40000): g = [r.choice((0, 0, 0, 1, r.getrandbits(16))) for _ in range(8)]; a = ipaddress.IPv6Address(sum(x << 16 * i for i, x in enumerate(g))); good += [str(a), a.exploded, str(a).upper()]
    good += ["1::", "::1", "::ffff:1.2.3.4", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8"]; good = [x for x in good if x != "::"]; lost = [x for x in good if not one(x)]; check(not lost and not one("::"), f"pattern: {len(good):,} right addresses are all taken. \"::\" is no computer, and is not taken", lost[:4])
    wrong = 0; first = []; taken = 0
    for _ in range(300000):
        x = list(r.choice(good))
        for _ in range(r.choice((1, 1, 2, 3))): i = r.randrange(len(x) + 1); x[i:i + r.choice((0, 1, 1))] = r.choice("0123456789abcdefg:::...,, %[]x")
        x = "".join(x); taken += one(x)
        if one(x) and not real(x): wrong += 1; first.append(x)
    check(not wrong and taken > 1000, f"pattern: 300,000 changed addresses, {taken:,} of them still right, no wrong one is taken", first[:4])
    miss = [x for x in ("127.0.0.1", "127.255.255.254", "::1", LO6) if not loop(x)] + [x for x in ("128.0.0.1", "12.7.0.0", "1270.0.0.1", "10.127.0.1", "::", "::2", "0000:0000:0000:0000:0000:0000:0001:0001", "::ffff:127.0.0.1", "127.0.0.1.example.org") if loop(x)]; check(not miss, "pattern: loopback, and nothing else", miss)
    # ---- the decoders in Python, as tools/check_gaps.py uses them
    for name, src, iface, xff, out in CASES: f = seen(D.fields(line(src, iface, xff))); check(f == WANT(src, out), f"Wazuh, {name}: {out}", f)
    dns = json.dumps({"timestamp": "x", "in_iface": "lo", "event_type": "dns", "src_ip": LO, "dest_ip": "127.0.0.53", "dns": {"queries": [{"rrname": "A.example"}]}}, separators=(",", ":")); f = D.fields(dns); check(f["source.ip"] == LO and f["dns.question.name"] == "a.example" and "tags" not in f, "a DNS lookup on lo stays as it was", f)
    # ---- the searches of Splunk: the text of the condition, run in Python
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",)); cp.optionxform = str; cp.read(H + "/rules/splunk/TA-ai-attack-agents/default/savedsearches.conf"); ids = {s: cp[s]["search"] for s in cp.sections() if "`ai_ids`" in cp[s]["search"]}
    texts = {q[q.index("eval ai_xff="):q.index(" | where ")] for q in ids.values() if "eval ai_xff=" in q}; check(len(ids) == 4 and len(texts) == 1 and all("eval ai_xff=" in q and " by src dest signature" in q for q in ids.values()), "Splunk: all 4 searches for Suricata have the same condition, and count by the address after it", list(ids))
    def splunk(e):
        many = lambda v: v if isinstance(v, list) else [] if v is None else [v]; one_ = lambda v: (many(v) or [None])[0] if len(many(v)) < 2 else many(v)
        F = {"mvdedup": lambda v: one_(list(dict.fromkeys(many(v)))), "mvindex": lambda v, i: (many(v) or [None])[i], "mvcount": lambda v: len(many(v)) or None, "match": lambda v, p: any(re.search(p, str(x)) for x in many(v)), "null": lambda: None, "isnotnull": lambda v: v is not None, "if_": lambda c, a, b: a if c else b}
        for step in texts.copy().pop().split(" | "):
            for part in re.split(r", (?=\w+=(?:if|mv))", step.removeprefix("eval ")):
                name, x = part.split("=", 1); py = "".join(t if t[:1] == '"' else re.sub(r"\bif\(", "if_(", re.sub(r"(?<![=!<>])=(?!=)", "==", t.replace(" AND ", " and "))) for t in re.split(r'("(?:\\.|[^"\\])*")', x)); py = py.replace("'http.xff'", "E.get('http.xff')"); py = re.sub(r"\b(src|in_iface|via|ai_xff)\b", r"E.get('\1')", re.sub(r'"((?:\\.|[^"\\])*)"', lambda m: repr(m[1]), py)); e = {**e, name: eval(py, {**F, "E": e})}
        return e
    for name, src, iface, xff, out in CASES:
        for twice in (False, True):  # a JSON line can give the same value twice
            d = lambda v: [v, v] if twice and isinstance(v, str) else v; e = splunk({"src": d(src), "in_iface": d(iface), "http.xff": d(str(xff) if isinstance(xff, int) else xff)}); got = e["src"][0] if isinstance(e["src"], list) else e["src"]
            if (got, e["via"]) != (out, src if out != src else None): check(False, f"Splunk, {name}{', every value twice' if twice else ''}", (got, e["via"]))
    check(True, f"Splunk: {len(CASES)} cases, each also with every value twice")
    # ---- who acts by this address?
    rules = check_gaps.load_rules(B); block = set(enable_blocking.STRONG); sigs = re.findall(r'msg:"([^"]+)"', "".join(open(p).read() for p in glob.glob(H + "/rules/suricata/*.rules"))); hits = {}
    for s in sigs:
        f = D.fields(line(LO, "lo", V, s))
        for title, level, x in rules:
            if x.match(f): hits.setdefault(title, []).append(s)
    check(len(sigs) >= 25 and sum(map(len, hits.values())) == len(sigs) and all("Suricata" in t or t == "Server gave away a system file" for t in hits) and not block & set(hits), f"the block through Wazuh: none of our {len(sigs)} signatures raises an alert that may block, so a forged header blocks nobody", (block & set(hits), {t: len(x) for t, x in hits.items()}))
    fields = set(D.fields(line(LO, "lo", V))) - {"event.original", "decoder"}; asked = {k.split("|")[0] for x in B["rules"] if x["metadata"]["title"] in block for s in x["detection"].values() if isinstance(s, dict) for k in s}; check(asked and not asked & fields and visitor.VISITOR_TAG not in "".join(enable_blocking.STRONG.values()), "  the two alerts that may block read only fields of the web log, and none of them is in a Suricata event", (asked, fields))
    mon = json.load(open(H + "/rules/wazuh5/monitors.json")) + json.load(open(H + "/rules/wazuh5/monitors-optional.json")); by = [m["name"] for m in mon if '"source.ip"' in json.dumps(m) and any(t in json.dumps(m) for t in hits)]; check(len(by) == 1 and by[0].startswith("High finding") and not any(s.lower().startswith(("waf-denied", "fail2ban-ban")) for s in sigs), "only one alarm groups Suricata events by address: \"High finding\". Each visitor now gets an own group", by)
    # ---- tools/check_gaps.py says the same as Wazuh
    with tempfile.TemporaryDirectory(dir=os.environ.get("AISOC_TMP")) as d:
        p = d + "/eve.json"; open(p, "w").write(line(LO, "lo", V) + "\n" + line("203.0.113.9", "eth0", V) + "\n"); got = check_gaps.judge([(0, "x", p, 1), (0, "x", p, 2)], D, rules); check({x[2] for x in got[0]} == {V, "203.0.113.9"} and set(got[1]) == {V, "203.0.113.9"}, "tools/check_gaps.py names the visitor, and for a forged header the real sender", got[:2])
    if "--engine" in sys.argv:
        src = open(H + "/tests/test_wazuh5.py").read(); ns = {"BUNDLE": B, "HOME_DIR": H}; exec("import atexit, http.client, json, os, shutil, socket, subprocess, sys, tempfile, time, uuid\n" + src[src.index("class Engine:"):src.index("def get(d, path)")], ns); ns["Engine"].NAME = "aixtest-visitor"; eng = ns["Engine"]()
        def flat(o, p=""): return {k2: v2 for k, v in o.items() for k2, v2 in flat(v, f"{p}.{k}" if p else k).items()} if isinstance(o, dict) else {p: o}
        for name, a, iface, xff, out in CASES:
            l = line(a, iface, xff); s, x = eng.post("/logtest", {"space": "test", "queue": 1, "location": "/var/log/eve.json", "event": l, "trace_level": "NONE"}); o = flat(((x.get("result") or {}).get("output")) or {}); py = {k: v for k, v in D.fields(l).items() if k not in ("decoder", "event.original")}
            check(s == 200 and seen(o) == WANT(a, out) and all(o.get(k) == v for k, v in py.items()), f"engine of Wazuh 5.0.0, {name}: {out}, and the same fields as in Python", (s, seen(o), {k: (o.get(k), v) for k, v in py.items() if o.get(k) != v}))
        eng.stop()
    else: print("The engine of Wazuh did NOT run. --engine: with the real decoders, in an own container")
    print("RESULT", "PASS" if not bad else "FAIL", f"{n - bad} of {n}"); return bool(bad)
if __name__ == "__main__": sys.exit(main())
