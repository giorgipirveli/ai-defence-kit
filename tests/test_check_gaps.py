#!/usr/bin/env python3
"""tools/check_gaps.py against a small imitation of Wazuh, with planted gaps. Starts nothing, needs no server. About 20 seconds.
The lines have the real form of our log files (tests/splunk_cases.py). The imitation changes them as the real agent does, and it notes every request, so the test also shows that the program only reads."""
import os, time; os.environ["TZ"] = "Etc/GMT-2"; time.tzset()  # +02:00
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import copy, fnmatch, gzip, json, re, shlex, shutil, subprocess, sys, tempfile
sys.path[:0] = [H + "/tools", H + "/tests"]
import check_gaps as g, splunk_cases as c
from install_wazuh5 import NoAnswer, Stop
W, IN, PWD = c.ns["W"], c.ns["IN"], "example-7731-secret"
DAY = int(time.time()) // 86400 * 86400 - 2 * 3600 - 86400  # a midnight in +02:00, one or two days ago
A, B = DAY - 5400, DAY + 5400  # 22:30 to 01:30
bad = n = 0
def check(good, text, detail=""):
    global bad, n; n += 1; bad += not good; print("  ok  " if good else "  FAIL", text, "" if good else f"\n{detail}")
# ---- one server: what it wrote, and what Wazuh has of it
def web(t, **k): return "nginx.json", json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S+02:00", time.gmtime(t + 7200)), "src_ip": "198.51.100.9", "method": "GET", "uri": "/", "uri_decoded": "/", "args": "", "status": 200, "host": "www.example.org", "http_host": "www.example.org", "protocol": "HTTP/1.1", "ua": "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) Gecko/20100101 Firefox/147.0", "referer": "", "accept_language": "de", "sec_ch_ua": "", "scheme": "https", "sec_fetch_mode": "navigate", "content_type": "", **k})
def syslog(t, text): return "auth.log", time.strftime("%b %e %H:%M:%S", time.localtime(t)) + " web1 " + text  # local time without a zone, as on a real server
def raw(t, macro, e, zone=0): f, line = c.stamp(c.raw(macro, e), t + zone); return {"kern.log": "egress.log"}.get(f, f), line
def falco(t, cmd, k): return "falco.json", json.dumps({"hostname": "web1", "output": "", "output_fields": {"container.name": "host", "evt.time.iso8601": 1768471200345678901 + k, "proc.cmdline": cmd, "proc.exepath": "/usr/bin/bash", "user.name": "alice"}, "priority": "Notice", "rule": "AISOC exec", "source": "syscall", "tags": [], "time": time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(t))}, separators=(",", ":"))
def world():
    """[(time, log file, line)] of three hours"""
    x = []
    for t in range(A, B, 20): x.append((t, *web(t, uri=f"/page{t % 7}")))
    for t in range(A, B, 300): x += [(t, *web(t, uri="/twice"))] * 2  # two equal lines in the same second
    for i, t in enumerate(range(A, B, 60)): x += [(t + 1, *syslog(t + 1, f"sshd-session[{i}]: Accepted publickey for alice from 192.0.2.{i % 200} port 40{i:03} ssh2")), (t + 2, *syslog(t + 2, f"CRON[{i}]: something that no decoder takes {i}"))]
    for i, t in enumerate(range(A, B, 100)): x.append((t + 3, *falco(t + 3, f"bash -c 'ls /srv/{i}'", i)))
    for t in range(A, B, 600): x += [(t + 4, *raw(t + 4, "ai_waf", {"Signature": "waf-denied"}, 7200)), (t + 5, *raw(t + 5, "ai_firewall", {"Signature": "egress-blocked"}, 7200)), (t + 6, "fail2ban.log", time.strftime("%Y-%m-%d %H:%M:%S,000", time.localtime(t + 6)) + " fail2ban.filter         [1]: INFO    [ai-waf] Found 192.0.2.4")]
    for t in range(A, B, 30): x.append((t, "eve.json", json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0200", time.localtime(t)), "event_type": "flow", "src_ip": "192.0.2.4"})))
    return x
ATTACK = lambda t: [(t, *web(t, src_ip="203.0.113.66", uri="/rest/user/login", ua="sqlmap/1.9", args=f"password={PWD}&q=1", accept_language="", sec_fetch_mode="", status=403)), (t + 1, *web(t + 1, src_ip="203.0.113.66", uri=f"/reset/{PWD}aaaaaaaaaaaa/x", ua="sqlmap/1.9", accept_language="", sec_fetch_mode="", status=404)),
                    (t + 2, *raw(t + 2, "ai_waf", {"Signature": "waf-denied-admin-key"}, 7200)), (t + 3, *falco(t + 3, f"bash -c 'mysql -p{PWD} 2>&1 | head -20; echo ---; id'", 9999))]
D = g.Decoders(json.load(open(H + "/rules/wazuh5/bundle.json"))["decoders"])
class Imitation:
    """Answers the questions of check_gaps.py from a list of events"""
    def __init__(s, lines, late=lambda t, i: t + 5 + i % 18, lost=lambda t, f, l: False, agent="web1", fault=None):
        s.asked, s.fault, s.docs = [], fault, []; s.lost = [(t, f, l) for t, f, l in lines if lost(t, f, l)]; twice = set()
        for i, (t, f, l) in enumerate(lines):
            if lost(t, f, l): continue
            own = D.taker(l); at = int(late(t, i) * 1000); add = lambda space, dec: s.docs.append({"agent": agent, "ms": at, "at": f"/var/log/{f}", "space": space, "dec": dec, "text": re.sub(r"(?<=iso8601\":)\d+", lambda m: f"{float(m[0]):.17g}", l)})
            if own: add("custom", [D.root[0], own])
            if "sshd" in l and f == "auth.log": add("standard", ["decoder/syslog/0", "decoder/system-auth/0"])
            if own and f == "egress.log": add("standard", ["decoder/linux-kernel/0"])  # Wazuh stores such a line a second time
        s.docs.sort(key=lambda d: d["ms"])
    def call(s, method, path, body=None, timeout=60):
        s.asked.append((method, path))
        if s.fault == "away": raise NoAnswer("no answer from https://indexer:9200 (Connection refused). Run this script without options to see the current state.")
        if "threatintel-decoders" in path: return 200, {"hits": {"total": {"value": 0}, "hits": []}}
        def fits(d, q):
            (k, v), = q.items()
            if k == "match_all": return True
            if k == "bool": return all(fits(d, x) for x in v["filter"])
            (f, x), = v.items()
            if k == "range": return x["gte"] <= d["ms"] < x["lt"]
            have = {"wazuh.agent.name": d["agent"], "wazuh.protocol.location": d["at"]}[f]; return fnmatch.fnmatchcase(have, x) if k == "wildcard" else have == x
        got = [d for d in s.docs if fits(d, body["query"])]
        if "aggs" in body:
            own = [d for d in s.docs if fits(d, body["aggs"]["own"]["filter"])]; low = lambda ds: {"value": min(d["ms"] for d in ds)}; logs = []
            for at in sorted({d["at"] for d in own}): z = [d for d in own if d["at"] == at]; logs.append({"key": at, "first": low(z), "dec": {"buckets": [{"key": k, "first": low([d for d in z if k in d["dec"]])} for k in sorted({k for d in z for k in d["dec"]})]}})
            return 200, {"_shards": {"failed": 0}, "aggregations": {"names": {"buckets": [{"key": k} for k in {d["agent"] for d in s.docs}]}, "own": {"new": {"value": max((d["ms"] for d in own), default=None)}, "log": {"buckets": logs}}}}
        if body["sort"][0]["@timestamp"] == "desc": got = got[::-1]
        r = {"_shards": {"failed": 1 if s.fault == "half" else 0, "total": 2}, "timed_out": False, "hits": {"total": {"value": len(got)}, "hits": [{"sort": [d["ms"] * 10 ** 6], "_source": {"event": {"original": d["text"]}, "wazuh": {"protocol": {"location": d["at"]}, "space": {"name": d["space"]}}}} for d in got[:body["size"]]]}}
        return 200, r
def write(d, lines, turn=False):
    """The log files. turn: changed at midnight, the older part is packed"""
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    for f in {x[1] for x in lines}:
        parts = {"": [x for x in lines if x[1] == f and (not turn or x[0] >= DAY)], ".1.gz": [x for x in lines if x[1] == f and turn and x[0] < DAY]}
        for end, z in parts.items():
            if z or not end: (gzip.open if end else open)(f"{d}/{f}{end}", "wt").write("".join(x[2] + "\n" for x in sorted(z, key=lambda x: x[0])))
def run(lines, w, *more, now=B + 3600, turn=False, files=None):
    write(T, lines, turn); text = []; code = g.main(["--agent", "web1", "--from", time.strftime("%Y-%m-%d %H:%M", time.localtime(A)), "--to", time.strftime("%Y-%m-%d %H:%M", time.localtime(B)), *more, *(files or [T])], w=w, now=now, out=text.append); return code, "\n".join(text)
number = lambda out: int((re.search(r"MISSING: ([\d,]+) line", out) or [0, "0"])[1].replace(",", "")); hm = lambda t: time.strftime("%H:%M:%S", time.localtime(t)); ALL_GOOD = "Nothing is missing"
T = tempfile.mkdtemp(prefix="check-gaps-", dir=os.environ.get("AISOC_TMP")) + "/logs"; g.PAGE = 400  # small pages, so that reading in many steps is tested too
def tests():
    L = world(); judged = sum(D.taker(l) is not None or "sshd" in l for _, _, l in L)
    code, out = run(L, w := Imitation(L)); check(code == 0 and ALL_GOOD in out and f"{judged:,} of {judged:,}" in out, f"nothing is missing: end 0, all {judged:,} lines found, and {len(L) - judged:,} lines that no decoder takes do not count", out)
    check(all(m == "POST" and p.split("?")[0].endswith("/_search") for m, p in w.asked), f"the program only reads: {len(w.asked)} requests, all of them searches", w.asked[:9])
    # a whole minute, with an attack in it
    t = DAY - 3000; X = L + ATTACK(t + 10); gone = lambda a, b: lambda x, f, l: a <= x < b; w = Imitation(X, lost=gone(t, t + 60)); lost = [x for x in w.lost if D.taker(x[2]) or "sshd" in x[2]]; code, out = run(X, w)
    check(code == 1 and number(out) == len(lost) and f"{hm(min(x[0] for x in lost))} to {hm(max(x[0] for x in lost))}" in out, f"a whole minute: end 1, exactly {len(lost)} lines, with the right seconds", out)
    levels = re.findall(r"^  ([A-Z]{3,}) +(\S.*)$", out, re.M); rank = [("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL").index(x) for x, _ in levels]; check(rank == sorted(rank) and levels[0][0] == "HIGH" and "Administrator key" in levels[0][1] and any("Security scanner names itself" in x for _, x in levels), "the rules that would have hit, the high ones first", levels)
    check("203.0.113.66" in out and "/rest/user/login" in out and hm(t + 10) in out, "with address, path and time", out)
    check(PWD.lower() not in out.lower() and "/reset/.../x" in out and "password" not in out.lower() and "mysql" not in out and "q=1" not in out, "no password, no parameters, no command, also no secret part of a path", out)
    # single lines
    one = next(x for x in L if x[1] == "nginx.json" and x[0] == A + 4000); code, out = run(L, Imitation(L, lost=lambda *x: x == one)); check(code == 1 and number(out) == 1 and hm(one[0]) in out and "nginx.json 1 of" in out, "one single line", out)
    seen = []; two = lambda t, f, l: "/twice" in l and t == A + 3000 and not seen.append(1) and len(seen) % 2 == 1
    w = Imitation(L); k = next(i for i, d in enumerate(w.docs) if "/twice" in d["text"] and d["text"] == next(l for t, f, l in L if t == A + 3000 and "/twice" in l)); del w.docs[k]; code, out = run(L, w); check(code == 1 and number(out) == 1, "one of two equal lines", out)
    pair = raw(A + 3200, "ai_firewall", {"Signature": "egress-blocked"}, 7200); X = L + [(A + 3200, *pair)] * 2; w = Imitation(X); k = [i for i, d in enumerate(w.docs) if d["text"] == pair[1]]; [w.docs.pop(i) for i in sorted([next(i for i in k if w.docs[i]["space"] == s) for s in ("custom", "standard")], reverse=True)]; code, out = run(X, w); check(len(k) == 4 and code == 1 and number(out) == 1, "one of two equal lines that Wazuh stores in two places: the second place does not hide it", out)
    w = Imitation(L, late=lambda t, i: t // 60 * 60 + 70); check(len(list(g.events(w, "web1", A - 3600, B + 3600))) == len(w.docs), f"many events in the same moment, over {len(w.docs) // g.PAGE + 1} pages: each is read once")
    # one file only
    code, out = run(L, w := Imitation(L, lost=lambda t, f, l: f == "falco.json" and A + 2000 <= t < A + 4000)); check(code == 1 and number(out) == len(w.lost) == 20 and "nginx.json 0" not in out and re.search(r"falco.json 1 of 1\b|falco.json 20 of 20", out), "one file only: 20 lines of Falco", out)
    # the end of a stop: the last 20 seconds of all files, the agent sends the time without a manager later
    s = A + 5000; late = lambda t, i: s + 200 + i * .001 if s <= t < s + 180 else t + 5; w = Imitation(L, late=late, lost=gone(s - 20, s)); lost = [x for x in w.lost if D.taker(x[2]) or "sshd" in x[2]]; code, out = run(L, w); check(code == 1 and number(out) == len(lost) and "in 1 gap" in out, f"a stop: only the {len(lost)} lines of the 20 seconds before it, not the ones that came later", out)
    # no connection for two hours: everything arrives together. That is no wrong clock
    code, out = run(L, Imitation(L, late=lambda t, i: max(t + 5, A + 9000) + i * .001)); check(code == 0 and "clock" not in out, "the agent was cut off for more than two hours and sent everything later: nothing is missing", out)
    code, out = run(L, Imitation(L, late=lambda t, i: B + 1800 + i * .001 if t > B - 1500 else t + 5)); check(code == 0 and ALL_GOOD in out, "lines that came only half an hour after the end of the time: found too", out)
    # clocks
    for by, text in ((-3600, "1 h ahead"), (3600, "1 h behind")):
        code, out = run(L, Imitation(L, late=lambda t, i: t + by + 5)); early = [x for x in L if not A <= x[0] + by < B]; check(code == 0 and f"clock of this server is {text}" in out, f"the clock of the server is {text}: said, and nothing is missing", out)
        code, out = run(L, Imitation(L, late=lambda t, i: t + by + 5, lost=lambda t, f, l: f == "nginx.json" and t == A + 5400)); check(code == 1 and number(out) == len([x for x in L if x[1] == "nginx.json" and x[0] == A + 5400]) and hm(A + 5400 + by) in out, "  with a gap: found, shown in the right time", out)
    code, out = run(L, Imitation(L))
    check(re.search(r"auth.log .*time zone of this file: \+02:00", out), "auth.log names no time zone: the program finds it out by itself", out)
    # the log file changed at midnight
    code, out = run(L, Imitation(L), turn=True, files=[T + "/nginx.json", T + "/auth.log"]); check(code == 0 and ALL_GOOD in out, "log files changed at midnight: the older, packed file next to it is read too", out)
    w = Imitation(L, lost=lambda t, f, l: f == "nginx.json" and abs(t - DAY) <= 40); code, out = run(L, w, turn=True); check(code == 1 and number(out) == len(w.lost) and "in 1 gap" in out, f"  a gap over midnight: one gap with {len(w.lost)} lines", out)
    write(T, L, True); os.remove(T + "/nginx.json.1.gz"); text = []; code = g.main(["--agent", "web1", "--from", time.strftime("%Y-%m-%d %H:%M", time.localtime(A)), "--to", time.strftime("%Y-%m-%d %H:%M", time.localtime(B)), T + "/nginx.json"], w=Imitation(L), now=B + 3600, out=text.append); out = "\n".join(text); check(code == 2 and "Give the older file too" in out and ALL_GOOD not in out, "  without the older file: it says so, end 2", out)
    # the last three minutes
    now = B; code, out = run(L, Imitation(L, lost=gone(B - 150, B)), now=now); check(code == 0 and "may still be on the way" in out, "the last 3 minutes do not count", out)
    code, out = run(L, Imitation(L, lost=gone(B - 300, B)), now=now); check(code == 1 and "may still be on the way" in out, "  older ones do", out)
    # --last, for a run every hour
    text = []; write(T, L); lost = lambda t, f, l: f == "falco.json" and (B - 7200 <= t < B - 7000 or t < A + 200); w = Imitation(L, lost=lost); code = g.main(["--agent", "web1", "--last", "2", T], w=w, now=B, out=text.append); out = "\n".join(text); check(code == 1 and number(out) == sum(x[0] >= B - 7200 for x in w.lost) == 2, "--last 2: only the last two hours", out)
    for bad_ in (["--last", "0"], ["--last", "2", "--from", "2026-01-15 05:30"]): text = []; code = g.main(["--agent", "web1", *bad_, T], w=w, now=B, out=text.append); check(code == 2 and "COULD NOT CHECK" in text[0], f"{' '.join(bad_)}: end 2, not a wrong answer", text)
    # what cannot be checked
    for fault, word in (("away", "no answer from"), ("half", "could not read all of its data")): code, out = run(L, Imitation(L, fault=fault)); check(code == 2 and "COULD NOT CHECK" in out and word in out and "does not mean" in out and ALL_GOOD not in out, f"Wazuh: {word}: end 2, and never \"nothing is missing\"", out)
    code, out = run(L, Imitation(L, agent="web2")); check(code == 2 and "It knows: web2" in out, "a wrong name of the server: end 2, with the names that Wazuh knows", out)
    code, out = run(L, Imitation(L), files=[T, T + "/gone.log"]); check(code == 2 and "gone.log" in out and ALL_GOOD not in out, "a log file that is not there: end 2", out)
    if os.geteuid():
        write(T, L); os.chmod(T + "/auth.log", 0); text = []; code = g.main(["--agent", "web1", "--from", time.strftime("%Y-%m-%d %H:%M", time.localtime(A)), "--to", time.strftime("%Y-%m-%d %H:%M", time.localtime(B)), T], w=Imitation(L), now=B + 3600, out=text.append); out = "\n".join(text); os.chmod(T + "/auth.log", 0o600); check(code == 2 and "Permission denied" in out and ALL_GOOD not in out, "a log file that may not be read: end 2", out)
    # a log file that is new for Wazuh, and one that never came
    code, out = run(L, Imitation(L, lost=lambda t, f, l: f == "falco.json" and t < A + 5000)); check(code == 2 and number(out) == 0 and re.search(r"falco.json: 50 lines from before", out), "a log file that Wazuh got only later: not called missing, but said, end 2", out)
    code, out = run(L, Imitation(L, lost=lambda t, f, l: f == "falco.json")); check(code == 2 and "Wazuh never got a line of this file" in out and ALL_GOOD not in out, "a log file that never came: end 2", out)
    # the decoders in Python
    d = copy.deepcopy(json.load(open(H + "/rules/wazuh5/bundle.json"))["decoders"]); d[1]["normalize"][0]["map"].append({"x": "new_function($event.original)"})
    try: g.Decoders(d); check(False, "a new function in a decoder must stop the program")
    except g.Unknown as e: check("new_function" in str(e), "a new function in our decoders stops the program with its name", e)
    e = D.fields(web(DAY, uri="/A", args="Q=" + "x" * 2500, ua="node", sec_fetch_mode="", accept_language="*")[1]); check(e["url.path"] == "/a" and "".join(e["url.query"]).startswith("q=xxx") and "too-long" in e["tags"] and "headers-empty" in e["tags"] and all(len(x) <= 1000 for x in e["url.query"]), "small letters, tags and pieces as in Wazuh", {k: v for k, v in e.items() if k != "event.original"})
    check(D.taker("2026/01/15 02:11:02 [error] 7#7: *1 open() \"/x\" failed, request: \"GET /egress-blocked HTTP/1.1\"") is None, "an ordinary error line with words of ours in it is not taken")
BUNDLE = json.load(open(H + "/rules/wazuh5/bundle.json")); KIT = BUNDLE["integration"]["metadata"]["title"]
FITS, KEEP = {}, []  # which rule fits which event: calculated once for the whole test
class Store:
    """A small Wazuh with events, rules, detectors and findings. gone(t, title, server): this finding was never made"""
    def __init__(s, rows, gone=lambda t, title, server: False, agent=lambda i: "web1", dated=A - 86400, change=lambda s: None, fault=None):
        s.asked, s.fault, s.cap = [], fault, 9; iso = lambda x: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(x)); title = lambda r: r["metadata"]["title"]
        s.rules = [{**copy.deepcopy(r), "id": f"r{i}", "metadata": {**r["metadata"], "date": iso(dated), "modified": iso(dated)}} for i, r in enumerate(BUNDLE["rules"])]; ids = {title(r): r["id"] for r in s.rules}
        s.dets = [{"name": KIT + d["suffix"], "detector_type": KIT, "enabled": True, "enabled_time": (dated + 60) * 1000, "last_update_time": (dated + 60) * 1000, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "inputs": [{"detector_input": {"indices": [d["index"]], "custom_rules": [{"id": ids[x]} for x in d["rules"]]}}]} for d in BUNDLE["detectors"]]
        s.dets.append({"name": "linux", "detector_type": "linux", "enabled": False, "schedule": {}, "inputs": [{"detector_input": {"indices": ["wazuh-events-v5-system-activity"], "custom_rules": []}}]})
        change(s); s.events, s.found = [], []; R = {r["id"]: (title(r), g.Rule(title(r), det=r["detection"], exact=True)) for r in s.rules if set(r["detection"]) - {"strange"} == set(r["detection"])}
        for i, (t, index, e) in enumerate(rows):
            KEEP.append(e); fits = lambda k: FITS[k["id"], id(e)] if (k["id"], id(e)) in FITS and k["id"] != "own1" else FITS.setdefault((k["id"], id(e)), R[k["id"]][1].match(e)); mine = {R[k["id"]][0] for d in s.dets if d["detector_type"] == KIT and d["inputs"][0]["detector_input"]["indices"] == [index] for k in d["inputs"][0]["detector_input"]["custom_rules"] if k["id"] in R and fits(k)}
            e = {**e, "wazuh.agent.name": agent(i)}; s.events.append({"_id": f"e{i}", "ms": int(t * 1000), "index": index, "e": e})
            for x in mine:
                if not gone(t, x, agent(i)): s.found.append({"ms": int(t * 1000), "index": index.replace("events", "findings"), "event.doc_id": f"e{i}", "wazuh.rule.title": x})
        s.events.sort(key=lambda x: x["ms"])
    def call(s, method, path, body=None, timeout=60):
        s.asked.append((method, path)); at = path.split("?")[0]
        if s.fault and s.fault in at: return 403, {"error": {"reason": "no permissions"}, "status": 403}
        def tree(e):
            out = {}
            for k, v in e.items():
                d = out; *p, last = k.split(".")
                for x in p: d = d.setdefault(x, {})
                d[last] = v
            return out
        def answer(hits, n=None): return 200, {"_shards": {"failed": 0}, "timed_out": False, "hits": {"total": {"value": len(hits) if n is None else n}, "hits": hits}}
        wrap = lambda docs, key: answer([{"_id": f"x{i}", "_source": {key: d}} for i, d in enumerate(docs)])
        if at.endswith("rules/_search"): return wrap(s.rules, "document")
        if at.endswith("integrations/_search"): return wrap([{"id": "i1", "metadata": {"title": KIT}, "rules": [r["id"] for r in s.rules]}], "document")
        if at.endswith("detectors/_search"): return wrap(s.dets, "detector")
        index = at.split("/")[1]
        if "findings" in index:
            mine = [x for x in s.found if x["index"] == index]
            if "aggs" in body: return 200, {"_shards": {"failed": 0}, "aggregations": {"old": {"value": min((x["ms"] for x in mine), default=None)}}}
            want = set(body["query"]["bool"]["filter"][0]["terms"]["event.doc_id"]); mine = [x for x in mine if x["event.doc_id"] in want]; return answer([{"_source": tree({k: x[k] for k in body["_source"]})} for x in mine[:s.cap]], len(mine))
        *who_, when_ = body["query"]["bool"]["filter"]; r = when_["range"]["@timestamp"]; name = who_[0]["term"]["wazuh.agent.name"] if who_ else None
        got = [x for x in s.events if x["index"] == index and r["gte"] <= x["ms"] < r["lt"] and name in (None, x["e"]["wazuh.agent.name"])]; return answer([{"_id": x["_id"], "sort": [x["ms"] * 10 ** 6], "_source": tree({k: v for k, v in x["e"].items() if k in body["_source"]})} for x in got[:body["size"]]], len(got))
def judged_tests():
    SEC, SYS = "wazuh-events-v5-security", "wazuh-events-v5-system-activity"; g.PAGE = 100; rows = [(t + 5, SEC, e) for t, f, l in world()[::4] + [x for k in range(9) for x in ATTACK(A + 900 + k * 700)] if (e := D.fields(l))]
    word = lambda e: re.search(r"([\d,]+) of ([\d,]+) findings are there", e); all_ok = "Our rules looked at every event"
    def run2(w, *more, now=B + 3600): text = []; code = g.main(["--judged", "--from", time.strftime("%Y-%m-%d %H:%M", time.localtime(A)), "--to", time.strftime("%Y-%m-%d %H:%M", time.localtime(B)), *more], w=w, now=now, out=text.append); return code, "\n".join(text)
    missing = lambda out: tuple(int(x.replace(",", "")) for x in re.search(r"NOT JUDGED: ([\d,]+) events? .* but ([\d,]+) finding", out).groups()) if "NOT JUDGED" in out else (0, 0)
    w = Store(rows); code, out = run2(w); check(code == 0 and all_ok in out and word(out) and word(out)[1] == word(out)[2] == f"{len(w.found):,}" and len(w.found) > 50, f"every finding is there: end 0, {len(w.found)} findings for {len(rows):,} events, in pages of {g.PAGE}", out)
    check(all(m == "POST" and p.split("?")[0].endswith("/_search") for m, p in w.asked), f"--judged only reads: {len(w.asked)} requests, all of them searches", w.asked[:9])
    # a minute without any finding, and one single finding
    t = A + 1600; lost = lambda x, *_: t <= x < t + 60; w = Store(rows, gone=lost); full = Store(rows); gone = [x for x in full.found if lost(x["ms"] / 1000)]; ev = {x["event.doc_id"] for x in gone}; code, out = run2(w)
    check(code == 1 and missing(out) == (len(ev), len(gone)) and "in 1 gap" in out and hm(min(x["ms"] for x in gone) / 1000) in out and all_ok not in out and "Check some minutes again" in out, f"a minute in which no rule worked: end 1, exactly {len(gone)} findings of {len(ev)} events, with the time", out)
    levels = [x for x in re.findall(r"^  (HIGH|MEDIUM|LOW) ", out, re.M)]; check(levels and levels == sorted(levels, key=("HIGH", "MEDIUM", "LOW").index) and "web1, address 203.0.113.66" in out, "  the serious rules first, with server and address", out)
    check(PWD.lower() not in out.lower() and "/reset/.../x" in out and "mysql" not in out, "  no password, no command, no secret part of a path", out)
    title = "Security scanner names itself"; first = next(x["ms"] / 1000 for x in full.found if x["wazuh.rule.title"] == title); code, out = run2(Store(rows, gone=lambda x, n, _: n == title and abs(x - first) < .5)); check(code == 1 and missing(out)[1] >= 1 and out.count("First: event") == 1 and title in out, "one rule did not look, the others did: only this rule is named", out)
    # a rule that is newer than the event is no fault. The same gap after its date is one
    def newer(s):
        for r in s.rules:
            if r["metadata"]["title"] == title: r["metadata"]["modified"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(A + 3000))
        s.dets[0]["last_update_time"] = (A + 3300) * 1000
    old = lambda x, n, _: n == title and x < A + 3300; code, out = run2(Store(rows, gone=old, change=newer)); check(code == 0 and "newer than the event. That is no fault" in out and title in out and all_ok in out, "a rule that is newer than the event: said, but no fault, end 0", out)
    code, out = run2(Store(rows, gone=lambda x, n, _: n == title, change=newer)); after = sum(x["wazuh.rule.title"] == title and x["ms"] / 1000 >= A + 3300 + 180 for x in full.found); check(code == 1 and missing(out)[1] == after > 0 and "no fault" in out, f"  still missing after its date: end 1, {after} findings", out)
    # detectors
    def off(s): s.dets[0]["enabled"] = False
    code, out = run2(Store(rows, gone=lambda x, *_: x > A + 5000, change=off)); check(code == 1 and "web-network is switched off" in out and all_ok not in out, "a detector is switched off, and events came since then: end 1", out)
    quiet = [x for x in rows if x[2].get("source.ip") == "198.51.100.9" and "/page" in str(x[2].get("url.path"))]; code, out = run2(Store(quiet, change=off)); check(code == 2 and "switched off" in out and "fits one of our rules" not in out, "  no event fits a rule: end 2, never \"all is well\"", out)
    def away(s): del s.dets[1]
    code, out = run2(Store(rows, change=away)); check(code == 2 and "agents-server is not there" in out and all_ok not in out, "a detector was deleted: end 2, with its name", out)
    def late(s): s.dets[0]["enabled_time"] = (A + 4000) * 1000
    code, out = run2(Store(rows, gone=lambda x, n, _: x < A + 4000 and n in BUNDLE["detectors"][0]["rules"], change=late)); check(code == 2 and "works since then" in out and "oldest finding" not in out and all_ok not in out, "a detector that was switched off and is on again: end 2, with the time", out)
    def none(s): s.dets[:] = s.dets[-1:]
    code, out = run2(Store(rows, change=none)); check(code == 2 and "no detector of our kit" in out, "no detector of ours: end 2", out)
    # rules that the owner left out
    def left(s):
        i = next(r["id"] for r in s.rules if r["metadata"]["title"] == title); u = s.dets[0]["inputs"][0]["detector_input"]; u["custom_rules"] = [x for x in u["custom_rules"] if x["id"] != i]
    code, out = run2(Store(rows, change=left)); check(code == 0 and "1 rule of our kit is switched off or in no detector" in out and title in out, "a rule that the owner took out of the detector: named, end 0", out)
    def disabled(s): next(r for r in s.rules if r["metadata"]["title"] == title)["enabled"] = False
    code, out = run2(Store(rows, gone=lambda x, n, _: n == title, change=disabled)); check(code == 0 and "switched off or in no detector" in out and title in out, "a rule that the owner switched off: the same", out)
    def odd(s): s.rules.append({"id": "own1", "level": "low", "metadata": {"title": "Rule of the owner"}, "detection": {"a": {"source.ip|cidr": "192.0.2.0/24"}, "condition": "a", "strange": 1}}); s.dets[0]["inputs"][0]["detector_input"]["custom_rules"].append({"id": "own1"})
    code, out = run2(Store(rows, change=odd)); check(code == 2 and "cannot calculate 1 rules: Rule of the owner" in out, "a rule in our detector that this program cannot calculate: end 2, with its name", out)
    # young events, long texts, other index
    now = B; young = lambda x, *_: x > B - 170; code, out = run2(Store(rows + [(B - 60, SEC, D.fields(ATTACK(B - 60)[0][2]))], gone=young), now=now); check(code == 0 and "may still come" in out, "events of the last 3 minutes: a finding may still come, end 0", out)
    long_ = {"process.command_line": "bash -c 'x 2>&1 | head -20; echo ---; id' " + "y" * 4097}; code, out = run2(Store(rows + [(A + 999, SEC, long_)])); check(code == 0 and "1 event holds a text that is too long" in out, "a text that Wazuh does not search: no finding is expected, and it is said", out)
    cmd = D.fields(falco(A + 50, "systemctl mask auditd", 1)[1]); have = len(Store([(A + 50, SEC, cmd)]).found); code, out = run2(Store(rows + [(A + 50, SYS, cmd)])); check(have and code == 0 and re.search(r"agents-windows +\d+ +1 +0 +0 +0", out), "a command in an index where its rule does not look: not called missing", out)
    # rights and names
    for fault, where in (("findings", "read the findings"), ("detectors", "detectors"), ("threatintel-rules", "threatintel-rules")): code, out = run2(Store(rows, fault=fault)); check(code == 2 and "COULD NOT CHECK" in out and "needs more rights" in out and where in out and all_ok not in out, f"this user may not read {fault}: end 2, with the name", out)
    code, out = run2(Store(rows, gone=lambda *_: True)); check(code == 2 and "no finding at all" in out and "NOT JUDGED" not in out, "Wazuh shows no finding at all: end 2 with the question about rights, not a long list", out)
    half = lambda i: "web1" if i % 2 else "web2"; w = Store(rows, agent=half, gone=lambda x, n, a: a == "web2" and t <= x < t + 60); code, out = run2(w); check(code == 1 and "web2 " in out and not re.search(r"to \d\d:\d\d:\d\d +web1", out), "two servers, a gap in one: only this one is named", out); check(run2(w, "--agent", "web1")[0] == 0 and run2(w, "--agent", "web2")[0] == 1, "  --agent takes one of them")
    code, out = run2(Store([])); check(code == 2 and "has no event" in out, "no event at all: end 2", out)
    # both questions in one run
    class Both:
        def __init__(s, a, b): s.a, s.b = a, b
        def call(s, m, p, *x, **k): return (s.a if "wazuh-events-v5-*" in p or "threatintel-decoders" in p else s.b).call(m, p, *x, **k)
    L = world(); write(T, L); one = next(x for x in L if x[1] == "nginx.json" and x[0] == A + 4000)
    for lines, w2, end in ((lambda *x: False, Store(rows), 0), (lambda *x: x == one, Store(rows), 1), (lambda *x: False, Store(rows, gone=lost), 1), (lambda *x: False, Store(rows, fault="findings"), 2)): code, out = run2(Both(Imitation(L, lost=lines), w2), "--agent", "web1", T); check(code == end and "log file " in out and "Did our rules look" in out or end == 2 == code and "COULD NOT CHECK" in out, f"log files and --judged together: end {end}", out)
    for bad_ in ([], [T]):
        try: g.main(bad_, w=Store([]), now=B); check(False, "must stop")
        except SystemExit as e: check(e.code == 2, f"{'log files without --agent' if bad_ else 'no log files and no --judged'}: end 2")
def guide():
    """The commands in docs/install-wazuh5.md must work as they stand there"""
    doc = open(H + "/docs/install-wazuh5.md").read(); d = os.path.dirname(T); sh = lambda c, **e: subprocess.run(["sh", "-c", c], capture_output=True, text=True, cwd=d, timeout=60, env={"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1", **e})
    # the command that shows entries without only-future-events
    awk = re.search(r"(?m)^awk .*ossec\.conf$", doc)[0].replace("/var/ossec/etc/ossec.conf", "ossec.conf"); ok1 = "  <localfile>\n    <only-future-events max-size=\"500MB\">no</only-future-events>\n    <location>/good1</location>\n  </localfile>\n"; ok2 = "<localfile><only-future-events>no</only-future-events><location>/good2</location></localfile>\n"
    wrong = "  <localfile>\n    <location>/bad1</location>\n  </localfile>\n<localfile><location>/bad2</location><only-future-events>yes</only-future-events></localfile>\n"
    open(d + "/ossec.conf", "w").write("<ossec_config>\n" + ok1 + wrong + ok2 + "</ossec_config>\n"); r = sh(awk); check(r.returncode == 0 and re.findall(r"/(?:good|bad)\d", r.stdout) == ["/bad1", "/bad2"], "guide: the awk command shows exactly the entries without the setting", r)
    open(d + "/ossec.conf", "w").write("<ossec_config>\n" + ok1 + ok2 + "</ossec_config>\n"); r = sh(awk); check(r.returncode == 0 and not r.stdout.strip(), "  and nothing if all have it", r)
    # the file for cron
    cron = re.search(r"(?ms)^MAILTO=.*?^```", doc)[0].splitlines()[:-1]; env = dict(x.split("=", 1) for x in cron[:-1]); m = re.fullmatch(r"\d+ \* \* \* \* gaps (.*)", cron[-1]); cmd = m[1]; check("%" not in cmd and "admin" not in env["WAZUH_USER"], "guide: the line for cron has no sign that cron reads in its own way", cmd)
    write(T, world()); ca = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt") if os.path.exists(p)), None); q = shlex.quote; cmd = cmd.replace("/var/lib/check-gaps", q(d)).replace("/srv/logs/web1", q(T))
    if ca: r = sh(cmd.replace("/opt/ai-defence-kit", q(H)), **{**env, "WAZUH_CA": ca, "WAZUH_URL": "https://127.0.0.1:9"}); check("COULD NOT CHECK: no answer from" in r.stdout and "Traceback" not in r.stdout and open(d + "/web1.txt").read() == r.stdout, "  Wazuh does not answer: there is something to send, and the same is in the file", r)
    more = re.search(r"(?m)^\d+ \* \* \* \* gaps (.*--judged.*)$", doc)[1]; r = sh(more.replace("/var/lib/check-gaps", q(d)).replace("/opt/ai-defence-kit", q(H)), **{k: v for k, v in env.items() if k != "WAZUH_URL"}); check("%" not in more and "WAZUH_URL is not set" in r.stdout and "our rules looked at every event" in r.stdout, "guide: the line for --judged starts the check", r)
    os.makedirs(d + "/kit/tools"); tool = d + "/kit/tools/check_gaps.py"
    for code, mail in ((0, ""), (1, "text\n"), (2, "text\n")): open(tool, "w").write(f"print('text'); raise SystemExit({code})"); r = sh(cmd.replace("/opt/ai-defence-kit", q(d + "/kit")), **env); check(r.stdout == mail and open(d + "/web1.txt").read() == "text\n", f"  end {code}: {'a mail' if mail else 'no mail'}", r)
try: tests(); judged_tests(); guide()
finally: shutil.rmtree(os.path.dirname(T), ignore_errors=True)
print("RESULT", "PASS" if not bad else "FAIL", f"{n - bad} of {n}"); sys.exit(bool(bad))
