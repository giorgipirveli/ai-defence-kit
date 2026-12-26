#!/usr/bin/env python3
"""tools/check_silence.py against a small imitation of Wazuh. It plays whole weeks minute by minute: servers, agents, programs, logs, restarts and an attacker with root. Starts no server and needs none. About 20 seconds.
The lines have the real form and go through our own decoders (tools/read_logs.py). The sign of life comes from the real command in protect/watchdog/cron-ai-alive, with a stand-in for systemctl and logger.
The imitation answers the real questions of the program from its events, so a wrong field name or time in a question shows up. With real programs: tests/test_alive_live.py (cron, journal, systemd and the log reader of the agent) and tests/test_send_alarms_live.py (the roles of step 3 and --tell on a real Wazuh indexer).

  test_check_silence.py              all checks
  test_check_silence.py --mistakes   also puts mistakes into the program, one by one. The checks must notice each of them. About 5 minutes"""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, contextlib, glob, io, json, re, shlex, stat, subprocess, sys, tempfile, time
sys.path[:0] = [H + "/tools", H + "/tests"]
import check_silence as cs, install_wazuh5 as iw, send_alarms as sa, splunk_cases as sc
from read_logs import Decoders
from sigma_eval import Rule
bad = total = 0; LOUD = True
def ok(name, good, note=""):
    global bad, total; total += 1; bad += not good
    if LOUD: print("ok  " if good else "FAIL", name, "" if good else "\n      " + str(note)[-900:])
BUNDLE = json.load(open(H + "/rules/wazuh5/bundle.json")); D = Decoders(BUNDLE["decoders"]); RULES = [Rule(r["metadata"]["title"], det=r["detection"], exact=True) for r in BUNDLE["rules"]]
MIN, DAY = 60, 86400; START = 1798761600  # 2027-01-01 00:00 UTC, a Friday

# ---- the sign of life: the real line of cron, run by a real shell
CRON = open(H + "/protect/watchdog/cron-ai-alive").read(); JOB = [l for l in CRON.splitlines() if l.startswith("*/5 ")]
def alive(units):
    """What the line of cron gives to logger, when these units are active: (name, text)"""
    with tempfile.TemporaryDirectory() as t:
        put = lambda n, x: (open(f"{t}/{n}", "w").write("#!/bin/sh\n" + x), os.chmod(f"{t}/{n}", 0o755))
        put("systemctl", 'echo "$@" > %s/asked\ncat <<X\n%s\nX\n' % (t, "\n".join(f"{u} loaded active running Some words. More" for u in units))); put("logger", 'for x in "$@"; do echo "$x"; done > %s/said\n' % t)
        r = subprocess.run(["/bin/sh", "-c", JOB[0].split(None, 6)[6]], env={"PATH": t + ":/usr/bin:/bin"}, capture_output=True, text=True); said = open(t + "/said").read().splitlines(); return said[:-1], said[-1], open(t + "/asked").read(), r.stderr
UNITS = ["fail2ban.service", "falco-modern-bpf.service", "ai-watchdog.timer", "ai-watchdog.service", "egress-guard.service"]; options, TEXT, asked, err = alive(UNITS)
ok("cron file: one line, every 5 minutes, as root, no % (cron would cut the line there), and a line at the end", len(JOB) == 1 and JOB[0].split()[5] == "root" and "%" not in JOB[0] and CRON.endswith("\n"), JOB)
ok("the command names each service once, without its ending", TEXT.strip() == "ai-watchdog-ok item=alive up: ai-watchdog egress-guard fail2ban falco-modern-bpf" and options == ["-i", "-t", "ai-watchdog"] and not err, (TEXT, options, err))
ok("it asks for running services and timers, and changes nothing", asked.startswith("list-units ") and "--state=active" in asked and "falco*" in asked, asked)
JOURNAL = lambda text, head="Jan 15 10:00:05 web1 ai-watchdog[812]: ": head + text
def decode(line): e = D.fields(line); return e and {k: e.get(k) for k in ("event.dataset", "rule.name", "event.reason")}
heads = ("Jan 15 10:00:05 web1 ai-watchdog[812]: ", "2026-01-15T10:00:05.123456+02:00 web1.corp.example ai-watchdog[4021]: ")
ok("our decoder reads it without any change, from the agent and from rsyslog", all(decode(JOURNAL(TEXT, h)) == {"event.dataset": "watchdog.ai", "rule.name": cs.ALIVE, "event.reason": TEXT.split("item=alive ")[1]} for h in heads), [decode(JOURNAL(TEXT, h)) for h in heads])
none = decode(JOURNAL(alive([])[1])); ok("no service runs: the line still counts as a sign of life", none and none["rule.name"] == cs.ALIVE, none)
FALCO = json.dumps({"hostname": "web1", "output": "x", "output_fields": {"evt.source": "syscall", "evt.time": 1798761600000000000, "falco.version": "0.45.2", "falco.duration_sec": 900, "falco.num_evts": 120345, "scap.n_drops": 0}, "priority": "Informational", "rule": "Falco internal: metrics snapshot", "source": "internal", "tags": [], "time": "2027-01-01T00:00:00.123456789Z"}, separators=(",", ":"))
def matches(line): e = D.fields(line) or {}; return [r.title if hasattr(r, "title") else "?" for r in RULES if r.match(e)]
ok("the sign of life of Falco (metrics) is stored as an event of Falco", decode(FALCO)["event.dataset"] == "falco.ai", decode(FALCO)); ok("neither of them raises a finding", not matches(JOURNAL(TEXT)) and not matches(FALCO), (matches(JOURNAL(TEXT)), matches(FALCO)))
procs = ["/bin/sh -c " + JOB[0].split(None, 6)[6], asked and "systemctl " + asked.strip(), "logger -i -t ai-watchdog " + TEXT, "cut -d. -f1", "sort -u", "tr \n  "]; host = [Rule(p) for p in glob.glob(H + "/rules/sigma/host/*.yml")]
hit = [(p[:40], r) for p in procs for r in range(len(host)) for par in ("/usr/sbin/cron", "/usr/bin/dash") if host[r].match({"CommandLine": p, "Image": "/usr/bin/" + os.path.basename(p.split()[0]), "ParentImage": par, "ParentCommandLine": "/usr/sbin/CRON -f", "User": "root"})]; ok(f"the commands of the cron line fit none of our {len(host)} rules for servers, or every server would raise findings every 5 minutes", len(host) > 30 and not hit, hit)
GUIDE = open(H + "/docs/silence-alarm.md").read(); more = [l.strip().split(None, 6)[6] for l in GUIDE.splitlines() if l.strip().startswith("*/5 * * * * root ")]; hit = [(c[:50], i) for c in more for x in (c, "/bin/sh -c " + c, *re.findall(r"docker ps[^|]*", c)) for i, r in enumerate(host) if r.match({"CommandLine": x, "Image": "/usr/bin/" + x.split()[0], "ParentImage": "/usr/sbin/cron", "ParentCommandLine": "/usr/sbin/CRON -f", "User": "root"})]; ok("the two other lines of cron in the guide fit none of them either", len(more) == 2 and not hit, (more, hit))
WEB = sc.ns["W"]; curl = {**WEB("curl/8.14.1", "/"), "cs-content-type": ""}; web = [p for p in glob.glob(H + "/rules/sigma/web/*.yml") if Rule(p).match(curl)]; ok("the optional request of cron to the own website fits no rule for websites", not web, web)


# ---- the imitation of Wazuh --------------------------------------------------------------------------------------------
KIND = {"nginx": sc.raw("ai_web", WEB(uri="/")), "falco": FALCO, "fail2ban": "2027-01-01 00:00:00,000 fail2ban.actions        [1]: NOTICE  [sshd] Ban 192.0.2.4"}; SEEN = {}
def doc(server, line): e = SEEN.get(line) or SEEN.setdefault(line, decode(line)); return {"wazuh.agent.name": server, **e}
class Server:
    def __init__(s, name, programs=("fail2ban", "falco-modern-bpf"), cron=True, metrics=True, visitors=None):
        s.name, s.cron, s.metrics, s.visitors = name, cron, metrics, visitors or (lambda t: False); s.programs = set(programs); s.agent = s.on = True; s.contact = 0; s.bye = False; s.box = []; s.lost = set(); s.fake = None
class World:
    """Time runs in minutes. down: what is off now, "manager" or "indexer" """
    def __init__(s, *servers, t=START): s.t, s.all, s.down, s.docs, s.reports, s.asked, s.sent, s.refuse, s.ids = t, {x.name: x for x in servers}, set(), {}, {}, [], [], False, {}; s.skip = 0
    def minute(s):
        s.t += MIN
        for i, x in enumerate(s.all.values()):
            if x.on:
                if x.cron and s.t % 300 == 0: x.box.append(("alive", JOURNAL(f"ai-watchdog-ok item=alive up: {' '.join(sorted(x.fake or x.programs))} ")))
                if x.metrics and s.t % 900 == 0 and ("falco-modern-bpf" in x.programs or x.fake and x.metrics == "fake"): x.box.append(("falco", KIND["falco"]))
                if x.visitors(s.t): x.box.append(("nginx", KIND["nginx"]))
            if x.on and x.agent and not s.down:
                x.contact = s.t - 20
                for k, line in x.box:
                    if k not in x.lost: d = doc(x.name, line); s.docs[tuple(d.values())] = s.t + i / 100  # the time of its arrival. Only the newest event of each kind counts
                x.box = []
        if s.t % 600 == 0 and not s.down:
            if s.skip: s.skip -= 1
            else: s.reports.update({x.name: {"@timestamp": s.t, "wazuh": {"agent": {"id": s.ids.setdefault(x.name, f"{len(s.ids) + 1:03}"), "name": x.name, "last_seen": x.contact, "status": "x", "status_code": 3 if x.bye and not x.agent else 0}}} for x in s.all.values() if x.contact})
    def connect(s): return s
    def aggs(s, docs, want):
        out = {}
        for name, a in want.items():
            sub = a.get("aggs", {}); k = next(x for x in a if x != "aggs"); q = a[k]
            if k == "max": out[name] = {"value": max((d["@timestamp"] * 1000 for d in docs), default=None)}
            elif k == "filter": (f, v), = q["term"].items(); hit = [d for d in docs if d[f] == v]; out[name] = {"doc_count": len(hit), **s.aggs(hit, sub)}
            elif k == "terms":
                keys = {}; [keys.setdefault(d[q["field"]], []).append(d) for d in docs if d[q["field"]] is not None and re.fullmatch(q.get("include", ".*"), d[q["field"]], re.S)]; b = [{"key": x, "doc_count": len(y), **s.aggs(y, sub)} for x, y in keys.items()]
                b.sort(key=lambda x: -x[next(iter(q["order"]))]["value"] if "order" in q else -x["doc_count"]); out[name] = {"buckets": b[:q["size"]], "sum_other_doc_count": sum(x["doc_count"] for x in b[q["size"]:])}
            else: raise AssertionError(k)
        return out
    def call(s, method, path, body=None, timeout=60):
        s.asked.append((method, path.split("?")[0])); stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
        if "indexer" in s.down: raise iw.NoAnswer("no answer from https://indexer:9200 (Connection refused). Run this script without options to see the current state.")
        if path.startswith("/_plugins/_notifications/channels"): return 200, {"channel_list": [{"config_id": "c1", "name": "Mail", "config_type": "email", "is_enabled": True}, {"config_id": "c2", "name": "Room", "config_type": "webhook", "is_enabled": True}]}
        if "_execute?dryrun=false" in path:
            acts = sa.trigger(body)["actions"]; error = "POST https://hooks.chat.example/SECRET refused" if s.refuse else None
            if not error: s.sent += [(a["destination_id"], a["subject_template"]["source"], a["message_template"]["source"]) for a in acts]
            return 200, {"error": None, "trigger_results": {"x": {"action_results": {str(i): {"name": a["name"], "error": error} for i, a in enumerate(acts)}}}}
        (_, r), = [x["range"] for x in body["query"]["bool"]["filter"]][0].items(); unit = {"d": DAY, "h": 3600, "m": 60}; m = re.fullmatch(r"now-(\d+)([dhm])", r["gte"]); since = s.t - int(m[1]) * unit[m[2]]
        if path.startswith("/wazuh-metrics-agents/_search"):
            assert body["collapse"] == {"field": "wazuh.agent.id"} and body["sort"] == [{"@timestamp": "desc"}]
            return 200, {"hits": {"hits": [{"_source": {"@timestamp": stamp(d["@timestamp"]), "wazuh": {"agent": {**d["wazuh"]["agent"], "last_seen": stamp(d["wazuh"]["agent"]["last_seen"])}}}} for d in s.reports.values() if d["@timestamp"] >= since]}}
        assert path.startswith("/wazuh-events-v5-security/_search?") and body["size"] == 0, path
        s.docs = {k: t for k, t in s.docs.items() if t >= s.t - 3 * 3600}; docs = [dict(zip(("wazuh.agent.name", "event.dataset", "rule.name", "event.reason"), k), **{"@timestamp": t}) for k, t in s.docs.items() if t >= since]
        return 200, {"_shards": {"failed": 0}, "timed_out": False, "aggregations": s.aggs(docs, body["aggs"])}
class Watch:
    """check_silence.py --run every 5 minutes. news: [(minute since the start of the watch, title, text)] of the runs that said something"""
    def __init__(s, w, *options, every=5): s.w, s.options, s.every, s.news, s.st, s.begin, s.code, s.cron = w, options, every, [], None, w.t, 0, True
    def tool(s, *options):
        out = io.StringIO(); cs.connect = s.w.connect; cs.read_state, cs.write_state = lambda p: json.loads(s.st) if s.st else None, lambda p, st: setattr(s, "st", json.dumps(st))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try: s.code = cs.main(["--state", STATE, *options], s.w.t + 30)
            except SystemExit as e: s.code = e.code
        return out.getvalue()
    def go(s, minutes):
        """Plays, and returns only what was said in this time"""
        n = len(s.news)
        for _ in range(int(minutes)):
            s.w.minute()
            if s.cron and (s.w.t - s.begin) % (s.every * MIN) == 0 and (text := s.tool("--run", *s.options)): s.news.append(((s.w.t - s.begin) // MIN, text.split("\n")[0], text))
        return s.news[n:]
REAL = cs.read_state, cs.write_state; TMP = tempfile.TemporaryDirectory(); STATE = TMP.name + "/state.json"
busy = lambda t: t % 120 == 0; day = lambda t: t % 120 == 0 and 7 <= t % DAY // 3600 < 22  # visitors every 2 minutes. day: 9 hours without a visitor every night
def office(t): d = (t // DAY - START // DAY + 4) % 7; return day(t) and d < 5  # START is a Friday, day 4. Nobody comes at the weekend
def trio(): return [Server("web1", visitors=busy), Server("db1"), Server("app1", ("fail2ban", "falco-modern-bpf", "suricata"), visitors=day)]


def everything():
    # ---- ordinary weeks
    w = World(*trio(), Server("old1"), Server("hr1", visitors=office)); x = w.all["old1"]; w.minute(); [w.minute() for _ in range(20)]; x.on = False; [w.minute() for _ in range(300)]; v = Watch(w); first = v.go(5); text = first[0][2]
    ok("the first run says what it watches, and that a server that was already silent is not watched", len(first) == 1 and "This was the first run" in text and re.search(r"NOT WATCHED.*\(1\): old1", text) and "web1\n    agent" in text and "fail2ban, falco-modern-bpf" in text and v.code == 0, text); ok("and that it still learns the rhythm of the logs", re.search(r"log nginx .*learning until", text) and "alarm after" not in text, text)
    said = v.go(15 * 1440); ok("15 ordinary days on 4 servers, with quiet nights and a server without visitors: not one word", not said, said[:3]); look = v.tool(); ok("the program only read: two searches in each run", {p for _, p in w.asked} == {"/wazuh-metrics-agents/_search", "/wazuh-events-v5-security/_search"} and len(w.asked) == 2 * (15 * 288 + 1) + 2, len(w.asked))
    part = {b.split("\n")[0]: b for b in re.split(r"\n(?=\S)", look)}; ok("it learned the rhythm of each log: the busy website 25 minutes, Falco (every 15 minutes) under an hour, and the nights and weekends of the others are too long to watch", re.search(r"log nginx .*alarm after 25 min", part["web1"]) and re.search(r"log falco .*alarm after (3\d|4\d) min", part["db1"]) and "not watched: its pauses are too long" in part["app1"] and "not watched: its pauses are too long" in part["hr1"], look); v0 = v
    # ---- what happens to a server. After each case all is well again for a day
    def case(name, break_, repair, minutes, first, last, *words, count=1, server="web1"):
        """break_ something, play so many minutes, repair. There must be one message, between first and last minutes after the fault"""
        t = (w.t - v.begin) // MIN; x = w.all[server]; break_(x); a = v.go(minutes); repair(x); b = v.go(1440)
        good = min(count, 1) <= len(a) <= count and all(first <= n - t <= last for n, *_ in a[:1]) and all(k in "".join(z[2] for z in a) for k in words) and (len(b) == (1 if count else 0)) and all("back after" in z[2] for z in b)
        ok(name + (f": {a[0][0] - t} minutes" if a and count else ""), good, (a, b))
    def off(x): x.on = False
    def on(x): x.on = True; x.agent = True; x.bye = False
    def agent(good=True, bye=False): return lambda x: (setattr(x, "agent", good), setattr(x, "bye", bye))
    def drop(p): return lambda x: x.programs.discard(p)
    def start(p): return lambda x: x.programs.add(p)
    case("the server is off (pulled plug), one message and not one for each log", off, on, 90, 20, 30, "web1: the Wazuh agent had its last contact")
    case("the agent was killed", agent(False), on, 90, 20, 30, "web1: the Wazuh agent had its last contact"); case("the agent was stopped with systemctl: the message says so", agent(False, True), on, 90, 20, 30, "said goodbye")
    case("Falco was stopped, the agent goes on", drop("falco-modern-bpf"), start("falco-modern-bpf"), 90, 20, 30, "falco-modern-bpf does not run any more", count=2)  # the second one: its log
    case("fail2ban was stopped on the server without visitors", drop("fail2ban"), start("fail2ban"), 90, 20, 30, "db1: fail2ban does not run any more", server="db1")
    case("cron or the journal was stopped, the agent goes on", lambda x: setattr(x, "cron", False), lambda x: setattr(x, "cron", True), 90, 20, 30, "the last sign of life came at"); case("the web log was taken out of the settings of the agent", lambda x: x.lost.add("nginx"), lambda x: x.lost.clear(), 90, 25, 31, "the log nginx has sent nothing")
    # ---- no false alarm
    bad_ = []
    for k in range(15):  # the server comes back at another minute each time. Its agent is there before the next line of Falco, which can take 15 minutes
        v.go((k - (w.t - v.begin) // MIN) % 15); off(w.all["web1"]); a = v.go(180); on(w.all["web1"]); b = v.go(300)
        if len(a) != 1 or len(b) != 1 or "log " in a[0][2].split("Do this first")[0] or "the Wazuh agent is back" not in b[0][2] or "new silence" in b[0][1]: bad_.append((k, a, b))
    ok("a server is off for 3 hours and comes back at any minute: one message, one that it is back, and no alarm about a log that needs some minutes more", not bad_, bad_[:1])
    quiet = lambda name, minutes, break_, repair, server="web1": case(name, break_, repair, minutes, 0, 0, count=0, server=server)
    quiet("a restart of 4 minutes: no message", 4, off, on); quiet("a restart of 15 minutes: no message", 15, off, on); quiet("an update restarts Falco, 10 minutes: no message", 10, drop("falco-modern-bpf"), start("falco-modern-bpf"))
    w.skip = 1; a = v.go(120); ok("one status report of the manager is missing: no message", not a, a)
    t = v.tool("--pause", "web1", "60"); off(w.all["web1"]); a = v.go(55); on(w.all["web1"]); a += v.go(600); ok("planned work of 55 minutes with --pause web1 60: no message", "No alarm about web1 until" in t and not a, (t, a))
    v.tool("--pause", "web1", "60"); off(w.all["web1"]); t = w.t; a = v.go(120); n = (a[0][0] * MIN + v.begin - t) // MIN if a else 0; ok(f"work that never ends: the alarm comes after the pause, here {n} minutes after its start", len(a) == 1 and 80 <= n <= 90 and "web1: the Wazuh agent" in a[0][2], a); on(w.all["web1"]); v.go(300)
    v.tool("--pause", "all", "120"); [off(x) for x in w.all.values()]; a = v.go(100); [on(x) for x in w.all.values() if x.name != "old1"]; a += v.go(300); ok("--pause all: a power cut that was announced", not a, a)
    # ---- Wazuh itself, and our own computer
    w.down = {"manager"}; t = w.t; a = v.go(180); w.down = set(); b = v.go(600); ok("the Wazuh manager is off for 3 hours: one message about it, none about the servers, and one when it is back", len(a) == 1 and "(Wazuh): the manager wrote its last status report" in a[0][2] and "web1" not in a[0][2] and 25 <= (a[0][0] * MIN + v.begin - t) / MIN <= 45 and len(b) == 1 and "is back after" in b[0][2], (a, b))
    w.down = {"indexer"}; a = v.go(3); code = v.code; w.down = set(); a += v.go(300); ok("the indexer restarts, 3 minutes: no message", not a, a)
    w.down = {"indexer"}; a = v.go(90); code = v.code; w.down = set(); b = v.go(600); ok("the indexer does not answer for 90 minutes: one message, exit code 2, and none about the servers afterwards", len(a) == 1 and "gave its last answer" in a[0][2] and "Connection refused" in a[0][2] and code == 2 and len(b) == 1 and "web1" not in b[0][2], (a, code, b))
    w.down = {"indexer", "manager"}; v.cron = False; v.go(240); w.down = set(); v.cron = True; a = v.go(600); ok("the computer with Wazuh and this program was off for 4 hours: it says only that it did not run", len(a) == 1 and a[0][2].startswith("NOT JUDGED") and "4 h ago" in a[0][2], a)
    h = Watch(w, every=60); a = h.go(600); ok("cron runs it only once an hour: every run says that it watches nothing", len(a) == 10 and all("must run every 5 minutes" in z[2] for z in a[1:]) and h.code == 2, a[-1:]); v.go(300)
    # ---- long silence
    off(w.all["web1"]); a = v.go(3 * 1440 + 60); ok("silent for three days: one message, and once a day a reminder", len(a) == 4 and len({z[1] for z in a}) == 1, [z[:2] for z in a]); look = v.tool(); ok("a look without options shows it, exit code 1", "SILENT" in look and v.code == 1, look)
    t = v.tool("--forget", "web1"); a = v.go(3 * 1440); ok("--forget web1: this server is gone for ever, no more messages", "Forgotten: web1" in t and not a, (t, a)); on(w.all["web1"]); a = v.go(60); ok("it comes back all the same: watched again, without a message", not a and "web1\n    agent" in v.tool(), a)
    t = v.tool("--forget", "db1:fail2ban"); drop("fail2ban")(w.all["db1"]); a = v.go(300); ok("--forget db1:fail2ban, then it is taken off the server: no message", "program fail2ban" in t and not a, (t, a))
    # ---- the attacker with root who knows this program. These cases are no praise: they show what it cannot see
    x = w.all["app1"]; x.fake = set(x.programs); drop("falco-modern-bpf")(x); a = v.go(180); ok("he stops Falco and writes the sign of life himself: only the missing lines of Falco give him away", len(a) == 1 and "app1: the log falco has sent nothing" in a[0][2] and "does not run" not in a[0][2], a); x.fake = None; start("falco-modern-bpf")(x); v.go(1440)
    x.fake = set(x.programs); x.metrics = "fake"; drop("falco-modern-bpf")(x); a = v.go(1440); ok("he also writes the lines of Falco himself: NOTHING is seen. docs/silence-alarm.md says so", not a, a); x.fake = None; x.metrics = True; start("falco-modern-bpf")(x); v.go(1440)
    before = json.loads(v.st)["signs"]["db1"]["log falco"]["gap"]
    for k in range(1, 8): w.all["db1"].lost.add("falco"); v.go(35); w.all["db1"].lost.clear(); v.go(120)
    ok("after the week of learning he cannot make a limit longer with many short pauses", json.loads(v.st)["signs"]["db1"]["log falco"]["gap"] == before, json.loads(v.st)["signs"]["db1"]["log falco"])

    # ---- hostile text
    w = World(Server("web1"), Server("<!channel> https://evil.example/{{ctx}}", cron=False)); [w.minute() for _ in range(30)]; v = Watch(w, "--tell", "Mail", "--tell", "teams:Room"); a = v.go(5)
    ok("a server without the sign of life is named", "sign of life    NONE" in a[0][2] and "cron-ai-alive" in a[0][2] and "2 servers watched. 1 without a sign of life" in a[0][2], a); ok("the first run also sends one message to each channel", [c for c, *_ in w.sent] == ["c1", "c2"], w.sent); w.sent.clear()
    evil = lambda k: w.docs.__setitem__(("web1", "watchdog.ai", cs.ALIVE, f"up: {k}"), w.t); evil("<!channel> https://evil.example EVIL.example {{ctx.x}}"); [evil(" ".join(f"junk{i}-{j}" for j in range(30))) for i in range(90)]; v.go(10); n = len(json.loads(v.st)["signs"]["web1"])
    w.all["web1"].programs.discard("falco-modern-bpf"); a = v.go(60); every = " ".join(t for m in w.sent for t in m) + " ".join(z[2] for z in a)
    ok("a user of the server writes thousands of invented names: at most 20 are kept, and the real one that stopped is in the message", n <= 25 and "web1: falco-modern-bpf does not run any more" in every, (n, every[:600])); w.all["<!channel> https://evil.example/{{ctx}}"].on = False; v.go(60)
    bodies = [json.loads(t) for c, _, t in w.sent if c == "c2"]; every = " ".join([t for c, *m in w.sent if c == "c1" for t in m] + [b["text"] for x in bodies for b in x["attachments"][0]["content"]["body"]]); ok("no message holds a sign of a link, a call or a template, and the JSON for Teams is valid", bodies and "evil.example/" not in every.replace("evil.example??ctx", "") and not re.search(r"<!|https?:/|\{\{|EVIL", every), re.findall(r".{60}(?:<!|https?:/|\{\{|EVIL).{60}", every)[:3]); ok("a message is never longer than 28,000 bytes, the limit of Teams", max(len(t.encode()) for _, _, t in w.sent) < 28000)

    # ---- sending
    w = World(*trio()); [w.minute() for _ in range(30)]; v = Watch(w, "--tell", "Mail"); v.go(60); w.sent.clear(); w.refuse = True; w.all["db1"].on = False; a = v.go(60); ok("the mail server refuses the message: the program tries again in every run, exit code 2, and shows no secret address", len(a) > 3 and v.code == 2 and "FAILED  Mail" in a[0][2] and "SECRET" not in str(a), a[:1])
    w.refuse = False; v.go(120); ok("then it is sent once", len(w.sent) == 1 and w.sent[0][1] == "Wazuh alarm: 1 new silence" and "db1: the Wazuh agent" in w.sent[0][2] and "protect/playbook.md" in w.sent[0][2], w.sent); w.all["db1"].on = True; v.go(120); ok("and one message says that it is back", len(w.sent) == 2 and w.sent[1][1] == "Wazuh: silence has ended" and "db1: the Wazuh agent is back after" in w.sent[1][2], w.sent[1:])
    ok("it writes nothing into Wazuh: only searches, the list of channels and a message that is not stored", {p for _, p in w.asked} == {"/wazuh-metrics-agents/_search", "/wazuh-events-v5-security/_search", "/_plugins/_notifications/channels", iw.MONITORS + "/_execute"})
    w.sent.clear(); t = v.tool("--run", "--always", "--tell", "Mail"); ok("--always: a message also if all is well", len(w.sent) == 1 and w.sent[0][1] == "Wazuh silence check: all is well" and "3 servers watched." in w.sent[0][2], w.sent); w.all["db1"].on = False; v.go(60); w.sent.clear(); v.tool("--run", "--always", "--tell", "Mail"); ok("--always names what is still silent", "1 still silent" in w.sent[0][1] and "db1" in w.sent[0][2], w.sent)
    v.tool("--run", "--tell", "Nobody"); w.all["app1"].on = False; a = v.go(60); u = Watch(w, "--tell", "Nobody"); t = u.go(5); ok("a channel that does not exist: it says so, and does not end with 0", u.code == 2 and "NOT SENT" in t[0][2] and "no channel with the name" in t[0][2], t)

    # ---- the command and its file
    v = Watch(World(*trio())); [v.w.minute() for _ in range(30)]; t = v.tool("--pause", "web1", "60"); ok("--pause before the first run: a clear answer", v.code == 2 and "Start --run first" in t, t); t = v.tool(); ok("a look before the first run says that nothing is watched", v.code == 2 and "So nothing is watched" in t and v.st is None, t); v.go(5)
    for o, part in ((("--pause", "wbe1", "60"), "does not watch a server"), (("--forget", "web1:falko"), "has nothing with the name"), (("--forget", "web9"), "does not watch a server")): t = v.tool(*o); ok(f"a wrong name is refused: {' '.join(o)}", v.code == 2 and part in t, t)
    for o in (("--pause", "web1", "600"), ("--pause", "web1", "-5"), ("--tell", "Mail"), ("--always",), ("--run", "--forget", "web1")): v.tool(*o); ok(f"wrong options are refused: {' '.join(o)}", v.code == 2)
    v.w.reports = {}; t = v.tool(); ok("this user may not read the status report: no 'all is well'", v.code == 2 and "COULD NOT CHECK" in t and "wazuh-metrics-agents" in t, t)
    w = World(*trio()); [w.minute() for _ in range(30)]; v = Watch(w); v.go(5); w.t -= 3600; t = v.tool("--run"); ok("the clock of this computer is an hour behind: it stops and says so", v.code == 2 and "behind the clock of Wazuh" in t, t)
    w = World(Server("web1")); w.minute(); [w.minute() for _ in range(30)]; w.all["web1"].on = False; [w.minute() for _ in range(60)]; w.docs[("web1", "vulnerability", None, None)] = w.t; v = Watch(w); t = v.go(5); ok("events that Wazuh itself writes about a dead server are no sign of life", re.search(r"NOT WATCHED.*web1", t[0][2]) and "\n0 servers watched" in t[0][2], t); w = World(Server("web1")); [w.minute() for _ in range(30)]; w.docs[("web1", "vulnerability", None, None)] = w.t; v = Watch(w); t = v.go(5); ok("and on a living server they are not watched as if they were a log", "log falco" in t[0][2] and "vulnerability" not in t[0][2], t)


def files():
    w = World(*trio()); [w.minute() for _ in range(30)]; cs.connect = w.connect; cs.read_state, cs.write_state = REAL; f = TMP.name + "/real.json"
    def tool(*o, now=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out): c = cs.main(["--state", f, *o], now or w.t + 30)
        return c, out.getvalue()
    a, b = tool("--run"), tool("--run"); ok("the state file: only its owner can read it, and the second run says nothing", a[0] == b[0] == 0 and b[1] == "" and stat.S_IMODE(os.stat(f).st_mode) == 0o600 and not os.path.exists(f + ".new"), (a, b)); c = tool("--pause", "web1", "30"); ok("--pause writes into it", c[0] == 0 and json.load(open(f))["pause"]["web1"] > w.t, c); before = open(f).read(); tool(); ok("a look changes nothing", open(f).read() == before)
    open(f, "w").write("{half"); c = tool("--run"); ok("a damaged state file: it stops and says what to do", c[0] == 2 and "move it away" in c[1] and open(f).read() == "{half", c); f = TMP.name + "/no/such/folder.json"; c = tool("--run"); ok("no folder for the state file", c[0] == 2 and "--state" in c[1], c)
    r = subprocess.run([sys.executable, "-B", H + "/tools/check_silence.py", "--state", TMP.name + "/x.json"], capture_output=True, text=True, env={k: v for k, v in os.environ.items() if not k.startswith("WAZUH_")}); ok("without the address of Wazuh: exit code 2 and a sentence", r.returncode == 2 and "WAZUH_URL is not set" in r.stdout, r)
    f = TMP.name + "/real.json"; had = open(f).read(); real = os.geteuid; os.geteuid = lambda: 0
    try: got = [tool("--pause", "web1", "5"), tool("--run")]
    finally: os.geteuid = real
    ok("root is refused if the state file belongs to the user of cron, or cron could not read it any more", os.getuid() == 0 or all(c == 2 and "belongs to user" in x and "sudo -u" in x for c, x in got) and open(f).read() == had, got)



def splunk():
    """The two searches of the app. No Splunk here: their conditions are taken from the app and calculated in Python on short lists of signs. This part does not start Splunk"""
    read = lambda f: (lambda c: (setattr(c, "optionxform", str), c.read(f"{H}/rules/splunk/TA-ai-attack-agents/default/{f}.conf"), c)[2])(configparser.RawConfigParser(strict=True, delimiters=("=",))); mc, sv = read("macros"), read("savedsearches")
    m = re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_watchdog"]["definition"])[1].replace("(?<", "(?P<"), JOURNAL(TEXT)); ok("the macro ai_watchdog reads the sign of life", m and f"watchdog {m['ai_word']} {m['ai_item']}" == cs.ALIVE and m["reason"].startswith("up: ai-watchdog "), m and m.groupdict())
    a, b = (sv["AI agents - " + n] for n in sorted(sc.WAIT, reverse=True)); A, B = a["search"], b["search"]; ok("both searches are there, switched off, and look back 7 days", all(x["disabled"] == "1" and x["dispatch.earliest_time"] == "-7d" for x in (a, b)))
    ok("they have the limits of check_silence.py, and the macros that they use are there", f"silent>{cs.LINE} " in A and f"max({cs.LINE},3*" in B and f"limit<={cs.LONGEST}" in B and all(x in mc for s in (A, B) for x in re.findall("`(\\w+)`", s)), (A, B)); ok("they take the time of arrival, because an attacker can write any time into a line", "came=_indextime | stats max(came)" in A and "max(_indextime)" in B)
    py = lambda x: re.sub(r"(?<![<>=!])=(?!=)", "==", x).replace("now()", "NOW").replace(" AND ", " and ").replace(" OR ", " or ").replace("if(", "IF(", 1); IF = lambda c, x, y: x if c else y; part = lambda s, x, y: s.split(x, 1)[1].split(y, 1)[0]
    def alive_search(signs):
        """signs: {name: minutes since its last line}. {name} with an alarm"""
        last = {k: -60 * v for k, v in signs.items()}; e = {"NOW": 0, "IF": IF, "alive": max(last.values())}; out = set()
        for k, v in last.items(): x = {**e, "what": k, "last": v}; x["silent"] = eval(py(part(A, "eval silent=", " | where")), x); out |= {k} if eval(py(part(A, "eval silent=", " | rename").split(" | where ")[1]), x) else set()
        return out
    L = "sign of life"; got = [alive_search(x) for x in ({L: 4, "falco": 4}, {L: 4, "falco": 24}, {L: 4, "falco": 34}, {L: 26, "falco": 26, "fail2ban": 26}, {L: 26, "falco": 60}, {L: 24, "falco": 24}, {L: 1500, "falco": 1500}, {L: 4, "falco": 1500})]
    ok("sign of life: all well, a program restarts, a program is gone, the server is gone (one alert, not one for each program), and no alert any more after a day", got == [set(), set(), {"falco"}, {L}, {L}, set(), set(), set()], got)
    def log_search(pause, silent, days): x = {"pause": pause * 60, "silent": silent * 60, "NOW": 0, "since": -days * DAY, "max": max}; x["limit"] = eval(part(B, "eval limit=", " | "), x); return eval(py(part(B, "eval limit=", " | stats").split(" | where ")[1]), x)
    got = [log_search(*x) for x in ((2, 20, 7), (2, 26, 7), (15, 40, 7), (15, 50, 7), (15, 50, 5), (600, 2000, 7), (2, 1500, 7))]; ok("logs: a busy one after 25 minutes, Falco after three pauses, no alert for a new log, for one with long pauses, or after a day", got == [False, True, False, True, False, False, False], got)


everything(); files(); splunk()
if "--mistakes" in sys.argv:
    LOUD = False; src = open(H + "/tools/check_silence.py").read(); good = bad, total
    for name, a, b in (("silence of the agent is not seen", "AGENT, LINE, REPORT, ANSWER = 20 * MIN", "AGENT, LINE, REPORT, ANSWER = 900 * MIN"), ("alarm too early", "AGENT, LINE, REPORT, ANSWER = 20 * MIN, 25 * MIN", "AGENT, LINE, REPORT, ANSWER = 9 * MIN, 9 * MIN"), ("Wazuh was off: the servers get no time to come back", 'off[""] = now  #', 'pass  #'), ("each log of a dead server is reported too", "off[server] = now; continue", "pass"), ("a server that is back gets no time for its first lines", "off[server] = now; continue", "continue"),
                       ("a pause is forgotten", 'base = (st["pause"].get(server, 0), off.get("", 0))', 'base = (0, off.get("", 0))'), ("pause for all is forgotten", 'since = lambda s, *more: now - max(s["last"], st["pause"].get(ALL, 0), *more)', 'since = lambda s, *more: now - max(s["last"], 0, *more)'), ("an attacker can stretch the limit", 'now - s["first"] < LEARN and max(', 'max('), ("logs are watched from the first day", 'now - s["first"] >= LEARN and x', 'x'),
                       ("events of Wazuh itself count", '"include": ".*[.]ai"', '"include": ".*"'), ("the last lines of a dead server count", 'if "agent" not in old.get(server, []): [life(', "if True: [life("), ("wrong name of the sign of life", 'ALIVE = "watchdog ok alive"', 'ALIVE = "watchdog alive"'), ("any name of a program is taken", "if NAME.fullmatch(p)", "if p"), ("no limit for names", "< MOST: signs", "< 10 ** 9: signs"), ("a message that was not sent counts as sent", "if sent: told(", "if True: told("), ("a reminder in every run", '> DAY], [', '> 0], ['), ("nobody says that it is back", 'if "told" in s and s["last"] > s["told"]["last"]', 'if False'),
                       ("a server that was silent before is an alarm", "elif now - t > LINE and not", "elif False and not"), ("the old clock is not noticed", 'if seen["report"] > now + 5 * MIN', "if False"), ("programs are not compared", 'if (x := limit(sign, s, now)) and since(s, *base) > x', 'if sign[:3] != "pro" and (x := limit(sign, s, now)) and since(s, *base) > x'), ("the name of a server is not cleaned", 'def clean(name): return re.sub(r"[^A-Za-z0-9._() -]", "?", str(name))[:60]', "def clean(name): return str(name)")):
        assert src.count(a) == 1, (name, src.count(a)); mod = type(sys)("check_silence"); mod.__file__ = cs.__file__; exec(compile(src.replace(a, b), "check_silence.py", "exec"), mod.__dict__); cs = mod; bad = total = 0
        try: everything()
        except Exception as e: bad += 1
        print("ok  " if bad else "FAIL", f"mistake noticed: {name}", f"({bad} checks)" if bad else ""); good = good[0] + (not bad), good[1] + 1
    bad, total = good
print("RESULT", "FAIL" if bad else "PASS", total - bad, "of", total); sys.exit(bool(bad))
