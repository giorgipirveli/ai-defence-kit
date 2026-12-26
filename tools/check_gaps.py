#!/usr/bin/env python3
"""Is everything from the log files of a server also in Wazuh? When Wazuh stops, it throws away the events of the last seconds (up to about 25 with its default settings), and it says nothing about it. An agent that was stopped can leave out lines too.
This program compares the log files with the events in Wazuh, line by line. For the missing lines it says which of our rules would have raised an alert. It only reads. It changes nothing in Wazuh.
With --judged it answers a second question: did our rules look at every event that is in Wazuh? It calculates for each event which rules must find it, and looks if Wazuh has these findings.

  export WAZUH_URL=... WAZUH_USER=... WAZUH_CA=... WAZUH_TLS_NAME=...      as for tools/install_wazuh5.py
  check_gaps.py --agent web1 /var/log/nginx/ai.json.log /var/log/auth.log   the last 24 hours, with the log files on this computer
  check_gaps.py --agent web1 /tmp/copy-of-the-logs                          a folder: all log files in it that Wazuh knows
  check_gaps.py --judged                                                    did our rules look at every event? All servers, or one with --agent. Needs no log files
  --from "2027-01-15 05:30" --to "2027-01-15 06:30"                         another time, in the time of this computer. With a zone: 2027-01-15T02:00:00Z
  --last 2         only the last 2 hours, for a run every hour
  --utc            show the times in UTC
  --zone +02:00    the time zone of log files that do not name one, such as auth.log. Normally the program finds it out by itself
  --all            show every gap and every rule, not only the first 40

Give the files the names that they have on the server: the name must be the same as in the settings of the agent. Older files (NAME.1, NAME-20270115.gz) next to a file are read too.
The name of the server is its name in Wazuh. "web*" takes several.

End: 0 nothing is missing. 1 lines or findings are missing. 2 it could not check everything, and the text says what.
The log files can hold passwords. So this program never shows a line: only address, path without parameters, rule, time and number."""
import argparse, bisect, calendar, collections, datetime, glob, gzip, hashlib, json, os, re, statistics, sys, time
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools")
from install_wazuh5 import DETECTORS, LOOK, Stop, connect, documents, need, search, unwrap, used_rules
from read_logs import Decoders, Unknown, when
from sigma_eval import Rule, stored
C = collections.Counter
ALL = "wazuh-events-v5-*"
PAGE = 3000
WAY = 180       # seconds. A new line needs up to a minute until it can be found in Wazuh. So the last 3 minutes do not count
EARLY = 3600    # events up to one hour before the time are read too, if a clock is wrong
WIDE = 15 * 3600  # no time zone is further away
PAUSE = 60      # seconds. Missing lines that lie closer together belong to one gap
LATE = 86400    # an agent that had no connection sends its lines later. So look for a missing line up to one day after the time
LEVELS = ("critical", "high", "medium", "low", "informational")
class Log:
    def __init__(s, name): s.name, s.files, s.lines, s.first, s.shift, s.note, s.asked, s.zoned, s.known = name, [], [], None, 0, "", False, False, False; s.missing, s.new, s.times, s.way, s.ok = [], [], [], 0, 0
# ---- the log files
OLD = re.compile(r"(?:[.-]\d{8}(?:[-_]?\d{2,6})?|\.\d{1,3})?(?:\.gz)?$")  # what logrotate adds to a name
base = lambda path: OLD.sub("", os.path.basename(path))
def find(paths):
    """{name: Log}, sentences about files that cannot be read"""
    logs, bad = {}, []
    def add(path, asked):
        l = logs.setdefault(base(path), Log(base(path))); l.asked |= asked; real = os.path.realpath(path)
        if real not in [os.path.realpath(f) for f in l.files]: l.files.append(path)
    for p in paths:
        try:
            if os.path.isdir(p): [add(f, False) for f in sorted(glob.glob(glob.escape(p) + "/*")) if os.path.isfile(f)] or bad.append(f"{p}: there is no file in this folder")
            else:
                os.stat(p); add(p, True); stem = os.path.join(os.path.dirname(p), base(p))
                for f in sorted(glob.glob(glob.escape(stem) + "[.-]*")):
                    if base(f) == base(p) and os.path.isfile(f): add(f, True)
        except OSError as e: bad.append(f"{p}: {e.strerror}")
    return logs, bad
def content(line):
    """A line as a short key. The agent of Wazuh changes JSON lines a little: long numbers lose digits. So JSON is compared by its content. Broken letters: the agent writes one sign for them, sometimes several"""
    if line[:1] == "{":
        try: line = json.dumps(json.loads(line, parse_int=lambda x: f"{float(x):.12g}" if len(x) < 300 else x, parse_float=lambda x: f"{float(x):.12g}"), sort_keys=True)
        except (ValueError, RecursionError): pass
    return hashlib.blake2b(re.sub("(?:\ufffd|\\\\ufffd)+", "?", line).encode("utf-8", "replace"), digest_size=12).digest()
HEAD = re.compile(r"^(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}[-/]\d\d[-/]\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?) +")
def kind(line):
    """The kind of a line that our decoders do not take: the program and its first words, without names, numbers and addresses. "Accepted password", "Server listening" """
    if line[:1] == "{":
        m = re.search(r'"(?:event_type|rule|program)": ?"([^"]{1,60})"', line); return "JSON " + (m[1] if m else "")
    if m := re.match(r"[\d-]+ [\d:,]+ fail2ban\.(\w+) +\[\d+\]: (\w+) +(?:\[[^\]]*\] )?([A-Za-z]+)", line): return f"fail2ban {m[2]} {m[3]}"
    text = HEAD.sub("", line, count=1); out, skip = [], False
    for w in text.split()[:9]:
        if skip: out.append("*"); skip = False; continue
        m = re.match(r"\[?([A-Za-z_.-]{2,})", w); out.append(m[1] if m and "@" not in w and not re.search(r"\d", m[1]) else "*"); skip = w.lower() in ("user", "for", "from", "by", "to", "(to")
    return " ".join(out[1:6])  # the first word of a system log is the name of the server
def read(l, ours, known, a, b, bad):
    """Fills l.lines with the lines of the time a to b that Wazuh should have. l.first: the oldest time in the files"""
    l.lines, l.first, l.zones, l.strange = [], None, C(), 0
    for path in l.files:
        try:
            with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
                begun = False
                for n, raw in enumerate(f, 1):
                    line = raw.rstrip(b"\r\n").decode("utf-8", "replace"); k = ours(line)
                    if not begun and (t := when(line)[0]) is not None: begun = True; l.first = t if l.first is None else min(l.first, t)
                    if k is None and (not known or (k := kind(line)) not in known): continue  # no decoder takes such lines
                    t, zone = when(line)
                    if t is None: l.strange += 1; continue
                    if a <= t < b: l.zones[zone] += 1; l.lines.append((t, content(line), k, path, n))
        except (OSError, EOFError) as e: bad.append(f"{path}: {getattr(e, 'strerror', None) or 'the file is damaged'}")
    l.lines.sort(key=lambda x: x[0])
# ---- Wazuh
who = lambda agent: {"wildcard" if "*" in agent else "term": {"wazuh.agent.name": agent}}
def ask(w, body, what, index=ALL):
    r = need(w.call("POST", f"/{index}/_search?allow_partial_search_results=false", body, timeout=120), what)
    if r.get("timed_out") or r.get("_shards", {}).get("failed"): raise Stop(f"{what}: Wazuh could not read all of its data ({r.get('_shards')}). Perhaps it is still starting. Try again in some minutes.")
    return r
def pages(w, index, fields, filters, a, b):
    """[(time, event)] page by page: every event from a to b, seconds, once and in the order of time"""
    lo, hi = int(a * 1000), int(b * 1000)
    while lo < hi:
        r = ask(w, {"size": PAGE, "track_total_hits": True, "timeout": "60s", "_source": fields, "sort": [{"@timestamp": "asc"}], "query": {"bool": {"filter": [*filters, {"range": {"@timestamp": {"gte": lo, "lt": hi, "format": "epoch_millis"}}}]}}}, "read the events", index)
        hits = need((200, r), "read the events", "hits", "hits"); ms = [int(h["sort"][0]) for h in hits]; ms = [m // 10 ** 6 if m > 10 ** 15 else m for m in ms]
        more = r["hits"]["total"]["value"] > len(hits); end = ms[-1] if more else hi
        if more and end == lo: raise Stop(f"Wazuh holds more than {PAGE} events of one thousandth of a second. This program cannot read them all.")
        yield [(m / 1000, h) for h, m in zip(hits, ms) if m < end]; lo = end
def events(w, agent, a, b):
    """(time, name of the log file, space, original line) of every event from a to b, seconds"""
    for page in pages(w, ALL, ["event.original", "wazuh.protocol.location", "wazuh.space.name"], [who(agent)], a, b):
        for t, h in page:
            s = h["_source"]; o = s.get("event", {}).get("original"); g = s.get("wazuh", {})
            if isinstance(o, str): yield t, os.path.basename(str(g.get("protocol", {}).get("location"))), g.get("space", {}).get("name"), o
def overview(w, agent):
    """What Wazuh ever got from this server: {(log file, decoder or None): time of the first event}, time of the newest event, names of the servers that Wazuh knows"""
    r = ask(w, {"size": 0, "query": {"match_all": {}}, "aggs": {"names": {"terms": {"field": "wazuh.agent.name", "size": 1000}}, "own": {"filter": who(agent), "aggs": {"new": {"max": {"field": "@timestamp"}}, "log": {"terms": {"field": "wazuh.protocol.location", "size": 500}, "aggs": {"first": {"min": {"field": "@timestamp"}}, "dec": {"terms": {"field": "wazuh.integration.decoders", "size": 100}, "aggs": {"first": {"min": {"field": "@timestamp"}}}}}}}}}}, "read the overview")
    g = r["aggregations"]; first = {}
    for l in g["own"]["log"]["buckets"]:
        n = os.path.basename(str(l["key"]))
        for k, v in [(None, l["first"]["value"])] + [(d["key"], d["first"]["value"]) for d in l["dec"]["buckets"]]: first[n, k] = min(v / 1000, first.get((n, k), 9e15))
    return first, (g["own"]["new"].get("value") or 0) / 1000, sorted(x["key"] for x in g["names"]["buckets"])
def loaded(w):
    """{our decoder: time from which it surely works}. Wazuh keeps the date on which a decoder came. {} if this user may not read it"""
    try: return {d["name"]: moment_of(d["metadata"]["date"], "date") + LOOK + 60 for d in documents(w, "decoders", "custom") if d.get("metadata", {}).get("date")}
    except (Stop, KeyError, TypeError): return {}
def samples(w, agent, name, taker):
    """The kinds of lines of this log file that the decoders of Wazuh itself store: from its newest 2,000 events"""
    r = ask(w, {"size": 2000, "timeout": "60s", "_source": ["event.original"], "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [who(agent), {"wildcard": {"wazuh.protocol.location": "*" + re.sub(r"([*?\\])", r"\\\1", name)}}]}}}, "read examples")
    return {kind(o) for h in r["hits"]["hits"] if isinstance(o := h["_source"].get("event", {}).get("original"), str) and not taker(o)}
# ---- compare
class Have:
    """How often each line is in Wazuh. One line can be stored in two spaces, by our decoders and by those of Wazuh. That is one line"""
    def __init__(s): s.n, s.t, s.names = C(), {}, C()
    def add(s, rows):
        for t, name, space, o in rows: k = content(o); s.n[name, space, k] += 1; s.t.setdefault((name, k), t); s.names[name, space] += 1
        s.spaces = {x for _, x in s.names}
    def count(s, name, k): return max((s.n.get((name, x, k), 0) for x in s.spaces), default=0)
def clocks(logs, have, zone):
    """Finds out how far the time in each log file is from the time of Wazuh: a wrong clock, or a file without a time zone. l.shift: seconds to add"""
    todo = []
    for l in logs:
        once = C(x[1] for x in l.lines); lag = [have.t[l.name, x[1]] - x[0] for x in l.lines if once[x[1]] == 1 and (l.name, x[1]) in have.t]; l.shift, l.known = 0, False
        if not lag: todo.append(l); continue
        mid = statistics.median(lag); q = sorted(lag); same = q[len(q) * 9 // 10] - q[len(q) // 10] < 300  # late lines arrive together, so their delays differ. A wrong clock is always wrong by the same time
        l.known = True; l.zoned = l.zones[True] > l.zones[False]
        if mid < -120 or (mid > 600 and same and len(lag) >= 5): l.shift = round(mid / 900) * 900 if not l.zoned and abs(mid - round(mid / 900) * 900) < 120 else round(mid / 60) * 60
    for l in todo:  # nothing of this file is in Wazuh, so take the other files of this server
        l.zoned = l.zones[True] > l.zones[False]; like = [x.shift for x in logs if x.known and x.zoned == l.zoned]
        l.shift = statistics.mode(like) if like else 0 if l.zoned else -zone if zone is not None else -local_zone()
        if not like and not l.zoned and l.lines and zone is None: l.note = f"no time zone in this file: read as the time of this computer ({name_of(local_zone())})"
        if not like and not l.zoned and l.lines and zone is not None: l.note = f"time zone {name_of(zone)}, from --zone"
def local_zone(): return time.localtime().tm_gmtoff
def name_of(sec): return f"{'-' if sec < 0 else '+'}{abs(sec) // 3600:02}:{abs(sec) % 3600 // 60:02}"
def words(sec): h, m = divmod(round(abs(sec) / 60), 60); return " ".join([f"{h} h"] * bool(h) + [f"{m} min"] * bool(m)) or "0 min"
def compare(l, have, first, load, a, b, now):
    """l.missing: lines that Wazuh should have. l.new: lines from a time when Wazuh did not get this file or did not know this kind of line yet, with the reason. l.way: may still come. l.times: all lines that were judged"""
    l.missing, l.new, l.way, l.ok, l.times = [], [], 0, 0, []; used = C(); never = 9e15; seen = {}
    for x in l.lines:
        if have.count(l.name, x[1]): seen[x[2]] = min(seen.get(x[2], never), x[0] + l.shift)
    file = min([first.get((l.name, None), never), *seen.values()])
    begin = {k: min(seen.get(k, never), first.get((l.name, k), never), load.get(k, never)) if k.startswith("decoder/") else file for k in {x[2] for x in l.lines}}
    for t, key, k, path, n in l.lines:
        t += l.shift
        if not a <= t < b: continue
        used[key] += 1
        if have.count(l.name, key) >= used[key]: l.ok += 1; l.times.append(t)
        elif t > now - WAY: l.way += 1
        elif t < file: l.new.append(("", file))
        elif t < begin[k]: l.new.append((k.split("/")[1], begin[k]))
        else: l.missing.append((t, k, path, n)); l.times.append(t)
def gaps(logs):
    """[(first second, last second, {log file: (missing, all lines in this time)})]"""
    out = []
    for t, n in sorted((t, l.name) for l in logs for t, *_ in l.missing):
        if out and t - out[-1][1] <= PAUSE: out[-1][1] = t; out[-1][2][n] += 1
        else: out.append([t, t, C([n])])
    all_ = {l.name: l.times for l in logs}; return [(a, b, {n: (x, bisect.bisect_right(all_[n], b) - bisect.bisect_left(all_[n], a)) for n, x in sorted(c.items())}) for a, b, c in out]
# ---- what the rules would have said
def load_rules(bundle):
    server = {r for d in bundle["detectors"] if "windows" not in d.get("suffix", "") for r in d["rules"]}
    return [(r["metadata"]["title"], r["level"], Rule(r["metadata"]["title"], det=r["detection"], exact=True)) for r in bundle["rules"] if r["metadata"]["title"] in server or r.get("id") in server or r.get("sigma_id") in server]
def lines_at(places):
    """{(file, number): line} of these places only"""
    want = collections.defaultdict(set); out = {}
    for p, n in places: want[p].add(n)
    for p, ns in want.items():
        with (gzip.open if p.endswith(".gz") else open)(p, "rb") as f:
            for n, raw in enumerate(f, 1):
                if n in ns: out[p, n] = raw.rstrip(b"\r\n").decode("utf-8", "replace")
    return out
def clean(text, n=60):
    """Safe to show: no signs that change a terminal, no long random parts such as keys in a path"""
    text = "/".join("..." if len(p) >= 20 and re.search(r"\d", p) and re.search(r"[A-Za-z]", p) else p for p in str(text).split("/")); text = "".join(c if " " <= c <= "~" else "?" for c in text); return text[:n] + "..." * (len(text) > n)
def address(e, line):
    a = e.get("source.ip") or ((re.search(r" from ([0-9A-Fa-f.:]+)(?: port |$)", line) or [0, ""])[1]); return a if re.fullmatch(r"[0-9A-Fa-f.:]{3,45}", str(a)) else "-"
def judge(missing, dec, rules):
    """[(level, rule, address, times, paths, places)], {address: lines}, lines without a rule, logins"""
    text = lines_at([(p, n) for _, _, p, n in missing]); hits, adr, none, login = {}, C(), 0, C()
    for t, k, p, n in sorted(missing):
        line = text.get((p, n), ""); e = dec.fields(line) or {}; s = address(e, line); adr[s] += s != "-"; found = False
        path = e.get("url.path") or ""; path = clean(re.split(r"[?;#]", path[0] if isinstance(path, list) else path)[0])  # a long path is a list of pieces
        for title, level, r in rules if e else []:
            if r.match(e): h = hits.setdefault((level, title, s), ([], C(), [])); h[0].append(t); h[1][path] += 1; h[2].append(f"{os.path.basename(p)}, line {n}"); found = True
        if m := re.search(r"sshd(?:-session)?\[\d+\]: (Accepted|Failed) ", line): login[m[1], s] += 1
        none += not found
    return sorted(((*k, *v) for k, v in hits.items()), key=rank), +adr, none, login
# ---- did our rules look at every event?
def flat(d, p=""):
    """{"a": {"b": 1}} -> {"a.b": 1}"""
    out = {}
    for k, v in d.items(): out.update(flat(v, p + k + ".") if isinstance(v, dict) else {p + k: v})
    return out
class Detector:
    """One of our detectors as it is on the server, with its rules as they are in the live space"""
    def __init__(s, d, texts):
        stamp = lambda x: x / 1000 if isinstance(x, (int, float)) else 0; every = d.get("schedule", {}).get("period", {}); s.name, s.on, s.since, s.rules, s.strange = d["name"], bool(d.get("enabled")), stamp(d.get("enabled_time")), [], []; s.events = s.must = s.found = s.missing = 0
        s.index = d["inputs"][0]["detector_input"]["indices"]; s.run = 2 * 60 * every.get("interval", 5) * {"MINUTES": 1, "HOURS": 60, "DAYS": 1440}.get(every.get("unit"), 1) + 60; changed = stamp(d.get("last_update_time"))
        for r in sorted((texts[i] for i in used_rules(d) if i in texts), key=lambda r: r["metadata"]["title"]):
            title, m = r["metadata"]["title"], r["metadata"]; det = r["detection"]
            if r.get("enabled") is False: continue
            try:
                if not all(isinstance(v, dict) and all(set(k.split("|")[1:]) <= {"contains", "startswith", "endswith", "re", "all"} for k in v) for n, v in det.items() if n != "condition"): raise ValueError
                rule = Rule(title, det=det, exact=True); rule.match({})
            except (ValueError, SyntaxError, KeyError, TypeError, AttributeError): s.strange.append(title); continue
            try: made = moment_of(m.get("modified") or m["date"], "date")
            except (Stop, KeyError, AttributeError): made = 0
            # The date is from the draft space. The rule works when the update is done: the detector is changed last. Without that time: 15 minutes
            s.rules.append((title, r.get("level"), rule, (changed if 0 <= changed - made <= 3600 else made + 900) + s.run if made else 0, made))
def live(w, bundle):
    """Our detectors on the server, rules that no detector uses, sentences about what cannot judge"""
    name = bundle["integration"]["metadata"]["title"]; texts = {r["id"]: r for r in documents(w, "rules", "custom")}; own = [d for d in (unwrap(h, "detector") for h in search(w, DETECTORS + "/_search")) if str(d.get("detector_type")).lower() == name.lower()]
    if not own: raise Stop("this user sees no detector of our kit in Wazuh. Is the kit installed (tools/install_wazuh5.py), and may this user read detectors?")
    dets = [Detector(d, texts) for d in sorted(own, key=lambda d: d["name"])]; used = {i for d in own for i in used_rules(d)}; ours = {i for d in documents(w, "integrations", "custom") if d["metadata"]["title"] == name for i in d.get("rules") or []}
    out = sorted({texts[i]["metadata"]["title"] for i in ours if i in texts and (i not in used or texts[i].get("enabled") is False)}); bad = []
    for s in bundle["detectors"]:
        if name + s["suffix"] not in [d.name for d in dets] and (idle := set(s["rules"]) & set(out)): bad.append(f"the detector {name + s['suffix']} is not there. {len(idle)} of its rules find nothing. Was it deleted? tools/install_wazuh5.py --update brings it back."); out = [x for x in out if x not in idle]
    for d in dets:
        if not d.on: bad.append(f"the detector {d.name} is switched off. Its {len(d.rules)} rules find nothing.")
        if d.strange: bad.append(f"{d.name}: this program cannot calculate {len(d.strange)} rules: {', '.join(d.strange[:5])}{' ...' * (len(d.strange) > 5)}")
    return dets, out, bad
def titles_of(w, index, ids):
    """{event: titles of its findings}"""
    out, todo = collections.defaultdict(set), [ids[i:i + 1000] for i in range(0, len(ids), 1000)]
    while todo:
        part = todo.pop(); r = ask(w, {"size": 10000, "track_total_hits": True, "_source": ["event.doc_id", "wazuh.rule.title"], "query": {"bool": {"filter": [{"terms": {"event.doc_id": part}}]}}}, "read the findings", index)
        if r["hits"]["total"]["value"] > len(r["hits"]["hits"]) and len(part) > 1: todo += [part[::2], part[1::2]]; continue
        for h in r["hits"]["hits"]: e = flat(h["_source"]); out[e.get("event.doc_id")].add(e.get("wazuh.rule.title"))
    return out
class Judged: way = events = long = 0
def judged(w, dets, agent, a, b, now):
    """Compares every event with the findings that it must have"""
    j = Judged(); j.hits, j.new, j.off, j.gone, j.servers = {}, C(), C(), C(), {}; indexes = sorted({i for d in dets for i in d.index})
    for index in indexes:
        mine = [d for d in dets if index in d.index]; place = index.replace("wazuh-events-", "wazuh-findings-"); fields = sorted({k.split("|")[0] for d in mine for _, _, r, *_ in d.rules for s in r.sel.values() for k in s} | {"source.ip", "url.path", "wazuh.agent.name"})
        oldest = need((200, ask(w, {"size": 0, "aggs": {"old": {"min": {"field": "@timestamp"}}}}, "read the findings", place)), "read the findings", "aggregations", "old").get("value"); oldest = oldest / 1000 if oldest else 9e15
        for page in pages(w, index, fields, [who(agent)] if agent else [], a, b):
            want = []
            for t, h in page:
                raw = flat(h["_source"]); e = stored({k: v for k, v in raw.items() if k not in h.get("_ignored", [])}); j.long += e != raw; j.events += 1; seen = {}
                for d in mine:
                    d.events += 1
                    for title, level, r, works, made in d.rules:
                        if r.match(e, cut=False): seen.setdefault(title, []).append((d, level, works, made))
                if seen: want.append((t, h["_id"], e, seen))
            have = titles_of(w, place, [x[1] for x in want]) if want else {}
            for t, i, e, seen in want:
                server = "".join(c if " " <= c <= "~" else "?" for c in str(e.get("wazuh.agent.name"))[:60]); l = j.servers.setdefault(server, Log(server)); lost = False
                for title, who_ in seen.items():
                    d, level, works, made = min(who_, key=lambda x: x[2]); d.must += 1
                    if title in have.get(i, ()): d.found += 1; continue
                    if t > now - max(WAY, d.run): j.way += 1; d.must -= 1
                    elif t < works: j.new[title, made] += 1; d.must -= 1
                    elif d.on and t < d.since + d.run: j.off[d.name, d.since] += 1; d.must -= 1
                    elif t < oldest: j.gone[place, oldest] += 1; d.must -= 1
                    else:
                        d.missing += 1; lost = True; path = e.get("url.path") or ""; path = clean(re.split(r"[?;#]", str(path[0] if isinstance(path, list) else path))[0]); s = e.get("source.ip"); s = str(s[0] if isinstance(s, list) else s)
                        x = j.hits.setdefault((level, title, f"{server}, address {s if re.fullmatch('[0-9A-Fa-f.:]{3,45}', s) else '-'}"), ([], C(), [])); x[0].append(t); x[1][path] += 1; x[2].append(f"event {i}")
                l.times.append(t); lost and l.missing.append((t,))
    for l in j.servers.values(): l.times.sort()
    return j
# ---- the report
rank = lambda x: (LEVELS.index(x[0]) if x[0] in LEVELS else 9, x[3][0])
def show_gaps(holes, limit, clock, out):
    for x, y, c in holes[:limit]: out(f"  {clock(x, '%Y-%m-%d %H:%M:%S')} " + (f"to {clock(y, '%H:%M:%S')}  " if clock(x) != clock(y) or int(x) != int(y) else " " * 13) + ", ".join(f"{n} {m} of {z}" for n, (m, z) in c.items()))
    if len(holes) > limit: out(f"  ... and {len(holes) - limit} more. --all shows them")
def show_hits(hits, limit, clock, out, front=""):
    for level, title, s, times, paths, places in hits[:limit]:
        span = clock(times[0], "%m-%d %H:%M:%S") + (f" to {clock(times[-1], '%H:%M:%S')}" if times[-1] != times[0] else ""); show = [x for x, _ in paths.most_common(3) if x]; paths.pop("", 0)
        out(f"  {str(level).upper():7} {title}\n          {len(times)} x, {front}{s}, {span}" + (f", {', '.join(show)}{' ...' * (len(paths) > 3)}" if show else "") + f". First: {places[0]}")
    if len(hits) > limit: out(f"  ... and {len(hits) - limit} more. --all shows them")
def moment_of(text, what):
    try: d = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError: raise Stop(f"{what}: write the time like this: \"2027-01-15 05:30\"") from None
    return calendar.timegm(d.utctimetuple()) if d.tzinfo else time.mktime(d.timetuple())
def zone_of(text):
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", text or "")
    if text and not m: raise Stop("--zone: write it like this: +02:00")
    return int(m[1] + "1") * (int(m[2]) * 3600 + int(m[3]) * 60) if m else None
def main(argv=None, w=None, now=None, out=print):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); p.add_argument("logs", nargs="*", metavar="FILE", help="log files or folders"); p.add_argument("--agent", help="name of the server in Wazuh. Not needed with --judged alone"); p.add_argument("--judged", action="store_true", help="did our rules look at every event in Wazuh?")
    p.add_argument("--from", dest="a"); p.add_argument("--to", dest="b"); p.add_argument("--last", type=float, metavar="HOURS"); p.add_argument("--utc", action="store_true"); p.add_argument("--zone"); p.add_argument("--all", action="store_true"); p.add_argument("--content", metavar="FOLDER", default=H + "/rules/wazuh5", help="the version of the rules, as for install_wazuh5.py"); o = p.parse_args(argv)
    if not o.logs and not o.judged: p.error("name the log files, or take --judged")
    if o.logs and not o.agent: p.error("--agent: from which server are these log files?")
    ends = []; now = now or time.time(); good = {check: "everything is in Wazuh", check_rules: "our rules looked at every event"}
    for part in [check] * bool(o.logs) + [check_rules] * o.judged:
        if ends: out("\n" + "-" * 80 + "\n")
        try: w = w or start(); ends.append(part(o, w, now, out)); continue
        except Stop as e: out(f"\nCOULD NOT CHECK: {str(e).split(' Run this script')[0]}\nThis does not mean that {good[part]}.")
        except Unknown as e: out(f"\nCOULD NOT CHECK: this program does not know {e} in {o.content}/bundle.json.\nThis does not mean that {good[part]}.")
        except KeyboardInterrupt: out("\nCOULD NOT CHECK: interrupted."); return 2
        ends.append(2)
    return 1 if 1 in ends else max(ends)
def start():
    if not os.environ.get("WAZUH_URL"): raise Stop("WAZUH_URL is not set. See the first lines of --help.")
    return connect()
def frame(o, now):
    """The time to look at, a function that writes times, and our content"""
    if o.last is not None and (o.a or not 0 < o.last <= 10000): raise Stop("--last: a number of hours, and not together with --from.")
    b = moment_of(o.b, "--to") if o.b else now; a = moment_of(o.a, "--from") if o.a else b - (o.last or 24) * 3600; clock = lambda t, form="%H:%M": time.strftime(form, (time.gmtime if o.utc else time.localtime)(t))
    if a >= b: raise Stop("the end lies before the beginning.")
    if a > now: raise Stop("this time lies in the future.")
    try: bundle = json.load(open(o.content + "/bundle.json"))
    except (OSError, ValueError) as e: raise Stop(f"cannot read {o.content}/bundle.json: {e}") from None
    return a, min(b, now), clock, bundle, "UTC" if o.utc else f"{name_of(local_zone())}, the time of this computer"
def check_rules(o, w, now, out):
    a, b, clock, bundle, zone_text = frame(o, now); day = "%Y-%m-%d %H:%M"; dets, unused, unsure = live(w, bundle); j = judged(w, dets, o.agent, a, b, now); s = lambda n: "s" * (n != 1); limit = 10 ** 9 if o.all else 40
    out(f"Did our rules look at every event in Wazuh? {'Server ' + o.agent if o.agent else 'All servers'}, {clock(a, day)} to {clock(b, day)} ({zone_text})\n"); out(f"{'detector':34}{'rules':>6}{'events':>10}{'must find':>11}{'found':>9}{'missing':>9}")
    for d in dets: out(f"{d.name[:33]:34}{len(d.rules):>6}{d.events:>10,}{d.must:>11,}{d.found:>9,}{d.missing:>9,}" + "  switched off" * (not d.on))
    note = [f"{j.way:,} finding{s(j.way)} for events of the last minutes may still come."] * bool(j.way) 
    if j.new: few = 10 ** 9 if o.all else 3; note.append(f"{sum(j.new.values()):,} time{s(sum(j.new.values()))} an event fits a rule that is newer than the event. That is no fault. " + ", ".join(f"\"{t}\" ({n:,} x, changed {clock(m, day)})" for (t, m), n in j.new.most_common(few)) + f", and {len(j.new) - few} more rules" * (len(j.new) > few))
    if j.long: note.append(f"{j.long:,} event{s(j.long)} hold{'s' * (j.long == 1)} a text that is too long for Wazuh. No rule can see this text.")
    if unused: note.append(f"{len(unused)} rule{s(len(unused))} of our kit {'is' if len(unused) == 1 else 'are'} switched off or in no detector, and not checked here: {', '.join(unused[:5])}{' ...' * (len(unused) > 5)}")
    for x in note: out("- " + x if x is not note[0] else "\n- " + x)
    missing = sum(d.missing for d in dets); must = sum(d.must for d in dets); holes = gaps(j.servers.values())
    if missing:
        n = sum(len(l.missing) for l in j.servers.values()); out(f"\nNOT JUDGED: {n:,} event{s(n)} in {len(holes)} gap{s(len(holes))}. {'It is' if n == 1 else 'They are'} in Wazuh, but {missing:,} finding{s(missing)} of our rules {'is' if missing == 1 else 'are'} missing.\n"); show_gaps(holes, limit, clock, out)
        out("  Was there an update, a stop of the Wazuh indexer, too little memory, or a change of a detector at this time?"); hits = sorted(((*k, *v) for k, v in j.hits.items()), key=rank); out(f"\nOur rules would have found this ({len(hits)} kinds of alerts, the most serious first):\n"); show_hits(hits, limit, clock, out)
        out("\nWazuh does not look at these events again by itself, and no alarm came for them. docs/install-wazuh5.md, \"Check some minutes again\", shows how to do it.")
    for (n, t), c in j.off.items(): unsure.append(f"{n}: {c:,} finding{s(c)} missing for events before {clock(t, day)}. The detector works since then. Was it new, or was it switched off before?")
    for (n, t), c in j.gone.items(): unsure.append(f"{c:,} finding{s(c)} missing for events before {clock(t, day)}. The oldest finding in {n} is from then. Did Wazuh delete older ones?" if t < 9e15 else f"this user sees no finding at all in {n}, but {c:,} must be there. May this user read them?")
    if not j.events: unsure.append("Wazuh has no event" + (f" of a server with the name {o.agent}" if o.agent else "") + " in this time.")
    if unsure: out("\nCOULD NOT CHECK EVERYTHING:"); [out(f"  - {x}") for x in unsure]
    if not missing and not unsure: out(f"\nOur rules looked at every event: {must:,} of {must:,} findings are there." if must else "\nNo event in this time fits one of our rules, so no finding is missing. This does not show that the rules work.")
    return 1 if missing else 2 if unsure else 0
def check(o, w, now, out):
    a, b, clock, bundle, zone_text = frame(o, now); zone = zone_of(o.zone); day = "%Y-%m-%d %H:%M"; logs, bad = find(o.logs)
    dec = Decoders(bundle["decoders"])
    first, newest, names = overview(w, o.agent)
    if not newest: raise Stop(f"Wazuh has no event of a server with the name {o.agent}. It knows: {', '.join(names[:30]) or 'none'}.")
    have = Have(); end = min(now, b + 600); have.add(events(w, o.agent, a - EARLY, end)); sent = {n for n, _ in first}; logs = [logs[n] for n in sorted(logs)]
    for l in logs: read(l, dec.taker, samples(w, o.agent, l.name, dec.taker) if l.name in sent else set(), a - WIDE, b + WIDE, bad)
    def all_():
        clocks([l for l in logs if l.lines], have, zone)
        for l in logs: compare(l, have, first, load, a, b, now)
    load = loaded(w); all_(); last = min(now, b + LATE)
    if end < last and any(l.missing or l.new for l in logs): have.add(events(w, o.agent, end, last)); all_()
    # ---- the text
    out(f"Server {o.agent}, {clock(a, day)} to {clock(b, day)} ({zone_text}). Newest event of this server in Wazuh: {clock(newest, day + ':%S')}\n")
    out(f"{'log file':24}{'lines for Wazuh':>16}{'in Wazuh':>10}{'missing':>9}  remark"); idle = []; unsure = []
    for l in logs:
        n = l.ok + len(l.missing) + len(l.new) + l.way; note = [l.note] if l.note else []
        if not l.lines and l.name not in sent:
            if any(x.startswith(tuple(f + ":" for f in l.files)) for x in bad): continue
            idle.append(l.name)
            if l.asked: unsure.append(f"{l.name}: Wazuh never got a line of this file from this server, and our decoders know none of its lines. Is the name the same as on the server?")
            continue
        if l.shift and l.zoned: note.append(f"the clock of this server is {words(l.shift)} {'behind' if l.shift > 0 else 'ahead'}. The times here are corrected")
        elif l.shift and not l.note: note.append(f"time zone of this file: {name_of(-l.shift)}")
        if l.way: note.append(f"{l.way} from the last 3 minutes may still be on the way")
        if l.new: note.append(f"{len(l.new)} not judged, see below")
        out(f"{l.name[:23]:24}{n:>16,}{l.ok:>10,}{len(l.missing):>9,}  {'. '.join(note)}")
        if l.strange: unsure.append(f"{l.name}: {l.strange} lines have no time that this program can read.")
        if l.first is None and l.asked and not l.strange: unsure.append(f"{l.name}: there is no line in this file.")
        if l.first is not None and l.first + l.shift > a + 60 and (lost := sum(v for (name, _, k), v in have.n.items() if name == l.name) - len({x[1] for x in l.lines})) > 0 and any(have.t[l.name, k] < l.first + l.shift - 60 for (name, k) in have.t if name == l.name and have.t[l.name, k] >= a): unsure.append(f"{l.name}: this file begins at {clock(l.first + l.shift, day)}, and Wazuh has older events of it. Give the older file too ({l.name}.1 or similar).")
    if idle: out(f"\nNot sent to Wazuh, and nothing for our rules in them: {', '.join(idle[:12])}{' ...' * (len(idle) > 12)}")
    for (n, k, f), c in sorted(C((l.name, *x) for l in logs for x in l.new).items()):
        text = f"{n}: {c:,} line{'s' * (c != 1)} "
        if not k: unsure.append(text + (f"from before {clock(f, day)}. The oldest event of this file in Wazuh is from then. Was the file new for Wazuh, or did Wazuh delete older events? If not, these lines are missing too." if f < 9e15 else "that our decoders know, but Wazuh never got a line of this file from this server. Is the file sent, with this name?"))
        else: unsure.append(text + (f"for our decoder {k} from before {clock(f, day)}. Was this decoder new then? If not, these lines are missing too." if f < 9e15 else f"for our decoder {k}. Wazuh never stored one from this server. Is this version of our decoders loaded?"))
    holes = gaps(logs); missing = sum(len(l.missing) for l in logs); limit = 10 ** 9 if o.all else 40
    if missing:
        out(f"\nMISSING: {missing:,} line{'s' * (missing != 1)} in {len(holes)} gap{'s' * (len(holes) != 1)}. They are in the log files, but not in Wazuh.\n")
        show_gaps(holes, limit, clock, out)
        out("  A stop of the Wazuh manager leaves a short gap: up to about 25 seconds with its default settings, less with a shorter indexer_flush_interval. It ends at the stop or some seconds before it.\n  Is the gap longer? Then ask if the agent was stopped, and by whom. See docs/install-wazuh5.md, \"So that Wazuh loses fewer events\".")
        hits, adr, none, login = judge([x for l in logs for x in l.missing], dec, load_rules(bundle)); out(f"\nOur rules would have found this in the missing lines ({len(hits)} kinds of alerts, the most serious first):\n" if hits else "\nNone of our rules would have found something in the missing lines.")
        show_hits(hits, limit, clock, out, "address ")
        if adr: out(f"\nAddresses in the missing lines: " + ", ".join(f"{x} ({n})" for x, n in adr.most_common(10)) + (" ..." if len(adr) > 10 else ""))
        if login: out("SSH logins in the missing lines (our kit has no rule for them, Wazuh has its own): " + ", ".join(f"{k.lower()} from {s}: {n}" for (k, s), n in login.most_common(10)))
        out(f"{none} of the missing lines fit no rule. Alarms that count, such as \"5 refusals in 10 minutes\", are not calculated here.\nLook at these lines in the log files. Wazuh does not get them any more by itself.")
    for x in bad: unsure.append(f"cannot read {x}")
    if not any(l.lines for l in logs) and not unsure: unsure.append("no line in these files is for Wazuh.")
    if unsure: out("\nCOULD NOT CHECK EVERYTHING:"); [out(f"  - {x}") for x in unsure]
    n = sum(l.ok for l in logs)
    if not missing and not unsure: out(f"\nNothing is missing: {n:,} of {n:,} lines are in Wazuh." if n else "\nThere was no line for Wazuh in this time, so nothing is missing. This does not show that the way to Wazuh works.")
    return 1 if missing else 2 if unsure else 0
if __name__ == "__main__": sys.exit(main())
