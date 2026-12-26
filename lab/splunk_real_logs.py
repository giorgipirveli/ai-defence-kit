#!/usr/bin/env python3
"""The real log files of a server in a real Splunk: run every search of the kit over them and compare with our own evaluator, and if you like with the findings of a running Wazuh.

  python3 lab/splunk_real_logs.py --local                                  only the evaluator, no Splunk
  SPLUNK_ACCEPT=yes python3 lab/splunk_real_logs.py                        with a throwaway Splunk (docker, up to 4 GB of memory, no way to the internet)
  ... --wazuh web1                                                         also count the findings of the agents whose name begins like this, in your own Wazuh test server (top of tools/wazuh5.py, reads only)
  ... --versions FILE    [{"from": "2026-01-14T10:50:00Z", "rules": "/path/rules/sigma"}, {"from": ..., "rules": null}]   which rules were loaded in Wazuh at what time (null: none)
  ... --own FILE         [{"from": ..., "to": ..., "src": "127.0.0.1", "what": "..."}]   your own tests. They are counted apart. "from", "to" or "src" may be missing
  ... --before FILE      an older savedsearches.conf: how many alerts did it make, how many does the kit make now, and is every server, address and account still in them?
  ... --out FILE         all numbers as JSON

Log files of an attack hold passwords. So this program prints only names of rules, numbers, times and addresses, never a line of a log. Splunk's container and its copy of the logs are removed at the end."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import argparse, bisect, calendar, collections, configparser, datetime, glob, json, re, shutil, sys, time, yaml
sys.path[:0] = [H + "/tools"]; from read_logs import Decoders, moment; from sigma_eval import Rule; from splunk_lab import APP, Splunk, read
C = collections.Counter
NAMES = {"egress.log": "kern.log", **{n: n for n in ("nginx.json", "waf.json", "error.log", "falco.json", "eve.json", "auth.log", "fail2ban.log", "keeper.log", "kern.log", "journal.log", "guard.json")}}  # name in the folder -> name in PROPS of tools/splunk_lab.py
SURICATA = Decoders(json.load(open(H + "/rules/wazuh5/bundle.json"))["decoders"])  # they find the visitor behind our own web server, see tools/visitor.py
def source(line):  # the address that a line is about, for the split into attacker, own tests and others
    if line[:1] == "{" and '"event_type"' in line and (f := SURICATA.fields(line)): return f.get("source.ip", "-")
    if line[:1] == "{": m = re.search(r'"src_ip": ?"([^"]+)"', line)
    else: m = re.search(r"\[client ([0-9A-Fa-f.:]+)\]", line) or re.search(r"\] Ban ([0-9A-Fa-f.:]+)", line) or re.search(r" address=(\S+)", line) or re.search(r" SRC=(\S+)", line) or re.search(r" from ([0-9A-Fa-f.:]+) port ", line)
    return m[1] if m else "-"
def lines(folders):
    """(folder, log file, line). Of the Suricata log only alerts and names: the kit reads nothing else of it, and connections are 99 percent of it."""
    for d in folders:
        for f in sorted(os.listdir(d)):
            if f in NAMES:
                for l in open(f"{d}/{f}", errors="replace"):
                    if f != "eve.json" or '"event_type":"alert"' in l or '"event_type":"dns"' in l: yield d, NAMES[f], l.rstrip("\n")
def app_searches(path=f"{H}/rules/splunk/{APP}/default/savedsearches.conf"):
    sv = configparser.RawConfigParser(strict=True, delimiters=("=",)); sv.optionxform = str
    if not sv.read(path): sys.exit(f"There is no file {path}")
    return {n: dict(sv[n]) for n in sv.sections() if n.startswith("AI agents - ")}
# ---- alerts: Splunk runs each search every few minutes over the last 30 minutes, and keeps back a second alert with the same alert.suppress.fields for an hour
FILL = " | fillnull value=unknown "
def alerts(events, every, span, hold):
    """events: [(time, group)], times in seconds. The alerts of Splunk's schedule: [(time of the run, group)]"""
    out, last, ev = [], {}, sorted(events)
    if not ev: return out
    t = ev[0][0] // every * every + every
    while t <= ev[-1][0] + span:
        for g in sorted({g for x, g in ev[bisect.bisect_left(ev, (t // 60 * 60 - span,)):bisect.bisect_left(ev, (t,))]}):
            if t - last.get(g, -1e12) >= hold: last[g] = t; out.append((t, g))
        t += every
    return out
def plan(c): return int(re.match(r"\*/(\d+) ", c["cron_schedule"])[1]) * 60, int(re.match(r"-(\d+)m@m", c["dispatch.earliest_time"])[1]) * 60, int(c["alert.suppress.period"].rstrip("h")) * 3600
def compare(sp, S, OLD, res, k):
    """Old and new form of every search that lists events, over the same time in the same Splunk"""
    one = lambda v: tuple(sorted(v)) if isinstance(v, list) else v
    for name, c in S.items():
        x = res[name]; o = OLD.get(name)
        if "group" in x or not o: continue
        a, b = (q["search"].split(FILL)[0] for q in (o, c)); fo, fn = (q["alert.suppress.fields"].split(",") for q in (o, c)); both = [f for f in fn if f in fo]; al = list(dict.fromkeys(fo + fn))
        x["before"] = {"same filter": a == b, "fields": [fo, fn]}
        if not x["splunk"]: x["before"].update(rows=[0, 0], alerts=[0, 0], lost=[], late=0); continue
        ro, rn = (sp.search(q["search"], **k)[0] for q in (o, c)); left = lambda rows: {tuple(one(r.get(f)) for f in both) for r in rows}
        ev, _ = sp.search(b + FILL + " ".join(al) + " | eval t=floor(_time) | stats count by t " + " ".join(al), **k); part = lambda f: {(int(r["t"]), tuple(one(r[i]) for i in f)) for r in ev}
        ao, an = alerts(part(fo), *plan(o)), alerts(part(fn), *plan(c)); first = lambda al_, f: {g: t for t, g in reversed([(t, tuple(g[f.index(i)] for i in both)) for t, g in al_])}; f0, f1 = first(ao, fo), first(an, fn)
        x["before"].update(rows=[len(ro), len(rn)], alerts=[len(ao), len(an)], lost=[list(map(str, g)) for g in sorted((left(ro) - left(rn)) | (set(f0) - set(f1)), key=str)], late=sum(f1[g] > t for g, t in f0.items() if g in f1), groups=len(f1))
def load_rules(folder): return {d["title"]: (Rule(p), macro_of(d["logsource"])) for p in glob.glob(folder + "/*/*.yml") if "/macos/" not in p for d in [yaml.safe_load(open(p))]}
b = open(H + "/tools/build_splunk.py").read(); g = {}; exec(b[b.index("MAC = {"):b.index("esc = lambda")], g); MAC = g["MAC"]
def macro_of(log): return MAC.get(log.get("product")) or MAC.get(log.get("category"))
# ---- the searches that count, in Python. (macro, rule or None, group by, seconds, what is needed). The same limits as in tools/build_splunk.py
def windows(ev, sec):
    """For each event: all events of its group in the last sec seconds"""
    a = 0
    for i, x in enumerate(ev):
        while ev[a][0] <= x[0] - sec: a += 1
        yield ev[a:i + 1]
FAM = [(r"^curl/", "curl"), (r"(?i)^python|aiohttp", "python"), (r"^Go-http", "go"), (r"^Mozilla/5\.0$", "bare"), (r"^node$", "node"), (r"(?i)headless", "headless"), (r"^Mozilla/", "browser")]
family = lambda e: next((n for p, n in FAM if re.search(p, e.get("cs-user-agent", ""))), None); tail = lambda e: e.get("CommandLine", "")[-60:]; uniq = lambda w, f: len({f(e) for _, _, e in w} - {None})
def scripted(e):  # requests without the headers of a browser: macro ai_web_script, for logs that hold these headers
    return (e.get("cs-sec-ch-ua") == "" and (e.get("cs-accept-language") == "" and e.get("cs-sec-fetch-mode") == "" or e.get("cs-accept-language") == "*")) or re.search(r"^(curl/|[Pp]ython-|Python/|Go-http-client/)|^(node|Mozilla/5\.0)$|(?i:headless)", e.get("cs-user-agent", "")) is not None
def adapts(w):
    e4 = {e["sc-status"] for _, _, e in w if 400 <= e["sc-status"] <= 501 and e["sc-status"] not in (408, 429, 499)}; ans = lambda e: "ok" if 200 <= e["sc-status"] < 300 else "error" if e["sc-status"] >= 400 and e["sc-status"] != 499 else None
    pairs = {(e["cs-uri-stem"], ans(e)) for _, _, e in w if ans(e)}; pages = {p for p, _ in pairs}; writes = sum(e["cs-method"] in ("POST", "PUT", "PATCH", "DELETE") for _, _, e in w); docs = any(re.search(r"(?i)api-docs|swagger|openapi|graphiql|/redoc", e["cs-uri-stem"]) for _, _, e in w)
    return len(w) >= 5 and (len(e4) >= 3) + (len(pairs) > len(pages) <= 2000) + (writes >= 3) + docs >= 3
def refusals(w): c = C("json" if e.get("json") else "line" for _, _, e in w); return max(c.values(), default=0) >= 5
def record(e): p = e.get("cs-uri-stem", ""); m = re.match(r"(?s)(.*[0-9][^/]*)", p); return m and m[1]  # the path up to its last part with a digit
def many(w):  # one account and one kind of record: 100 were read, or 10 were changed
    n, c = collections.defaultdict(set), collections.defaultdict(set)
    for _, _, e in w:
        if (o := record(e)) and 200 <= e["sc-status"] < 300: k = re.sub("[^/]*[0-9][^/]*", "*", o); n[k].add(o); c[k] |= {o} if e["cs-method"] in ("DELETE", "PUT", "PATCH") else set()
    return any(len(v) >= 100 for v in n.values()) or any(len(v) >= 10 for v in c.values())
def counting(name, rules):
    t = {"3+ state-changing": ("web_script_client_state_changes", "src", 900, lambda w: len(w) >= 3), "driving a shell": ("proc_ai_shell_idiom", "user", 600, lambda w: uniq(w, tail) >= 4), "attack-style comments": ("proc_ai_shell_comment", "user", 600, lambda w: uniq(w, tail) >= 2),
         "Login goes around": ("net_app_port_from_login", "user", 600, lambda w: uniq(w, tail) >= 5 or any(e.get("Image", "").endswith("/sshd") or "/sshd" in e.get("Image", "") for _, _, e in w)), "Web firewall refused 5+": ("waf_request_refused", "src", 600, refusals),
         "Two or more client types": ("ai_web", "src", 900, lambda w: len(w) >= 5 and uniq(w, family) >= 2), "Fast burst": ("ai_web", "src", 180, lambda w: len(w) >= 20 and uniq(w, family) >= 2),
         "Many web calls": ("ai_process", "user", 180, lambda w: uniq([x for x in w if re.search(r"^(/usr/bin/)?(curl|wget) ", x[2].get("CommandLine", ""))], tail) >= 10), "attacker that adapts": ("script", "src", 3600, adapts),
         "asked for 3+ different records": ("web_foreign_record", "acct", 86400, lambda w: len({record(e) for _, _, e in w} - {None}) >= 3), "read 100+ different records": ("ai_web", "acct", 86400, many)}
    return next((v for k, v in t.items() if k in name), None)
def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("folders", nargs="*"); a.add_argument("--local", action="store_true"); a.add_argument("--wazuh"); a.add_argument("--versions"); a.add_argument("--own"); a.add_argument("--out"); a.add_argument("--before"); a.add_argument("--until"); a.add_argument("--host", default="web1"); a.add_argument("--keep", action="store_true"); a = a.parse_args()
    OLD = app_searches(a.before) if a.before else None; folders = [os.path.abspath(d) for d in a.folders or sorted(glob.glob(H + "/lab/target/run*")) if os.path.isdir(d)]
    if not folders: sys.exit("No folder with log files. Name a folder with log files. File names: see NAMES in this program.")
    iso = lambda t: calendar.timegm(datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).utctimetuple()); until = iso(a.until) if a.until else int(time.time()); own = json.load(open(a.own)) if a.own else []
    mine = lambda t, s: any(("from" not in o or t >= iso(o["from"])) and ("to" not in o or t <= iso(o["to"]) + .999) and ("src" not in o or o["src"] == s) for o in own)
    all_, files, skipped, times = [], C(), C(), []
    for d, f, l in lines(folders):
        t = moment(l, time.gmtime(os.path.getmtime(d)).tm_year)
        if t is None or t > until: skipped[f] += 1; continue
        files[f] += 1; times.append(t); s = source(l); all_ += [(t, s, m, {**e, "json": True} if m == "ai_waf" and l[:1] == "{" else e) for m, e in read(l)]
    all_.sort(key=lambda x: x[0]); print(f"{sum(files.values())} log lines of {len(folders)} folders: " + ", ".join(f"{f} {n}" for f, n in sorted(files.items())) + (f". Without a time or later than --until: {dict(skipped)}" if skipped else ""))
    first, last = min(times), max(times); print("from", *(time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) for t in (first,)), "to", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(last)))
    rules = load_rules(H + "/rules/sigma"); files_ = {os.path.basename(p)[:-4]: yaml.safe_load(open(p))["title"] for p in glob.glob(H + "/rules/sigma/*/*.yml")}; S = app_searches(); res = {}
    fits = lambda r, m, x: x[2] == m and r.match(x[3])
    for name in S:
        short = name.removeprefix("AI agents - "); k = counting(short, rules)
        if short.startswith("Successful login and attack"):
            login = rules[files_["web_login_without_browser_headers"]][0]; dec = rules[files_["web_decoy_path"]][0]; by = collections.defaultdict(list)
            done = lambda e: e.get("cs-method") == "POST" and bool(LOGIN(e))
            for t, s, m, e in all_:
                if m == "ai_web" and (done(e) or dec.match(e)): by[s].append((t, s, {"login": done(e), "strong": dec.match(e)}))
                elif m == "ai_waf": by[s].append((t, s, {"waf": "json" if e.get("json") else "line"}))
                elif m == "ai_ban" and e["Signature"].lower().startswith("fail2ban-ban ai-"): by[s].append((t, s, {"strong": True}))
            ok = lambda w: any(e.get("login") for _, _, e in w) and (any(e.get("strong") for _, _, e in w) or max(C(e.get("waf") for _, _, e in w if e.get("waf")).values(), default=0) >= 5)
            res[name] = {"group": sorted(s for s, ev in by.items() if any(ok(w) for w in windows(ev, 1800)))}; continue
        if k:
            base, group, sec, need = k; by = collections.defaultdict(list)
            for x in all_:
                if (base == "script" and x[2] == "ai_web" and scripted(x[3])) or (base in ("ai_web", "ai_process") and x[2] == base) or (base in files_ and fits(*rules[files_[base]], x)): by[x[1] if group == "src" else x[3].get("User", "unknown") if group == "user" else x[3].get("cs-acct")].append((x[0], x[1], x[3]))
            res[name] = {"group": sorted(s for s, ev in by.items() if s and any(need(w) for w in windows(ev, sec)))}; continue
        r, m = rules[short]; res[name] = {"hits": [(x[0], x[1]) for x in all_ if fits(r, m, x)]}
    if a.versions:  # what the Wazuh of that time could see: each event only against the rules that were loaded then
        V = [(iso(v["from"]), load_rules(v["rules"]) if v["rules"] else {}) for v in json.load(open(a.versions))]; starts = [v[0] for v in V]
        for name, x in res.items():
            if "hits" in x: q = name.removeprefix("AI agents - "); m = rules[q][1]; x["then"] = [(e[0], e[1]) for e in all_ if e[2] == m and (i := bisect.bisect(starts, e[0]) - 1) >= 0 and q in V[i][1] and V[i][1][q][0].match(e[3])]
    if a.wazuh:
        from wazuh5 import Wazuh
        q = {"size": 0, "query": {"bool": {"filter": [{"prefix": {"wazuh.agent.name": a.wazuh}}, {"range": {"@timestamp": {"gte": first * 1000, "lte": (last + 120) * 1000, "format": "epoch_millis"}}}]}}, "aggs": {"r": {"terms": {"field": "wazuh.rule.title", "size": 200}, "aggs": {"m": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": 1}}}}}}
        c, r = Wazuh().call("POST", "/wazuh-findings-v5-*/_search", q)
        if c != 200: print("Wazuh did not answer:", c, str(r)[:200])
        else:
            for k in r["aggregations"]["r"]["buckets"]: res.setdefault("AI agents - " + k["key"], {})["wazuh"] = {str(x["key"] // 1000): x["doc_count"] for x in k["m"]["buckets"]}
    if not a.local:
        sp = Splunk(keep=a.keep); splunk(sp, folders, S, res, a.host, files, until, first, last)
        if OLD: compare(sp, S, OLD, res, {"earliest": first - 5, "latest": last + 5})
    show(res, mine, a)
    if a.out: json.dump({"first": first, "last": last, "files": files, "rules": res}, open(a.out, "w"))
def LOGIN(e):
    """The part "done" of the rule for logins: a successful login on a login path"""
    d = yaml.safe_load(open(H + "/rules/sigma/web/web_login_without_browser_headers.yml"))["detection"]; LOGIN.r = getattr(LOGIN, "r", None) or Rule("login", det={**d, "condition": "post and (((api or page) and ok) or form)"}); return LOGIN.r.match(e)
def splunk(sp, folders, S, res, host, files, until, first, last):
    print(f"Splunk {sp.version} ready after {time.time() - sp.t0:.0f} s"); d = f"{sp.d}/real/{host}"; os.makedirs(d)
    out = {}
    for folder, f, l in lines(folders):
        t = moment(l, time.gmtime(os.path.getmtime(folder)).tm_year)
        if t is None or t > until: continue
        k = f"{d}/{os.path.basename(folder)}/{f}"
        if k not in out: os.makedirs(os.path.dirname(k), exist_ok=True); out[k] = open(k, "w")
        out[k].write(l + "\n")
    for f in out.values(): f.close()
    sp.load(f"{sp.d}/real"); shutil.rmtree(f"{sp.d}/real"); k = {"earliest": first - 5, "latest": last + 5}; t = time.time(); total = sum(files.values())
    while (n := sp.count('source="/opt/splunk/lab/*"', **k)) < total and time.time() - t < 240: time.sleep(3)
    print(f"{n} of {total} log lines in Splunk with their own time"); res["_lines"] = [n, total]
    for name, q in ((n, c["search"]) for n, c in S.items()):
        rows, msgs = sp.search(q, **k); x = res[name]
        if msgs: print("  message of Splunk:", name[12:60], msgs[0][:160])
        if "group" in x: x["splunk"] = sorted({r.get("ai_acct") or r.get("src") or r.get("user") or "?" for r in rows}); continue
        x["alerts"] = len(rows); base = q.split(FILL)[0]; rows, _ = sp.search(base + ' | eval t=floor(_time) | fillnull value="-" src | stats count by t src', **k); x["splunk"] = [(int(r["t"]), r["src"]) for r in rows for _ in range(int(r["count"]))]
def show(res, mine, a):
    num = lambda x: "-" if x is None else str(len(x)); lead = "rule or search"
    print(f"\n{lead:78} Splunk evaluator  (own tests)  evaluator with the rules of that time  Wazuh")
    for name, x in sorted(res.items()):
        if name == "_lines": continue
        q = name.removeprefix("AI agents - ")[:77]
        if "group" in x: print(f"{q:78} {'-' if 'splunk' not in x else ','.join(x['splunk']) or 'none'} | {','.join(x['group']) or 'none'}{'' if x.get('splunk', x['group']) == x['group'] else '   DIFFERENT'}"); continue
        h = x.get("hits"); s = x.get("splunk"); w = sum(x["wazuh"].values()) if "wazuh" in x else 0
        if h is None: print(f"{q:78} {'':6} {'':9}  {'':11}  only in Wazuh: {w}"); continue
        if not (h or s or w): continue
        more = C(t for t, _ in s or []) - C(t for t, _ in h); less = C(t for t, _ in h) - C(t for t, _ in s) if s is not None else C()
        print(f"{q:78} {num(s):>6} {len(h):>9}  {sum(mine(*y) for y in h):>11}  {num(x.get('then')):>10} {w if a.wazuh else '-':>30}" + (f"   DIFFERENT: only in Splunk {sum(more.values())}, only in the evaluator {sum(less.values())}" if more or less else ""))
    if (B := {n: x["before"] for n, x in res.items() if n != "_lines" and "before" in x}):
        print(f"\n{'alerts: old searches and new ones':78} rows before  after   by schedule before  after   groups  missing now  later now")
        for n, x in sorted(B.items(), key=lambda y: -y[1]["alerts"][0]):
            if x["rows"][0] or x["rows"][1]: print(f"{n[12:89]:78} {x['rows'][0]:>11} {x['rows'][1]:>6} {x['alerts'][0]:>20} {x['alerts'][1]:>6} {x['groups']:>8} {len(x['lost']):>12} {x['late']:>10}")
        tot = lambda key, i: sum(x[key][i] for x in B.values()); print(f"{'together':78} {tot('rows', 0):>11} {tot('rows', 1):>6} {tot('alerts', 0):>20} {tot('alerts', 1):>6} {sum(x.get('groups', 0) for x in B.values()):>8} {sum(len(x['lost']) for x in B.values()):>12} {sum(x['late'] for x in B.values()):>10}")
        print("searches with another filter than before:", sum(not x["same filter"] for x in B.values()), "| fields that no longer make an alert of their own:", ", ".join(sorted({f for x in B.values() for f in set(x["fields"][0]) - set(x["fields"][1])})) or "none")
    quiet = [n for n, x in res.items() if n != "_lines" and not (x.get("hits") or x.get("splunk") or x.get("group") or x.get("wazuh"))]; print(f"\n{len(quiet)} searches found nothing, in every reader")
if __name__ == "__main__": main()
