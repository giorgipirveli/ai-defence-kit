#!/usr/bin/env python3
"""Real Splunk: load the app as shipped, index every test event, run every search, and compare the hits with the Sigma rules. Also: long lines, with the settings of Splunk and with those of docs/install-splunk.md. Then let Splunk's own scheduler raise the alerts: one for each address or account in an hour, not more, and one for every new address.
Needs docker and the image splunk/splunk. You must accept Splunk's licence terms yourself: SPLUNK_ACCEPT=yes python3 tests/test_splunk_live.py [--keep] [--silence: only the two searches for silence]
Splunk runs in its own container without a way to the internet and is removed at the end. --offline only builds the events (tests/splunk_cases.py) and starts nothing."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import json, re, shutil, sys, time, urllib.error, urllib.parse
sys.path[:0] = [H + "/tools", H + "/tests"]
from splunk_lab import APP, LAB, LONG, LONGLAB, Splunk
bad = 0
def check(good, text, detail=""):
    global bad; bad += not good; print("  ok  " if good else "  FAIL", text, "" if good else detail, flush=True)
def write(sp, name, items, to=LAB):
    """items: (name of the server, log file, text). One folder for each server, as host_segment in lab_data expects it"""
    d = f"{sp.d}/{name}"; shutil.rmtree(d, ignore_errors=True)
    for host, f, text in items:
        os.makedirs(f"{d}/{host}", exist_ok=True); open(f"{d}/{host}/{f}", "a").write(text + "\n")
    sp.load(d, to)
def seen(sp, q, n, limit=150, **k):  # a new Splunk shows new events to searches only after some seconds
    t = time.time()
    while (c := sp.count(q, **k)) < n and time.time() - t < limit: time.sleep(2)
    return c
# ---- long lines: is the end of the line still there, and do the macros still see the event?
SIZES = (4900, 5100, 9900, 10100, 10300, 60000, 99000, 101000)
def long_events(when):
    from splunk_cases import WAFJ, stamp
    out = []
    for size in SIZES:
        for f in ("waf", "falco", "small"):
            for kind in {"waf": ("", "-default"), "falco": ("", "-default", "-spath"), "small": ("",)}[f]:
                if f == "small":  # 100 bytes for each field
                    line = stamp(WAFJ("blocked", ua="curl/8.18.0", uri="/x"), when)[1]; n, m = divmod(size - len(line), 100); more = "".join(f'"f{i:05}":"{"b" * 88}",' for i in range(n)); line = line.replace('"challenge":""', more + '"challenge":"' + "c" * m + '"')
                elif f == "waf": line = stamp(WAFJ("blocked", ua="sqlmap/1.9", uri="/x"), when)[1]; line = line.replace('"referer":""', '"referer":"' + "a" * (size - len(line)) + '"')
                else:  # Falco writes the command twice, and the name of its rule behind it
                    j = {"hostname": "web1", "output": "", "output_fields": {"container.name": "host", "proc.cmdline": "bash -c ", "proc.exepath": "/usr/bin/bash", "user.name": "alice"}, "priority": "Warning", "rule": "AISOC shell without a terminal over SSH", "source": "syscall", "tags": [], "time": time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime(when))}
                    n = size - len(json.dumps(j, separators=(",", ":"))); j["output"] = "a" * (n // 2); j["output_fields"]["proc.cmdline"] += "a" * (n - n // 2); line = json.dumps(j, separators=(",", ":"))
                assert len(line) == size; out.append((f"long-{size}", f + kind + ".json", line))
    return out
def long_look(sp, text, when):
    """{(log file, size): what Splunk still sees}"""
    k = {"earliest": int(when) - 60}; at = r' | rex field=source "/long-(?<size>\d+)/(?<file>[a-z-]+)[.]json"'; out = {}
    rows, m1 = sp.search(f'index=ai_long{at} | eval n=len(_raw), late=if(_time>{int(when) + 60},1,0), front=if(isnotnull(src_ip) OR isnotnull(hostname),1,0), end=if(isnotnull(waf) OR isnotnull(priority),1,0) | table file size n front end late', **k)
    for r in rows: out[r["file"], int(r["size"])] = {"kept": int(r["n"]), "front": r["front"] == "1", "end": r["end"] == "1", "time": r["late"] == "0"}
    TOO = next(c["search"] for n, c in sp.saved().items() if "Field too long" in n).split(" | fillnull")[0]
    CMD = next(c["search"] for n, c in sp.saved().items() if "Command line too long" in n).split(" | fillnull")[0]
    for name, q in (("macro", "`ai_waf`"), ("macro", "`ai_falco_login`"), ("reported", TOO), ("reported", CMD)):
        rows, m = sp.search(f'index=ai_long {q}{at} | stats count by file size', **k); m1 += m
        for r in rows: out[r["file"], int(r["size"])][name] = True
    print(f"  {text}:\n    log file       length    kept  right time  fields at the end  macro sees it  reported as too long")
    for (f, n), x in sorted(out.items()): print(f"    {f:14}{n:7}{x['kept']:8}  {'yes' if x['time'] else 'NO':10}  {'yes' if x['end'] else 'NO':17}  {'yes' if x.get('macro') else 'NO':13}  {'yes' if x.get('reported') else 'no'}")
    if m1: print("    messages of Splunk:", sorted(set(m1))[:3])
    return out
def long_lines(sp):
    when = time.time() - 3 * 3600; ev = long_events(when); write(sp, "long", ev, LONGLAB); n = seen(sp, "index=ai_long", len(ev), earliest=int(when) - 60); check(n == len(ev), f"LONG LINES: {n} of {len(ev)} indexed")
    cut = sp.splunk("btool", "limits", "list", "spath", ok=False); check(re.search(r"extraction_cutoff\s*=\s*5000\b", cut), "Splunk still has its own limits", cut)
    a = long_look(sp, "settings of Splunk (limits.conf untouched)", when); sp.put_app("lab_limits", {"limits.conf": LONG, "app.conf": "[install]\nis_configured = 1\n"}); b1 = long_look(sp, "limits.conf of the guide, Splunk not restarted", when)
    sp.restart(); b = long_look(sp, "limits.conf of the guide, after a restart", when); print("  the restart was", "NOT needed" if b == b1 else "needed"); fits = [n for n in SIZES if n < 100000]
    check(all(x[f, n]["kept"] == n and x[f, n]["time"] and x[f, n]["end"] and x[f, n].get("macro") for x in (a, b) for f in ("waf", "falco", "small") for n in fits), "with TRUNCATE = 100000 and KV_MODE = json every line up to 99,000 bytes is read to its end, also with Splunk's own limits.conf")
    check(all(x["waf-default", n]["kept"] == 10000 and not x["waf-default", n].get("macro") and x["waf-default", n].get("reported") for x in (a, b) for n in SIZES if n > 10000), "without TRUNCATE a web line over 10,000 bytes is cut: the refusal is not counted, but the search for long fields reports the line")
    check(not any(x["falco-default", n].get("macro") or x["falco-default", n]["time"] for x in (a, b) for n in SIZES if n > 10000), "without TRUNCATE a Falco line over 10,000 bytes loses its time and its alert")
    check(not any(a["falco-spath", n].get("macro") for n in fits if n > 5500) and all(b["falco-spath", n].get("macro") for n in fits), "a source type without KV_MODE = json needs limits.conf from 5,000 bytes on"); return a, b1, b
# ---- bytes that are no text: Splunk can take the whole log file for a binary file
def binary(sp):
    from splunk_cases import WAFJ, stamp
    when = time.time() - 3 * 3600; d = f"{sp.d}/raw"; shutil.rmtree(d, ignore_errors=True); text = "".join(stamp(WAFJ("blocked", ua="x" + "\u00ff" * 900, uri=f"/{k}"), when)[1] + "\n" for k in range(8))
    for f in ("waf", "waf-default"): os.makedirs(f"{d}/raw-{f}"); open(f"{d}/raw-{f}/{f}.json", "wb").write(text.encode("latin-1"))  # nginx writes such bytes of a visitor as they are
    sp.load(d, LONGLAB); k = {"earliest": int(when) - 60}; n = seen(sp, "index=ai_long `ai_waf` | search source=*raw-waf/*", 8, 60, **k); m = sp.count("index=ai_long source=*raw-waf-default/*", **k)
    check(n == 8, f"NO_BINARY_CHECK = true: a log full of bytes that are no text is read, {n} of 8 lines"); print(f"  without this setting: {m} of 8 lines" + (". Splunk left out the file" if not m else ""))
# ---- every search
def who(r, names, addr):
    for k in ("ipAddress", "userPrincipalName", "userIdentity_arn", "app_id", "src", "host", "dest", "user"):
        for v in [r[k]] if isinstance(r.get(k), str) else r.get(k) or []:
            v = addr.get(v) or (v.split("/")[-1] if v.startswith("arn:") else v.split(":")[-1] if v.startswith("system:") else v.split("/")[0]); v = v.removeprefix("alice-")
            if v in names: return v
    return "unknown " + json.dumps(r)[:200]
def searches(sp):
    import splunk_cases as c
    now = time.time(); write(sp, "events", [(name, f, json.dumps({"time": round(now - ago, 3), **x}) if isinstance(x, dict) else c.stamp(x, now - ago)[1]) for name, ago, f, x, _ in c.EV])
    n = seen(sp, 'source="/opt/splunk/lab/*"', len(c.EV), earliest="-75m@m"); check(n == len(c.EV), f"{n} of {len(c.EV)} test events indexed after {time.time() - now:.0f} s, each with its own time")
    for m in sorted(set(c.MAC.values()) | {"ai_azure_log"}):
        want = sum(any(k == m for k, _ in x[4]) for x in c.EV); got = sp.count(f"`{m}` | search source=\"{LAB}/*\" | where {'isnotnull(signature)' if m in c.RAW - c.CLOUDLOG or m == 'ai_firewall' else 'true()'}", earliest="-75m@m"); check(got == want, f"macro {m} sees {got} events", f"it should see {want}")
    S = sp.saved(); check(set(S) == set(c.SEARCHES), f"Splunk lists {len(S)} searches"); check(all(x["disabled"] for x in S.values()), "all of them are switched off at first")
    names = {x[0] for x in c.EV}; hits = {}; text = {x[0]: x[3] for x in c.EV}
    show = lambda ns: [(n, str(text.get(n))[:220]) for n in sorted(ns)[:3]]
    for name in sorted(S):
        try: rows, msgs = sp.search(S[name]["search"], S[name]["dispatch.earliest_time"])
        except urllib.error.HTTPError as e: check(False, name, e.read().decode()[:400]); continue
        if name[12:] in c.GROUPS: got = {r["same"] for r in rows}; hits[name] = got; check("same network: 2001:db8:0:0::/64" in got and not msgs, f"{name[12:]}: finds the network of the test events", (sorted(got)[:5], msgs[:2])); continue
        want = c.expected(name, time.time() - now + 60); got = {}
        for r in rows: w = who(r, names, c.ADDR); got[w] = (got.get(w) or 0) + int(r.get("count", 1)) if want.get(w, 0) is not None else None
        hits[name] = set(got); wrong = [(w, got[w], want[w]) for w in got if w in want and got[w] != want[w]]
        check(got == want and not msgs, f"{name[12:]}: {len(got)} of {len(want)}", f"\n      missing {len(want.keys() - got.keys())}: {show(want.keys() - got.keys())}\n      extra {len(got.keys() - want.keys())}: {show(got.keys() - want.keys())}\n      wrong number of events {wrong[:4]}\n      {msgs[:2]}")
    return S, hits
# ---- one alert an hour for each group. The same address goes on with new pages and names, and a second address comes in the same hour
SERVER = "shop1"
def falco(rule, user, box, cmd): return {"hostname": SERVER, "output": "", "rule": rule, "output_fields": {"container.name": box, "proc.cmdline": cmd, "proc.exepath": "/usr/bin/bash", "user.name": user}, "source": "syscall", "tags": []}
def opened(user, file): return {"hostname": SERVER, "output": "", "rule": "AISOC exec", "output_fields": {"user.name": user, "container.name": "host", "proc.exepath": "/usr/bin/cat", "fd.name": file}, "source": "syscall", "tags": []}
def web(src, i, ua, status=404): return {"time": "", "src_ip": src, "method": "GET", "uri": f"/{ua[-3:]}/page{i}", "args": "", "status": status, "ua": f"{ua}-{i}", "referer": "", "sec_fetch_mode": "", "content_type": "", "user": ""}
def lookup(src, i): return {"timestamp": "", "event_type": "dns", "src_ip": src, "dest_ip": "10.0.0.53", "dns": {"version": 3, "type": "request", "queries": [{"rrname": f"c{i}x1.oast.fun"}]}}
A1, A2 = "2001:db8:1::a", "2001:db8:1::b"
def waves():
    """search -> (log file, fields of the group, first wave, group of it, second wave: the same group with something new, and a new group)"""
    import splunk_cases as c
    decoy = next(e["TargetFilename"] for n, e in c.cases if n == "file_decoy_read"); door, box = (c.ns["FALCO"][s] for s in ("ssh-shell-without-terminal", "container-shell-from-outside"))
    return {"Security scanner names itself": ("nginx.json", ("src", "dest"), [web(A1, i, "auth-exploit/1") for i in range(300)], (A1, SERVER), [web(A1, i, "pentest/2") for i in range(40)] + [web(A2, 1, "auth-exploit/1")], (A2, SERVER)),
            "Decoy file opened": ("falco.json", ("dest", "user"), [opened("wave-a", decoy)] * 3, (SERVER, "wave-a"), [opened("wave-a", decoy)] * 3 + [opened("wave-b", decoy)], (SERVER, "wave-b")),
            "Shell without a terminal opened over SSH": ("falco.json", ("dest", "user"), [falco(door, "wave-a", "host", f"bash -c id {i}") for i in range(40)], (SERVER, "wave-a"), [falco(door, "wave-a", "host", f"bash -c ls {i}") for i in range(20)] + [falco(door, "wave-b", "host", "bash -c id")], (SERVER, "wave-b")),
            "Shell started from outside in a production container": ("falco.json", ("dest", "user"), [falco(box, "wave-a", "shop", f"sh -c id {i}") for i in range(40)], (SERVER + "/shop", "wave-a"), [falco(box, "wave-a", "shop", f"sh -c ls {i}") for i in range(20)] + [falco(box, "wave-a", "bank", "sh -c id")], (SERVER + "/bank", "wave-a")),
            "Lookup of a public callback test service": ("eve.json", ("src",), [lookup(A1, i) for i in range(40)], (A1,), [lookup(A1, 100 + i) for i in range(20)] + [lookup(A2, 1)], (A2,))}
def wave(sp, name, items):
    """items: (log file, events), all in the same second"""
    import splunk_cases as c
    now = time.time(); t0 = time.time(); d = f"{sp.d}/{name}"; write_to = f"{LAB}/{SERVER}"; shutil.rmtree(d, ignore_errors=True); os.makedirs(f"{d}/{name}"); n = 0
    for f, events in items:
        for e in events:
            e = {**e, "time": "2026-01-14T10:00:28.123456789Z"} if f == "falco.json" else e; g, text = c.stamp(json.dumps({**e, **({"time": "2026-01-14T11:40:00+02:00"} if f == "nginx.json" else {"timestamp": "2026-01-14T10:00:04.123456+0000"} if f == "eve.json" else {})}, separators=(",", ":")), now); assert g == f, (g, f); open(f"{d}/{name}/{f}", "a").write(text + "\n"); n += 1
    sp.root("mkdir", "-p", write_to); sp.load(d, write_to); got = seen(sp, f'source="{write_to}/{name}/*"', n, 60, earliest="-30m@m"); check(got == n, f"{name}: {got} of {n} new events indexed"); return now
LOG = {"actions": "logevent", "action.logevent.param.index": "main", "action.logevent.param.sourcetype": "aisoc_alert", "action.logevent.param.event": " ".join(f'{f}=\"$result.{f}$\"' for f in ("src", "dest", "user", "count")) + ' search=\"$name$\"'}
def raised(sp):
    """search -> the groups of its alerts, one entry for each alert that Splunk raised"""
    rows, _ = sp.search('index=main sourcetype=aisoc_alert | rex "^src=\\"(?<a>.*?)\\" dest=\\"(?<b>.*?)\\" user=\\"(?<c>.*?)\\" count=\\"(?<n>.*?)\\" search=\\"AI agents - (?<s>.*?)\\"" | table s a b c n', earliest="-75m@m"); out = {}
    for r in rows: out.setdefault(r["s"], []).append({"src": r.get("a") or "", "dest": r.get("b") or "", "user": r.get("c") or "", "count": r.get("n")})
    return out
def runs(sp, short, since):
    """how often the scheduler ran this search since then, and how often it found something"""
    rows, _ = sp.search(f'index=_internal sourcetype=scheduler savedsearch_name="AI agents - {short}" status=success | stats count count(eval(result_count>0)) as found', earliest=int(since)); return int(rows[0]["count"]), int(rows[0]["found"])
def quiet(sp, S, want):
    """All searches: only the first run raises alerts, one for each line. The later runs find the same groups again and keep all of them back"""
    t = time.time(); q = 'index=_internal sourcetype=scheduler status=success savedsearch_name="AI agents - *" result_count>0 | sort 0 scheduled_time | streamstats count as run by savedsearch_name | stats sum(eval(if(run=1,result_count,0))) as first sum(eval(if(run=1,fired,0))) as alerts sum(eval(if(run>1,fired,0))) as more sum(eval(if(run>1,suppressed,0))) as back sum(eval(if(run>1,result_count,0))) as later max(run) as runs by savedsearch_name'
    while (rows := {r["savedsearch_name"]: {k: int(v) for k, v in r.items() if k != "savedsearch_name"} for r in sp.search(q, earliest="-60m@m")[0]}) is not None and time.time() - t < 420 and not all(rows.get(n, {}).get("runs", 0) >= 3 for n in want): time.sleep(8)
    bad_ = {n[12:]: rows.get(n) for n in want if not (r := rows.get(n)) or r["runs"] < 3 or r["alerts"] != r["first"] or r["more"] or r["back"] != r["later"]}
    check(not bad_, f"{len(want) - len(bad_)} of {len(want)} searches: the first run raised {sum(r['alerts'] for r in rows.values())} alerts, one for each group. The later runs (at least 2 for each search) found {sum(r['later'] for r in rows.values())} lines again, raised {sum(r['more'] for r in rows.values())} and kept back {sum(r['back'] for r in rows.values())}", str(bad_)[:900])
def throttle(sp, start):
    W_ = waves(); of = lambda short, al: [tuple(x[k] for k in W_[short][1]) for x in al.get(short, [])]; t = time.time()
    while time.time() - t < 240 and not all(W_[s][3] in of(s, raised(sp)) for s in W_): time.sleep(5)
    al = raised(sp); [check(of(s, al).count(w[3]) == 1, f"{s}: {len(w[2])} events of one group, 1 alert", f"{of(s, al).count(w[3])} alerts") for s, w in W_.items()]
    t2 = wave(sp, "wave2", [(w[0], w[4]) for w in W_.values()]); t = time.time()
    while time.time() - t < 300 and not (all(W_[s][5] in of(s, raised(sp)) for s in W_) and all(runs(sp, s, t2 + 5)[1] >= 4 for s in W_)): time.sleep(8)
    al = raised(sp)
    for s, w in W_.items():
        a, b = of(s, al).count(w[3]), of(s, al).count(w[5]); r = runs(sp, s, t2 + 5); check(a == 1 and b == 1 and r[1] >= 4, f"{s}: the same group again with something new, still {a} alert. A new group in the same hour: {b} alert of its own. {r[1]} runs since then found events", f"{r}")
# ---- the scheduler: switch everything on, once a minute, with the shipped alert settings
def scheduler(sp, S, hits):
    W_ = waves(); start = wave(sp, "wave1", [(w[0], w[2]) for w in W_.values()])
    for name in S: sp.api(f"/servicesNS/nobody/{APP}/saved/searches/{urllib.parse.quote(name, safe='')}", {"disabled": "0", "cron_schedule": "* * * * *", **(LOG if name[12:] in W_ else {})})
    want = {n for n in S if hits.get(n)}; fired = set(); t = time.time()
    while time.time() - t < 420 and not want <= fired:
        time.sleep(8); fired = {e["name"] for e in json.loads(sp.api("/servicesNS/-/-/alerts/fired_alerts?count=0&output_mode=json"))["entry"]} & set(S)
    check(want <= fired, f"SCHEDULER: {len(want & fired)} of {len(want)} alerts raised by Splunk itself after {time.time() - t:.0f} s", sorted(want - fired)); quiet(sp, S, want); throttle(sp, start)
# ---- the two searches for silence. Two servers send a sign of life. Then one says nothing more, and on the other one a program is missing
def silence(sp, S, short=60):
    """25 minutes of real silence are too long for a test. So the shipped searches run with 60 in place of 1500 seconds. Nothing else in them is changed, only ai_logs gets a value"""
    from splunk_cases import WAIT
    line = lambda h, ago, names: f"{time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(time.time() - ago))} {h} ai-watchdog[77]: ai-watchdog-ok item=alive up: {names} "
    A, B = "quiet-a", "quiet-b"; mine = "index=* host=quiet-*"; week = {"earliest": "-7d"}
    def run(n, fast):
        q = S["AI agents - " + n]["search"]; assert "1500" in q, n
        rows, msgs = sp.search((q.replace("1500", str(short)) if fast else q).replace("`ai_logs`", mine), **week); return [r for r in rows if r["dest"] in (A, B)], msgs
    write(sp, "silence", [(h, "journal.log", line(h, ago, "fail2ban falco-modern-bpf")) for h in (A, B) for ago in (6.5 * 86400, 5)])  # the old line: a log must be known for 6 days
    n = seen(sp, mine, 4, **week); check(n == 4, "SILENCE: the signs of life of two servers are indexed", n); time.sleep(short + 15)
    sp.root("sh", "-c", f"echo '{line(A, 0, 'fail2ban')}' >> {LAB}/{A}/journal.log"); n = seen(sp, mine, 5, **week); check(n == 5, "SILENCE: one of them sends the next one, without Falco", n)
    one, two = sorted(WAIT, reverse=True); r, m = run(one, True); got = sorted((x["dest"], x["what"]) for x in r); check(got == [(A, "falco-modern-bpf"), (B, "sign of life")] and not m, f"{one}: finds the missing program and the silent server, one row each", (got, m))
    r, m = run(two, True); got = [(x["dest"], x["logs"]) for x in r]; check([x[0] for x in got] == [B] and not m, f"{two}: finds the silent log, not the other one", (got, m))
    check(not run(one, False)[0] and not run(two, False)[0], "both say nothing before their 25 minutes are over")
def main():
    import splunk_cases as c
    wrong = c.check(); print(f"{len(c.EV)} test events for {len(c.SEARCHES)} searches"); [check(False, x) for x in wrong]
    if wrong or "--offline" in sys.argv: sys.exit(bool(wrong))
    sp = Splunk(keep="--keep" in sys.argv); print(f"Splunk {sp.version} ready after {time.time() - sp.t0:.0f} s")
    out = sp.splunk("btool", "check", "--debug", ok=False); w = [l for l in out.splitlines() if APP in l and re.search("Invalid|No spec|error", l, re.I)]; check(not w, "Splunk accepts every line of our configuration files", w[:4])
    if "--silence" in sys.argv: silence(sp, sp.saved()); print("RESULT", "PASS" if not bad else f"{bad} FAILED", "only the two searches for silence"); sys.exit(bool(bad))
    long_lines(sp); binary(sp); S, hits = searches(sp); silence(sp, S); print(f"SEARCHES: {len(S)} run, {bad} problems so far, {time.time() - sp.t0:.0f} s"); scheduler(sp, S, hits)
    print("RESULT", "PASS" if not bad else f"{bad} FAILED", f"in {time.time() - sp.t0:.0f} s"); sys.exit(bool(bad))
if __name__ == "__main__": main()
