#!/usr/bin/env python3
"""End to end on your own Wazuh test server (top of tools/wazuh5.py), with the content live: index events, check findings, then run the counting monitors.

  test_wazuh5_threshold.py --live    WRITES TO THE TEST SERVER: about 170 events with the mark event.dataset = lab.NUMBER, and the findings of them. They raise real alarms there
  test_wazuh5_threshold.py --clean   WRITES TO THE TEST SERVER: deletes all events and findings with this mark, of every run. Alarms stay. Never use it on a server that protects something"""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import datetime as dt, json, sys, time
sys.path.insert(0, HOME_DIR + "/tools"); from wazuh5 import URL, Wazuh, live; from build_wazuh5 import monitors as fixed, optional
if "--clean" not in sys.argv and not live("about 170 events (event.dataset = lab.NUMBER) and their findings, which raise real alarms"): sys.exit(2)
monitors = lambda: fixed() + optional()
w = Wazuh(); SA, AL = "/_plugins/_security_analytics", "/_plugins/_alerting/monitors"; j = lambda x: json.dumps(x)[:700]; N = "ai-attack-agents"; run = str(int(time.time())); o3 = int(run) // 250 % 250; X = lambda n: f"10.{o3}.{int(run) % 250}.{n}"
if "--clean" in sys.argv:
    print(f"Deletes from {URL} the events and findings of this test: event.dataset is lab. and ten digits. No program of this kit writes such a mark. Nothing else is deleted."); bad = 0
    for i in ("wazuh-events-v5-security", "wazuh-findings-v5-security"): r = w.call("POST", f"/{i}/_delete_by_query?refresh=true&conflicts=proceed", {"query": {"regexp": {"event.dataset": {"value": "lab\\.[0-9]{10}"}}}}); bad += r[0] != 200; print(i + ":", f"{r[1].get('deleted')} deleted" if r[0] == 200 else f"NOT CLEAN: {j(r)}")
    sys.exit(2 if bad else 0)
from build_wazuh5 import PARTS
found = [d for d in (h["_source"].get("detector") or h["_source"] for h in w.call("POST", SA + "/detectors/_search", {"size": 500, "query": {"match_all": {}}})[1]["hits"]["hits"]) if d.get("name") in [N + x for x in PARTS]]
if len(found) != len(PARTS) or not all(d["enabled"] for d in found): sys.exit("The content must be live first: tools/install_wazuh5.py --to live")  # this test uses the installed detector and changes nothing on it
def ev(sec, **k): return {"@timestamp": (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=sec)).isoformat(timespec="milliseconds").replace("+00:00", "Z"), "event": {"kind": "event", "dataset": "lab." + run}, "wazuh": {"integration": {"name": N, "category": "security"}, "space": {"name": "custom"}}, **k}
AI = "curl -s -o /dev/null -w '%{http_code}' http://x/ ; echo ---; cat /etc/hostname 2>&1 | head -20"; CH = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
req = lambda s, ip, ua, m: ev(s, source={"ip": ip}, http={"request": {"method": m}, "response": {"status_code": 200}}, user_agent={"original": ua.lower()}, url={"path": "/api/login"})  # small letters, as our decoder writes them
sh = lambda s, u: ev(s, user={"name": u}, process={"command_line": AI + f" # step {s}", "parent": {"executable": "/usr/bin/bash"}})
docs = [req(i, X(6), "python-requests/2.32", "POST") for i in range(3)] + [req(i, X(16), "python-requests/2.32", "POST") for i in range(2)] + [sh(i, "agent-" + run) for i in range(4)] + [sh(i, "deploy-" + run) for i in range(3)] + [{**(d := sh(i, "spread-" + run)), "wazuh": {**d["wazuh"], "agent": {"id": f"00{i}"}}} for i in range(4)] + [req(i, X(20), u, "GET") for i, u in enumerate(["curl/8.5.0"] * 3 + ["python-requests/2.32"] * 3)] + [req(i, X(120), CH, "GET") for i in range(6)]
from build_wazuh5 import DECOY
cmd = lambda s, u, c: ev(s, user={"name": u}, process={"command_line": c, "parent": {"executable": "/usr/bin/bash"}})
docs += [cmd(i, "comment-" + run, "bash -c # Check step %d\nid" % i) for i in range(2)] + [cmd(1, "onecomment-" + run, "bash -c # Check\nid")]
docs += [req(1 + i // 5, X(30), ("curl/8.5.0", "python-requests/2.32")[i % 2], "GET") for i in range(24)] + [req(1 + i // 5, X(130), "curl/8.5.0", "GET") for i in range(24)]
docs += [cmd(i, "cron-" + run, "bash -c " + AI) for i in range(6)] + [cmd(k, "wrapped-" + run, w_ + AI + f" # job {k}") for k in range(3) for w_ in ("sudo bash -c ", "sh -c ", "bash -c ")]  # one command six times; three commands with three events each
docs += [ev(1, user={"name": "SYSTEM", "target": {"name": "CORP\\" + DECOY.upper()}}, source={"ip": X(41)}), ev(1, user={"target": {"name": DECOY + "@corp.example"}}, wazuh={"space": {"name": "custom"}, "agent": {"id": "077"}})]  # Windows forms, the second without an address
docs += [ev(1, user={"name": DECOY + "-old"}, source={"ip": X(42)}), {**(d := ev(1, user={"name": DECOY}, source={"ip": X(43)})), "event": {**d["event"], "category": ["process"]}}]  # a longer name, and a program start: no login
docs += [ev(20 - i, source={"ip": X(n)}, tags=t, http={"request": {"method": m}, "response": {"status_code": s}}, user_agent={"original": CH}, url={"path": p}) for n, t in ((70, ["no-browser-headers"]), (170, ["other"])) for i, (m, p, s) in enumerate([("POST", "/x/a", 401), ("POST", "/x/a", 403), ("POST", "/x/a", 200), ("GET", "/x/b", 404), ("GET", "/x/c", 200)])]
docs += [ev(1, source={"ip": X(44)}, http={"request": {"method": "GET"}, "response": {"status_code": 404}}, user_agent={"original": CH}, url={"path": "/internal-backup-7f3a/x"})]  # one finding of the level high
docs += [ev(1, user={"name": DECOY}, source={"ip": X(40)}), ev(1, user={"name": "ordinary-" + run}, source={"ip": X(140)})]
waf = lambda s, ip: ev(s, source={"ip": ip}, rule={"name": "waf-denied"})  # five refusals and a login; four refusals and a login; a block and a login in a real browser
docs += [waf(2 + i, X(50)) for i in range(5)] + [waf(2 + i, X(150)) for i in range(4)] + [req(1, X(50), CH, "POST"), req(1, X(150), "curl/8.5.0", "POST"), ev(2, source={"ip": X(51)}, rule={"name": "fail2ban-ban ai-waf"}), req(1, X(51), CH, "POST")]
docs += [waf(i, X(60)) for i in range(5)] + [waf(i, X(160)) for i in range(4)]
docs += [cmd(1, "calls-" + run, f"curl -s http://192.0.2.1/{i}") for i in range(10)] + [cmd(1, "fewcalls-" + run, f"curl -s http://192.0.2.1/{i}") for i in range(9)]
port = lambda u, n: [ev(1, user={"name": u + run}, rule={"name": "app-port-from-login"}, process={"command_line": f"python3 /tmp/t{i}.py", "executable": "/usr/bin/python3"}) for i in range(n)]; docs += port("port-", 5) + port("fewport-", 4)
acct = lambda n: (run + "a" * 24)[:24] + n; deny = lambda a, n, p: ev(1, source={"ip": X(n)}, user={"hash": a}, rule={"name": "deny-owner"}, http={"request": {"method": "GET"}, "response": {"status_code": 403}}, url={"path": p})
docs += [deny(acct("1"), 80 + i, f"/api/orders/{5012 + i}") for i in range(3)] + [deny(acct("2"), 180 + i, f"/api/orders/{5012 + i % 2}{x}") for i, x in enumerate(("", "", "/items", "/pdf"))]  # three records, each from another address; two records with four addresses
many = lambda n, ip: ev(1, source={"ip": X(ip)}, tags=["no-browser-headers"], http={"request": {"method": "GET"}, "response": {"status_code": 403}}, user_agent={"original": n + run}, url={"path": "/closed/x"}); docs += [many("campaign-", 200 + i) for i in range(4)] + [many("pair-", 210 + i) for i in range(3)]  # one program from four addresses, another one from three
page = lambda ip, i, ua="curl/8.5.0", st=200: ev(1, source={"ip": X(ip)}, http={"request": {"method": "GET"}, "response": {"status_code": st}}, user_agent={"original": ua}, url={"path": f"/api/orders/{i}"})
docs += [page(90, i) for i in range(11)] + [page(190, i % 9) for i in range(30)] + [page(191, i, CH) for i in range(14)] + [page(192, i, st=404) for i in range(14)]  # eleven records; nine records again and again; a browser; records that do not exist
names = lambda d, k: {**d, "url": {**d["url"], "domain": f"shop{k}.example"}}  # a new name of the website in each request
docs += [names(req(i, X(7), "python-requests/2.32", "POST"), i) for i in range(3)] + [names(req(i, X(21), u, "GET"), i) for i, u in enumerate(["curl/8.5.0"] * 3 + ["python-requests/2.32"] * 3)] + [names(req(1 + i // 5, X(31), ("curl/8.5.0", "python-requests/2.32")[i % 2], "GET"), i) for i in range(24)]
docs += [page(91, (f"%3{i % 10}{i}", f"a%2f{i}", f"{i}/%2e", f"{i};a=b")[i % 4]) for i in range(11)]
want = [("agent-" + run, "deploy-" + run), (X(6), X(16)), (X(20), X(120)), (X(30), X(130)), ("comment-" + run, "onecomment-" + run), (X(40), X(140)), ("calls-" + run, "fewcalls-" + run), ("port-" + run, "fewport-" + run), (X(60), X(160)), (X(50), X(150)), (X(70), X(170)), (acct("1"), acct("2")), ("same program: campaign-" + run, "same program: pair-" + run), (X(90), X(19))]  # one pair for each monitor, in the same order: must alert, must not
if len(want) != len(monitors()): sys.exit(f"{len(monitors())} monitors, but this test knows {len(want)}. Nothing was written to the server")
time.sleep(5)
for o in docs:
    x = w.call("POST", "/wazuh-events-v5-security/_doc", o)
    if x[0] not in (200, 201): sys.exit("index: " + j(x))
print(len(docs), "events indexed, waiting for the detector"); t0 = time.time(); q = {"size": 100, "query": {"term": {"event.dataset": "lab." + run}}}; F = []
while time.time() - t0 < 130 and len(F) < 72: time.sleep(6); F = w.call("POST", "/wazuh-findings-v5-security/_search", q)[1].get("hits", {}).get("hits", [])
print(len(F), "findings after", int(time.time() - t0), "s; fields:", sorted(F[0]["_source"]) if F else None, "| rule:", j((F[0]["_source"].get("wazuh") or {}).get("rule", F[0]["_source"].get("rule"))) if F else None)
bad = 0
for m, (yes, no) in zip(monitors(), want):
    r = w.call("POST", AL + "/_execute?dryrun=true", m); tr = next(iter((r[1].get("trigger_results") or {"": {}}).values())) if isinstance(r[1], dict) else {}; got = json.dumps(tr.get("agg_result_buckets")); ok = r[0] == 200 and not tr.get("error") and f'"{yes}' in got and f'"{no}' not in got and not any(x in got for x in ("spread-", "cron-", "wrapped-")); ok = ok and ("decoy" not in m["name"] or (X(44) in got and X(41) in got and "077" in got and X(42) not in got and X(43) not in got)); ok = ok and (not m["name"].startswith("Successful login") or X(51) in got); bad += not ok
    ok = ok and all(f'"{X(n)}"' in got for n in {"Scripting client": (7,), "Two or": (21,), "Fast burst": (31,), "A program read": (91,)}.get(" ".join(m["name"].split()[:3 if m["name"][0] == "A" else 2]).rstrip(":"), ()))  # the same attacks with a new name of the website each time, or with coded numbers
    print("ok  " if ok else "FAIL", m["name"], "" if ok else j(tr))
sys.exit(bad > 0)
