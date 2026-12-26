#!/usr/bin/env python3
"""Tests of tools/enable_blocking.py.

  test_block.py              only the checks of the script, against a stand-in server: no Wazuh, no container, one second. --quick does the same
  test_block.py --mistakes   the counter-check: puts one mistake after the other into a copy of the script. The quick checks must find each one. 10 seconds
  test_block.py --agent      asks the real Wazuh 5.0.0 agent program which <allowlist> entries it takes. One container without network, 15 seconds. Needs the image wazuh/wazuh-agent:5.0.0
  test_block.py --live       WRITES TO YOUR WAZUH TEST SERVER (see the top of tools/wazuh5.py. Never one that protects something). The quick checks, then the real thing: decoy request -> nginx log -> Wazuh agent -> finding -> "block-ip" -> no connection. Up to 10 minutes
  test_block.py --live --old-type   the same with the monitor type "per document". It must end with FAIL
  --live --keep              leave the containers, the response and the monitor
  test_block.py --clean      WRITES TO YOUR WAZUH TEST SERVER. For a test that was killed: removes its containers (aisoc-ar-...), and the response and the monitor with the name aisoc-test-block. Nothing else

The live part uses two web servers of its own, both able to block. Only server A is approved. Clients:
  bad, tool                  a decoy request or a tool name, on both servers. A must block them AND let them in again, B must never block
  friend                     on the allow list, sends 60 decoy requests in the same minute, just before the others
  good, lured, old, plain, lib   ordinary visitors, must stay connected all the time
Only plain requests, no attack tool. It needs the rules live on the test server and a place for one more monitor. Its two agents (block-a-NUMBER, block-b-NUMBER) stay in the manager's list as disconnected, also after --clean.

Exit code 0: RESULT PASS. 1: RESULT FAIL, the script or the block does something wrong. 2: BROKEN RUN, this run says nothing about the block: no place for the monitor, the rules are not live,
the test server does not answer, a container was stopped from outside, the clean-up failed, or an error that nobody expected. Correct the cause and run it again."""
import concurrent.futures as cf, contextlib, copy, io, re
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import base64, functools, json, shutil, signal, ssl, subprocess, sys, tempfile, time, types, urllib.request
R = HOME_DIR + "/"; sys.path.insert(0, R + "tools"); from wazuh5 import LAB, URL, Wazuh, live as ask_live; import enable_blocking as eb
print = functools.partial(print, flush=True)


# ---- 1. the script against a stand-in server ----------------------------------------------------------------------------
# What the script must create, written out here on purpose and not taken from the script. So a mistake there cannot hide.
CHANNEL = {"config": {"name": "AI attack agents: short block", "description": "Short block of one address", "config_type": "active_response", "is_enabled": True,
                      "active_response": {"executable": "block-ip", "location": "local", "type": "stateful", "stateful_timeout": 600}}}
MONITOR = {"type": "monitor", "monitor_type": "active_response_monitor", "name": "AI attack agents: short block", "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
           "inputs": [{"doc_level_input": {"description": "Strong alerts of approved agents only", "indices": ["wazuh-findings-v5-security"], "queries": [{"id": "strong", "name": "strong", "fields": [], "tags": [],
               "query": '((wazuh.agent.id:"003" AND wazuh.agent.name:"web1")) AND ((wazuh.rule.title:"Request for a decoy path nobody should know" AND tags:"no-browser-headers")'
                        ' OR (wazuh.rule.title:"AI attack framework names itself in the user agent" AND NOT tags:"library-user-agent"))'}]}}],
           "triggers": [{"document_level_trigger": {"name": "AI attack agents: short block", "severity": "1", "condition": {"script": {"source": "query[name=strong]", "lang": "painless"}},
               "actions": [{"name": "block", "destination_id": "c1", "message_template": {"source": "{{ctx.alerts.0.related_doc_ids}}", "lang": "mustache"}, "subject_template": {"source": "AI attack agents: short block", "lang": "mustache"},
                            "throttle_enabled": False, "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": ["NEW"]}}}}]}}]}


def stored(m):
    """The monitor as the server keeps it. The extra fields come from the classes of Wazuh 5.0.0 itself."""
    m = copy.deepcopy(m); i, t = m["inputs"][0]["doc_level_input"], m["triggers"][0]["document_level_trigger"]
    i["fan_out_enabled"], i["queries"][0]["query_field_names"], t["id"] = True, [], "t1"
    for n, a in enumerate(t["actions"]): a["id"] = f"a{n}"
    return {**m, "schema_version": 0, "enabled_time": 1, "last_update_time": 1, "data_sources": {"findings_enabled": False}, "delete_query_index_in_every_run": False, "should_create_single_alert_for_findings": False, "owner": "alerting"}


class Fake:
    """Answers like the Wazuh indexer, from a small state that every case changes."""
    def __init__(self, limit=11):
        bundle = json.load(open(R + "rules/wazuh5/bundle.json", encoding="utf-8")); own = lambda ids: {"id": "i1", "rules": ids, "decoders": [d["name"] for d in bundle["decoders"]]}
        self.rules = [{**r, "id": r["metadata"]["title"]} for r in bundle["rules"]]; self.decoders = [{**d, "id": d["name"]} for d in bundle["decoders"]]
        self.policies, self.integrations = [{"enabled": True, "integrations": ["i1"]}], [own([r["id"] for r in self.rules])]
        self.detectors = [{"name": "ai-attack-agents", "enabled": True, "inputs": [{"detector_input": {"indices": ["wazuh-events-v5-security"], "custom_rules": [{"id": r["id"]} for r in self.rules]}}]}]
        self.agents = {"003": ["web1", "linux", "active"], "007": ["ward-monitor", "linux", "active"]}
        self.conf = {i: {"allowlist": ["10.20.30.0/24", "127.0.0.0/8", "0000:0000:0000:0000:0000:0000:0000:0001", "0.0.0.0", "0000:0000:0000:0000:0000:0000:0000:0000"], "disabled": "no"} for i in self.agents}
        self.packages, self.channels, self.monitors, self.lose, self.stuck, self.limit = {"003": ["bash", "iptables-nft"], "007": ["bash", "iptables"]}, {}, {}, False, False, limit
        self.others = [{"monitor": {"name": f"counting monitor {n}", "monitor_type": "bucket_level_monitor", "owner": "alerting"}} for n in range(10)] + [{"monitor": {"name": "inside a detector", "monitor_type": "doc_level_monitor", "owner": "security_analytics"}}, {"workflow": {"type": "workflow", "name": "no monitor"}}]
        self.sent, self.ended, self.left = [], set(), []  # sent: every change. Every monitor has one open alert. ended: it was closed properly. left: it stays for ever

    def call(self, method, path, body=None, timeout=60):
        p = path.split("?")[0]; hits = lambda docs: (200, {"hits": {"total": {"value": len(docs)}, "hits": docs}}); box = self.channels if p.startswith(eb.CH) else self.monitors
        if method in ("PUT", "DELETE") or p in (eb.CH + "/", eb.MO): self.sent.append((method, p, copy.deepcopy(body)))
        if method == "DELETE" and self.stuck: return 500, {}
        if p == eb.MO + "/alerts": i = path.split("monitorId=")[1]; return 200, {"alerts": [] if i in self.ended else [{"monitor_id": i}]}
        if p.startswith(eb.MO + "/") and method != "DELETE" and not p.endswith("/_search"):
            i = p[len(eb.MO) + 1:].split("/")[0]
            if i not in self.monitors: return 404, {}
            if method == "PUT": self.monitors[i] = copy.deepcopy(body)
            if p.endswith("/_execute"):
                t = [k for x in self.monitors[i]["triggers"] for k in x.values()]
                assert not any(k["actions"] for k in t), "the clean-up would start a block"
                if all(k["condition"]["script"]["source"] == "return false" for k in t): self.ended.add(i)
            return 200, {"monitor": copy.deepcopy(self.monitors[i])}
        if method == "DELETE" and box is self.monitors and p.rsplit("/", 1)[1] in box and p.rsplit("/", 1)[1] not in self.ended: self.left.append(p)
        if method == "DELETE": return (200, {}) if box.pop(p.rsplit("/", 1)[1], None) else (404, {})
        if p == eb.CH and method == "GET": return 200, {"config_list": [{"config_id": i, "config": copy.deepcopy(c["config"])} for i, c in self.channels.items()]}
        if p == "/_cluster/settings": return 200, {"persistent": {}, "transient": {}, "defaults": {"plugins.alerting.monitor.max_monitors": str(self.limit)}}
        if p == eb.CH + "/": self.channels["c1"] = copy.deepcopy(body); return 200, {"config_id": "c1"}
        if p == eb.MO: self.monitors["m1"] = {**stored(body), "enabled": not self.lose}; return 201, {"_id": "m1"}
        if p == eb.MO + "/_search": return hits([{"_id": i, "_source": {"monitor": copy.deepcopy(m)}} for i, m in self.monitors.items()] + [{"_id": f"o{n}", "_source": o} for n, o in enumerate(self.others)])
        if p.startswith("/wazuh-threatintel-"): return hits([{"_source": {"document": d}} for d in getattr(self, p.split("-")[2].split("/")[0])])
        if p == eb.DETECTORS + "/_search": return hits([{"_id": "d1", "_source": d} for d in self.detectors])
        want = next((q["terms"]["wazuh.agent.id"] for q in [body["query"], *body["query"].get("bool", {}).get("filter", [])] if "terms" in q), list(self.agents))
        if "inventory-packages" in p: return 200, {"aggregations": {"a": {"buckets": [{"key": i, **{k: {"doc_count": len(set(v) & set(f["filter"]["terms"]["package.name"]))} for k, f in body["aggs"]["a"]["aggs"].items()}} for i, v in self.packages.items() if i in want]}}}
        if "agent-config" in p: return hits([{"_id": i, "_source": {"wazuh": {"agent": {"id": i, "configuration": {"content": {"execd": {"active-response": c}}}}}}} for i, c in self.conf.items() if i in want])
        if "inventory-system" in p or "metrics-agents" in p: return hits([{"_source": {"wazuh": {"agent": {"id": i, "name": n, "host": {"os": {"type": o} if "system" in p else {}}, **({"status": s} if "metrics" in p else {})}}}} for i, (n, o, s) in self.agents.items() if i in want])
        raise AssertionError(f"unexpected call {method} {path}")


# <allowlist> entries: what the script says, and if the Wazuh 5.0.0 agent starts with it. --agent asks the real program. The first may be stricter, never the other way round.
GOOD = "10.20.30.40|10.20.30.0/24|10.20.30.40/25|10.20.30.0/255.255.255.0|10.0.0.0/8|fd00:1234::/32|fd00:1450:4001:81a::200e|FD00::1|fe80::/10|::1|1:2:3:4:5:6:7:8".split("|")
STOPS = {"is a name": "mail.example.org|localhost|any|!10.20.30.40|10.20.3O.40|https://10.20.30.40", "is a range": "10.20.30.40-10.20.30.50|10.20.30.40-50|10.20.30.*",
         "a comma": "10.20.30.40, 10.20.30.41|10.20.30.40;10.20.30.41|10.20.30.40 10.20.30.41| 10.20.30.40|10.20.30.40 |10,20,30,40",
         "typing mistake": "10.20.30|10.20.30.400|10.20.30.40.50|010.20.30.40|10.20.30.40:22|fd00:1234:::1|[fd00::1]", "two kinds": "fe80::1%eth0|64:ff9b::10.20.30.40",
         "wrong number after": "10.20.30.40/|10.20.30.40/33|10.20.30.40/024|10.20.30.40/-1|10.20.30.40/24/24|10.20.30.0/255.255.255|fd00:1234::/129|fd00:1234::/032", "is empty": "", "of a computer": "::/64|::/0"}
STRICTER = {"never blocked": "0.0.0.0/0|0.0.0.0/1|10.20.30.40/0|10.20.30.40/0.0.0.0|0::/0|2000::/3", "CHANGE-ME": "192.0.2.10|198.51.100.0/25|2001:db8::1", "wrong number after": "10.20.30.0/0.0.0.255|10.20.30.0/255.0.255.0", "two kinds": "::ffff:10.20.30.40"}
WRONG = [(x, text) for group in (STOPS, STRICTER) for text, xs in group.items() for x in xs.split("|")]


def quick():
    """Each case: what is changed on the stand-in server, the options, a text that must be printed, if the block is there afterwards exactly as it must be, and the exit code."""
    nothing = lambda f: None; ok = ["--agents", "003:web1", "--yes"]; hand = ok + ["--checked-by-hand"]; action = lambda f: trigger(f)["actions"][0]
    def off(name, key="enabled"): return lambda f: next(iter(getattr(f, name))).update({key: False})
    def rule(f, **k): next(r for r in f.rules if r["id"] == list(eb.STRONG)[0]).update(k)
    def both(f): f.channels["c1"], f.monitors["m1"] = copy.deepcopy(CHANNEL), stored(MONITOR)
    def after(change): return lambda f: (both(f), change(f))
    def half(f): both(f); f.stuck = True; eb.main(["--remove"])
    def twice(f): call = f.call; f.call = lambda m, p, b=None, **k: call(m, p, b, **k) if "metrics-agents" not in p else (200, {"hits": {"hits": [{"_source": {"wazuh": {"agent": {"id": "003", "name": "ward-2"}}}}]}})
    def trigger(f): return f.monitors["m1"]["triggers"][0]["document_level_trigger"]
    def query(f): return f.monitors["m1"]["inputs"][0]["doc_level_input"]["queries"][0]
    def response(**k): return after(lambda f: f.channels["c1"]["config"]["active_response"].update(k))
    def allow(*x): return lambda f: f.conf["003"].update(allowlist=[*x, "127.0.0.0/8", "0.0.0.0"])
    def system(name, *packages): return lambda f: (f.agents["003"].__setitem__(1, name), f.packages.pop("003"), packages and f.packages.update({"003": list(packages)}))
    cases = [
        ("everything ready", nothing, ok, "Created.", True, 0),
        ("no rules loaded", lambda f: (f.rules.clear(), f.integrations.clear()), ok, "is not live", False, 1),
        ("rule switched off", lambda f: rule(f, enabled=False), ok, "switched off", False, 1),
        ("rule of somebody else", lambda f: f.integrations[0]["rules"].clear(), ok, "switched off", False, 1),
        ("detector switched off", off("detectors"), ok, "Switch on: ai-attack-agents", False, 1),
        ("detector without the rule", lambda f: f.detectors[0]["inputs"][0]["detector_input"].update(custom_rules=[]), ok, "no detector", False, 1),
        ("live space switched off", off("policies"), ok, "custom) is switched off", False, 1),
        ("old decoder without the tag", lambda f: f.decoders.clear(), ok, "does not set the tag", False, 1),
        ("server switched the monitor off", lambda f: setattr(f, "lose", True), ok, "as we made them: monitor: it is switched off", False, 1),
        ("the same, and it cannot be undone", lambda f: (setattr(f, "lose", True), setattr(f, "stuck", True)), ok, "THE BLOCK MAY BE ON", False, 1),
        ("no place for a monitor", lambda f: setattr(f, "limit", 10), ok, 'allows 10 monitors and has 10. We need 1 more place', False, 1),
        ("no place: the command", lambda f: setattr(f, "limit", 10), ok, 'PUT _cluster/settings\n{"persistent": {"plugins.alerting.monitor.max_monitors": 20}}', False, 1),
        ("wrong name for the id", nothing, ["--agents", "007:web1", "--yes"], "has the name ward-monitor", False, 1),
        ("unknown id", nothing, ["--agents", "009:web9", "--yes"], "does not know this id", False, 1),
        ("one id, two names", twice, ok, "has the name ward-2 and web1", False, 1),
        ("the manager", nothing, ["--agents", "000:manager", "--yes"], "the Wazuh manager itself", False, 1),
        ("no allow list", allow(), ok, "has no <allowlist> of its own", False, 1),
        ("example address left", allow("192.0.2.0/24"), ok, "CHANGE-ME", False, 1),
        ("example address left, IPv6", allow("2001:0db8:0000:0000:0000:0000:0000:0000/32"), ok, "CHANGE-ME", False, 1),
        ("allow list with the whole Internet", allow("10.20.30.0/24", "0.0.0.0/0"), ok, "'0.0.0.0/0' covers a very large part", False, 1),
        ("allow list with a wrong entry", allow("10.20.30.0/24", "mail.example.org"), ok, "'mail.example.org' is a name", False, 1),
        ("active response off", lambda f: f.conf["003"].update(disabled="yes"), ok, "active response is switched off", False, 1),
        ("agent stopped", lambda f: f.agents["003"].__setitem__(2, "disconnected"), ok, "is not connected, so nobody watches it", False, 1),
        ("longer blocks for a second try", lambda f: f.conf["003"].update(repeated_offenders=[30, 60]), ok, "blocked for 30, 60 minutes", False, 1),
        ("no iptables", system("linux", "bash", "iptables-libs"), ok, "neither iptables nor firewalld", False, 1),
        ("no iptables, checked by hand", system("linux", "bash", "iptables-libs"), hand, "neither iptables nor firewalld", False, 1),
        ("no iptables, system unknown", system("", "bash"), ok, "neither iptables nor firewalld", False, 1),
        ("system unknown, no packages", system(""), ok, "sent no list of its packages", False, 1),
        ("only firewalld", system("linux", "bash", "firewalld"), ok, "systemctl is-active firewalld", False, 1),
        ("only firewalld, checked by hand", system("linux", "bash", "firewalld"), hand, "Created.", True, 0),
        ("only firewalld, only a check", system("linux", "bash", "firewalld"), ok[:2], "Do what every WARNING says", False, 1),
        ("Windows", system("windows", "bash"), ok, "tested for blocking on Linux only. Prove it on windows", False, 1),
        ("macOS", system("macos"), ok, "tested for blocking on Linux only. Prove it on macos", False, 1),
        ("one of two servers without iptables", lambda f: f.packages.update({"007": ["bash"]}), ["--agents", "003:web1,007:ward-monitor", "--yes"], "007:ward-monitor: has neither iptables nor firewalld", False, 1),
        ("no reports from the agent", lambda f: (f.packages.clear(), f.conf.clear()), ok, "sent no report of its ossec.conf", False, 1),
        ("no reports, checked by hand", lambda f: (f.packages.clear(), f.conf.clear()), hand, "Created.", True, 0),
        ("only a check", nothing, ok[:2], "Nothing was changed. No problem was found.", False, 0),
        ("own addresses, one is not on the server", nothing, ok + ["--allowlist", "10.20.30.0/24, 10.9.9.9"], "not on its allow list: 10.9.9.9/32", False, 1),
        ("own addresses, all there", nothing, ok + ["--allowlist", "10.20.30.0/255.255.255.0,10.20.30.7"], "Created.", True, 0),
        ("own addresses, the server has only a part", nothing, ok + ["--allowlist", "10.20.0.0/16,fd00::1"], "not on its allow list: 10.20.0.0/16, fd00::1/128", False, 1),
        ("own addresses, one is wrong", nothing, ok + ["--allowlist", "10.20.30.0/24,mail.example.org"], "'mail.example.org' is a name", False, 1),
        ("status, nothing there", nothing, [], "Blocking is switched OFF. Nothing is installed.", False, 0),
        ("status, no place", lambda f: setattr(f, "limit", 10), [], "We need 1 more place for blocking", False, 0),
        ("status, ON", both, [], "Blocking is switched ON.\n", True, 0),
        ("status, ON, firewalld", after(system("linux", "firewalld")), [], "switched ON, but this script cannot see", True, 0),
        ("status, removed only halfway", half, [], "removed only halfway. Use --remove", False, 1),
        ("status, iptables is gone", after(lambda f: f.packages.update({"003": ["bash"]})), [], "neither iptables nor firewalld", True, 1),
        ("status, agent stopped", after(lambda f: f.agents["003"].__setitem__(2, "disconnected")), [], "is not connected, so nobody watches it", True, 1),
        ("status, rules are gone", after(lambda f: f.rules.clear()), [], "is not live", True, 1),
        ("already there", both, ok, "already exists", True, 1),
        ("remove", both, ["--remove"], "removed", False, 0),
        ("remove, but the server refuses", after(lambda f: setattr(f, "stuck", True)), ["--remove"], "COULD NOT REMOVE", False, 1)]
    # Somebody changed one thing by hand. The status must never say ON, and must name the thing.
    cases += [("changed: " + title, after(change) if "response" not in title else change, [], text, False, 1) for title, change, text in [
        ("the action is deleted", lambda f: trigger(f).update(actions=[]), "it does not start our response, exactly once"),
        ("two actions", lambda f: trigger(f)["actions"].append(action(f)), "it does not start our response, exactly once"),
        ("action goes to another one", lambda f: action(f).update(destination_id="other"), 'Field triggers.document_level_trigger.actions.destination_id is "other", needed is "c1"'),
        ("condition", lambda f: trigger(f)["condition"]["script"].update(source="return false"), 'condition.script.source is "return false"'),
        ("once a day", lambda f: f.monitors["m1"].update(schedule={"period": {"interval": 1, "unit": "DAYS"}}), 'schedule.period.unit is "DAYS", needed is "MINUTES"'),
        ("another kind of schedule", lambda f: f.monitors["m1"].update(schedule={"cron": {"expression": "0 0 * * *", "timezone": "UTC"}}), "monitor: it"),
        ("only the first alert", lambda f: action(f).update(throttle_enabled=True), "some attackers are not blocked"),
        ("not for new alerts", lambda f: action(f)["action_execution_policy"]["action_execution_scope"]["per_alert"].update(actionable_alerts=["COMPLETED"]), "it does not answer every new alert"),
        ("another index", lambda f: f.monitors["m1"]["inputs"][0]["doc_level_input"].update(indices=["other"]), "it does not look at our alerts"),
        ("old monitor type", lambda f: f.monitors["m1"].update(monitor_type="doc_level_monitor"), "answers only ONE alert when more than 50"),
        ("no list of servers", lambda f: query(f).update(query=query(f)["query"].split(" AND (", 1)[1]), "may reach EVERY agent"),
        ("another alert too", lambda f: query(f).update(query=query(f)["query"] + ' OR wazuh.rule.title:"x"'), "may reach EVERY agent"),
        ("monitor off", lambda f: f.monitors["m1"].update(enabled=False), "switched OFF, but parts of it are still installed"),
        ("two monitors", lambda f: f.monitors.update(m2=f.monitors["m1"]), "1 responses and 2 monitors"),
        ("no channel", lambda f: f.channels.clear(), "0 responses and 1 monitors"),
        ("response off", after(lambda f: f.channels["c1"]["config"].update(is_enabled=False)), "response: it is switched off"),
        ("response never ends", response(type="stateless"), "a block never ends"), ("response without an end time", response(stateful_timeout=None), "60 to 3600 seconds"), ("response for a day", response(stateful_timeout=86400), "60 to 3600 seconds"),
        ("response on all servers", response(location="all"), 'active_response.location is "all", needed is "local"'), ("response with another program", response(executable="disable-account"), "it starts another program")]]
    bad, connect, eb.time, good = [], eb.connect, types.SimpleNamespace(sleep=lambda _: None), 0  # no real waiting here
    def check(title, fine, text=""):
        nonlocal good; good += bool(fine)
        if not fine: bad.append(title); print(f"  WRONG: {title}\n{text}")
    def call(options):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try: code = eb.main(options) or 0
            except SystemExit as e: code = e.code
        return code, out.getvalue()
    for title, change, options, text, want, exit_code in cases:
        f = Fake(); eb.connect = lambda: f
        with contextlib.redirect_stdout(io.StringIO()): change(f)
        f.sent.clear(); code, out = call(options); now = f.channels == {"c1": CHANNEL} and f.monitors == {"m1": stored(MONITOR)}
        check(title, text in out and now == want and code == exit_code and not f.left and ("Created." in out) == (code == 0 and "--yes" in options) and (bool(options) or ("switched ON" in out) == (want and code == 0))
              and not (f.sent and ("Nothing was changed" in out or "nothing was changed" in out)), f"exit {code}, there: {now}, sent: {[x[:2] for x in f.sent]}\n{out}")
    f = Fake(); eb.connect = lambda: f; call(ok + ["--seconds", "60"]); short = copy.deepcopy(CHANNEL); short["config"]["active_response"]["stateful_timeout"] = 60
    check("the full content of the response and the monitor, 60 seconds", f.sent == [("POST", eb.CH + "/", short), ("POST", eb.MO, MONITOR)], json.dumps(f.sent, indent=1))
    eb.connect = lambda: check("--allowlist alone must not ask a server", False)
    for x in GOOD: code, out = call(["--allowlist", x]); check(f"allow list, good: {x}", code == 0 and f"<allowlist>{x}</allowlist>" in out, out)
    for x, text in WRONG:
        try: eb.network(x); out = "accepted"
        except ValueError as e: out = str(e)
        check(f"allow list, wrong: '{x}'", text in out, out)
        parts = [p.strip() for p in x.split(",")]; want = parts if {*parts} <= {"10.20.30.40", "10.20.30.41"} else []  # the option takes a list, so it makes good lines from "A, B"
        code, out = call([f"--allowlist={x}"]); check(f"allow list, printed lines for '{x}'", code == (not want) and re.findall("<allowlist>(.*)</allowlist>", out) == want and "othing was changed" in out, out)
    for options in (["--yes"], ["--agents", "all"], ["--agents", "003"], ["--agents", "*:web1"], ["--agents", '003:web1" OR "x'], ["--agents", ""], ["--agents", "003:web1", "--seconds", "0"], ["--agents", "003:web1", "--remove"], ["--allowlist", "10.1.1.1", "--remove"]):
        code, out = call(options); check(f"refused: {options}", code == 2, out)
    text, titles = json.dumps(Fake().decoders), {r["id"] for r in Fake().rules}
    for x in eb.STRONG: check(f"in rules/wazuh5/bundle.json: {x}", x in titles)
    for x in eb.TAGS: check(f"in rules/wazuh5/bundle.json: {x}", x in text and any(x in q for q in eb.STRONG.values()))
    # The exit codes of the live part, without any container
    def boom(*_): raise KeyError("something nobody expected")
    once = iter([None])  # the clean-up works at the start and fails at the end
    for title, make, live, tidy, want, text in [("no place for the monitor", lambda: Fake(10), boom, boom, 2, "allows 10 monitors and has 10"), ("lab does not answer", boom, boom, boom, 2, "does not answer"), ("error in the middle", Fake, boom, lambda: None, 2, "nobody expected"),
            ("PASS", Fake, lambda T: 0, lambda: None, 0, ""), ("FAIL", Fake, lambda T: 1, lambda: None, 1, ""), ("clean-up failed", Fake, lambda T: 0, lambda: next(once), 2, "REMOVE BY HAND")]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out): code = run_live(make, live, tidy, tries=2, pause=0)
        check(f"exit code of the live part: {title}", code == want and text in out.getvalue() and ("RESULT BROKEN RUN" in out.getvalue()) == (want == 2 and title != "clean-up failed"), f"{code}\n{out.getvalue()}")
    # --clean takes our own objects and leaves those of others, also with a similar name
    global sh; docker, sh, f = sh, lambda *a, **k: taken.append(a), Fake(20); taken = []
    for i, n in (("o1", TEST), ("o2", TEST + "-2"), ("o3", eb.NAME)): f.channels[i] = eb.channel(n, 60); f.monitors[i] = stored(eb.block_monitor(n, i, {"003": "web1"}))
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out: code = clean_up(lambda: f)
    finally: sh = docker
    check("--clean removes exactly the objects of the test", code == 0 and set(f.channels) == set(f.monitors) == {"o2", "o3"} and not f.left and taken == [("docker", "rm", "-f", *ALL)] and all(x.startswith(N + "-") for x in ALL), f"{code} {list(f.channels)} {list(f.monitors)} {taken}\n{out.getvalue()}")
    with contextlib.redirect_stdout(io.StringIO()) as out: code = clean_up(boom)
    check("--clean without an answer of the server says so", code == 2 and "NOT CLEAN" in out.getvalue(), out.getvalue())
    eb.connect, eb.time = connect, time
    print(f"checks of the script: {good} of {good + len(bad)} good"); return not bad


# ---- 2. the counter-check: mistakes in the script -------------------------------------------------------------------------
MISTAKES = [("the block runs on all servers", '"location": "local"', '"location": "all"'), ("a block never ends", '"type": "stateful"', '"type": "stateless"'), ("another program", '"executable": "block-ip"', '"executable": "disable-account"'),
    ("response switched off", '"is_enabled": True', '"is_enabled": False'), ("--seconds ignored", '"stateful_timeout": seconds}', '"stateful_timeout": 600}'), ("old monitor type", '"active_response_monitor"  #', '"doc_level_monitor"  #'),
    ("not for new alerts", '["NEW"]', '["DEDUPED"]'), ("one action for all alerts together", '"per_alert": {"actionable_alerts": ["NEW"]}', '"per_execution": {}'), ("throttling on", '"throttle_enabled": False', '"throttle_enabled": True'),
    ("another index", '["wazuh-findings-v5-security"]', '["wazuh-findings-v5-other"]'), ("action goes to another response", '"destination_id": channel_id', '"destination_id": "x"'), ("runs once a day", '"interval": 1, "unit": "MINUTES"', '"interval": 1, "unit": "DAYS"'),
    ("condition never true", '"source": "query[name=strong]"', '"source": "return false"'), ("name of the server not in the query", '(wazuh.agent.id:"{i}" AND wazuh.agent.name:"{n}")', '(wazuh.agent.id:"{i}")'), ("OR in place of AND", ') + ") AND (" +', ') + ") OR (" +'),
    ("browsers are blocked too", "'tags:\"no-browser-headers\"'", "'tags:*'"), ("a tool name does not block", ', "AI attack framework names itself in the user agent": \'NOT tags:"library-user-agent"\'', ""),
    ("problems do not stop", 'if problems: raise Stop("nothing', 'if False: raise Stop("nothing'), ("warnings do not stop", "if warnings and not a.checked_by_hand", "if False"), ("status ignores what was changed by hand", "    return out + [f", "    return [] and [f"),
    ("status ignores the problems", "and not wrong and not problems", "and not wrong"), ("status ignores the servers", "    if there: b, warnings", "    if False: b, warnings"), ("monitor limit ignored", "problems += no_place(w)", "pass"),
    ("not read back", "if not wrong and (a[0][0]", "if a and b and (a[0][0]"), ("wrong entries are skipped", "        except ValueError as e: bad.append(f\"'{x}' {e}.\")", "        except ValueError: pass"), ("the whole Internet may be on the allow list", "{4: 8, 6: 7}", "{4: 0, 6: 0}"),
    ("own addresses are not compared with the server", "            if missing: bad.append", "            if False: bad.append"), ("only firewalld is enough", 'elif packages[i] == {"firewalld"}', "elif False"), ("a stopped agent is no problem", 'if k["status"] == "disconnected"', "if False"), ("iptables-libs is enough", '"iptables-legacy"]', '"iptables-legacy", "iptables-libs"]'),
    ("detector switched off is no problem", 'if not any(d.get("enabled") for d in ours)', "if not ours"), ("STOPPED ends with exit code 0", 'print("STOPPED:", e); return 1', 'print("STOPPED:", e); return 0')]


def mistakes():
    source = open(R + "tools/enable_blocking.py", encoding="utf-8").read()
    def found(job):
        title, a, b = job; assert not title or source.count(a) == 1, (title, source.count(a))
        with tempfile.TemporaryDirectory(prefix="block-mistake-") as T:
            for d in ("tools", "tests", "rules/wazuh5"): shutil.copytree(R + d, f"{T}/{d}", ignore=lambda d, names: [n for n in names if d.endswith(("tools", "tests")) and n not in ("wazuh5.py", "install_wazuh5.py", "set_decoys.py", "test_block.py")])
            open(T + "/tools/enable_blocking.py", "w", encoding="utf-8").write(source.replace(a, b) if title else source)
            r = subprocess.run([sys.executable, "-B", T + "/tests/test_block.py", "--quick"], capture_output=True, text=True, timeout=100)
        wrong = re.findall(r"WRONG: (.*)", r.stdout); return r.returncode == 1 and bool(wrong), wrong
    with cf.ThreadPoolExecutor(8) as pool: results = list(pool.map(found, [("", "", "")] + MISTAKES))
    for (title, _, _), (ok, wrong) in zip(MISTAKES, results[1:]): print("  found " if ok else "  MISSED", f"{title}: {len(wrong)} checks are red" + (f", for example: {wrong[0]}" if wrong else ""))
    ok = not results[0][0] and not results[0][1] and all(x for x, _ in results[1:]); print(f"mistakes found: {sum(x for x, _ in results[1:])} of {len(MISTAKES)}, the script without a mistake is {'green' if not results[0][1] else 'RED'}"); return ok


# ---- 3. the real agent program and the allow list ---------------------------------------------------------------------------
def agent(image="wazuh/wazuh-agent:5.0.0", name="aixtest-block-agent"):
    """The entries from above in the real agent, and what happens to a running agent when an entry is wrong: with the restart command of our guide, and with stop and start, which is what systemctl does."""
    every = GOOD + [x for x, _ in WRONG]; C = "/var/ossec/bin/wazuh-control"
    script = f"""cp -a /var/ossec/data_tmp/exclusion/var/ossec/etc/internal_options.conf /var/ossec/etc/ 2>/dev/null; O=/var/ossec/etc/ossec.conf; sed -i s/CHANGE_MANAGER_ENDPOINT/127.0.0.1/ $O; cp -p $O $O.good
entry() {{ cp -p $O.good $O; printf '<ossec_config><active-response><disabled>no</disabled><allowlist>%s</allowlist></active-response></ossec_config>\\n' "$1" >> $O; }}
while IFS= read -r x; do entry "$x"; /var/ossec/bin/wazuh-execd -t >/dev/null 2>&1; echo "entry $?|$x"; done
running() {{ echo "$1 $2 $({C} status | grep -c 'is running')"; }}
cp -p $O.good $O; echo "001 aixtest any $(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n')" > /var/ossec/etc/client.keys; {C} start >/dev/null 2>&1; running started $?
entry mail.example.org; {eb.RESTART} >/tmp/o 2>&1; running guide $?; grep -m1 -o 'Invalid value.*' /tmp/o
{C} stop >/dev/null 2>&1; {C} start >/dev/null 2>&1; running stopstart $?
cp -p $O.good $O; {eb.RESTART} >/dev/null 2>&1; running back $?
entry 10.20.30.0/24; {eb.RESTART} >/dev/null 2>&1; running good $?"""
    try: r = subprocess.run(["docker", "run", "--rm", "-i", "--pull", "never", "--name", name, "--network", "none", "--memory", "512m", "--entrypoint", "bash", image, "-c", script], input="\n".join(every) + "\n", capture_output=True, text=True, timeout=200)
    except (OSError, subprocess.TimeoutExpired) as e: print("RESULT BROKEN RUN:", e); subprocess.run("docker rm -f " + name, shell=True, capture_output=True); return 2
    starts = {x: code == "0" for code, x in re.findall(r"^entry (\d+)\|(.*)$", r.stdout, re.M)}; state = dict(re.findall(r"^(started|guide|stopstart|back|good) (\d+ \d+)$", r.stdout, re.M)); accepted, bad = [], []
    if set(starts) != set(every) or len(state) != 5: print("RESULT BROKEN RUN: the agent container gave no complete answer:", r.stdout[-300:], r.stderr[-300:]); return 2
    for x in every:
        try: eb.network(x); accepted.append(x)
        except ValueError: pass
    bad += [f"the script accepts '{x}', but the agent does not start with it" for x in accepted if not starts[x]] + [f"the agent does not start with '{x}', but it is in GOOD or STRICTER" for x in every if not starts[x] and not any(x in v.split("|") for v in STOPS.values())]
    bad += [f"the agent takes '{x}', but it is in STOPS" for x in every if starts[x] and any(x in v.split("|") for v in STOPS.values())]
    want = {"started": "0 5", "guide": "1 5", "stopstart": "1 0", "back": "0 5", "good": "0 5"}; bad += [f"{k}: exit code and running programs are {state[k]}, expected {v}" for k, v in want.items() if state[k] != v]
    print(f"entries: {len(every)}. The agent starts with {sum(starts.values())}, the script accepts {len(accepted)} of them. Accepted by the script, refused by the agent: {sum(not starts[x] for x in accepted)}")
    print(f"wrong entry, then '{eb.RESTART}': exit {state['guide'][0]}, {state['guide'][2]} of 5 programs still run. Wrong entry, then stop and start: {state['stopstart'][2]} of 5 programs run. Old file back: {state['back'][2]} of 5")
    for x in bad: print("  WRONG", x)
    print("RESULT", "FAIL" if bad else "PASS"); return int(bool(bad))


# ---- 4. the real thing on the lab -----------------------------------------------------------------------------------------
N, WNET, IMG, HOLD, TEST = "aisoc-ar", "aisoc-wazuh5_default", "aisoc-agent-iptables:5.0.0", 90, "aisoc-test-block"; FLOOD = 60
class Lab(Wazuh):
    def call(self, method, path, *a, **k):
        """A server that is short of memory answers 429 and has done nothing. Then ask again. After a lost connection repeat only what reads."""
        for n in range(24):
            try: r = super().call(method, path, *a, **k)
            except OSError:
                if n > 5 or not (method == "GET" or path.endswith("_search")): raise
                r = (429, "no answer")
            if r[0] != 429: break
            time.sleep(5)
        return r
w = None  # run_live() connects
SERVERS, POSITIVE, QUIET = ("a", "b"), ("bad", "tool"), ("friend", "good", "lured", "old", "plain", "lib"); CLIENTS = POSITIVE + QUIET
ALL = [f"{N}-{x}" for x in [k + s for s in SERVERS for k in ("web-", "agent-")] + list(CLIENTS)]
def sh(*a, t=120, ok=True, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, **k)
    if ok and r.returncode: raise RuntimeError(f"{' '.join(a[:6])}: {r.stderr[-400:]}")
    return r.stdout.strip()
run = lambda n, *a: sh("docker", "run", "-d", "--name", f"{N}-{n}", "--restart", "no", "--memory", "512m", *a)
def clean():
    """The containers go in any case. If the monitor cannot be removed, say so loudly: it is live."""
    sh("docker", "rm", "-f", *ALL, ok=False)
    a, b = eb.existing(w, TEST)
    if (a or b) and eb.remove(w, [i for i, _ in a], [i for i, _ in b]): raise eb.Stop("not removed")
def alive():
    """The start time of all containers that the test needs, or None if one is not running."""
    r = [sh("docker", "inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", n, ok=False) for n in ALL + ["aisoc-wazuh-indexer", "aisoc-wazuh-manager"]]
    return r if all(x.startswith("true") for x in r) else None
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # lab certificate, loopback only
def api(p, auth, body=None): return urllib.request.urlopen(urllib.request.Request("https://127.0.0.1:15500" + p, method="POST", data=json.dumps(body).encode() if body else None, headers={"Authorization": auth, "Content-Type": "application/json"}), context=ctx, timeout=30).read().decode()
def token():
    pw = next(l.split("=", 1)[1] for l in sh("sudo", "-n", "cat", LAB + "/single-node/config/credentials/manager.env").splitlines() if l.startswith("WAZUH_MANAGER_API_PASSWORD="))
    t = json.loads(api("/agents/enrollment-tokens", "Bearer " + api("/security/user/authenticate?raw=true", "Basic " + base64.b64encode(f"wazuh:{pw}".encode()).decode()), {"address": "wazuh.manager", "embed_ca": True})); t = t.get("data") or t
    return t.get("token") or t["affected_items"][0]["token"]
GET = """import sys,json,ssl,urllib.request as u,urllib.error as e
url,head,n=sys.argv[1],json.loads(sys.argv[2]),int(sys.argv[3]); c=ssl._create_unverified_context()
def one():
    try: return u.urlopen(u.Request(url,headers=head),timeout=3,context=c).status
    except e.HTTPError as x: return x.code
    except Exception: return 'no connection'
r=[one() for _ in range(n)]; print(r[0] if len(set(r))==1 else r)"""
HEAD = {"tool": {"User-Agent": "ARTEX-Assessment/1.0"}, "good": {"Sec-Fetch-Mode": "navigate"}, "lured": {"Sec-Fetch-Mode": "no-cors"}, "old": {"Accept-Language": "de"}, "lib": {"User-Agent": "norma/0.4"}}  # old: a browser without Sec-Fetch-Mode; plain: over HTTP; lib: default name of an ordinary library
DECOY, NOTHING = "/internal-backup-7f3a/db.sql", "docker gave no answer"


def live(T):
    addr = lambda n: sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{N}-{n}")
    def get(who, server="a", path="/", n=1, head=None): return sh("docker", "exec", f"{N}-{who}", "python3", "-c", GET, f"{'http' if who == 'plain' else 'https'}://{web[server]}{path}", json.dumps(HEAD.get(who, {}) if head is None else head), str(n), ok=False) or NOTHING
    def ask(jobs):
        """{(client, server): answer}. Polls never carry the tool name, or they would start a new block. A busy computer can lose one answer, so a lost one is asked again. NOTHING: docker itself failed, which says nothing about the block."""
        jobs = list(jobs); look = lambda j: get(*j, head={} if j[0] == "tool" else None); r = dict(zip(jobs, pool.map(look, jobs))); lost = [j for j in jobs if r[j] in ("no connection", NOTHING)]
        return {**r, **dict(zip(lost, pool.map(look, lost)))}
    if not sh("docker", "images", "-q", IMG): sh("docker", "build", "-t", IMG, "-", input="FROM wazuh/wazuh-agent:5.0.0\nRUN dnf install -y iptables-nft >/dev/null && iptables --version\n", t=280); print("agent image with iptables built")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab", "-keyout", T + "/k.pem", "-out", T + "/c.pem"); os.chmod(T + "/k.pem", 0o644)  # throwaway lab certificate
    open(T + "/nginx.conf", "w").write('events{} http{ include /p/nginx-ai-agents.conf; server{ listen 80; listen 443 ssl; ssl_certificate /t/c.pem; ssl_certificate_key /t/k.pem; access_log /logs/nginx.json ai_json; location / { return 200 "ok"; } location ^~ /internal-backup-7f3a { return 403; } } }')
    web, ip, name, pool = {}, {}, {s: f"block-{s}-{int(time.time())}" for s in SERVERS}, cf.ThreadPoolExecutor(5)
    for c in CLIENTS: run(c, "--network", WNET, "python:3.13-alpine", "sleep", "1800"); ip[c] = addr(c)
    for s in SERVERS:
        logs = f"{T}/logs-{s}"; os.makedirs(logs); open(logs + "/nginx.json", "a").close()
        run("web-" + s, "--network", WNET, "-v", f"{T}/c.pem:/t/c.pem:ro", "-v", f"{T}/k.pem:/t/k.pem:ro", "-v", f"{T}/nginx.conf:/etc/nginx/nginx.conf:ro", "-v", f"{R}protect:/p:ro", "-v", f"{logs}:/logs", "nginx:alpine"); web[s] = addr("web-" + s)
        os.close(os.open(T + "/env", os.O_CREAT | os.O_WRONLY, 0o600)); open(T + "/env", "w").write(f"WAZUH_ENROLLMENT_TOKEN={token()}\nWAZUH_AGENT_NAME={name[s]}\n")
        run("agent-" + s, "--network", f"container:{N}-web-{s}", "--cap-add", "NET_ADMIN", "--env-file", T + "/env", "-v", f"{logs}:/logs:ro", IMG); os.remove(T + "/env")  # shares the network of the web server, like an agent installed on it
    # Both servers get the same settings, so only the approval makes the difference.
    cfg = f"<ossec_config><localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/logs/nginx.json</location></localfile><active-response><disabled>no</disabled><allowlist>{ip['friend']}</allowlist></active-response></ossec_config>"
    for s in SERVERS:
        for _ in range(90):
            if "wazuh-logcollector is running" in sh("docker", "exec", f"{N}-agent-{s}", "/var/ossec/bin/wazuh-control", "status", ok=False): break
            time.sleep(1)
        else: raise RuntimeError(f"the agent of server {s} did not start: " + subprocess.run(["docker", "logs", "--tail", "4", f"{N}-agent-{s}"], capture_output=True, text=True).stdout[-500:])
        sh("docker", "exec", f"{N}-agent-{s}", "sh", "-c", f"echo '{cfg}' >> /var/ossec/etc/ossec.conf; /var/ossec/bin/wazuh-control restart")
    began, t = alive(), time.time(); ids = {}; day = time.gmtime().tm_yday
    while time.time() - t < 300:  # the agents need a minute or two to report their packages and settings
        ids = {n: i for i, k in eb.known_agents(w).items() for n in k["names"] if n in name.values()}
        if len(ids) == 2 and not any(eb.agent_problems(w, {i: n for n, i in ids.items()})): break
        time.sleep(5)
    if len(ids) < 2: raise RuntimeError(f"the server does not list both agents: {ids}")
    if gone := eb.live_problems(w): raise RuntimeError(f"the rules are not live on the test server, or somebody is changing them now: {gone}")
    a, b = ids[name["a"]], ids[name["b"]]; faults = [x for part in eb.agent_problems(w, {i: n for n, i in ids.items()}) for x in part]
    print(f"agents A={a} (approved) and B={b} (not approved) are ready after {time.time() - t:.0f} s, checks of the script:", faults or "no problem")
    _, mon = eb.create(w, TEST, HOLD, {a: name["a"]}); print(f"response and monitor are ON, type {eb.KIND}, only for {a}:{name['a']}"); time.sleep(80)  # a monitor of this type ignores everything that came before its first run
    def docs(path, agent): return w.call("POST", path + "/_search", {"size": 1000, "_source": ["source.ip", "wazuh.rule.title", "event.doc_id"], "query": {"term": {"wazuh.agent.id": agent}}})[1]["hits"]["hits"]
    watch = [(c, "a") for c in CLIENTS] + [(c, "b") for c in POSITIVE]
    before = ask(watch); print("before, all must be 200:", sorted(set(before.values())))
    # The detector works once a minute. Its first alert for "lib" shows that it has just run. What we send now comes into its next run, all together.
    t = time.time()
    while time.time() - t < 200 and not any(h["_source"].get("source", {}).get("ip") == ip["lib"] for h in docs("/wazuh-findings-v5-security", a)): time.sleep(2)
    t0 = time.time(); flood = pool.submit(get, "friend", "a", DECOY, FLOOD); time.sleep(1)  # the others ask while the 60 requests are on their way
    jobs = [(c, s, DECOY) for c, s in [("bad", "a"), ("bad", "b"), ("lured", "a"), ("old", "a"), ("plain", "a")]] + [("tool", "a", "/"), ("tool", "b", "/"), ("lib", "a", "/")]
    asked = {f"{j[0]}->{j[1]}": r for j, r in zip(jobs, pool.map(lambda j: get(*j), jobs))}; asked["friend x 60"] = flood.result(); print("requests:", asked)
    cut, back, lost = {}, {}, set()
    while time.time() - t0 < 480 and len(back) < len(POSITIVE):
        time.sleep(2); now = time.time() - t0; r = ask(watch)
        for c in POSITIVE:
            if r[c, "a"] == "no connection" and c not in cut: cut[c] = now; print(f"  A blocks {c} after {now:.0f} s")
            if r[c, "a"] == "200" and c in cut and c not in back: back[c] = now - cut[c]; print(f"  A lets {c} in again {back[c]:.0f} s later")
        lost |= {f"{c}->{s}: {x}" for (c, s), x in r.items() if x not in ("200", NOTHING) and (s == "b" or c in QUIET)}
        if not alive() or not cut and now > 300: break
    strong = {s: {h["_id"]: h["_source"]["source"]["ip"] for h in docs("/wazuh-findings-v5-security", i) if h["_source"]["wazuh"]["rule"]["title"] in eb.STRONG and h["_source"]["source"]["ip"] in (ip["bad"], ip["tool"], ip["friend"])} for s, i in (("a", a), ("b", b))}
    answered = {s: [h["_source"]["event"]["doc_id"] for h in docs("/wazuh-active-responses", i)] for s, i in (("a", a), ("b", b))}
    runs = {}  # one run of the monitor -> the addresses in its alerts
    for x in w.call("GET", f"{eb.MO}/alerts?size=1000&monitorId={mon}")[1]["alerts"]: runs.setdefault(x["execution_id"], []).extend(strong["a"].get(d.split("|")[0]) for d in x["related_doc_ids"])
    busy = max(runs.values(), key=len, default=[]); log = {s: sh("docker", "exec", f"{N}-agent-{s}", "sh", "-c", "cat /var/ossec/logs/active-responses.log; grep -i allowlist /var/ossec/logs/ossec.log", ok=False) for s in SERVERS}
    count = {"alerts in the busiest run of the monitor": len(busy), "of them from friend": busy.count(ip["friend"]), "responses for friend": sum(strong["a"].get(i) == ip["friend"] for i in set(answered["a"])), "refused by the agent, allow list": log["a"].count(f"'{ip['friend']}' is the manager or in the allowlist"),
             "alerts of bad and tool on B": sum(x != ip["friend"] for x in strong["b"].values()), "responses on B": len(answered["b"])}
    print("counted:", json.dumps(count))
    checks = {"the script finds no problem on the agents": not faults, "every client could connect at first": set(before.values()) == {"200"}, "all 60 decoy requests were answered": asked["friend x 60"] == "403",
              "each of the 60 alerts got its response, and the agent refused it": count["responses for friend"] == count["refused by the agent, allow list"] == FLOOD,
              **{f"{c}: blocked by the firewall and let in again": c in cut and c in back and f"Method=iptables Action=success Details=IP {ip[c]} successfully blocked" in log["a"] for c in POSITIVE},
              "the others stayed connected, also to B": not lost, "server B raised the same alerts but did not block": count["alerts of bad and tool on B"] >= 2 and not count["responses on B"] and "Method=" not in log["b"]}
    if time.gmtime().tm_yday != day: print("RESULT BROKEN RUN: midnight UTC came during the test. The agent starts a new log file then, so its refusals before midnight are not counted. Run the test again."); return 2
    if alive() != began or None in (began,): print("RESULT BROKEN RUN: a container was stopped or restarted from outside. Run the test again."); return 2
    if busy.count(ip["friend"]) <= 50 or not {ip["bad"], ip["tool"]} <= set(busy): print("RESULT BROKEN RUN: the requests did not come into one run of the monitor, so this run proves nothing about many alerts. Run the test again."); return 2
    for k, v in checks.items(): print("  good " if v else "  WRONG", k)
    if lost: print("  lost:", sorted(lost))
    print("RESULT", "PASS" if all(checks.values()) else "FAIL"); return 0 if all(checks.values()) else 1


def run_live(make, live, tidy, tries=40, pause=15):
    """The exit code, see the top of this file. Only a complete run is 0 or 1, and a run that leaves a live monitor behind is always 2."""
    global w
    try: w = make(); why = eb.no_place(w) + eb.live_problems(w)
    except (Exception, KeyboardInterrupt) as e: why = [f"the test server does not answer: {type(e).__name__}: {e}"]
    if why: print("RESULT BROKEN RUN:", "\n  ".join(why)); return 2
    T = tempfile.mkdtemp(prefix="ar-", dir=os.environ.get("AISOC_TMP")); code = 2
    try: tidy(); code = live(T)
    except (Exception, KeyboardInterrupt) as e: print(f"RESULT BROKEN RUN: {type(e).__name__}: {e}")
    if "--keep" in sys.argv: return code
    shutil.rmtree(T, ignore_errors=True)
    for _ in range(tries):  # the test server may be down for some minutes. Do not leave a live monitor behind
        try: tidy(); return code
        except Exception as e: why = e; time.sleep(pause)
    print(f"REMOVE BY HAND: the response and the monitor '{TEST}' may still be on the test server: {why}"); return 2


def clean_up(make):
    """For a test that was killed. Takes only objects with our own names."""
    global w
    print(f"Removes from {URL} the response and the monitor with the name {TEST}, and the containers {N}-... of this computer. Nothing else.")
    try: w = make(); a, b = eb.existing(w, TEST); print(f"found: {len(a)} response, {len(b)} monitor"); clean(); print("CLEAN. The agents of the test stay in the list of the manager as disconnected: block-a-NUMBER and block-b-NUMBER. Remove them there."); return 0
    except (Exception, KeyboardInterrupt) as e: print(f"NOT CLEAN: {type(e).__name__}: {e}. Run it again."); return 2


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # "kill" and "timeout" then end the test like Ctrl+C, with its clean-up
    if "--clean" in sys.argv: sys.exit(clean_up(Lab))
    if "--agent" in sys.argv: sys.exit(agent())
    if not quick(): sys.exit("RESULT FAIL")
    if "--mistakes" in sys.argv: ok = mistakes(); print("RESULT", "PASS" if ok else "FAIL"); sys.exit(not ok)
    if "--quick" in sys.argv or not ask_live(f"two agents (block-a-NUMBER, block-b-NUMBER), one response and one monitor (both {TEST}), and {len(ALL)} containers ({N}-...) here", "RESULT PASS (only the checks of the script)."): sys.exit()
    if "--old-type" in sys.argv: eb.KIND = "doc_level_monitor"
    sys.exit(run_live(Lab, live, clean))
