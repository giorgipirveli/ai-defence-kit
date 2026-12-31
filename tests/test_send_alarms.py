#!/usr/bin/env python3
"""Tests of tools/send_alarms.py: the texts, the number of messages in an attack, and the changes in the monitors. Needs no Wazuh and sends nothing: about two seconds.

  test_send_alarms.py              all checks
  test_send_alarms.py --cases FILE  also write every text with its data into FILE, to compare it with the real template engine of OpenSearch

The stand-in server follows the source code of the alerting plugin 5.0.0 (BucketLevelMonitorRunner, MonitorRunner). render() follows the template engine of OpenSearch 3.6.0 for the parts that we use:
an index that is not there is an error, and "size" is true also for 0. Every text also goes through receivers that check it as strictly as the documents of Slack, Microsoft Teams and PagerDuty (tests/webhook_receivers.py).
With a real Wazuh indexer, real webhooks and a real mail server: tests/test_send_alarms_live.py. That a message reaches YOUR team must be tested with your own Wazuh: docs/send-alarms.md, part 5."""
import contextlib, copy, io, json, os, re, shlex, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path[:0] = [H + "/tools", H + "/tests"]; import install_wazuh5 as iw, send_alarms as sa, webhook_receivers as wr
MON, EXTRA = (json.load(open(f"{H}/rules/wazuh5/{f}.json", encoding="utf-8")) for f in ("monitors", "monitors-optional")); FULL = MON + EXTRA; bad = total = 0; CASES = []; os.environ["PAGERDUTY_KEY"] = wr.KEY  # an invented key
def ok(name, good, note=""): global bad, total; total += 1; bad += not good; print("ok  " if good else "FAIL", name, "" if good else str(note)[-500:])


# ---- the template engine ------------------------------------------------------------------------------------------------
class NoText(Exception): "The engine or the plugin stops here: no message"
def look(path, scopes):
    def step(o, k):
        if isinstance(o, list): return len(o) if k == "size" else o[int(k)]  # IndexError, as in the real engine
        return o.get(k) if isinstance(o, dict) else None
    first, *rest = path.split("."); o = next((s[first] for s in reversed(scopes) if isinstance(s, dict) and first in s), None)
    for k in rest: o = step(o, k)
    return o
def render(text, ctx):
    text = re.sub(r"(?m)^[ \t]*(\{\{[#/][^}]*\}\})[ \t]*\n", r"\1", text)  # a line that holds only such a mark goes away
    def part(t, scopes):
        out, i = "", 0
        while m := re.compile(r"\{\{([#/]?)([^}]*)\}\}").search(t, i):
            out += t[i:m.start()]; v = look(m[2], scopes)
            if m[1]:
                end = t.index("{{/" + m[2] + "}}", m.end()); inner = t[m.end():end]; i = end + len(m[2]) + 5
                for x in v if isinstance(v, list) else [] if v in (None, "") or v is False else [v]: out += part(inner, scopes + [x])
            else: out += "" if v is None else json.dumps(str(v), ensure_ascii=False)[1:-1]; i = m.end()
        return out + t[i:]
    try: return part(text, [{"ctx": ctx}])
    except (IndexError, ValueError) as e: raise NoText(e) from None


# ---- the stand-in server ------------------------------------------------------------------------------------------------
ADDRESS = "https://hooks.chat.example/services/SECRET-KEY"
class Fake:
    url = "https://stand-in"
    def __init__(self, names=None, most=20):
        kinds = {"Mail": "email", "Chat": "slack", "Pager": "webhook", "Teams room": "webhook", "Old teams": "microsoft_teams", "Muted": "slack", "Twice": "email", "Twice ": "email"}
        self.ch = {f"c{i}": {"config_id": f"c{i}", "name": n.strip(), "description": "", "config_type": k, "is_enabled": n != "Muted"} for i, (n, k) in enumerate(kinds.items())}
        self.mon, self.seq, self.log, self.most, self.open, self.sent, self.fault, self.broken, self.stored, self.race = {}, {}, [], most, {}, [], {}, set(), 0, None
        for m in FULL if names is None else [m for m in FULL if m["name"] in names]: self.new(m)
        self.new({**copy.deepcopy(MON[0]), "triggers": [{"bucket_level_trigger": {"name": "of another team", "actions": [{"name": "theirs"}]}}]})  # the same name, but not ours
    def new(self, m):
        i = f"m{len(self.mon)}"; self.mon[i], self.seq[i] = copy.deepcopy(m), 1
        for k, t in enumerate(self.mon[i]["triggers"]): next(iter(t.values())).setdefault("id", f"{i}t{k}")
        return i
    def by(self, name): return next(m for m in self.mon.values() if m["name"] == name and iw.looks_ours(m))

    def call(self, method, path, body=None, timeout=60):
        p = path.split("?")[0]; body = copy.deepcopy(body); hits = lambda d: (200, {"hits": {"total": {"value": len(d)}, "hits": d}}); write = method in ("PUT", "DELETE") or method == "POST" and not p.endswith(("_search", "_execute")); self.log.append(f"{method} {path}")
        assert "/configs" not in p, "this address shows the secrets of the channels"
        if write and (how := self.fault.pop(sum(x.split()[0] in ("PUT", "DELETE") for x in self.log), None)): return how
        if p == "/_plugins/_notifications/channels": return 200, {"channel_list": list(self.ch.values())}
        if p == "/_cluster/settings": return 200, {"persistent": {}, "transient": {}, "defaults": {iw.LIMIT: str(self.most)}}
        if p == iw.MONITORS + "/_search": return hits([{"_id": i, "_source": {"monitor": copy.deepcopy(m)}} for i, m in self.mon.items()])
        if p == iw.MONITORS + "/_execute":
            if "dryrun=true" in path: return 200, {"error": None, "trigger_results": {}}
            t = next(iter(body["triggers"][0].values())); out = {}
            for k, a in enumerate(t["actions"]):
                err = f'Failed: {{"delivery_status":{{"status_code":"500","status_text":"POST {ADDRESS} refused"}},"email_recipient_status":[{{"recipient":"person@mail.example"}}]}}' if a["destination_id"] in self.broken else None
                out[str(k)] = {"name": a["name"], "output": {}, "error": err}
                if not err: self.sent.append((a["destination_id"], a["subject_template"]["source"], render(a["message_template"]["source"], {"periodEnd": "2026-01-02T03:04:05.123Z"})))
            return 200, {"error": None, "trigger_results": {"x": {"action_results": out}}}
        i = p.rsplit("/", 1)[1]
        if method == "POST": assert p == iw.MONITORS; self.stored += 1; return (201, {"_id": self.new(body)}) if len(self.mon) < self.most else (400, {"message": "more than the allowed monitors"})
        if i == "alerts": return 200, {"alerts": []}
        if i not in self.mon: return 404, {}
        if method == "GET": return 200, copy.deepcopy({"_id": i, "_seq_no": self.seq[i], "_primary_term": 1, "monitor": self.mon[i]})
        if method == "PUT":
            if self.race == i: self.seq[i] += 1; next(iter(self.mon[i]["triggers"][0].values()))["actions"].append({"name": "written in the same moment"}); self.race = None
            if (n := re.search(r"if_seq_no=(\d+)", path)) and int(n[1]) != self.seq[i]: return 409, {"error": "version conflict"}
            self.mon[i] = body; self.seq[i] += 1; return 200, {"_id": i}
        if method == "DELETE": del self.mon[i]; return 200, {}
        raise AssertionError(f"{method} {path}")

    def minute(self, groups):
        """One run of every monitor. groups: name -> groups that fulfil the condition now. As in the plugin: per alert up to 50 open alarms, otherwise one message for each run, also if nothing is new."""
        for i, m in self.mon.items():
            if not iw.looks_ours(m): continue
            now, was = list(groups.get(m["name"], [])), self.open.get(i, []); new, still, over = [g for g in now if g not in was], [g for g in now if g in was], [g for g in was if g not in now]; self.open[i] = now
            for a in next(iter(m["triggers"][0].values()))["actions"]:
                scope = (a.get("action_execution_policy") or {}).get("action_execution_scope") or {"per_alert": {"actionable_alerts": ["DEDUPED", "NEW"]}}
                if "per_alert" in scope and len(now) + len(over) <= 50: runs = [{k: [g] if k == kind else [] for k in ("NEW", "DEDUPED", "COMPLETED")} for kind in scope["per_alert"]["actionable_alerts"] for g in {"NEW": new, "DEDUPED": still, "COMPLETED": over}[kind]]
                else: runs = [{"NEW": new, "DEDUPED": still, "COMPLETED": over}] if now or over else []
                for r in runs:
                    try: text = render(a["message_template"]["source"], context(m["name"], r["NEW"], r["DEDUPED"], r["COMPLETED"]))
                    except NoText: continue
                    if text: self.sent.append((a["destination_id"], m["name"], text))
def context(name, new, still=(), over=()):
    alert = lambda g: {"id": "a1", "severity": "2", "state": "ACTIVE", "bucket_keys": g, "start_time": 1}
    return {"monitor": {"name": name}, "trigger": {"name": name}, "newAlerts": [alert(g) for g in new], "dedupedAlerts": [alert(g) for g in still], "completedAlerts": [alert(g) for g in over], "periodStart": "2026-01-02T03:03:05.123Z", "periodEnd": "2026-01-02T03:04:05.123Z", "error": None}


def tool(f, *options):
    """What was printed, and the exit code."""
    out = io.StringIO(); sa.connect = lambda: f
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try: code = sa.main(list(options))
        except SystemExit as e: code = e.code
    return out.getvalue(), code or 0
acts = lambda f, name: next(iter(f.by(name)["triggers"][0].values()))["actions"]
writes = lambda f: [x for x in f.log if x.split()[0] in ("PUT", "DELETE") or x == "POST " + iw.MONITORS]
HIGH, LOGIN, FIREWALL = sa.URGENT[0], sa.URGENT[1], "Web firewall refused 5+ requests from one address in 10 minutes"

# ---- the texts belong to our monitors
ok("every monitor of the kit has its texts, and no other one", set(sa.ALARMS) == {m["name"] for m in FULL}, set(sa.ALARMS) ^ {m["name"] for m in FULL})
ok("the most serious monitor is urgent", {m["name"] for m in FULL if sa.trigger(m)["severity"] == "1"} <= set(sa.URGENT))
play = open(H + "/protect/playbook.md", encoding="utf-8").read(); ok("each monitor has a row in the playbook", all(f"|{n}" in play for n in sa.ALARMS), [n for n in sa.ALARMS if f"|{n}" not in play])
keys = {m["name"]: [(k, "script" in v["terms"] and v["terms"]["script"]) for s in m["inputs"][0]["search"]["query"]["aggregations"]["by"]["composite"]["sources"] for k, v in s.items()] for m in FULL}
SAFE = {"wazuh.rule.title", "wazuh.agent.id", "source.ip"}  # written by our rules, by the manager, and an address by its type
shown = [n for n, (what, _) in sa.ALARMS.items() if what in (sa.RULE, sa.ADDRESS)]
ok("the group goes into a message only if no field of it holds free text of a visitor or an account", all((n in shown) == ({k for k, _ in keys[n]} <= SAFE) for n in keys), {n: keys[n] for n in keys if (n in shown) != ({k for k, _ in keys[n]} <= SAFE)})
ok("the name of the rule comes from our own list, never from the event", all("params.high.contains(t) ? t :" in s["source"] for n in shown for k, s in keys[n] if k == "wazuh.rule.title"))
ok("the group of the most serious alarm names the server, not only its number", any(k == "wazuh.agent.id" and "wazuh.agent.name" in s["source"] for k, s in keys[HIGH]) and [k for k, _ in keys[HIGH]] == ["wazuh.rule.title", "wazuh.agent.id", "source.ip"])

# ---- the texts, for each format and each monitor
def text(fmt, name, new, still=()):
    s, t = sa.alarm_text(fmt, name); c = context(name, new, still); CASES.append({"template": t, "ctx": c}); CASES.append({"template": s, "ctx": c})
    try: return render(s, c), render(t, c)
    except NoText: return render(s, c), ""
HOSTS = {"slack": "hooks.slack.com", "teams": "prod-00.westeurope.logic.azure.com", "pagerduty": "header.pagerduty.example", "pagerduty-key": "events.pagerduty.com", "json": "tickets.example.org"}
PATHS = {"slack": "/services/T0AAAA/B0AAAA/x1", "teams": "/workflows/" + "ab" * 16 + "/triggers/manual/paths/invoke?api-version=2016-06-01&sp=x&sv=1.0&sig=x", "pagerduty": "/v2/enqueue", "pagerduty-key": "/v2/enqueue", "json": "/api/alarms"}
def strict(fmt, title, body, **head):
    """What a receiver answers that keeps to the documents. The channel type Slack of Wazuh puts subject and message into the field text"""
    if fmt == "mail": return 200, "", "", ""
    if fmt == "chat": fmt, body = "slack", json.dumps({"text": f"{title}\n\n{body}"})
    return wr.judge(HOSTS[fmt], PATHS[fmt], {"content-type": "application/json", "x-routing-key": wr.KEY if fmt == "pagerduty" else "", "x-api-key": wr.KEY, **head}, body.encode())
ONE, MANY = "Decoy key used,003:web1,198.51.100.7", [f"Request for a decoy path nobody should know,003:web1,2001:db8::{i:x}" for i in range(1000)]; faults, long = [], {}
for fmt in sa.FORMATS:
    for n in sa.ALARMS:
        if text(fmt, n, [], [ONE])[1] or text(fmt, n, [])[1]: faults.append((fmt, n, "a text without a new alarm"))
        for new in ([ONE], [ONE, ONE + "1"], MANY):
            title, body = text(fmt, n, new); o = json.loads(body) if fmt not in ("mail", "chat") else None; long[fmt] = max(long.get(fmt, 0), len(body.encode()))
            if n not in title or f"New alarms: {len(new)}." not in body or "2026-01-02T03:04:05" not in body or "protect/playbook.md, part 2" not in body: faults.append((fmt, n, "name, number, time or playbook is missing"))
            if (new[0] in body) != (n in shown): faults.append((fmt, n, "the group"))
            if "{{" in title + body: faults.append((fmt, n, "a mark is left"))
            if fmt == "mail" and n in shown and body.count("\n- ") != len(new): faults.append((fmt, n, "the mail does not list all"))
            if fmt.startswith("pagerduty") and not (o["event_action"] == "trigger" and o["dedup_key"] == sa.OURS + n and len(o["dedup_key"]) <= 255 and len(o["payload"]["summary"]) <= 1024 and o["payload"]["severity"] == ("critical" if n in sa.URGENT else "warning") and o["payload"]["source"]): faults.append((fmt, n, o))
            if (answer := strict(fmt, title, body))[0] >= 300: faults.append((fmt, n, answer))
            if fmt == "teams" and not (o["type"] == "message" and o["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive" and all(b["wrap"] for b in o["attachments"][0]["content"]["body"])): faults.append((fmt, n, o))
ok(f"{len(sa.ALARMS)} monitors in {len(sa.FORMATS)} formats: one text for 1, 2 or 1,000 new alarms, no text without a new one, each JSON is valid, and the strict receivers take all of them", not faults, faults[:3])
ok(f"1,000 alarms in one minute do not make a chat, Teams or on-call message longer: at most {max(v for k, v in long.items() if k != 'mail'):,} bytes. Teams takes 28,000", max(v for k, v in long.items() if k != "mail") < 4000, long)
EVIL = 'x"}<!channel> <https://evil.example|click> [a](https://evil.example) @here\\,003,evil.example'; leaks = [(f, n) for f in sa.FORMATS for n in sa.ALARMS if n not in shown for x in text(f, n, [EVIL]) if "evil" in x or "<!" in x]
ok("a hostile name of an account, container or website is in no message", not leaks, leaks)
# an alarm on the server that is grouped in another way than this version of the tool expects: the name of the website is in the group
f_ = Fake(); old = next(m for m in f_.mon.values() if m["name"].startswith("Scripting client")); src = old["inputs"][0]["search"]["query"]["aggregations"]["by"]["composite"]["sources"]; src.append({"url.domain": {"terms": {"field": "url.domain"}}})
got = {m["name"]: json.dumps(want) for m, want in sa.plan([m for m in f_.mon.values() if m["name"] in sa.ALARMS], [], [("slack", "c1", "chat")])}; ok("an older alarm with the name of the website in its group: the name is not in the message", "bucket_keys" not in got[old["name"]] and sum("bucket_keys" in x for x in got.values()) >= 5, got[old["name"]])
odd = [(f, n) for f in ("slack", "teams", "pagerduty", "pagerduty-key", "json") for n in shown if not json.loads(text(f, n, ['a "b" \\ c,003:w,1.2.3.4'])[1])]; ok("a quote or backslash in a group does not break the JSON", not odd, odd)
ok("no text of ours holds a mark that Slack or Markdown reads", not [(f, n, c) for f in ("chat", "slack", "teams") for n in sa.ALARMS for c in ("<", ">", "&", "*", "_", "[", "~") if c in (text(f, n, [ONE])[1] if f == "chat" else json.loads(text(f, n, [ONE])[1])["text"] if f == "slack" else " ".join(b["text"] for b in json.loads(text(f, n, [ONE])[1])["attachments"][0]["content"]["body"]))])
HIGH0 = sa.URGENT[0]; tests = [(f, d, *sa.test_text(f, d)) for f in sa.FORMATS for d in (True, False)]; CASES += [{"template": t, "ctx": context("x", [])} for _, _, _, t in tests]
ok("the test alarm says that it is a test, and never calls itself critical", all("TEST" in s and "Nothing happened" in t and "critical" not in t and (f in ("mail", "chat") or json.loads(t)) for f, _, s, t in tests))

wrong = [f for f, d, s, t in tests if strict(f, render(s, context("x", [])), render(t, context("x", [])))[0] >= 300]; ok("the strict receivers take every test alarm", not wrong, wrong)
no = [x for x, got in {"no key": strict("pagerduty-key", "", text("pagerduty", HIGH0, [ONE])[1]), "plain text for Teams": strict("teams", "", '{"text": "x"}'), "header text/plain": strict("slack", "", '{"text": "x"}', **{"content-type": "text/plain; charset=UTF-8"}), "a call to everybody": strict("slack", "", '{"text": "<!channel> x"}'), "a card of 30 KB": strict("teams", "", text("teams", HIGH0, [ONE])[1].replace("New alarms", "x" * 30000)), "a summary of 1,025 letters": strict("pagerduty-key", "", text("pagerduty-key", HIGH0, ["x" * 1025])[1]), "a wrong severity": strict("json", "", text("json", HIGH0, [ONE])[1].replace("critical", "high")), "no text": strict("slack", "", "{}")}.items() if got[0] < 400]; ok("and they refuse what the documents forbid, so the checks above mean something", not no, no)

# ---- the guide says what the tool says
guide, source = open(H + "/docs/send-alarms.md").read(), open(H + "/tools/send_alarms.py").read()
ok("the guide has every part that the tool names", (parts := set(re.findall(r"send-alarms\.md, part (\d)", source))) and all(f"\n## Part {n}: " in guide for n in parts), parts)
ok("the guide names the marks and the urgent alarms of the tool", sa.OPEN in guide and sa.CLOSE in guide and all(f"**{n}**" in guide for n in sa.URGENT))
commands = re.findall(r"python3 tools/send_alarms\.py((?: --[a-z-]+(?: (?:\"[^\"]+\"|[a-z0-9:]+))?)*)", guide); told = []
for c in commands:
    f = Fake(); f.ch.update({n: {"config_id": n, "name": n, "description": "", "config_type": k, "is_enabled": True} for n, k in (("Security mail", "email"), ("PagerDuty Channel", "webhook"), ("Security chat", "webhook"))})
    text_, code = tool(f, *shlex.split(c)); told += [(c, text_[-300:])] if code or "STOPPED" in text_ else []
ok(f"all {len(commands)} commands of the guide work", len(commands) >= 6 and not told, told)

# ---- the number of messages
def attack(minutes, groups, *options, action=None):
    f = Fake(); f.sent = []
    if action: [sa.trigger(m).update(actions=[action]) for m in f.mon.values() if iw.looks_ours(m)]
    else: tool(f, *options, "--yes")
    for t in range(minutes): f.minute(groups(t))
    return len(f.sent)
default = {"name": "from the dashboard", "destination_id": "c0", "message_template": {"source": "Monitor {{ctx.monitor.name}} just entered alert status.\n{{#ctx.newAlerts}}* {{bucket_keys}}\n{{/ctx.newAlerts}}"}}
hour = lambda t: {HIGH: [ONE], FIREWALL: ["198.51.100.7"]}; a, b = attack(60, hour, "--all", "Mail"), attack(60, hour, action=default); ok(f"two alarms that stay open for an hour: {a} messages. With the default of the dashboard: {b}", (a, b) == (2, 120), (a, b))
swarm = lambda t: {HIGH: [f"Request for a decoy path nobody should know,003:web1,198.51.100.{i}" for i in range(200)] if t < 10 else []}; new_only = {**default, "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": ["NEW"]}}}}
a, b = attack(12, swarm, "--urgent", "Mail"), attack(12, swarm, action=default); ok(f"200 addresses in one minute, open for 10 minutes: {a} message. With the default of the dashboard: {b}", a == 1 and b > 9, (a, b))
fresh = lambda t: {HIGH: [f"Request for a decoy path nobody should know,003:web1,2001:db8:{t:x}::{i:x}" for i in range(20)]}; a, b = attack(60, fresh, "--urgent", "Mail"), attack(60, fresh, action=new_only); ok(f"20 new addresses every minute for an hour: {a} messages, never more than one a minute. With 'Per alert, New': {b:,}", (a, b) == (60, 1200), (a, b))
f = Fake(); tool(f, "--urgent", "Mail", "--yes"); [f.minute(g) for g in ({HIGH: [ONE]}, {}, {HIGH: [ONE]})]; ok("the same alarm again after it ended: a new message", len(f.sent) == 2)
f = Fake(); tool(f, "--urgent", "Mail", "--yes"); [f.minute(g) for g in ({HIGH: [ONE]}, {HIGH: [ONE, ONE + "1"]})]; ok("a second alarm while the first is open: a new message, only with the new one", len(f.sent) == 2 and ONE + "1" in f.sent[1][2] and "New alarms: 1." in f.sent[1][2])

# ---- the changes on the server
f = Fake(); out, code = tool(f); ok("without options: it lists channels and alarms and writes nothing", not writes(f) and code == 0 and "MUTED" in out and out.count("nobody. This alarm is only in Wazuh") == len(FULL) and "Nothing was changed." in out, out)
f = Fake(); mine = {"id": "u1", "name": "my own e-mail", "destination_id": "c0", "message_template": {"source": "x"}, "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": ["NEW"]}}}}; sa.trigger(f.by(HIGH))["actions"].append(copy.deepcopy(mine)); start = copy.deepcopy(f.mon)
GO = ("--urgent", "pagerduty:Pager", "--all", "Mail", "--all", "teams:Teams room"); out, code = tool(f, *GO); ok("a plan without --yes changes nothing", not writes(f) and f.mon == start and "+ AI defence kit: pagerduty to Pager" in out and "1 action(s) of your own stay" in out and "Nothing was changed" in out, out)
out, code = tool(f, *GO, "--yes"); put = copy.deepcopy(f.mon); ok("--yes: the urgent alarms go to 3 channels, the others to 2, the action of the owner is as before", code == 0 and [len(sa.ours(f.by(n))) for n in sa.ALARMS] == [3] * 2 + [2] * (len(FULL) - 2) and sa.own(f.by(HIGH)) == [mine], out)
def but(m): m = copy.deepcopy(m); sa.trigger(m)["actions"] = []; return m
ok("only the actions changed, not the search, the condition or the trigger. The monitor of another team is as before", all(but(f.mon[i]) == but(start[i]) for i in start) and not [i for i in start if not iw.looks_ours(start[i]) and f.mon[i] != start[i]])
ok("one message for each run: the only setting that stops a flood", all(x["action_execution_policy"] == {"action_execution_scope": {"per_execution": {}}} and x["message_template"]["source"].startswith(sa.OPEN) and x["message_template"]["source"].endswith(sa.CLOSE) for m in f.mon.values() for x in sa.ours(m)))
f.log = []; out, code = tool(f, *GO, "--yes"); ok("the same command again changes nothing", not writes(f) and "Everything is as you asked for it" in out and code == 0, out)
out, code = tool(f); ok("the state names the channels", code == 0 and "Pager (pagerduty), Mail (mail), Teams room (teams), 1 action(s) of your own" in out, out)
out, code = tool(f, "--all", "Chat", "--yes"); ok("another choice replaces the first one", code == 0 and all([x["destination_id"] for x in sa.ours(f.by(n))] == ["c1"] for n in sa.ALARMS) and sa.own(f.by(HIGH)) == [mine] and "NOTE: no channel gets only the urgent alarms" in out, out)
out, code = tool(f, "--remove"); keep = copy.deepcopy(f.mon); ok("--remove without --yes changes nothing", "Nothing was changed" in out and sa.ours(f.by(HIGH)), out)
out, code = tool(f, "--remove", "--yes"); ok("--remove --yes: every monitor is as it was at the start, with the action of the owner", code == 0 and f.mon == start, out)
f = Fake(); out, code = tool(f, *GO, "--yes"); before = copy.deepcopy(f.mon); new = [iw.merged_monitor(m, f.by(m["name"])) for m in FULL]; ok("the monitors that --update writes hold the same actions and trigger ids", all(sa.trigger(m)["actions"] == acts(f, m["name"]) and sa.trigger(m)["id"] == sa.trigger(f.by(m["name"]))["id"] for m in new))

f = Fake(); f.race = "m3"; out, code = tool(f, "--all", "Mail", "--yes"); ok("somebody else writes in the same moment: his change stays, the tool stops and says what is done", code == 1 and "somebody else changed" in out and "Already changed:" in out and {"name": "written in the same moment"} in sa.trigger(f.mon["m3"])["actions"], out)
out, code = tool(f, "--all", "Mail", "--yes"); ok("the second run finishes it", code == 0 and all(len(sa.ours(f.by(n))) == 1 for n in sa.ALARMS), out)
f = Fake(); f.fault = {4: (500, {"error": "stand-in error"})}; out, code = tool(f, "--all", "Mail", "--yes"); ok("an error of the server in the middle: it says how many are changed", code == 1 and "Already changed: 3 monitor(s)" in out, out); out, code = tool(f, "--remove", "--yes"); ok("and --remove takes them out", code == 0 and not any(sa.ours(m) for m in f.mon.values()), out)

def refused(what, options, part): f = Fake(); out, code = tool(f, *options, "--yes"); ok(what, code == 1 and part in out and not writes(f) and not f.sent, out)
refused("a channel that is not there", ("--all", "mail"), "no channel with the name 'mail'"); refused("two channels with one name", ("--all", "Twice"), "2 channels have the name"); refused("a muted channel", ("--all", "Muted"), "is muted")
refused("a webhook without a format", ("--all", "Pager"), "pagerduty:Pager"); refused("a format for a mail channel", ("--all", "json:Mail"), "Write its name without"); refused("a webhook of Slack without the format", ("--all", "Teams room"), "slack:Teams room"); refused("the old channel type for Teams", ("--all", "Old teams"), "Custom webhook"); refused("one channel for both", ("--urgent", "Mail", "--all", "Mail"), "there twice")
key = os.environ.pop("PAGERDUTY_KEY"); refused("the key of PagerDuty is not set", ("--urgent", "pagerduty-key:Pager"), "Set PAGERDUTY_KEY first"); os.environ["PAGERDUTY_KEY"] = "too-short"; refused("the key of PagerDuty has a wrong form", ("--urgent", "pagerduty-key:Pager"), "32 letters and digits"); os.environ["PAGERDUTY_KEY"] = key
f = Fake(); out, code = tool(f, "--test", "pagerduty-key:Pager"); more, _ = tool(f, "--texts", "pagerduty-key"); ok("a text that is only shown holds a placeholder and not the key", sa.NO_KEY in out and sa.NO_KEY in more and key not in out + more, out)
out, code = tool(f, "--urgent", "pagerduty-key:Pager", "--all", "slack:Teams room", "--yes"); ok("PagerDuty with the key in the message, and Slack as a webhook: written, and the key is not printed", code == 0 and key in str(acts(f, HIGH)) and key not in out and len(acts(f, HIGH)) == 2, out)
f.log = []; out, code = tool(f, "--urgent", "pagerduty-key:Pager", "--all", "slack:Teams room", "--yes"); ok("the same again changes nothing", code == 0 and not writes(f), out); os.environ["PAGERDUTY_KEY"] = "f" * 32; out, code = tool(f, "--urgent", "pagerduty-key:Pager", "--all", "slack:Teams room", "--yes"); ok("a new key: only the monitors with this key change, and the old key is gone", code == 0 and len(writes(f)) == len(sa.URGENT) and key not in str(f.mon), (out, writes(f))); os.environ["PAGERDUTY_KEY"] = key
f = Fake(names=()); out, code = tool(f, "--all", "Mail", "--yes"); ok("our monitors are not installed", code == 1 and "None of our monitors" in out and not writes(f), out)
f = Fake(); tool(f, "--all", "Chat", "--yes"); del f.ch["c1"]; out, code = tool(f); ok("a channel that somebody deleted is reported", code == 1 and "a channel that is gone" in out, out)
f = Fake(); tool(f, "--all", "Chat", "--yes"); f.ch["c1"]["is_enabled"] = False; out, code = tool(f); ok("a channel that somebody muted is reported", code == 1 and "'Chat' is muted" in out, out)
f = Fake(); tool(f, "--all", "Chat", "--yes"); f.by(HIGH)["enabled"] = False; out, code = tool(f); ok("a monitor that somebody switched off is reported", code == 1 and "is switched off" in out, out)
f = Fake(); sa.trigger(f.by(HIGH))["actions"].append(default); out, code = tool(f); ok("an action from the dashboard that sends every minute is reported", code == 1 and "EVERY MINUTE" in out, out)
f = Fake(); sa.trigger(f.by(HIGH))["actions"].append({**new_only}); out, code = tool(f); ok("an own action that sends only new alarms is good", code == 0 and "EVERY MINUTE" not in out, out)

# ---- the test alarm
f = Fake(); out, code = tool(f, "--test", "Mail"); ok("--test without --yes shows the text and sends nothing", "Nothing was sent" in out and not f.sent, out)
out, code = tool(f, "--test", "Mail", "--test", "teams:Teams room", "--yes"); ok("--test --yes sends one message to each channel and leaves nothing in Wazuh", code == 0 and [x[0] for x in f.sent] == ["c0", "c3"] and not writes(f), out)
f.broken = {"c1"}; out, code = tool(f, "--test", "Mail", "--test", "Chat", "--yes"); ok("a channel that does not take the message: exit code 1, and no secret address in the text", code == 1 and "FAILED  Chat" in out and "sent    Mail" in out and "500" in out and "SECRET" not in out and "hooks." not in out and "person@" not in out, out)
f = Fake(); out, code = tool(f, "--daily-test", "Mail", "--daily-time", "07:30", "--yes"); d = next((m for m in f.mon.values() if m["name"] == iw.DAILY), {}); ok("a daily test is one more monitor, at the time that was asked for, also in the form of the dashboard", code == 0 and d["schedule"] == {"cron": {"expression": "30 7 * * *", "timezone": "UTC"}} == {"cron": {"expression": d["ui_metadata"]["schedule"]["cronExpression"], "timezone": d["ui_metadata"]["schedule"]["timezone"]}} and not any(sa.ours(m) for m in f.mon.values() if m is not d), out)
f.log = []; out, code = tool(f, "--daily-test", "Mail", "--daily-time", "07:30", "--yes"); ok("the same again changes nothing", not writes(f), out); out, code = tool(f, "--daily-test", "Mail", "--yes"); ok("another time changes the same monitor", len(writes(f)) == 1 and sum(m["name"] == iw.DAILY for m in f.mon.values()) == 1 and "0 8 * * *" in str(f.mon), out)
tool(f, "--all", "Mail", "--yes"); ok("--all leaves the daily test alone", any(m["name"] == iw.DAILY for m in f.mon.values())); out, code = tool(f, "--remove", "--yes"); ok("--remove takes the daily test out too", code == 0 and not any(m["name"] == iw.DAILY for m in f.mon.values()), out)
f = Fake(most=len(FULL) + 1); out, code = tool(f, "--daily-test", "Mail", "--yes"); ok("no place for one more monitor: it stops and names the setting", code == 1 and iw.LIMIT in out and not writes(f), out)
for o in (("--yes",), ("--remove", "--all", "Mail"), ("--daily-test", "Mail", "--daily-time", "8"), ("--texts", "fax"), ("--test", "Mail", "--all", "Mail")): out, code = tool(Fake(), *o); ok(f"wrong options are refused: {' '.join(o)}", code == 2, out)
# Wazuh takes the order, but it cannot reach the mail server and never answers. Seen with a real server behind a firewall. The user must not look for the fault in Wazuh
class Silent:
    def call(self, method, path, body=None, timeout=60): raise iw.NoAnswer("no answer from https://wazuh.example:9200 (The read operation timed out)")
try: sa.send_test(Silent(), [("mail", "c1", "night team")]); text = "no stop"
except iw.Stop as e: text = str(e)
ok("a mail server that Wazuh cannot reach: the message says so", "cannot reach your mail, chat or ticket server" in text and "firewall" in text, text)
if "--cases" in sys.argv:
    def ours(c):
        try: return render(c["template"], c["ctx"])
        except NoText: return None
    json.dump({"cases": [{**c, "ours": ours(c)} for c in CASES]}, open(sys.argv[sys.argv.index("--cases") + 1], "w")); print(len(CASES), "texts written")
print(f"{total - bad} of {total} checks good"); print("RESULT", "FAIL" if bad else "PASS (stand-in server only)"); sys.exit(bool(bad))
