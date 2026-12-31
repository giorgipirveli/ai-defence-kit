#!/usr/bin/env python3
"""Send the alarms of our monitors out of Wazuh 5: to e-mail, team chat, and a ticket or on-call system.
Nothing is changed and nothing is sent without --yes. Read docs/send-alarms.md first. The connection is set as for install_wazuh5.py.
First make the channel in the dashboard: Explore > Notifications > Channels. This tool takes only its NAME. It never reads its address, its key or its password.

  send_alarms.py                                   show the channels, and which alarm goes where
  send_alarms.py --urgent CHANNEL --all CHANNEL    show what would change. With --yes: write it into our monitors
        --urgent: only the alarms that must wake somebody up at night. --all: every alarm of our monitors
  send_alarms.py --test CHANNEL --yes              send one test alarm now. It leaves nothing in Wazuh
  send_alarms.py --daily-test CHANNEL --yes        a test alarm every day at 08:00 UTC (--daily-time HH:MM). Needs one more place for a monitor
  send_alarms.py --remove --yes                    take all of this out again. Your own actions stay
  send_alarms.py --texts FORMAT                    print the texts for the dashboard: mail, chat, slack, teams, pagerduty, pagerduty-key or json. Needs no server

Each option can be given more than once. A channel of the type "Custom webhook" needs a format before its name: slack:NAME, teams:NAME, pagerduty:NAME, pagerduty-key:NAME or json:NAME.
pagerduty-key writes your integration key into the message, as the documents of PagerDuty describe it. Set it first: PAGERDUTY_KEY=... Everybody who may read the monitors can then read the key.
Each new call of --urgent and --all replaces the one before it. Exit code 0: good. 1: STOPPED, or an alarm does not go where it should. 2: wrong options."""
import argparse, copy, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wazuh5 import drop_monitor
from enable_blocking import different
from install_wazuh5 import DAILY, LIMIT, MONITORS, NoAnswer, Stop, connect, looks_ours, monitor_copy, need, reason, search, setting, try_monitor, unwrap

OURS = "AI defence kit: "  # every action of this tool begins with this. All other actions belong to you
RULE, ADDRESS = "Server, address, rule", "Address"  # the order in which Wazuh 5.0.0 writes the names of a group, seen on a real server. It is not the order in the monitor
# These names can come from an attacker. A name such as evil.example or <!channel> would become a link or a call to everybody in the chat. So the message does not hold them.
ACCOUNT = "Which account, server and container: look into Wazuh. An intruder can choose some of these names, so they are not in this message."
SHELL = "Ask the owner of the account, by phone: is an AI assistant allowed there? Nobody can explain it: lock the account and end its sessions."
ALARMS = {  # our monitors: what the group of the alarm holds (or why we do not send it), and the first step from protect/playbook.md
    "High finding: decoy used, administrator login refused, attack tool or lifted block": (RULE, "Find the row of this rule in the playbook. Then look at everything from the same address and on the same server."),
    "Successful login and attack signals from one address in 30 minutes": (ADDRESS, "Whose account is it? Ask the owner, by phone. Nobody can explain it: end the sessions, change the password, block the address for a short time."),
    "Web firewall refused 5+ requests from one address in 10 minutes": (ADDRESS, "Look at its whole day: a slow attacker needs hours for 5 refusals. What did this address get with the answer 200, before and after? Did it log in?"),
    "One account asked for 3+ different records of somebody else in 24 hours": ("Which account: look into Wazuh, field user.hash. Your application knows whose it is.", "Which records did the same account get with the answer 200, before and after? Lock the account, not the address: the address changes."),
    "A program read 10+ different pages with a number from one address in 10 minutes": (ADDRESS, "Did the program log in, and with which account? Do these records belong to this account? If not: lock the account, block the address, and close the hole: docs/owner-check.md."),
    "One attacker with several addresses: 4+ addresses with attack signals in 30 minutes": ("What stays the same (network, program or account): look into Wazuh, field same. The attacker chooses the name of the program, so it is not in this message.", "Which addresses belong to it, and what did they get with the answer 200? Do not block a whole network before you know who else uses it: docs/block-keeper.md."),
    "Behaviour of an automated attacker that adapts: 3 of 4 signs from one address in 60 minutes": (ADDRESS, "What did this address get with the answer 200 or 201 after the refusals? A login, a new account, a list of users?"),
    "AI agent is driving a shell: 4+ different agent-style commands by one user in 10 minutes": (ACCOUNT, SHELL),
    "AI attack-style comments: 2+ different commands that start with a comment by one user in 10 minutes": (ACCOUNT, SHELL),
    "Many web calls from one login: 10+ different curl or wget commands by one user in 3 minutes": (ACCOUNT, "Which addresses did the account call? Ask its owner, by phone. Nobody can explain it: end the sessions and lock the account."),
    "Login goes around the web server: tunnel, or 5+ different commands to the application port in 10 minutes": (ACCOUNT, "Read the commands. Ask the owner of the account, by phone. Nobody can explain it: end the sessions and lock the account."),
    "Scripting client: 3+ state-changing requests from one address in 15 minutes": (ADDRESS, "Is it a known program of yours? What did it change?"),
    "Two or more client types from one address in 15 minutes": (ADDRESS, "Is it a shared address, for example an office? If not: look at its other requests."),
    "Fast burst from one address with two or more client types: 20+ requests in 3 minutes": (ADDRESS, "Is it your own monitoring or a shared address? If not: which paths did it ask for?")}
URGENT = tuple(ALARMS)[:2]
# A message may hold the group of an alarm only if no visitor can choose a part of it. The alarm on the server can be older or newer than this tool, so the tool looks at the alarm itself
SAFE = {RULE: {"wazuh.rule.title", "wazuh.agent.id", "source.ip"}, ADDRESS: {"source.ip"}}
OLDER = "Who it was: look into Wazuh. This alarm on the server has another version than this tool, so the names are not in this message."
FORMATS = ("mail", "chat", "slack", "teams", "pagerduty", "pagerduty-key", "json")
NO_KEY = "YOUR-INTEGRATION-KEY"  # stands in every text that is only shown
KINDS = {"email": "mail", "slack": "chat", "mattermost": "chat", "chime": "chat", "sns": "chat"}  # type of the channel -> format. A webhook needs a format from you
# A monitor runs every minute. {{#ctx.newAlerts.0}} at the start: no text, and so no message, if no alarm is NEW. Without it a message goes out every minute as long as an alarm is open.
# Never ask for {{#ctx.newAlerts.1}} or a higher number, and never use {{#ctx.newAlerts.size}} for this: the first loses the message if there is only one alarm, the second is also true for 0.
OPEN, CLOSE = "{{#ctx.newAlerts.0}}", "{{/ctx.newAlerts.0}}"
NUMBER, FIRST, TIME, NAME = "{{ctx.newAlerts.size}}", "{{ctx.newAlerts.0.bucket_keys}}", "{{ctx.periodEnd}}", "{{ctx.monitor.name}}"
SERVER = "Which server: search for this address in Wazuh."
PLAYBOOK, NO_LINK = "Then: protect/playbook.md, part 2.", "Do not open an address from this message."


# ---- the texts ----------------------------------------------------------------------------------------------------------
def as_json(fmt, title, lines, key, severity, first):
    if fmt == "slack": o = {"text": "\n".join((title + "\n", *lines))}  # the channel type Slack sends the header text/plain. As a Custom webhook the message has the form of the Slack documents
    elif fmt == "teams": o = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.0",
                                                                "body": [{"type": "TextBlock", "text": x, "wrap": True, **({"weight": "bolder"} if x == title else {})} for x in (title, *lines)]}}]}
    # The same dedup_key: all alarms of one monitor become ONE incident, as long as nobody closes it
    elif fmt in ("pagerduty", "pagerduty-key"): o = {**({"routing_key": os.environ.get("PAGERDUTY_KEY") or NO_KEY} if fmt == "pagerduty-key" else {}), "event_action": "trigger", "dedup_key": key, "payload": {"summary": f"{title}. {first}", "source": "Wazuh", "severity": severity, "custom_details": {"text": " ".join(lines)}}}
    else: o = {"title": title, "key": key, "severity": severity, "first": first, "text": " ".join(lines)}
    return json.dumps(o, ensure_ascii=False)


def group(m):
    """The fields by which an alarm on the server is grouped"""
    try: return {k for s in m["inputs"][0]["search"]["query"]["aggregations"]["by"]["composite"]["sources"] for k in s}
    except (LookupError, TypeError, AttributeError): return {"unknown"}


def alarm_text(fmt, name, fields=None):
    """(subject, message) of one of our monitors. Both are Mustache templates. Each value in {{ }} is made safe for JSON by the server. fields: how the alarm on the server is grouped"""
    what, step = ALARMS[name]; what = OLDER if what in SAFE and fields is not None and not fields <= SAFE[what] else what; shown = what in SAFE; title = "Wazuh alarm: " + NAME; do = "Do this first. Is it an authorised test? If not: " + step; new = f"New alarms: {NUMBER}. Time: {TIME} (UTC)."
    if fmt == "mail":  # the only one that lists all of them. In a chat the text could become too long, and then nothing arrives
        return title, f"{OPEN}{new}\n\n" + (what + ":\n{{#ctx.newAlerts}}- {{bucket_keys}}\n{{/ctx.newAlerts}}" if shown else what + "\n") + (SERVER + "\n" if what == ADDRESS else "\n" if shown else "") + f"\n{do}\n{PLAYBOOK}\n\n{NO_LINK} All details: Wazuh, menu Explore, Alerting.{CLOSE}"
    first = f"{what} of the first one: " + (f"`{FIRST}`" if fmt in ("chat", "slack") else FIRST) if shown else what
    lines = [new, first, *([SERVER] if what == ADDRESS else []), do, PLAYBOOK, f"{NO_LINK} All details: Wazuh, menu Explore, Alerting."]
    return title, OPEN + ("\n".join(lines) if fmt == "chat" else as_json(fmt, title, lines, OURS + NAME, "critical" if name in URGENT else "warning", first)) + CLOSE


def test_text(fmt, daily):
    title = "Wazuh TEST alarm, " + ("sent every day" if daily else "sent by hand")
    lines = [f"Nothing happened. Time: {TIME} (UTC).", "Wazuh can run a monitor and reach this channel." + (" If this message is missing one day, no alarm may reach you: docs/send-alarms.md, part 6." if daily else "")]
    return title, "\n".join(lines) if fmt in ("mail", "chat") else as_json(fmt, title, lines, OURS + "test", "info", "Close it")


def action(channel, texts, bucket):
    fmt, cid, name = channel; subject, message = texts
    return {"name": f"{OURS}{fmt} to {name}", "destination_id": cid, "throttle_enabled": False, "subject_template": {"source": subject, "lang": "mustache"}, "message_template": {"source": message, "lang": "mustache"},
            **({"action_execution_policy": {"action_execution_scope": {"per_execution": {}}}} if bucket else {})}  # one message for each run, not one for each alarm


def test_monitor(chosen, clock=None):
    """It reads one event, and its condition is always true. clock: HH:MM, or None for a test by hand."""
    h, m = (clock or "08:00").split(":"); cron = f"{int(m)} {int(h)} * * *"
    return {"type": "monitor", "monitor_type": "query_level_monitor", "name": DAILY, "enabled": True, "schedule": {"cron": {"expression": cron, "timezone": "UTC"}},
            "inputs": [{"search": {"indices": ["wazuh-events-v5-security"], "query": {"size": 0, "terminate_after": 1, "query": {"match_all": {}}}}}],
            "triggers": [{"query_level_trigger": {"name": DAILY, "severity": "5", "condition": {"script": {"source": "return true", "lang": "painless"}}, "actions": [action(c, test_text(c[0], bool(clock)), False) for c in chosen]}}],
            # The dashboard shows the time from here, not from `schedule`. Without it, somebody who saves the monitor there makes it run every minute
            "ui_metadata": {"schedule": {"timezone": "UTC", "frequency": "cronExpression", "period": {"interval": 1, "unit": "MINUTES"}, "daily": int(h), "weekly": {d: False for d in ("mon", "tue", "wed", "thur", "fri", "sat", "sun")}, "monthly": {"type": "day", "day": 1}, "cronExpression": cron},
                            "monitor_type": "query_level_monitor", "search": {"searchType": "query"}}}


# ---- what is there ------------------------------------------------------------------------------------------------------
def no_key(text): key = os.environ.get("PAGERDUTY_KEY"); return text.replace(key, NO_KEY) if key else text


def quiet(text):
    """An error text of the server without addresses and without the key of PagerDuty: the address of a webhook is a secret, and an e-mail address is personal."""
    return no_key(re.sub(r"[^\s\"'<>]+@[^\s\"'<>]+", "(address hidden)", re.sub(r"\bhttps?:/*[^\s\"'<>]+", "(address hidden)", str(text))))


def channels(w):
    """id -> channel. This list holds no address. /_plugins/_notifications/configs would show the webhook addresses and their keys, so this tool never asks for it."""
    return {c["config_id"]: c for c in need(w.call("GET", "/_plugins/_notifications/channels"), "read the list of channels", "channel_list") or []}


def choose(there, texts):
    """[(format, id, name)] for what the user wrote, or Stop with all faults."""
    if any(x.startswith("pagerduty-key:") for x in texts) and not re.fullmatch(r"[0-9A-Za-z]{32}", os.environ.get("PAGERDUTY_KEY", "")): raise Stop("nothing was changed. The format pagerduty-key needs your integration key, 32 letters and digits. Set PAGERDUTY_KEY first: docs/send-alarms.md, part 2.")
    out, bad = [], []
    for x in texts:
        fmt, name = m.groups() if (m := re.fullmatch(r"(slack|teams|pagerduty-key|pagerduty|json):(.+)", x)) else (None, x)
        found = [c for c in there.values() if c["name"] == name]; kind = found[0]["config_type"] if len(found) == 1 else ""
        if not found: bad.append(f"there is no channel with the name '{name}'. Look at the list without options. Capital letters count.")
        elif not kind: bad.append(f"{len(found)} channels have the name '{name}'. Give each its own name.")
        elif not found[0].get("is_enabled"): bad.append(f"the channel '{name}' is muted, so it sends nothing. Unmute it in the dashboard first.")
        elif kind == "microsoft_teams": bad.append(f"the channel '{name}' has the type Microsoft Teams. It sends a plain text, and we do not know if the new webhooks of Teams accept that. Make a channel of the type Custom webhook and write teams:NAME.")
        elif kind == "webhook" and not fmt: bad.append(f"the channel '{name}' is a Custom webhook. Write what stands behind it: slack:{name}, teams:{name}, pagerduty:{name}, pagerduty-key:{name} or json:{name}.")
        elif kind != "webhook" and (fmt or kind not in KINDS): bad.append(f"the channel '{name}' has the type {kind}. " + (f"Write its name without '{fmt}:'." if fmt and kind in KINDS else "This tool cannot use it."))
        else: out.append((fmt or KINDS[kind], found[0]["config_id"], name))
    if len({i for _, i, _ in out}) < len(out): bad.append("the same channel is there twice. --all already sends the urgent alarms too.")
    if bad: raise Stop("nothing was changed.\n  - " + "\n  - ".join(bad))
    return out


def trigger(m): return next(iter(m["triggers"][0].values()))
def own(m): return [a for a in trigger(m).get("actions") or [] if not str(a.get("name")).startswith(OURS)]
def ours(m): return [a for a in trigger(m).get("actions") or [] if str(a.get("name")).startswith(OURS)]


def monitors(w):
    """(our monitors on the server, the monitors of the daily test)"""
    all_ = [unwrap(h, "monitor") for h in search(w, MONITORS + "/_search")]
    return [m for n in ALARMS for m in all_ if m.get("name") == n and looks_ours(m)], [m for m in all_ if m.get("name") == DAILY and m.get("monitor_type") == "query_level_monitor" and len(m.get("triggers") or []) == 1 and not own(m)]


def noisy(a):
    """True if this action of somebody else sends a message every minute as long as an alarm is open."""
    if str((a.get("message_template") or {}).get("source")).lstrip().startswith((OPEN, "{{#ctx.newAlerts}}")): return False
    scope = (a.get("action_execution_policy") or {}).get("action_execution_scope") or {"per_alert": {"actionable_alerts": ["DEDUPED", "NEW"]}}  # this is what Wazuh does if nothing is set
    return "per_execution" in scope or "DEDUPED" in (scope.get("per_alert") or {}).get("actionable_alerts", [])


def show(there, live, daily):
    """Prints where each alarm goes. Returns what is wrong."""
    wrong, used = [], [a for m in live + daily for a in ours(m)]; to = lambda a: (there.get(a.get("destination_id")) or {}).get("name")
    print("Channels on this server:" + ("" if there else " none. Make one first: dashboard, Explore > Notifications > Channels."))
    for c in sorted(there.values(), key=lambda c: c["name"]): print(f"  {'on   ' if c.get('is_enabled') else 'MUTED'}  {c['config_type']:15}  {c['name']}")
    print("Alarms, urgent ones first:" + ("" if live else " none of our monitors is on this server. Install them first: docs/install-wazuh5.md."))
    for m in live:
        mine, other = ours(m), own(m); goes = [f"{to(a)} ({a['name'][len(OURS):].split(' ')[0]})" if to(a) else "A CHANNEL THAT IS GONE" for a in mine] + ([f"{len(other)} action(s) of your own"] if other else [])
        print(f"  {'URGENT ' if m['name'] in URGENT else '       '}{m['name']}\n             -> {', '.join(goes) or 'nobody. This alarm is only in Wazuh'}")
        if used and not m.get("enabled"): wrong.append(f"the monitor '{m['name']}' is switched off, so it raises no alarm.")
        if used and m["name"] in URGENT and not goes: wrong.append(f"the urgent alarm '{m['name']}' goes to nobody.")
        for a in filter(noisy, other): wrong.append(f"your own action '{a.get('name')}' in '{m['name'].split(':')[0]}' sends a message EVERY MINUTE as long as an alarm is open. See docs/send-alarms.md, part 4.")
        if any("bucket_keys" in json.dumps(a.get("message_template") or {}) for a in mine) and not group(m) <= SAFE.get(ALARMS[m["name"]][0], set()): wrong.append(f"the message of '{m['name'].split(':')[0]}' can hold a name that a visitor chose. Run this tool again with --urgent and --all.")
        if len(m["triggers"]) > 1: wrong.append(f"the monitor '{m['name'].split(':')[0]}' has a second trigger. An update of the kit removes it.")
    if used and live: wrong += [f"the urgent alarm '{n}' is not on this server." for n in URGENT if n not in {m["name"] for m in live}]
    for m in daily: print(f"  Test alarm every day, {((m.get('schedule') or {}).get('cron') or {}).get('expression', 'NOT at a fixed time')} (minute, hour, UTC) -> {', '.join(to(a) or 'A CHANNEL THAT IS GONE' for a in ours(m)) or 'nobody'}")
    if any(not to(a) for a in used): wrong.append("an action uses a channel that is gone. Wazuh does not report this. Run this tool again with --urgent and --all.")
    for n in sorted({to(a) for a in used if to(a) and not there[a["destination_id"]].get("is_enabled")}): wrong.append(f"the channel '{n}' is muted, so its messages are lost.")
    for x in wrong: print("  WARNING:", x)
    return wrong


# ---- change the server --------------------------------------------------------------------------------------------------
def same(want, have): return sorted(a["name"] for a in want) == sorted(a.get("name") for a in have) and not any(different(a, b) for a in want for b in have if a["name"] == b["name"])


def plan(live, urgent, every):
    """[(monitor, our new actions)] for every monitor that must change."""
    out = []
    for m in live:
        want = [action(c, alarm_text(c[0], m["name"], group(m)), True) for c in (urgent if m["name"] in URGENT else []) + every]
        if not same(want, ours(m)): out.append((m, want))
    return out


def write(w, m, want):
    """Reads the monitor again and changes only our actions in it. If somebody else changes it in the same moment, the server refuses."""
    path = f"{MONITORS}/{m['_id']}"; now = need(w.call("GET", path), f"read the monitor '{m['name']}'"); new = monitor_copy(copy.deepcopy(now["monitor"])); keep = own(new)
    trigger(new)["actions"] = keep + want; try_monitor(w, new)  # a dry run: it sends nothing
    code, answer = w.call("PUT", f"{path}?if_seq_no={now['_seq_no']}&if_primary_term={now['_primary_term']}", new)
    if code == 409: raise Stop(f"somebody else changed the monitor '{m['name']}' in this moment. Nothing was changed in it. Run this again.")
    need((code, answer), f"change the monitor '{m['name']}'"); then = need(w.call("GET", path), f"read the monitor '{m['name']}' again", "monitor")
    if not same(want, ours(then)) or own(then) != keep: raise Stop(f"the server does not show the monitor '{m['name']}' as we wrote it. Look at its actions in the dashboard.")


def place(w):
    limit, there = setting(w, LIMIT)[0], [unwrap(h, "monitor") for h in search(w, MONITORS + "/_search")]; used = sum(m.get("type") != "workflow" and m.get("owner") != "security_analytics" and bool(m.get("monitor_type")) for m in there)
    if limit is not None and used >= limit: raise Stop(f"nothing was changed. The server allows {limit} monitors and has {used}. The daily test needs 1 more place. Your Wazuh administrator can raise the limit in the dashboard, under Dev Tools:\n\n"
                                                       f'PUT _cluster/settings\n{{"persistent": {{"{LIMIT}": {used + 10}}}}}')


def set_daily(w, daily, chosen, clock):
    new = test_monitor(chosen, clock)
    if daily: trigger(new)["id"] = trigger(daily[0]).get("id"); need(w.call("PUT", f"{MONITORS}/{daily[0]['_id']}", new), "change the daily test alarm")
    else: need(w.call("POST", MONITORS, new), "create the daily test alarm")
    print("  done: test alarm every day at", clock, "UTC. The first one comes at the next", clock)


def send_test(w, chosen, monitor=None):
    """Wazuh runs a monitor that is not stored. So this is the real way: alerting, notifications, channel. True if every channel took the message. monitor: another message than the test alarm (check_silence.py)"""
    try: r = w.call("POST", MONITORS + "/_execute?dryrun=false", monitor or test_monitor(chosen), timeout=180)
    except NoAnswer: raise Stop("no result after 3 minutes. If this script reaches Wazuh otherwise (start it without options), Wazuh most likely cannot reach your mail, chat or ticket server. Test the way from the computer of the Wazuh indexer, not from yours: a firewall, a wrong name or a wrong port. Several channels in one test: test them one by one.") from None
    r = need(r, "send the message"); results = [a for t in (r.get("trigger_results") or {}).values() for a in (t.get("action_results") or {}).values()]; good = 0
    for c in chosen:
        a = next((a for a in results if a.get("name") == f"{OURS}{c[0]} to {c[2]}"), None); error = "Wazuh gave no answer about it" if a is None else a.get("error"); good += not error
        print(f"  {'FAILED' if error else 'sent  '}  {c[2]}" + (f": {quiet(error)[:600]}" if error else ""))
    if r.get("error"): print("  The test monitor had an error:", quiet(r["error"])[:300])
    return good == len(chosen)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); more = dict(action="append", default=[], metavar="CHANNEL")
    p.add_argument("--urgent", **more, help="a channel for the urgent alarms only"); p.add_argument("--all", **more, help="a channel for every alarm of our monitors")
    p.add_argument("--daily-test", **more, help="a channel for a test alarm every day"); p.add_argument("--daily-time", default="08:00", metavar="HH:MM", help="time of the daily test, UTC (default 08:00)")
    p.add_argument("--test", **more, help="send one test alarm to this channel now"); p.add_argument("--texts", choices=FORMATS, metavar="FORMAT", help="print the texts for the dashboard: " + ", ".join(FORMATS))
    p.add_argument("--remove", action="store_true", help="take our actions and the daily test out again"); p.add_argument("--yes", action="store_true", help="do it. Without this option nothing is changed and nothing is sent")
    a = p.parse_args(argv); wants = bool(a.urgent or a.all or a.daily_test)
    if not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", a.daily_time): p.error("--daily-time must look like 08:00, from 00:00 to 23:59")
    if sum((wants, bool(a.test), a.remove, bool(a.texts))) > 1: p.error("--test, --remove and --texts each go alone")
    if a.yes and not (wants or a.test or a.remove): p.error("--yes needs --urgent, --all, --daily-test, --test or --remove")
    if a.texts:
        for n in ALARMS: s, t = alarm_text(a.texts, n); print(f"===== {'URGENT: ' if n in URGENT else ''}{n}\nMessage subject: {s}\nMessage:\n{no_key(t)}\n")
        return print('Paste each text without an empty line before or after it. In the action choose "Per execution".')
    done = []
    try:
        w = connect(); there = channels(w); live, daily = monitors(w)
        if a.test:
            chosen = choose(there, a.test)
            if a.yes: return 0 if send_test(w, chosen) else 1
            for c in chosen: print(f"Would send this to '{c[2]}':\n" + no_key("\n".join(test_text(c[0], False))) + "\n")
            return print("Nothing was sent. Add --yes to send it.")
        wrong = show(there, live, daily)
        if not wants and not a.remove: print("Nothing was changed."); return 1 if wrong else 0
        urgent, every = choose(there, a.urgent + a.all)[:len(a.urgent)], choose(there, a.urgent + a.all)[len(a.urgent):]; test = choose(there, a.daily_test)
        changes = plan(live, urgent, every) if urgent or every or a.remove else []; new_daily = bool(test) and not (daily and not different({k: v for k, v in test_monitor(test, a.daily_time).items() if k != "ui_metadata"}, daily[0]))
        if (urgent or every) and not live: raise Stop("nothing was changed. None of our monitors is on this server.")
        print("What changes:" + ("" if changes or new_daily or a.remove and daily else " nothing. Everything is as you asked for it."))
        for m, want in changes: print(f"  {m['name']}\n" + "".join(f"     - {x['name']}\n" for x in ours(m) if x["name"] not in {y["name"] for y in want}) + "".join(f"     {'~' if x['name'] in {y['name'] for y in ours(m)} else '+'} {x['name']}\n" for x in want) + (f"     = {len(own(m))} action(s) of your own stay\n" if own(m) else ""), end="")
        if new_daily: print(f"  {DAILY}, at {a.daily_time} UTC\n     + " + "\n     + ".join(c[2] for c in test))
        if a.remove and daily: print(f"  {DAILY}\n     - the whole monitor")
        if (urgent or every) and not urgent: print("  NOTE: no channel gets only the urgent alarms. Who is woken up at night? See docs/send-alarms.md, part 1.")
        if new_daily and not daily: place(w)
        if not (changes or new_daily or a.remove and daily): return 0
        if not a.yes: return print("Nothing was changed. + is new, ~ gets a new text or channel, - goes away. Add --yes to do it.")
        for m, want in changes: write(w, m, want); done.append(m["name"]); print("  done:", m["name"])
        if new_daily: set_daily(w, daily, test, a.daily_time)
        for m in daily if a.remove else []:
            r = drop_monitor(w, m["_id"])
            if r[0] != 404: need(r, "delete the daily test alarm")
            print("  done: daily test alarm removed")
        if not a.remove: print("NOT PROVEN YET that a message arrives. Send a test now: send_alarms.py --test CHANNEL --yes. Then raise a real alarm: docs/send-alarms.md, part 5.")
    except Stop as e: print("STOPPED:", quiet(e) + (f"\nAlready changed: {len(done)} monitor(s). Run the same command again to finish, or --remove --yes to take all out." if done else "")); return 1
    except KeyboardInterrupt as e: print("STOPPED:", reason(e), f"after {len(done)} monitor(s). Run this tool without options to see the state."); return 1


if __name__ == "__main__": sys.exit(main())
