#!/usr/bin/env python3
"""Silence alarm: has a server, a protection program or a log become silent? An attacker with root can stop Falco or the Wazuh agent, and then no rule sees anything more.
Run it every 5 minutes with cron on ANOTHER computer, for example the Wazuh server. Then root on the attacked server cannot stop it. It only reads in Wazuh. The guide is docs/silence-alarm.md.

  export WAZUH_URL=... WAZUH_USER=... WAZUH_CA=... WAZUH_TLS_NAME=...    as for tools/install_wazuh5.py
  check_silence.py                              look: what is watched, and how old is the last sign? Changes nothing
  check_silence.py --run                        for cron, every 5 minutes. Prints only news, so cron sends a mail only for news
  check_silence.py --run --tell "Security mail" also sends the news through this channel of Wazuh (teams:NAME, pagerduty:NAME, json:NAME as for send_alarms.py). It needs no place for a monitor
  check_silence.py --run --always --tell NAME   once a day: a message also if all is well. If it is missing one day, this program does not run
  check_silence.py --pause web1 60              planned work: no alarm about web1 for 60 minutes. The pause ends by itself. "all" is every server
  check_silence.py --forget web1                this server is gone for ever. web1:falco-modern-bpf forgets one program or log of it

What it watches:
  the agent            the time of its last contact, from the status report that the Wazuh manager writes every 10 minutes. Alarm after 20 minutes
  the sign of life     a line that cron on the server writes every 5 minutes (protect/watchdog/cron-ai-alive). Alarm after 25 minutes
  each program in it   a service that ran before, and is missing in the newer lines. Alarm after 25 minutes
  each log             it learns for a week how long the pauses of a log are. Alarm after three times the longest pause, at least 25 minutes. A log with very long pauses is not watched
  Wazuh itself         no answer for 20 minutes, or no status report for 35 minutes
It can only miss what it saw before: something that was already silent at the first run is not watched, and it says so.
The clock of this computer must be right.

End: 0 good. 1 something is silent. 2 it could not check, and the text says why."""
import argparse, datetime, fcntl, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import send_alarms as sa
from check_gaps import ask
from install_wazuh5 import Stop, connect, need
MIN, DAY = 60, 86400
AGENT, LINE, REPORT, ANSWER = 20 * MIN, 25 * MIN, 35 * MIN, 20 * MIN  # seconds of silence until an alarm. Measured: a living agent was at most 60 seconds older than its report, and a report came every 600 seconds
LATE = 15 * MIN   # a status report, or our own last run, that is older: nobody knows what happened since then, so everything gets its full time again
LEARN = 7 * DAY   # one whole week, because at the weekend a website has other visitors
LONGEST = DAY     # a log whose limit would be longer is not watched
BACK = "now-2h"   # how far each run looks back
ALIVE = "watchdog ok alive"  # rule.name of the sign of life, from decoder/ai-watchdog/0
WAZUH, ALL = "(Wazuh)", "all"
NAME = re.compile(r"[a-z0-9@_-]{1,40}")  # every user of a server can write such a line with "logger". So a name is never more than this, and it can never be a link
MOST = 20         # programs of one server, and lines of one message


# ---- read Wazuh ---------------------------------------------------------------------------------------------------------
def moment(text): return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
def look(w):
    """What Wazuh knows now: {"report": time of the newest status report, "agents": {server: (last contact, True if the agent said goodbye)}, "signs": {server: {sign: time}}}"""
    hits = need(w.call("POST", "/wazuh-metrics-agents/_search", {"size": 10000, "_source": ["@timestamp", "wazuh.agent.name", "wazuh.agent.last_seen", "wazuh.agent.status_code"], "sort": [{"@timestamp": "desc"}], "collapse": {"field": "wazuh.agent.id"},
                                                                 "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-1d"}}}]}}}), "read the status report of the agents", "hits", "hits")
    if not hits: raise Stop("the Wazuh manager wrote no status report of the agents in the last 24 hours, or this user may not read wazuh-metrics-agents.")
    newest = max(moment(h["_source"]["@timestamp"]) for h in hits); out = {"report": newest, "agents": {}, "signs": {}}
    for h in hits:
        a = h["_source"]["wazuh"]["agent"]; name = a.get("name")
        if not name or not a.get("last_seen"): continue
        out["agents"][name] = max(out["agents"].get(name, (0, False)), (min(moment(a["last_seen"]), newest), a.get("status_code") == 3))  # a server that was installed again has the same name and a new number. 3: the agent said that it stops
    new = {"new": {"max": {"field": "@timestamp"}}}
    r = ask(w, {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": BACK}}}]}}, "aggs": {"server": {"terms": {"field": "wazuh.agent.name", "size": 5000}, "aggs": {
        "log": {"terms": {"field": "event.dataset", "size": 30, "include": ".*[.]ai"}, "aggs": new},  # only what our decoders read from a log file. Wazuh writes events about a server also while its agent is off, for example "vulnerability-scanner"
        "alive": {"filter": {"term": {"rule.name": ALIVE}}, "aggs": {"text": {"terms": {"field": "event.reason", "size": 100, "order": {"new": "desc"}}, "aggs": new}}}}}}}, "read the newest events", "wazuh-events-v5-security")["aggregations"]["server"]
    if r.get("sum_other_doc_count"): raise Stop("more than 5,000 servers. This program cannot watch them all.")
    for b in r["buckets"]:
        s = out["signs"][b["key"]] = {"log " + x["key"].removesuffix(".ai"): x["new"]["value"] / 1000 for x in b["log"]["buckets"] if x["key"] != "watchdog.ai"}
        for x in b["alive"]["text"]["buckets"]:
            t = x["new"]["value"] / 1000; s["line"] = max(s.get("line", 0), t)
            for p in x["key"].removeprefix("up:").split()[:MOST]:
                if NAME.fullmatch(p): s["program " + p] = max(s.get("program " + p, 0), t)
    return out


# ---- decide. No clock and no server in here, so that the test can play a whole week --------------------------------------
def fresh(): return {"signs": {}, "pause": {}, "off": {}, "forgot": {}, "ran": 0}  # off: the last time when Wazuh, a server or our own look was away. forgot: signs up to this time do not count
def limit(sign, s, now):
    """Seconds of silence until an alarm, or None: not watched (yet)"""
    if not sign.startswith("log "): return {"agent": AGENT, "report": REPORT, "answer": ANSWER}.get(sign, LINE)
    x = max(LINE, 3 * s["gap"]); return x if now - s["first"] >= LEARN and x <= LONGEST else None
def judge(st, seen, now):
    """Writes the new signs into st. seen: from look(), or None if Wazuh did not answer. Returns ([(server, sign)] that are silent, {server: [sign] that was already silent when we saw it for the first time})"""
    signs, off, old = st["signs"], st["off"], {}
    def life(server, sign, t):
        mine = signs.get(server, {})
        if t <= st["forgot"].get(f"{server}:{sign}", 0): return
        if sign in mine: mine[sign]["last"] = max(mine[sign]["last"], t)
        elif now - t > LINE and not sign.startswith("log "): old.setdefault(server, []).append(sign)
        elif not sign.startswith("program ") or sum(k.startswith("program ") for k in mine) < MOST: signs.setdefault(server, {})[sign] = {"first": now, "last": t, "gap": 0}  # not more names: a user of the server could invent thousands
    if seen:
        if seen["report"] > now + 5 * MIN: raise Stop(f"the clock of this computer is {words(seen['report'] - now)} behind the clock of Wazuh. Correct it first.")
        life(WAZUH, "answer", now); life(WAZUH, "report", seen["report"])
        for server, (t, bye) in seen["agents"].items():
            life(server, "agent", t)
            if s := signs.get(server, {}).get("agent"): s["bye"] = bye
        for server, x in seen["signs"].items():
            if "agent" not in old.get(server, []): [life(server, sign, t) for sign, t in x.items()]  # its agent was silent before we came: then its last lines are no sign of life either
    if not seen or now - st["ran"] > LATE: off[WAZUH] = now
    if not seen or now - seen["report"] > LATE or now - st["ran"] > LATE: off[""] = now  # after that the agents need some minutes until their lines arrive
    st["ran"] = now; st["pause"], st["forgot"] = ({k: t for k, t in st[x].items() if t > now - 2 * DAY} for x in ("pause", "forgot")); out = []
    since = lambda s, *more: now - max(s["last"], st["pause"].get(ALL, 0), *more)
    out += [(WAZUH, k) for k, s in signs.get(WAZUH, {}).items() if since(s, off.get(WAZUH, 0) if k == "report" else 0) > limit(k, s, now)]
    for server, all_ in sorted(signs.items()):
        if server == WAZUH: continue
        base = (st["pause"].get(server, 0), off.get("", 0))
        if (a := all_.get("agent")) and since(a, *base) > AGENT: out.append((server, "agent")); off[server] = now; continue  # everything else of this server is silent because of this
        base += (off.get(server, 0),); line = (l := all_.get("line")) and since(l, *base) > LINE
        for sign, s in sorted(all_.items()):
            if sign == "agent" or line and sign.startswith("program "): continue  # no line at all: then nobody knows about the programs
            if sign.startswith("log ") and now - s["first"] < LEARN and max(*base, st["pause"].get(ALL, 0)) <= s["last"]: s["gap"] = max(s["gap"], now - s["last"] + 5 * MIN)  # 5 minutes more, because we look only every 5 minutes. Only in the first week: later an attacker could make the limit longer, step by step
            if (x := limit(sign, s, now)) and since(s, *base) > x: out.append((server, sign))
    return sorted(out, key=lambda x: (x[0] != WAZUH, x[1] not in ("agent", "line"), x)), old  # the most important ones first
def news(st, silent, now):
    """([(server, sign)] to report as silent: new, or once more after a day. [(server, sign, seconds)] that came back)"""
    get = lambda k: st["signs"][k[0]][k[1]]
    return [k for k in silent if "told" not in get(k) or now - get(k)["told"]["at"] > DAY], [(n, k, s["last"] - s["told"]["last"]) for n, x in st["signs"].items() for k, s in x.items() if "told" in s and s["last"] > s["told"]["last"]]
def told(st, new, back, now):
    for n, k in new: s = st["signs"][n][k]; s["told"] = {"at": now, "last": s["last"]}
    for n, k, _ in back: st["signs"][n][k].pop("told")


# ---- texts --------------------------------------------------------------------------------------------------------------
def clean(name): return re.sub(r"[^A-Za-z0-9._() -]", "?", str(name))[:60]
def at(t): return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))
def words(sec): m = max(0, round(sec / 60)); return f"{m} min" if m < 120 else f"{m // 60} h" if m < 2880 else f"{m // 1440} days"
def label(sign): return {"agent": "the Wazuh agent", "line": "the sign of life", "report": "the status report of the manager", "answer": "the answer of the indexer"}.get(sign) or (sign[8:] if sign.startswith("program ") else "the log " + sign[4:])
def sentence(st, server, sign, now):
    s = st["signs"][server][sign]; t = f"{at(s['last'])} ({words(now - s['last'])} ago)"
    return f"{clean(server)}: " + ({"agent": f"the Wazuh agent had its last contact at {t}. Nothing from this server reaches Wazuh, so no rule sees an attack there." + (" The agent said goodbye: somebody stopped it, or the server was shut down." if s.get("bye") else ""),
        "line": f"the last sign of life came at {t}. Its agent still has contact. Look at cron, the journal and the settings of the agent.", "report": f"the manager wrote its last status report at {t}. Does it still run? Nobody watches the servers now.",
        "answer": f"the indexer gave its last answer at {t}. No alarm of Wazuh works now."}.get(sign) or (f"{sign[8:]} does not run any more. It ran at {t}." if sign.startswith("program ") else f"the log {sign[4:]} has sent nothing since {t}. In the week of learning its longest pause was {words(s['gap'])}."))
DO = "Do this first. Is it planned work, or did a colleague do it? If not: treat it as an attack on this server. What happened there in the last minutes before the silence? Do not trust what the server says about itself."
def message(st, new, back, silent, now):
    """(title, lines). The names in it are yours, or they fit NAME"""
    cut = lambda x: x[:MOST] + [f"... and {len(x) - MOST} more"] * (len(x) > MOST); rest = [k for k in silent if k not in new]; n = sum(k != WAZUH for k in st["signs"])
    title = f"Wazuh alarm: {len(new)} new silence{'s' * (len(new) != 1)}" if new else "Wazuh: silence has ended" if back else "Wazuh silence check: " + (f"{len(rest)} still silent" if rest else "all is well")
    lines = cut([sentence(st, *k, now) for k in new]) + cut([f"{clean(a)}: {label(b)} is back after {words(t)}. What happened in this time? tools/check_gaps.py finds lines that Wazuh lost." for a, b, t in back])
    dumb = [k for k, x in st["signs"].items() if k != WAZUH and "line" not in x]
    if not new and not back: lines = [f"{n} server{'s' * (n != 1)} watched." + f" {len(dumb)} without a sign of life, so nobody notices there that Falco or fail2ban was stopped: {', '.join(clean(x) for x in sorted(dumb)[:MOST])}{' ...' * (len(dumb) > MOST)}." * bool(dumb)] + cut([sentence(st, *k, now) for k in rest])
    lines += [f"No alarm about {clean(k)} until {at(t)}: somebody announced planned work." for k, t in st["pause"].items() if t > now]
    return title, [f"Time: {at(now)}."] + lines + ([DO, 'Then: protect/playbook.md, row "Server or protection program has become silent".'] if new else [])
def text(fmt, title, lines, bad): return title, "\n".join(lines) if fmt in ("mail", "chat") else sa.as_json(fmt, title, lines, sa.OURS + "silence", "critical" if bad else "info", lines[1])
def table(st, seen, old, silent, now):
    """For a person who looks"""
    out = []
    for server, all_ in sorted(st["signs"].items()):
        if server == WAZUH: continue
        age = lambda k: f"{words(now - all_[k]['last'])} ago" + " SILENT" * ((server, k) in silent); p = [k for k in all_ if k.startswith("program ")]; logs = [k for k in all_ if k.startswith("log ")]; out.append(clean(server))
        if "agent" in all_: out.append(f"    agent           {age('agent')}")
        if "line" in all_: out.append(f"    sign of life    {age('line')}\n    programs        " + (", ".join(k[8:] + (f" ({age(k)})" if (server, k) in silent else "") for k in sorted(p)) or "none"))
        else: out.append("    sign of life    NONE. Nobody notices here that Falco or fail2ban was stopped. Install protect/watchdog/cron-ai-alive (docs/silence-alarm.md)")
        for k in sorted(logs): s = all_[k]; x = limit(k, s, now); out.append(f"    log {k[4:]:12}{age(k)}, " + (f"alarm after {words(x)}" if x else f"learning until {at(s['first'] + LEARN)}" if now - s["first"] < LEARN else f"not watched: its pauses are too long ({words(s['gap'])})"))
        if (t := st["pause"].get(server, 0)) > now: out.append(f"    PAUSE until {at(t)}")
    if (t := st["pause"].get(ALL, 0)) > now: out.append(f"PAUSE for all servers until {at(t)}")
    if old: names = [clean(x) + ("" if "agent" in old[x] else ": " + " ".join(k.removeprefix("program ") for k in old[x])) for x in sorted(old)]; out.append(f"NOT WATCHED, because already silent when this program saw them for the first time ({len(old)}): {', '.join(names[:MOST])}{' ...' * (len(old) > MOST)}")
    out += [sentence(st, *k, now) for k in silent if k[0] == WAZUH]
    return out


# ---- the state file -----------------------------------------------------------------------------------------------------
def read_state(path):
    try: st = json.load(open(path, encoding="utf-8")); return {**fresh(), **{k: st[k] for k in fresh()}}
    except FileNotFoundError: return None
    except (OSError, ValueError, KeyError, TypeError) as e: raise Stop(f"cannot read {path}: {e}. If it is damaged, move it away. Then this program learns everything again.") from None
def write_state(path, st):
    new = path + ".new"
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f: json.dump(st, f, indent=1); f.flush(); os.fsync(f.fileno())
    os.replace(new, path)


def main(argv=None, now=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run", action="store_true", help="for cron: remember what was seen, report only news"); p.add_argument("--tell", action="append", default=[], metavar="CHANNEL", help="with --run: also send the news through this channel of Wazuh"); p.add_argument("--always", action="store_true", help="with --run: report also if there is nothing new")
    p.add_argument("--pause", nargs=2, metavar=("SERVER", "MINUTES")); p.add_argument("--forget", metavar="SERVER[:NAME]"); p.add_argument("--state", metavar="FILE", default=os.path.expanduser("~/.ai-silence.json"), help="what this program remembers (default: %(default)s)"); a = p.parse_args(argv)
    if bool(a.run) + bool(a.pause) + bool(a.forget) > 1: p.error("--run, --pause and --forget each go alone")
    if (a.tell or a.always) and not a.run: p.error("--tell and --always need --run")
    if a.pause and not (a.pause[1].isdigit() and 1 <= int(a.pause[1]) <= 480): p.error("--pause: 1 to 480 minutes. A longer pause would be forgotten")
    now = now or time.time(); lock = None
    try:
        try:
            owner = os.stat(a.state if os.path.exists(a.state) else os.path.dirname(os.path.abspath(a.state))).st_uid
            if (a.run or a.pause or a.forget) and os.geteuid() == 0 and owner: raise Stop(f"{a.state} belongs to user {owner}. Written by root, cron could not read it any more. Run this as that user: sudo -u '#{owner}' ...")
            if a.run or a.pause or a.forget: lock = open(os.open(a.state + ".lock", os.O_WRONLY | os.O_CREAT, 0o600), "w"); fcntl.flock(lock, fcntl.LOCK_EX)  # two runs at the same time would send everything twice
        except OSError as e: raise Stop(f"cannot write next to {a.state}: {e.strerror}. Choose another file with --state.") from None
        st = read_state(a.state)
        if a.pause or a.forget: return change(a, st, now)
        return run(a, st, now) if a.run else show(st, now)
    except Stop as e: print("COULD NOT CHECK:", sa.quiet(e), "\nThis does not mean that all is well."); return 2
    except KeyboardInterrupt: print("COULD NOT CHECK: interrupted."); return 2
    finally:
        if lock: lock.close()


def change(a, st, now):
    if not st: raise Stop(f"there is no {a.state} yet. Start --run first, and give the same --state as in the line of cron.")
    server, _, one = (a.pause[0] if a.pause else a.forget).partition(":")
    if server not in st["signs"] and not (a.pause and server == ALL): raise Stop(f"this program does not watch a server with the name {clean(server)}. It knows: {', '.join(clean(x) for x in sorted(st['signs']) if x != WAZUH)[:600] or 'none'}.")
    if a.pause: st["pause"][server] = now + 60 * int(a.pause[1]); say = f"No alarm about {clean(server)} until {at(st['pause'][server])}. After that it has its usual time to come back."
    else:
        gone = [k for k in st["signs"][server] if not one or k == one or k.partition(" ")[2] == one]
        if not gone: raise Stop(f"{clean(server)} has nothing with the name {clean(one)}. It has: {', '.join(k.partition(' ')[2] or k for k in st['signs'][server])}.")
        for k in gone: del st["signs"][server][k]; st["forgot"][f"{server}:{k}"] = now
        if not st["signs"][server]: del st["signs"][server]
        say = f"Forgotten: {clean(server)}, {', '.join(gone)}. If it sends again, it is watched again."
    write_state(a.state, st); print(say); return 0


def show(st, now):
    seen = look(connect()); mine = json.loads(json.dumps(st or fresh())); ran = mine["ran"]; mine["ran"] = now; silent, old = judge(mine, seen, now)
    if st and ran < now - LATE: print(f"WARNING: --run last ran at {at(ran)}. It must run every 5 minutes. Look at cron.\n")
    if not st: print("There is no state file yet: --run did not run, or it uses another --state. So nothing is watched. This is what a first run would watch:\n")
    print("\n".join(table(mine, seen, old, silent, now))); return 1 if silent else 2 if not st or ran < now - LATE else 0


def run(a, st, now):
    first = st is None; st = st or fresh(); w = seen = why = None; late = not first and now - st["ran"] > LATE; gap = now - st["ran"]
    try: w = connect(); seen = look(w)
    except Stop as e: why = sa.quiet(e)
    if first and why: raise Stop(why)  # wrong settings: say it at once, and remember nothing
    silent, old = judge(st, seen, now); new, back = news(st, silent, now); sent = True; title, lines = message(st, new, back, silent, now)
    if new or back or a.always or first:
        print(title); print("\n".join(lines))
        if why: print("What the program got:", why)
        if first: print("\nThis was the first run. From now on it watches:\n" + "\n".join(table(st, seen, old, silent, now)))
        if a.tell and w and seen:
            try: chosen = sa.choose(sa.channels(w), a.tell); m = sa.test_monitor([]); sa.trigger(m)["actions"] = [sa.action(c, text(c[0], title, lines, bool(new)), False) for c in chosen]; sent = sa.send_test(w, chosen, m)
            except Stop as e: print("NOT SENT:", sa.quiet(e)); sent = False
        if sent: told(st, new, back if seen else [], now)  # not sent: the next run tries it again
    if late: print(f"NOT JUDGED: the run before this one was {words(gap)} ago. This program must run every 5 minutes. If this text comes again and again, it watches nothing.")
    write_state(a.state, st); return 2 if why or late or not sent else 1 if silent else 0


if __name__ == "__main__": sys.exit(main())
