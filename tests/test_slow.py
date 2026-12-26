#!/usr/bin/env python3
"""A slow attacker: the web firewall refuses one request every 5 to 30 minutes. Does fail2ban report the address, and does Wazuh raise its alarm? And who must stay silent?
  python3 tests/test_slow.py      no server needed, nothing is sent. Calculated from the files of this kit: jail, filter, decoders and monitor. It does NOT prove that the products accept them"""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, json, re, sys; sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from read_logs import Decoders
F2B, FAST, SLOW, NAME = H + "/protect/fail2ban/", "ai-agents-waf", "ai-agents-waf-slow", "Web firewall refused 5+ requests from one address in 10 minutes"
bad = 0
def check(name, good, info=""): global bad; bad += not good; print("ok  " if good else "FAIL", name, "" if good else info)
def ini(f): c = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",)); c.read(F2B + f); return c
text = lambda f: open(f"{H}/{f}", encoding="utf-8").read(); sec = lambda s: int(s[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[s[-1]]
J, W = ini("jail-ai-waf.conf"), ini("filter-ai-waf.conf")["Definition"]["failregex"].replace("<HOST>", r"([0-9A-Fa-f.:]+)")

# 1) The settings that belong together, in three files
check("the slow jail reads the same log with the same filter as the fast one", all(J[SLOW][k] == J[FAST][k] for k in ("filter", "logpath", "backend", "maxretry")))
check("as shipped both only watch", J[SLOW]["action"] == J[FAST]["action"] == "")
check('"ai-block on" without names leaves it in watch mode', f'"{SLOW}"' in re.search(r"(?m)^LATER = \{(.*?)\}", text("protect/fail2ban/ai-block.py"))[1])
times = dict(x.split("=") for x in re.search(r'"--jail-time", default="([^"]*)"', text("protect/block-keeper/ai-block-keeper.py"))[1].split(","))
check("the block keeper knows its block time", int(times.get(SLOW, 0)) == sec(J[SLOW]["bantime"]), str(times))

# 2) The counter of fail2ban (FailManager.addFailure and FailTicket.adjustTime of version 1.1.0): it estimates by the rate, it is no exact window
def reports(jail, at):
    n, win, ban, first, last, count, out, until = int(J[jail]["maxretry"]), sec(J[jail]["findtime"]), sec(J[jail]["bantime"]), 0, 0, 0, [], 0
    for t in at:
        if t < until: continue
        if not count or last <= t - win: first, count = t, 0
        elif first < t - win: count = int(round(count / float(t - first) * win)); first = t - win
        last, count = t, count + 1
        if count >= n: out.append(t); count, until = 0, t + ban
    return out
LINE = '{"time":"2026-01-15T10:00:00+00:00","src_ip":"198.51.100.7","method":"GET","uri":"%s","uri_decoded":"/x","args":"","status":403,"host":"h","http_host":"h","protocol":"HTTP/1.1","ua":"%s","referer":"","accept_language":"de","sec_ch_ua":"","scheme":"https","sec_fetch_mode":"cors","content_type":"","challenge":"","user":"","decoy":"","long":"","waf":"%s"}'
def seen(waf, uri="/x", ua="curl/8"): return re.search(W, re.sub(r'^\{"time":"[^"]*', "", LINE % (uri, ua, waf))) is not None
check("the filter counts refusals of the firewall", seen("blocked") and seen("blocked-file"))
check("it does not count other answers", not any(seen(x) for x in ("", "blocked-link", "blocked-answer", "blocked-type", "blocked-size", "refused-format")))
check("a visitor cannot write the word himself", not seen("", uri='/x\\",\\"waf\\":\\"blocked\\"}') and not seen("", ua='x\\",\\"waf\\":\\"blocked'))
for m in (5, 15, 30, 240): at = [i * m * 60 for i in range(6)]; check(f"one refusal every {m} minutes: the slow jail reports the fifth, the fast one nothing", reports(SLOW, at) == at[4:5] and not reports(FAST, at), str((reports(SLOW, at), reports(FAST, at))))
check("five refusals in one minute: both report", len(reports(FAST, range(0, 50, 10))) == len(reports(SLOW, range(0, 50, 10))) == 1)
check("one refusal every 8 hours: nobody reports", not reports(SLOW, [i * 28800 for i in range(60)]))
check("four refusals, then a day of silence, again and again: nobody reports", not reports(SLOW, [d * 172800 + i * 600 for d in range(20) for i in range(4)]))

# 3) The line of fail2ban in Wazuh: decoder, then the monitor
B = json.loads(text("rules/wazuh5/bundle.json")); D = Decoders(B["decoders"]); MS = json.loads(text("rules/wazuh5/monitors.json")); M = next(m for m in MS if m["name"] == NAME); Q = M["inputs"][0]["search"]["query"]; T = M["triggers"][0]["bucket_level_trigger"]["condition"]
ban = lambda jail: D.fields(f"2026-01-15 10:00:00,000 fail2ban.actions        [812]: NOTICE  [{jail}] Ban 198.51.100.7")
def hit(q, d):
    (k, v), = q.items()
    if k == "bool": return all(hit(x, d) for x in v.get("filter", [])) and not any(hit(x, d) for x in v.get("must_not", [])) and (not v.get("should") or any(hit(x, d) for x in v["should"]))
    if k == "exists": return d.get(v["field"]) is not None
    (f, x), = v.items(); return d.get(f) == x if k == "term" else {"prefix": str(d.get(f)).startswith(x)}[k]
def alarm(*events):
    docs = [d for d in events if d and all(hit(q, d) for q in Q["query"]["bool"]["filter"][1:])]; n = {k: sum(hit(a["filter"], d) for d in docs) for k, a in Q["aggregations"]["by"]["aggregations"].items()}; P = {k: n[p.split(".")[0]] for k, p in T["buckets_path"].items()}
    return bool(docs) and bool(eval(re.sub(r"params\.(\w+)", r"P['\1']", T["script"]["source"]).replace("||", "or").replace("&&", "and"), {"P": P}))
refused = D.fields(LINE % ("/x", "curl/8", "blocked"))
check("the decoder names jail and address", (ban(SLOW) or {}).get("rule.name") == "fail2ban-ban " + SLOW and ban(SLOW)["source.ip"] == "198.51.100.7")
check("one line of the slow jail raises the alarm", alarm(ban(SLOW)))
check("lines of the other jails do not", not any(alarm(ban(j)) for j in (FAST, "ai-agents", "ai-agents-errors", "ai-agents-closed", "sshd", SLOW + "er")))
check("as before: 5 refusals raise it, 4 do not", alarm(*[refused] * 5) and not alarm(*[refused] * 4))
check("the kit still has 10 monitors. Wazuh 5.0.0 allows no more", len(MS) == 10, str(len(MS)))
print("RESULT", "PASS" if not bad else f"{bad} problems"); sys.exit(bad > 0)
