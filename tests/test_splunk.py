#!/usr/bin/env python3
"""No Splunk here: evaluate each generated `where` filter in Python on the same cases as Wazuh. Checks logic and escaping, NOT that Splunk parses the search."""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import ast, configparser, glob, json, re, sys, yaml
R = HOME_DIR + "/"; src = open(R + "tests/test_wazuh5.py").read()
ns = {}; exec(src[src.index("CH = "):src.index("def raw(e)")], ns); C, X = {**ns["C"], **ns["O"]}, ns["X"] + ns["XW"]; C = {n: p for n, p in C.items() if not n.startswith("mac_")}  # macOS: covered by the Linux searches
MAP = {"userIdentity.principalId": "aws_caller", "userIdentity.type": "aws_type", "userIdentity.invokedBy": "aws_invoked", "requestParameters.roleArn": "aws_role", "objectRef.resource": "kube_resource", "objectRef.subresource": "kube_part", "user.username": "user", "properties.clientInfo": "client", "callerIpAddress": "src", "identity.claims.idtyp": "caller_kind", **{k: k for k in ("eventType", "errorMessage", "verb", "operationName", "resultType", "category")},
       "cs-user-agent": "http_user_agent", "cs-uri-query": "uri_query", "cs-uri-stem": "uri_path", "cs-method": "http_method", "cs-content-type": "http_content_type", "cs-decoy": "decoy", "cs-deny": "deny", "cs-scheme": "scheme", "sc-status": "status", "CommandLine": "process", "ParentImage": "parent_process_path", "ParentCommandLine": "parent_process", "TargetFilename": "file_path", "QueryName": "query", "User": "user", "ContainerName": "container", "cs-username": "user", "Signature": "signature", "Image": "process_path", "eventSource": "eventSource", "eventName": "eventName", "errorCode": "errorCode", "AuthenticationProtocol": "authenticationProtocol", "cs-sec-fetch-mode": "sec_fetch_mode", "cs-accept-language": "accept_language", "cs-sec-ch-ua": "sec_ch_ua"}
row = lambda e: {**(r := {MAP[k]: v for k, v in e.items() if k != "log" and not k.startswith("requestObject")}), "_raw": json.dumps(r, separators=(",", ":")), "ai_power": int(any(k.startswith("requestObject") and (v is True or str(v).startswith("/")) for k, v in e.items()))}  # _raw: the line as nginx writes it
def like(v, p): return re.fullmatch("".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in p), v or "", re.S) is not None
def substr(v, i, n=None):  # as in the real Splunk: nothing at all if the text is shorter than the part asked for
    v = v or ""
    if i < 0 and len(v) < -i: return None
    b = i - 1 if i > 0 else len(v) + i; return v[b:] if n is None else v[b:b + n]
F = {"like": like, "substr": substr, "match": lambda v, p: re.search(p.replace("{1}+", "").replace("*+", "*").replace("++", "+") if sys.version_info < (3, 11) else p, v or "") is not None, "lower": lambda v: (v or "").lower(), "len": lambda v: len(v or ""), "coalesce": lambda *a: next((x for x in a if x is not None), None)}
TOK = re.compile(r'"(?:\\.|[^"\\])*"|\bAND\b|\bOR\b|\bNOT\b|[A-Za-z_]\w*|-?\d+|>=|[(),=<>|]|\s+')
def ev(expr, e):
    out, i = [], 0
    while i < len(expr):
        m = TOK.match(expr, i)
        if not m: raise SyntaxError(f"unexpected {expr[i:i+20]!r}")
        t = m[0]; i = m.end()
        if t[0] == '"': out.append(repr(re.sub(r'\\(["\\])', r"\1", t[1:-1])))
        elif t in ("AND", "OR", "NOT"): out.append(f" {t.lower()} ")
        elif t == "=": out.append("==")
        elif t.isidentifier() and t not in F: out.append(f"E.get({t!r})")
        else: out.append(t)
    return bool(eval("".join(out), {**F, "E": e}))
def filt(s):  # text between the first "| where" and the next pipe outside quotes
    s = s.split("| where ", 1)[1]; q = False; i = 0
    while i < len(s):
        if s[i] == "\\": i += 2; continue
        if s[i] == '"': q = not q
        if s[i] == "|" and not q: break
        i += 1
    return s[:i].strip()
cp = configparser.RawConfigParser(strict=True, delimiters=("=",)); cp.optionxform = str; cp.read(R + "rules/splunk/TA-ai-attack-agents/default/savedsearches.conf")
title = {p.split("/")[-1][:-4]: yaml.safe_load(open(p))["title"] for p in glob.glob(R + "rules/sigma/*/*.yml")}
ALT = {"web_foreign_record": "asked for 3+ different records", "net_app_port_from_login": "Login goes around the web server", "waf_request_refused": "Web firewall refused 5+", "web_script_client_state_changes": "3+ state-changing", "proc_ai_shell_idiom": "driving a shell", "proc_ai_shell_comment": "attack-style comments"}; LOGINS = "AI agents - Successful login and attack signals from one address in 30 min"; bad = 0
for s in cp.sections():
    if len(s) > 100 or re.search(r"=substr\(\w+,-", cp[s]["search"]): bad += 1; print("FAIL", s, "name over 100 characters, or substr() without a check of the length")
for n, pair in C.items():
    st = [s for s in cp.sections() if (ALT[n] in s if n in ALT else s == f"AI agents - {title[n]}")]; assert len(st) == 1, (n, st)
    x = filt(cp[st[0]]["search"]); got = [ev(x, row(e)) for e in pair]; ex = [(ev(x, row(e)), k2 == "fire") for r2, k2, e in X if r2 == n]; ok = got == [True, False] and all(a == b for a, b in ex); bad += not ok
    print("ok  " if ok else "FAIL", n, got if not ok else "")
for n, f in (("proc_ai_shell_into_container", "container"), ("proc_ai_shell_over_ssh", "user")):  # these rules leave something out by this field. Splunk compares nothing with a missing field, so an event without it would be lost
    if f"{f}=coalesce({f}," not in cp[f"AI agents - {title[n]}"]["search"].split("| where ")[0]: bad += 1; print("FAIL", n, "stays silent if the field is missing:", f)
# A visitor can write "decoy":"decoy-object" or ?decoy=x into his address. Splunk makes a field out of both, so these filters must read the line itself, where nginx writes his quotes as \\"
for n in ("web_decoy_record", "web_decoy_key", "web_foreign_record", "web_half_browser"):
    x = filt(cp[next(s for s in cp.sections() if (ALT[n] in s if n in ALT else s == f"AI agents - {title[n]}"))]["search"]); e = C[n][0]; lie = {"uri_query": 'a=","decoy":"decoy-object","deny":"owner","scheme":"https","sec_ch_ua":"HeadlessChrome","decoy":"decoy-key"'}; clean = row({k: v for k, v in C[n][1].items() if k not in ("cs-decoy", "cs-deny", "cs-scheme")})
    fake = {**clean, "decoy": "decoy-object", "deny": "owner", "scheme": "https", "_raw": json.dumps({**clean, "_raw": "", **lie}, separators=(",", ":"))}; hide = {**row(e), "decoy": None, "deny": None, "scheme": None}
    if ev(x, fake) or not ev(x, hide): bad += 1; print("FAIL", n, "a visitor can write this value himself, or hide the real one")
# ---- the search that joins logins with refusals, decoys and blocks: its own conditions, run on short lists of events (seconds, source of the log, event)
q = cp[LOGINS]["search"]; W, H, IN = ns["W"], ns["H"], ns["IN"]
def arg(name):  # the condition inside name=if(CONDITION,1,0)
    s = q.split(f"{name}=if(", 1)[1]; i, depth, text = 0, 0, False
    while text or depth or s[i] != ",":
        if s[i] == "\\": i += 1
        elif s[i] == '"': text = not text
        elif not text: depth += (s[i] == "(") - (s[i] == ")")
        i += 1
    return s[:i]
COND = {k: arg(k) for k in ("login", "strong")}; ends = q.split(" by src | where ")[1].split(" | fillnull")[0]; ban = q.split("`ai_ban` | where ")[1].split(" | eval")[0]; span = 60 * int(re.search(r"time_window=(\d+)m", q)[1])
def signs(log, e):
    if log == "waf": return {"refusals": 1}
    if log == "waf-line": return {"lines": 1}  # the same firewall, but its error log
    if log == "ban": return {"strongs": int(ev(ban, {"signature": e}))}
    r = row(e); r["login"] = int(ev(COND["login"], r)); return {"logins": r["login"], "strongs": int(ev(COND["strong"], r))}
def alarm(events):
    S = [(t, signs(*x)) for t, *x in events]; return any(ev(ends, {k: sum(s.get(k, 0) for u, s in S if t - span < u <= t) for k in ("logins", "strongs", "refusals", "lines")}) for t, _ in S)
P_, R_ = H(IN()), H(IN(), ("cors", "de", "")); LOG = [  # name, alarm or not, events of one address
 ("five refusals, then login by a program", True, [*((k, "waf", 0) for k in range(5)), (900, "web", P_)]), ("login, five refusals one second later", True, [(0, "web", P_), *((1, "waf", 0) for _ in range(5))]), ("script client, log without header fields", True, [*((k, "waf", 0) for k in range(5)), (60, "web", IN("curl/8.5.0"))]),
 ("five lines in the error log, then login by a program", True, [*((k, "waf-line", 0) for k in range(5)), (900, "web", P_)]), ("three refusals that stand in both logs, then login by a program", False, [*((k, w, 0) for k in range(3) for w in ("waf", "waf-line")), (900, "web", P_)]),
 ("four refusals and a login by a program", False, [*((k, "waf", 0) for k in range(4)), (60, "web", P_)]), ("program that fetches a token, one refusal 25 minutes later", False, [(0, "web", IN("python-requests/2.32", "/auth/token")), (1500, "waf", 0)]), ("address with other capital letters, then five refusals", True, [(0, "web", H(IN(uri="/REST/User/Login"))), *((k, "waf", 0) for k in range(1, 6))]),
 ("block, then login in a real browser", True, [(0, "ban", "fail2ban-ban ai-waf"), (1200, "web", R_)]), ("login in a real browser, then a decoy", True, [(0, "web", R_), (300, "web", H(W(uri="/internal-backup-7f3a/x"), ("navigate", "de", "")))]),
 ("refusals and a wrong password", False, [(k, "waf", 0) for k in range(9)] + [(10, "web", H(IN(st=401)))]), ("only a login", False, [(0, "web", P_)]), ("only signals", False, [(0, "waf", 0), (1, "ban", "fail2ban-ban ai-waf")]),
 ("31 minutes apart", False, [(0, "waf", 0), (1860, "web", P_)]), ("block of the ssh jail", False, [(0, "ban", "fail2ban-ban sshd"), (60, "web", R_)])]
for name, want, events in LOG:
    if alarm(events) != want: bad += 1; print("FAIL login search:", name)
five = next(cp[s]["search"] for s in cp.sections() if "refused 5+" in s); five = five[five.index("| where refusals") + 8:].split(" | eval count")[0]
for a, b, want in ((5, 0, True), (0, 5, True), (4, 4, False), (3, 3, False), (5, 5, True)):
    if bool(ev(five, {"refusals": a, "lines": b})) != want: bad += 1; print("FAIL five refusals", a, b)
print(f"{len(LOG)} lists of events checked with the search for logins and attack signals")
mc = configparser.RawConfigParser(strict=True, delimiters=("=",)); mc.optionxform = str; mc.read(R + "rules/splunk/TA-ai-attack-agents/default/macros.conf"); m_bad = 0
def macro(name, line):  # the first rex of a macro on one raw log line: (address, name of the jail)
    m = re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc[name]["definition"])[1].replace("(?<", "(?P<"), line); g = m.groupdict() if m else {}; return g.get("ai_src") or g.get("ai_json"), g.get("ai_jail")
KERNEL = r"[\w:.+ -]{10,40} \S+ kernel: "  # a line that the kernel wrote, and not a visitor
lines = [(k if k != "waf-warning" else None, None if k == "waf-warning" or k.startswith("watchdog") else "203.0.113.7", v) for k, v in ns["LINE"].items()] + [x for x in ns["RAW"] if not re.match(KERNEL, x[2])]
cases = re.findall(r'match\(_raw,"((?:\\.|[^"\\])*)"\),"([^"]+)"', mc["ai_waf"]["definition"]); wafname = lambda l: next((n for p, n in cases if re.search(p, l)), {"-file": "waf-denied-upload", "-admin": "waf-denied-admin"}.get(m["ai_class"], "waf-denied") if (m := re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_waf"]["definition"])[1].replace("(?<", "(?P<"), l)) else "waf-denied")
# The structured WAF event has an nginx-generated request ID at the end of the log.
request_id_rx = next(pattern for pattern in re.findall(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_waf"]["definition"]) if "(?<request_id>" in pattern)
request_id = re.search(request_id_rx.replace("(?<", "(?P<"), ns["WAFJ"]("blocked-admin"))
if not request_id or request_id["request_id"] != "aabbccddeeff00112233445566778899":
    m_bad += 1
    print("FAIL structured administrator WAF request ID")
if "latest(request_id) as request_id" not in cp["AI agents - Administrator key or administrator login used from outside"]["search"]:
    m_bad += 1
    print("FAIL administrator alert drops its request ID when grouping")
def path(line):  # the path that ai_waf reads out of a line of ModSecurity, in two steps
    a, b = (re.compile(re.search(p, mc["ai_waf"]["definition"])[1].replace("(?<", "(?P<")) for p in (r'rex field=_raw "([^"]*\(\?<ai_rest>[^"]*)"', r'rex field=ai_rest "([^"]*)"')); m = a.search(line); m = m and b.search(m["ai_rest"]); return m and m["uri_path"]
for sig, line, (_, _, want) in ns["WAFF"]:
    if (path(line) or "").lower() != (want or ""): m_bad += 1; print("FAIL path of ai_waf", path(line), want, line[80:200])
# Splunk makes a field out of each name=value in a line. A visitor could write ai_src=192.0.2.9, so every field that a pattern fills must be emptied before
for n, d in ((n, m["definition"]) for n, m in mc.items() if "rex field=_raw \"^" in m.get("definition", "")):
    first = d.split(" | ")[1]; miss = [f for f in dict.fromkeys(re.findall(r"\(\?<(\w+)>", d)) if f"{f}=null()" not in first and f not in ("status", "reason")]
    if miss: bad += 1; print("FAIL", n, "takes over fields that a visitor can write:", miss)
for sig, ip, line in lines:
    if sig and sig.startswith("waf-denied") and wafname(line) != sig: m_bad += 1; print("FAIL signature of ai_waf", sig, wafname(line), line[:100])
    got = (macro("ai_waf", line)[0], *macro("ai_ban", line)); want = (ip, None, None) if sig and sig.startswith("waf-denied") else (None, ip, sig.split()[1]) if sig and sig.startswith("fail2ban-ban") else (None, None, None)
    k = re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_keeper"]["definition"])[1].replace("(?<", "(?P<"), line); k = k.groupdict() if k else {}; read = f"block-keeper {k['ai_word']}" if k.get("ai_word") else f"fail2ban-flush {k['ai_jail']}" if k.get("ai_jail") else None
    if read != (sig if sig and sig.startswith(("block-keeper", "fail2ban-flush")) else None): m_bad += 1; print("FAIL macro ai_keeper", sig, read, line[:100])
    k = re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_watchdog"]["definition"])[1].replace("(?<", "(?P<"), line); read = f"watchdog {k['ai_word']} {k['ai_item']}" if k else None
    if read != (sig if sig and sig.startswith("watchdog") else None): m_bad += 1; print("FAIL macro ai_watchdog", sig, read, line[:100])
    u = re.search(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', mc["ai_guard"]["definition"])[1].replace("(?<", "(?P<"), line)
    if (f"session-guard {u[1]}" if u else None) != (sig if sig and sig.startswith("session-guard") else None): m_bad += 1; print("FAIL macro ai_guard", sig, u and u[1], line[:100])
    if got != want: m_bad += 1; print("FAIL macro", sig, got, line[:100])
print(f"{len(lines) - m_bad}/{len(lines)} raw log lines read correctly by the macros ai_waf, ai_ban, ai_keeper, ai_watchdog and ai_guard")
# one server, one account: an alert for the application must not keep back the alert for an SSH account that calls the same port on 127.0.0.1
fcases = re.findall(r'match\(_raw,"([^"]+)"\),"([^"]+)"', mc["ai_firewall"]["definition"]); words = re.findall(r'"([a-z-]+)"', mc["ai_firewall"]["definition"].split("|")[0])
for sig, line in [(s, l) for s, _, l in ns["RAW"] if re.match(KERNEL, l)]:  # both steps: the words of the search, then the text of the signature
    got = next((n for p, n in fcases if re.search(p, line)), None) if any(re.search(rf"(?<![\w-]){w}(?![\w-])", line) for w in words) else None
    if got != sig: bad += 1; print("FAIL macro ai_firewall", sig, got, line[:90])
fw = cp["AI agents - Server tried a blocked outbound connection"]; line = "Jan 14 10:06:54 web1 kernel: egress-blocked  IN= OUT=lo  SRC=127.0.0.1 DST=127.0.0.1 PROTO=TCP SPT=40000 DPT=443 UID=1500 GID=1500 MARK=0x0"
if not {"host", "user"} <= set(fw["alert.suppress.fields"].split(",")) or "127." in fw["search"] or re.search(re.search(r'rex field=_raw "([^"]*)"', mc["ai_firewall"]["definition"])[1].replace("(?<", "(?P<"), line)["ai_uid"] != "1500": bad += 1; print("FAIL the search for blocked connections mixes servers or accounts, or leaves out 127.0.0.1")
if "\\'" in "".join(m["definition"] for m in mc.values() if "definition" in m): bad += 1; print("FAIL a macro has a backslash before a quote: Splunk cannot read it")
# the test in a real Splunk needs somebody to start it. So its events are built here too: a signature without a real log line, or a search that no event tests, fails at once
sys.path[:0] = [R + "tools", R + "tests"]; gaps = []
try: import splunk_cases as live; gaps = live.check(); print(f"{len(live.EV)} events for {len(live.SEARCHES)} searches are ready for the test in a real Splunk (tests/test_splunk_live.py)")
except Exception as e: gaps = [f"the events for tests/test_splunk_live.py cannot be built. {e if type(e).__name__ == 'NoLine' else repr(e)}"]
for x in gaps: m_bad += 1; print("FAIL", x)
# ---- the two searches that count for one account. Their own patterns and limits, run on the events for the real Splunk. This is not Splunk: it checks the counting, not the language
def account(part):
    q = next(cp[s]["search"] for s in cp.sections() if part in s); un = lambda s: re.sub(r'\\(["\\])', r"\1", s); acct = un(re.search(r'rex field=_raw "((?:\\.|[^"\\])*)"', q)[1]).replace("(?<", "(?P<")
    cut, star = re.search(r'obj=replace\(uri_path,"([^"]*)",', q)[1], re.search(r'route=replace\(obj,"([^"]*)","[*]"\)', q)[1]; ends = q.split(" route | where ")[-1].split(" by ai_acct dest | where ")[-1].split(" | eval")[0]; first = filt(q) if " | eval ai_acct=null()" in q.split("| where ")[1] else 'status>=200 AND status<300'; sums = {}
    for name, _, f, line, _ in live.EV:
        if f not in ("nginx.json", "waf.json"): continue
        j = json.loads(line); m = re.search(acct, line); p = j["uri"]
        if not m or not re.search("[0-9]", p) or not ev(first, {**j, "_raw": line}): continue
        o = re.sub(cut, r"\1", p); g = sums.setdefault((m[1], re.sub(star, "*", o) if " by ai_acct dest route" in q else ""), {"names": set(), "obj": set(), "changed": set(), "src": set()}); g["names"].add(name); g["obj"].add(o); g["src"].add(j["src_ip"]); g["changed"] |= {o} if j["method"] in ("DELETE", "PUT", "PATCH") else set()
    return {n for g in sums.values() for n in g["names"] if ev(ends, {"records": len(g["obj"]), "changes": len(g["changed"])})}, max((len(g["src"]) for g in sums.values()), default=0)
if not gaps:
    for part in (live.REC3, live.REC100):
        got, many = account(part); names = {x[0] for x in live.EV if x[0] in live.SEEN[part] or x[0].startswith(("deny-", "read-", "change-"))}; print(f"account search, {part}: {len(got)} of {len(live.SEEN[part])} accounts found, {len(names - live.SEEN[part])} others stay silent, up to {many} addresses for one account")
        if got != live.SEEN[part] or many < 3: bad += 1; print("FAIL", part, got ^ live.SEEN[part])
print(f"{len(C) - bad}/{len(C)} filters behave like the Sigma rule; enabled by default:", sum(cp[s].get("disabled") != "1" for s in cp.sections())); sys.exit(bad + m_bad > 0)
