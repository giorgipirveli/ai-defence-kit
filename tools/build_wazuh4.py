#!/usr/bin/env python3
"""Builds the rules for Wazuh 4 (classic XML) from the Sigma rules: rules/wazuh4/ai-attack-agents.xml

  python3 tools/build_wazuh4.py

tests/test_wazuh4.py --live sends every test event of the kit as a real log line through the real engine of Wazuh 4.
Wazuh 4 has its own ways. Each was measured with version 4.14.12, and this program follows them:
  - "status", "user" and some other names are fixed. A rule that asks for them with <field> stops the whole manager at its start. They have their own tag.
  - A rule with negate="yes" never matches when the field is MISSING. So a "not" becomes two rules: the field has another value, or the log line does not hold the field.
  - One event gives ONE alert: the first rule that fits, high levels first. So an event with several signs shows the strongest one.
  - A list of objects (containers in Kubernetes, questions of DNS) arrives as one text.
  - A counting rule (frequency) sees only events that raised a rule of level 1 or more, and has more traps: see COUNTS.
  - The rules that come with Wazuh stand first. Our rules hang below them where they would take the event away (Suricata, AWS, firewall lines). noalert="1" lets an event go on if none of our rules fits."""
import glob, json, os, re, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from sigma_eval import Rule, fast; from build_wazuh5 import NO_PARENT
GROUPS = ("web", "host", "cloud", "network"); BASE, SIZE, MOST = 108000, 75, 8  # the first 80 numbers: the parents. Then 75 numbers for each alert, they stay the same in later versions: numbers.json. There is room for 159 alerts, up to 119999
LEVEL = {"high": 12, "medium": 8, "low": 4}; FIXED = {"status", "user", "url", "id", "action", "protocol", "data", "extra_data", "srcuser", "dstuser", "srcip", "dstip", "srcport", "dstport", "system_name", "hostname", "program_name", "location"}
WEB = {"cs-uri-stem": "uri", "cs-uri-query": "args", "cs-user-agent": "ua", "sc-status": "status", "cs-method": "method", "cs-content-type": "content_type", "cs-accept-language": "accept_language", "cs-sec-ch-ua": "sec_ch_ua", "cs-sec-fetch-mode": "sec_fetch_mode", "cs-scheme": "scheme", "cs-username": "user", "cs-decoy": "decoy", "cs-deny": "deny"}
HOST = {"CommandLine": ["proc.cmdline"], "Image": ["proc.exepath"], "ParentImage": ["proc.pexepath"], "ParentCommandLine": ["proc.pcmdline"], "TargetFilename": ["fd.name", "evt.arg.newpath", "fs.path.target"], "User": ["user.name"], "ContainerName": ["container.name"]}
# Windows: events of Sysmon (1: a program starts, 11: a new file) and of the security log (4688). Wazuh 4 writes every backslash two times and \\" for a quote. Measured with real events in the queue of 4.14.12: a rule with one backslash loads well and never finds anything. < > and & stay &lt; &gt; and &amp; there
WINDOWS = {"CommandLine": ["commandLine"], "Image": ["image", "newProcessName"], "ParentImage": ["parentImage", "parentProcessName"], "ParentCommandLine": ["parentCommandLine"], "TargetFilename": ["targetFilename"], "User": ["user"]}
SHARED = (*NO_PARENT, "proc_decoy_account")  # rules for programs that make sense on Windows too, the same ones as in Wazuh 5. Here they get a second set of rules: windows_ and the name
THERE = {"verb", "eventName", "eventSource", "userIdentity.type", "user.username", "category", "operationName", "output_fields.proc.cmdline", "output_fields.proc.exepath", "output_fields.user.name", "output_fields.container.name", "rule", "alert.signature", "win.eventdata.commandLine"}  # these stand in every line of their log
FALCO = {"ssh-shell-without-terminal": "AISOC shell without a terminal over SSH", "log-tampering": "AISOC protected log removed or changed", "log-cleared": "AISOC log removed or changed", "settings-changed": "AISOC protection settings removed or changed", "start-entry-changed": "AISOC start entry removed or changed", "account-changed": "AISOC account or right removed or changed", "service-environment-read": "AISOC environment of a service read",
         "container-shell-from-outside": "AISOC shell started from outside in a listed container", "app-port-from-login": "AISOC application port used from a login"}
LATER = {"falco_events_lost": "it compares two numbers"}  # alerts that Wazuh 4 cannot calculate
# parents: (number, what stands in the rule). "LOG" is the whole line
PARENTS = {"web": [(1, '<decoded_as>json</decoded_as><field name="uri_decoded" type="pcre2">.</field>'), (2, '<decoded_as>json</decoded_as><field name="sec_fetch_mode" type="pcre2">(?s).*</field><field name="ua" type="pcre2">(?s).*</field>')],
           "falco": [(5, '<decoded_as>json</decoded_as><field name="rule" type="pcre2">^AISOC </field>')], "guard": [(6, '<decoded_as>json</decoded_as><field name="program" type="pcre2">^aisoc-session-guard\\z</field>')],
           "aws": [(10, '<decoded_as>json</decoded_as><field name="eventSource" type="pcre2">[.]amazonaws[.]com\\z</field><field name="eventName" type="pcre2">.</field>')], "aws4": [(11, '<if_sid>80200</if_sid><field name="aws.eventName" type="pcre2">.</field>')],
           "k8s": [(12, '<decoded_as>json</decoded_as><field name="apiVersion" type="pcre2">^audit[.]k8s[.]io/</field>')], "azure": [(13, '<decoded_as>json</decoded_as><field name="operationName" type="pcre2">.</field><field name="category" type="pcre2">.</field>')],
           "win": [(14, '<if_sid>61603</if_sid><field name="win.eventdata.commandLine" type="pcre2">.</field>'), (15, '<if_sid>60103</if_sid><field name="win.system.eventID" type="pcre2">^4688\\z</field><field name="win.eventdata.commandLine" type="pcre2">.</field>')], "winfile": [(16, '<if_sid>61613</if_sid><field name="win.eventdata.targetFilename" type="pcre2">.</field>')],
           "eve": [(20, '<if_sid>86600, 86603</if_sid><field name="event_type" type="pcre2">^(?:alert|dns)\\z</field>'), (21, '<decoded_as>json</decoded_as><field name="event_type" type="pcre2">^(?:alert|dns)\\z</field>')],
           "waf": [(30, '<if_sid>31300, 31301, 30100</if_sid><match type="pcre2">^(?:[0-9/]{10} [0-9:]{8} )?\\[\\w+\\] \\d+#\\d+: \\*\\d+ \\[client [0-9A-Fa-f.:]+\\] ModSecurity: Access denied with code \\d+ </match>'), (31, '<match type="pcre2">^(?:[0-9/]{10} [0-9:]{8} )?\\[\\w+\\] \\d+#\\d+: \\*\\d+ \\[client [0-9A-Fa-f.:]+\\] ModSecurity: Access denied with code \\d+ </match>')],
           "kernel": [(32, '<if_sid>4100</if_sid><program_name type="pcre2">^kernel\\z</program_name><match type="pcre2">^(?:\\[ *[0-9.]+\\] )?(?:egress-blocked|app-port-blocked)[a-z-]* +IN=</match>'), (33, '<program_name type="pcre2">^kernel\\z</program_name><match type="pcre2">^(?:\\[ *[0-9.]+\\] )?(?:egress-blocked|app-port-blocked)[a-z-]* +IN=</match>')],
           "f2b": [(34, '<match type="pcre2">^[0-9-]{10} [0-9:,]{12} fail2ban[.]actions +\\[\\d+\\]: NOTICE +\\[</match>'), (35, '<match type="pcre2">^\\s*\\[\\d+\\]: NOTICE +\\[</match>')], "keeper": [(36, '<match type="pcre2">^[0-9TZ:-]{20} ai-block-keeper [a-z-]+ </match>')], "watchdog": [(37, '<program_name type="pcre2">^ai-watchdog\\z</program_name><match type="pcre2">^ai-watchdog-[a-z]+ item=</match>')]}
# Alarms that count. Numbers 108040 to 108079. Measured with Wazuh 4.14.12:
#   <different_field> compares only with the LAST event: seven times A and then B is "different". So these alarms say "10+ requests", not "10 different ones", and one thing alone, again and again, raises none.
#   <if_matched_group> counts an event once for EACH parent of its rule, so twice or more. <if_matched_sid> counts right, but takes one rule. An alert with several rules gets one more rule below them that joins them.
#   Without <if_sid> a counting rule also fires on any other event with the same address.
NUMBERED = "(?i)(?:/|%2f)(?:[0-9]|%3[0-9]){1,12}(?:/|%2f|[.]|%2e|;[^/;]*+)*+\\z"  # a page that ends with a number: one record. "*+" never goes back: else a long row of ; would keep the server busy for hours. %31 is 1 for the server, and /1/, /1/. and /1;a are /1
PROGRAMS = "(?i)^(?:curl/|python-|python/|go-http-client/|wget/|axios/|node-fetch|node\\z|okhttp/|mozilla/5[.]0\\z)| aiohttp/|headless"
RECORD = f'<status type="pcre2">^2</status><field name="method" type="pcre2">^GET\\z</field><field name="uri" type="pcre2">{NUMBERED}</field>'
# A program gives its name, or it calls itself a browser and does not send what every browser sends (BARE and RUNTIME of tools/build_sigma.py)
COUNTED = [(40, "count_record", [1], RECORD + f'<field name="ua" type="pcre2">{PROGRAMS}</field>', "A program read a page that ends with a number"),
           (44, "count_record", [1, 2], RECORD + '<field name="accept_language" type="pcre2">^\\z</field><field name="sec_ch_ua" type="pcre2">^\\z</field><field name="sec_fetch_mode" type="pcre2">^\\z</field>', "A program read a page that ends with a number"),
           (45, "count_record", [1, 2], RECORD + '<field name="accept_language" type="pcre2">^[*]\\z</field><field name="sec_ch_ua" type="pcre2">^\\z</field>', "A program read a page that ends with a number"),
           (41, "count_call", [5], '<field name="output_fields.proc.cmdline" type="pcre2">^(?:/usr/bin/)?(?:curl|wget) </field>', "A login called curl or wget")]
LOGIN = ("web_login_script_client", "web_login_without_browser_headers")  # two rules name a login by a program
# The decoder of Wazuh takes the FIRST "client: " of the error log as the address, in small or capital letters. A visitor can write one into his request, and it stands before the real one. nginx cuts a line after 2,048 signs, and then the real one can be missing.
# Only [client ...] at the beginning cannot be chosen. So a line counts only if the first "client: " names the same address. Anything else behind a "client:" raises an alert of its own, except a piece at the very end, where nginx cut the line. NAXSI_FMT: another decoder of Wazuh takes the address behind it
LINES = [(42, 4, "waf_line", r"(?is)^(?!.*naxsi_fmt:)(?:(?!client: ).)*?\[client ([0-9a-f.:]+)\](?:(?!client: ).)*client: \1, ", None), (43, 8, "waf_false_address", r"(?is)^(?:(?!\[client ).)*\[client ([0-9a-f.:]+)\].*(?:client:(?! \1, )(?! ?\S*\z)|naxsi_fmt:)", "Web firewall refused a request that holds a false address: trust only the address at the beginning of the line")]
# "Attack signs" for the alarm 61: an event has one alert, so a refused request with an attack text raises the alert for the text, and nobody counts it as a refusal
SIGNS = ("web_scanner_user_agent", "web_script_client_attack_payload", "web_attack_text_in_agent", "web_attack_text_not_refused", "web_upload_program")
USER, COMMAND = "output_fields.user.name output_fields.container.name", "output_fields.proc.cmdline"  # one user in one container ("host": outside of containers)
# (number, title, how many, seconds, what counts: the name of a Sigma rule or of a silent rule, what must be the same, what must differ, the Sigma rules of the last event if it is another one)
# sudo, sh -c and bash -c write one command two or three times. Wazuh 5 compares only the end of a command, Wazuh 4 cannot. So the two alarms about the style of commands ask for more here: 6 and not 4, 4 and not 2
COUNTS = [(50, "AI agent is driving a shell: 6+ agent-style commands by one user in 10 minutes", 6, 600, "proc_ai_shell_idiom", USER, COMMAND, None),
          (51, "AI attack-style comments: 4+ commands that start with a comment by one user in 10 minutes", 4, 600, "proc_ai_shell_comment", USER, COMMAND, None),
          (52, "Scripting client: 3+ state-changing requests from one address in 15 minutes", 3, 900, "web_script_client_state_changes", "src_ip", None, None),
          (53, "Web firewall refused 5+ requests from one address in 10 minutes", 5, 600, "waf_json", "src_ip", None, None),
          (54, "Web firewall refused 5+ requests from one address in 10 minutes (error log)", 5, 600, "waf_line", "srcip", None, None),
          (55, "Many web calls from one login: 10+ curl or wget commands by one user in 3 minutes", 10, 180, "count_call", USER, COMMAND, None),
          (56, "Login goes around the web server: 5+ commands to the application port by one user in 10 minutes", 5, 600, "net_app_port_from_login", USER, COMMAND, None),
          (57, "One account asked 3+ times for records of somebody else in 24 hours", 3, 86400, "web_foreign_record", "acct", "uri", None),
          (58, "A program reads many records: 10+ pages with a number from one address in 10 minutes", 10, 600, "count_record", "src_ip", "uri", None),
          (59, "Login by a program after the web firewall refused 5+ requests from the same address in 30 minutes", 2, 1800, "waf_burst", "src_ip", None, LOGIN),
          (60, "Login by a program after a decoy page was opened from the same address in 30 minutes", 2, 1800, "web_decoy_path", "src_ip", None, LOGIN),
          (61, "Login by a program after an attack text or a scanner from the same address in 30 minutes", 2, 1800, "attack_sign", "src_ip", None, LOGIN)]
# 59 and 60: the last event is of another kind. That works only with <if_matched_group>. One earlier event is enough for them, so it does no harm that it counts twice. 59 waits for the alarm 53
JOIN = 70  # numbers of the rules that join the rules of one alert
def counting(rules, info):
    """(XML of the silent, joining and counting rules, {number of a joining rule: (level, name)})"""
    ids = {}; out = []; joined = {}
    for r in rules: r[1] and ids.setdefault(r[3], []).append(r)
    for i, n, up, body, title in COUNTED: out.append(f'<rule id="{BASE + i}" level="1"><if_sid>{", ".join(str(BASE + p) for p in up)}</if_sid>{body}<description>AI agent defence kit, only counted: {title}</description><group>ai_{n},</group></rule>'); ids.setdefault(n, []).append((BASE + i, 1, "AI agent defence kit, only counted: " + title))
    refused = ids["waf_request_refused"]; ids["waf_json"] = [r for r in refused if 'name="waf"' in r[5]]; text = [r for r in refused if r not in ids["waf_json"]]; mitre = lambda n: f'<mitre>{"".join(f"<id>{t}</id>" for t in info[n])}</mitre>' if info.get(n) else ""
    if len(ids["waf_json"]) != 1 or len(text) != 1: raise SystemExit("STOPPED: the alert for a refusal of the web firewall has other rules than before. Look at LINES")
    for i, level, n, pat, title in LINES: out.append(f'<rule id="{BASE + i}" level="{level}"><if_sid>{text[0][0]}</if_sid><match type="pcre2">{pat}</match><description>{title or text[0][2]}</description>{mitre("waf_request_refused")}<group>ai_{n},ai_waf_request_refused,</group></rule>'); ids[n] = [(BASE + i,)]; joined[BASE + i] = (level, "waf_request_refused")
    first = len(joined)
    for n in dict.fromkeys(x for c in COUNTS for x in (c[4],) if not c[7]):
        if len(ids[n]) > 1:
            i = BASE + JOIN + len(joined) - first; _, level, title, *_ = ids[n][0]; joined[i] = (level, n)
            out.append(f'<rule id="{i}" level="{level}"><if_sid>{", ".join(str(r[0]) for r in ids[n])}</if_sid><description>{re.sub("[<>&]", "", title)}</description>{mitre(n)}<group>ai_{n},</group></rule>'); ids[n] = [(i,)]
    if len(joined) - first > 9: raise SystemExit("STOPPED: too many joining rules, no number is left")
    for i, title, n, sec, what, same, other, last in COUNTS:
        burst = "ai_waf_burst," if i == 53 else ""
        out.append(f'<rule id="{BASE + i}" level="{11 if last else 10}" frequency="{n}" timeframe="{sec}"><if_sid>{", ".join(str(x[0]) for y in (last or [what]) for x in ids[y])}</if_sid>' + (f"<if_matched_group>ai_{what}</if_matched_group>" if last else f"<if_matched_sid>{ids[what][0][0]}</if_matched_sid>") + ("<same_srcip />" if same == "srcip" else "".join(f"<same_field>{x}</same_field>" for x in same.split())) + (f"<different_field>{other}</different_field>" if other else "") + f"<description>{title}</description><group>ai_counting,{burst}</group></rule>")
    return out, joined
def esc(t): return re.sub(r"[^\w /:=,;%@#~'\-]", lambda m: "\\" + m[0] if m[0] not in '<>&"' else f"\\x{ord(m[0]):02x}", t)
def one(mods, v, inner=None):
    """One value of Sigma as a pattern. inner: the value stands as "name":"value" in a text"""
    v = "true" if v is True else str(v)
    if "re" in mods: return fast(v)
    a, z = (f'"{inner}":\\s*"', '"') if inner else ("^", "\\z")
    if "contains" in mods: return (a + '[^"]*' if inner else "") + esc(v)
    if "startswith" in mods: return a + esc(v)
    if "endswith" in mods: return (a + '[^"]*' if inner else "") + esc(v) + z
    return a + "".join({"*": ".*", "?": "."}.get(p, esc(p[1:] if p in ("\\*", "\\?") else p)) for p in re.split(r"(\\[*?]|[*?])", v)) + z
def pattern(mods, values, inner=None):
    vals = values if isinstance(values, list) else [values]; flag = "(?s:" if "re" in mods else "(?si:"  # Sigma ignores the case of a text, but not of a pattern
    return flag + ("\\A" + "".join(f"(?=.*(?:{one(mods, v, inner)}))" for v in vals) if "all" in mods else "|".join(one(mods, v, inner) for v in vals)) + ")"
WAF = r"^[^`]{0,130}\] ModSecurity: Access denied with code \d+ \(phase \d\)[.] Matched \"Operator `Rx' with parameter `\(\?#"  # only the firewall itself writes this part. Behind it stand texts of the visitor
def signature(mods, v):
    """The kit gives some log lines a name (field Signature). Here the same signs of the line itself: (log, field, pattern)"""
    end = "" if "startswith" in mods else None
    if v in FALCO: return "falco", "rule", f"^{esc(FALCO[v])}\\z"
    if v.startswith("AISOC "): return "eve", "alert.signature", "(?i)^" + esc(v) + ("" if "startswith" in mods else "\\z")
    a, _, b = v.partition(" ")
    if a == "session-guard": return "guard", "action", f"^{esc(b)}\\z"
    if a == "fail2ban-ban": return "f2b", "LOG", rf"^[^\[]*\[\d+\]: NOTICE +\[{esc(b)}[^\]]*\] Ban [0-9A-Fa-f.:]+\s*\z"
    if a == "fail2ban-flush": return "f2b", "LOG", rf"^[^\[]*\[\d+\]: NOTICE +\[{esc(b)}[^\]]*\] Flush ticket"
    if a == "block-keeper": return "keeper", "LOG", f"^.{{20}} ai-block-keeper {esc(b)}" + ("" if end == "" else " ")
    if a == "watchdog": return "watchdog", "LOG", f"^ai-watchdog-{esc(b.strip())} item="
    if v == "egress-blocked": return "kernel", "LOG", "egress-blocked(?!-cloud-keys)[a-z-]* +IN="
    if v in ("egress-blocked-cloud-keys", "app-port-blocked"): return "kernel", "LOG", esc(v) + " +IN="
    if v.startswith("waf-denied"): return "waf", "LOG", {"waf-denied": "ModSecurity: Access denied", "waf-denied-admin": WAF + r"admin-(?:key|login)\)", "waf-denied-upload": WAF + r"upload-attack\)"}[v]
    raise SystemExit(f"STOPPED: nobody has told tools/build_wazuh4.py where the signature {v!r} comes from")
def places(kind, key, values):
    """One field of Sigma: [(log, name of the field in Wazuh 4, pattern)]. More than one: any of them"""
    f, *mods = key.split("|")
    if f == "Signature": return [signature(mods, v) for v in (values if isinstance(values, list) else [values])] + ([("web", "waf", "^blocked-file\\z")] if values == "waf-denied-upload" else [("web", "waf", "^blocked\\z")] if values == "waf-denied" else [("web", "waf", "^blocked-admin\\z")] if values == "waf-denied-admin" else [])
    if f == "QueryName": return [("eve", "dns.rrname", pattern(mods, values)), ("eve", "dns.queries", pattern(mods, values, "rrname"))]
    if kind == "web":
        if f not in WEB: raise SystemExit(f"STOPPED: the web field {f} has no name in Wazuh 4 yet")
        return [("web", WEB[f], pattern(mods, values))]
    if kind == "host":
        if f not in HOST: raise SystemExit(f"STOPPED: the host field {f} has no name in Wazuh 4 yet")
        return [("falco", "output_fields." + n, pattern(mods, values)) for n in HOST[f]]
    if kind in ("win", "winfile"):
        if f not in WINDOWS: raise SystemExit(f"STOPPED: the Windows field {f} has no name in Wazuh 4 yet")
        p = pattern(mods, values); p = p if "re" in mods else p.replace("\\\\", "\\\\{1,2}").replace("\\x22", "\\\\?\\x22").replace("\\x26", "\\x26(?:amp;)?").replace("\\x3c", "(?:\\x3c|\\x26lt;)").replace("\\x3e", "(?:\\x3e|\\x26gt;)"); return [(kind, "win.eventdata." + n, p) for n in WINDOWS[f]]
    if m := re.fullmatch(r"(.*[.](?:containers|initContainers|ephemeralContainers))[.]securityContext[.]privileged", f): return [("", m[1], r'"privileged":\s*true')]
    if m := re.fullmatch(r"(.*[.]volumes)[.]hostPath[.]path", f): return [("", m[1], r'"hostPath":\s*\{[^{}]*"path":\s*"/')]
    return [("", f, pattern(mods, values))]
# ---------- the condition: a list of ways, each a set of (log, field, pattern, not)
def both(a, b):
    out = []
    for x in a:
        for y in b:
            if not any((*k[:3], not k[3]) in x for k in y): out.append(x | y)
    return out
def least(ways):
    """Without doubles. Two ways that differ only in the pattern for one field become one way"""
    ways = list(dict.fromkeys(ways)); ways = [w for w in ways if not any(o < w for o in ways)]; i = 0
    while i < len(ways):
        for j in range(i + 1, len(ways)):
            a, b = ways[i] - ways[j], ways[j] - ways[i]
            if len(a) == len(b) == 1 and (x := next(iter(a)))[:2] == (y := next(iter(b)))[:2] and not x[3] and not y[3]:
                ways[i] = (ways[i] & ways[j]) | {(*x[:2], f"{x[2]}|{y[2]}", False)}; del ways[j]; break
        else: i += 1
    return ways
def no(kind, lit):
    """not (field has this value): another value, or the field is missing"""
    log, f, p, _ = lit; out = [frozenset([(log, f, p, True)])]
    if f not in THERE and log != "web" and f != "LOG": out.append(frozenset([(log, "LOG", '"' + esc(f.removeprefix("output_fields.") if log == "falco" else f.split(".")[-1]) + '":', True)]))
    return out
def selection(kind, sel):
    ways = [frozenset()]
    for key, values in sel.items(): ways = both(ways, [frozenset([(*p, False)]) for p in places(kind, key, values)])
    return ways
def tree(cond):
    t = re.findall(r"\w+|[()]", cond); i = 0
    def take():
        nonlocal i; i += 1; return t[i - 1]
    def atom():
        x = take()
        if x == "not": return ("not", atom())
        if x == "(": e = level("or"); take(); return e
        return ("sel", x)
    def level(op):
        e = [level("and") if op == "or" else atom()]
        while i < len(t) and t[i] == op: take(); e.append(level("and") if op == "or" else atom())
        return (op, *e) if len(e) > 1 else e[0]
    return level("or")
def ways(kind, n, sel, neg=False):
    if n[0] == "not": return ways(kind, n[1], sel, not neg)
    if n[0] == "sel":
        w = selection(kind, sel[n[1]])
        if not neg: return w
        out = [frozenset()]
        for way in w: out = least(both(out, [x for lit in sorted(way) for x in no(kind, lit)]))
        return out
    parts = n[1:]; join = (n[0] == "and") != neg; out = [frozenset()] if join else []
    for p in parts: out = least(both(out, ways(kind, p, sel, neg))) if join else out + ways(kind, p, sel, neg)
    return least(out)
def positive(n, neg=False):
    """"not" stands only before single selections"""
    if n[0] == "not": return positive(n[1], not neg)
    if n[0] == "sel": return ("not", n) if neg else n
    return ({"and": "or", "or": "and"}[n[0]] if neg else n[0], *[positive(p, neg) for p in n[1:]])
def few(kind, n, sel):
    """The ways of this part, or None if they are more than MOST"""
    if n[0] in ("sel", "not"): w = ways(kind, n, sel); return w if len(w) <= MOST else None
    out = [frozenset()] if n[0] == "and" else []
    for p in n[1:]:
        w = few(kind, p, sel)
        if w is None or n[0] == "and" and len(out) * len(w) > 40: return None
        out = least(both(out, w) if n[0] == "and" else out + w)
    return out if len(out) <= MOST else None
def tag(lits):
    """The conditions of one rule. Wazuh 4 glues two <match> or two <status> of one rule together to ONE text, so these become one pattern"""
    out, one_tag = [], {}
    for _, f, p, neg in sorted(lits, key=lambda x: (x[3], x[1], x[2])):
        p = re.sub('[<>&]', lambda m: f"\\x{ord(m[0]):02x}", p)
        if f == "LOG" or f in FIXED: one_tag.setdefault(f, []).append((p, neg))
        else: out.append(f'<field name="{f}" type="pcre2"' + (' negate="yes"' if neg else "") + f'>{p}</field>')
    for f, L in one_tag.items():
        t = "match" if f == "LOG" else f
        if len(L) == 1: p, neg = L[0]; out.insert(0, f'<{t} type="pcre2"' + (' negate="yes"' if neg else "") + f'>{p}</{t}>')
        else: out.insert(0, f'<{t} type="pcre2">(?s)\\A' + "".join(("(?!" if neg else "(?=") + ("(?:" if p[:1] == "^" else ".*(?:") + p.removeprefix("^") + "))" for p, neg in L) + f'</{t}>')
    return "".join(out)
def build():
    """[(number, level, title, name of the Sigma rule, parents, conditions)] and {title: why it is not here}. A step of a chain has the level None: it never alerts"""
    file = H + "/rules/wazuh4/numbers.json"; numbers = json.load(open(file)) if os.path.exists(file) else {}; out, left, todo = [], {}, []
    for g in GROUPS:
        for p in sorted(glob.glob(f"{H}/rules/sigma/{g}/*.yml")): todo.append((g, os.path.basename(p)[:-4], Rule(p)))
    for p in sorted(glob.glob(f"{H}/rules/sigma/windows/*.yml")): r = Rule(p); todo.append(("winfile" if r.d["logsource"]["category"] == "file_event" else "win", os.path.basename(p)[:-4], r))
    todo += [("win", "windows_" + n, Rule(f"{H}/rules/sigma/host/{n}.yml")) for n in SHARED]
    for g, n, r in todo:
        if n not in numbers and n not in LATER: numbers[n] = max(numbers.values(), default=0) + 1
    for g, n, r in todo:
        title = r.d["title"]
        if n in LATER: left[title] = LATER[n]; continue
        first = BASE + 5 + numbers[n] * SIZE; free = iter(range(first, first + SIZE)); level = LEVEL[r.d["level"]]
        def rule(way, parents, last, log):
            L = {x[0] for x in way if x[0]} or {log}
            if len(L) > 1: return []  # two logs at the same time: never in one line
            try: i = next(free)
            except StopIteration: raise SystemExit(f"STOPPED: {n} needs more than {SIZE} rules") from None
            out.append((i, level if last else None, title, n, parents or [BASE + x for x, _ in PARENTS[next(iter(L))]], tag([(a, "aws." + f if log == "aws4" and f != "LOG" else f, p, x) for a, f, p, x in way]))); return [i]
        def chain(node, parents, last, log):
            """Rules for this part below the parents. Gives the numbers under which the next part hangs"""
            w = few(g, node, r.sel)
            if w is not None: return [i for x in w for i in rule(x, parents, last, log)]
            if node[0] == "or": return [i for p in node[1:] for i in chain(p, parents, last, log)]
            if node[0] == "sel": return [i for x in ways(g, node, r.sel) for i in rule(x, parents, last, log)]
            if node[0] == "not":  # no part of the "not" may be true: one step for each
                steps = [least([x for lit in sorted(way) for x in no(g, lit)]) for way in selection(g, r.sel[node[1][1]])]
                for k, step in enumerate(steps): parents = [i for x in step for i in rule(x, parents, last and k == len(steps) - 1, log)]
                return parents
            parts = sorted(node[1:], key=lambda p: (p[0] == "not", len(few(g, p, r.sel) or range(99))))
            for k, p in enumerate(parts): parents = chain(p, parents, last and k == len(parts) - 1, log)
            return parents
        for log in ({"aws": ["aws", "aws4"], "k8s": ["k8s"], "azure": ["azure"]}.get(n.split("_")[0], ["aws", "aws4"]) if g == "cloud" else [None]): chain(positive(tree(r.d["detection"]["condition"])), None, True, log)
    return out, left, numbers
def order(rules):
    """A rule must stand behind the rules that it hangs below. In front: high levels, because the first rule that fits wins"""
    top = {}
    for r in rules: top[r[3]] = max(top.get(r[3], 0), r[1] or 0)
    return sorted(rules, key=lambda r: (-top[r[3]], r[0]))
def techniques():
    out = {os.path.basename(p)[:-4]: [t[7:].upper() for t in Rule(p).d.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)] for p in glob.glob(H + "/rules/sigma/*/*.yml")}
    return {**out, **{"windows_" + n: out[n] for n in SHARED}}
def write():
    rules, left, numbers = build(); os.makedirs(H + "/rules/wazuh4", exist_ok=True)
    info = techniques()
    x = ['<!-- AI agent defence kit: rules for Wazuh 4, built by tools/build_wazuh4.py. Do not change this file: change tools/build_sigma.py. How to install: docs/install-wazuh4.md -->', '<group name="ai_attack_agents,">']
    x += [f'  <rule id="{BASE + i}" level="0" noalert="1">{body}<description>AI agent defence kit: {name}</description></rule>' for name, L in PARENTS.items() for i, body in L]
    top = {r[3]: r[1] for r in rules if r[1]}  # a step has the level of its alert: Wazuh looks at high levels first, and at level 0 before all others
    for i, lv, title, n, parents, cond in order(rules):
        m = "".join(f"<id>{t}</id>" for t in info[n]) if lv else ""; title = re.sub("[<>&]", "", title)
        x.append(f'  <rule id="{i}" level="{lv or top[n]}"' + ("" if lv else ' noalert="1"') + f'><if_sid>{", ".join(map(str, parents))}</if_sid>{cond}<description>{title if lv else "Step of: " + title}</description>' + (f"<mitre>{m}</mitre>" if m else "") + f'<group>ai_{n}{"" if lv else "_step"},{"ai_attack_sign," if lv and n in SIGNS else ""}</group></rule>')
    x += ["  " + r for r in counting(rules, info)[0]]
    open(H + "/rules/wazuh4/ai-attack-agents.xml", "w", encoding="utf-8").write("\n".join(x) + "\n</group>\n"); json.dump(numbers, open(H + "/rules/wazuh4/numbers.json", "w"), indent=0, sort_keys=True)
    alerts = {r[2] for r in rules if r[1]}; print(f"{len(rules)} rules of Wazuh 4 for {len(alerts)} alerts and {len(COUNTS)} counting alarms written to rules/wazuh4" + (f". Not possible there: {', '.join(left)}" if left else "")); return rules, left
if __name__ == "__main__": write()
