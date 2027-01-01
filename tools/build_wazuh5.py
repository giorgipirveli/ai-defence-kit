#!/usr/bin/env python3
"""Convert rules/sigma to Wazuh 5 content (rules/wazuh5/bundle.json). tools/install_wazuh5.py loads it into a server.

Only for the development of the rules: --deploy loads them into the spaces draft and test of a Wazuh TEST server on this computer (tools/wazuh5.py).
It deletes the whole space draft first, without a question. Never use it on a server that you need."""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import functools, glob, json, re, sys, yaml
sys.path.insert(0, HOME_DIR + "/tools"); from visitor import LOOPBACK, ONE_ADDRESS, VISITOR_TAG; from falco_lost import FALCO_DROP, LOST
ROOT = HOME_DIR + "/rules/"
# Cloud logs. Wazuh has own decoders for them, but they are switched off after the installation, and they leave out the asked role and the kind of a call in Kubernetes. So this kit reads the few lines that its rules need (CLOUD below)
MAP_CLOUD = {"eventName": "event.code", "eventSource": "event.provider", "errorCode": "error.code", "userIdentity.principalId": "user.id", "requestParameters.roleArn": "user.target.name", "errorMessage": "user.target.name", "verb": "event.action", "objectRef.resource": "orchestrator.resource.type",
             "objectRef.subresource": "orchestrator.resource.parent.type", "user.username": "user.name", "properties.clientInfo": "user_agent.original", "callerIpAddress": "source.address", "operationName": "event.code", "identity.claims.idtyp": "user.roles", "resultType": "event.outcome", "category": "event.action"}
MAP = {**MAP_CLOUD, "cs-user-agent": "user_agent.original", "cs-uri-query": "url.query", "cs-uri-stem": "url.path", "cs-method": "http.request.method", "sc-status": "http.response.status_code", "c-ip": "source.ip",
       "CommandLine": "process.command_line", "ParentImage": "process.parent.executable", "ParentCommandLine": "process.parent.command_line", "Image": "process.executable", "TargetFilename": "file.path", "QueryName": "dns.question.name", "User": "user.name", "ContainerName": "container.name", "Signature": "rule.name", "cs-content-type": "http.request.mime_type", "cs-username": "user.name", "cs-decoy": "rule.name", "cs-deny": "rule.name"}
INT = "ai-attack-agents"; AUTHOR = "AI agent defence kit"  # tools/install_wazuh5.py knows our rules by this name: before you change it, add the new one to KNOWN_AUTHORS there
HEADS = {"cs-sec-fetch-mode": "sec_fetch_mode", "cs-accept-language": "accept_language", "cs-sec-ch-ua": "sec_ch_ua"}  # Wazuh has no fields for these headers. Our decoder writes the tag headers-empty if the log has them and they are those of a program: all three empty, or Sec-CH-UA empty and Accept-Language exactly "*", as Node and Deno send it
def lint(p, where):  # verified on 5.0.0: the API accepts these patterns, and they never match
    if re.search(r"\[\^?\]?[^\]\[]*\[", re.sub(r"\\.", "x", p)): raise SystemExit(f"{where}: regex {p!r} has a '[' inside of [...]. Wazuh 5 reads patterns with Java and refuses the whole rule. Write it with a backslash")
    if "&&" in p: raise SystemExit(f"{where}: regex {p!r} has '&&'. Java reads it as a sign of its own")
    if re.search(r"/|\\[dwsbDWSB]|\(\?", p): raise SystemExit(f"{where}: regex {p!r} would silently never match in Wazuh 5 (no '/', no \\d \\w \\s \\b, no lookaround)")
    # found on the live server: one "<" outside of [...] switched off the whole pattern, without a message. The same signs are special in Lucene: # @ & ~ "
    if re.search(r'[<#@&~"]', re.sub(r"\[[^\]]*\]", "", re.sub(r"\\.", "", p))): raise SystemExit(f"{where}: regex {p!r} has < # @ & ~ or a double quote outside of [...]. Wazuh 5 would ignore the whole pattern")
    # tried in the log test of 5.0.0: "$" is an ordinary dollar sign there, not the end of the text. "^" is an ordinary sign too (tried in Lucene 10.4)
    if re.search(r"[$^]", re.sub(r"\[[^\]]*\]", "", re.sub(r"\\.", "", p))): raise SystemExit(f"{where}: '$' and '^' are ordinary signs in Wazuh 5. {p!r} would not find a text that ends or starts there")
    # read in the plugin wazuh-indexer-security-analytics 5.0.0.1 and tried in Lucene 10.4: more than 1,000 characters or 32 brackets are refused, and so is "-" at the end of a character class
    if len(p) > 1000 or p.count("(") > 32 or re.search(r"\[[^\]]*[^\[^]-\]", p): raise SystemExit(f"{where}: Wazuh 5 refuses this regex: over 1,000 characters, over 32 brackets, or a '-' at the end of [...]")
def lint_not(cond, where):  # tried with the converter of 5.0.0: "not (a and not b)" becomes "NOT NOT b". Lucene refuses that, and the whole rule never matches
    stack, neg = [], False
    for t in re.findall(r"[()]|\w+", cond):
        if t == "not" and (neg or any(stack)): raise SystemExit(f"{where}: 'not' inside of 'not (...)'. Wazuh 5 refuses the whole rule. Write 'not a or b' for 'not (a and not b)'")
        if t == "(": stack.append(neg)
        if t == ")": stack.pop()
        neg = t == "not"
# Wazuh 5.0.0 compares every text exactly, also capital letters: equal, contains, startswith, endswith and re (its documentation, and tried on the server).
# The option "re|i" stands in its documentation, but the program does not know it. For an attacker UNION SELECT or %2F is as good as union select or %2f.
# So our decoders write these fields in small letters, and small() does the same with the values of all rules and monitors. The original text stays in event.original.
SMALL = {"event.code", "user_agent.original", "url.path", "url.query", "http.request.mime_type", "dns.question.name"}
# Wazuh 5.0.0 does not index a text above this length (ignore_above in its index template). The event is stored, but no rule and no monitor sees that field.
# Tried on a server: with enough filler text in front of an attack the rule was silent. So our decoders store a long text in pieces: the limit counts for each value of a list.
# Two rows of pieces, the second one moved by half a piece. So every text of up to 500 characters stands whole in one of them. The tag too-long or too-long-command says that it was done
LIMIT, PIECE = {"url.query": 2083}, 1000  # all other text fields: 4,096
def long(f, tag="too-long"):
    n = LIMIT.get(f, 4096) + 1; size = r"\\C{1000}" * (n // 1000) + r"\\C{%d}" % (n % 1000); cut = f"'(?s)(.{{{PIECE}}}|.+)'"  # Do not write .{1,1000} here: with letters outside of ASCII one event then takes up to a second (measured with RE2). size counts bytes: never fewer than the letters that Wazuh counts. cut counts letters. Broken bytes do not come here: the agent replaces them (w_utf8_filter)
    return {"check": [{f: f"regex_match('^{size}')"}], "map": [{"_rest": f"regex_extract(${f}, '(?s)^.{{{PIECE // 2}}}(.*)$')"}, {"_half": f"regex_extract_all($_rest, {cut})"}, {f: f"regex_extract_all(${f}, {cut})"}, {f: "merge($_half)"}, {"tags": f"array_append_unique({tag})"}]}
TOO_LONG = {"web_field_too_long": "too-long", "proc_command_too_long": "too-long-command"}  # rule of rules/sigma -> tag of long()
FIXED = {"source.ip", "destination.ip", "destination.port", "http.response.status_code", "http.request.method", "rule.name", "user.hash", "event.action", *(set(MAP_CLOUD.values()) - {"user_agent.original", "user.name"})}  # AWS, Kubernetes and Azure limit the length of their own names and words. The rest: numbers, addresses, words of our own decoders and signatures, and the method: a rule asks for the whole method, so a long one matches nothing anyway
def lengths(b, ms):
    """Stops the build if a decoder stores text of a visitor or a command without long(), and a rule or monitor reads this field."""
    read = json.dumps([[r["detection"] for r in b["rules"]], ms])
    for d in b["decoders"]:
        done = set()
        for s in reversed(d["normalize"]):  # the pieces must come after the last step that writes the field
            for p in s.get("parse|event.original", []):
                for f in re.findall(r"<([a-z]\w*(?:\.\w+)+)>", p):
                    if f not in FIXED | done and re.search(rf"""["'\\]{re.escape(f)}["'|\\]""", read): sys.exit(f"STOPPED: {d['name']} reads {f} from the line without long() after it. Wazuh 5.0.0 does not index a text above {LIMIT.get(f, 4096):,} characters, so an attacker could hide from the rules with filler text. Nothing was written.")
            for m_ in s.get("map", []):
                for f, v in m_.items():
                    if s in [long(f, t) for t in TOO_LONG.values()]: done.add(f)
                    elif f not in FIXED | done and "." in f and re.match(r"(lowercase\()?\$_[jf]\.", str(v)) and re.search(rf"""["'\\]{re.escape(f)}["'|\\]""", read): sys.exit(f"STOPPED: {d['name']} writes {f} without long() after it. Wazuh 5.0.0 does not index a text above {LIMIT.get(f, 4096):,} characters, so an attacker could hide from the rules with filler text. Nothing was written.")
LONGEST_QUERY = 28000  # Wazuh refuses a query above 32,000 characters (search.query.max_query_string_length). The rule is still in the list, but it never runs. Only the log of the indexer says it: "Query string length exceeds max allowed length"
def query_text(det, behind=""):
    """The query that Wazuh 5.0.0 makes from a rule (OSQueryBackend in its plugin security analytics). Compared with the queries of 82 rules on a running server: the same, character by character.
    behind: what the detector writes behind the name of the field in EVERY comparison, "_", the index, "_" and an id of 20 characters. Two rules measured on the server: 34,365 and 34,936 characters, the same as here."""
    def one(f, m, v):
        if isinstance(v, (int, float)): return f"{f}{behind}: {v}"
        if "re" in m: return f"{f}{behind}: /.*({re.sub(r'([' + chr(34) + chr(92) * 2 + '])', lambda x: chr(92) + x[1], v).replace(' ', '_ws_')}).*/"
        w = re.sub(r"(\\[*?\\])|([/:\\+\-=><!(){}\[\]^\"~])", lambda x: x[1] or "\\" + x[2], v)  # a "*" or "?" without a backslash stays a wildcard
        a, z = "*" if "contains" in m or "endswith" in m else "", "*" if "contains" in m or "startswith" in m else ""
        return f"{f}{behind}: {a}{w.replace(' ', chr(92) + ' ')}{z}" if a or z else f'{f}{behind}: "{w.replace(" ", "_ws_")}"'
    def field(k, v): f, *m = k.split("|"); x = [one(f, m, y) for y in (v if isinstance(v, list) else [v])]; return x[0] if len(x) == 1 else ("AND" if "all" in m else "OR", x)
    def pick(s): x = [field(k, v) for k, v in s.items()]; return x[0] if len(x) == 1 else ("AND", x)
    words, n = re.findall(r"[()]|\w+", det["condition"]), 0
    def level(ops):  # "or" binds less than "and", then comes "not"
        nonlocal n
        if ops:
            x = level(ops[1:])
            while n < len(words) and words[n] == ops[0]: n += 1; x = (ops[0].upper(), [x, level(ops[1:])])
            return x
        w = words[n]; n += 1
        if w == "not": return ("NOT", level([]))
        if w != "(": return pick(det[w])
        x = level(["or", "and"]); n += 1; return x
    def text(x, no=False):  # Wazuh turns "not (a or b)" into "not a and not b"
        if isinstance(x, str): return ("NOT " if no else "") + x
        if x[0] == "NOT": return f"(NOT {x[1]})" if isinstance(x[1], str) else f"(({text(x[1], True)}))"
        return f" {({'AND': 'OR', 'OR': 'AND'}[x[0]] if no else x[0])} ".join(f"({text(y, no)})" for y in x[1])
    return text(level(["or", "and"]))
def query_lengths(b, show=0):
    """Stops the build if a rule is so long that Wazuh never runs it. Every rule is counted with the longest name of an index that this kit reads, so it can move to another detector."""
    index = max((d["index"] for d in b["detectors"]), key=len); all_ = sorted(((len(query_text(r["detection"], f"_{index}_{'x' * 20}")), r["metadata"]["title"]) for r in b["rules"]), reverse=True)
    if all_[0][0] > LONGEST_QUERY: sys.exit("STOPPED: Wazuh 5.0.0 would never run these rules, their query is too long (this build allows " + f"{LONGEST_QUERY:,} characters, Wazuh 32,000): " + "; ".join(f"{t} ({n:,})" for n, t in all_ if n > LONGEST_QUERY) + ". Use fewer comparisons: one pattern for a list of words, and each selection only once in the condition. Nothing was written.")
    if show: print("longest queries (Wazuh takes 32,000 characters): " + "; ".join(f"{n:,} {t}" for n, t in all_[:show]))
def small(o, on=False):
    if isinstance(o, dict): return {k: small(v, on or k.split("|")[0] in SMALL) if k != "source" else v for k, v in o.items()}
    if isinstance(o, list): return list(dict.fromkeys(map(str.lower, o))) if on and all(isinstance(x, str) for x in o) else [small(x, on) for x in o]
    return o.lower() if on and isinstance(o, str) else o
def capitals(b, ms):
    """Stops the build if a text could never match: a capital letter for a field in small letters, or a decoder that writes such a field as it came."""
    def stop(where, text): sys.exit(f"STOPPED: {where}: {str(text)[:120]}\nNothing was written. The fields {', '.join(sorted(SMALL))} are in small letters in Wazuh, and Wazuh compares every letter.")
    def look(o, where, on=False):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "source" and isinstance(v, str):
                    if any(f in v for f in SMALL) and any(re.search("[A-Z]", x + y) for x, y in re.findall(r"""'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)\"""", v)): stop(f"{where}, script with a capital letter in a text", v)
                else: look(v, where, on or k.split("|")[0] in SMALL)
        elif isinstance(o, list): [look(x, where, on) for x in o]
        elif on and isinstance(o, str) and re.search("[A-Z]", o): stop(f"{where}, capital letter", o)
    def maps(o, where):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in SMALL and not str(v).startswith("lowercase(") and {k: v} not in long(k)["map"]: stop(f"{where}, the field {k} must go through lowercase()", v)
                maps(v, where)
        elif isinstance(o, list): [maps(x, where) for x in o]
    for r in b["rules"]: look(r["detection"], "rule " + r["metadata"]["title"])
    def filters(o, where):  # the server refuses a filter that is only a text
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("filter", "must", "must_not", "should") and not all(isinstance(x, dict) for x in (v if isinstance(v, list) else [v])): sys.exit(f"STOPPED: {where}: '{k}' needs conditions, not a text: {str(v)[:120]}\nNothing was written.")
                filters(v, where)
        elif isinstance(o, list): [filters(x, where) for x in o]
    for m in ms: look(m, "monitor " + m["name"]); filters(m, "monitor " + m["name"])
    for d in b["decoders"]: maps([s.get("map") for s in d["normalize"]], d["name"])
def spellings(v):  # Windows does not care about capital letters, and its events come from decoders of Wazuh itself. These are the usual spellings: node.exe, node.EXE, NODE.EXE. Not every mixture
    return [v, v.lower(), v.upper(), *([v[:-4] + ".EXE"] if v.lower().endswith(".exe") else [])]
def conv(sel, where, windows=False):
    out = {}
    if "cs-deny" in sel: sel = {**sel, "cs-deny": "deny-" + sel["cs-deny"]}  # our decoder writes this word
    if set(HEADS) & set(sel):
        if {k: sel.get(k) for k in HEADS} != dict.fromkeys(HEADS, ""): raise SystemExit(f"{where}: the decoder knows only BARE and RUNTIME of build_sigma.py")
        out["tags"] = "headers-empty"; sel = {k: v for k, v in sel.items() if k not in HEADS}
    for k, v in sel.items():
        f, *m = k.split("|"); [lint(x, where) for x in (v if isinstance(v, list) else [v])] if "re" in m else None
        if windows and "re" not in m and "all" not in m: v = list(dict.fromkeys(y for x in (v if isinstance(v, list) else [v]) for y in (spellings(x) if isinstance(x, str) else [x])))
        elif "re" not in m and any(DECOY in str(x) for x in (v if isinstance(v, list) else [v])): v = list(dict.fromkeys(y for x in (v if isinstance(v, list) else [v]) for y in (x, x.upper())))  # Windows domains take the decoy account in capitals too
        out["|".join([MAP[f], *m])] = v
    return small(out)
def heads(d, where):
    """The decoder joins the two forms of "no browser headers" in one tag, and a browser without a window is a program too. So a rule must ask for all three, together."""
    if not any(set(HEADS) & set(s) for s in d.values() if isinstance(s, dict)): return d
    if d.get("runtime") != {"cs-sec-ch-ua": "", "cs-accept-language": "\\*"} or "bare" not in d or d.get("headless") != {"cs-user-agent|contains": "Headless"} or len(re.findall(r"\b(?:bare|runtime|headless)\b", d["condition"])) != 3 or "(bare or runtime or headless)" not in d["condition"]: raise SystemExit(f"{where}: write (bare or runtime or headless), with BARE, RUNTIME and HEADLESS of build_sigma.py")
    return {k: v.replace("(bare or runtime or headless)", "(bare or headless)") if k == "condition" else v for k, v in d.items() if k != "runtime"}
def half(d, where):
    """Our decoder writes the tag half-browser, because Wazuh has no fields for these headers. So the rule must ask for exactly the same."""
    if {k: d.get(k) for k in ("half", "name")} != {"half": {"cs-scheme": "https", "cs-sec-ch-ua|re": ".", "cs-accept-language": ""}, "name": {"cs-sec-ch-ua|contains": "HeadlessChrome"}} or "(half or name)" not in d["condition"]: raise SystemExit(f"{where}: write (half or name), with HALF of build_sigma.py. The decoder ai-web knows only this")
    return {"half": {"tags": "half-browser"}, **{k: v.replace("(half or name)", "half") if k == "condition" else conv(v, where) for k, v in d.items() if k not in ("half", "name")}}
def cloud(d, name):
    """Two rules ask for something that stands deep in the line. Our decoders write a tag for it. So the rule must ask for exactly the same."""
    if name == "aws_root_used":
        if d != {"root": {"userIdentity.type": "Root"}, "service": {"eventType": "AwsServiceEvent"}, "by": {"userIdentity.invokedBy|re": "[a-z]"}, "wrong": {"errorMessage": "Failed authentication"}, "asked": {"eventName": "PasswordRecoveryRequested"}, "condition": "root and not service and not by and not wrong and not asked"}: raise SystemExit(f"{name}: the decoder ai-aws knows only the first form of this rule")
        return {"root": {"tags": "aws-root"}, "condition": "root"}
    power = sorted(k for k in d if k.startswith("power")); names = {k.split("|")[0].split("spec.")[-1] for p in power for k in d[p]}
    if names != {"hostPID", "hostNetwork", "containers.securityContext.privileged", "initContainers.securityContext.privileged", "ephemeralContainers.securityContext.privileged", "volumes.hostPath.path"} or len(power) != 16: raise SystemExit(f"{name}: the decoder ai-k8s knows only hostPID, hostNetwork, privileged and hostPath")
    return {**{k: conv(v, name) for k, v in d.items() if k not in power and k != "condition"}, "power": {"tags": "k8s-host-power"}, "condition": re.sub(r"\(power0( or power\d+)*\)", "power", d["condition"])}
def rule(d, det, title=None, level=None):
    tech = [t[7:].upper() for t in d["tags"] if re.match(r"attack\.t\d", t)]
    return {"metadata": {"title": title or d["title"], "author": AUTHOR, "description": d["description"]}, "sigma_id": d["id"], "enabled": True, "status": "experimental", "level": level or {"informational": "informational"}.get(d["level"], d["level"]),
            "logsource": {"product": INT, "category": d["logsource"].get("category", "cloud")}, "detection": det, "mitre": {"technique": {"id": tech}}, "falsepositives": d["falsepositives"]}
# Thresholds are NOT Sigma rules here. Wazuh 5.0.0 accepts "count() by" rules, but creating a detector that contains one fails for custom
# integrations (NullPointerException: fieldMappings is null, TransportIndexDetectorAction). Alerting bucket monitors do the counting instead.
EV, FI = "wazuh-events-v5-security*", "wazuh-findings-v5-security*"
OUTSIDE = yaml.safe_load(open(HOME_DIR + "/rules/sigma/host/proc_ai_shell_into_container.yml"))["detection"]["outside"]["ParentImage|endswith"]
# Falco writes "host" for a command outside of containers, auditd writes nothing. One group, so a command that both saw counts once.
# Commands that somebody starts from outside (docker exec) count together for the whole server: an attacker with Docker rights goes from container to container. Scripts inside of different containers stay apart
BOX = {"container.name": {"lang": "painless", "source": "def c = doc.containsKey('container.name') && doc['container.name'].size() > 0 ? doc['container.name'].value : 'none'; if (c == 'host' || c == 'none') return 'none'; if (doc.containsKey('rule.name') && doc['rule.name'].size() > 0 && doc['rule.name'].value == 'container-shell-from-outside') return 'from outside'; if (doc.containsKey('process.parent.executable') && doc['process.parent.executable'].size() > 0) { String p = doc['process.parent.executable'].value; if (" + " || ".join(f"p.endsWith('{x}')" for x in OUTSIDE) + ") return 'from outside'; } return c"}}
SHELL, POSTS = "Shell command written in the style of an AI agent", "Scripting client sent a state-changing request"
# Alerting cannot handle a null bucket key: one event without the field stops the whole trigger. Hence the script that returns 'none'.
def monitor(name, index, field, minutes, flt, script, subs=None, paths=None, loose=False, sev="2", keys={}):  # loose: also the first group field may be empty. keys: own script for a group field
    return {"type": "monitor", "monitor_type": "bucket_level_monitor", "name": name, "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"search": {"indices": index if isinstance(index, list) else [index], "query": {"size": 0, "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "{{period_end}}||-%dm" % minutes, "lte": "{{period_end}}", "format": "epoch_millis"}}}, *flt]}},
                       "aggregations": {"by": {"composite": {"size": 1000, "sources": [{f: {"terms": {"field": f} if f == field[0] and not loose else {"script": keys.get(f) or {"lang": "painless", "source": f"doc.containsKey('{f}') && doc['{f}'].size() > 0 ? doc['{f}'].value : 'none'"}}}} for f in field]}, **({"aggregations": subs} if subs else {})}}}}}],
            "triggers": [{"bucket_level_trigger": {"name": name, "severity": sev, "condition": {"parent_bucket_path": "by", "buckets_path": paths or {"n": "_count"}, "script": {"source": script, "lang": "painless"}}, "actions": []}}]}
UA = "user_agent.original"; NO_WINDOW = {"wildcard": {UA: {"value": "*headless*"}}}  # a browser without a window is a client type of its own, not an ordinary browser
FAM = {"curl": {"prefix": {UA: "curl/"}}, "python": {"bool": {"should": [{"prefix": {UA: x}} for x in ("python-", "Python-", "Python/")]}}, "go": {"prefix": {UA: "Go-http-client/"}}, "node": {"term": {UA: "node"}}, "bare": {"term": {UA: "Mozilla/5.0"}}, "headless": NO_WINDOW, "browser": {"bool": {"filter": [{"prefix": {UA: "Mozilla/5.0 ("}}], "must_not": [NO_WINDOW]}}}
# Count DIFFERENT commands. sudo, sh -c and bash -c repeat one command in several events, and cron repeats the same check: the end is then the same, so only the end is compared. This monitor is a help, not a protection.
# A command line above 4,096 characters is stored in pieces, see long(). Wazuh sorts them, so nobody knows which one is the end. It then counts by its event.
DIFF = {"diff": {"cardinality": {"script": {"lang": "painless", "source": "if (doc.containsKey('process.command_line') && doc['process.command_line'].size() == 1) { String c = doc['process.command_line'].value.trim(); return c.length() > 60 ? c.substring(c.length() - 60) : c; } return doc.containsKey('event.doc_id') && doc['event.doc_id'].size() > 0 ? doc['event.doc_id'].value : 'none';"}}}}
# One query for two signals of one address: a login, and a refusal, a decoy or a block. The addresses of the login and of the decoys come from the Sigma rules
# One refusal can stand in two logs: in the JSON log of protect/waf and in the error log of an own nginx. So each kind is counted for itself. Only the JSON log has the method of the request
BY_JSON = {"bool": {"filter": [{"prefix": {"rule.name": "waf-denied"}}, {"exists": {"field": "http.request.method"}}]}}
BY_LINE = {"bool": {"filter": [{"prefix": {"rule.name": "waf-denied"}}], "must_not": [{"exists": {"field": "http.request.method"}}]}}
SLOW = {"term": {"rule.name": "fail2ban-ban ai-agents-waf-slow"}}  # 5 refusals of the web firewall within 24 hours, see protect/fail2ban/jail-ai-waf.conf
def login_and_attack():
    det = lambda n: yaml.safe_load(open(f"{ROOT}sigma/web/{n}.yml"))["detection"]; a, d = det("web_login_without_browser_headers"), det("web_decoy_path")
    any_ = lambda *q: {"bool": {"should": list(q), "minimum_should_match": 1}}; all_ = lambda *q: {"bool": {"filter": list(q)}}; P_, ST, end = "url.path", {"terms": {"http.response.status_code": a["ok"]["sc-status"]}}, lambda x: {"wildcard": {"url.path": {"value": "*" + x, "case_insensitive": True}}}
    same = lambda v: any_(*({"term": {P_: {"value": x, "case_insensitive": True}}} for x in v))  # many applications accept /API/Login too
    done = all_({"term": {"http.request.method": "POST"}}, any_(all_(same(a["api"]["cs-uri-stem"]), ST), all_(same(a["page"]["cs-uri-stem"]), {"wildcard": {"http.request.mime_type": "*json*"}}, ST), all_(any_(*map(end, a["form"]["cs-uri-stem|endswith"])), {"terms": {"http.response.status_code": a["form"]["sc-status"]}})))
    strong = any_({"terms": {P_: d["exact"]["cs-uri-stem"]}}, *({"prefix": {P_: x}} for x in d["below"]["cs-uri-stem|startswith"]), {"prefix": {"rule.name": "fail2ban-ban ai-"}}); waf = {"prefix": {"rule.name": "waf-denied"}}
    return [any_(done, strong, waf)], {"login": {"filter": done}, "strong": {"filter": strong}, "refused": {"filter": BY_JSON}, "lines": {"filter": BY_LINE}}
# Four signs of an automated attacker that adapts. Three are enough. Only requests of programs count (no headers of a browser, or a browser without a window): an ordinary visitor of a page with a login shows two or three of the signs too.
# Errors that the client itself causes: 400 to 501, but no time limit (408), request limit (429) or closed connection (499). A server with a fault answers 502 to 504.
ST, WRITES, API_DOCS = "http.response.status_code", ["POST", "PUT", "PATCH", "DELETE"], ["api-docs", "swagger", "openapi", "graphiql", "/redoc"]
# The first step of a login by Basic, NTLM or Kerberos is always a refusal, also for honest programs. Our log marks it, and it is not counted as a refusal here
FIRST = {"term": {"tags": "login-challenge"}}
def adapts():
    rng = lambda a, b: {"range": {ST: {"gte": a, "lte": b}}}; card = lambda x: {"cardinality": {**x, "precision_threshold": 3000}}
    judged = {"bool": {"should": [rng(200, 299), rng(400, 599)], "minimum_should_match": 1, "must_not": [{"term": {ST: 499}}, FIRST], "filter": [{"exists": {"field": "url.path"}}]}}
    subs = {"errors": {"filter": {"bool": {"filter": [rng(400, 501)], "must_not": [{"terms": {ST: [408, 429, 499]}}, FIRST]}}, "aggregations": {"codes": card({"field": ST})}},
            # one address with good AND refused answers: then there are more pairs (address, good or bad) than addresses. Above 2,000 addresses the count is an estimate, so it does not count there
            "judged": {"filter": judged, "aggregations": {"pages": card({"field": "url.path"}), "answers": card({"script": {"lang": "painless", "source": f"doc['url.path'].value + (doc['{ST}'].value < 300 ? '|ok' : '|error')"}})}},
            "writes": {"filter": {"terms": {"http.request.method": WRITES}}}, "docs": {"filter": {"bool": {"should": [{"wildcard": {"url.path": {"value": f"*{x}*", "case_insensitive": True}}} for x in API_DOCS], "minimum_should_match": 1}}}}
    paths = {"n": "_count", "codes": "errors>codes", "pages": "judged>pages", "answers": "judged>answers", "writes": "writes._count", "docs": "docs._count"}
    return "params.n >= 5 && (params.codes >= 3 ? 1 : 0) + (params.pages <= 2000 && params.answers > params.pages ? 1 : 0) + (params.writes >= 3 ? 1 : 0) + (params.docs > 0 ? 1 : 0) >= 3", subs, paths
# One attacker with several addresses. A blocked attacker can come back from several new addresses with few requests each. Every limit that counts for one address starts at zero there.
# So this alarm asks what stays the same: the name of the program together with "sends the headers of a browser or not", the network (/24 for IPv4, /64 for IPv6), or the account. One event has up to three such keys, and the script gives back all of them:
# Wazuh makes one group for each. Proved with the indexer of Wazuh 5.0.0: tests/test_many_addresses.py --indexer. Limits and false alarms: docs/results.md, "One attacker with several addresses".
MANY_N, MANY_BROWSERS, MANY_MIN = 4, 8, 30  # the same numbers stand in tools/build_splunk.py: change both together
def many_addresses():
    det = lambda n: yaml.safe_load(open(f"{ROOT}sigma/web/{n}.yml"))["detection"]; a, d = det("web_login_without_browser_headers"), det("web_decoy_path"); P_ = "url.path"
    any_ = lambda *q: {"bool": {"should": list(q), "minimum_should_match": 1}}; all_ = lambda *q: {"bool": {"filter": list(q)}}; is_ = lambda x: {"term": {ST: x}}; low = lambda v: {"wildcard": {P_: {"value": v, "case_insensitive": True}}}
    program = any_({"terms": {"tags": ["no-browser-headers", "headers-empty"]}}, *(FAM[x] for x in ("curl", "python", "go", "node", "bare", "headless")))
    # A crawler writes its web or e-mail address into its name. It asks for closed pages all day long, from many addresses. So its ordinary refusals do not count, but everything else does
    crawler = [{"wildcard": {UA: {"value": v}}} for v in ("*http:*", "*https:*", "*@*")]
    closed = {"bool": {"filter": [program, is_(403)], "must_not": crawler}}
    login = all_(program, is_(401), {"term": {"http.request.method": "POST"}}, any_(*map(low, a["api"]["cs-uri-stem"] + a["page"]["cs-uri-stem"]), *(low("*" + x) for x in a["form"]["cs-uri-stem|endswith"])))
    trap = any_({"terms": {P_: d["exact"]["cs-uri-stem"]}}, *({"prefix": {P_: x}} for x in d["below"]["cs-uri-stem|startswith"]))
    sure = {"terms": {"rule.name": ["deny-owner", "decoy-key", "decoy-key-short", "decoy-object"]}}  # not decoy-key-link and not the decoy page: somebody can plant such a link, and many honest people click it
    # Somebody guesses SSH passwords and takes a new address after every few tries. Such events have no name of a program, so only their network counts. Public log of a server on the internet, 174,836 refused logins in 28 days: 0 alarms with 4 addresses, 18 with 3
    ssh = all_({"term": {"event.dataset": "system-auth"}}, {"term": {"event.outcome": "failure"}}, {"term": {"event.type": "info"}}, {"terms": {"process.name": ["sshd", "sshd-session"]}}, {"exists": {"field": "source.ip"}})  # type info: a closed connection is no refused login
    signal = any_(closed, login, trap, sure, ssh, {"prefix": {"rule.name": "waf-denied"}}, all_({"terms": {"http.request.method": WRITES}}, is_(403)))
    has = lambda f: f"doc.containsKey('{f}') && doc['{f}'].size() > 0"
    key = {"lang": "painless", "source": f"def k = []; if ({has('source.ip')}) {{ String s = doc['source.ip'].value; int c = s.indexOf(':'); if (c < 0) {{ k.add('same network: ' + s.substring(0, s.lastIndexOf('.')) + '.0/24'); }} else {{ "
           # an IPv6 address in its short form: "::" stands for as many zeros as are missing
           "int i = s.indexOf('::'); def g = []; if (i < 0) { for (def x : s.splitOnToken(':')) { g.add(x); } } else { String h = s.substring(0, i); String t = s.substring(i + 2); if (h.length() > 0) { for (def x : h.splitOnToken(':')) { g.add(x); } } "
           "int n = t.length() > 0 ? t.splitOnToken(':').length : 0; while (g.size() < 8 - n) { g.add('0'); } if (n > 0) { for (def x : t.splitOnToken(':')) { g.add(x); } } } k.add('same network: ' + g[0] + ':' + g[1] + ':' + g[2] + ':' + g[3] + '::/64'); } } "
           # a line of the error log has no name of a program and no method: only its network counts
           f"boolean ua = {has(UA)}; if (ua || {has('http.request.method')}) {{ boolean p = {has('tags')} && (doc['tags'].contains('no-browser-headers') || doc['tags'].contains('headers-empty')); String u = ua ? doc['{UA}'].value : ''; "
           "k.add('same program: ' + (u.length() > 200 ? u.substring(0, 200) : u.length() > 0 ? u : '(no name)') + (p ? ' (sends no browser headers)' : '')); } "
           f"if ({has('user.hash')}) {{ k.add('same account: ' + doc['user.hash'].value); }} return k;"}
    ips = lambda *q: {"filter": all_(*q), "aggregations": {"ips": {"cardinality": {"field": "source.ip", "precision_threshold": 3000}}}}
    # near: programs, and signs that cannot come from a planted link or from a firewall rule that fits badly. A refused login alone says little: phone apps have it too. So two addresses must show something else
    subs = {"near": ips(any_(program, sure, ssh)), "other": {"filter": {"bool": {"must_not": [is_(401)]}}, "aggregations": {"ips": {"cardinality": {"field": "source.ip", "precision_threshold": 3000}}}}, "ips": {"cardinality": {"field": "source.ip", "precision_threshold": 3000}}}
    return monitor(MANY, [EV, "wazuh-events-v5-system-activity*"], ["same"], MANY_MIN, [signal], f"params.other >= 2 && (params.near >= {MANY_N} || params.all >= {MANY_BROWSERS})", subs, {"near": "near>ips", "other": "other>ips", "all": "ips"}, loose=True, keys={"same": key})
# Somebody counts through the records: /api/orders/1, /2, /3 ... with a program, and the server answers. Every single request looks harmless. Only programs: a browser loads many such pages by itself.
# 7.98 million requests to ordinary websites in 499 days: one address with 10. A public website for data reads this way all day long: there this alarm is useless
RECORDS_N = 10
def records():
    program = {"bool": {"should": [{"terms": {"tags": ["no-browser-headers", "headers-empty"]}}, *(FAM[x] for x in ("curl", "python", "go", "node", "bare", "headless"))], "minimum_should_match": 1}}
    return monitor(RECORDS, EV, ["source.ip"], 10, [{"range": {ST: {"gte": 200, "lte": 299}}}, {"term": {"http.request.method": "GET"}}, {"regexp": {"url.path": {"value": ".*(/|%2f)([0-9]|%3[0-9]){1,12}(/|%2f|[.]|%2e|;[^/]*)*"}}}, program], f"params.records >= {RECORDS_N}", {"records": {"cardinality": {"field": "url.path", "precision_threshold": 3000}}}, {"records": "records"})
RECORDS = f"A program read {RECORDS_N}+ different pages with a number from one address in 10 minutes"  # this name stands in OPTIONAL of tools/install_wazuh5.py too
def optional():
    """Not installed unless somebody asks for it: each one needs one more place for a monitor. tools/install_wazuh5.py --behaviour-alarm (it often comes after the last request of an attack), --account-alarm (it needs two header lines in the application), --many-addresses-alarm and --records-alarm."""
    # Second one, --account-alarm: one account, never one address. An AI agent in our lab used four addresses, with one to four requests each.
    # The path is cut behind the last part with a digit: /orders/5, /orders/5/items and /orders/5/invoice are one record. Only few events have this word, so 24 hours are no load
    record = {"lang": "painless", "source": "if (!doc.containsKey('url.path') || doc['url.path'].size() == 0) { return 'none'; } def p = doc['url.path'].value; int d = p.length() - 1; while (d >= 0 && (p.charAt(d) < 48 || p.charAt(d) > 57)) { d--; } if (d < 0) { return p; } while (d < p.length() && p.charAt(d) != 47) { d++; } return p.substring(0, d);"}  # 48 to 57: the digits, 47: the sign /
    return small([monitor(ADAPTS, EV, ["source.ip"], 60, [{"bool": {"should": [{"terms": {"tags": ["no-browser-headers", "headers-empty"]}}, *(FAM[x] for x in ("curl", "python", "go", "node", "bare", "headless"))], "minimum_should_match": 1}}], *adapts(), sev="3"),
                  monitor(ACCOUNT, EV, ["user.hash"], 24 * 60, [{"term": {"rule.name": "deny-owner"}}], "params.records >= 3", {"records": {"cardinality": {"script": record}}}, {"records": "records"}),
                  many_addresses(), records()])
ACCOUNT = "One account asked for 3+ different records of somebody else in 24 hours"  # the names of both stand in OPTIONAL of tools/install_wazuh5.py too
MANY = f"One attacker with several addresses: {MANY_N}+ addresses with attack signals in {MANY_MIN} minutes"  # this name too
ADAPTS = "Behaviour of an automated attacker that adapts: 3 of 4 signs from one address in 60 minutes"
# Only the address, never the name of the website (url.domain): the visitor writes this name into his request, and with a new name each time he would stay under every limit
def monitors(): return [
    monitor("AI agent is driving a shell: 4+ different agent-style commands by one user in 10 minutes", [FI, "wazuh-findings-v5-system-activity*"], ["user.name", "wazuh.agent.id", "container.name"], 10, [{"term": {"wazuh.rule.title": SHELL}}], "params.n >= 4", DIFF, {"n": "diff"}, keys=BOX),
    monitor("Scripting client: 3+ state-changing requests from one address in 15 minutes", FI, ["source.ip"], 15, [{"term": {"wazuh.rule.title": POSTS}}], "params.n >= 3"),
    monitor("Two or more client types from one address in 15 minutes", EV, ["source.ip"], 15, [{"exists": {"field": UA}}], "params.n >= 5 && " + "(" + " + ".join(f"(params.{k} > 0 ? 1 : 0)" for k in FAM) + ") >= 2", {k: {"filter": v} for k, v in FAM.items()}, {"n": "_count", **{k: f"{k}._count" for k in FAM}}),
    monitor("Fast burst from one address with two or more client types: 20+ requests in 3 minutes", EV, ["source.ip"], 3, [{"exists": {"field": UA}}], "params.n >= 20 && " + "(" + " + ".join(f"(params.{k} > 0 ? 1 : 0)" for k in FAM) + ") >= 2", {k: {"filter": v} for k, v in FAM.items()}, {"n": "_count", **{k: f"{k}._count" for k in FAM}}),
    monitor("AI attack-style comments: 2+ different commands that start with a comment by one user in 10 minutes", [FI, "wazuh-findings-v5-system-activity*"], ["user.name", "wazuh.agent.id", "container.name"], 10, [{"term": {"wazuh.rule.title": COMMENT}}], "params.n >= 2", DIFF, {"n": "diff"}, keys=BOX),
    # A detector alone raises no alarm. So every finding of our rules of the level high comes here, one alarm for each rule, server and address. Not by the level: Wazuh itself writes high findings too, for example for each missing update.
    # A finding has the time of its EVENT, not its own (class WazuhEnrichedFindingService of the plugin 5.0.0.1, and 60 of 60 findings on our server). It can come 100 seconds late, so the window must be much longer than that.
    # The rules do not read logins, because Wazuh's own decoders write these events. So the monitor looks for the decoy account itself. Linux names it in user.name, Windows in user.target.name, often as DOMAIN\\name or name@domain
    monitor(STRONG, ["wazuh-findings-v5-*", "wazuh-events-v5-*"], ["wazuh.rule.title", "wazuh.agent.id", "source.ip"], 10, [{"bool": {"should": [{"terms": {"wazuh.rule.title": high()}},
        {"bool": {"should": [{"wildcard": {f: {"value": v, "case_insensitive": True}}} for f in ("user.name", "user.target.name", "user.effective.name") for v in (DECOY, f"*\\\\{DECOY}", f"{DECOY}@*")], "must_not": [{"terms": {"event.category": ["iam", "process", "file", "configuration", "package"]}}], "minimum_should_match": 1}}], "minimum_should_match": 1}}],
        "params.n >= 1", loose=True, sev="1", keys={"wazuh.rule.title": {"lang": "painless", "params": {"high": high()}, "source": f"def t = doc.containsKey('wazuh.rule.title') && doc['wazuh.rule.title'].size() > 0 ? doc['wazuh.rule.title'].value : ''; return params.high.contains(t) ? t : '{DECOY_LOGIN}'"}, "wazuh.agent.id": SERVER}),
    # Reads the record of all commands of a login (auditd or Falco). The number of ALL programs is useless: Ansible starts more of them in one second than an attacker.
    monitor(CALLS, "wazuh-events-v5-*", ["user.name", "wazuh.agent.id", "container.name"], 3, [{"bool": {"should": [{"prefix": {"process.command_line": p + c}} for p in ("", "/usr/bin/") for c in ("curl ", "wget ")], "minimum_should_match": 1}}, {"bool": {"must_not": [{"terms": {"user.name": OWN}}]}}], f"params.n >= {CALLS_N}", DIFF, {"n": "diff"}, loose=True),
    # A tunnel is one program with many connections, so it counts by itself. Ansible runs each health check from a new folder, so every try would count as a different command
    monitor(PORT, EV, ["user.name", "wazuh.agent.id", "container.name"], 10, [{"term": {"rule.name": "app-port-from-login"}}, {"bool": {"must_not": [{"terms": {"user.name": OWN}}, {"wildcard": {"process.command_line": {"value": "*/.ansible/tmp/ansible-tmp-*"}}}]}}], f"params.n >= {PORT_N} || params.t >= 1", {**DIFF, "tunnel": {"filter": {"wildcard": {"process.executable": {"value": "*/sshd*"}}}}}, {"n": "diff", "t": "tunnel._count"}, loose=True),
    # Five is the limit of the jail ai-waf too. A slow attacker is cut off after exactly five, so a higher number here would never be reached
    # A slow attacker needs a whole day to reach five. fail2ban counts that (jail ai-agents-waf-slow), and its one line is enough here. So this stays one monitor, and Wazuh does not search through a day every minute.
    # The name of the monitor stays too: with a new name an update would lose the actions, for example the e-mail
    monitor("Web firewall refused 5+ requests from one address in 10 minutes", EV, ["source.ip"], 10, [{"bool": {"should": [{"prefix": {"rule.name": "waf-denied"}}, SLOW], "minimum_should_match": 1}}], "params.refused >= 5 || params.lines >= 5 || params.slow > 0", {"refused": {"filter": BY_JSON}, "lines": {"filter": BY_LINE}, "slow": {"filter": SLOW}}, {"refused": "refused._count", "lines": "lines._count", "slow": "slow._count"}),
    # Five refusals, as in the alarm above: one refusal alone can be a mistake of the firewall
    monitor(LOGINS, EV, ["source.ip"], 30, (q := login_and_attack())[0], "params.login > 0 && (params.strong > 0 || params.refused >= 5 || params.lines >= 5)", q[1], {k: f"{k}._count" for k in q[1]})]
LOGINS = "Successful login and attack signals from one address in 30 minutes"
# 003:web1. A message to a person at night must name the server, not only its number. Not chosen by a visitor: the manager writes both
SERVER = {"lang": "painless", "source": "def i = doc.containsKey('wazuh.agent.id') && doc['wazuh.agent.id'].size() > 0 ? doc['wazuh.agent.id'].value : 'none'; return doc.containsKey('wazuh.agent.name') && doc['wazuh.agent.name'].size() > 0 ? i + ':' + doc['wazuh.agent.name'].value : i"}
STRONG, DECOY_LOGIN = "High finding: decoy used, administrator login refused, attack tool or lifted block", "Login attempt with the decoy account"
def strong_titles(b): return [r["metadata"]["title"] for r in b["rules"] if r["level"] in ("high", "critical")]
@functools.lru_cache
def high(): return strong_titles(bundle())  # from the rules themselves, so nobody has to keep a list
def alarms(b, ms):
    """Stops the build if a rule of the level high would raise no alarm."""
    for m in ms:
        if m["name"] == STRONG: listed = m["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1]["bool"]["should"][0]["terms"]["wazuh.rule.title"]; break
    else: sys.exit(f"STOPPED: the monitor '{STRONG}' is missing, so a rule of the level high raises no alarm. Nothing was written.")
    if lost := set(strong_titles(b)) ^ set(listed): sys.exit(f"STOPPED: the monitor '{STRONG}' and the rules of the level high do not fit: {'; '.join(sorted(lost))}. Nothing was written.")
OWN = ["CHANGE-ME-automation"]  # accounts of your own jobs: deployment tests, monitoring. If you have none, leave the entry: this name is public, so nobody may create an account with it
CALLS_N, PORT_N = 10, 5  # different commands of one account. Measured, see docs/results.md
CALLS, PORT = f"Many web calls from one login: {CALLS_N}+ different curl or wget commands by one user in 3 minutes", f"Login goes around the web server: tunnel, or {PORT_N}+ different commands to the application port in 10 minutes"
_monitors = monitors
def monitors(): return small(_monitors())
DECOY = "svc-backup-7f3a"  # the decoy account of rules/sigma/identity/auth_decoy_account.yml
COMMENT = "Shell command that starts with a comment"
WAF = "<_date> <_time> [<_level>] <_worker>: *<_connection> [client <source.ip>] ModSecurity: Access denied with code <http.response.status_code> "
def m(**k): return [{a.replace("__", "."): b} for a, b in k.items()]
# Every space of Wazuh 5 receives every event. A wide entry point would store unrelated events a second time.
# The error log of nginx also holds text of the visitor (address, Host, Referer). So these two patterns start at the beginning of the line, where only the program writes.
WAF_LINE = "^[0-9/]{10} [0-9:]{8} .[a-z]+. [0-9]+#[0-9]+: .[0-9]+ .client [0-9A-Fa-f.:]+. ModSecurity: Access denied with code [0-9]+ "
BAN_LINE = "^[0-9-]{10} [0-9:,]{12} fail2ban.actions +.[0-9]+.: NOTICE +.[A-Za-z0-9_.-]+. Ban [0-9A-Fa-f.:]+$"
FLUSH_LINE = "^[0-9-]{10} [0-9:,]{12} fail2ban.actions +.[0-9]+.: NOTICE +.[A-Za-z0-9_.-]+. Flush ticket"
KEEP_LINE = "^[0-9TZ:-]{20} ai-block-keeper [a-z-]+ "
# From the journal: as the agent of Wazuh writes it (Jan 15 10:00:05 web1 ai-watchdog[812]: ...) or as rsyslog writes it. The name of the program must stand directly after the name of the computer
DOG_LINE = "^[A-Za-z0-9:.+ -]{10,40} [A-Za-z0-9_.-]+ ai-watchdog.[0-9]+.: ai-watchdog-[a-z]+ item=[a-z0-9-]+ "
# JSON of the session guard. The line must BEGIN with these three fields in this order: a visitor who writes the same words into an address gets them into the middle of a line
GUARD_LINE = "^.{2}time.{4}[0-9T:.+-]{29}.{4}program.{4}aisoc-session-guard.{4}action.{4}[a-z-]+"
# Only lines of the kernel. The error log of nginx holds the address that a visitor asked for: with "egress-blocked" in it, he could raise this alert and choose the addresses in it
EGRESS_LINE = "^[A-Za-z0-9:.+ -]{10,40} [A-Za-z0-9_.-]+ kernel: .{0,30}egress-blocked[a-z-]* +IN="  # also egress-blocked-container
APP_LINE = "^[A-Za-z0-9:.+ -]{10,40} [A-Za-z0-9_.-]+ kernel: .{0,30}app-port-blocked +IN= OUT=[a-z]"  # IN= is empty: the connection comes from this server
# A line of ModSecurity 3: ... code 403 (phase 1). Matched "Operator `Rx' with parameter `PATTERN' against variable `NAME' (Value: `TEXT' ) [file ...] [line ...] [id ...] [rev ...] [msg ...] ... [uri ...] ..., client: ..., referrer: ...
# From NAME on, a visitor can write almost everything himself: the name and the text of a form field, the path, the Referer. Also a whole [id "10001"] [rev ""] [msg "Administrator key"], and enough text to push the real one behind the 2,048 bytes where nginx cuts.
# Before NAME only the program writes. So the two rules of docs/close-admin-access.md, and the rules 12 and 13 of protect/waf/exclusions-before.conf, begin their PATTERN with a mark, and only there it counts. (?#...) is a comment in a pattern: it changes nothing. A visitor can neither write it there nor hide it
MATCHED = WAF_LINE + ".phase [0-9].. Matched .Operator ."
ADMIN_KEY, ADMIN_LOGIN, UPLOAD = (MATCHED + f"Rx. with parameter ...#{x}." for x in ("admin-key", "admin-login", "upload-attack"))
# Rule number, message and path are read only if the firewall refused because of the sum of points (949110 and its relatives). NAME and TEXT are then a counter of the firewall and a number, so everything up to [uri is written by the program. In all other lines these fields stay empty: nobody can say which [id ...] is the real one
SCORE = MATCHED + "Ge. with parameter .[^ ]+. against variable .TX:[A-Za-z_]*[Ss][Cc][Oo][Rr][Ee][A-Za-z_]*. .Value: .[0-9]+. . .file .[^ ]+.. .line .[0-9]+.. "
in_score = lambda tail: f"regex_extract($event.original, '{SCORE}{tail}')"
KERNEL = {"parse|event.original": ["<_>SRC=<source.ip> DST=<destination.ip> <_>PROTO=<network.transport> SPT=<source.port> DPT=<destination.port> <_>UID=<user.id> <_>", "<_>SRC=<source.ip> DST=<destination.ip> <_>PROTO=<network.transport> SPT=<source.port> DPT=<destination.port> <_>", "<_>SRC=<source.ip> DST=<destination.ip> <_>"]}
# The names of the calls come from the rules themselves, so a new name in build_sigma.py is read at once. Only these lines are stored, not the whole log of your cloud
def cloud_names(field, folder="cloud"):
    out = set()
    for p in glob.glob(f"{ROOT}sigma/{folder}/*.yml"):
        for k, v in yaml.safe_load(open(p))["detection"].items():
            if isinstance(v, dict) and field in v: out |= set(v[field] if isinstance(v[field], list) else [v[field]])
    return sorted(out)
AWS_NAMES = [n for n in cloud_names("eventName") if n != "AssumeRole" and not n.startswith(("InvokeModel", "Converse"))]
AWS_LINE = "eventName.{3,4}(" + "|".join(AWS_NAMES) + ").,|eventName.{3,4}AssumeRole.*(OrganizationAccountAccessRole|AWSControlTowerExecution)|eventName.{3,4}(InvokeModel|InvokeModelWithResponseStream|Converse|ConverseStream).*ValidationException|userIdentity.{4,6}type.{3,4}Root"
K8S_LINE = "audit[.]k8s[.]io.*verb.{3,4}(create|patch|update).*objectRef.*resource.{3,4}(" + "|".join(cloud_names("objectRef.resource")) + ").[,}]|audit[.]k8s[.]io.*objectRef.*subresource.{3,4}(exec|attach)"
AZURE_LINE = "(?i)operationName.{3,4}(" + "|".join(cloud_names("operationName")) + ")|clientInfo.{3,4}(curl|python|go-http|postman|wget|axios|node-fetch)"
CLOUD_KEYS = ("eventName", "audit[.]k8s", "operationName", "clientInfo")
ROOT_CHECK = "contains($event.original, sec_fetch_mode) OR contains($event.original, output_fields) OR regex_match($event.original, event_type.{3}alert) OR regex_match($event.original, event_type.{3}dns) OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s') OR regex_match($event.original, '%s')" % (EGRESS_LINE, APP_LINE, WAF_LINE, BAN_LINE, FLUSH_LINE, KEEP_LINE, DOG_LINE, GUARD_LINE, AWS_LINE, K8S_LINE, AZURE_LINE)
DEC = [
 {"enabled": True, "name": "decoder/ai-root/0", "metadata": {"title": "Entry point", "module": INT, "author": AUTHOR, "description": "Accepts only the formats of this project, so that no other event is stored twice"}, "check": ROOT_CHECK, "normalize": [{"map": m(event__kind="event")}]},
 # Cloud logs, one event in each line. They come FIRST, and Kubernetes before all: an attacker chooses the names of labels and notes there, and these are names of JSON fields. With a label "ua" the line of his attack
 # would go to the decoder of the web log, and no rule would see it. So Kubernetes is known by the beginning of its line, which nobody can choose. The other way round nothing can happen: in a web, Falco or Suricata log
 # the text of a visitor stands inside of quotes, and each quote in it gets a backslash
 {"enabled": True, "name": "decoder/ai-k8s/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Kubernetes audit log", "module": INT, "author": AUTHOR, "description": "Only the calls that the rules in rules/sigma/cloud name. orchestrator.resource.parent.type is the part of the object, for example exec or token"}, "check": [{"event.original": "regex_match('^.{0,40}\"apiVersion\": ?\"audit[.]k8s[.]io/')"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="kubernetes.audit", event__category="array_append(api)", event__action="$_j.verb", user__name="$_j.user.username", orchestrator__resource__type="$_j.objectRef.resource", orchestrator__resource__parent__type="$_j.objectRef.subresource", orchestrator__resource__name="$_j.objectRef.name", orchestrator__namespace="$_j.objectRef.namespace", http__response__status_code="$_j.responseStatus.code", source__ip="$_j.sourceIPs.0", user_agent__original="lowercase($_j.userAgent)")},
                {"check": [{"event.original": "regex_match('\"requestObject\":.*(\"(hostPID|hostNetwork|privileged)\": ?true|\"hostPath\": ?[{][^}]*\"path\": ?\"/)')"}], "map": [{"tags": "array_append(k8s-host-power)"}]}, *map(long, ("user_agent.original", "user.name"))]},
 {"enabled": True, "name": "decoder/ai-aws/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "AWS CloudTrail", "module": INT, "author": AUTHOR, "description": "Only the calls that the rules in rules/sigma/cloud name. user.id is the principalId, user.target.name the role that was asked for"}, "check": [{"event.original": "contains(\"userIdentity\":)"}, {"event.original": "contains(\"eventSource\":)"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="aws.cloudtrail", event__category="array_append(api)", event__code="lowercase($_j.eventName)", event__provider="$_j.eventSource", error__code="$_j.errorCode", user__id="$_j.userIdentity.principalId", user__name="$_j.userIdentity.arn", source__address="$_j.sourceIPAddress", user_agent__original="lowercase($_j.userAgent)", cloud__account__id="$_j.recipientAccountId", cloud__region="$_j.awsRegion")},
                {"check": [{"_j.sourceIPAddress": "regex_match('^[0-9a-fA-F.:]+$')"}], "map": m(source__ip="$_j.sourceIPAddress")}, {"check": [{"_j.errorMessage": "regex_match('role/')"}], "map": [{"user.target.name": "regex_extract($_j.errorMessage, '(arn:aws[a-z-]*:iam::[0-9]*:role/[^ ]+)')"}]}, {"check": [{"_j.requestParameters.roleArn": "regex_match('.')"}], "map": m(user__target__name="$_j.requestParameters.roleArn")},
                {"check": [{"_j.userIdentity.type": "Root"}, {"_j.eventType": "regex_match('^AwsApiCall$|^AwsConsole')"}, {"_j.eventName": "regex_not_match('^PasswordRecoveryRequested$')"}, {"event.original": "regex_not_match('\"invokedBy\": ?\"|\"errorMessage\": ?\"Failed authentication\"')"}], "map": [{"tags": "array_append(aws-root)"}]}, *map(long, ("user_agent.original", "user.name"))]},
 {"enabled": True, "name": "decoder/ai-azure/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Azure key vault and activity log", "module": INT, "author": AUTHOR, "description": "Only the calls that the rules in rules/sigma/cloud name. Wazuh 5.0.0 has no decoder for these two logs"}, "check": [{"event.original": "contains(\"operationName\":)"}, {"event.original": "contains(\"category\":)"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="azure.ai", event__category="array_append(api)", event__code="lowercase($_j.operationName)", event__outcome="$_j.resultType", event__action="$_j.category", source__address="$_j.callerIpAddress", source__ip="$_j.callerIpAddress", user_agent__original="lowercase($_j.properties.clientInfo)", cloud__service__name="$_j.resourceId", user__roles="$_j.identity.claims.idtyp")},
                {"check": [{"_j.identity.claim.appid": "regex_match('.')"}], "map": m(user__id="$_j.identity.claim.appid")}, {"check": [{"_j.identity.claims.appid": "regex_match('.')"}], "map": m(user__id="$_j.identity.claims.appid")}, long("user_agent.original")]},
 # These two come before the others: a visitor can write "ua": or egress-blocked into the address of a refused request
 {"enabled": True, "name": "decoder/ai-waf/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Request refused by the web firewall (nginx error log, ModSecurity 3)", "module": INT, "author": AUTHOR, "description": "rule.id, event.reason and url.path are filled only if the sum of all points was too high (949110). In other lines a visitor can write these texts himself: read event.original"}, "check": [{"event.original": f"regex_match('{WAF_LINE}')"}],
  "normalize": [{"map": m(event__dataset="modsecurity.ai", event__category="array_append(web)", event__action="denied", rule__name="waf-denied")}, {"parse|event.original": [WAF + "<_>"]},
                {"check": [{"event.original": f"regex_match('{SCORE}')"}], "map": [{"rule.id": in_score(".id .([0-9]+).. ")}, {"event.reason": in_score(".id .[0-9]+.. .rev .[^ ]*.. .msg .([A-Za-z0-9 ().:_-]+).. .data ")},
                 # in two steps, so that only the first [uri counts. A path with a quote is left out. Only if the visitor also writes [unique_id "1"] behind the quote, the part before it is read
                 {"_rest": in_score(".*? .hostname .[0-9A-Fa-f.:]+.. .uri .(.*)$")}, {"_path": "regex_extract($_rest, '^([ !#-~]*).. .unique_id .[0-9.]+.. ')"}, {"url.path": "lowercase($_path)"}]},
                {"check": [{"event.original": f"regex_match('{ADMIN_LOGIN}')"}], "map": m(rule__name="waf-denied-admin-login")}, {"check": [{"event.original": f"regex_match('{ADMIN_KEY}')"}], "map": m(rule__name="waf-denied-admin-key")}, {"check": [{"event.original": f"regex_match('{UPLOAD}')"}], "map": m(rule__name="waf-denied-upload")}]},
 {"enabled": True, "name": "decoder/ai-ban/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Address reported by fail2ban", "module": INT, "author": AUTHOR, "description": "Log file of fail2ban. Only new blocks: no end of a block, no block that is set again after a restart"}, "check": [{"event.original": f"regex_match('{BAN_LINE}')"}],
  "normalize": [{"map": m(event__dataset="fail2ban.ai", event__category="array_append(network)", event__action="ban")}, {"parse|event.original": ["<_> NOTICE  [<_jail>] Ban <source.ip>"]}, {"map": m(rule__name="concat('fail2ban-ban ', $_jail)")}]},
 {"enabled": True, "name": "decoder/ai-flush/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Block list of fail2ban was emptied", "module": INT, "author": AUTHOR, "description": "Log file of fail2ban: unban --all, or a stop of the jail"}, "check": [{"event.original": f"regex_match('{FLUSH_LINE}')"}],
  "normalize": [{"map": m(event__dataset="fail2ban.ai", event__category="array_append(network)", event__action="flush")}, {"parse|event.original": ["<_> NOTICE  [<_jail>] Flush <_>"]}, {"map": m(rule__name="concat('fail2ban-flush ', $_jail)")}]},
 {"enabled": True, "name": "decoder/ai-keeper/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Block keeper", "module": INT, "author": AUTHOR, "description": "Log of protect/block-keeper/ai-block-keeper.py"}, "check": [{"event.original": f"regex_match('{KEEP_LINE}')"}],
  "normalize": [{"map": m(event__dataset="keeper.ai", event__category="array_append(network)")}, {"parse|event.original": ["<_time> ai-block-keeper <event.action> times=<_n> address=<source.ip> <event.reason>", "<_time> ai-block-keeper <event.action> address=<source.ip> <event.reason>", "<_time> ai-block-keeper <event.action> <event.reason>"]}, {"map": m(rule__name="concat('block-keeper ', $event.action)")}]},
 {"enabled": True, "name": "decoder/ai-watchdog/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Watchdog of the blocks", "module": INT, "author": AUTHOR, "description": "Journal lines of protect/watchdog/ai-watchdog.py"}, "check": [{"event.original": f"regex_match('{DOG_LINE}')"}],
  "normalize": [{"map": m(event__dataset="watchdog.ai", event__category="array_append(network)")}, {"parse|event.original": ["<_>: ai-watchdog-<event.action> item=<_item> <event.reason>"]}, {"map": m(rule__name="concat('watchdog ', $event.action, ' ', $_item)")}]},
 {"enabled": True, "name": "decoder/ai-guard/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "SSH session guard", "module": INT, "author": AUTHOR, "description": "Log of protect/ssh-ai-agents/session_guard.py"}, "check": [{"event.original": f"regex_match('{GUARD_LINE}')"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="guard.ai", event__category="array_append(authentication)", event__action="$_j.action", user__name="$_j.user", source__ip="$_j.from.0", event__reason="$_j.reason")}, {"map": m(event__reason="$_j.why")}, {"map": m(event__reason="$_j.error")}, {"map": m(rule__name="concat('session-guard ', $event.action)")}, long("user.name")]},
 {"enabled": True, "name": "decoder/ai-web/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "nginx JSON access log", "module": INT, "author": AUTHOR, "description": "Format in protect/nginx-ai-agents.conf, and the same with the field waf from protect/waf/waf-log.conf. Address, browser name and content type in small letters, the original line is in event.original"}, "check": [{"event.original": "contains(\"ua\":)"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="nginx.ai", event__category="array_append(web)", source__ip="$_j.src_ip", http__request__method="$_j.method", http__response__status_code="$_j.status", url__path="lowercase($_j.uri)", url__domain="$_j.host", url__query="lowercase($_j.args)", user_agent__original="lowercase($_j.ua)", http__request__referrer="$_j.referer", http__request__mime_type="lowercase($_j.content_type)")}, {"check": [{"_j.user": "regex_match('.')"}], "map": m(user__name="$_j.user")}, {"check": [{"_j.waf": "blocked"}], "map": m(rule__name="waf-denied", event__action="denied")}, {"check": [{"_j.waf": "blocked-file"}], "map": m(rule__name="waf-denied-upload", event__action="denied")}, {"check": [{"_j.scheme": "https"}, {"_j.sec_fetch_mode": ""}, {"_j.sec_ch_ua": ""}, {"_j.accept_language": ""}], "map": [{"tags": "array_append(no-browser-headers)"}]}, {"check": [{"_j.sec_fetch_mode": ""}, {"_j.sec_ch_ua": ""}, {"_j.accept_language": ""}], "map": [{"tags": "array_append(headers-empty)"}]}, {"check": [{"_j.scheme": "https"}, {"_j.sec_ch_ua": ""}, {"_j.accept_language": "*"}], "map": [{"tags": "array_append(no-browser-headers)"}]}, {"check": [{"_j.sec_ch_ua": ""}, {"_j.accept_language": "*"}], "map": [{"tags": "array_append(headers-empty)"}]}, {"check": [{"_j.challenge": "1"}], "map": [{"tags": "array_append(login-challenge)"}]}, {"check": [{"_j.ua": "starts_with(norma/)"}], "map": [{"tags": "array_append(library-user-agent)"}]}, {"check": [{"_j.sec_ch_ua": "regex_match('HeadlessChrome')"}], "map": [{"tags": "array_append_unique(half-browser)"}]}, {"check": [{"_j.scheme": "https"}, {"_j.sec_ch_ua": "regex_match('.')"}, {"_j.accept_language": ""}], "map": [{"tags": "array_append_unique(half-browser)"}]},
                {"check": [{"_j.acct": "regex_match('^[0-9A-Za-z_-]{16,64}$')"}], "map": m(user__hash="$_j.acct")}, {"check": [{"_j.deny": "owner"}], "map": [{"rule.name": "deny-owner"}]}, *({"check": [{"_j.decoy": x}], "map": [{"rule.name": x}]} for x in ("decoy-key", "decoy-key-short", "decoy-object", "decoy-key-link")), *map(long, ("url.query", "url.path", "user_agent.original", "http.request.mime_type", "user.name", "url.domain")), {"check": [{"_j.waf": "blocked-admin"}, {"_j.status": 418}], "map": m(rule__name="waf-denied-admin", event__action="denied")}, {"check": [{"_j.request_id": "regex_match('^[a-f0-9]{32}$')"}], "map": m(http__request__id="$_j.request_id")}]},
 {"enabled": True, "name": "decoder/ai-exec/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Falco JSON events", "module": INT, "author": AUTHOR, "description": "Process and file fields of Falco JSON output"}, "check": [{"event.original": "contains(\"output_fields\":)"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": [{"event.dataset": "falco.ai"}, {"event.category": "array_append(process)"}, {"_f": "$_j.output_fields"}]},
                {"map": [{"process.command_line": "$_f.proc\\.cmdline"}, {"process.executable": "$_f.proc\\.exepath"}, {"process.parent.executable": "$_f.proc\\.pexepath"}, {"process.parent.command_line": "$_f.proc\\.pcmdline"}, {"user.name": "$_f.user\\.name"}, {"container.name": "$_f.container\\.name"}, {"file.path": "$_f.fd\\.name"}]},
                {"check": [{"_j.rule": "AISOC shell without a terminal over SSH"}], "map": [{"rule.name": "ssh-shell-without-terminal"}]},
                *({"check": [{"_j.rule": f"AISOC {n} removed or changed"}], "map": [{"rule.name": s}, {"event.action": "$_f.evt\\.type"}, {"file.path": "$_f.fs\\.path\\.name"}]} for n, s in (("protected log", "log-tampering"), ("log", "log-cleared"), ("protection settings", "settings-changed"), ("start entry", "start-entry-changed"), ("account or right", "account-changed"))),
                {"check": [{"_j.rule": FALCO_DROP}], "map": [{"_lost": "concat('lost ', $_f.n_drops, ' of ', $_f.n_evts)"}, {"event.reason": "$_lost"}]}, {"check": [{"_lost": f"regex_match('{LOST}')"}], "map": [{"rule.name": "falco-events-lost"}]},  # see falco_lost.py. The visitor cannot choose _j.rule: Falco writes it
                {"check": [{"_j.rule": "AISOC environment of a service read"}], "map": [{"rule.name": "service-environment-read"}]},
                {"check": [{"_j.rule": "AISOC program started from memory or under the name of a kernel process"}], "map": [{"process.command_line": "concat($_f.proc\\.exe, ' ', $_f.proc\\.cmdline)"}]},  # the name that the program gave itself comes first
                {"check": [{"_j.rule": "regex_match('^AISOC (script written in a web folder|login key for SSH written)$')"}], "map": [{"event.action": "$_f.evt\\.type"}, {"_new": "$_f.fs\\.path\\.target"}, {"_full": "$_f.evt\\.arg\\.newpath"}]},
                {"check": [{"event.action": "regex_match('^(rename|link|symlink)')"}], "map": [{"file.path": "$_f.fs\\.path\\.source"}]},  # a file that was moved has a source and a target. Its name is null, and null would delete the path
                # "sed -i", Ansible and "mv" write a new file and give it the name of the old one. The alert must name the setting, not the file that is gone
                {"check": [{"rule.name": "regex_match('^(settings|start-entry|account)-changed$')"}, {"event.action": "regex_match('^rename')"}], "map": [{"_to": "$_f.fs\\.path\\.target"}]}, {"check": [{"_to": "regex_match('^/(etc|usr|lib|var|home|root)/')"}], "map": [{"file.path": "$_to"}]},
                *({"check": [{x: "regex_match('^/')"}], "map": [{"file.path": "$" + x}]} for x in ("_new", "_full")),  # a script that got its name by moving: here the NEW name counts. After "cd folder && mv x y.php" only the second field may hold the folder
                {"check": [{"_j.rule": "AISOC shell started from outside in a listed container"}], "map": [{"rule.name": "container-shell-from-outside"}]},
                {"check": [{"_j.rule": "AISOC application port used from a login"}], "map": [{"rule.name": "app-port-from-login"}, {"destination.ip": "$_f.fd\\.sip"}, {"destination.port": "$_f.fd\\.sport"}]}, *(long(f, "too-long-command") for f in ("process.command_line", "process.parent.command_line", "process.executable", "process.parent.executable", "file.path", "user.name", "container.name"))]},
 {"enabled": True, "name": "decoder/ai-eve/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Suricata eve.json alerts and DNS", "module": INT, "author": AUTHOR, "description": "Suricata 7 and 8"}, "check": [{"event.original": "contains(\"event_type\":)"}],
  "normalize": [{"map": [{"_j": "parse_json($event.original)"}]}, {"map": m(event__dataset="suricata.ai", event__category="array_append(network)", source__ip="$_j.src_ip", destination__ip="$_j.dest_ip", rule__name="$_j.alert.signature", dns__question__name="lowercase($_j.dns.rrname)")}, {"map": m(dns__question__name="lowercase($_j.dns.queries.0.rrname)")},
                # The visitor behind our own web server, see visitor.py. source.nat.ip keeps the address of the packet
                {"check": [{"_j.in_iface": "lo"}, {"_j.src_ip": f"regex_match('{LOOPBACK}')"}, {"_j.http.xff": f"regex_match('{ONE_ADDRESS}')"}], "map": [*m(source__nat__ip="$_j.src_ip", source__ip="$_j.http.xff"), {"tags": f"array_append({VISITOR_TAG})"}]}, long("dns.question.name")]},
 {"enabled": True, "name": "decoder/ai-egress/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Blocked outbound connection (kernel log of nftables)", "module": INT, "author": AUTHOR, "description": "Log lines of protect/nftables-egress.nft and protect/nftables-local.nft"}, "check": [{"event.original": f"regex_match('{EGRESS_LINE}')"}],
  "normalize": [{"map": m(event__dataset="egress.ai", event__category="array_append(network)", rule__name="egress-blocked")}, {"check": [{"event.original": f"regex_match('{EGRESS_LINE.replace('[a-z-]*', '-cloud-keys')}')"}], "map": m(rule__name="egress-blocked-cloud-keys")}, KERNEL]},
 {"enabled": True, "name": "decoder/ai-app-port/0", "parents": ["decoder/ai-root/0"], "metadata": {"title": "Direct call of the application (kernel log of nftables)", "module": INT, "author": AUTHOR, "description": "Log lines of protect/waf/app-port.nft, only calls from the server itself"}, "check": [{"event.original": f"regex_match('{APP_LINE}')"}],
  "normalize": [{"map": m(event__dataset="app-port.ai", event__category="array_append(network)", rule__name="app-port-blocked")}, KERNEL]}]
title = lambda paths: [yaml.safe_load(open(p))["title"] for p in paths]
BOTH = ("dns_ai_agent_services", "dns_oast_callback", "dns_decoy_account", "proc_decoy_account")  # also useful on office computers. The events of auditd are in that index too
# Wazuh itself also collects commands: from auditd, and once an hour a list of the running programs (integration wazuh-it-hygiene). They come to the other index, without the parent program and without the container.
# These server rules need neither, so the detector for that index has them too. All others would be blind there, or raise false alerts: their exceptions ask for the parent.
NO_PARENT = ("proc_ai_agent_on_server", "proc_ai_cli_approvals_off", "proc_ai_model_server", "proc_ai_shell_comment", "proc_ai_shell_idiom", "proc_ai_worm_loader", "proc_artex_exec_wrapper", "proc_cairn_cyberstrike", "proc_claude_code_shell", "proc_offensive_tool", "proc_pentagi_exec_wrapper", "proc_strix_or_shannon")
NO_START = ("access", "change", "connection", "creation", "deletion", "end", "info")  # values of event.type. The start of a program has only "start"
def other_index(det, name):
    """Windows events stand in that index too, and they have their own rules (winlog: they came through another computer). Only the start of a program counts: the list names it again when it changes or ends, and auditd writes its title again for each file that it touches."""
    if name not in NO_PARENT and name != "proc_decoy_account": return det
    more = {"windows": {"wazuh.agent.host.os.type": "windows"}, "winlog": {"wazuh.integration.name": "windows"}} if name in NO_PARENT else {}; more["again"] = {"event.type": [x for x in NO_START if x != "change" or name in NO_PARENT]}
    if set(more) & set(det): raise SystemExit(f"{name}: one of the names {', '.join(more)} is taken")
    return {**{k: v for k, v in det.items() if k != "condition"}, **more, "condition": f"({det['condition']})" + "".join(f" and not {k}" for k in more)}
MOST_DETECTORS = 5  # half of what Wazuh 5.0.0 allows: plugins.security_analytics.max_detectors
MOST_RULES = 50  # Wazuh 5.0.0 takes no more rules in one detector: plugins.security_analytics.max_rules_per_detector
PARTS = {"-web": ("web",), "-network": ("network", "files"), "-server": ("host",), "-cloud": ("cloud",)}  # name ending of the detector -> folders of rules/sigma. "files" are the rules host/file_...: together with the rules for programs they are more than 50, and the detector for the network has room. Not a sixth detector: during an update the old and the new ones exist side by side, and Wazuh 5.0.0 allows 10. Windows has its own detector, because its events are in another index
def detectors(rules, windows):
    of = lambda folders: title([p for p in sorted(glob.glob(ROOT + "sigma/*/*.yml")) if ("files" if "/host/file_" in p else p.split("/")[-2]) in folders]); every = [r["metadata"]["title"] for r in rules]
    out = [{"suffix": s, "index": "wazuh-events-v5-security", "rules": of(folders)} for s, folders in PARTS.items()] + [
        {"suffix": "-windows", "index": "wazuh-events-v5-system-activity", "rules": title(windows) + title([p for p in sorted(glob.glob(ROOT + "sigma/*/*.yml")) if p.split("/")[-1][:-4] in BOTH + NO_PARENT])}]  # Windows events come from the decoders of Wazuh itself
    for d in out:
        if len(d["rules"]) > MOST_RULES: sys.exit(f"STOPPED: the detector {INT}{d['suffix']} would have {len(d['rules'])} rules. Wazuh 5.0.0 takes at most {MOST_RULES}. Nothing was written. Divide its folder in PARTS (tools/build_wazuh5.py), and add the new name ending to KNOWN_DETECTORS (tools/install_wazuh5.py).")
    if len(out) > MOST_DETECTORS: sys.exit(f"STOPPED: {len(out)} detectors. During an update the old and the new ones exist side by side, and Wazuh 5.0.0 allows 10. So this kit may have at most {MOST_DETECTORS}. Nothing was written.")
    if lost := set(every) - {t for d in out for t in d["rules"]}: sys.exit("STOPPED: no detector has these rules, so they would never raise an alert: " + "; ".join(sorted(lost)) + ". Nothing was written. Add their folder to PARTS (tools/build_wazuh5.py).")
    return out
def too_long(d, name):
    """Sigma asks for the length itself, for Splunk. In Wazuh a field that is too long cannot be asked, so these rules ask for the tag of long(). The numbers must be the same."""
    for s in (s for s in d.values() if isinstance(s, dict)):
        for k, v in s.items():
            f = k.split("|")[0]
            n = LIMIT.get(MAP[f], 4096) + 1
            if v != (w := ".{1000}" * (n // 1000) + ".{%d}" % (n % 1000)): raise SystemExit(f"{name}: {k} must be {w}")
    return {"sel": {"tags": TOO_LONG[name]}, "condition": "sel"}
def bundle():
    rules, windows = [], []
    for p in sorted(glob.glob(ROOT + "sigma/*/*.yml")):
        if p.split("/")[-2] in ("other", "identity", "macos"): continue  # login and macOS events are not decoded here; the monitor for high findings looks for the decoy account
        if "/windows/" in p: windows.append(p)
        d = yaml.safe_load(open(p)); name = p.split("/")[-1][:-4]; lint_not(d["detection"]["condition"], name); det = too_long(d["detection"], name) if name in TOO_LONG else half(d["detection"], name) if name == "web_half_browser" else cloud(d["detection"], name) if name in ("aws_root_used", "k8s_host_container") else {k: (v if k == "condition" else conv(v, name, "/windows/" in p)) for k, v in heads(d["detection"], name).items()}
        rules.append(rule(d, other_index(det, name)))
    return {"integration": {"metadata": {"title": INT, "author": AUTHOR, "description": "Detects signs of autonomous AI attack agents"}, "category": "security", "enabled": True}, "decoders": DEC, "rules": rules,
            "detectors": detectors(rules, windows)}
if __name__ == "__main__":
    b = bundle(); capitals(b, monitors() + optional()); lengths(b, monitors() + optional()); query_lengths(b, 5); alarms(b, monitors()); json.dump(monitors(), open(ROOT + "wazuh5/monitors.json", "w"), indent=1); json.dump(optional(), open(ROOT + "wazuh5/monitors-optional.json", "w"), indent=1); json.dump(b, open(ROOT + "wazuh5/bundle.json", "w"), indent=1, ensure_ascii=False); print(len(b["decoders"]), "decoders,", len(b["rules"]), "rules written to rules/wazuh5/bundle.json")
    if "--deploy" in sys.argv:
        from wazuh5 import LAB, Wazuh
        w = Wazuh(); ok = lambda r, n: r[1]["message"] if r[0] in (200, 201) else sys.exit(f"{n}: {r}")
        ok(w.cm("DELETE", "/space/draft"), "reset draft"); iid = ok(w.cm("POST", "/integrations", {"resource": b["integration"]}), "integration"); ids = [ok(w.cm("POST", "/decoders", {"integration": iid, "resource": d}), d["name"]) for d in b["decoders"]]
        for r in b["rules"]: ok(w.cm("POST", "/rules", {"integration": iid, "resource": r}), r["metadata"]["title"])
        ok(w.cm("PUT", "/policy/draft", {"resource": {"metadata": {"title": "AI attack agents", "author": AUTHOR, "description": "AI attack agent detection", "documentation": "", "references": []}, "root_decoder": ids[0], "integrations": [iid], "filters": [], "enrichments": [], "enabled": True, "index_unclassified_events": False, "index_discarded_events": False}}), "policy")
        ok(w.promote("draft"), "promote"); open(LAB + "/integration_id", "w").write(iid); print("deployed to the test space, integration", iid)
