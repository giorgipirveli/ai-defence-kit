#!/usr/bin/env python3
"""The events for the test in a real Splunk (tests/test_splunk_live.py) and what each search must find. Needs no Splunk: tests/test_splunk.py builds them too, so a mistake shows up at once.
Every case is one event under its own name, server and address. It comes in up to two forms: "case12" has the field names of Splunk's data model, "line12" is the real log line that tests/test_wazuh5.py also gives to the engine of Wazuh.
A new signature needs a real log line in tests/test_wazuh5.py (LINE, NFT, FALCO or WAFJ). Without one everything stops here with a sentence that says so."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import collections, configparser, glob, hashlib, json, re, sys, time, yaml
sys.path[:0] = [H + "/tools", H + "/tests"]; from sigma_eval import Rule; from splunk_lab import APP, PROPS, TAGS, read
class NoLine(Exception): pass
src = open(H + "/tests/test_wazuh5.py").read(); ns = {"json": json}; exec("from build_wazuh5 import HEADS\n" + src[src.index("CH = "):src.index("text = lambda")], ns)
b = open(H + "/tools/build_splunk.py").read(); g = {}; exec(b[b.index("MAP = {"):b.index("esc = lambda")], g); MAP, MAC = g["MAP"], g["MAC"]
rules = {p.split("/")[-1][:-4]: (Rule(p), yaml.safe_load(open(p))) for p in glob.glob(H + "/rules/sigma/*/*.yml") if "/macos/" not in p}; title = {r[1]["title"]: n for n, r in rules.items()}
def kind(n): log = rules[n][1]["logsource"]; return "ai_azure_log" if log.get("service") in ("keyvault", "activitylogs") else MAC[log["product"] if log.get("product") in MAC else log["category"]]
mc = configparser.RawConfigParser(strict=True, delimiters=("=",)); mc.optionxform = str; mc.read(f"{H}/rules/splunk/{APP}/default/macros.conf"); sv = configparser.RawConfigParser(strict=True, delimiters=("=",)); sv.optionxform = str; sv.read(f"{H}/rules/splunk/{APP}/default/savedsearches.conf")
CLOUDLOG = {"ai_aws", "ai_kube", "ai_azure_log"}; RAW = CLOUDLOG | {m for m in mc.sections() if re.search(r"rex field=_raw|\| spath", mc[m]["definition"])}  # these macros read the text of the line, so an event with ready field names would not test them
SURI = set(re.findall(r'msg:"([^"]+)"', "".join(open(p).read() for p in glob.glob(H + "/rules/suricata/*.rules"))))
OLD = tuple(rules["ids_ai_weak_signature"][1]["detection"]["weak"]["Signature|startswith"][1:])  # names from older versions of our Suricata rules, which the Sigma rule still knows
def raw(macro, e):
    """The real log line of a case, with an example time. None: only an add-on of somebody else writes such events."""
    s = e.get("Signature")
    if s is not None and "log" not in e and not any(s in ns[k] for k in ("LINE", "NFT", "FALCO")) and not (s in SURI or s.startswith(OLD) if macro == "ai_ids" and s.startswith("AISOC ") else s.startswith("ET ")):
        raise NoLine(f'The signature "{s}" (macro {macro}) has no real log line, so the searches of this macro cannot be tested. ' + ("There is no Suricata rule with this name in rules/suricata." if macro == "ai_ids" else "Add the line that the program really writes to tests/test_wazuh5.py: LINE, NFT or FALCO, or the field \"log\" for the log of the web firewall."))
    if macro in ("ai_auth", "ai_azure"): return None
    r = ns["raw"](e)
    if isinstance(r, dict) and "output_fields" in r: r = {"hostname": "web1", "output": "", **r, "source": "syscall", "tags": [], "time": "2026-01-14T10:00:28.123456789Z"}  # Falco writes the time at the end
    if isinstance(r, dict) and "event_type" in r: r = {"timestamp": "2026-01-14T10:00:04.123456+0000", **r}
    return r if isinstance(r, str) else json.dumps(r, separators=(",", ":"))
STAMP = [(r'"eventTime":"()[^"]+', "%Y-%m-%dT%H:%M:%SZ", "cloudtrail.json"), (r'"requestReceivedTimestamp":"()[^"]+', "%Y-%m-%dT%H:%M:%S.000000Z", "kube.json"), (r'^\{"time":"()[^"]+(?=","category")', "%Y-%m-%dT%H:%M:%S.0000000Z", "azure.json"), (r'^\{"time": ?"()[^"]+', "%Y-%m-%dT%H:%M:%S+00:00", None), (r"^()\d{4}/\d\d/\d\d [\d:]{8}", "%Y/%m/%d %H:%M:%S", "error.log"), (r"^()\d{4}-\d\d-\d\d [\d:]{8}(?=,\d{3} fail2ban)", "%Y-%m-%d %H:%M:%S", "fail2ban.log"), (r"^()\d{4}-\d\d-\d\dT[\d:]{8}Z(?= ai-block-keeper)", "%Y-%m-%dT%H:%M:%SZ", "keeper.log"),
 (r"^()\d{4}-\d\d-\d\dT[\d:]{8}\.\d{6}[+-]\d\d:\d\d(?= \S+ kernel: )", "%Y-%m-%dT%H:%M:%S.000000+00:00", "kern-iso.log"), (r"^()\d{4}-\d\d-\d\dT[\d:.]+[+-]\d\d:\d\d(?= )", "%Y-%m-%dT%H:%M:%S+00:00", "journal.log"), (r"^()[A-Z][a-z]{2} [ \d]\d [\d:]{8}(?= \S+ kernel: )", "%b %d %H:%M:%S", "kern.log"), (r"^()[A-Z][a-z]{2} [ \d]\d [\d:]{8}", "%b %d %H:%M:%S", "journal-old.log"),
 (r"msg=audit\(()\d+", "%s", "audit.log"), (r'"time":"()[^"]+(?="\}$)', "%Y-%m-%dT%H:%M:%S.000000000Z", "falco.json"), (r'^\{"timestamp":"()[^"]+', "%Y-%m-%dT%H:%M:%S.000000+0000", "eve.json")]
def stamp(line, when=None):
    """(log file, the line with a new time). Every form of a line must be known here, or Splunk would sort it under a wrong time."""
    for p, form, name in STAMP:
        if m := re.search(p, line):
            if name is None: j = json.loads(line); name = "guard.json" if "program" in j else "waf.json" if "waf" in j else "nginx.json"; form = "%Y-%m-%dT%H:%M:%S.000+00:00" if name == "guard.json" else form
            t = "" if when is None else str(int(when)) if form == "%s" else time.strftime(form, time.gmtime(when)); return name, line[:m.start(1)] + t + line[m.end():]
    raise NoLine(f"This line has a form without a place for its time. Add it to STAMP in tests/splunk_cases.py and to PROPS in tools/splunk_lab.py: {line[:90]}")
ADDR = {}; EV = []  # address -> name of the case; events: name, seconds ago, log file, text or fields, {(macro, event for the evaluator)}
def address(name): return next((a for a, n in ADDR.items() if n == name), None) or (lambda a: ADDR.__setitem__(a, name) or a)(f"2001:db8::{len(ADDR) + 256:x}")
def put_line(name, ago, line, edit=None):
    line = line.replace("CASE-NAME", name).replace("203.0.113.7", address(name)).replace(" web1 ", f" {name} ").replace(" web1.corp.example ", f" {name} "); line = line.replace(*edit) if edit else line; f = stamp(line)[0]
    EV.append((name, ago, f, line, read(line)))
def put_fields(name, ago, macro, e):
    f = {MAP.get(k, k): v for k, v in e.items()}; f = {"src": name, "dest": name, **({} if "user" in f else {"user": name}), **f}
    if macro == "ai_azure": f = {"category": "SignInLogs", "properties": {"userPrincipalName": name, "ipAddress": name, "appDisplayName": "x", **{k: v for k, v in f.items() if k.startswith("auth")}, **e.get("more", {})}}; e = {k: v for k, v in e.items() if k != "more"}
    EV.append((name, ago, f"fields-{macro}.json", f, [(macro, e)]))
def add(name, ago, macro, e, edit=None): line = raw(macro, e); put_fields(name, ago, macro, e) if line is None else put_line(name, ago, line, edit)
cases = [(n, e) for n, p in {**ns["C"], **ns["O"]}.items() if not n.startswith("mac_") for e in p] + [(n, e) for n, _, e in ns["X"] + ns["XW"]]
for i, (n, e) in enumerate(cases):
    m = kind(n); line = raw(m, e)
    if m not in RAW and m != "ai_firewall": put_fields(f"case{i}", 600, m, e)
    if line is not None and not n.startswith("win_"): put_line(f"line{i}", 600, line)
for i, (sig, _, line) in enumerate(ns["RAW"]): put_line(f"raw{i}", 600, line)  # also lines that must not count, with the text of a log line written by a visitor
# Suricata behind our own web server (tools/visitor.py). The visitor in the header, a forged header from outside, and a list in the header: that one stays with the address of the packet
from test_visitor import line as suri
put_line("visitor", 600, suri("127.0.0.1", "lo", "203.0.113.7")); put_line("forged", 600, suri("203.0.113.7", "eth0", "198.51.100.7")); ADDR["127.8.9.1"] = "proxy-list"; put_line("proxy-list", 600, suri("203.0.113.7", "lo", "198.51.100.7, 192.0.2.77"))
# ---- the searches that count: "yes" must be found, all others not
W, P, IN, WAFJ = ns["W"], ns["P"], ns["IN"], ns["WAFJ"]; H_ = ns["H"]; PERSON = H_(IN(), ("cors", "de", ""))
SEEN = {}  # part of the name of the search -> names that it must find
def series(part, name, macro, make, count, gap, hit, start=900):
    for k in range(count): x = make(k); add(name, start - k * gap, macro, *(x if isinstance(x, tuple) else (x,)))
    SEEN.setdefault(part, set()); SEEN[part] |= {name} if hit else set()
def three(part, name, macro, make, n, gap, same):  # enough, one too few, enough but always the same
    series(part, name + "-yes", macro, make, n, gap, True); series(part, name + "-few", macro, make, n - 1, gap, False); series(part, name + "-same", macro, lambda k: make(1), n, gap, same)
idiom = lambda k: P(f"cd /srv/{k} && ls 2>&1 | head -20; echo ---; id"); comment = lambda k: P(f"bash -c # Check step {k}\nid"); post = lambda k: W("python-requests/2.32", f"/api/{k}", m="POST"); mixed = lambda k: W("curl/8.5.0" if k % 2 else "python-requests/2.32", f"/p{k}")
door = lambda k: ({"Signature": "app-port-from-login"}, ("127.0.0.1:3000/", f"127.0.0.1:3000/item/{k}")); calls = lambda k: P(f"curl -s http://192.0.2.1/item/{k}"); refused = {"Signature": "waf-denied"}; refusedj = {"Signature": "waf-denied", "log": "waf-json"}
adapts = lambda k: W("Python-urllib/3.14", *[("/login", "", "POST", 401), ("/login", "", "POST", 403), ("/login", "", "POST", 200), ("/api/users", "", "GET", 404), ("/", "", "GET", 200)][k])
A, B, C_, D_, E_, F_, G_, I_, J_ = "3+ state-changing", "driving a shell", "attack-style comments", "Two or more client types", "Fast burst", "attacker that adapts", "Login goes around", "Many web calls", "Web firewall refused 5+"
three(A, "post", "ai_web", post, 3, 60, True); three(B, "idiom", "ai_process", idiom, 4, 60, False); three(C_, "comment", "ai_process", comment, 2, 60, False); three(D_, "mixed", "ai_web", mixed, 5, 60, False); three(E_, "burst", "ai_web", mixed, 20, 4, False); SEEN[D_] |= {"burst-yes", "burst-few"}
three(F_, "adapts", "ai_web", adapts, 5, 60, False); three(G_, "door", "ai_falco_login", door, 5, 60, False); three(I_, "calls", "ai_process", calls, 10, 10, False)
three(J_, "waf", "ai_waf", lambda k: refused, 5, 60, True); three(J_, "wafjson", "ai_waf", lambda k: refusedj, 5, 60, True)
R10 = "10+ different pages with a number"; record = lambda k: W("curl/8.5.0", f"/api/orders/{k}")
three(R10, "record", "ai_web", record, 10, 40, False); series(R10, "record-coded", "ai_web", lambda k: W("curl/8.5.0", (f"/api/orders/%3{k % 10}{k}", f"/api/orders%2F{k}", f"/api/orders/{k}/%2e", f"/api/orders/{k};a=b")[k % 4]), 10, 40, True)
for name, make in (("record-browser", lambda k: H_(W(uri=f"/api/orders/{k}"), ("navigate", "en-US", '"Chromium";v="143"'))), ("record-404", lambda k: W("curl/8.5.0", f"/api/orders/{k}", st=404)), ("record-word", lambda k: W("curl/8.5.0", f"/page/a{k}b"))): series(R10, name, "ai_web", make, 14, 20, False)
for name, part, macro, make, n, gap in (("idiom-slow", B, "ai_process", idiom, 4, 280), ("post-slow", A, "ai_web", post, 3, 480), ("waf-slow", J_, "ai_waf", lambda k: refused, 5, 200), ("oneclient", D_, "ai_web", lambda k: W("curl/8.5.0", f"/p{k}"), 25, 4), ("door-slow", G_, "ai_falco_login", door, 5, 200), ("calls-slow", I_, "ai_process", calls, 10, 30)): series(part, name, macro, make, n, gap, False, 1000)
HL = ns["CH"].replace("Chrome/", "HeadlessChrome/"); ALL = ("cors", "en-US", '"HeadlessChrome";v="143"')  # a remote-controlled browser sends every header of a browser and counts as a program all the same
series(A, "headless-post", "ai_web", lambda k: H_(W(HL, f"/api/{k}", m="POST"), ALL), 3, 60, True); series(A, "browser-post", "ai_web", lambda k: H_(W(uri=f"/api/{k}", m="POST"), ALL), 3, 60, False)
series(D_, "headless-too", "ai_web", lambda k: H_(W(HL if k % 2 else ns["CH"], f"/p{k}"), ALL), 5, 60, True)
series(J_, "waf-twice", "ai_waf", lambda k: refused, 4, 60, False); series(J_, "waf-twice", "ai_waf", lambda k: refusedj, 4, 60, False)  # both logs of the web firewall, four refusals: not five
series(G_, "tunnel", "ai_falco_login", lambda k: ({"Signature": "app-port-from-login"}, ('"proc.exepath":"/usr/bin/curl"', '"proc.exepath":"/usr/lib/openssh/sshd-session"')), 1, 1, True)
# one account, from a new address with every request. Three records of somebody else, and not: two, three pages of one record, three without an account
def who(k, name, e):
    new = address(name).replace("::", f":{k + 1:x}::"); ADDR[new] = name; return {**e, "cs-acct": hashlib.sha256(name.encode()).hexdigest()[:24]}, (address(name), new)
REC3, REC100 = "asked for 3+ different records", "read 100+ different records"
other = lambda uri, m="GET", st=403, deny="owner": {**W(uri=uri, m=m, st=st), "cs-deny": deny}
for name, make, n, hit in (("deny-yes", lambda k: other(f"/api/orders/{5000 + k}"), 3, True), ("deny-few", lambda k: other(f"/api/orders/{5000 + k}"), 2, False), ("deny-page", lambda k: other(f"/api/orders/5000/{'abc'[k]}"), 3, False), ("deny-kinds", lambda k: other(f"/api/{('orders', 'baskets', 'cards')[k]}/7"), 3, True), ("deny-change", lambda k: other(f"/api/orders/{5000 + k}", "DELETE", 200), 3, True)): series(REC3, name, "ai_web", lambda k: who(k, name, make(k)), n, 60, hit)
series(REC3, "deny-noname", "ai_web", lambda k: other(f"/api/orders/{5000 + k}"), 3, 60, False)
for name, make, n, hit in (("read-yes", lambda k: other(f"/api/orders/{k}", "GET", 200, ""), 100, True), ("read-few", lambda k: other(f"/api/orders/{k}", "GET", 200, ""), 99, False), ("read-same", lambda k: other(f"/api/orders/{k % 5}/items", "GET", 200, ""), 100, False), ("read-404", lambda k: other(f"/api/orders/{k}", "GET", 404, ""), 100, False),
                           ("change-yes", lambda k: other(f"/api/orders/{k}", ("PUT", "DELETE", "PATCH")[k % 3], (200, 204)[k % 2], ""), 10, True), ("change-few", lambda k: other(f"/api/orders/{k}", "DELETE", 200, ""), 9, False)): series(REC100, name, "ai_web", lambda k: who(k, name, make(k)), n, 1, hit)
L = "Successful login and attack"; banned = {"Signature": "fail2ban-ban ai-waf"}; decoy = ns["C"]["web_decoy_path"][0]
for name, login, more, hit in (("login-yes", H_(IN()), [(refused, "ai_waf")] * 5, 1), ("login-json", H_(IN()), [(refusedj, "ai_waf")] * 5, 1), ("login-few", H_(IN()), [(refused, "ai_waf")] * 4, 0), ("login-ban", PERSON, [(banned, "ai_ban")], 1), ("login-sshd", PERSON, [({"Signature": "fail2ban-ban sshd"}, "ai_ban")], 0), ("login-decoy", H_(IN()), [(decoy, "ai_web")], 1), ("login-only", H_(IN()), [], 0), ("ban-only", None, [(banned, "ai_ban")], 0)):
    series(L, name, "ai_web", lambda k: login, 1 if login else 0, 1, bool(hit), 700); [add(name, 600 - 10 * k, m, e) for k, (e, m) in enumerate(more)]
add("login-late", 2500, "ai_ban", banned); add("login-late", 400, "ai_web", H_(IN()))  # 35 minutes between them
# ---- cloud: the searches that count
AW, KU, VA, KEY_, STAFF = (ns[k] for k in ("AW", "KU", "VA", "KEY_", "STAFF")); NO, V_ = {"errorCode": "AccessDenied"}, "/SUBSCRIPTIONS/0/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-%d"
CA, CS, CK, CV, CE, CH3 = "AWS key refused", "AWS key read 10+", "Kubernetes account refused", "Azure application read 20+", "failed to sign in to 20+", "3+ kinds of secrets"
three(CA, "refused", "ai_aws", lambda k: AW(f"List{k}", **NO), 8, 60, False); series(CA, "roles", "ai_aws", lambda k: AW("AssumeRole", errorMessage=f"role/{k}", **NO), 3, 60, True); series(CA, "refused-staff", "ai_aws", lambda k: AW(f"List{k}", STAFF, **NO), 12, 40, False); series(CA, "refused-slow", "ai_aws", lambda k: AW(f"List{k}", **NO), 8, 120, False, 1000)
three(CS, "secrets", "ai_aws", lambda k: AW("GetSecretValue", requestParameters__secretId=f"db/{k}"), 10, 60, False); series(CS, "startdata", "ai_aws", lambda k: AW("DescribeInstanceAttribute", requestParameters__instanceId=f"i-{k}"), 10, 60, True)
three(CK, "kinds", "ai_kube", lambda k: KU("list", ("nodes", "clusterroles", "secrets")[k], responseStatus__code=403), 3, 60, False); series(CK, "spaces", "ai_kube", lambda k: KU("get", "secrets", objectRef__namespace=("shop", "default")[k], responseStatus__code=200), 2, 60, True); series(CK, "spaces-one", "ai_kube", lambda k: KU("get", "secrets", responseStatus__code=200), 9, 10, False)
series(CK, "spaces-known", "ai_kube", lambda k: KU("get", "secrets", who="system:serviceaccount:external-secrets:CASE-NAME", objectRef__namespace=f"n{k}", responseStatus__code=200), 9, 10, False)
three(CV, "vault", "ai_azure_log", lambda k: {**VA("azsdk-net/4.7"), "properties.requestUri": f"https://kv.vault.azure.net/secrets/s{k}?api-version=7.4"}, 20, 30, False); series(CV, "vaults", "ai_azure_log", lambda k: {**VA("azsdk-net/4.7"), "resultSignature": "Forbidden", "resourceId": V_ % k}, 3, 60, True); series(CV, "vaults-two", "ai_azure_log", lambda k: {**VA("azsdk-net/4.7"), "resultSignature": "Forbidden", "resourceId": V_ % (k % 2)}, 6, 60, False)
three(CE, "spray", "ai_azure", lambda k: {"more": {"userPrincipalName": f"person{k}@corp.example", "status": {"errorCode": 50126}}}, 20, 30, False); series(CE, "spray-ok", "ai_azure", lambda k: {"more": {"userPrincipalName": f"person{k}@corp.example", "status": {"errorCode": 0}}}, 25, 20, False)
hunt = ("cat /srv/app/.env", "cat /root/.aws/credentials", "find / -name id_rsa"); three(CH3, "hunt", "ai_process", lambda k: P(hunt[k]), 3, 60, False)
SEEN[A] |= {"adapts-yes", "adapts-few", "adapts-same"}; SEEN[D_] |= {"login-json"}; SEEN[J_] |= {"login-yes", "login-json"}  # events of one search that another one must find too. Checked with the counters of lab/splunk_real_logs.py
def length(text): return len(text if isinstance(text, str) else json.dumps(text))
def span(name): x = sv[name]["dispatch.earliest_time"]; return int(re.match(r"-(\d+)m@m$", x)[1]) * 60
WAIT = {"Server or protection program has become silent", "Log of a protection program sends nothing any more"}  # they need 25 minutes, or a week, of real waiting. Among the events here they only have to run without an error and to find nothing. silence() in tests/test_splunk_live.py lets a server and a program fall silent, with shorter limits. tests/test_check_silence.py calculates the conditions
GROUPS = {"One attacker with several addresses (4+ with attack signals in 30 min)"}  # it joins many addresses, and all addresses of these events are in one network. So here it must only run and find this network. Its own events: tests/test_many_addresses.py --splunk
def expected(name, extra=60):
    """{name of the case: number of its events} that this search must find. None as number: a search that counts by itself. extra: seconds between the time of the events and the search."""
    short = name.removeprefix("AI agents - ")
    if short in WAIT | GROUPS: return {}
    part = next((k for k in SEEN if k in short), None)
    if part: return dict.fromkeys(SEEN[part])
    if short not in title: raise NoLine(f'tests/splunk_cases.py does not know what the search "{short}" must find. Add events for it with series().')
    n = title[short]; m = kind(n); seen = [x for x in EV if x[1] + extra < span(name)]
    return dict(collections.Counter(x[0] for x in seen if any(k == m and rules[n][0].match(e) for k, e in x[4]) or (n == "web_field_too_long" and any(k == m for k, _ in x[4]) and length(x[3]) >= 5000)))
SEARCHES = [x for x in sv.sections() if x.startswith("AI agents - ")]
def check():
    """What can go wrong without anybody seeing it. A list of sentences, empty if all is well."""
    bad = []
    for n in SEARCHES:
        if not expected(n) and n.removeprefix("AI agents - ") not in WAIT | GROUPS: bad.append(f'no event of the test must be found by the search "{n}", so it is not tested')
    lines = [x for x in EV if not x[2].startswith("fields-")]
    for m in sorted(RAW):
        if not any(k == m for x in lines for k, _ in x[4]): bad.append(f"the macro {m} reads raw lines, but no test event has one for it")
    for name, _, f, line, own in lines:
        if f not in PROPS: bad.append(f"{name}: no settings for the log file {f}")
    for i, (n, e) in enumerate(cases):  # the reader of raw lines must see the same as the case says
        m = kind(n); line = raw(m, e)
        if line is None or n.startswith("win_"): continue
        got = [x for k, x in read(line) if k == m]
        if any(rules[r][0].match(e) != any(rules[r][0].match(x) for x in got) for r in rules if kind(r) == m): bad.append(f"line{i} ({n}): the reader of raw lines and the case do not agree")
    for m in ("ai_waf", "ai_guard", "ai_falco_login"):  # JSON logs: a field can hold two values there, see mvindex in tools/build_splunk.py
        if re.search(r"dest=(host|if\([^|]*host)\b", mc[m]["definition"]): bad.append(f"the macro {m} takes all values of the field host, so one event can become two")
    for i, (sig, _, line) in enumerate(ns["RAW"]):
        got = [x.get("Signature") for k, x in read(line) if k in RAW - CLOUDLOG]
        if got != ([sig] if sig else []): bad.append(f"raw{i}: the reader finds {got}, the line is {sig}")
    for m in ("ai_waf", "ai_guard", "ai_falco_login", "ai_firewall", "ai_ids"):  # does the stop work?
        try: raw(m, {"Signature": "AISOC a new signature" if m == "ai_ids" else "a-new-signature"}); bad.append(f"a new signature without a log line is not noticed ({m})")
        except NoLine: pass
    return bad
if __name__ == "__main__":
    b_ = check(); print("\n".join("FAIL " + x for x in b_[:40])); print(len(EV), "events,", len({x[0] for x in EV}), "names,", len(SEARCHES), "searches,", len(b_), "problems"); sys.exit(bool(b_))
