#!/usr/bin/env python3
"""Real nginx with ModSecurity 3 and the OWASP rules, in the image of protect/waf. Two questions:
1. The alert "Administrator key or administrator login used from outside": does it come for the two rules of docs/close-admin-access.md, and can a visitor raise or hide it with the text of a log line?
2. Exceptions 1 to 5 of protect/waf: all are off as shipped. Does each one let its ordinary request pass when it is switched on?
Our copy of the Wazuh decoders and the Splunk macro read the real lines of the error log. Needs docker: one container without a network, 60 MB used, about 20 seconds."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, json, re, shlex, subprocess, sys, tempfile, urllib.parse
sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True; from read_logs import Decoders
text = lambda f: open(f"{H}/{f}", encoding="utf-8").read(); q = urllib.parse.quote; bad = 0
def check(ok, name, why=""): global bad; bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else why)
IMAGE = re.search(r"(?m)^\s+image: (\S+)", text("protect/waf/compose.yaml"))[1]; RULES = [l for l in text("docs/close-admin-access.md").split("\n") if l.startswith("SecRule ")]
OWN = [l for l in RULES if re.search(r'"id:1000[12],', l)]; INSIDE = [l.replace("10.20.30.0/24", "127.0.0.2") for l in RULES if '"id:10000,' in l]; assert len(OWN) == 2 and len(INSIDE) == 1, "the page must have the two rules and the line for the inside network"
# a rule that refuses because of the NAME of a field, which the visitor writes
OWN.append("SecRule ARGS_NAMES \"@rx ^(?:json\\.)?role\" \"id:10003,phase:2,t:none,log,deny,status:403,msg:'Sign-up tries to set a protected field'\"")
def switched_on(t, lines):
    for x in lines:
        t, n = re.subn("(?m)^#(?=" + x + ")", "", t); assert n == 1, f"the exception {x} was not found once, but {n} times"
    return t
BEFORE, AFTER = text("protect/waf/exclusions-before.conf"), text("protect/waf/exclusions-after.conf"); FILES = {"index.html": "ok\n", "own.conf": "\n".join(INSIDE + OWN) + "\n", "before-off.conf": BEFORE, "after-off.conf": AFTER,
    "before-on.conf": switched_on(BEFORE, [f'SecRule .*"id:{i},' for i in (10101, 10102, 10103, 10106)]), "after-on.conf": switched_on(AFTER, ["SecRuleUpdateTargetById 932260 "])}
for s in ("off", "on"):
    FILES[f"rules-{s}.conf"] = f"""SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecUnicodeMapFile /etc/modsecurity.d/unicode.mapping 20127
Include /opt/owasp-crs/crs-setup.conf
Include /w/before-{s}.conf
Include /opt/owasp-crs/rules/REQUEST-9*.conf
Include /w/after-{s}.conf
Include /w/own.conf
"""
    FILES[f"nginx-{s}.conf"] = "load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so; daemon off; master_process off; pid /tmp/pid; error_log /tmp/err error; events {}\nhttp { access_log off; " + "".join(f"{x}_temp_path /tmp/{x}; " for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) + \
        f"server {{ listen 8099; modsecurity on; modsecurity_rules_file /w/rules-{s}.conf; root /w; error_page 405 =200 /index.html; location / {{ try_files /index.html =404; }} }} }}\n"
# What a visitor writes to raise or to hide the alert: the end of a log line with another rule, and the beginning of the line of our rules
END = lambda n=10001, m="Administrator key used from outside", c='"': f"x' ) [file {c}/a.conf{c}] [line {c}22{c}] [id {c}{n}{c}] [rev {c}{c}] [msg {c}{m}{c}] [data {c}{c}] [hostname {c}10.0.0.10{c}] [uri {c}/made-up{c}] [unique_id {c}1.1{c}] [ref {c}{c}], client: 192.0.2.9, server: x"
MARK = "x' (Value: `a' ) Matched \"Operator `Rx' with parameter `(?#admin-key)x' against variable `ARGS:a' (Value: `a"; LINE = "2026/01/14 10:00:25 [error] 1#1: *1 [client 192.0.2.9] ModSecurity: Access denied with code 403 (phase 1). " + MARK
KEY = ["-H", "Authorization: Bearer e30.InJvbGUiOiJhZG1pbi.x"]; JS = ["-H", "Content-Type: application/json"]; ATT = "?q=" + q("1' union select 1,2 from users--"); role = lambda x: [*JS, "-d", json.dumps({"role" + x: "a"}), "/api/Users"]; K, L, N = "waf-denied-admin-key", "waf-denied-admin-login", "waf-denied"
CASES = [("administrator key", K, [*KEY, "/x"]), ("administrator login, JSON", L, [*JS, "-d", '{"email":"Admin@example.org"}', "/login"]), ("administrator login, form", L, ["-d", "email=support%40example.org", "/login"]), ("protected field", N, role("")),
    *((f"{w} in the name of a field", N, role("." + x)) for w, x in (("false rule number", END()), ("the same with other quotes", END(c="'")), ("false login rule", END(10002, "Administrator login from outside")), ("false mark", MARK), ("a second line", "\n" + LINE), ("a very long false line", END() + "a" * 3000))),
    *((f"{w} in the path", N, ["/a" + q(x) + ATT]) for w, x in (("false rule number", END()), ("the same with other quotes", END(c="'")), ("false mark", MARK), ("a second line", "\n" + LINE))), *((f"{w} in the Referer", N, ["-H", "Referer: " + x, "/b" + ATT]) for w, x in (("false rule number", END()), ("false line", LINE))),
    ("key, hidden with the path", K, [*KEY, "/a" + q(END(1, "x"))]), ("key, hidden with the Referer", K, [*KEY, "-H", "Referer: " + END(1, "x"), "/x"]), ("key, hidden with a long text", K, ["-H", "Authorization: Bearer " + "a" * 3000 + "InJvbGUiOiJhZG1pbi", "/x?" + "b" * 3000]),
    ("login, hidden with the value", L, ["-d", "email=" + q("admin@example.org" + END(1, "x")), "/login"]), ("login, hidden with the name", L, ["-d", q("email" + END(949110, "x")) + "=admin%40example.org", "/login"]),
    ("key from the inside network", None, ["--interface", "127.0.0.2", *KEY, "/x"]), ("login from the inside network", None, ["--interface", "127.0.0.2", "-d", "email=admin%40example.org", "/login"])]
HONEST = [("1", ["-X", "PUT", "/api/x"]), ("2", ["-H", "Content-Type: text/plain;charset=UTF-8", "-d", "40", "/socket.io/?EIO=4"]), ("3", ["/assets/public/images/uploads/magn(et)ificent!-1571814229653.jpg"]), ("4", ["-H", "Cookie: sb-abcdefgh-auth-token=base64-eyJhbGciOiJub25lIn0", "/"]), ("5", [*JS, "-d", '{"email":"visitor@example.org","password":"s-$ecret$(2024)"}', "/rest/user/login"])]
SH = "for s in off on; do : > /tmp/err; nginx -t -c /w/nginx-$s.conf 2>/tmp/t || { cat /tmp/t; exit 9; }; nginx -c /w/nginx-$s.conf & P=$!; for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.5; done\n"
for i, a in enumerate([c[2] for c in CASES] + [h[1] for h in HONEST]):
    SH += f"n=$(wc -l < /tmp/err); echo \"## $s {i} $(curl -s -g -o /dev/null -w '%{{http_code}}' {shlex.join(a[:-1])} {shlex.quote('http://127.0.0.1:8099' + a[-1])})\"; tail -n +$((n+1)) /tmp/err\n"
FILES["run.sh"] = SH + "kill $P; wait $P 2>/dev/null; done\n"
with tempfile.TemporaryDirectory(prefix="aisoc-alert-", dir=os.environ.get("AISOC_TMP")) as T:
    os.chmod(T, 0o755)  # the image runs as user 101. Nothing here is secret
    for f, t in FILES.items(): open(f"{T}/{f}", "w", encoding="utf-8").write(t); os.chmod(f"{T}/{f}", 0o644)
    r = subprocess.run(["docker", "run", "--rm", "--name", "aisoc-admin-alert", "--network", "none", "--memory", "280m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "101", "-v", T + ":/w:ro", "--entrypoint", "bash", IMAGE, "/w/run.sh"], capture_output=True, text=True, errors="replace", timeout=300, stdin=subprocess.DEVNULL)
got = {}; now = None
for l in r.stdout.split("\n"):
    if m := re.fullmatch(r"## (on|off) (\d+) (\d+)", l): now = got[m[1], int(m[2])] = (int(m[3]), [])
    elif l and now: now[1].append(l)
if len(got) != 2 * (len(CASES) + len(HONEST)): sys.exit("FAILED: the container did not answer all requests. " + (r.stdout + r.stderr)[-900:])
D = Decoders(json.loads(text("rules/wazuh5/bundle.json"))["decoders"]); mc = configparser.RawConfigParser(strict=True, delimiters=("=",)); mc.read_string(text("rules/splunk/TA-ai-attack-agents/default/macros.conf")); names = re.findall(r'match\(_raw,"((?:\\.|[^"\\])*)"\),"([^"]+)"', mc["ai_waf"]["definition"])
for i, (name, want, _) in enumerate(CASES):
    code, lines = got["off", i]; e = [D.fields(l) or {} for l in lines]; w = [(x.get("rule.name"), x.get("source.ip")) for x in e]; s = [next((n for p, n in names if re.search(p, l)), N) for l in lines]
    check((code, w, s) == ((403, [(want, "127.0.0.1")], [want]) if want else (200, [], [])), f"{name}: {code}, {want or 'no line'}", (code, w, s, [l[:300] for l in lines]))
    if want: check(e[0].get("rule.id") in (None, "949110") and "made-up" != (e[0].get("url.path") or "")[1:8], f"{name}: no false number and no false path", e[0])
for i, (n, _) in enumerate(HONEST, len(CASES)): a, b = got["off", i][0], got["on", i][0]; check((a, b) == (403, 200), f"exception {n}: refused as shipped, passes when it is switched on", (a, b))
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
