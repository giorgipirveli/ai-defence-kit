#!/usr/bin/env python3
"""Real nginx with ModSecurity 3 and the OWASP rules, in the image of protect/waf. The rules 12 and 13 of protect/waf/exclusions-before.conf (10112 to 10115):
Is every file refused that tells its reader to open another file, or that leaves its folder when it is unpacked? Do honest files pass? Do Wazuh, Splunk, fail2ban and tools/waf_report.py name the refusal?
Three times: the web firewall of this kit (JSON log), an own nginx (error log), and watch mode. Needs docker: one container without a network, 180 MB used, about 40 seconds.
--files FOLDER: no docker. Counts how many files of a folder both patterns hit, for example your own uploads of last year."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import configparser, io, json, random, re, shlex, subprocess, sys, tempfile, zipfile
sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True; import waf_report; from read_logs import Decoders
text = lambda f: open(f"{H}/{f}", encoding="utf-8").read(); bad = 0
def check(ok, name, why=""): global bad; bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else why)
BEFORE = text("protect/waf/exclusions-before.conf")
def pattern(n):
    """The pattern of one rule, so that Python can use it too"""
    p = re.search(r'(?m)^SecRule REQUEST_BODY\S* "@rx \(\?#upload-attack\)(.*)" \\\n\s+"id:%d,' % n, BEFORE)[1]; return re.compile(p.encode())
if "--files" in sys.argv:
    n = 0; hits = []
    for d, _, fs in os.walk(sys.argv[sys.argv.index("--files") + 1]):
        for f in (os.path.join(d, x) for x in fs):
            try:
                if not os.path.isfile(f) or os.path.getsize(f) > 13107200: continue  # bigger ones are refused anyway (MODSEC_REQ_BODY_LIMIT)
                b = open(f, "rb").read(); n += 1
            except OSError: continue
            hits += [(w, f) for w, r, t in (("XML", pattern(10112), b.replace(b"\0", b"")), ("archive", pattern(10113), b)) if r.search(t)]
    print(*(f"{w}: {f}" for w, f in hits), f"{n} files read, {len(hits)} would be refused", sep="\n"); sys.exit()
def z(*names, comp=zipfile.ZIP_DEFLATED, swap=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", comp) as f:
        for n in names: n, d = n if isinstance(n, tuple) else (n, b"hello world " * 20); i = zipfile.ZipInfo("x"); i.filename = n; i.compress_type = comp; f.writestr(i, d)
    r = b.getvalue(); return r.replace(*swap, 1) if swap else r
doc = lambda dtd, body="", head="": f'<?xml version="1.0"{head}?>\n<!DOCTYPE r [ {dtd} ]>\n<r>{body}</r>'; ENT = '<!ENTITY x SYSTEM "file:///etc/passwd">'; XXE = doc(ENT, "&x;"); rnd = random.Random(5); STORED = zipfile.ZIP_STORED
FILL = "".join(f'<p id="{i}">text {i}</p>\n' for i in range(300000))[:9_500_000]  # a big file: the sign stands at its end
SVG = '<?xml version="1.0" encoding="%s"?>\n<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" [\n\t<!ENTITY ns_svg "http://www.w3.org/2000/svg">\n\t<!ENTITY ns_xlink "http://www.w3.org/1999/xlink">\n]>\n<svg xmlns="&ns_svg;" xmlns:xlink="&ns_xlink;"><rect width="1" height="1"/></svg>'
ATTACK = {"XML with a file of the server": XXE, "XML, PUBLIC": XXE.replace("SYSTEM", 'PUBLIC "a"'), "XML, address on this server": XXE.replace("file:///etc/passwd", "http://127.0.0.1:8080/admin"), "XML, single quotes": XXE.replace('"file:///etc/passwd"', "'file:///etc/passwd'"), "XML, other blanks": XXE.replace(" x SYSTEM ", "\n\tx\r\n SYSTEM\n"),
 "XML, list of names on another server": doc('<!ENTITY % x SYSTEM "http://files.example.test/x.dtd"> %x;'), "XML, hidden in a name of its own": doc("<!ENTITY % a \"&#60;!ENTITY x SYSTEM 'file:///etc/passwd'&#62;\"> %a;", "&x;"), "XML in UTF-16": doc(ENT, "&x;", ' encoding="UTF-16"').encode("utf-16"), "XML in UTF-16, other order": b"\xfe\xff" + XXE.encode("utf-16-be"),
 "XML in UTF-7": b'<?xml version="1.0" encoding="UTF-7"?>+ADwAIQ-DOCTYPE r +AFsAPAAh-ENTITY x SYSTEM +ACI-file:///etc/passwd+ACIAPgBdAD4-+ADw-r+AD4AJg-x+ADsAPA-/r+AD4-', "XML in EBCDIC": doc(ENT, "&x;", ' encoding="cp037"').encode("cp037"), "XML, very long name": XXE.replace(" x ", " x" + "y" * 5000 + " "), "XML, at the end of a big file": doc("<!-- " + FILL + " -->" + ENT, "&x;"), "XML, behind 300,000 honest names": doc("".join(f'<!ENTITY a{i} "b">' for i in range(300000)) + ENT, "&x;"), "SVG picture": (SVG % "utf-8").replace("<!ENTITY ns_svg", ENT + "<!ENTITY ns_svg"),
 "ZIP, name goes up": z("../../etc/cron.d/x"), "ZIP, Windows form": z("..\\..\\x.txt"), "ZIP, goes up in the middle": z("a/b/../../../x"), "ZIP, second name": z("readme.txt", "../x"), "ZIP, not packed": z("../x", comp=STORED), "ZIP, odd signs in the name": z("a(1)='\"/../../x"), "ZIP, name behind 9 MB": z(("big.bin", rnd.randbytes(9_000_000)), "../x"), "ZIP, the two lists of names differ": z("aaa/x", swap=(b"aaa/x", b"../xx")), "ZIP, called a Word file": z("[Content_Types].xml", "word/../../../x")}
HONEST = {"SVG with a DOCTYPE and own names": SVG % "utf-8", "the same in UTF-16": (SVG % "UTF-16").encode("utf-16"), "Apple list file": '<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist/>', "order with a DOCTYPE SYSTEM": '<?xml version="1.0"?><!DOCTYPE cXML SYSTEM "http://xml.cXML.org/schemas/cXML/1.2.014/cXML.dtd"><cXML/>', "page that explains the attack": "<p>Write &lt;!ENTITY x SYSTEM &quot;a&quot;&gt; to load a file</p>",
 "Word file": z("[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels"), "ZIP with dots in names": z("a.txt", "b/c..d/e.txt", "v1../x.txt", "b/...txt"), "ZIP, not packed, with ../ in its files": z(("a.html", b'<img src="../../b.png"><a href=../../x>'), ("b/c.css", b"@import '../../x.css'"), ("b.sh", b"../../run.sh\n"), comp=STORED), "ZIP with links to other folders": z(("lib/x", "../../lib/x.so"), ("lib/y", "/../x"), comp=STORED),
 "12 MB of random data": rnd.randbytes(12_000_000), "9 MB page": FILL, "PDF": b"%PDF-1.7\n" + rnd.randbytes(2000) + b"\n%%EOF",
 "text made to be slow, 1": "<!ENTITY" * 1_500_000, "text made to be slow, 2": "<!ENTITY " + "a" * 12_000_000, "text made to be slow, 3": "<!ENTITY a SYSTEM " * 660_000}
typ = lambda t: ["-H", "Content-Type: " + t, "--data-binary"]; FILES = {**ATTACK, **HONEST}; name = {n: f"f{i}" for i, n in enumerate(FILES)}; f_ = lambda n: "@/w/" + name[n]; XN = [n for n in ATTACK if n.startswith("XML") and len(ATTACK[n]) < 1000]; PLAIN = "order with a DOCTYPE SYSTEM"
UP, ZUP, NO = "XML asks", "Archive with", None
CASES = [("upload: " + n, UP if not n.startswith("ZIP") else ZUP, ["-F", f"file={f_(n)};type=application/octet-stream", "/upload"]) for n in ATTACK] + [("sent directly: " + n, UP, [*typ("application/xml"), f_(n), "/api"]) for n in XN] + [("upload: " + n, NO, ["-F", f"file={f_(n)};type=application/octet-stream", "/upload"]) for n in HONEST] + [("sent directly: " + PLAIN, NO, [*typ("application/xml"), f_(PLAIN), "/api"]),
 ("SVG sent directly", UP, [*typ("image/svg+xml"), f_("SVG picture"), "/api"]), ("ZIP sent directly", ZUP, [*typ("application/zip"), f_("ZIP, name goes up"), "/api"]), ("XML called text/plain", UP, [*typ("text/plain"), f_(XN[0]), "/api"]), ("XML in a form field", UP, ["--data-urlencode", "xml@/w/" + name[XN[0]], "/api"]), ("XML in a field of an upload form", UP, ["-F", "xml=</w/" + name[XN[0]], "/api"]), ("XML in JSON", UP, [*typ("application/json"), "@/w/json", "/api"]), ("XML in JSON, < written as \\u003c", UP, [*typ("application/json"), "@/w/json2", "/api"]),
 ("broken XML", "Failed to parse", [*typ("application/xml"), "<a><b></a>", "/api"]), ("another website made the browser send it", UP, ["-H", "Sec-Fetch-Site: cross-site", "-F", f"file={f_(XN[0])}", "/upload"])]
RULES = """SecRuleEngine %s
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 1048576
SecArgumentsLimit 1000
SecPcreMatchLimit 100000
SecPcreMatchLimitRecursion 100000
SecTmpDir /tmp
SecDataDir /tmp
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^0"
SecAuditLogParts AHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /tmp/audit
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"
SecUnicodeMapFile /etc/modsecurity.d/unicode.mapping 20127
Include /opt/owasp-crs/crs-setup.conf
Include /w/before.conf
Include /opt/owasp-crs/rules/REQUEST-9*.conf
Include /w/after.conf
"""
wlog = text("protect/waf/waf-log.conf").replace("/var/log/ai-waf/ai.json.log", "/tmp/json"); assert "/tmp/json" in wlog and "modsecurity_use_error_log off;" in wlog
W = {"before.conf": BEFORE, "after.conf": text("protect/waf/exclusions-after.conf"), "agents.conf": text("protect/nginx-ai-agents.conf"), "waf-log.conf": wlog, "own-log.conf": "access_log off;\n", "ok.html": "ok\n", "json": json.dumps({"xml": XXE}), "json2": json.dumps({"xml": XXE}).replace("<", "\\u003c"), **{name[n]: t for n, t in FILES.items()}}
MODES = {"kit": ("On", "waf-log"), "own": ("On", "own-log"), "watch": ("DetectionOnly", "waf-log")}
for m, (engine, log) in MODES.items():
    W[f"rules-{m}.conf"] = RULES % engine
    W[f"nginx-{m}.conf"] = "load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so; daemon off; master_process off; pid /tmp/pid; error_log /tmp/err error; events {}\nhttp { client_max_body_size 20m; " + "".join(f"{x}_temp_path /tmp/{x}; " for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) + f"include /w/agents.conf; include /w/{log}.conf; server {{ listen 8099; modsecurity on; modsecurity_rules_file /w/rules-{m}.conf; root /w; error_page 404 405 =200 /ok.html; location / {{ try_files /ok.html =404; }} }} }}\n"
SH = "for s in " + " ".join(MODES) + "; do : > /tmp/err; : > /tmp/json; : > /tmp/audit; nginx -t -c /w/nginx-$s.conf 2>/tmp/t || { cat /tmp/t; exit 9; }; nginx -c /w/nginx-$s.conf & P=$!; for i in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.5; done\n"
for i, (_, _, a) in enumerate(CASES): SH += f"for l in err json audit; do wc -l < /tmp/$l > /tmp/n-$l; done; echo \"## $s {i} $(curl -s -g -o /dev/null -w '%{{http_code}}' -H Expect: {shlex.join(a[:-1])} {shlex.quote('http://127.0.0.1:8099' + a[-1])})\"; for l in err json audit; do tail -n +$(($(cat /tmp/n-$l)+1)) /tmp/$l | sed \"s/^/$l /\"; done\n"
W["run.sh"] = SH + "kill $P; wait $P 2>/dev/null; done\n"
with tempfile.TemporaryDirectory(prefix="aisoc-upload-", dir=os.environ.get("AISOC_TMP")) as T:
    os.chmod(T, 0o755)  # the image runs as user 101. Nothing here is secret
    for f, t in W.items(): open(f"{T}/{f}", "wb").write(t if isinstance(t, bytes) else t.encode()); os.chmod(f"{T}/{f}", 0o644)
    IMAGE = re.search(r"(?m)^\s+image: (\S+)", text("protect/waf/compose.yaml"))[1]
    r = subprocess.run(["docker", "run", "--rm", "--name", "aisoc-uploads", "--network", "none", "--memory", "290m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "101", "-v", T + ":/w:ro", "--entrypoint", "bash", IMAGE, "/w/run.sh"], capture_output=True, text=True, errors="replace", timeout=600, stdin=subprocess.DEVNULL)
got = {}; now = None
for l in r.stdout.split("\n"):
    if m := re.fullmatch(r"## (\w+) (\d+) (\d+)", l): now = got[m[1], int(m[2])] = {"code": int(m[3]), "err": [], "json": [], "audit": []}
    elif now and (m := re.match(r"(err|json|audit) (.+)", l)) and (m[1] != "err" or re.match(r"[0-9/]{10} ", m[2])): now[m[1]].append(m[2])  # the reader of XML also writes notes of its own into the error log
if len(got) != len(MODES) * len(CASES): sys.exit("FAILED: the container did not answer all requests. " + (r.stdout + r.stderr)[-900:])
D = Decoders(json.loads(text("rules/wazuh5/bundle.json"))["decoders"]); mc = configparser.RawConfigParser(strict=True, delimiters=("=",)); mc.read_string(text("rules/splunk/TA-ai-attack-agents/default/macros.conf")); Q = mc["ai_waf"]["definition"]
marks = re.findall(r'match\(_raw,"((?:\\.|[^"\\])*)"\),"([^"]+)"', Q); first = re.search(r'rex field=_raw "((?:\\.|[^"\\])*)" \| where', Q)[1].replace("(?<", "(?P<"); fail = re.search(r"(?m)^failregex = (.*)$", text("protect/fail2ban/filter-ai-waf.conf"))[1].replace("<HOST>", "[0-9.]+")
def splunk(l):
    m = re.search(first, l); return m and next((n for p, n in marks if re.search(p, l)), "waf-denied-upload" if m["ai_file"] else "waf-denied")
banned = lambda l: bool(re.search(fail, re.sub(r'^\{"time":"[^"]*', "", l)))
for i, (n, want, _) in enumerate(CASES):
    k, o, w = (got[m, i] for m in MODES); up = want in (UP, ZUP); cross = "another website" in n; code = 415 if up else 400 if want else 200; word = "blocked-link" if cross else "blocked-file" if up else "refused-format" if want else ""
    j = json.loads(k["json"][0]) if len(k["json"]) == 1 else {}; e = D.fields(k["json"][0]) or {} if j else {}; sign = "waf-denied-upload" if up and not cross else None
    say = (k["code"], j.get("status"), j.get("waf"), e.get("rule.name"), splunk(k["json"][0]) if j else 0, banned(k["json"][0]) if j else 0, len(k["err"])); check(say == (code, code, word, sign, sign, bool(sign), 0), f"{n}: {code} {word}", say)
    e = [(D.fields(l) or {}).get("rule.name") for l in o["err"]]; s = [splunk(l) for l in o["err"]]; x = ["waf-denied-upload"] if up else ["waf-denied"] if want else []; check((o["code"], e, s) == (code, x, x), f"{n}, own nginx: {x or 'no line'}", (o["code"], e, s, [l[:300] for l in o["err"]]))
    # watch mode refuses nobody, and the report shows the rule. text/plain and the like give points of their own there
    a = [waf_report.parse(l) for l in w["audit"]]; hit = [m for x in a if x and x["over_limit"] for _, m, _ in x["rules"]]; check(w["code"] == 200 and (any(m.startswith(want) for m in hit) if want else not hit), f"{n}, watch mode: passes, {'the report names it' if want else 'nothing in the report'}", (w["code"], hit, a))
    a = [waf_report.parse(l) for l in k["audit"]]; check(not want or any(x and x["over_limit"] and any(m.startswith(want) for _, m, _ in x["rules"]) for x in a), f"{n}: the report of the blocking mode names it", a)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
