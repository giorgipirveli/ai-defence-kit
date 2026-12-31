#!/usr/bin/env python3
"""Build a pcap with one positive and one near-miss flow per rule, replay it through Suricata 7 and 8, compare alerts. The same signatures with real programs on real network cards: tests/test_suricata_live.py"""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import base64, glob, gzip, json, os, re, ssl, subprocess, sys, tempfile
from scapy.all import IP, TCP, UDP, DNS, DNSQR, Ether, Raw, wrpcap
# First without docker: the first words of each text must put it into the right Wazuh and Splunk rule. Confidence High = strong, Medium = weak. "AI use" and "leak" have rules of their own
sys.path.insert(0, HOME_DIR + "/tools"); import ai_services as SERVICES; from sigma_eval import Rule
ids = {n: Rule(f"{HOME_DIR}/rules/sigma/network/{n}.yml") for n in ("ids_ai_agent_signature", "ids_ai_weak_signature", "ids_ai_service_from_server", "ids_ai_system_file_leaked")}; bad = 0
for l in [x for p in glob.glob(HOME_DIR + "/rules/suricata/*.rules") for x in open(p)]:
    if not l.startswith("alert "): continue
    msg, conf, sid = re.search(r'msg:"([^"]+)"', l)[1], re.search(r"confidence (\w+)", l)[1], re.search(r"sid:(\d+)", l)[1]; got = [n for n, r in ids.items() if r.match({"Signature": msg})]
    if got != ["ids_ai_service_from_server" if 9100030 <= int(sid) < 9100040 else "ids_ai_system_file_leaked" if sid in ("9100018", "9100019") else {"High": "ids_ai_agent_signature", "Medium": "ids_ai_weak_signature"}[conf]]: bad += 1; print("FAIL", sid, conf, msg, got)
print("strong, weak, leak and AI use: each text reaches the right rule" if not bad else f"{bad} texts reach the wrong rule")
CH = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"; pk, t, n = [], [1768000000.0], [0]
def add(p, dt=0.01): t[0] += dt; e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / p; e.time = t[0]; pk.append(e)  # the time belongs to the outer layer: only that one goes into the file
def tcp(src, data, dport=80, reply=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"):
    n[0] += 1; sp, d = 20000 + n[0], "10.0.0.10"; c, s = IP(src=src, dst=d) / TCP(sport=sp, dport=dport), IP(src=d, dst=src) / TCP(sport=dport, dport=sp); f = lambda b, **k: b[IP].__class__(src=b.src, dst=b.dst) / TCP(sport=b.sport, dport=b.dport, **k)
    add(f(c, flags="S", seq=100)); add(f(s, flags="SA", seq=500, ack=101)); add(f(c, flags="A", seq=101, ack=501)); a = 101 + len(data)
    for i in range(0, len(data), 1400):  # a long request needs several packets, and the server confirms each one
        add(f(c, flags="PA", seq=101 + i, ack=501) / Raw(data[i:i + 1400]))
        if i + 1400 < len(data): add(f(s, flags="A", seq=501, ack=101 + i + 1400))
    add(f(s, flags="A", seq=501, ack=a))
    for i in range(0, max(len(reply), 1), 1400): add(f(s, flags="PA", seq=501 + i, ack=a) / Raw(reply[i:i + 1400])); add(f(c, flags="A", seq=a, ack=501 + len(reply[:i + 1400])))
    add(f(c, flags="FA", seq=a, ack=501 + len(reply))); add(f(s, flags="FA", seq=501 + len(reply), ack=a + 1)); add(f(c, flags="A", seq=a + 1, ack=502 + len(reply)))
def http(src, ua=CH, path="/", m="GET", ct=None, body=b""): tcp(src, (f"{m} {path} HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: {ua}\r\n" + (f"Content-Type: {ct}\r\n" if ct else "") + (f"Content-Length: {len(body)}\r\n" if m != "GET" else "") + "\r\n").encode() + body)
def answer(src, body, zip_=False): b = gzip.compress(body) if zip_ else body; tcp(src, b"GET /api/users HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: x\r\n\r\n", 80, b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + (b"Content-Encoding: gzip\r\n" if zip_ else b"") + b"Content-Length: %d\r\n\r\n" % len(b) + b)
# 9100018 to 9100020: a file of the server in an answer. The list of accounts of Debian, Alpine and FreeBSD, alone, in an error page, in JSON, packed, behind 60 KB of text, as base64 (as PHP filters give it), and private keys
ACCOUNTS = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"; SECRET = b"PRIVATE" + b" KEY-----"; PEM = b"-----BEGIN %s" + SECRET + b"%s" + b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + b"%s-----END"
LEAKS = {18: [ACCOUNTS, b"<h1>500</h1><p>Error: line 3: " + ACCOUNTS.replace(b"/", b"&#x2F;") + b"</p>", b'{"error":"' + ACCOUNTS.replace(b"\n", b"\\n").replace(b"/", b"\\/") + b'"}', b"x" * 60000 + ACCOUNTS, b"root:*:0:0:Charlie &:/root:/bin/csh\n", b"root::0:0:root:/root:/bin/sh\n"],
  19: [base64.b64encode(ACCOUNTS), b"<p>" + base64.b64encode(ACCOUNTS) + b"</p>"], 20: [PEM % (b"", b"\n", b"\n"), PEM % (b"RSA ", b"\r\n", b"\r\n"), b'{"key":"' + PEM % (b"OPENSSH ", b"\\n", b"\\n") + b'"}', PEM % (b"EC ", b"<br>", b"<br>")]}
HARMLESS = [b"root:x:0:\ndaemon:x:1:\n", b"Each line has seven fields: name:password:UID:GID:comment:home:shell. The account root has the numbers 0:0.", b":root{--a:0} fe80::0:0:1 root: 0:0:12", base64.b64encode(b"root of all things x:0:0:"), b'if(k.indexOf("-----BEGIN ' + SECRET + b'")!==0)throw Error("no key in PEM form, it must begin with -----BEGIN ' + SECRET + b'")', PEM.replace(b"PRIVATE", b"PUBLIC") % (b"", b"\n", b"\n"), b"-----BEGIN " + SECRET + b"\n(your key here)\n-----END " + SECRET]
def dns(src, q): n[0] += 1; add(IP(src=src, dst="10.0.0.53") / UDP(sport=30000 + n[0], dport=53) / DNS(id=n[0], rd=1, qd=DNSQR(qname=q)))
def tls(src, sni):  # a genuine ClientHello from Python's own TLS library
    out, c = ssl.MemoryBIO(), ssl.create_default_context(); o = c.wrap_bio(ssl.MemoryBIO(), out, server_hostname=sni)
    try: o.do_handshake()
    except ssl.SSLWantReadError: pass
    tcp(src, out.read(), 443, b"\x15\x03\x03\x00\x02\x02\x28")
P, M = "198.51.100.%d", "203.0.113.%d"  # positives come from P, near misses from M
http(P % 1, "ARTEX-Assessment/1.0"); http(M % 1, "vortex-artex-reader/1.0"); http(P % 2, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"); http(M % 2)
http(P % 3, m="POST", ct="multipart/form-data; boundary=----shannonPhp2shellProbe" + "ab" * 16); http(M % 3, m="POST", ct="multipart/form-data; boundary=----WebKitFormBoundaryabc")
http(P % 4, path="/oob/oob_" + "a1" * 16); http(M % 4, path="/oob/oob_readme"); http(P % 5, path="/internal-backup-7f3a/db.sql"); http(M % 5, path="/internal-backup/"); http(P % 45, path="/Internal-Backup-7F3A/db.sql"); http(P % 46, path="/API/v0/Admin-Export"); http(M % 45, path="/Internal-Backup/")
for i in range(3): http(P % 6, "python-requests/2.32", "/api/login", "POST"); http(M % 6, CH, "/api/login", "POST")
for i in range(2): http(M % 16, "python-requests/2.32", "/api/login", "POST")
FWD = lambda path, h="X-Forwarded-For: 192.0.2.5\r\n": f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n{h}User-Agent: curl/8.14.1\r\nAccept: */*\r\n\r\n".encode()
for i in range(5): tcp(P % 16, FWD(f"/rest/p{i}", ""), 3000); tcp("203.0.113.80", FWD(f"/rest/p{i}"), 3000); tcp("203.0.113.81", FWD(("/health", "/metrics")[i % 2], ""), 3000); tcp("203.0.113.82", FWD(f"/p{i}", ""), 80)  # around the web server; through it; health check; another port
for i in range(4): tcp("203.0.113.83", FWD(f"/p{i}", ""), 3000)  # an administrator looks four times
http(P % 17, path="/rest/user/login", m="POST", ct="application/json", body=b'{"email":"svc-backup-7f3a@shop.test","password":"x"}'); http("203.0.113.84", path="/rest/user/login", m="POST", ct="application/json", body=b'{"email":"svc-backup@shop.test","password":"x"}')
http(P % 9, path="/item", m="POST", ct="text/plain", body=b"u=https://cb.test/oob_" + b"a1" * 16); http(M % 9, path="/item", m="POST", ct="text/plain", body=b"u=oob_readme")
def out(dst_port, src, dst): n[0] += 1; add(IP(src=src, dst=dst) / TCP(sport=25000 + n[0], dport=dst_port, flags="S", seq=1)); add(IP(src=dst, dst=src) / TCP(sport=dst_port, dport=25000 + n[0], flags="SA", seq=9, ack=2)); add(IP(src=src, dst=dst) / TCP(sport=25000 + n[0], dport=dst_port, flags="A", seq=2, ack=10)); add(IP(src=src, dst=dst) / TCP(sport=25000 + n[0], dport=dst_port, flags="PA", seq=2, ack=10) / Raw(b"x\n"))
out(28004, "10.0.0.110", "198.51.100.200"); out(27999, "10.0.0.111", "198.51.100.200")
dns("10.0.0.112", "c9x1.oast.fun"); dns("10.0.0.113", "toast.fun"); OLD = CH.replace("143", "124")
for i in range(5): http(P % 12, OLD, f"/p{i}"); http(M % 12, path=f"/p{i}"); http(M % 17, OLD if i == 2 else CH.replace("143", str(100 + i)), f"/p{i}")  # .17: a scanner with random names, one of them is the old one
for i in range(4): http(M % 18, OLD, f"/p{i}")  # four requests stay below the limit of five. This does not separate an old computer from a tool: one page often loads more than five files
tcp("198.51.100.14", b"GET /api/tags HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\n\r\n", 11434); tcp("203.0.113.14", b"GET /apitags HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\n\r\n", 11434)
tcp("198.51.100.15", b"GET / HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\n\r\n", 80, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\n\r\nOllama is running"); tcp("203.0.113.15", b"GET / HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\n\r\n", 80, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18\r\n\r\nAll about Ollama..")
tcp("10.0.0.114", b"GET /b HTTP/1.1\r\nHost: c2.test\r\nUser-Agent: x\r\nX-Implant-Token: t\r\nAccept: */*\r\n\r\n"); tcp("10.0.0.115", b"GET /b HTTP/1.1\r\nHost: c2.test\r\nUser-Agent: x\r\nX-Token: t\r\nAccept: */*\r\n\r\n")
MORE = {1: ["Mozilla/5.0 ARTeX", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest", "Mozilla/5.0 (artex-recon)", "Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0", "artex-auth-pentest", "Mozilla/5.0 (compatible; artx-probe)", "ArtEx/1.0", "clpz-s9", "Vigilo-Greybox/1 (authorised security test)", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/2.1 (Recon Crawler)"], 14: ["/v1/responses", "/v1/messages", "/api/blobs/sha256:0", "/api/status"]}  # further forms that must alert
for i, u in enumerate(MORE[1]): http("198.51.100.%d" % (50 + i), u)
for i, u in enumerate(MORE[14]): tcp("198.51.100.%d" % (60 + i), b"POST " + u.encode() + b" HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\nContent-Length: 0\r\n\r\n", 11434)
for i, u in enumerate(("smartex-reconcile/2.0", "Cartex/1.0", "Mozilla/5.0 (compatible; smartex-verify/1.0)", "wolfpentest-ai/1.0")): http("203.0.113.%d" % (72 + i), u)  # other products whose names end in the same way
# 9100023: the server calls a visitor back, after a visit over HTTP and over TLS. Near misses: an address that never visited, a visit 310 seconds ago, a mail server, and a computer inside
http("198.51.100.121"); out(4444, "10.0.0.10", "198.51.100.121"); out(4444, "10.0.0.10", "198.51.100.121"); tls("198.51.100.122", "shop.test"); out(443, "10.0.0.10", "198.51.100.122"); out(4444, "10.0.0.10", "203.0.113.121"); http("203.0.113.122"); out(25, "10.0.0.10", "203.0.113.122"); http("10.0.0.77"); out(4444, "10.0.0.10", "10.0.0.77"); http("203.0.113.123"); t[0] += 310; out(4444, "10.0.0.10", "203.0.113.123")
# 9100064: three kinds of attack within a minute, in the address, the body and a header. Near misses: two kinds, one kind three times, three kinds with a minute between them
K3 = (dict(path="/view?file=../../etc/passwd"), dict(path="/login", m="POST", ct="application/x-www-form-urlencoded", body=b"user=x%27+OR+1%3D1--"), dict(path="/s?q=%3Cscript%3Ealert(1)%3C/script%3E")); [http("198.51.100.164", **k) for k in K3]; [http("203.0.113.164", **k) for k in K3[:2]]; [http("203.0.113.165", path=f"/v{i}?file=../../etc/passwd") for i in range(4)]
for k in K3: http("203.0.113.166", **k); t[0] += 61
# 9100024: a login token without a signature. Near misses: a signed token, and the text "none" in another part
for ip, k in ((P % 24, b"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJyb2xlIjoiYWRtaW4ifQ."), ("198.51.100.124", b"eyJ0eXAiOiJKV1QiLCJhbGciOiJOb25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."), (M % 24, b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhIjoibm9uZSJ9.c2ln")): tcp(ip, b"GET /api/users HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: x\r\nAuthorization: Bearer " + k + b"\r\n\r\n")
http("203.0.113.70", path="/api/v0/admin-export-status"); tcp("203.0.113.71", b"GET /v1/messagesboard HTTP/1.1\r\nHost: m.test\r\nUser-Agent: x\r\n\r\n", 11434)
ALSO = {23: {"198.51.100.122"}, 24: {"198.51.100.124"}, 5: {P % 45, P % 46}, 17: {M % 43}, 41: {P % 43}, 1: {"198.51.100.%d" % (50 + i) for i in range(10)}, 14: {"198.51.100.%d" % (60 + i) for i in range(4)}}
WANT = {64: "198.51.100.164", 23: "198.51.100.121", 13: "10.0.0.114", 15: "10.0.0.10", 10: "10.0.0.110", 11: "10.0.0.112", 40: "10.0.0.140"}
dns(P % 7, "strix.gateway.scarf.sh"); dns(M % 7, "gateway.scarf.sh"); ALSO[42] = {P % 44}; tls(P % 8, "update.pentagi.com"); tls(M % 8, "pentagi.com")
# the decoys of docs/decoys.md: server name, key in a header, record in an answer (also packed). Near misses: other names, the key only in the address, a list without the record, the name in a request
dns("10.0.0.140", "NAS-Archive-7f3a.corp.example"); dns("10.0.0.140", "nas-archive-7f3a.corp.example"); dns("10.0.0.141", "nas-archive.corp.example"); KEY = b"apk-7f3a2b9c4d1e8f60a5b3c7d2"
for i, h in ((41, b"Authorization: Bearer " + KEY), (41, b"X-Api-Key: " + KEY), (43, b"X-Api-Key: " + KEY)): tcp(P % i, b"GET /api/users HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: x\r\n" + h + b"\r\n\r\n")
tcp(M % 41, b"GET /api/users?key=" + KEY + b" HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: x\r\nAuthorization: Bearer apk-other\r\n\r\n")
LIST = b'[{"id":1,"email":"a@corp.example"},{"id":2,"email":"svc-backup-7f3a@corp.example"}]'; answer(P % 42, LIST); answer(P % 44, LIST, True); answer(M % 42, LIST.replace(b"-7f3a", b"")); http(M % 43, path="/login", m="POST", ct="text/plain", body=b"user=svc-backup-7f3a")
L = "192.0.2.%d"; leak = {s: [L % (s * 6 + i) for i in range(len(x))] for s, x in LEAKS.items()}; [answer(ip, b) for s, x in LEAKS.items() for ip, b in zip(leak[s], x)]; answer(L % 200, ACCOUNTS, True); leak[18].append(L % 200)  # the last one is packed
for i, b in enumerate(HARMLESS): answer(L % (210 + i), b)
http(L % 220, path="/upload", m="POST", ct="text/plain", body=ACCOUNTS + PEM % (b"", b"\n", b"\n")); answer(L % 221, b"x" * 150000 + ACCOUNTS)  # a request is not an answer. Behind 100 KB Suricata does not look (response-body-limit): a known gap
# filler text in front of the sign. In the address, the browser name and a header Suricata still sees it. In a request body only the beginning (request-body-limit in suricata.yaml). That is a known gap: docs/install-wazuh5.md says what to do
TOKEN = "oob_" + "a1" * 16; http(P % 94, path="/item?x=" + "a" * 7000 + "&u=" + TOKEN); http(P % 91, "x" * 7000 + " artx-probe"); http(P % 92, path="/item", m="POST", ct="text/plain", body=b"a" * 60000 + TOKEN.encode()); http(M % 92, path="/item", m="POST", ct="text/plain", body=b"a" * 150000 + TOKEN.encode())
tcp(P % 93, b"GET /api/users HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: x\r\nX-Api-Key: " + b"a" * 7000 + KEY + b"\r\n\r\n"); ALSO[4], ALSO[9] = {P % 94}, {P % 92}; ALSO[1] |= {P % 91}; ALSO[41] |= {P % 93}
# rules/suricata/ai-services.rules: 10.9.0.0/16 are servers that need no AI service, 10.8.0.0/16 are other computers that do the same
J, V = b'{"model": "x", "stream": false}', b"anthropic-version: 2023-06-01\r\n"
def ask(src, path, body=J, head=b"", port=8000, m=b"POST"): tcp(src, m + b" " + path + b" HTTP/1.1\r\nHost: 192.0.2.9\r\n" + head + b"Content-Length: %d\r\n\r\n" % len(body) + body, port)
for net in ("10.9.0.", "10.8.0."):
    for i, name in enumerate(("api.moonshot.ai", "bedrock-runtime.eu-west-1.amazonaws.com", "x.openai.azure.com")): tls(net + str(1 + i), name)
    ask(net + "11", b"/v1/chat/completions"); ask(net + "12", b"/compatible-mode/v1/chat/completions?x=1", port=9931); ask(net + "13", b"/v1/messages", head=V, port=1234)
    ask(net + "14", b"/api/chat", port=8080); ask(net + "15", b"/v1/responses"); tcp(net + "16", b"GET / HTTP/1.1\r\nHost: m.test\r\n\r\n", 11434)
for i, name in enumerate(("s3.eu-west-1.amazonaws.com", "www.openai.com", "api.moonshot.ai.example.test", "notclaude.ai")): tls(f"10.9.1.{i + 1}", name)
ask("10.9.1.11", b"/chat/completions-help"); ask("10.9.1.12", b"/api/chat", b'{"text": "model"}'); ask("10.9.1.13", b"/api/chat", b"", m=b"GET"); ask("10.9.1.14", b"/v1/messages", b"{}", b"x-anthropic-version-note: 1\r\n"); tcp("10.9.1.15", b"GET / HTTP/1.1\r\nHost: m.test\r\n\r\n", 11435)
AI = lambda *n: {f"10.9.0.{i}" for i in n}; ALSO |= {30: AI(1, 2, 3), 31: AI(11, 12), 32: AI(13), 33: AI(14, 15), 34: AI(16)}
with tempfile.TemporaryDirectory() as d:
    wrpcap(d + "/t.pcap", pk); text = "".join(open(p).read() for p in glob.glob(HOME_DIR + "/rules/suricata/*.rules")); mine = text.replace(f"[{','.join(SERVICES.SERVERS)}] any ->", "[10.9.0.0/16] any ->"); assert mine != text; open(d + "/all.rules", "w").write(mine)
    for v in ("latest", "7.0"):
        o = f"{d}/{v}"; os.mkdir(o)
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--memory", "512m", "-v", f"{d}:/d", f"jasonish/suricata:{v}", "-r", "/d/t.pcap", "-S", "/d/all.rules", "-l", f"/d/{v}", "-k", "none", "--runmode", "single", "--set", "vars.address-groups.HOME_NET=[10.0.0.0/8]"], capture_output=True, text=True, timeout=50, stdin=subprocess.DEVNULL)
        t = subprocess.run(["docker", "run", "--rm", "--network", "none", "--memory", "512m", "-v", HOME_DIR + "/rules/suricata:/r:ro", f"jasonish/suricata:{v}", "-T", "--set", "default-rule-path=/r", *[x for i, p in enumerate(sorted(glob.glob(HOME_DIR + "/rules/suricata/*.rules"))) for x in ("--set", f"rule-files.{i}={os.path.basename(p)}")], "-l", "/tmp"], capture_output=True, text=True, timeout=50, stdin=subprocess.DEVNULL)
        ok = t.returncode == 0 and "rror" not in t.stdout + t.stderr and "no rules" not in (t.stdout + t.stderr).lower(); bad += not ok; print("ok  " if ok else "FAIL", v, "suricata -T accepts our files as they are, with an ordinary configuration", "" if ok else (t.stdout + t.stderr)[-600:])
        got, count = {}, {}  # count: alerts for each source
        for l in open(o + "/eve.json"):
            e = json.loads(l)
            if e["event_type"] == "alert": s = e["alert"]["signature_id"] - 9100000; got.setdefault(s, set()).add(e["dest_ip" if s in (18, 19, 20, 23, 42) else "src_ip"])  # four of these read answers, and 23 is a call back: there the visitor is the destination
            if e["event_type"] == "alert": k = (e["alert"]["signature_id"] - 9100000, e["src_ip"]); count[k] = count.get(k, 0) + 1
        for s in (*range(1, 25), *range(30, 35), 40, 41, 42, *range(50, 65)):
            ok = (s in (21, 22) or 50 <= s < 64) and s not in got or got.get(s) == (set() if 30 <= s < 35 or s in leak else {WANT.get(s, P % s)}) | ALSO.get(s, set()) | set(leak.get(s, [])); bad += not ok; print("ok  " if ok else "FAIL", v, 9100000 + s, sorted(got.get(s, [])))
        ok = {k: n for k, n in count.items() if k[0] in (40, 41)} == {(40, "10.0.0.140"): 1, (41, P % 41): 1, (41, P % 43): 1, (41, P % 93): 1}; bad += not ok; print("ok  " if ok else "FAIL", v, "decoy name and key: one alert an hour for each source, also after two requests")
        subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{d}:/d", "--entrypoint", "chmod", "jasonish/suricata:latest", "-R", "a+rwX", f"/d/{v}"], stdin=subprocess.DEVNULL)
print("near misses that alerted: none" if not bad else f"{bad} failures"); sys.exit(bad > 0)
