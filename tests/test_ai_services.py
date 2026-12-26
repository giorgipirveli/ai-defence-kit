#!/usr/bin/env python3
"""The list rules/ai-services.yaml and everything that is built from it.

  python3 tests/test_ai_services.py            no root, no network: list, DNS rule, Suricata pattern, proxy patterns, Falco text
  sudo python3 tests/test_ai_services.py --filter   the outbound filter against model services that no list knows, in two own network namespaces.
                                               With Squid also protect/squid-ai-services.conf. If Squid is not installed but unpacked in a folder:
                                               its path in AISOC_SQUID, and lines for its settings in AISOC_SQUID_MORE"""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import re, shutil, subprocess, sys, tempfile, time
sys.path.insert(0, H + "/tools"); import ai_services as AI; from sigma_eval import Rule
bad = n = 0
def check(ok, what):
    global bad, n; n += 1; bad += not ok
    if not ok or "--filter" in sys.argv: print("ok  " if ok else "FAIL", what)
def lists():
    dns, off, folder = (Rule(f"{H}/rules/sigma/{p}.yml") for p in ("network/dns_llm_api_from_server", "host/proc_ai_cli_approvals_off", "host/file_ai_agent_on_server"))
    tls, squid = re.compile(AI.regex()[1:-2], re.I), [re.compile(f"^{p}$", re.I) for p in AI.PATTERNS]
    seen = lambda h: (dns.match({"QueryName": h}), dns.match({"QueryName": h + "."}), bool(tls.search(h)), any(p.search(h) for p in squid), AI.known(h))
    for h in AI.HOSTS: check(seen(h.replace("*", "eu-west-1")) == (True,) * 5, h)
    for h in ("openai.com", "platform.openai.com", "docs.mistral.ai", "huggingface.co", "github.com", "api.github.com", "s3.eu-west-1.amazonaws.com", "bedrock.eu-west-1.amazonaws.com", "storage.googleapis.com", "www.googleapis.com", "cognitiveservices.azure.com",
              "oss-cn-hangzhou.aliyuncs.com", "notclaude.ai", "xapi.openai.com", "api.openai.com.example.test", "apixopenaixcom.test", "api-deepseek.com", "ollama.example.test", "kiro.dev", "quay.io"): check(seen(h) == (False,) * 5, "near miss " + h)
    r = [l for l in AI.suricata().splitlines() if l.startswith("alert ")]; check(len(r) == 5 and all(f"[{','.join(AI.SERVERS)}] any -> " in l for l in r), "the signatures watch the servers of the list")
    check("$" in str(AI.SERVERS) or not re.search(r"\$\w+", re.sub(r'pcre:"[^"]*"', "", "".join(r))), "the signatures need no variable of the sensor")
    for f in AI.FLAGS: check(off.match({"CommandLine": f"x {f} y"}), f)
    for f in AI.FOLDERS: check(folder.match({"TargetFilename": "/root" + f + "x"}), f)
    text = open(H + "/protect/falco-ai-agents.yaml").read(); check(text[text.index("- macro: aisoc_agent\n"):text.index("# END ai-services")] == AI.falco(), "Falco macros are up to date: run tools/build_sigma.py")
    check(open(H + "/rules/suricata/ai-services.rules").read() == AI.suricata(), "Suricata rules are up to date: run tools/build_sigma.py")
    for part in ("services", "agents", "model_servers"): print(len(AI.D[part]), part.replace("_", " "), end=", ")
    print(len(AI.HOSTS), "names of services,", len(AI.PROGRAMS + AI.THROUGH), "program names,", len(AI.PACKAGES), "install folders,", len(AI.FOLDERS), "session folders of", sum(bool(a.get("folders")) for a in AI.D["agents"]), "agents,", len(AI.FLAGS), "options without questions")
sh = lambda *a, **k: subprocess.run(a, capture_output=True, text=True, stdin=subprocess.DEVNULL, **k)
LISTEN = """import socket, threading
def tcp(f, a, p, m=b"model"):
    s = socket.socket(f); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((a, p)); s.listen(50)
    while True: c = s.accept()[0]; c.sendall(m); c.close()
def udp(a, p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((a, p))
    while True: d, r = s.recvfrom(99); s.sendto(b"model", r)
for a, p in (("198.51.100.200", 443), ("198.51.100.200", 8443), ("10.55.0.9", 11434), ("10.55.0.9", 8000), ("10.55.0.9", 9931)): threading.Thread(target=tcp, args=(2, a, p)).start()
threading.Thread(target=tcp, args=(10, "2001:db8:9::9", 443)).start(); threading.Thread(target=udp, args=("198.51.100.200", 443)).start()
web = b"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok"
for a in ("198.51.100.200", "10.55.0.9"): threading.Thread(target=tcp, args=(2, a, 80, web)).start()
threading.Thread(target=tcp, args=(10, "2001:db8:9::9", 80, web)).start()"""
ASK = """import socket, sys
f, k, a, p, m = sys.argv[1:]; s = socket.socket(int(f), int(k)); s.settimeout(1.5)
try: s.connect((a, int(p))); m and s.sendall(m.encode().decode("unicode_escape").encode()); print(s.recv(200).decode("latin1").split("\\r")[0])
except OSError as e: print("no", type(e).__name__)"""
def filt():
    S, N = "aisoc-svc-server", "aisoc-svc-net"; procs = []; ip = lambda *a: sh("ip", *a, check=True)
    ask = lambda a, p, k=1, m="": sh("ip", "netns", "exec", S, sys.executable, "-I", "-c", ASK, "10" if ":" in a else "2", str(k), a, str(p), m).stdout.strip()
    try:
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            for x in (S, N): ip("netns", "add", x); ip("-n", x, "link", "set", "lo", "up")
            ip("link", "add", "aisocs0", "netns", S, "type", "veth", "peer", "name", "aisocn0", "netns", N)
            for x, i, a4, a6 in ((S, "aisocs0", ["192.0.2.10/24"], "2001:db8:9::1/64"), (N, "aisocn0", ["192.0.2.80/24", "198.51.100.200/24", "10.55.0.9/24"], "2001:db8:9::9/64")):
                for a in a4: ip("-n", x, "addr", "add", a, "dev", i)
                ip("-n", x, "addr", "add", a6, "dev", i, "nodad"); ip("-n", x, "link", "set", i, "up")
            ip("-n", S, "route", "add", "default", "via", "192.0.2.80")
            procs.append(subprocess.Popen(["ip", "netns", "exec", N, sys.executable, "-I", "-c", LISTEN])); squid = os.environ.get("AISOC_SQUID") or shutil.which("squid")
            if squid:
                conf = open(H + "/protect/squid-ai-services.conf").read().replace("/etc/squid/ai-services.txt", d + "/ai.txt"); os.mkdir(d + "/run"); os.chown(d + "/run", int(os.environ.get("SUDO_UID", "65534")), -1)
                open(d + "/ai.txt", "w").write("".join(f"^{p}$\n" for p in AI.PATTERNS)); open(d + "/hosts", "w").write("198.51.100.200 api.mistral.ai api.openai.com eu.api.openai.com www.example.test\n"); open(d + "/mime.conf", "w").close()
                open(d + "/s.conf", "w").write(f"{conf}\nhttp_access allow all\nhttp_port 192.0.2.80:3128\nhosts_file {d}/hosts\npid_filename {d}/run/pid\naccess_log stdio:{d}/run/access.log\ncache_log {d}/run/cache.log\ncache deny all\npinger_enable off\nmime_table {d}/mime.conf\ncoredump_dir {d}/run\nshutdown_lifetime 1 second\ndns_nameservers 192.0.2.80\n" + os.environ.get("AISOC_SQUID_MORE", "") + "\n")
                procs.append(subprocess.Popen(["ip", "netns", "exec", N, "setpriv", "--reuid", os.environ.get("SUDO_UID", "65534"), "--regid", os.environ.get("SUDO_GID", "65534"), "--clear-groups", squid, "-N", "-f", d + "/s.conf"], stdout=open(d + "/squid.out", "w"), stderr=subprocess.STDOUT))
            time.sleep(4); direct = [("model service by its address, HTTPS", "198.51.100.200", 443, 1), ("the same on another port", "198.51.100.200", 8443, 1), ("the same over UDP (HTTP/3, encrypted DNS)", "198.51.100.200", 443, 2), ("the same over IPv6", "2001:db8:9::9", 443, 1),
                     ("private Ollama", "10.55.0.9", 11434, 1), ("private vLLM", "10.55.0.9", 8000, 1), ("private llama.cpp", "10.55.0.9", 9931, 1)]
            for w, a, p, k in direct: check(ask(a, p, k, "x" if k == 2 else "") == "model", "without the filter: open     " + w)
            t = open(H + "/protect/nftables-egress.nft").read(); u = t.replace("# elements = { 192.0.2.80 . 5432, 192.0.2.25 . 587 }", "elements = { 192.0.2.80 . 3128 }"); assert t != u; open(d + "/e.nft", "w").write(u); r = sh("ip", "netns", "exec", S, "nft", "-f", d + "/e.nft"); check(r.returncode == 0, "the filter is loaded " + r.stderr[:200])
            for w, a, p, k in direct: got = ask(a, p, k, "x" if k == 2 else ""); check(got.startswith("no "), f"with the filter: blocked     {w} ({got})")
            c = re.search(r"counter packets (\d+)", sh("ip", "netns", "exec", S, "nft", "list", "chain", "inet", "egress_guard", "log_and_block").stdout); check(int(c[1]) >= len(direct), f"the filter counted {c[1]} blocked packets")
            if not squid: return print("NOT TESTED: protect/squid-ai-services.conf, because Squid is not installed")
            for name, want in (("api.mistral.ai:443", "200"), ("api.openai.com:443", "403"), ("eu.api.openai.com:443", "403"), ("www.example.test:443", "403"), ("198.51.100.200:443", "403"), ("api.mistral.ai:8443", "403")):
                got = ask("192.0.2.80", 3128, 1, f"CONNECT {name} HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n"); check(f" {want} " in got + " ", f"server through the proxy to {name}: {got}")
            get = lambda u: "GET http://%s/v1/models HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n" % (u, u); ways = ("198.51.100.200:8443", "10.55.0.9", "10.55.0.9:8000", "10.55.0.9:11434", "[2001:db8:9::9]", "0x0a370009", "0x0a.55.0.9", "171376649", "10.55.9", "10.55.0.9.")
            for name in ("www.example.test", "api.mistral.ai", *ways): got = ask("192.0.2.80", 3128, 1, get(name)); check(" 403 " in got + " ", f"server, plain HTTP to {name}: {got}")
            ip("-n", S, "addr", "add", "192.0.2.200/24", "dev", "aisocs0"); office = ASK.replace("s.connect", "s.bind(('192.0.2.200', 0)), s.connect")
            for name, want in (("www.example.test:443", "200"), ("api.openai.com:443", "403"), ("api.mistral.ai:443", "403"), ("198.51.100.200:443", "403")):
                got = sh("ip", "netns", "exec", S, sys.executable, "-I", "-c", office, "2", "1", "192.0.2.80", "3128", f"CONNECT {name} HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n").stdout.strip(); check(f" {want} " in got + " ", f"office computer without permission to {name}: {got}")
            for name, want in (("www.example.test", "200"), ("api.openai.com", "403"), *((w, "403") for w in ways)):
                got = sh("ip", "netns", "exec", S, sys.executable, "-I", "-c", office, "2", "1", "192.0.2.80", "3128", get(name)).stdout.strip(); check(f" {want} " in got + " ", f"office computer, plain HTTP to {name}: {got}")
            if bad: print(open(d + "/squid.out").read()[-1500:], open(d + "/run/cache.log").read()[-1500:] if os.path.exists(d + "/run/cache.log") else "")
    finally:
        for p in procs: p.terminate()
        for p in procs: p.wait(20)
        for x in (S, N): sh("ip", "netns", "del", x)
if "--filter" in sys.argv: sys.exit("run it as root") if os.geteuid() else filt()
else: lists()
print("RESULT", "FAIL" if bad else "PASS", f"{n - bad}/{n}"); sys.exit(bool(bad))
