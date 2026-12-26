#!/usr/bin/env python3
"""Real nginx with protect/nginx-ai-agents.conf and with the log format of protect/waf/waf-log.conf: no visitor can make a log line longer than the Wazuh agent reads,
the field "long" is right, the values of secrets are hidden, and the option in part 3 refuses only long requests. Needs nginx, or docker with the image nginx:alpine (64 MB). Five seconds.

  python3 tests/test_long_log.py [folder of another version of the kit]"""
import base64, json, os, shutil, socket, subprocess, sys, tempfile, time
K = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); NAME = "aisoc-long-log"; bad = 0
from itertools import combinations
AGENT = 65536 - 256 - 1  # OS_MAXSTR - OS_LOG_HEADER in logcollector/src/read_json.c of Wazuh 5.0.0: the agent cuts a longer line
def check(ok, what, info=""):
    global bad; bad += not ok; print("ok  " if ok else "FAIL", what, info)
T = tempfile.mkdtemp(prefix="aisoc-long-log-")
def port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
P, Q = port(), port(); REFUSE = "if ($ai_long) { return 414; }" if "$ai_long {" in open(K + "/protect/nginx-ai-agents.conf").read() else ""; waf = "\n".join(l for l in open(K + "/protect/waf/waf-log.conf") if not l.startswith(("modsecurity", "access_log"))); open(T + "/waf.conf", "w").write(waf)
open(T + "/n.conf", "w").write(f"daemon off; master_process off; pid {T}/pid; error_log {T}/err; events {{}} http {{ " + "".join(f"{x}_temp_path {T}/{x}; " for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) + f"""include {K}/protect/nginx-ai-agents.conf; include {T}/waf.conf;
 server {{ listen 127.0.0.1:{P}; access_log {T}/log ai_json; access_log {T}/log-waf ai_json_waf; location / {{ return 200 'x'; }} }}
 server {{ listen 127.0.0.1:{Q}; access_log {T}/log-refuse ai_json; {REFUSE} location / {{ return 200 'x'; }} }} }}""")
if own := shutil.which("nginx", path=os.environ["PATH"] + ":/usr/sbin:" + os.environ.get("AISOC_TOOLS", "")): web = subprocess.Popen([own, "-e", T + "/err", "-c", T + "/n.conf"], stderr=subprocess.DEVNULL)
else: web = None; subprocess.run(["docker", "run", "-d", "--name", NAME, "--network", "host", "--user", str(os.getuid()), "--memory", "64m", "-v", f"{T}:{T}", "-v", f"{K}:{K}:ro", "--entrypoint", "nginx", "nginx:alpine", "-c", T + "/n.conf"], capture_output=True, stdin=subprocess.DEVNULL)
def ask(path, where=P, **h):
    with socket.create_connection(("127.0.0.1", where), 5) as c:
        c.sendall((f"GET {path} HTTP/1.1\r\n" + "".join(f"{k.replace('_', '-')}: {v}\r\n" for k, v in {"Host": "shop.example", **h}.items()) + "Connection: close\r\n\r\n").encode("latin1")); d = b""
        while x := c.recv(4096): d += x
    return int(d.split()[1])
def last(name="log"): time.sleep(.1); return open(f"{T}/{name}", "rb").read().split(b"\n")[-2]
try:
    for _ in range(50):
        try: ask("/"); break
        except OSError: time.sleep(.1)
    else: print(open(T + "/err").read()[-600:] if os.path.exists(T + "/err") else "no log"); sys.exit("RESULT FAIL: nginx did not start")
    # large_client_header_buffers 4 8k: at most four lines of 8 kB. nginx writes each quotation mark as two characters, and the path stands in two fields
    # The agent writes three bytes for each byte that is not valid UTF-8 (w_utf8_filter in shared/src/utf8_op.c), here the sign \xff
    names, sent, wrong = ("User_Agent", "Referer", "Host", "Accept_Language", "Sec_CH_UA", "Sec_Fetch_Mode", "Content_Type", "Authorization"), 0, 0
    for path in ("/" + '"' * 8100, "/" + "\xff" * 8100, "/x?" + "\xff" * 8100, "/" + "%01" * 2700, "/" + "%01" * 1500 + "\xff" * 3600):
        for sign in '"', "\xff":
            for three in combinations(names, 3): sent += ask(path, **{n: sign * 8100 if n != "Authorization" else "Basic " + base64.b64encode(sign.encode("latin1") * 6000 + b":x").decode() for n in three}) == 200
    time.sleep(.3); top = 0
    for f in ("log", "log-waf"):
        for l in open(f"{T}/{f}", "rb").read().split(b"\n")[:-1]:
            l = l.decode("utf-8", "replace"); top = max(top, len(l.encode()))
            try: json.loads(l)
            except ValueError: wrong += 1
    check(sent > 100 and not wrong and top <= AGENT, f"longest log line that a visitor can cause: {top:,} bytes for the Wazuh agent, which reads {AGENT:,}. Accepted requests: {sent}, lines that are not JSON: {wrong}")
    for f in ("log", "log-waf"):
        got = {}
        for n in (0, 2000, 2001, 7900): ask("/s?" + "a" * n); got[n] = json.loads(last(f)).get("long")
        check(got == {0: "", 2000: "", 2001: "1", 7900: "1"}, f"{f}: the field long is 1 above 2,000 characters", got)
        ask("/", Accept_Language="*", Sec_Fetch_Mode="cors"); e = json.loads(last(f)); check((e["accept_language"], e["sec_fetch_mode"], e["sec_ch_ua"], e["host"], e["user"]) == ("*", "cors", "", "shop.example", ""), f"{f}: short headers are written as they came, missing ones stay empty")
        ask("/", Content_Type="a" * 5000, User_Agent="u" * 5000); e = json.loads(last(f)); check(len(e["content_type"]) > 4096 and len(e["ua"]) > 4096, f"{f}: a content type and a browser name that are too long are still seen as too long", (len(e["content_type"]), len(e["ua"])))
        # names of secrets: the value must not stand in the log. A name that only looks similar, and the address itself, stay readable
        got = {}
        for q in ("reset_token=HIDDEN-1", "x=1&resetToken=HIDDEN-1&y=2", "auth=HIDDEN-1&author=me", "SAMLResponse=HIDDEN-1&RelayState=x", "X-Amz-Credential=HIDDEN-1&X-Amz-Signature=HIDDEN-1&X-Amz-Security-Token=HIDDEN-1&X-Amz-Date=1", "ticket=HIDDEN-1&ticket_id=5", "user%5Bpassword%5D=HIDDEN-1", "session_id=HIDDEN-1&sig=HIDDEN-1&code=HIDDEN-1&PHPSESSID=HIDDEN-1", "sort_key=1&post_code=2&tokens=3&passenger=4&q=token"):
            ask("/s?" + q); got[q.replace("HIDDEN-1", "***")] = json.loads(last(f))["args"]
        check(all(a == b for a, b in got.items()), f"{f}: the values of secrets are hidden, up to four in one address", [x for x in got.items() if x[0] != x[1]])
    if REFUSE: got = [ask("/s?" + "a" * n, Q) for n in (0, 2000, 2001, 7900)]; check(got == [200, 200, 414, 414], "option in part 3: only requests with more than 2,000 characters of parameters are refused", got); check(json.loads(last("log-refuse"))["status"] == 414, "a refused request still stands in the log")
finally:
    if web: web.terminate(); web.wait()
    else: subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    shutil.rmtree(T, ignore_errors=True)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
