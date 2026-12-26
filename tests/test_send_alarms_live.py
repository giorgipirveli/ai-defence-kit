#!/usr/bin/env python3
"""tools/send_alarms.py with a real Wazuh indexer 5.0.0: does a message really arrive by webhook and by mail, in the right form, and what happens if the receiver refuses it?
It starts its own indexer, its own receivers (tests/webhook_receivers.py) and its own mail server, in a docker network WITHOUT a way out. In this network the names of Slack, Microsoft and PagerDuty lead to our receivers. Nothing reaches the real services.
Needs docker, openssl and about 3 GB of free memory. The images: wazuh/wazuh-indexer:5.0.0, python:3.13-alpine, axllent/mailpit. Removes its containers at the end.

  test_send_alarms_live.py          all checks, about 3 minutes
  test_send_alarms_live.py --keep   leaves the containers for a closer look. --clean removes them"""
import atexit, contextlib, io, json, os, secrets, shutil, signal, subprocess, sys, tempfile, time
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path[:0] = [H + "/tools", H + "/tests"]; sys.dont_write_bytecode = True
import install_wazuh5 as iw, send_alarms as sa, webhook_receivers as wr
N = os.environ.get("AISOC_NAME", "aisoc-hook"); NET, IDX, HOOK, MAIL = N + "-net", N + "-indexer", N + "-receivers", N + "-mail"; bad = total = 0; T0 = time.time()
def ok(name, good, note=""): global bad, total; total += 1; bad += not good; print("ok  " if good else "FAIL", name, "" if good else "\n      " + str(note)[-1200:], flush=True); return good
def sh(*a, must=True, t=120, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, **({"stdin": subprocess.DEVNULL} if "input" not in k else {}), **k)
    if must and r.returncode: sys.exit(f"FAILED {' '.join(a[:6])}: {(r.stderr + r.stdout)[-900:]}")
    return r.stdout.strip() if must else (r.stdout + r.stderr).strip()
def clean(): sh("docker", "rm", "-f", "-v", IDX, HOOK, MAIL, must=False); sh("docker", "network", "rm", NET, must=False)
if "--clean" in sys.argv: clean(); sys.exit("removed")
signal.signal(signal.SIGTERM, signal.default_int_handler); clean(); TOP = tempfile.mkdtemp(prefix="aisoc-hook-", dir=os.environ.get("AISOC_TMP")); T = TOP + "/t"; os.mkdir(T)
if "--keep" not in sys.argv: atexit.register(shutil.rmtree, TOP, True); atexit.register(clean)

# ---- certificates: one CA that the indexer knows, and one stranger
def cert(name, subject, names="", ca="ca", *more):
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{T}/{name}.key", "-out", f"{T}/{name}.csr", "-subj", subject); open(f"{T}/{name}.ext", "w").write(f"subjectAltName={names}\n" if names else "basicConstraints=CA:FALSE\n")
    sh("openssl", "x509", "-req", "-in", f"{T}/{name}.csr", "-CA", f"{T}/{ca}.pem", "-CAkey", f"{T}/{ca}.key", "-CAcreateserial", "-out", f"{T}/{name}.pem", "-extfile", f"{T}/{name}.ext", *(more or ("-days", "2")))
for ca in ("ca", "ca2"): sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", f"{T}/{ca}.key", "-out", f"{T}/{ca}.pem", "-subj", f"/O=Test/CN={ca}")
HOSTS = [*wr.SERVICES, "mail.example.org"]; names = ",".join("DNS:" + h for h in HOSTS)
cert("indexer", "/O=Test/CN=wazuh.indexer", "DNS:wazuh.indexer,DNS:localhost"); cert("admin", "/O=Test/CN=admin"); cert("good", "/CN=good", names); cert("stranger", "/CN=stranger", names, "ca2"); cert("other-name", "/CN=other", "DNS:other.example"); cert("old", "/CN=old", names, "ca", "-not_before", "20200101000000Z", "-not_after", "20200201000000Z")
[os.chmod(f"{T}/{f}", 0o644) for f in os.listdir(T)]; os.chmod(T, 0o755); os.mkdir(T + "/out"); os.chmod(T + "/out", 0o777); [shutil.copy(f"{T}/{c}{e}", T + "/out") for c in ("good", "stranger", "other-name", "old") for e in (".pem", ".key")]  # the folder above is closed

# ---- three containers in a closed network
USER, PASSWORD = "alarm-sender", "Mail-pass-1"; ADMIN = secrets.token_urlsafe(18) + "-Aa1"
sh("docker", "network", "create", "--internal", NET)
sh("docker", "run", "-d", "--name", HOOK, "--network", NET, *[x for h in wr.SERVICES for x in ("--network-alias", h)], "--memory", "128m", "-v", f"{H}/tests:/s:ro", "-v", f"{T}/out:/out", "python:3.13-alpine", "python3", "-B", "/s/webhook_receivers.py", "/out")
sh("docker", "run", "-d", "--name", MAIL, "--network", NET, "--network-alias", "mail.example.org", "--memory", "128m", "-v", f"{T}:/c:ro", "-e", f"MP_SMTP_AUTH={USER}:{PASSWORD}", "-e", "MP_SMTP_TLS_CERT=/c/good.pem", "-e", "MP_SMTP_TLS_KEY=/c/good.key", "-e", "MP_SMTP_REQUIRE_TLS=true", "axllent/mailpit:latest")
open(T + "/start.sh", "w").write("""set -e; C=/usr/share/wazuh-indexer/config/certs; J=/usr/share/wazuh-indexer/jdk
cp /in/ca.pem $C/root-ca.pem; for x in indexer admin; do cp /in/$x.pem $C/$x.pem; cp /in/$x.key $C/$x-key.pem; done; chown root:wazuh-indexer $C/*; chmod 640 $C/*
$J/bin/keytool -importcert -noprompt -cacerts -storepass changeit -alias our-test -file /in/ca.pem
exec /entrypoint.sh opensearch
""")
open(T + "/env", "w").write(f"WAZUH_INDEXER_ADMIN_PASSWORD={ADMIN}\nWAZUH_INDEXER_KIBANASERVER_PASSWORD={secrets.token_urlsafe(18)}-Aa1\nWAZUH_INDEXER_MANAGER_PASSWORD={secrets.token_urlsafe(18)}-Aa1\n")
sh("docker", "run", "-d", "--name", IDX, "--network", NET, "--hostname", "wazuh.indexer", "--network-alias", "wazuh.indexer", "--memory", "3g", "--ulimit", "memlock=-1:-1", "--ulimit", "nofile=65536:65536", "-v", f"{T}:/in:ro", "--env-file", T + "/env", "-e", "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g", "-e", "node.name=wazuh.indexer", "-e", "cluster.initial_cluster_manager_nodes=wazuh.indexer", "-e", "discovery.seed_hosts=wazuh.indexer", "-e", "plugins.security.allow_default_init_securityindex=true", "--entrypoint", "bash", "wazuh/wazuh-indexer:5.0.0", "/in/start.sh")
ip = json.loads(sh("docker", "inspect", IDX))[0]["NetworkSettings"]["Networks"][NET]["IPAddress"]
os.environ.update(WAZUH_URL=f"https://{ip}:9200", WAZUH_USER="admin", WAZUH_PASSWORD=ADMIN, WAZUH_CA=T + "/ca.pem", WAZUH_TLS_NAME="wazuh.indexer")
json.dump(dict(WAZUH_URL=f"https://{ip}:9200", WAZUH_USER="admin", WAZUH_PASSWORD=ADMIN, WAZUH_CA=T + "/ca.pem", WAZUH_TLS_NAME="wazuh.indexer"), open(T + "/connect.json", "w"))
w = iw.connect()
while True:
    try:
        if w.call("GET", "/_cluster/health")[0] == 200 and w.call("GET", "/_plugins/_notifications/channels")[0] == 200: break
    except iw.Stop: pass
    if time.time() - T0 > 150 or "true" not in sh("docker", "inspect", "-f", "{{.State.Running}}", IDX): sys.exit("the indexer did not start:\n" + sh("docker", "logs", "--tail", "40", IDX, must=False))
    time.sleep(2)
print(f"      a real Wazuh indexer 5.0.0 (OpenSearch {w.call('GET', '/')[1]['version'].get('number')}) is ready after {time.time() - T0:.0f} s, folder {T}", flush=True)

requests = lambda: [json.loads(x) for x in open(T + "/out/requests")] if os.path.exists(T + "/out/requests") else []
def tool(*options, **env):
    """What tools/send_alarms.py prints, its exit code, and what arrived at our receivers"""
    n, out, old = len(requests()), io.StringIO(), dict(os.environ); os.environ.update(env)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out): code = sa.main(list(options))
    finally: os.environ.clear(); os.environ.update(old)
    return out.getvalue(), code or 0, requests()[n:]
def channel(name, kind, config):
    r = w.call("POST", "/_plugins/_notifications/configs", {"config": {"name": name, "description": "", "config_type": kind, "is_enabled": True, kind: config}})
    if r[0] != 200: sys.exit(f"the server does not take the channel {name}: {r}")
    return r[1]["config_id"]
def webhook(name, url, **head): return channel(name, "webhook", {"url": url, "header_params": {"Content-Type": "application/json", **head}, "method": "POST"})
SLACK = "https://hooks.slack.com/services/T0AAAA/B0AAAA/SECRETslack"; TICKET, KEY = "https://tickets.example.org", {"X-Api-Key": wr.KEY}
TEAMS = "https://prod-00.westeurope.logic.azure.com/workflows/" + "ab" * 16 + "/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=SECRETteams"
channel("Slack old", "slack", {"url": SLACK}); webhook("Slack room", SLACK); webhook("Teams room", TEAMS); webhook("Pager body", "https://events.pagerduty.com/v2/enqueue"); webhook("Tickets", TICKET + "/api/alarms", **KEY)
webhook("Pager header", "https://events.pagerduty.com/v2/enqueue", **{"X-Routing-Key": wr.KEY}); webhook("Pager as Wazuh says", "https://header.pagerduty.example/v2/enqueue", **{"X-Routing-Key": wr.KEY})
first = {c["name"]: c for c in w.call("GET", "/_plugins/_notifications/channels")[1]["channel_list"]}; ok("the muted channel 'PagerDuty Channel' of the guide is there", first.get("PagerDuty Channel", {}).get("is_enabled") is False, first)

# ---- private addresses
DENY = "opensearch.notifications.core.http.host_deny_list"; out, code, got = tool("--test", "json:Tickets", "--yes"); ok("a private address is refused at first, and the tool shows the reason", code == 1 and "Host of url is denied" in out and not got, out)
import ipaddress; path = "/_cluster/settings?include_defaults=true&filter_path=**.host_deny_list"
full = w.call("GET", path)[1]["defaults"]["opensearch"]["notifications"]["core"]["http"]["host_deny_list"]
less = [x for x in full if ipaddress.ip_address(ip) not in ipaddress.ip_network(x)]; r = w.call("PUT", "/_cluster/settings", {"persistent": {DENY: less}}); ok(f"the way of the guide: the list of the server ({len(full)} ranges) without one range is taken without a restart", r[0] == 200 and len(less) == len(full) - 1 and "169.254.0.0/16" in less, r)

# ---- every format, one test alarm
def arrives(name, channel_, host, code, **env):
    out, c, got = tool("--test", channel_, "--yes", **env); return ok(name, c == 0 and "sent" in out and [(x["host"], x["code"]) for x in got] == [(host, code)] and "TEST alarm" in got[0]["body"] and "{{" not in got[0]["body"] and "SECRET" not in out and wr.KEY not in out, (out, got))
arrives("Slack, as a Custom webhook: accepted, in the form of the Slack documents", "slack:Slack room", "hooks.slack.com", 200); arrives("Microsoft Teams, Workflows: the Adaptive Card is accepted", "teams:Teams room", "prod-00.westeurope.logic.azure.com", 202)
arrives("PagerDuty, key in the message: accepted, in the form of the PagerDuty documents", "pagerduty-key:Pager body", "events.pagerduty.com", 202, PAGERDUTY_KEY=wr.KEY); arrives("PagerDuty, key in the header as the guide of Wazuh says: the header arrives", "pagerduty:Pager as Wazuh says", "header.pagerduty.example", 202)
arrives("a ticket system with its key in a header: accepted", "json:Tickets", "tickets.example.org", 201)
out, code, got = tool("--test", "Slack old", "--yes"); ok("KNOWN: the channel type Slack of Wazuh sends the header text/plain. A receiver that keeps to the Slack documents refuses it", code == 1 and got[0]["head"]["content-type"].startswith("text/plain") and got[0]["code"] == 415, (out, got))
out, code, got = tool("--test", "pagerduty:Pager header", "--yes"); ok("KNOWN: a receiver that keeps to the PagerDuty documents does not read the header: FAILED, not silence", code == 1 and "FAILED" in out and "routing_key" in got[0]["answer"], (out, got))
out, code, got = tool("--test", "slack:Slack room", "--test", "teams:Teams room", "--test", "json:Tickets", "--yes"); ok("three channels in one test", code == 0 and len(got) == 3, out)

# ---- the receiver refuses, is slow to answer, or is somebody else
def fault(what, name, url, codes, good, part="", quick=9): webhook(what, url, **KEY); t = time.time(); out, code, got = tool("--test", "json:" + what, "--yes"); ok(name, code == (0 if good else 1) and [x["code"] for x in got] == codes and part in out and wr.KEY not in out and "tickets.example.org/" not in out and time.time() - t < quick, (out, got, time.time() - t)); return got
time.sleep(1); fault("e500", "answer 500: FAILED. Wazuh does not try again", TICKET + "/fault/500", [500], False, "Internal Server Error"); fault("e503", "answer 503: one more try after a second, then FAILED", TICKET + "/fault/503", [503, 503], False, "Service Unavailable"); fault("once", "answer 503 only once: the second try arrives", TICKET + "/fault/once", [503, 200], True)
fault("close", "the receiver closes the connection without an answer: FAILED", TICKET + "/fault/close", [200], False, "failed to respond"); fault("empty", "answer 204 without a text: sent", TICKET + "/fault/204", [204], True)
for c in (301, 302, 307, 308): fault(f"to{c}", f"answer {c}, a redirect: FAILED. Wazuh does not follow it, so the key does not go to another address", f"{TICKET}/fault/{c}", [c], False)
fault("stranger", "certificate of an unknown authority: FAILED, nothing is sent", TICKET + ":8443/api/alarms", [], False, "certificate_unknown"); fault("name", "certificate for another name: FAILED, nothing is sent", TICKET + ":8444/api/alarms", [], False, "No subject alternative DNS name"); fault("old", "certificate too old: FAILED, nothing is sent", TICKET + ":8445/api/alarms", [], False, "certificate_expired")
fault("plain", "KNOWN: an address with http:// is taken, and key and text go out unprotected. The guide says https", "http://tickets.example.org/api/alarms", [201], True)
t = time.time(); got = fault("e429", "answer 429 with 'Retry-After: 30': Wazuh waits 30 seconds, tries once more, then FAILED", TICKET + "/fault/429", [429, 429], False, "Too Many Requests", 50); ok("and it waited as long as the receiver said", 29 < got[1]["time"] - got[0]["time"] < 40, got)

# ---- mail with a password and TLS, as in the guide
NAME = "night-mail"; smtp = channel(NAME, "smtp_account", {"host": "mail.example.org", "port": 1025, "method": "ssl", "from_address": "wazuh@example.org"}); channel("Security mail", "email", {"email_account_id": smtp, "recipient_list": [{"recipient": "team@example.org"}], "email_group_id_list": []})
boxes = lambda: json.loads(sh("docker", "exec", MAIL, "wget", "-qO-", "http://127.0.0.1:8025/api/v1/messages")); guide = open(H + "/docs/send-alarms.md", encoding="utf-8").read()
out, code, _ = tool("--test", "Security mail", "--yes"); ok("mail without the password in the keystore: FAILED, and no address in the text", code == 1 and "FAILED" in out and "@example" not in out, out)
steps = [l.strip().replace("sudo ", "").replace("NAME", NAME).replace("/etc/wazuh-indexer/", "/usr/share/wazuh-indexer/config/") for l in guide.splitlines() if l.strip().startswith("sudo ") and "wazuh-indexer" in l and "keystore" in l]; ok("the guide has the four commands for the keystore", len(steps) == 4 and "username" in steps[0] and "password" in steps[1], steps)
for c, value in zip(steps, (USER, PASSWORD, None, None)): sh("docker", "exec", "-i", "-e", "OPENSEARCH_PATH_CONF=/usr/share/wazuh-indexer/config", IDX, *(c.split() + (["--stdin"] if value else [])), input=value or "")
r = w.call("POST", "/_nodes/reload_secure_settings"); out, code, _ = tool("--test", "Security mail", "--yes"); box = boxes(); ok("mail with TLS and a password, after the commands of the guide: it arrives", r[0] == 200 and code == 0 and box["total"] == 1 and "TEST alarm" in box["messages"][0]["Subject"], (r, out, box))

# ---- real alarms: our monitors, on their own clock
MON = json.load(open(H + "/rules/wazuh5/monitors.json", encoding="utf-8")); ids = {}
for m in MON:
    r = w.call("POST", iw.MONITORS, m); ids[m["name"]] = r[1].get("_id") if isinstance(r[1], dict) else None
    if not ids[m["name"]]: ok("our monitor is taken: " + m["name"], False, r)
ALL = [x for c in ("slack:Slack room", "teams:Teams room", "json:Tickets", "Security mail") for x in ("--all", c)]; out, code, _ = tool(*ALL, "--urgent", "pagerduty-key:Pager body", "--yes", PAGERDUTY_KEY=wr.KEY); ok("every monitor sends to Slack, Teams, tickets and mail, the urgent ones to PagerDuty too", code == 0 and out.count("done:") == len(MON) and wr.KEY not in out, out)
out, code, _ = tool(*ALL, "--urgent", "pagerduty-key:Pager body", "--yes", PAGERDUTY_KEY=wr.KEY); ok("the same command again changes nothing", code == 0 and "Everything is as you asked for it" in out, out)
HIGH, start, mails = sa.URGENT[0], len(requests()), boxes()["total"]; HOSTS4 = {"hooks.slack.com": 200, "prod-00.westeurope.logic.azure.com": 202, "events.pagerduty.com": 202, "tickets.example.org": 201}
def finding(address, k): r = w.call("POST", "/wazuh-findings-v5-security/_create/" + secrets.token_hex(8) + "?refresh=true", {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "wazuh": {"rule": {"title": "Decoy key used"}, "agent": {"id": "003", "name": "web1"}}, "source": {"ip": address}, "event": {"doc_id": f"t{k}"}}); return r[0] in (200, 201) or sys.exit(f"the server does not take a finding: {r}")
def wait(n, seconds=100):
    end = time.time() + seconds
    while time.time() < end and (len(requests()) < n or boxes()["total"] < mails + 1): time.sleep(1)
finding("198.51.100.7", 1); t = time.time(); wait(start + 4); got = requests()[start:]; ok(f"a decoy finding: after {time.time() - t:.0f} s one alarm is accepted by Slack, Teams, PagerDuty and the ticket system, and one mail came", {x["host"]: x["code"] for x in got} == HOSTS4 and len(got) == 4 and boxes()["total"] == mails + 1, got)
ok("each says what a person needs: monitor, server, address, rule, number, first step", all(all(y in x["read"] for y in ("New alarms: 1.", "003:web1", "198.51.100.7", "Decoy key used")) for x in got if x["host"] != "events.pagerduty.com") and all(HIGH in x["body"] for x in got) and all("198.51.100.7" in (x["read"] or "") for x in got), got)
ok("PagerDuty: critical, and always the same dedup_key", all(json.loads(x["body"])["payload"]["severity"] == "critical" and json.loads(x["body"])["dedup_key"] == sa.OURS + HIGH for x in got if "routing_key" in x["body"]), got)
def again(): r = w.call("POST", f"{iw.MONITORS}/{ids[HIGH]}/_execute?dryrun=false", timeout=120); time.sleep(1); return r
n = len(requests()); again(); ok("the alarm stays open: no second message", len(requests()) == n, requests()[n:])
for k in range(20): finding(f"203.0.113.{k}", k)
again(); got = requests()[n:]; ok("20 new addresses in one minute: one message for each channel, and it says 20", {x["host"]: x["code"] for x in got} == HOSTS4 and len(got) == 4 and all("New alarms: 20." in x["body"] for x in got), got)
mail = sh("docker", "exec", MAIL, "wget", "-qO-", "http://127.0.0.1:8025/api/v1/message/latest"); ok("the mail lists all 20", json.loads(mail)["Text"].count("003:web1,203.0.113.") == 20, mail[:1500])
w.call("PUT", "/_plugins/_notifications/configs/" + webhook("broken", TICKET + "/fault/500", **KEY), {"config": {"name": "broken", "description": "", "config_type": "webhook", "is_enabled": True, "webhook": {"url": TICKET + "/fault/500", "header_params": {"Content-Type": "application/json"}, "method": "POST"}}})
out, code, _ = tool("--all", "json:broken", "--yes"); n = len(requests()); finding("192.0.2.50", 99); again(); a = [x["code"] for x in requests()[n:]]; again(); ok("KNOWN: a real alarm that the receiver refuses with 500 is lost. The next run does not send it again", code == 0 and a == [500] and len(requests()) == n + 1, (out, a, requests()[n:]))
out, code, _ = tool("--remove", "--yes"); left = [m for m in sa.monitors(w)[0] if sa.ours(m)]; ok("--remove takes everything out", code == 0 and not left, out)

# ---- tools/check_silence.py on the same server: a user who may only read, and --tell. docs/silence-alarm.md, step 3
import check_silence as cs
stamp = lambda ago=0: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago)); STATE, PASS2 = T + "/state.json", secrets.token_urlsafe(18) + "-Aa1"
put = lambda i, d: (r := w.call("POST", f"/{i}/_create/{secrets.token_hex(8)}?refresh=true", d))[0] in (200, 201) or sys.exit(f"the server does not take an event: {r}")
[put("wazuh-metrics-agents", {"@timestamp": stamp(60), "wazuh": {"agent": {"id": f"{i:03}", "name": f"web{i}", "last_seen": stamp(70), "status_code": 0}}}) for i in (1, 2)]
put("wazuh-events-v5-security", {"@timestamp": stamp(60), "event": {"dataset": "watchdog.ai", "reason": "up: fail2ban nginx"}, "rule": {"name": cs.ALIVE}, "wazuh": {"agent": {"id": "001", "name": "web1"}}})
silence = open(H + "/docs/silence-alarm.md", encoding="utf-8").read(); role = json.loads(silence.split("PUT _plugins/_security/api/roles/silence_reader\n")[1].split("```")[0]); tell_role = json.loads(silence.split("PUT _plugins/_security/api/roles/silence_teller\n")[1].split("```")[0])
def user(name, *roles): return [w.call("PUT", "/_plugins/_security/api/" + p, b)[0] for p, b in [(f"internalusers/{name}", {"password": PASS2}), *[(f"rolesmapping/{x}", {"users": [name]}) for x in roles]]]
made = [w.call("PUT", "/_plugins/_security/api/roles/silence_reader", role)[0], w.call("PUT", "/_plugins/_security/api/roles/silence_teller", tell_role)[0], *user("silence-reader", "silence_reader")]; ok("the server takes the two roles of the guide", all(x in (200, 201) for x in made), made)
def silent(*o):
    out, n, old = io.StringIO(), len(requests()), dict(os.environ); os.environ.update(WAZUH_USER="silence-reader", WAZUH_PASSWORD=PASS2)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out): code = cs.main(["--state", STATE, *o])
        may = [iw.connect().call(*x)[0] for x in (("POST", "/wazuh-events-v5-security/_doc", {"@timestamp": stamp()}), ("GET", "/_plugins/_notifications/configs"), ("POST", iw.MONITORS + "/_search", {"query": {"match_all": {}}}), ("POST", iw.MONITORS, MON[0]))]
    finally: os.environ.clear(); os.environ.update(old)
    return out.getvalue(), code, may, requests()[n:]
out, code, may, _ = silent("--run"); ok("a user with only the first role: the check reads servers, agents and signs of life", code == 0 and "web1" in out and "web2" in out and "fail2ban" in out, (out, code)); ok("this user cannot write an event, read the channels or their addresses, or see and make monitors", all(x == 403 for x in may), may)
out, code, _, got = silent("--run", "--always", "--tell", "slack:Slack room"); ok("--tell without the second role: it says that nothing was sent", code == 2 and ("NOT SENT" in out or "FAILED" in out) and not got, (out, code, got))
user("silence-reader", "silence_teller"); time.sleep(1); out, code, may, got = silent("--run", "--always", "--tell", "slack:Slack room", "--tell", "json:Tickets"); ok("--tell with the second role: the message arrives in Slack and in the ticket system", code == 0 and [x["code"] for x in got] == [200, 201] and "silence check" in got[0]["body"], (out, code, got)); ok("KNOWN: with the second role this user can also read the addresses and keys of the channels, as the guide says. He still cannot write events or monitors", (may[0], may[1], may[3]) == (403, 200, 403) and "**The price:**" in silence, may)
r = w.call("PUT", "/_cluster/settings", {"persistent": {DENY: None}}); out, code, got = tool("--test", "json:Tickets", "--yes"); ok("the way back: with null the server refuses private addresses again", r[0] == 200 and code == 1 and "Host of url is denied" in out and not got, (r, out))
print("      time so far", round(time.time() - T0), "s"); print(f"{total - bad} of {total} checks good"); print("RESULT", "FAIL" if bad else "PASS (real Wazuh indexer, receivers of our own)"); sys.exit(bool(bad))
