#!/usr/bin/env python3
"""A throwaway Splunk for tests/test_splunk_live.py and lab/splunk_real_logs.py: an own container without a way to the internet, removed with its data at the end.
PROPS holds the settings for each log file of the kit: the time, the field names of Splunk's data model, the tags. docs/install-splunk.md shows the same settings.
read(line) reads a log line without Splunk, for the local evaluator. It is written on its own and does not use the macros, so that the two can be compared."""
import atexit, base64, json, os, re, secrets, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from falco_lost import FALCO_DROP, LOST
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); APP = "TA-ai-attack-agents"; LAB = "/opt/splunk/lab"; LONGLAB = "/opt/splunk/lab-long"  # LAB/<name of the server>/<log file>. The second folder goes into the index ai_long, which our searches do not read by themselves
WEB = 'FIELDALIAS-cim = src_ip AS src method AS http_method ua AS http_user_agent uri AS uri_path args AS uri_query content_type AS http_content_type\nEVAL-dest = mvindex(host,0)'
# A file that was moved has no fd.name. Its new name stands in one of two other fields, and Splunk writes an empty field of Falco as the text "null"
FILE = """coalesce(nullif('output_fields.fd.name',"null"), if(match('output_fields.evt.arg.newpath',"^/"),'output_fields.evt.arg.newpath',null()), nullif('output_fields.fs.path.target',"null"))"""
FAL = 'FIELDALIAS-cim = "output_fields.user.name" AS user "output_fields.proc.cmdline" AS process "output_fields.proc.exepath" AS process_path "output_fields.proc.pexepath" AS parent_process_path "output_fields.proc.pcmdline" AS parent_process "output_fields.container.name" AS container \nEVAL-dest = host\nEVAL-file_path = ' + FILE
ISO = "%Y-%m-%dT%H:%M:%S"
# log file -> (what stands before the time, the time, fields read by Splunk itself, more lines for props.conf, {macro: search for the events that get its tags})
PROPS = {"nginx.json": (r'^\{"time": ?"', ISO + "%:z", "json", WEB, {"ai_web": ""}), "waf.json": (r'^\{"time": ?"', ISO + "%:z", "json", WEB, {"ai_web": ""}),
 "falco.json": (r'"time": ?"', ISO + ".%9N", "json", FAL, {"ai_process": '"proc.cmdline"', "ai_file": '"fd.name"'}),
 "eve.json": (r'"timestamp": ?"', ISO + ".%6N%z", "json", 'FIELDALIAS-cim = src_ip AS src dest_ip AS dest "alert.signature" AS signature "dns.queries{}.rrname" AS query', {"ai_ids": "event_type=alert", "ai_dns": "event_type=dns"}),
 "guard.json": (r'^\{"time": ?"', ISO + ".%3N%:z", "json", "", {}), "error.log": ("^", "%Y/%m/%d %H:%M:%S", "auto", "", {}), "fail2ban.log": ("^", "%Y-%m-%d %H:%M:%S,%3N", "auto", "", {}),
 "keeper.log": ("^", ISO + "Z", "none", "", {}), "journal.log": ("^", ISO + "%:z", "none", "", {}), "journal-old.log": ("^", "%b %d %H:%M:%S", "none", "", {}), "audit.log": (r"msg=audit\(", "%s.%3N", "auto", "", {}),
 "kern.log": ("^", "%b %d %H:%M:%S", "auto", "FIELDALIAS-cim = SRC AS src DST AS dest DPT AS dest_port", {"ai_firewall": ""}), "kern-iso.log": ("^", ISO + ".%6N%:z", "auto", "FIELDALIAS-cim = SRC AS src DST AS dest DPT AS dest_port", {"ai_firewall": ""}),
 "cloudtrail.json": (r'"eventTime": ?"', ISO + "Z", "json", "", {}), "kube.json": (r'"requestReceivedTimestamp": ?"', ISO + ".%6NZ", "json", "", {}), "azure.json": (r'^\{"time": ?"', ISO + ".%7NZ", "json", "", {}),
 "auth.log": ("^", "%b %d %H:%M:%S", "none", r"EXTRACT-login = ssh2?d(?:-session)?\[\d+\]: (?:Accepted|Failed) \S+ for (?:invalid user )?(?<user>\S+) from (?<src>\S+) port" + "\nEVAL-dest = host\nEVAL-app = \"sshd\"\nEVAL-action = if(match(_raw,\": Accepted \"),\"success\",\"failure\")", {"ai_auth": '("Accepted" OR "Failed")'})}
TAGS = {"ai_web": "web", "ai_process": "process report", "ai_file": "endpoint filesystem", "ai_dns": "network resolution dns", "ai_ids": "ids attack", "ai_firewall": "network communicate", "ai_auth": "authentication"}
CLOUD = {"ai_azure": "azure:monitor:aad"}; TYPES = {"cloudtrail.json": "aws:cloudtrail", "kube.json": "kube:apiserver-audit", "azure.json": "azure:monitor:activity"}  # source types that the macros name
LONG = "[spath]\nextraction_cutoff = 100000\n[kv]\nmaxchars = 100000\n"  # limits.conf of docs/install-splunk.md
EXTRA = "splunk_secure_gateway splunk_assist splunk_rapid_diag splunk_instrumentation splunk_archiver splunk_metrics_workspace splunk_monitoring_console python_upgrade_readiness_app splunk-dashboard-studio splunk_gdi SplunkDeploymentServerConfig"
def confs(truncate=100000):
    """The app lab_data: what a real add-on would do for our log files. File "fields-ai_web.json" holds events that already have the names of the data model."""
    p, e, t = [], [], []
    def add(name, prefix, form, mode, more, tags, cut, st=None):
        st = st or "lab:" + name; base, ext = name.rsplit(".", 1)
        binary = "NO_BINARY_CHECK = true\n" if cut is not None else ""  # without it Splunk can leave out a whole log file, and says so only in its own splunkd.log
        p.append(f"[source::{LAB}*/.../{name}]\nsourcetype = {st}\n{binary}\n[{st}]\nKV_MODE = {mode}\nSHOULD_LINEMERGE = false\nLINE_BREAKER = ([\\r\\n]+)\nTIME_PREFIX = {prefix}\nTIME_FORMAT = {form}\nMAX_TIMESTAMP_LOOKAHEAD = 40\nTZ = UTC\nMAX_DAYS_AGO = 3650\n" + (f"TRUNCATE = {cut}\n{binary}" if cut is not None else "") + more + "\n")
        for m, q in tags.items():
            w = re.sub(r"\W", "_", f"lab_{name}_{m}"); e.append(f'[{w}]\nsearch = sourcetype="{st}" {q}\n'); t.append(f"[eventtype={w}]\n" + "".join(f"{x} = enabled\n" for x in TAGS[m].split()))
    for name, x in PROPS.items(): add(name, *x, truncate, TYPES.get(name))
    for m in [*TAGS, *CLOUD]: add(f"fields-{m}.json", '"time": ?', "%s.%3N", "json", "", {m: ""} if m in TAGS else {}, truncate, CLOUD.get(m))
    for name in ("waf", "falco"): add(name + "-default.json", *PROPS[name + ".json"], None)  # the same logs without TRUNCATE, for the test of long lines
    add("falco-spath.json", *PROPS["falco.json"][:2], "none", "", {}, truncate); add("small.json", *PROPS["nginx.json"][:3], "", {}, truncate)  # fields only by the command spath, and a line with many small fields
    return {"props.conf": "\n".join(p), "eventtypes.conf": "\n".join(e), "tags.conf": "\n".join(t), "app.conf": "[install]\nis_configured = 1\n", "server.conf": "[kvstore]\ndisabled = true\n", "web.conf": "[settings]\nstartwebserver = 0\n", "indexes.conf": "[ai_long]\nhomePath = $SPLUNK_DB/ai_long/db\ncoldPath = $SPLUNK_DB/ai_long/colddb\nthawedPath = $SPLUNK_DB/ai_long/thaweddb\n",
        "inputs.conf": "".join(f"[monitor://{d}]\nhost_segment = 4\nindex = {i}\nrecursive = true\ncrcSalt = <SOURCE>\ndisabled = 0\n\n" for d, i in ((LAB, "main"), (LONGLAB, "ai_long")))}
def read(line):
    """[(macro, event with the field names of Sigma)] of one log line, for tools/sigma_eval.py."""
    if line[:1] == "{":
        try: j = json.loads(line)
        except ValueError: return []
        pick = lambda d, names: {b: d[a] for a, b in names if d.get(a) is not None}
        def flat(o, p="", out=None):  # cloud logs: {"a": {"b": 1}} is the field a.b, and a list gives all its values to one field
            out = {} if out is None else out
            if isinstance(o, dict): [flat(v, f"{p}{k}.", out) for k, v in o.items()]
            elif isinstance(o, list): [flat(v, p, out) for v in o]
            elif o is not None: out[p[:-1]] = out[p[:-1]] + [o] if isinstance(out.get(p[:-1]), list) else [out[p[:-1]], o] if p[:-1] in out else o
            return out
        for key, m in (("eventName", "ai_aws"), ("objectRef", "ai_kube"), ("operationName", "ai_azure_log")):
            if key in j: return [(m, flat(j))]
        if j.get("program") == "aisoc-session-guard": return [("ai_guard", {"Signature": f"session-guard {j.get('action')}"})]
        if "output_fields" in j:
            o = j["output_fields"]; e = pick(o, (("proc.cmdline", "CommandLine"), ("proc.pexepath", "ParentImage"), ("proc.pcmdline", "ParentCommandLine"), ("proc.exepath", "Image"), ("fd.name", "TargetFilename"), ("user.name", "User"), ("container.name", "ContainerName")))
            s = {"AISOC shell without a terminal over SSH": "ssh-shell-without-terminal", "AISOC application port used from a login": "app-port-from-login", "AISOC shell started from outside in a listed container": "container-shell-from-outside", "AISOC protected log removed or changed": "log-tampering", "AISOC log removed or changed": "log-cleared", "AISOC protection settings removed or changed": "settings-changed", "AISOC start entry removed or changed": "start-entry-changed", "AISOC account or right removed or changed": "account-changed", "AISOC environment of a service read": "service-environment-read", **({FALCO_DROP: "falco-events-lost"} if re.match(LOST, f"lost {o.get('n_drops')} of {o.get('n_evts')}") else {})}.get(j.get("rule"))
            if "TargetFilename" not in e and j.get("rule") in ("AISOC script written in a web folder", "AISOC login key for SSH written"): e |= {"TargetFilename": o["evt.arg.newpath"] if str(o.get("evt.arg.newpath")).startswith("/") else o.get("fs.path.target")}
            if "proc.exe" in o: e["CommandLine"] = f"{o['proc.exe']} {e.get('CommandLine', '')}"
            return [("ai_process", e)] * ("CommandLine" in e) + [("ai_file", e)] * ("TargetFilename" in e) + [("ai_falco_login", {**e, "Signature": s})] * bool(s)
        if j.get("event_type") == "alert": return [("ai_ids", {"Signature": j["alert"]["signature"]})]
        if j.get("event_type") == "dns": return [("ai_dns", {"QueryName": q["rrname"]}) for q in j["dns"].get("queries", [j["dns"]]) if "rrname" in q]
        if "src_ip" in j and "ua" in j:
            e = pick(j, (("method", "cs-method"), ("uri", "cs-uri-stem"), ("args", "cs-uri-query"), ("status", "sc-status"), ("ua", "cs-user-agent"), ("content_type", "cs-content-type"), ("user", "cs-username"), ("decoy", "cs-decoy"), ("deny", "cs-deny"), ("acct", "cs-acct"), ("scheme", "cs-scheme"), ("sec_fetch_mode", "cs-sec-fetch-mode"), ("accept_language", "cs-accept-language"), ("sec_ch_ua", "cs-sec-ch-ua")))
            return [("ai_web", e)] + [("ai_waf", {"Signature": s}) for w, s in (("blocked", "waf-denied"), ("blocked-file", "waf-denied-upload"), ("blocked-admin", "waf-denied-admin")) if j.get("waf") == w]
        return []
    if re.match(r"\d{4}/\d\d/\d\d ", line):
        if not re.match(r"[\d/]+ [\d:]+ \[\w+\] \d+#\d+: \*\d+ \[client [^\]]+\] ModSecurity: Access denied with code \d", line): return []
        a = re.match(r"[^`]* \(phase \d\)\. Matched \"Operator `Rx' with parameter `\(\?#(admin-key|admin-login|upload)(?:-attack)?\)", line); return [("ai_waf", {"Signature": "waf-denied" + ("-" + a[1] if a else "")})]
    if m := re.match(r"[\d-]+ [\d:,]+ fail2ban\.actions +\[\d+\]: NOTICE +\[([\w.-]+)\] (?:(Ban) [0-9A-Fa-f.:]+\s*$|Flush ticket)", line): return [("ai_ban", {"Signature": "fail2ban-ban " + m[1]}) if m[2] == "Ban" else ("ai_keeper", {"Signature": "fail2ban-flush " + m[1]})]
    if m := re.match(r"[\dTZ:-]+ ai-block-keeper ([a-z-]+) ", line): return [("ai_keeper", {"Signature": "block-keeper " + m[1]})]
    head = r"(?:[A-Z][a-z]{2} [ \d]\d [\d:]{8}|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)) (\S+) "
    if m := re.match(head + r"ai-watchdog\[\d+\]: ai-watchdog-([a-z]+) item=([a-z0-9-]+) ", line): return [("ai_watchdog", {"Signature": f"watchdog {m[2]} {m[3]}"})]
    if m := re.match(head + r"kernel: (?:\[ *[\d.]+\] )?(egress-blocked(?:-container|-cloud-keys)?|app-port-blocked) +IN=(\S*) OUT=(\S*) ", line):
        if m[2].startswith("egress"): return [("ai_firewall", {"Signature": "egress-blocked" + "-cloud-keys" * m[2].endswith("-cloud-keys")})]
        return [("ai_firewall", {"Signature": "app-port-blocked"})] if not m[3] and m[4] else []
    if m := re.match(head + r"sshd(?:-session)?\[\d+\]: (?:Accepted|Failed) \S+ for (?:invalid user )?(\S+) from ", line): return [("ai_auth", {"User": m[2]})]
    return []
def free(): return int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) // 1024
def sh(*a, ok=True, t=120):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL)
    if ok and r.returncode: sys.exit(f"FAILED {' '.join(a[:5])}: {r.stderr[-600:]}")
    return r.stdout.strip()
class Splunk:
    def __init__(s, name="aisoc-splunk", keep=False, need=5000):
        if os.environ.get("SPLUNK_ACCEPT") != "yes": sys.exit("Read Splunk's General Terms first. If you accept them, set SPLUNK_ACCEPT=yes.")
        if free() < need: sys.exit(f"Splunk needs up to 4 GB of memory. Only {free()} MB are free, {need} MB are needed. Nothing was started.")
        s.n, s.pw, s.t0 = name, secrets.token_urlsafe(18), time.time(); s.clean(); s.d = tempfile.mkdtemp(prefix="aisoc-splunk-", dir=os.environ.get("AISOC_TMP")); atexit.register(lambda: None if keep else s.clean())
        os.chmod(s.d, 0o700); sh("docker", "network", "create", "--internal", name); env = s.d + "/env"
        with open(os.open(env, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: f.write(f"SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com\nSPLUNK_START_ARGS=--accept-license\nSPLUNK_PASSWORD={s.pw}\nSPLUNK_DISABLE_POPUPS=true\n")
        sh("docker", "run", "-d", "--name", name, "--network", name, "--restart", "no", "--memory", "4g", "--cpus", "6", "--env-file", env, "splunk/splunk:latest"); os.remove(env)
        s.ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name); s.ctx = ssl.create_default_context(); s.ctx.check_hostname = False; s.ctx.verify_mode = ssl.CERT_NONE  # own container, own network
        s.up(420)
        while "healthy" not in sh("docker", "inspect", "-f", "{{.State.Health.Status}}", name) and time.time() - s.t0 < 480: time.sleep(3)
        s.root("sh", "-c", "cd /opt/splunk/etc/apps && for a in " + EXTRA + '; do [ -d $a ] && mkdir -p $a/local && printf "[install]\\nstate = disabled\\n" > $a/local/app.conf && chown -R splunk:splunk $a/local; done; true')  # less memory: this test needs no web pages, no KV store and none of these apps
        s.root("mkdir", "-p", "/opt/splunk/lab-new", LAB, LONGLAB); s.app(f"{H}/rules/splunk/{APP}", APP); s.put_app("lab_data", confs()); s.root("chown", "-R", "splunk:splunk", LAB, LONGLAB, "/opt/splunk/lab-new"); s.version = s.restart()
    def clean(s):
        sh("docker", "rm", "-f", "-v", s.n, ok=False); sh("docker", "network", "rm", s.n, ok=False)
        if hasattr(s, "d"): shutil.rmtree(s.d, ignore_errors=True)
    def root(s, *a, ok=True): return sh("docker", "exec", "-u", "root", s.n, *a, ok=ok)
    def splunk(s, *a, ok=True, t=240): return sh("docker", "exec", "-u", "splunk", s.n, "/opt/splunk/bin/splunk", *a, ok=ok, t=t)
    def app(s, path, name): sh("docker", "cp", path, f"{s.n}:/opt/splunk/etc/apps/"); s.root("chown", "-R", "splunk:splunk", "/opt/splunk/etc/apps/" + name)
    def put_app(s, name, files):
        d = f"{s.d}/{name}"; os.makedirs(d + "/default", exist_ok=True); os.makedirs(d + "/metadata", exist_ok=True); open(d + "/metadata/default.meta", "w").write("[]\nexport = system\n")
        for f, text in files.items(): open(f"{d}/default/{f}", "w").write(text)
        s.app(d, name)
    def restart(s): s.splunk("restart"); return s.up(180)
    def api(s, path, body=None, t=120):
        r = urllib.request.Request(f"https://{s.ip}:8089{path}", method="POST" if body is not None else "GET", data=urllib.parse.urlencode(body).encode() if body is not None else None, headers={"Authorization": "Basic " + base64.b64encode(f"admin:{s.pw}".encode()).decode()})
        with urllib.request.urlopen(r, context=s.ctx, timeout=t) as x: return x.read().decode()
    def up(s, limit):
        end = time.time() + limit
        while time.time() < end:
            try: return json.loads(s.api("/services/server/info?output_mode=json", t=5))["entry"][0]["content"]["version"]
            except Exception: time.sleep(2)
        print(sh("docker", "logs", "--tail", "15", s.n, ok=False)[-1500:]); sys.exit("Splunk did not start")
    def load(s, folder, to=LAB):
        """folder/<name of the server>/<log file>: Splunk reads the files as they are, like a forwarder on the server. They appear all at once"""
        n = os.path.basename(folder); sh("docker", "cp", folder, f"{s.n}:/opt/splunk/lab-new/"); s.root("sh", "-c", f"chown -R splunk:splunk /opt/splunk/lab-new/{n} && chmod -R u+rwX /opt/splunk/lab-new/{n} && mv /opt/splunk/lab-new/{n}/* {to}/ && rmdir /opt/splunk/lab-new/{n}")
    def search(s, q, earliest="-30m@m", latest="now", t=300, **k):
        r = s.api(f"/servicesNS/nobody/{APP}/search/jobs/export", {"search": q if q.startswith("|") else "search " + q, "output_mode": "json", "earliest_time": earliest, "latest_time": latest, **k}, t=t); rows, msgs = [], []
        for l in r.splitlines():
            x = json.loads(l); msgs += [f"{y['type']}: {y['text']}" for y in x.get("messages") or [] if y["type"] in ("ERROR", "FATAL", "WARN")]
            if "result" in x and not x.get("preview"): rows.append(x["result"])
        return rows, msgs
    def count(s, q, **k): return int((s.search(q + " | stats count", **k)[0] or [{"count": 0}])[0]["count"])
    def saved(s): return {e["name"]: e["content"] for e in json.loads(s.api(f"/servicesNS/nobody/{APP}/saved/searches?count=0&output_mode=json&search=eai:acl.app%3D{APP}"))["entry"]}
