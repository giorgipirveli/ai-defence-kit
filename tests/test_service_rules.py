#!/usr/bin/env python3
"""The rules for a service that is taken over: it starts a shell, somebody reads its environment, a script appears in the web folder. No server, no container.
The Sigma rules can only see what Falco sends. So this test reads protect/falco-ai-agents.yaml with a small copy of Falco's own language and checks three things:
Falco sends every event that the Sigma rules need, the lists in both files are the same, and one command raises at most two alerts. It does not replace the real Falco: docs/results.md says what was tested there."""
import fnmatch, os, re, sys; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
import json, yaml; import ai_services as AI, build_wazuh5 as bw; from sigma_eval import Rule
src = open(H + "/tests/test_wazuh5.py").read(); ns = {}; exec(src[src.index("CH = "):src.index("def raw(e)")], ns); bad = n = 0
def check(ok, text, more=""):
    global bad, n; n += 1; bad += not ok; print("ok  " if ok else "FAIL", text, "" if ok else str(more)[:600])
# ---------- a small copy of Falco: macros, lists, and, or, not and the comparisons that our file uses ----------
F = yaml.safe_load(open(H + "/protect/falco-ai-agents.yaml")); MACRO = {x["macro"]: x["condition"] for x in F if "macro" in x}; LIST = {x["list"]: x["items"] for x in F if "list" in x}
TOKEN = re.compile(r'\s*("(?:\\.|[^"\\])*"|\'[^\']*\'|[(),]|>=|<=|!=|=|>|<|[^\s(),=<>!"\']+)')
OPS = {"contains": lambda a, b: b in a, "icontains": lambda a, b: b.lower() in a.lower(), "startswith": lambda a, b: a.startswith(b), "endswith": lambda a, b: a.endswith(b), "=": lambda a, b: a == b, "!=": lambda a, b: a != b, "glob": fnmatch.fnmatchcase,
       ">=": lambda a, b: float(a) >= float(b), ">": lambda a, b: float(a) > float(b), "<": lambda a, b: float(a) < float(b)}
def parse(text):
    words, i = [m[1] for m in TOKEN.finditer(text)], 0
    def value(w): return json.loads(w) if w[0] == '"' else w[1:-1] if w[0] == "'" else w
    def level(ops):
        nonlocal i
        if ops:
            x = [level(ops[1:])]
            while i < len(words) and words[i] == ops[0]: i += 1; x.append(level(ops[1:]))
            return x[0] if len(x) == 1 else (ops[0], x)
        w = words[i]; i += 1
        if w == "not": return ("not", level([]))
        if w == "(": x = level(["or", "and"]); assert words[i] == ")"; i += 1; return x
        if w in MACRO: return parse(MACRO[w])
        op = words[i]; i += 1
        if op in ("in", "pmatch", "intersects"):
            assert words[i] == "("; i += 1; v = []
            while words[i] != ")":
                if words[i] != ",": v += [str(y) for y in LIST[words[i]]] if words[i] in LIST else [value(words[i])]
                i += 1
            i += 1; return (op, w, v)
        if op == "exists": return (op, w, None)
        assert op in OPS, (w, op); v = value(words[i]); i += 1; return (op, w, v)
    x = level(["or", "and"]); assert i == len(words), words[i:i + 5]; return x
def true(x, e):
    if x[0] == "or": return any(true(y, e) for y in x[1])
    if x[0] == "and": return all(true(y, e) for y in x[1])
    if x[0] == "not": return not true(x[1], e)
    op, field, want = x; have = e.get(field)
    if op == "exists": return have is not None
    have = have if isinstance(have, list) else [have]  # a field without a number looks at all ancestors
    f = (lambda a: a in want) if op == "in" else (lambda a: any(a == w or a.startswith(w.rstrip("/") + "/") for w in want)) if op == "pmatch" else (lambda a: OPS[op](a, want)); return any(a is not None and f(str(a)) for a in have)
RULES = [(x["rule"], parse(x["condition"])) for x in F if "rule" in x]; first = lambda e: next((r for r, c in RULES if true(c, e)), None)
name = lambda c: os.path.basename(c.split(" ")[0])[:15]
def event(chain, user="www-data", **k):
    """chain: the program, its parent, the parent of that, ... each as (path of the program, command line)"""
    (exe, cmd), *up = chain; p = up[0] if up else (None, None); return {"proc.exepath": exe, "proc.cmdline": cmd, "proc.name": name(cmd), "proc.exe": cmd.split(" ")[0], "proc.args": cmd.partition(" ")[2], "proc.pexepath": p[0], "proc.pcmdline": p[1], "proc.pname": p[1] and name(p[1]), "user.name": user, "proc.tty": 0, "container.name": "host", "evt.res": "SUCCESS",
        "proc.aexepath": [x for x, _ in up], "proc.acmdline": [c for _, c in up], "proc.aname": [name(c) for _, c in up], **{f"proc.aexepath[{i}]": x for i, (x, _) in enumerate(chain)}, **{f"proc.aname[{i}]": name(c) for i, (_, c) in enumerate(chain)}, **k}
SYSTEMD, SSHD = ("/usr/lib/systemd/systemd", "systemd"), ("/usr/lib/openssh/sshd-session", "sshd-session -R"); start = {"evt.type": "execve", "evt.arg.res": 0}
opened = lambda f, how="read", **k: {"evt.type": "openat", f"evt.is_open_{how}": "true", "fd.typechar": "f", "fd.num": 4, "fd.name": f, "fs.path.name": f, "evt.arg.flags": "O_RDONLY" if how == "read" else "O_TRUNC|O_CREAT|O_WRONLY|O_F_CREATED", **k}
moved = lambda f: {"evt.type": "rename", "fs.path.source": "/tmp/phpAb12", "fs.path.target": f, "evt.arg.newpath": f}
R = {os.path.basename(p)[:-4]: Rule(p) for p in __import__("glob").glob(H + "/rules/sigma/host/*.yml")}; DET = lambda x: R[x].d["detection"]; SHELL, READ, SCRIPT = "AISOC service started a shell or network tool", "AISOC environment of a service read", "AISOC script written in a web folder"
cases = [(r, k, e) for r in ("proc_database_shell", "proc_service_shell", "file_web_script") for k, e in (("fire", ns["C"][r][0]), ("near miss", ns["C"][r][1]))] + [x for x in ns["X"] if x[0] in ("proc_database_shell", "proc_service_shell", "file_web_script")]
# ---------- 1 and 2: a service starts a shell or a tool for connections ----------
LITELLM = (ns["PY312"], "litellm /usr/local/bin/litellm --port 4000 --num_workers 4"); sent = {x for x, _ in RULES}
def start_event(e): return event([(e.get("Image", "/usr/bin/dash"), e["CommandLine"]), (e["ParentImage"], e.get("ParentCommandLine") or name(e["ParentImage"])), LITELLM if "multiprocessing" in (e.get("ParentCommandLine") or "") else SYSTEMD], e.get("User", "www-data"), **start)
lost = [e for r, k, e in cases if r.startswith("proc_") and k == "fire" and first(start_event(e)) is None]; check(not lost, f"Falco sends every start of a program that the two rules need ({sum(r.startswith('proc_') and k == 'fire' for r, k, _ in cases)} cases)", lost)
shell = lambda parent, pc, user="root": first(event([("/usr/bin/dash", "sh -c uptime"), (parent, pc), SYSTEMD], user, **start))
D, W = DET("proc_database_shell"), DET("proc_service_shell"); lost = [p for p in D["db"]["ParentImage|endswith"] + [x for x in W["par"]["ParentImage|endswith"] if x != "/w3wp"] + W["aibin"]["ParentImage|endswith"] if shell("/usr/bin" + p, p[1:]) != SHELL] + [t for t in AI.APP_TEXTS if shell("/usr/bin/python3.12", "python3 /x/" + t) != SHELL] + [u for u in W["svc"]["User"] if shell("/usr/lib/jvm/bin/java", "java -jar x.jar", u) != SHELL]
check(not lost, "every database, web server, application and account of the Sigma rules stands in the Falco file too", lost)
lost = [i for i in {*D["shell"]["Image|endswith"], *W["tool"]["Image|endswith"]} - {"/ksh93", "/mksh", "/inetutils-telnet"} if first(event([("/usr/bin" + i, i[1:] + " x"), (ns["PHP"], "php-fpm8.3")], **start)) != SHELL]; check(not lost, "every shell and tool too (ksh93, mksh and inetutils-telnet are the real files behind the names ksh and telnet)", lost)
for what, e in (("a shell under systemd", event([("/usr/bin/dash", "sh -c uptime"), SYSTEMD], "root", **start)), ("a Python program with several workers that is not in our list", event([("/usr/bin/dash", "sh -c uptime"), (ns["PY312"], "python3 -c from multiprocessing.spawn import spawn_main; spawn_main()"), (ns["PY312"], "python3 /srv/report.py")], "root", **start)),
    ("a Node program of a developer", event([("/usr/bin/dash", "sh -c make"), ("/usr/bin/node", "node build.js")], "alice", **start)), ("a picture program under PHP, started without a shell", event([("/usr/bin/convert", "convert a.png b.jpg"), (ns["PHP"], "php-fpm8.3")], **start)), ("the installation of LiteLLM", event([("/usr/bin/dash", "sh -c gcc x.c"), ("/usr/bin/python3.12", "python3 -m pip install litellm")], "root", **start))): check(first(e) is None, "Falco stays silent: " + what, first(e))
# One command, how many alerts? The low rules are only building blocks and raise no alert themselves
loud = {x: r for x, r in R.items() if r.d["level"] != "low"}; many = [(e["CommandLine"], got) for r, k, e in cases if r.startswith("proc_") and k == "fire" and len(got := [x for x, y in loud.items() if y.match(e)]) > 1]; check(not many, "one start of a program raises one alert, not two", many)
both = [x for x, y in loud.items() if y.match(ns["V"](ns["AI"], ns["PHP"], "php-fpm8.3"))]; check(both == ["proc_ai_shell_idiom_from_web_service"], "a command in the style of an AI agent under PHP: only the older rule", both)
# ---------- 3: the environment ----------
PHPS, DASH = (ns["PHP"], "php-fpm8.3"), ("/usr/bin/dash", "sh -c x"); CAT = ("/usr/bin/cat", "cat /proc/1/environ"); refused = {"fd.num": -13, "evt.res": "EACCES"}
for what, e in (("cat under a shell of LiteLLM", event([CAT, DASH, LITELLM], "root", **opened("/proc/1/environ"))), ("the shell itself, with <", event([DASH, LITELLM], "root", **opened("/proc/self/environ"))), ("under PHP, refused", event([CAT, DASH, PHPS], **opened("/proc/1/environ", **refused))), ("under a database, another process", event([CAT, DASH, (ns["PG"], "postgres")], "postgres", **opened("/proc/812/environ"))),
    ("a Python program under Langflow", event([(ns["PY312"], "python3 -c x"), DASH, (ns["PY312"], "langflow /usr/local/bin/langflow run")], "user", **opened("/proc/self/environ"))), ("a tool under Java", event([("/usr/bin/strings", "strings /proc/1/environ"), DASH, ("/usr/bin/java", "java -jar x.war")], "tomcat", **opened("/proc/1/environ"))), ("an unknown program under Node", event([("/tmp/x", "x"), ("/usr/bin/node", "node server.js")], "node", **opened("/proc/thread-self/environ"))),
    ("under a worker of LiteLLM", event([CAT, (ns["PY312"], "python3 -c from multiprocessing.spawn import spawn_main; spawn_main()"), LITELLM], "root", **opened("/proc/1/environ")))): check(first(e) == READ, "environment read: " + what, first(e))
for what, e in (("LiteLLM itself", event([LITELLM, SYSTEMD], "root", **opened("/proc/self/environ"))), ("a worker of LiteLLM", event([(ns["PY312"], "python3 -c from multiprocessing.spawn import spawn_main; spawn_main()"), LITELLM], "root", **opened("/proc/self/environ"))), ("a worker of PHP", event([PHPS, PHPS], **opened("/proc/self/environ"))), ("ps aux under PHP", event([("/usr/bin/ps", "ps aux"), DASH, PHPS], **opened("/proc/1/environ"))),
    ("another process, refused", event([CAT, DASH, PHPS], **opened("/proc/812/environ", **refused))), ("an administrator", event([CAT, ("/usr/bin/bash", "bash"), SSHD], "root", **opened("/proc/1/environ"))), ("another file of process 1", event([("/usr/bin/cat", "cat /proc/1/status"), DASH, PHPS], **opened("/proc/1/status")))): check(first(e) is None, "no alert for the environment: " + what, first(e))
# ---------- 4: a script in the web folder ----------
files = [(k, e) for r, k, e in cases if r == "file_web_script"]
for how, make in (("written", lambda f: opened(f, "write")), ("moved to its name", moved)): lost = [(e, first(x)) for k, e in files if k == "fire" and first(x := event([(e["Image"], name(e["Image"])), SYSTEMD], e["User"], **make(e["TargetFilename"]))) != SCRIPT]; check(not lost, f"Falco sends every script that was {how} ({sum(k == 'fire' for k, _ in files)} cases)", lost)
G = DET("file_web_script"); lost = [x for x in G["ext"]["TargetFilename|endswith"] if first(event([PHPS], **opened("/var/www/a" + x, "write"))) != SCRIPT] + [u for u in G["webuser"]["User"] + G["dbuser"]["User"] if first(event([("/usr/bin/cp", "cp a b")], u, **moved("/var/www/a.php"))) != SCRIPT] + [i for i in G["db"]["Image|endswith"] + G["web"]["Image|endswith"] if first(event([("/usr/bin" + i, i[1:])], "root", **moved("/var/www/a.php"))) != SCRIPT]
check(not lost, "every ending, account and program of the Sigma rule stands in the Falco file too", lost)
for what, e in (("a release over SSH with the account of the web server", event([("/usr/bin/rsync", "rsync --server . /var/www/html"), SSHD], **opened("/var/www/html/a.php", "write"))), ("root", event([("/usr/bin/tar", "tar xf a.tgz"), SYSTEMD], "root", **opened("/var/www/html/a.php", "write"))), ("a picture", event([PHPS], **moved("/var/www/html/uploads/a.jpg"))), ("PHP reads a script", event([PHPS], **opened("/var/www/html/index.php")))): check(first(e) is None, "Falco stays silent: " + what, first(e))
# ---------- the same file under another name ----------
# Every file of the three lists, through /proc/1/root, in a container with the whole disk of the host, and in one with /etc of the host: written, moved to its place, deleted, moved away, linked. One of the three alerts must come
SHELL = ("/usr/bin/bash", "bash -c x"); WAYS = ("AISOC protection settings removed or changed", "AISOC start entry removed or changed", "AISOC account or right removed or changed"); GUARD = LIST["aisoc_guard_settings"]; OTHERS = LIST["aisoc_start_entries"] + LIST["aisoc_account_files"]
ROOT = {"container.id": "host"}; DISK = {"container.id": "c1", "container.name": "x", "container.duration": 9e12, "container.mounts": "/:/host::true:rprivate", "container.image.repository": "alpine"}; ETC = {**DISK, "container.mounts": "/etc:/x::true:rprivate"}; missed, calm = [], []; seen = 0; FILES = {"/etc/" + x for x in ("crontab", "anacrontab", "profile", "bashrc", "bash.bashrc", "rc.local", "ld.so.preload", "passwd", "group", "sudoers")}
for f in GUARD + OTHERS:
    for box, other in ((ROOT, "/proc/1/root" + f), (DISK, "/host" + f), (ETC, "/x" + f[4:] if f.startswith("/etc/") else None)):
        if other is None: continue
        for tail in ("",) if f in FILES or f in GUARD and ("." in f.rsplit("/", 1)[1] and not f.endswith(".d") or "/sbin/" in f or f == "/etc/cron.d/ai-alive") else ("/a.conf",):
            n_ = other + tail; do = {"written": {"evt.type": "openat", "evt.is_open_write": "true", "fs.path.name": n_}, "moved to its place": {"evt.type": "rename", "fs.path.source": "/tmp/a", "fs.path.target": n_}, "linked": {"evt.type": "symlinkat", "evt.arg.linkpath": n_}}
            if f in GUARD: do |= {"deleted": {"evt.type": "unlinkat", "fs.path.name": n_}, "moved away": {"evt.type": "rename", "fs.path.source": n_, "fs.path.target": "/tmp/a"}, "moved to the name of a log": {"evt.type": "rename", "fs.path.source": n_, "fs.path.target": n_ + ".gz"}, "a log becomes this file": {"evt.type": "rename", "fs.path.source": "/tmp/a.json", "fs.path.target": n_}}
            if f in GUARD and tail and f.count("/") == 2: do |= {"the whole folder moved": {"evt.type": "rename", "fs.path.source": other, "fs.path.target": other + ".gz"}, "the whole folder linked": {"evt.type": "symlinkat", "evt.arg.linkpath": other}}
            for how, k in do.items():
                seen += 1
                if first(event([SHELL], "root", **box, **k)) not in WAYS: missed.append((how, n_, box.get("container.mounts", "")[:8]))
# the folders above: moved away, replaced, linked. In the ordinary way too
UP = {f.rsplit("/", i)[0] for f in GUARD + OTHERS for i in range(1, f.count("/"))} - {""}
for f in sorted(UP):
    for box, other in ((ROOT, f), (ROOT, "/proc/1/root" + f), (DISK, "/host" + f), (ETC, "/x" + f[4:] if f.startswith("/etc/") else None)):
        if other is None or other == "/x": continue
        for how, k in {"folder above, moved away": {"evt.type": "rename", "fs.path.source": other, "fs.path.target": "/tmp/a"}, "folder above, replaced": {"evt.type": "rename", "fs.path.source": "/tmp/a", "fs.path.target": other}, "folder above, linked": {"evt.type": "symlinkat", "evt.arg.linkpath": other}}.items():
            seen += 1
            if first(event([SHELL], "root", **box, **k)) not in WAYS: missed.append((how, other, box.get("container.mounts", "")[:8]))
for n_ in ("/x/systemd/system/a.log.service", "/x/profile.d/a.log.sh", "/x/cron.d/a.log", "/x/nginx/conf.d/a.log.conf", "/x/fail2ban/jail.d/a.json", "/x/sudoers.d/a.log"):  # a name that looks like a log
    for how, k in {"written": {"evt.type": "openat", "evt.is_open_write": "true", "fs.path.name": n_}, "moved to its place": {"evt.type": "rename", "fs.path.source": "/tmp/a.log", "fs.path.target": n_}}.items():
        seen += 1
        if first(event([SHELL], "root", **ETC, **k)) not in WAYS: missed.append((how, n_, "log name"))
for n_ in ("/etc/shadow", "/etc/pam.d/sshd", "/etc/hosts", "/etc/cron.d/job", "/etc/sudoers.d/a", "/usr/local/sbin/tool"):  # everything below /etc through /proc
    for how, k in {"written": {"evt.type": "openat", "evt.is_open_write": "true", "fs.path.name": n_}, "moved to its place": {"evt.type": "rename", "fs.path.source": "/tmp/a", "fs.path.target": n_}, "deleted": {"evt.type": "unlinkat", "fs.path.name": n_}, "moved away": {"evt.type": "rename", "fs.path.source": n_, "fs.path.target": "/tmp/a"}, "linked": {"evt.type": "symlinkat", "evt.arg.linkpath": n_}}.items():
        seen += 1; k = {a: "/proc/1/root" + b if b == n_ else b for a, b in k.items()}
        if first(event([SHELL], "root", **ROOT, **k)) not in WAYS: missed.append((how, n_, "/proc"))
for a, b in (("/var/log/nginx/access.log", "/var/log/nginx/access.log.1"), ("/logs/falco.json", "/logs/falco.json.gz"), ("/var/log/falco/a.log.1", "/var/log/falco/a.log.2")):
    if (r := first(event([SHELL], "root", **ETC, **{"evt.type": "rename", "fs.path.source": a, "fs.path.target": b}))) in WAYS: calm.append((a, r))
for box, n_ in ((ROOT, "/proc/1/root/tmp/a"), (ROOT, "/srv/backup/etc/fail2ban/jail.local"), (DISK, "/app/data/a.conf"), (ETC, "/app/a.conf"), (ETC, "/logs/falco.json"), (ETC, "/var/log/falco/events.json"), (ETC, "/var/log/nginx/access.log"), (ETC, "/var/log/audit/audit.log"), (ETC, "/data/profiles/a"), (DISK, "/var/log/falco/a.json"), (DISK, "/data/prometheus/a"), ({**DISK, "container.mounts": "/srv/a:/data::true:rprivate"}, "/data/passwd")):
    if (r := first(event([SHELL], "root", **box, **{"evt.type": "openat", "evt.is_open_write": "true", "fs.path.name": n_}))) in WAYS: calm.append((n_, r))
check(not missed and seen > 500, f"protected files under another name: {seen} ways to change them, each raises an alert", (len(missed), missed[:12])); check(not calm, f"{5 + 7 + 3} ordinary files raise none, also the logs of a Falco container with /etc of the host", calm)
# ---------- limits ----------
B = json.load(open(H + "/rules/wazuh5/bundle.json")); index = max((d["index"] for d in B["detectors"]), key=len); long = {r["metadata"]["title"]: len(bw.query_text(r["detection"], f"_{index}_{'x' * 20}")) for r in B["rules"] if r["metadata"]["title"] in {R[x].d["title"] for x in ("proc_database_shell", "proc_service_shell", "file_service_environment_read", "file_web_script")}}
check(len(long) == 4 and max(long.values()) < 15000, "the four rules are below 15,000 characters in Wazuh (it takes 32,000): " + ", ".join(f"{v:,}" for v in long.values()), long)
print("RESULT", "FAIL" if bad else "PASS", f"{n - bad} of {n}"); sys.exit(bool(bad))
