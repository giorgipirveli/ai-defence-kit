#!/usr/bin/env python3
"""The build must stop before it writes something that can never work on Wazuh 5.0.0. And no test may write to a running server by accident. No server needed, some seconds."""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/tools"); import build_wazuh5 as bw
GOOD, MON = bw.bundle(), bw.monitors() + bw.optional(); bad = 0
def case(name, part, work):
    global bad
    try: work(); got = "no stop"
    except SystemExit as e: got = str(e)
    ok = part in got; bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else got[:300])
def rule(field, text): b = copy.deepcopy(GOOD); b["rules"][0]["detection"]["extra"] = {field: text}; return b
def decoder(value): b = copy.deepcopy(GOOD); next(d for d in b["decoders"] if d["name"] == "decoder/ai-web/0")["normalize"].append({"map": [{"url.path": value}]}); return b
def cut(field):  # a decoder that stores this field, but not in pieces
    b = copy.deepcopy(GOOD); [d.update(normalize=[s for s in d["normalize"] if not any(field in c for c in s.get("check", []))]) for d in b["decoders"]]; return b
def late(): b = copy.deepcopy(GOOD); next(d for d in b["decoders"] if d["name"] == "decoder/ai-web/0")["normalize"].append({"map": [{"url.query": "lowercase($_j.args)"}]}); return b
def sigma(n): return bw.too_long({"sel": {"cs-uri-query|re": ".{1000}" * (n // 1000) + ".{%d}" % (n % 1000)}, "condition": "sel"}, "web_field_too_long")
def monitor(part): m = copy.deepcopy(MON); m[0]["inputs"][0]["search"]["query"]["query"]["bool"]["filter"].append(part); return m
def limit(name, value):
    old = getattr(bw, name); setattr(bw, name, value)
    try: bw.bundle()
    finally: setattr(bw, name, old)
case("the content of this kit", "no stop", lambda: bw.capitals(GOOD, MON))
case("rule: capital letter in a browser name", "capital letter", lambda: bw.capitals(rule("user_agent.original|contains", ["curl/", "Go-http"]), MON))
case("rule: capital letter in a pattern for the path", "capital letter", lambda: bw.capitals(rule("url.path|re", "/api/[A-Z]+"), MON))
case("rule: a command may have capital letters", "no stop", lambda: bw.capitals(rule("process.command_line|contains", "NODE_ENV"), MON))
case("decoder: path as it came", "must go through lowercase()", lambda: bw.capitals(decoder("$_j.uri"), MON))
case("decoder: path in small letters", "no stop", lambda: bw.capitals(decoder("lowercase($_j.uri)"), MON))
case("monitor: browser name with a capital letter", "capital letter", lambda: bw.capitals(GOOD, monitor({"prefix": {"user_agent.original": "Mozilla/5.0 ("}})))
case("monitor: script with a capital letter", "capital letter", lambda: bw.capitals(GOOD, monitor({"script": {"script": {"source": "doc['user_agent.original'].value.startsWith('Mozilla')"}}})))
case("monitor: script about another field", "no stop", lambda: bw.capitals(GOOD, monitor({"script": {"script": {"source": "doc['user.name'].value == 'SYSTEM'"}}})))
case("monitor: a text in place of a condition", "needs conditions, not a text", lambda: bw.capitals(GOOD, monitor("rule.name")))
case("small() repairs what others wrote", "no stop", lambda: bw.capitals(GOOD, bw.small(monitor({"prefix": {"user_agent.original": "Mozilla/5.0 ("}}))))
case("more rules than one detector takes", "Wazuh 5.0.0 takes at most 5", lambda: limit("MOST_RULES", 5))
case("more detectors than an update can handle", "So this kit may have at most 4", lambda: limit("MOST_DETECTORS", 4))
def only(field, words): b = copy.deepcopy(GOOD); b["rules"][0]["detection"] = {"sel": {field: words}, "condition": "sel"}; return b
case("pattern: a square bracket inside of [...]", "has a '[' inside of", lambda: bw.lint("fal[a-z]*[*[?]", "x"))
case("pattern: the same at the beginning", "has a '[' inside of", lambda: bw.lint("fal[[]", "x"))
case("pattern: the same after ^", "has a '[' inside of", lambda: bw.lint("fal[^a[]", "x"))
case("pattern: with a backslash it is right", "no stop", lambda: bw.lint("fal[a-z]*[*?\\[]x[0-9]", "x"))
case("pattern: a bracket as an ordinary sign", "no stop", lambda: bw.lint("fal\\[a[0-9]", "x"))
case("no rule of this kit is too long for Wazuh", "no stop", lambda: bw.query_lengths(GOOD))
case("a rule that Wazuh would take but never run", "would never run these rules", lambda: bw.query_lengths(only("process.command_line|contains", ["x" * 9] * 400)))
case("... such words as one pattern", "no stop", lambda: bw.query_lengths(only("process.command_line|re", "|".join(["x" * 9] * 90))))
def same(det, want):  # the texts on the right are copied from a running Wazuh 5.0.0
    got = bw.query_text({**det}); sys.exit("the same" if got == want else f"got {got}")
case("query text: short and not full", "the same", lambda: same({"short": {"user_agent.original|re": "chrome.[0-9]{2,3}"}, "full": {"user_agent.original|re": "chrome.[0-9]+[.]"}, "condition": "short and not full"}, "(user_agent.original: /.*(chrome.[0-9]{2,3}).*/) AND ((NOT user_agent.original: /.*(chrome.[0-9]+[.]).*/))"))
case("query text: not (a or b)", "the same", lambda: same({"sel": {"process.command_line|re": "echo +.?(---|===).*echo +.?(---|===)"}, "keyfile": {"process.command_line|contains": ["-----BEGIN", "-----END"]}, "ssh": {"process.parent.executable|contains": "/sshd"}, "condition": "sel and not keyfile and not ssh"},
     r"((process.command_line: /.*(echo_ws_+.?(---|===).*echo_ws_+.?(---|===)).*/) AND ((((NOT process.command_line: *\-\-\-\-\-BEGIN*) AND (NOT process.command_line: *\-\-\-\-\-END*))))) AND ((NOT process.parent.executable: *\/sshd*))"))
case("query text: numbers, whole texts, all of a list", "the same", lambda: same({"a": {"http.response.status_code": [400, 401]}, "b": {"rule.name": ["session-guard locked"]}, "c": {"process.command_line|contains|all": ['trap "" HUP', "exec"]}, "condition": "(a and b) or c"},
     r"""(((http.response.status_code: 400) OR (http.response.status_code: 401)) AND (rule.name: "session\-guard_ws_locked")) OR ((process.command_line: *trap\ \"\"\ HUP*) AND (process.command_line: *exec*))"""))
case("every comparison gets the index and the id", "46", lambda: sys.exit(str(len(bw.query_text({"s": {"rule.name": "x"}, "condition": "s"}, "_wazuh-events-v5-security_" + "x" * 20)) - len('rule.name: "x"'))))
case("a folder of rules without a detector", "no detector has these rules", lambda: limit("PARTS", {"-web": ("web",), "-network": ("network",)}))

# Every text that a file in protect/ writes into a log must be read by a rule, or stand here with a reason
UNREAD = {
 "app-port-outside": "scans of the application port from outside come all day, and the filter refused them",
 "ai-block-keeper held": "a block that works", "ai-block-keeper started": "an ordinary start",
 "ai-block-keeper longer": "a second filter blocks the same address for longer. The block works",
 "ai-block-keeper network-watch": "only a report of the watch mode, nothing was blocked: docs/block-keeper.md",
 "ai-block-keeper not-held": "watch mode, a helper jail or a full limit: docs/block-keeper.md",
 "ai-watchdog ok": "nothing to do", "ai-watchdog skip": "a filter that this server does not use", "ai-watchdog missing": "written only by --dry-run. A real run writes repaired or failed",
 "aisoc-session-guard started": "an ordinary start", "aisoc-session-guard unlocked": "the ordinary end of a lock",
 "jail network-mark": "a helper: it only marks the address for the block keeper, and the rules for the same request read the web log",
 "jail decoy-mark": "a helper: it only marks the address, and the rule for the decoy path reads the same request",
 "log_format ai_closed": "for the watch weeks of docs/close-open-folders.md and for a search after an attack. The refused requests are also in the ordinary log",
 **{f"waf {w}": "nginx refused it by a limit of its own, not the web firewall. An honest visitor can cause it" for w in ("blocked-type", "blocked-link", "blocked-size", "refused-format", "refused-busy")},
 "waf blocked-answer": "the application itself refused, not the web firewall", "waf watch-busy": "watch mode: nothing was refused",
 "audit session-command": "the decoder of Wazuh for auditd reads these events by their fields. Two monitors count the commands"}
# Falco events that our rules read by the command or the file. The other Falco rules have a line of their own in the decoder ai-exec
FALCO = {"AISOC decoy account name used": "proc_decoy_account", "AISOC attack framework process": "proc_artex_exec_wrapper proc_pentagi_exec_wrapper proc_strix_or_shannon", "AISOC offensive tool": "proc_offensive_tool", "AISOC AI tool without approvals or known loader": "proc_ai_cli_approvals_off proc_ai_worm_loader proc_cairn_cyberstrike proc_claude_code_shell",
 "AISOC AI agent or model server": "proc_ai_agent_on_server proc_ai_model_server", "AISOC AI-style shell command": "proc_ai_shell_idiom proc_ai_shell_label proc_ai_shell_comment", "AISOC search for security monitoring": "proc_monitoring_search", "AISOC protection switched off": "proc_protection_stopped proc_logging_reduced proc_firewall_opened", "AISOC script through standard input over SSH": "proc_ssh_stdin_script",
 "AISOC attack framework workspace file": "file_ai_agent_workspace", "AISOC AI assistant files": "file_ai_agent_config_changed file_ai_agent_on_server", "AISOC decoy file opened": "file_decoy_read",
 "AISOC service started a shell or network tool": "proc_database_shell proc_service_shell", "AISOC script written in a web folder": "file_web_script",
 "AISOC search for keys and passwords": "proc_secret_search", "AISOC false log entry": "proc_log_forged", "AISOC container of an attack tool": "proc_attack_image", "AISOC start entry removed or changed": "file_start_entry", "AISOC account or right removed or changed": "file_account_changed", "AISOC settings of a running program read": "proc_environment_read", "AISOC connection opened by the shell itself": "proc_shell_connection", "AISOC search for ways to become root": "proc_root_search", "AISOC program started from memory or under the name of a kernel process": "proc_hidden_program", "AISOC login key for SSH written": "file_ssh_key_added"}
import ast, glob, re; from sigma_eval import Rule
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; src = open(H + "tests/test_wazuh5.py").read(); ns = {}; exec(src[src.index("CH = "):src.index("def raw(e)")], ns)
files = {p[len(H):]: open(p, errors="replace").read() for p in sorted(glob.glob(H + "protect/**/*", recursive=True)) if p.endswith((".nft", ".conf", ".yaml", ".rules", ".py")) and "/test_" not in p}
rules = {os.path.basename(p)[:-4]: Rule(p) for p in glob.glob(H + "rules/sigma/*/*.yml")}; names = [str(d) for d in GOOD["decoders"]]
def words(code):  # the first word of say(), often() and once(), and the states that a check of the watchdog returns
    out = set()
    for n in ast.walk(ast.parse(code)):
        if isinstance(n, ast.Call) and (f := getattr(n.func, "attr", getattr(n.func, "id", ""))) in ("say", "often", "once") and len(n.args) > (f == "once"): out |= {c.value for c in ast.walk(n.args[f == "once"]) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
        if isinstance(n, ast.Return) and n.value: out |= {t.elts[0].value for t in ast.walk(n.value) if isinstance(t, ast.Tuple) and len(t.elts) == 2 and isinstance(t.elts[0], ast.Constant) and isinstance(t.elts[0].value, str)}
    return sorted(x for x in out if re.fullmatch("[a-z][a-z-]+", x))
def written(files):  # text -> (file, the name that the decoder gives it, as the engine test proves it)
    out = {}
    for f, t in files.items():
        for x in re.findall(r'log prefix "([^"]+?) *"', t): out[x] = f, next((s for s, _, l in ns["RAW"] if s and re.search(rf" kernel: .{{0,30}}{re.escape(x)} +IN=", l)), None)
        for x in re.findall(r"(?m)^- rule: (.+)", t): out["falco " + x] = f, x
        for x in re.findall(r"(?m)^\[([a-z-]+)\]$", t) if "/jail-" in f else (): out["jail " + x] = f, "fail2ban-ban " + x
        for x in re.findall(r"(?m)^#?log_format (\w+)", t): out["log_format " + x] = f, None
        for x in re.findall(r"-F key=([\w-]+)", t): out["audit " + x] = f, None
        for k, body in re.findall(r"\$ai_(waf|deny|decoy|decoy_link|decoy_object|decoy_short) \{([^}]*)\}", re.sub(r'"(?:\\.|[^"\\\n])*"', "", t)): out.update({f"{k.split('_')[0]} {x}": (f, {"blocked": "waf-denied", "blocked-file": "waf-denied-upload", "blocked-admin": "waf-denied-admin"}.get(x, x)) for x in re.findall(r" ([a-z][a-z-]+);", body)})  # each $ai_decoy_... passes the word of the next map on, "default $ai_...;" is no word
        for prog, short in (("ai-block-keeper", "block-keeper {}"), ("ai-watchdog", "watchdog {} fail2ban"), ("session_guard", "session-guard {}")):
            if f.endswith(prog + ".py"): out.update({f"{'aisoc-session-guard' if '_' in prog else prog} {x}": (f, short.format(x)) for x in words(t)})
    return out
def read(text, name):
    if text.startswith("log_format "): return text != "log_format ai_closed"  # the web rules read ai_json and ai_json_waf
    if text.startswith("decoy "): return any(r.match({"cs-decoy": name}) for r in rules.values())
    if text.startswith("deny "): return any(r.match({"cs-deny": name}) for r in rules.values())
    if text.startswith("falco "):
        sig = re.search(r"'_j\.rule': '" + re.escape(name) + r"'\}\], 'map': \[\{'rule\.name': '([^']+)'", " ".join(names))
        return any(r.match({"Signature": sig[1]}) for r in rules.values()) if sig else all(r in rules for r in FALCO[name].split()) if name in FALCO else False
    return bool(name) and any(r.match({"Signature": name}) for r in rules.values())
def gaps(files, unread): w = written(files); got = {x for x, (_, n) in w.items() if not read(x, n)}; return [f"{w[x][0]} writes \"{x}\", and no rule reads it" for x in sorted(got - set(unread))] + [f"\"{x}\" stands in UNREAD, but a rule reads it or nobody writes it" for x in sorted(set(unread) - got)]
def logs(name, part, files, unread=UNREAD):
    global bad
    g = gaps(files, unread); ok = part in "; ".join(g) if part else not g; bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else g)
print(f"{len(written(files))} log texts in protect/, {len(UNREAD)} of them without a rule on purpose")
logs("every log text of protect/ has a rule or a reason", "", files); app = "protect/waf/app-port.nft"
logs("a filter with a new text", 'writes "my-new-block", and no rule', {**files, app: files[app] + '\n log prefix "my-new-block "'}); logs("a new Falco rule", "AISOC something new", {**files, "protect/falco-ai-agents.yaml": files["protect/falco-ai-agents.yaml"] + "\n- rule: AISOC something new\n"})
logs("a new word of a program", "ai-watchdog burning", {**files, "protect/watchdog/ai-watchdog.py": files["protect/watchdog/ai-watchdog.py"] + '\nsay("burning", "x", "y")\n'}); logs("a reason that nobody needs any more", "nobody writes it", files, {**UNREAD, "old-text": "x"})
lost = rules.pop("fw_app_port_direct"); logs("app-port-blocked without its rule", 'app-port.nft writes "app-port-blocked"', files); rules["fw_app_port_direct"] = lost
for r, w in (("web_decoy_record", "decoy-object"), ("web_decoy_key_short", "decoy-key-short")): lost = {k: rules.pop(k) for k in (r, "web_decoy_record_change") if k in rules}; logs(f"the word {w} without its rule", f'nginx-ai-agents.conf writes "decoy {w}"', files); rules.update(lost)
case("long texts: the content of this kit", "no stop", lambda: bw.lengths(GOOD, MON))
def parsed(name, text): b = copy.deepcopy(GOOD); next(d for d in b["decoders"] if d["name"] == name)["normalize"].append({"parse|event.original": [text]}); return b
case("long texts: a decoder that reads a command from the line", "reads process.command_line from the line without long()", lambda: bw.lengths(parsed("decoder/ai-app-port/0", "<_>CMD=<process.command_line>"), MON))
case("long texts: number and address from the line", "no stop", lambda: bw.lengths(parsed("decoder/ai-app-port/0", "<_>SRC=<source.ip> UID=<user.id> <_>"), MON))
for f in ("url.query", "url.path", "user_agent.original", "http.request.mime_type", "process.command_line", "process.executable", "file.path", "dns.question.name", "user.name"): case(f"long texts: {f} without pieces", f"writes {f} without long()", lambda: bw.lengths(cut(f), MON))
case("long texts: a step after the pieces writes the field again", "writes url.query without long()", lambda: bw.lengths(late(), MON))
case("long texts: a field that only a monitor reads", "writes container.name without long()", lambda: bw.lengths(cut("container.name"), MON))
case("rule for long parameters: the limit of Wazuh", "no stop", lambda: sigma(2084))
case("rule for long parameters: another number", "must be .{1000}.{1000}.{84}", lambda: sigma(4097))
# ---- Started without an option, no file in tests/ or lab/ may talk to a server that already exists. We start each of them, with a guard that stops every connection and every other program
import re, subprocess, tempfile
MARK, WRITES = re.compile(r"\bWazuh\(|19200|15500|aisoc-wazuh|install_wazuh5\.connect\("), re.compile(r"""\.call\(\s*["'](?:PUT|DELETE)["']|/_doc\b|enrollment-tokens|eb\.create|_delete_by_query""")
READS = {"tests/test_windows.py": "--run", "tests/test_behaviour_score.py": "--server", "lab/splunk_real_logs.py": "--wazuh"}  # only read, and only with this option
GUARD = """import os, socket, subprocess
def note(x): open(os.environ["GUARD_LOG"], "a").write(x + "\\n")
note("guard is on"); real = socket.socket.connect
def connect(self, a):
    if self.family == socket.AF_UNIX: return real(self, a)
    note(f"SERVER {a}"); raise OSError("stopped by the guard")
socket.socket.connect = connect
def stop(self, a, *_, **__):
    t = a if isinstance(a, str) else " ".join(map(str, a))
    if "credentials/" in t or "aisoc-wazuh" in t: note("SERVER " + t[:90])
    raise OSError("stopped by the guard")
subprocess.Popen.__init__ = stop
os.system = lambda c: stop(None, c)
"""
def guarded(code, *args):
    """What a program does without an option: (guard was on, its tries to reach the server, exit code, output)."""
    with tempfile.TemporaryDirectory() as t:
        open(t + "/sitecustomize.py", "w").write(GUARD); log = t + "/log"; env = {k: v for k, v in os.environ.items() if not k.startswith(("WAZUH_", "SPLUNK_"))} | {"PYTHONPATH": t, "GUARD_LOG": log, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": t, "AISOC_TMP": t}
        r = subprocess.run([sys.executable, *code, *args], capture_output=True, text=True, env=env, timeout=100, stdin=subprocess.DEVNULL); l = open(log).read().splitlines() if os.path.exists(log) else []
        return "guard is on" in l, [x for x in l if x.startswith("SERVER")], r.returncode, (r.stdout + r.stderr)[-300:]
def safe(what, good, note=""): global bad; bad += not good; print("ok  " if good else "FAIL", what, "" if good else note)
import glob; g = guarded(["-c", "import socket, subprocess\ntry: socket.create_connection(('127.0.0.1', 19200), 1)\nexcept OSError: pass\ntry: subprocess.run(['cat', 'lab/wazuh5/credentials/x'])\nexcept OSError: pass"]); on = g[0] and len(g[1]) == 2; safe("server guard: it sees and stops a connection and a look at the password file", on, g)
files = [p for p in sorted(glob.glob(H + "tests/**/*.py", recursive=True) + glob.glob(H + "lab/*.py") + glob.glob(H + "lab/pipeline/**/*.py", recursive=True)) if os.path.abspath(p) != os.path.abspath(__file__) and MARK.search(open(p).read())]; assert len(files) >= 7, files
for p in files:
    n, t = os.path.relpath(p, H), open(p).read(); lives = '"--live"' in t or re.search(r"import .*\blive\b", t)
    if n in READS: safe(f"{n}: only reads, and only with {READS[n]}", READS[n] in t and not WRITES.search(t), WRITES.search(t))
    else: safe(f"{n}: reaches a running server, so it has --live", bool(lives))
    if on: g = guarded([p]); safe(f"{n}: without an option it reaches no server", g[0] and not g[1], g)
safe("tests/windows_cases.ps1 starts only with -Live", "if (-not $Live) {" in open(H + "tests/windows_cases.ps1").read())
docs = {os.path.relpath(p, H): [l.strip()[:90] for l in open(p) if re.search(r"python3 tests/test_(?:pipeline|wazuh5_threshold)\.py(?! --(?:live|clean))|windows_cases\.ps1$(?<!-Live)", l)] for p in glob.glob(H + "docs/*.md") + [H + "README.md", H + "protect/playbook.md"]}; safe("the documents start these tests with --live", not any(docs.values()), {k: v for k, v in docs.items() if v})
# ---- Every log file that the kit gives to a Wazuh agent. Without this setting the agent never reads what was written while it was stopped
def entries(text): return re.findall(r"(?s)<localfile>\s*<.*?</localfile>", text)  # an entry, not the word in a sentence
def forgetful(text): return [x[:110] for x in entries(text) if not re.search(r"<only-future-events(?: max-size=\"\w+\")?>\s*no\s*</only-future-events>", x)]
safe("agent settings: the check finds an entry without only-future-events, and one with yes", len(forgetful("<localfile><location>/a</location></localfile> <localfile>\n  <only-future-events> no </only-future-events>\n  <location>/b</location>\n</localfile> <localfile><only-future-events>yes</only-future-events></localfile>")) == 2)
# The two tests that are left out hold wrong entries on purpose
sent = {os.path.relpath(p, H): open(p, encoding="utf-8", errors="replace").read() for d in ("docs", "protect", "rules", "tools", "tests", "lab/pipeline") for p in glob.glob(f"{H}{d}/**/*", recursive=True) if os.path.isfile(p) and not p.endswith(".pyc") and os.path.basename(p) not in ("test_build_checks.py", "test_check_gaps.py")}; sent["README.md"] = open(H + "README.md").read()
n = sum(len(entries(t)) for t in sent.values()); wrong = {f: x for f, t in sent.items() if (x := forgetful(t))}; safe(f"agent settings: all {n} <localfile> entries of the kit have <only-future-events>no", n >= 14 and not wrong, wrong or n)
# the decoy names: another user of the server, a computer without PyYAML
import shutil; OWN = "-".join(("quarter", "copy", "4b1c"))  # in pieces: a name that stands anywhere in the kit is refused
with tempfile.TemporaryDirectory(prefix="aisoc-decoys-", dir=os.environ.get("AISOC_TMP")) as d:
    k = d + "/kit"; shutil.copytree(H, k, ignore=shutil.ignore_patterns("lab", "dist", "__pycache__")); names = k + "/rules/decoy-names.txt"; go = lambda *a, **e: subprocess.run([sys.executable, "-B", *a], capture_output=True, text=True, env={**os.environ, **e}); tree = lambda: {f: open(f, "rb").read() for f in glob.glob(k + "/**/*", recursive=True) if os.path.isfile(f) and f != names}
    os.path.exists(names) and os.remove(names); before = tree(); os.mkdir(d + "/no-yaml"); open(d + "/no-yaml/sitecustomize.py", "w").write("import importlib.util as u\nf = u.find_spec\nu.find_spec = lambda n, *a: None if n == 'yaml' else f(n, *a)\n")
    r = go(k + "/tools/set_decoys.py", "--folder", OWN, PYTHONPATH=d + "/no-yaml"); safe("decoy names without PyYAML: stops before the first change, and says what to install", r.returncode and "python3-yaml" in r.stderr and tree() == before and not os.path.exists(names), r.stderr[-300:])
    if os.geteuid():
        open(names, "w").write(f"folder={OWN}\n"); os.chmod(names, 0); r = go("-c", f"import sys; sys.path.insert(0, {k + '/tools'!r}); import set_decoys, check_silence; print('loaded')"); safe("the silence alarm runs as another user, who may not read your decoy names", r.stdout.strip() == "loaded", r.stderr[-300:])
        r = go(k + "/tools/set_decoys.py", "--folder", OWN + "9"); safe("  ... this user cannot change the names by mistake", r.returncode and "cannot read" in r.stderr and tree() == before, r.stderr[-300:])
def spoken(text):  # an explanation behind a command without "#": whoever copies the line gets an error
    out, code = [], False
    for l in text.split("\n"):
        if l.lstrip().startswith("```"): code = not code
        elif code and " # " not in l and re.match(r"^(sudo |curl |python3 |grep |nslookup ).*?\S {2,}[A-Z][a-z]+ ", l): out.append(l[:110])
    return out
wrong = {os.path.basename(f): x for f in glob.glob(H + "docs/*.md") if (x := spoken(open(f, encoding="utf-8").read()))}; safe("guides: every explanation behind a command begins with #", not wrong and spoken("```\ncurl -s http://x/   Must print 200\n```"), wrong)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
