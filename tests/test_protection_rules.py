#!/usr/bin/env python3
"""Somebody switches the protection off, removes blocks or destroys logs: what the big tests do not ask. No server, no container, a few seconds.
1. The same event must get the same answer in Wazuh and in Splunk, also if a field about the parent program is missing or very short.
2. An ordinary stop of fail2ban, for example when the server restarts, must not look as if somebody lifted the blocks.
3. The files as shipped: exceptions of the web firewall are off, the marks of the two administrator rules are there, secrets are hidden in the web log, folders are closed.
--keeper FILE   test another version of ai-block-keeper.py"""
import argparse, configparser, glob, importlib.util, json, os, re, sys, tempfile, time, yaml
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tools"); sys.dont_write_bytecode = True; from sigma_eval import Rule
P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--keeper", default=R + "protect/block-keeper/ai-block-keeper.py"); A = P.parse_args(); bad = 0
def ok(name, good, note=""): global bad; bad += not good; print("ok  " if good else "FAIL", name, "" if good else note)
# Splunk has three answers: true, false and "nothing" (here None). A missing field gives nothing, a comparison with nothing gives nothing, NOT nothing is nothing, and "where" keeps only true.
# So one forgotten field inside a NOT makes an alert disappear without a message
F = {"like": lambda v, p: re.fullmatch("".join(".*" if c == "%" else "." if c == "_" else re.escape(c) for c in p), v, re.S) is not None, "match": lambda v, p: re.search(p, v) is not None, "lower": str.lower,
     "substr": lambda v, i, n=None: None if i < 0 and len(v) < -i else (lambda t: t if n is None else t[:n])(v[i - 1 if i > 0 else len(v) + i:])}  # as in the real Splunk: nothing at all if the text is shorter than the part asked for
TOK = re.compile(r'"(?:\\.|[^"\\])*"|>=|[A-Za-z_]\w*|-?\d+|[(),=>|]|\s+')
def ev(expr, e):
    t, i = [], 0
    while i < len(expr):
        m = TOK.match(expr, i)
        if not m: raise SyntaxError(f"unexpected {expr[i:i+20]!r}")
        i = m.end(); m[0].isspace() or t.append(m[0])
    t.append(""); at = [0]; look = lambda: t[at[0]]
    def eat(x=None):
        if x and look() != x: raise SyntaxError(f"{x!r} expected, not {look()!r}")
        at[0] += 1; return t[at[0] - 1]
    def chain(word, sub, stop):  # OR stops at the first true, AND at the first false; otherwise one "nothing" makes the answer nothing
        a = [sub()]
        while look() == word: eat(); a.append(sub())
        return a[0] if len(a) == 1 else stop if stop in a else None if None in a else not stop
    either = lambda: chain("OR", lambda: chain("AND", negated, False), True)
    def negated():
        if look() == "NOT": eat(); a = negated(); return None if a is None else not a
        a = value()
        if look() not in ("=", ">", ">="): return a
        op, b = eat(), value(); return None if a is None or b is None else a == b if op == "=" else a > b if op == ">" else a >= b
    def value():
        x = eat()
        if x == "(": a = either(); eat(")"); return a
        if x[0] == '"': return re.sub(r'\\(["\\])', r"\1", x[1:-1])
        if re.fullmatch(r"-?\d+", x): return int(x)
        if look() != "(": return e.get(x)
        eat(); a = [either()]
        while look() == ",": eat(); a.append(either())
        eat(")"); return next((y for y in a if y is not None), None) if x == "coalesce" else None if None in a else F[x](*a)
    a = either(); eat(""); return a is True
def keep(search, e):  # the filter with everything that the search does before it: | eval field=coalesce(field,"-")
    first = search.split("| where ", 1)[0]; return ev(filt(search), {**{f: v for f, v in re.findall(r'(\w+)=coalesce\(\1,"([^"]*)"\)', first)}, **{k: v for k, v in e.items() if v is not None}})
def filt(s):  # text between the first "| where" and the next pipe outside quotes
    s = s.split("| where ", 1)[1]; q = False; i = 0
    while i < len(s):
        if s[i] == "\\": i += 2; continue
        if s[i] == '"': q = not q
        if s[i] == "|" and not q: break
        i += 1
    return s[:i].strip()
src = open(R + "tests/test_wazuh5.py").read(); ns = {"json": json}; exec("from build_wazuh5 import HEADS\n" + src[src.index("CH = "):src.index("text = lambda")], ns); C, X = ns["C"], ns["X"]
CIM = {"Image": "process_path", "CommandLine": "process", "ParentImage": "parent_process_path", "ParentCommandLine": "parent_process", "User": "user", "TargetFilename": "file_path"}; row = lambda e: {CIM[k]: v for k, v in e.items() if k in CIM}
cp = configparser.RawConfigParser(strict=True, delimiters=("=",)); cp.optionxform = str; cp.read(R + "rules/splunk/TA-ai-attack-agents/default/savedsearches.conf")
for n in ("proc_protection_stopped", "proc_logging_reduced", "proc_firewall_opened"):
    p = R + f"rules/sigma/host/{n}.yml"; x = cp["AI agents - " + yaml.safe_load(open(p))["title"]]["search"]; rule = Rule(p); num = 0; wrong = []
    for e in [*C[n], *(e for r, _, e in X if r in ("proc_protection_stopped", "proc_logging_reduced", "proc_firewall_opened"))]:
        for leave in (set(), {"ParentImage"}, {"ParentCommandLine"}, {"ParentImage", "ParentCommandLine"}, {"Image"}, {"User"}, {"Image", "ParentImage", "ParentCommandLine"}, None):
            f = {**e, "ParentImage": "/sh"} if leave is None else {k: v for k, v in e.items() if k not in leave}; a, b = rule.match(f), keep(x, row(f)); num += 1
            if a != b: wrong.append((a, b, f))
    ok(f"{n}: {num} events, the same answer in Wazuh and Splunk, also with missing or very short fields", not wrong, f"{len(wrong)} differ, for example (Wazuh, Splunk, event): {str(wrong[:1])[:400]}")
    lost = [e for e in [C[n][0], *(e for r, k, e in X if r == n and k == "fire")] if not rule.match({k: v for k, v in e.items() if not k.startswith("Parent")}) and not (n == "proc_logging_reduced" and e["CommandLine"].startswith("systemctl"))]
    ok(f"{n}: no alert gets lost if the log says nothing about the parent program", not lost, str(lost[:2])[:400])
SERVICES = ("proc_database_shell", "proc_service_shell", "file_web_script")  # a service is taken over. Each field missing alone, all others missing, and very short ones
for n in SERVICES:
    p = R + f"rules/sigma/host/{n}.yml"; x = cp["AI agents - " + yaml.safe_load(open(p))["title"]]["search"]; rule = Rule(p); num = 0; wrong = []
    for e in [x for r in SERVICES for x in C[r]] + [e for r, _, e in X if r in SERVICES]:
        for f in [e, *({k: v for k, v in e.items() if k != d} for d in e), *({d: v} for d, v in e.items()), *({**e, d: "/x"} for d in e)]:
            a, b = rule.match(f), keep(x, row(f)); num += 1
            if a != b: wrong.append((a, b, f))
    ok(f"{n}: {num} events, the same answer in Wazuh and Splunk, also with missing or very short fields", not wrong, f"{len(wrong)} differ, for example (Wazuh, Splunk, event): {str(wrong[:1])[:400]}")
# ---- 2. the lines of a real stop: a test server was shut down and started again one minute later
spec = importlib.util.spec_from_file_location("keeper", A.keeper); K = importlib.util.module_from_spec(spec); spec.loader.exec_module(K)
LINE = lambda part, text: f"2026-01-14 10:30:22,921 fail2ban.{part:<15} [1]: {text}\n"; JAILS = ("sshd", "ai-agents", "ai-payload", "ai-waf", "ai-closed", "ai-errors")
DOWN, EXIT = LINE("server", "INFO    Shutdown in progress..."), LINE("server", "INFO    Exiting Fail2ban"); FLUSH = [LINE("actions", f"NOTICE  [{j}] Flush ticket(s) with nftables") for j in JAILS]; UNBAN = LINE("actions", "NOTICE  [ai-waf] Unban 203.0.113.7")
STOP = [DOWN, LINE("observer", "INFO    Observer stopped, 0 events remaining."), LINE("server", "INFO    Stopping all jails"), *FLUSH[:4], LINE("jail", "INFO    Jail 'sshd' stopped"), *FLUSH[4:], EXIT]; START = [LINE("server", "INFO    Starting Fail2ban v1.1.0"), LINE("jail", "INFO    Creating new jail 'sshd'")]
def words(*steps):  # each step: seconds to wait before, lines. Answer: what the block keeper writes. The clock and the kernel are stand-ins
    d = tempfile.mkdtemp(); now = [time.time()]; clock = type("clock", (), {**{k: staticmethod(getattr(time, k)) for k in ("strftime", "gmtime", "mktime", "strptime", "sleep")}, "time": staticmethod(lambda: now[0])}); K.time, old = clock, K.time
    k = K.Keeper.__new__(K.Keeper); k.a = argparse.Namespace(out=d + "/out", state=d, bantime=600, longest=3600, log="x"); k.never = []; k.file = d + "/held.json"; k.quiet = {}; k.wait = {}; k.last = {}; k.back = {}; k.stopping = 0; k.jail = {}; k.held = {"203.0.113.7": [now[0] + 590, 1, now[0] - 10]}
    try:
        for wait, lines in steps: now[0] += wait; [k.one(l) for l in lines]
    finally: K.time = old
    return [l.split()[2] for l in open(d + "/out")] if os.path.exists(d + "/out") else []
for name, steps, want in (("ordinary stop and start of the server: no word about lifted blocks", [(0, STOP), (60, START)], ["stopped"]), ("the same, read in small parts", [(0, STOP[:3]), (0.5, STOP[3:6]), (0.5, STOP[6:]), (60, START)], ["stopped"]),
    ("a stop with an action that ends each block singly", [(0, [DOWN, UNBAN, EXIT])], ["stopped"]), ("unban --all: lifted", [(0, FLUSH)], ["lifted-all"]), ("one address set free: lifted", [(0, [UNBAN])], ["lifted-early"]),
    ("stop and start, then unban --all one second later: lifted", [(0, STOP + START), (1, FLUSH)], ["stopped", "lifted-all"]), ("the stop never ends, unban --all after 31 seconds: lifted", [(0, [DOWN]), (31, FLUSH)], ["stopped", "lifted-all"])): got = words(*steps); ok(name, got == want, got)
# ---- 3. the files as shipped
rd = lambda f: open(R + f, encoding="utf-8").read(); EXC = {f: rd("protect/waf/" + f) for f in ("exclusions-before.conf", "exclusions-after.conf")}; act = [l for t in EXC.values() for l in t.split("\n") if re.match(r"Sec|\s+\"", l)]; ids = re.findall(r'"id:(\d+)|UpdateTargetById (\d+) ', "\n".join(l for t in EXC.values() for l in t.split("\n") if re.match(r"#?Sec|\s+\"", l)))
on = {int(x) for x in re.findall(r'"id:(\d+)', "\n".join(act))}; ok("web firewall: all ten exceptions are switched off, only our own rules 11 to 13 are on", on == set(range(10111, 10116)) and len(ids) == len(set(ids)) == 15, (on, ids))
ok("web firewall: exceptions 1 to 5 say when to switch them on", all(re.search(rf"(?m)^# {n}\).*SWITCH ON IF ", "\n".join(EXC.values())) for n in range(1, 6)))
spec = importlib.util.spec_from_file_location("report", R + "tools/waf_report.py"); W = importlib.util.module_from_spec(spec); spec.loader.exec_module(W); told = {(r, p): (re.search(r"exception ([\d, or]+) can", W.hint(r, p)) or [0, None])[1] for r, p in (("911100", "REQUEST_METHOD"), ("920420", "REQUEST_HEADERS:Content-Type"), ("932330", "REQUEST_FILENAME"), ("932330", "ARGS:q"), ("932260", "REQUEST_COOKIES:sb-x-auth-token"), ("942100", "ARGS:json.password"), ("942100", "ARGS:q"))}
ok("waf_report.py names the exception that can help, and none for an attack text in a search", list(told.values()) == ["1", "2, 8, 9 or 10", "3", None, "4", "5", None], told)
MARKS = {f: re.findall(r'(?m)^SecRule [^"\n]* "@rx (\(\?#admin-(?:key|login)\))?[^\n]*?"id:(1000[12]),', rd(f)) for f in ("docs/close-admin-access.md", "lab/target/shop-rules.conf") if os.path.exists(R + f)}  # the lab is not in the package
ok("the two administrator rules begin with their marks. Without them the high alert never comes", all(sorted(m, key=lambda x: x[1]) == [("(?#admin-key)", "10001"), ("(?#admin-login)", "10002")] for m in MARKS.values()), MARKS)
MAPS = [(re.compile(a.replace("(?<ai", "(?P<ai"), re.I), i) for i, a in enumerate(re.findall(r'(?m)^map \$(?:ai_)?args\w* \$ai_args\w* \{ "~\*(.*?)" "\$ai_a\d\*\*\*\$ai_b\d"; default', rd("protect/nginx-ai-agents.conf")), 1)]
def hide(q):  # as the four maps in nginx do it. tests/test_long_log.py asks the real nginx
    for r, i in MAPS:
        if m := r.search(q): q = m[f"ai_a{i}"] + "***" + m[f"ai_b{i}"]
    return q
Q = {q: hide(q.replace("***", "HIDDEN-1")) for q in (*(f"a=1&{n}=***&b=2" for n in "token access_token id_token reset_token resetToken code key password newPassword passwd pwd pass secret client_secret api_key apiKey X-Api-Key session session_id PHPSESSID sid jwt otp pin auth ticket signature X-Amz-Signature sig credential SAMLRequest SAMLResponse code_verifier assertion user%5Bpassword%5D user[password] personal_number".split()), "author=1&keyword=2&passenger=3&tokens=4&ticket_id=5&post_code=6&design=7&q=token")}
ok(f"web log: the values of {len(Q) - 1} names of secrets are hidden, similar names stay readable, all four lines have the same names", len(MAPS) == 4 and len({re.sub(r"ai_[ab]\d", "", r.pattern) for r, _ in MAPS}) == 1 and all(a == b for a, b in Q.items()), [x for x in Q.items() if x[0] != x[1]])
ok("folders with secrets are closed for other accounts: log of Falco, memory of the block keeper", "install -d -m 750 /var/log/falco" in rd("docs/ssh-inside.md") and "StateDirectory=ai-block-keeper\nStateDirectoryMode=0700\n" in rd("docs/block-keeper.md"))
NF = rd("protect/nftables-egress.nft"); step = re.search(r"sed -i '/(.*?)/d' /etc/nftables-egress\.nft", NF); gone = [l for l in NF.split("\n") if re.search(step[1], l)] if step else []
ok("outbound filter: the command in step 7 takes out exactly the line for old sessions", len(gone) == 1 and gone[0].endswith("== ack accept"), gone)
own = {f"{d}/{f}": rd(f"{d}/{f}") for d in ("tests", "lab/target") if os.path.isdir(R + d) for f in os.listdir(R + d) if f.endswith(".py") and f != os.path.basename(__file__)}
wide = [f for f, t in own.items() for l in t.split("\n") if re.search(r"os\.chmod\([^()]*, 0o(?:777|666)", l) and "older above is closed" not in l]; ok("tests: no folder or file that every user of the computer can change", not wide, wide)
ok("tests: Falco has a fixed version, everywhere the same", len({x for t in own.values() for x in re.findall(r"falcosecurity/falco[:@][^\"' ]+", t)}) == 1 and not any("falco:latest" in t for t in own.values()))
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
