#!/usr/bin/env python3
"""Shell rules without a server. Two silent errors must not come back: a sign that Falco does not let through, so that Wazuh never sees it,
and a pattern that works here but never matches in Wazuh."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import random, re, sys, yaml; sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from sigma_eval import Rule; from build_wazuh5 import lint
src = open(H + "/tests/test_wazuh5.py").read(); ns = {}; exec(src[src.index("CH = "):src.index("def raw(e)")], ns); bad = 0
N = ["proc_ai_shell_idiom", "proc_ai_shell_label", "proc_ai_shell_comment"]; R = {n: Rule(f"{H}/rules/sigma/host/{n}.yml") for n in N}
def check(ok, text):
    global bad; bad += not ok; print("ok  " if ok else "FAIL", text)
events = [(n, k, e) for n in N for k, e in zip(("fire", "near miss"), ns["C"][n])] + [x for x in ns["X"] if x[0] in N]; cases = [(n, k, e["CommandLine"]) for n, k, e in events]
for n, k, e in events:
    if R[n].match(e) != (k == "fire"): check(False, f"{n} {k}: {e['CommandLine'][:90]!r}")
check(not bad, f"{len(cases)} commands: every sign alone, and near misses")
F = yaml.safe_load(open(H + "/protect/falco-ai-agents.yaml")); M = {x["macro"]: x["condition"] for x in F if "macro" in x}
cond = next(x["condition"] for x in F if x.get("rule") == "AISOC AI-style shell command").split("busybox) and", 1)[1]
for _ in range(3): cond = re.sub(r"\baisoc_\w+\b", lambda m: "(" + M[m[0]] + ")", cond)
falco = compile(" ".join(re.sub(r'proc\.cmdline contains ("(?:\\.|[^"\\])*")', r"(\1 in c)", cond).split()), "falco", "eval")
parts = ["echo '--- a'; id", "echo \"=== b\"; id", "echo '### c'; id", "python3 -c 'x'", "python3 - <<'PY'\nx\nPY", "cat > f <<'EOF'\nx\nEOF", "cat << \"EOF\"\nx\nEOF", "sed -n '1,80p' f", "sed -n 1,9p f", "ls | head -5", "ls | tail -n 5", "id 2>&1", "id 2>/dev/null", "for i in 1 2; do id; done", "curl -w '%{http_code}' x", "df -h", "uptime"]
rnd = random.Random(2); T = [c for _, k, c in cases if k == "fire"] + ["bash -c " + "; ".join(rnd.sample(parts, rnd.randint(1, 4))) for _ in range(5000)]
miss = [c for c in T if any(r.match({"CommandLine": c}) for r in R.values()) and not eval(falco, {"c": c})]; check(not miss, f"Falco lets through all {len(T)} test commands (on real recordings it drops 117 of 70,139) {miss[:2] or ''}")
# The same for a script that comes over SSH through standard input: ssh server 'bash -s', ssh server 'python3 -'. Falco sees the shell that sshd starts, proc.args is its text without the first word
cond = " ".join(next(x["condition"] for x in F if x.get("rule") == "AISOC script through standard input over SSH").split("proc.name in (aisoc_shells) and", 1)[1].split())
for a, b in ((r'proc\.args contains ("[^"]*")', r"(\1 in a)"), (r'proc\.args (startswith|endswith) ("[^"]*")', r"a.\1(\2)"), (r"proc\.args in \(", "a in ("), (r"proc\.tty = 0", "True")): cond = re.sub(a, b, cond)
S = [e["CommandLine"] for n, k, e in [("proc_ssh_stdin_script", "fire", ns["C"]["proc_ssh_stdin_script"][0]), *ns["X"]] if n == "proc_ssh_stdin_script" and k == "fire"]; miss = [c for c in S if not eval(cond, {"a": c.split(" ", 1)[1]})]
check(len(S) > 20 and not miss, f"Falco lets through all {len(S)} forms of a script over SSH {miss[:3] or ''}")
quiet = [c for c in ("uptime", "python3 /opt/a.py", "rsync --server -e.LsfxC . /srv", "/bin/sh -c 'echo ~ && sleep 0'") if eval(cond, {"a": "-c " + c})]; check(not quiet, f"ordinary commands over SSH do not pass it {quiet or ''}")
def refused(p):
    try: lint(p, "test")
    except SystemExit: return True
    return False
check(all(map(refused, ("python3? +(-c|- *<<|<<)", "a#b", "a&b", 'a"b', "a/b", r"\d+", "a$", "^a"))) and not any(map(refused, ("[<][<]", "[^$]a", "sed +-n +.?[0-9]+,[0-9]+p"))), "the build refuses patterns that Wazuh accepts but never matches")
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
