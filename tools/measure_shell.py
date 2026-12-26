#!/usr/bin/env python3
"""Measure the shell rules on recordings. Input: JSON lines with "cmd", "agent" (one id per run) and, if the log has one, "id" (the call id).
Some agents write their whole history again when a session goes on. A call id that was seen before is therefore skipped. Without "id" the script warns about repeated blocks.
Counts different commands, like the Wazuh monitors. Prints numbers only.
  --by-model   one row for each AI model, if the lines have "model". Do this with your own recordings: the style depends on the model"""
import collections as C, json, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); from sigma_eval import Rule
RULES = [("ai_shell_idiom", 4), ("ai_shell_label", 1), ("ai_shell_comment", 2), ("offensive_tool", 1)]; MAX = 200000
WRAP = "/bin/bash -c source /root/.claude/shell-snapshots/snapshot-bash-1-a.sh 2>/dev/null || true && eval 'CMD' < /dev/null && pwd -P >| /tmp/claude-1-cwd" if "--as-claude-code" in sys.argv else ""  # the form in a real process log
def run(j):
    f, only = j
    r = [Rule(f"{H}/rules/sigma/host/proc_{n}.yml") for n, _ in RULES]; g, n, seen, cp, blk, cut = C.defaultdict(list), 0, set(), 0, C.defaultdict(list), False
    for l in open(f, errors="replace"):
        try: x = json.loads(l)
        except ValueError: continue
        if only and str(x.get("model")) != only: continue
        if x.get("id"):
            k = (x.get("agent"), x["id"], x.get("cmd"))
            if k in seen: cp += 1; continue
            seen.add(k)
        c = x.get("cmd") or ""; blk[str(x.get("agent"))].append(hash(c)); t = c.strip()[-60:]; e = {"CommandLine": WRAP.replace("CMD", c) if WRAP else "bash -c " + c}; g[str(x.get("agent"))].append([t if q.match(e) else None for q in r]); n += 1
        if n >= MAX: cut = True; break
    runs = [v for v in g.values() if len(v) >= 10]; hit = [[[len({y[i] for y in v[j:j+10]} - {None}) >= k for i, (_, k) in enumerate(RULES)] for j in range(len(v) - 9)] for v in runs]
    W = [w for h in hit for w in h]; p = lambda v: f"{100*sum(v)/max(1,len(v)):5.1f}"
    q = [tuple(v[i:i+8]) for v in blk.values() for i in range(len(v) - 7) if len(set(v[i:i+8])) > 4]; rep = 100 * (len(q) - len(set(q))) / max(1, len(q))
    note = "; ".join(t for t in (cp and f"{cp} replayed copies skipped", rep > 3 and f"WARNING {rep:.0f}% of the 8-command blocks occur again: replayed log?", cut and f"CUT at {MAX} commands", len(W) < 100 and "too few windows for a percentage") if t)
    return (only or os.path.basename(f))[:32], n, len(runs), len(W), *[p([w[i] for w in W]) for i in range(4)], p([any(w) for w in W]), p([any(any(w) for w in h) for h in hit]), note
if __name__ == "__main__":
    print("source | commands | runs of 10+ | windows | % of windows of 10 that alert: style 4+, two labels in one command, comment 2+, attack tool 1+, any | % of runs with any alert | notes")
    F = [a for a in sys.argv[1:] if not a.startswith("--")]; models = lambda f: sorted({str(json.loads(l).get("model")) for l in open(f, errors="replace") if l.startswith("{") and l.rstrip().endswith("}")})
    with Pool(4) as p: [print(" | ".join(map(str, x))) for x in p.imap(run, [(f, m) for f in F for m in (models(f) if "--by-model" in sys.argv else [None])])]
