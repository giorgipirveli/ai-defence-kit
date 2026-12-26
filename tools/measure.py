#!/usr/bin/env python3
"""Hit rates of the Sigma rules on recorded agent activity and on ordinary activity. Prints counts only, never log content."""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys, json, re, gzip, glob, collections as C
from multiprocessing import Pool
sys.path.insert(0, HOME_DIR + "/tools"); from sigma_eval import Rule
B = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("AISOC_RECORDINGS", "recordings") + "/"; S = HOME_DIR + "/rules/sigma/"
rx = re.compile(r'^(?:\S+Z )?(\S+) \S+ \S+ \[[^\]]+\] "(\S+) ([^" ]*)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
def web(l):
    m = rx.match(l)
    if m: p, _, q = m[3].partition("?"); return {"cs-method": m[2], "cs-uri-stem": p, "cs-uri-query": q, "sc-status": m[4], "cs-user-agent": m[5]}
def webfile(f):
    rs = [Rule(p) for p in sorted(glob.glob(S + "web/*.yml"))]; c = C.Counter(); n = 0
    for l in (gzip.open if f.endswith(".gz") else open)(f, "rt", errors="replace"):
        e = web(l)
        if e: n += 1; c.update(r.path.split("/")[-1][:-4] for r in rs if r.match(e))
    return n, c
def cmds(t):
    rs = [Rule(p) for p in sorted(glob.glob(S + "host/proc*.yml"))]; d = [json.loads(l) for l in open(B + f"evidence/{t}.jsonl")]; c = C.Counter(); g = C.defaultdict(list)
    for x in d:
        hit = {r.path.split("/")[-1][:-4] for r in rs if r.match({"CommandLine": x["cmd"], "ParentImage": "/usr/sbin/nginx"})}; c.update(hit); g[x["agent"]].append("proc_ai_shell_idiom" in hit)
    w = [sum(v[i:i + 10]) for v in g.values() for i in range(max(1, len(v) - 9))]
    return t, len(d), c, sum(x >= 4 for x in w), len(w)
if __name__ == "__main__":
    with Pool(10) as p:
        host = p.map_async(cmds, ["artex", "pentagi", "shannon", "strix", "benign_agent", "human"]); at = p.apply_async(webfile, (B + "evidence/admin.log",)); od = p.map(webfile, glob.glob(B + "baseline/*.gz"), chunksize=6)
        n, c = at.get(); N = sum(x for x, _ in od); O = sum((y for _, y in od), C.Counter())
        print(f"WEB  agent requests {n}, ordinary requests {N}")
        for r in sorted(set(c) | set(O)): print(f"  {r:36} agent {c[r]:4} ({100*c[r]/n:5.1f}%)  ordinary {O[r]:5} ({100*O[r]/N:.3f}%)")
        print("HOST single command / windows of 10 commands with 4+ hits")
        for t, k, c, h, w in host.get(): print(f"  {t:13} n={k:5} idiom {100*c['proc_ai_shell_idiom']/k:5.1f}%  threshold {100*h/w:5.1f}%  other: { {a: b for a, b in c.items() if 'idiom' not in a} }")
