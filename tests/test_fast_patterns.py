#!/usr/bin/env python3
"""Patterns must be fast with every text, also with one that an attacker made to keep the server busy.

  python3 tests/test_fast_patterns.py      no server needed, about ten seconds

1. tools/sigma_eval.py (fast) writes some patterns of the Sigma rules in another way. Both ways must find the same: compared with random texts made of the words of the patterns.
2. Every pattern of every rule reads long hostile texts. None may need more than 0.3 seconds."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import glob, multiprocessing as mp, random, re, sys, time
sys.dont_write_bytecode = True; sys.path.insert(0, H + "/tools"); from sigma_eval import OLD, Rule, fast
WORDS = ["ls", "find", "which", "command -v", "systemctl status", "pgrep", "rpm -qa", "dpkg -l", "for x in", "for", "in", "do", "; do", ";", "&&", "|", "\\|", "wazuh", "ossec", "falco", "auditd", "splunk", "1514", "1515", "wazuh-agent", "/var/ossec", "-falco", "xfalco", "2>/dev/null", "2> /dev/null", "a", "/etc", " ", "", "-", "_ls", "(ls", "\n"]
UNITS = ["c", "c ", "find ", "ls find ", "which ", "which wazuh", "for a in ", "wazuh ", "wazuh a", "wazuh", "wazuh-", "1514 ", "1514|", "cat a | head; ", "echo --- ", "echo ;", "' or 1=1 ", "%27", "%2527", "../", "..%2f", "; ", "&& ", "|| ", "| head -5 ", "sh -c ", "bash -s ", "sh -", "--a -a ", "python3 -c ", "'", "=== ", "union select ", "select(", "{{", "/", ";", ".", "a=b&", "# ", "\\", "docker exec ", "grep ", "-perm ", "-perm -", "+", "dev/tcp/", "echo +---"]
TEXTS = [(h + u * (8000 // len(u)))[:8000] + z for u in UNITS for h, z in (("", ""), ("", "!"), ("ls ", " 2>"), ("for a in ", ";"))]
def patterns():
    out = {}
    for p in glob.glob(H + "/rules/sigma/**/*.yml", recursive=True):
        for s in Rule(p).sel.values():
            for d in s if isinstance(s, list) else [s]:
                for k, v in (d.items() if isinstance(d, dict) else []):
                    if "|re" in k: [out.setdefault(x, os.path.basename(p)) for x in (v if isinstance(v, list) else [v])]
    return out
def compare(seed):
    r = random.Random(seed); pairs = [(re.compile(v, re.S), re.compile(fast(v, o), re.S)) for v in patterns() if fast(v) != v for o in ((True,) if OLD else (False, True))]; hits = 0; bad = []
    for _ in range(12000):
        t = "".join(r.choice(WORDS) + r.choice([" ", " ", " ", ""]) for _ in range(r.randint(2, 12)))
        for a, b in pairs:
            x = bool(a.search(t)); hits += x
            if x != bool(b.search(t)): bad.append((t, a.pattern[:60]))
    return len(pairs), hits, bad
def speed(x):
    v, name = x; r = re.compile(fast(v, OLD), re.S); worst = (0, "")
    for t in TEXTS:
        t0 = time.perf_counter(); r.search(t); worst = max(worst, (time.perf_counter() - t0, t[:20]))
        if worst[0] > 2: break
    return worst[0], name, worst[1], v[:80]
if __name__ == "__main__":
    P = patterns(); bad = 0
    with mp.get_context("fork").Pool(min(8, os.cpu_count() or 1)) as p: C, S = p.map(compare, range(16)), sorted(p.map(speed, P.items(), chunksize=2), reverse=True)
    wrong = [w for c in C for w in c[2]]; good = not wrong and C[0][0] >= 4 and sum(c[1] for c in C) > 1000; bad += not good
    print("ok  " if good else "FAIL", f"{C[0][0]} patterns (4, each for new and for old programs) written in another way find the same as before: {16 * 12000} random texts, {sum(c[1] for c in C)} hits, {len(wrong)} differences", wrong[:3] or "")
    slow = [s for s in S if s[0] > .3]; bad += bool(slow); print("ok  " if not slow else "FAIL", f"{len(P)} patterns, {len(TEXTS)} hostile texts of 8,000 signs: the slowest needs {S[0][0] * 1000:.0f} ms ({S[0][1]})", slow[:4] or "")
    print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
