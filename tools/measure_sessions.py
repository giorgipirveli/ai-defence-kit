#!/usr/bin/env python3
"""Hit rates of the two web counting monitors, using the final Sigma rule and the same client families as rules/wazuh5/monitors.json. Prints counts only."""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys, re, gzip, glob, collections as C, datetime as dt
from multiprocessing import Pool
sys.path.insert(0, HOME_DIR + "/tools"); from sigma_eval import Rule
B = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("AISOC_RECORDINGS", "recordings") + "/"
rx = re.compile(r'^(?:\S+Z )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]*)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
FAM = [("curl", lambda u: u.startswith("curl/")), ("python", lambda u: u.startswith(("python-", "Python-", "aiohttp/"))), ("go", lambda u: u.startswith("Go-http-client/")), ("bare", lambda u: u == "Mozilla/5.0"), ("browser", lambda u: u.startswith("Mozilla/5.0 ("))]
def run(f):
    r = Rule(HOME_DIR + "/rules/sigma/web/web_script_client_state_changes.yml"); W = C.defaultdict(lambda: [0, 0, set()])
    for l in (gzip.open if f.endswith(".gz") else open)(f, "rt", errors="replace"):
        m = rx.match(l)
        if not m: continue
        t = dt.datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z").timestamp(); w = W[m[1], int(t // 900)]; p, _, q = m[4].partition("?"); w[0] += 1
        w[1] += r.match({"cs-method": m[3], "cs-uri-stem": p, "cs-uri-query": q, "sc-status": m[5], "cs-user-agent": m[6]}); w[2] |= {n for n, g in FAM if g(m[6])}
    a = [(v[0] >= 5 and len(v[2]) >= 2, v[1] >= 3, v[0] >= 5) for v in W.values()]
    return C.Counter(all=len(a), five=sum(x[2] for x in a), families=sum(x[0] for x in a), writes=sum(x[1] for x in a), either=sum(x[0] or x[1] for x in a), either_five=sum((x[0] or x[1]) and x[2] for x in a), writes_five=sum(x[1] and x[2] for x in a))
if __name__ == "__main__":
    with Pool(6) as p:
        od = p.map_async(run, glob.glob(B + "baseline/*.gz"), chunksize=6); print("agent   ", dict(run(B + "evidence/admin.log"))); fs = od.get()
        print("ordinary", dict(sum(fs, C.Counter())), "days", len(fs))
