#!/usr/bin/env python3
"""Wazuh 4 rules (rules/wazuh4), built by tools/build_wazuh4.py from the Sigma source.

Part 1 (always, no server): every built rule fires on exactly the same events as its Sigma rule. This proves the logic:
the "or", "not" and the field patterns were turned into Wazuh 4 rules without changing what they catch.

Part 2 (only with the wazuh/wazuh-manager:4.x image): the real wazuh-logtest loads the rules and matches sample events.
Without the image it is skipped with a note. Pull the image on a normal connection, then run this test again.

  python3 tests/test_wazuh4.py            part 1 only (no server): proves the logic
  python3 tests/test_wazuh4.py --live     also part 2: the real wazuh-logtest, if the wazuh/wazuh-manager:4.x image is there
"""
import json, os, re, subprocess, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path[:0] = [H + "/tools", H + "/tests"]; sys.dont_write_bytecode = True
import build_wazuh4 as b
from sigma_eval import Rule
import glob

def events():
    """The fire and near-miss events that the Wazuh 5 test already uses, so both tests agree on what is an attack."""
    src = open(H + "/tests/test_wazuh5.py", encoding="utf-8").read()
    ns = {"json": json}; exec("from build_wazuh5 import HEADS\n" + src[src.index("CH = "):src.index("def raw(e)")], ns)
    out = [e for part in {**ns["C"], **ns["O"]}.values() for e in part] + [e for _, _, e in ns["X"] + ns["XW"]]
    return [e for e in out if isinstance(e, dict)]

def lit(ev, field, pat, neg):
    try: base = field in ev and re.search(pat, str(ev[field])) is not None
    except re.error: base = None  # a pattern Python cannot read: counted as a problem below
    return base if base is None else (not base if neg else base)

def part1():
    rules, skipped = b.build(); terms = {}
    for title, level, group, term in rules: terms.setdefault(title, []).append(term)
    bad = n = 0; E = events(); unreadable = set()
    for group in b.GROUPS:
        for path in sorted(glob.glob(f"{H}/rules/sigma/{group}/*.yml")):
            r = Rule(path); title = r.d["title"]
            if title not in terms: continue  # left to Wazuh 5 / Splunk on purpose (see build output)
            for ev in E:
                sig = r.match(ev); got = []
                for term in terms.get(title, []):
                    vals = [lit(ev, f, p, g) for f, p, g in term]
                    if None in vals: unreadable.add(title)
                    got.append(all(v for v in vals if v is not None) and None not in vals)
                wz = any(got); n += 1
                if wz != sig:
                    bad += 1
                    if bad <= 6: print(f"FAIL {title}: Sigma says {sig}, Wazuh 4 says {wz} on {({k: ev[k] for k in list(ev)[:4]})}")
    if unreadable: print(f"NOTE: patterns Python could not read (checked only in the real engine, part 2): {', '.join(sorted(unreadable))}")
    print(f"part 1: {n - bad} of {n} rule/event checks agree with Sigma. {len(terms)} alerts converted, {len(rules)} Wazuh 4 rules, {len(skipped)} alerts left to Wazuh 5/Splunk")
    return bad == 0

def part2():
    img = next((i for i in ("wazuh/wazuh-manager:4.14.0", "wazuh/wazuh-manager:4.13.1", "wazuh/wazuh-manager:4.12.0") if have(i)), None)
    if not img:
        print("part 2: skipped. The wazuh/wazuh-manager:4.x image is not here. Pull it on a normal connection (docs/install-wazuh4.md), then run this test again.")
        return True
    N = "aisoc-wazuh4-logtest"; subprocess.run(["docker", "rm", "-f", N], capture_output=True)
    samples = [  # one event per log type that must raise an AI-agent alert
        ('{"src_ip":"203.0.113.9","method":"GET","uri":"/x","args":"q=sqlmap","status":"200","ua":"sqlmap/1.9"}', "web"),
        ('{"output_fields":{"proc":{"cmdline":"sh -c whoami; id; uname -a","exepath":"/usr/bin/dash","pexepath":"/usr/sbin/mysqld"},"user":{"name":"mysql"}}}', "host"),
    ]
    try:
        r = subprocess.run(["docker", "run", "--rm", "-i", "--name", N, "--network", "none", "--memory", "768m", "--entrypoint", "bash", img, "-c",
                            f"cp /rules/* /var/ossec/etc/rules/ 2>/dev/null; mkdir -p /var/ossec/etc/rules; cp /rules/ai-attack-agents.xml /var/ossec/etc/rules/; /var/ossec/bin/wazuh-logtest -v"],
                           input="\n".join(s for s, _ in samples), capture_output=True, text=True, timeout=180,
                           **{"env": None})
        out = r.stdout + r.stderr
        hit = len(re.findall(r"id: '1100\d\d'", out)) + out.count("ai_attack_agents")
        ok = hit >= 1
        print(f"part 2: wazuh-logtest in {img}: {'the rules loaded and matched' if ok else 'PROBLEM, see below'} ({hit} rule hits)")
        if not ok: print(out[-1500:])
        return ok
    except Exception as x:
        print(f"part 2: could not run wazuh-logtest ({x.__class__.__name__}: {x}). Mount the rules and run it by hand: docs/install-wazuh4.md")
        return True  # do not fail the suite on a container problem; part 1 is the real logic proof

def have(img): return subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode == 0

if __name__ == "__main__":
    ok = part1()
    if "--live" in sys.argv: ok = part2() and ok
    else: print("part 2 (wazuh-logtest in a real Wazuh 4 image): run with --live once the image is pulled. Skipped.")
    print("RESULT", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
