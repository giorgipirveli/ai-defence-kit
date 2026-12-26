#!/usr/bin/env python3
"""Check the alerts of tests/windows_cases.ps1, which must have run on a Windows computer with Sysmon and the Wazuh agent.
usage: python3 tests/test_windows.py --run ID [--agent NAME]     Waits up to three minutes, because the detector runs once a minute.
For your own server set WAZUH_URL, WAZUH_USER and WAZUH_CA as for tools/install_wazuh5.py. The agent name is the one that Wazuh shows; it can be the name of the computer."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import argparse, json, sys, time, yaml; sys.path.insert(0, H + "/tools"); from wazuh5 import Wazuh
p = argparse.ArgumentParser(); p.add_argument("--run", required=True); p.add_argument("--agent"); p.add_argument("--node", action="store_true", help="the script ran with -Node"); p.add_argument("--wait", type=int, default=180); a = p.parse_args(); R = a.run
title = lambda n: yaml.safe_load(open(f"{H}/rules/sigma/{n}.yml"))["title"]
LOADER, CLI, CONF, FRAME, TASK, SURVEY, DNS, OAST = map(title, ("windows/win_ai_worm_loader", "windows/win_ai_cli_from_script", "windows/win_ai_config_changed", "windows/win_attack_framework", "windows/win_cyberstrike_task", "windows/win_lamehug_collection", "network/dns_ai_agent_services", "network/dns_oast_callback"))
WANT = {f"A1-{R}": LOADER, f"A2-{R}": LOADER, f"A3-{R}": LOADER, f"A4-{R}": CLI, f"A5-{R}": CLI, f"A6-{R}": CLI, f"aisoc-{R}\\shop\\.claude\\settings.json": CONF, f"aisoc-{R}\\shop\\CLAUDE.md": CONF, f"A9-{R}": FRAME, f"A10-{R}": FRAME, f"A11-{R}": TASK, f"A12-{R}": SURVEY, "strix.gateway.scarf.sh": DNS, f"a13-{R}.oast.fun": OAST}
QUIET = [f"N{i}-{R}" for i in (1, 2, 3, 4, 7, 8, 9, 10)] + [f"aisoc-{R}\\shop\\.claude\\settings.local.json", f"aisoc-{R}\\docs\\MY-CLAUDE.md", f"n11-{R}-toast.fun"]
if a.node: WANT |= {f"R1-{R}": LOADER, f"R2-{R}": CLI}; QUIET += [f"S1-{R}", f"S2-{R}"]
if os.environ.get("WAZUH_URL"): import install_wazuh5; w = install_wazuh5.connect()  # your own server: same settings as for the installer, the certificate is checked
else: w = Wazuh()  # your own test server
ours = {r["metadata"]["title"] for r in json.load(open(H + "/rules/wazuh5/bundle.json"))["rules"]}; t0 = time.time()
flt = [{"range": {"@timestamp": {"gte": "now-30m"}}}] + ([{"term": {"wazuh.agent.name": a.agent}}] if a.agent else [])
def get(index): return [h["_source"] for h in w.call("POST", f"/{index}/_search", {"size": 5000, "query": {"bool": {"filter": flt}}})[1].get("hits", {}).get("hits", [])]
text = lambda s: "\n".join(str(x) for x in ((s.get("process") or {}).get("command_line"), (s.get("file") or {}).get("path"), ((s.get("dns") or {}).get("question") or {}).get("name")) if x)
while True:
    F = [(s["wazuh"]["rule"]["title"], text(s)) for s in get("wazuh-findings-v5-*")]; F = [f for f in F if f[0] in ours]; ok = {k for k, t in WANT.items() if any(t == ti and k.lower() in x.lower() for ti, x in F)}
    if ok == set(WANT) or time.time() - t0 > a.wait: break
    time.sleep(6)
E = [text(s) for s in get("wazuh-events-v5-system-activity")]; seen = lambda k: any(k.lower() in x.lower() for x in E)
for k, t in WANT.items(): print("  ok   " if k in ok else "  MISS ", t, "|", k, "" if k in ok else "| the event " + ("arrived, but the rule did not match" if seen(k) else "did not arrive"))
noise = sorted({(t, x) for t, x in F if any(q.lower() in x.lower() for q in QUIET)}); other = sorted({(t, x[:160]) for t, x in F if not any(k.lower() in x.lower() for k in [*WANT, *QUIET])})
print("near misses that reached Wazuh:", sum(map(seen, QUIET)), "of", len(QUIET), "| alerts on them:", noise or "none"); print("events of the last 30 minutes:", len(E), "| our alerts on anything else:", other or "none")
print("RESULT", "PASS" if ok == set(WANT) and not noise else "FAIL", f"{len(ok)}/{len(WANT)} after {time.time() - t0:.0f} s"); sys.exit(ok != set(WANT) or bool(noise))
