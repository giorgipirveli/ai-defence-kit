#!/usr/bin/env python3
"""Every alert title of the rules, monitors and Suricata signatures must have instructions in protect/playbook.md."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import glob, json, re, sys, yaml; sys.path.insert(0, H + "/tools"); from build_wazuh5 import monitors, optional
pb = open(H + "/protect/playbook.md").read()
names = [yaml.safe_load(open(p))["title"].removesuffix(" on macOS") for p in glob.glob(H + "/rules/sigma/*/*.yml")] + [m["name"] for m in monitors() + optional()] + re.findall(r"sid:(\d+)", "".join(open(p).read() for p in glob.glob(H + "/rules/suricata/*.rules")))
miss = [n for n in names if n not in pb]; print(f"{len(names) - len(miss)}/{len(names)} alerts have instructions", miss or "")
# The numbers in README.md and in the guide must be the ones of the files
b = json.load(open(H + "/rules/wazuh5/bundle.json")); n = lambda f, p: len(re.findall(p, open(H + "/" + f).read(), re.M)); win = len(glob.glob(H + "/rules/sigma/windows/*.yml"))
srch = n("rules/splunk/TA-ai-attack-agents/default/savedsearches.conf", r"^\[(?!default)"); yara = sum(n(os.path.relpath(p, H), "^rule ") for p in glob.glob(H + "/rules/yara/*.yar"))
facts = {"README.md": [f"{len(b['rules'])} rules ({len(b['rules']) - win} for servers and network, {win} for Windows), {len(b['decoders'])} decoders, {len(monitors())} counting monitors", f"{srch} searches as a Splunk app", f"{len(glob.glob(H + '/rules/sigma/*/*.yml'))} Sigma rules, the source", f"{sum(n(os.path.relpath(p, H), '^alert ') for p in glob.glob(H + '/rules/suricata/*.rules'))} network signatures", f"{yara} file rules"],
         "docs/install-wazuh5.md": [f"monitors: {len(monitors())} of {len(monitors())}"], "docs/install-splunk.md": [f"now has {srch} searches"]}
high = sum(r["level"] in ("high", "critical") for r in b["rules"]); sig = len(glob.glob(H + "/rules/sigma/*/*.yml")); num = len(b["rules"])
facts.update({"docs/results.md": [f"{num} of {num} rules", f"{srch} of {srch} found exactly the right events", f"\n{sig} rules, the source of the Wazuh rules", f"All {high} rules of the level high raise it, the {num - high} others do not"], "docs/how-the-rules-were-made.md": [f"{num} of {num} rules", f"{srch} of {srch} searches"], "NOTICE": [f"our {sig} rules with"]}); facts["README.md"] += [f"{num} of {num} Wazuh rules", f"{srch} of {srch} searches", f"all {srch} searches"]
old = [f"{f} must say: {x}" for f, l in facts.items() for x in l if x not in open(H + "/" + f).read()]; print("\n".join(old) or "the numbers in README.md and the guides are right"); sys.exit(bool(miss or old))
