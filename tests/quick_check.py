#!/usr/bin/env python3
"""Checks the rules and programs of this kit on your own computer. Needs only Python 3.10 or newer with PyYAML: no server, no container, no root.

  python3 tests/quick_check.py          the quick tests, side by side. Changes nothing outside a folder for temporary files
  python3 tests/quick_check.py --all    also the slower ones that need no server

It starts the same tests that docs/results.md, section 8 lists. What only a real Wazuh, Splunk, Falco, Suricata or nginx can prove stands there too, with the command for each."""
import concurrent.futures, os, re, subprocess, sys, time
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUICK = [("Every rule for Wazuh: attacks that must raise it, harmless events that must not", "test_wazuh5.py"), ("Every search for Splunk gives the same answer as its Sigma rule", "test_splunk.py"), ("The log check finds attacks and leaves honest visitors alone", "test_check_logs.py"), ("The weekly check for new names", "test_watch_sources.py"), ("The Wazuh 4 rules match the same events as the Sigma source", "test_wazuh4.py"),
         ("Each finding of the level high raises one alarm", "test_high_alarm.py"), ("No name is lost from a list or written wrong", "test_lists.py"), ("Alarms that count web requests", "test_behaviour_score.py"), ("Alarms for an intruder over SSH", "test_login_monitors.py"),
         ("Shell rules: AI style and ordinary commands", "test_shell_style.py"), ("No text of an attacker keeps a pattern busy", "test_fast_patterns.py"), ("Changed website files are found, honest ones are not", "test_check_site_files.py"), ("A service that is taken over", "test_service_rules.py"), ("Hold a whole network, and let the neighbours free", "test_network_hold.py"),
         ("Who owns this record?", "test_owner_check.py"), ("List of allowed changes", "test_write_list.py"), ("Containers that open a way to the server", "test_check_containers.py"),
         ("The build stops before it writes something that cannot work", "test_build_checks.py"), ("Every alert has instructions, and the numbers in the guides are right", "test_playbook.py"),
         ("Rollout evidence matches the configuration and client journeys", "test_rollout.py"),
         ("Only observed AWS role sessions are linked to the incident", "test_cloud_sessions.py")]
MORE = [("Stopped protection is seen in every spelling", "test_protection_rules.py"), ("Open ports and factory passwords", "test_check_monitoring.py"), ("Gaps between log files and Wazuh", "test_check_gaps.py"),
        ("Pages that give password hashes or e-mail addresses to a visitor without a login", "test_open_answers.py"),
        ("Silence alarm", "test_check_silence.py"), ("Odd lines and a full disk do not stop the block keeper", "test_keeper_survives.py"), ("Alarms to e-mail, chat and on-call system", "test_send_alarms.py"), ("The package builder refuses private texts and broken links", "test_make_release.py")]
def run(t):
    t0 = time.time()
    try: r = subprocess.run([sys.executable, "-B", f"{H}/tests/{t[1]}"], capture_output=True, text=True, timeout=400, cwd=H); out = (r.stdout + r.stderr).strip().splitlines() or [""]; ok = r.returncode == 0
    except subprocess.TimeoutExpired: out, ok = ["no end after 400 seconds"], False
    n = next((m for l in reversed(out) for m in [re.search(r"\b(\d[\d,]*) ?(?:/|of) ?(\d[\d,]*)\b", l)] if m and m[1] == m[2]), None)
    return t, ok, f"{n[1]} of {n[2]}" if n else "", time.time() - t0, out
if __name__ == "__main__":
    if {"-h", "--help"} & set(sys.argv): sys.exit(print(__doc__))
    try: import yaml  # noqa: F401
    except ImportError: sys.exit("PyYAML is missing: apt install python3-yaml, or pip install pyyaml")
    todo = QUICK + (MORE if "--all" in sys.argv else []); bad = []
    with concurrent.futures.ThreadPoolExecutor(min(6, os.cpu_count() or 2)) as ex:
        for t, ok, n, s, out in ex.map(run, todo):
            print(f"{'ok  ' if ok else 'FAIL'} {t[0]:84} {n:>14}  {s:5.1f} s", flush=True); ok or bad.append((t[1], out[-6:]))
    for name, out in bad: print(f"\n{name}:", *("  " + l[:300] for l in out), sep="\n")
    print(f"\nRESULT {'FAIL' if bad else 'PASS'} {len(todo) - len(bad)} of {len(todo)} tests"); sys.exit(bool(bad))
