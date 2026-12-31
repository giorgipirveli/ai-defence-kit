#!/usr/bin/env python3
"""Real Falco: does it send what the rules for hidden programs, for the search for keys and for new SSH keys need? (docker, 600 MB, about one minute)

Two containers, removed at the end: Falco with protect/falco-ai-agents.yaml, and a small Debian where harmless copies of these steps run. Then the Sigma rules read the lines that Falco really wrote.
Nothing real is touched: the programs are copies of /bin/true and of a Python script that prints its number, and the keys are invented."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import json, re, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True; sys.path.insert(0, H + "/tools"); from sigma_eval import Rule; from splunk_lab import read
N = os.environ.get("AISOC_NAME", "aisoc") + "-host"; IMAGE = os.environ.get("AISOC_IMAGE", "python:3.12-slim"); bad = 0
def sh(*a, ok=True, t=90, **k):
    r = subprocess.run(a, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL, **k)
    if ok and r.returncode: sys.exit(f"FAILED {' '.join(a[:6])}: {r.stderr[-500:]}")
    return r.stdout
def clean(): sh("docker", "rm", "-f", N + "-falco", N + "-box", ok=False)
MEMORY = "import os; fd = os.memfd_create('x', 0); os.write(fd, open('/bin/true', 'rb').read()); os.execve(f'/proc/self/fd/{fd}', ['updater', '%s'], {})"
HIDDEN = "import os; fd = os.memfd_create('payload', 0); os.write(fd, open('/bin/true', 'rb').read()); os.path.lexists('/tmp/runc') or os.symlink(f'/proc/self/fd/{fd}', '/tmp/runc'); os.execve('/tmp/runc', ['runc', 's0'], {})"  # the name of a program can be chosen freely
# name of the step, the command, the rules that must fire. An empty list: nothing may fire
STEPS = [("program from memory", f'python3 -c "{MEMORY % "s1"}"', {"proc_hidden_program"}), ("program from memory that calls itself runc", f'python3 -c "{HIDDEN}"', {"proc_hidden_program"}), ("name of a kernel process", "bash -c 'exec -a \"[kworker/0:1]\" /bin/true s2'", {"proc_hidden_program"}), ("name of a kernel process, hidden behind a connection", "bash -c 'exec -a \"[kworker/0:2]\" /bin/true /dev/tcp/127.0.0.1/80 s4'", {"proc_hidden_program"}), ("name of a kernel process, hidden behind labels", "bash -c 'exec -a \"[kworker/0:3]\" /bin/true \"echo ===a===; echo ===b===\" s5'", {"proc_hidden_program"}), ("ordinary program", "/bin/true s3", set()), ("somebody looks for a kernel process", "grep [kworker /etc/passwd", set()),
 ("search for cloud keys", "grep -rn AKIA /srv", {"proc_secret_search"}), ("search for private keys", "find /home -name id_rsa", {"proc_secret_search"}), ("ordinary search", "grep -rn ERROR /srv", set()), ("false login failure in the log", "/tmp/logger -p auth.warning 'Failed password for root from 192.0.2.9 port 22 ssh2'", {"proc_log_forged"}), ("false line in the log of fail2ban", "bash -c 'echo x >> /var/log/fail2ban.log'", {"proc_log_forged"}), ("log of fail2ban only read", "tail -n 3 /var/log/fail2ban.log", set()), ("ordinary entry in the log", "/tmp/logger -t backup finished", set()),
 ("keys of a running program", "cat /proc/1/environ", {"proc_environment_read"}), ("question for the container", "grep -qa container=podman /proc/1/environ", set()), ("the shell connects by itself", "bash -c 'echo > /dev/tcp/192.0.2.9/53'", {"proc_shell_connection"}), ("health check of this server", "bash -c 'echo > /dev/tcp/127.0.0.1/53'", set()),
 ("programs with the rights of root", "find /usr/bin -perm -4000", {"proc_root_search"}), ("ordinary rights", "find /srv -perm -0644", set()), ("programs with the rights of root, another spelling", "find /usr/bin -perm -4755", {"proc_root_search"}), ("a check of open folders, as the agent of Wazuh does it", "find /srv -xdev -type d ( -perm -0002 -a ! -perm -1000 )".replace("(", "\\(").replace(")", "\\)").replace("!", "\\!"), set()), ("use of a key", "/tmp/ssh -i /home/bob/.ssh/id_rsa backup@192.0.2.1", set()),
 ("new key, added to the end", "bash -c 'echo ssh-ed25519 AAAA test >> /home/bob/.ssh/authorized_keys'", {"file_ssh_key_added"}), ("new key, file moved to its place", "mv /tmp/keys /home/bob/.ssh/authorized_keys", {"file_ssh_key_added"}), ("new key, sed -i", "sed -i s/test/new/ /home/bob/.ssh/authorized_keys", {"file_ssh_key_added"}),
 ("list of keys only read", "cat /home/bob/.ssh/authorized_keys", set()), ("list of known servers", "bash -c 'echo x >> /home/bob/.ssh/known_hosts'", set()), ("tunnel program", "/tmp/frpc -c /tmp/frpc.toml", {"proc_offensive_tool"}), ("tunnel program with a new name", "/tmp/updater -server=192.0.2.1:8024 -vkey=abc", {"proc_offensive_tool"})]
MARK = "/tmp/frpc -c step-%d-"  # Falco always reports this program, so it stands between the steps in its log
clean(); d = tempfile.mkdtemp(prefix="aisoc-host-", dir=os.environ.get("AISOC_TMP")); os.chmod(d, 0o755); out = d + "/out.json"
try:
    sh("docker", "run", "-d", "--name", N + "-falco", "--privileged", "--network", "none", "--memory", "600m", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{H}/protect/falco-ai-agents.yaml:/r.yaml:ro", "-v", f"{d}:/f",
       "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e", "falco", "-r", "/r.yaml", "-o", "engine.kind=modern_ebpf", "-o", "base_syscalls.repair=true", "-o", "json_output=true", "-o", "file_output.enabled=true", "-o", "file_output.filename=/f/out.json", "-o", "stdout_output.enabled=false")
    sh("docker", "run", "-d", "--name", N + "-box", "--network", "none", "--memory", "200m", IMAGE, "sleep", "300")
    do = lambda c: sh("docker", "exec", N + "-box", "bash", "-c", c, ok=False); lines = lambda: [json.loads(l) for l in open(out, errors="replace").read().split("\n")[:-1]] if os.path.exists(out) else []; cmd = lambda x: str((x.get("output_fields") or {}).get("proc.cmdline"))
    do("mkdir -p /home/bob/.ssh /srv/app; echo x > /srv/app/a; echo ssh-rsa AAAA test > /tmp/keys; for p in ssh frpc updater logger; do cp /bin/true /tmp/$p; done"); end = time.time() + 60
    while not any("step-999-" in cmd(x) for x in lines()):  # Falco needs some seconds
        if time.time() > end: sys.exit("FAILED: Falco did not start: " + subprocess.run(["docker", "logs", "--tail", "8", N + "-falco"], capture_output=True, text=True).stderr[-900:])
        do(MARK % 999); time.sleep(1)
    do("; ".join(f"{MARK % i}; {c}" for i, (_, c, _) in enumerate(STEPS)) + f"; {MARK % len(STEPS)}"); end = time.time() + 20
    while not any(f"step-{len(STEPS)}-" in cmd(x) for x in lines()) and time.time() < end: time.sleep(.5)
    rules = {n: Rule(f"{H}/rules/sigma/host/{n}.yml") for n in ("proc_hidden_program", "proc_secret_search", "file_ssh_key_added", "proc_offensive_tool", "proc_log_forged", "proc_environment_read", "proc_shell_connection", "proc_root_search")}; now, seen = None, {}
    for x in lines():
        if (m := re.match(r"(?:/tmp/)?frpc -c step-(\d+)-", cmd(x))): now = int(m[1]); continue
        if now is not None and now < len(STEPS): seen.setdefault(now, []).append(x)
    for i, (text, _, want) in enumerate(STEPS):
        new = seen.get(i, []); got = {n for x in new for _, e in read(json.dumps(x)) for n, r in rules.items() if r.match(e)}; good = got == want; bad += not good
        print("ok  " if good else "FAIL", f"{text}: {', '.join(sorted(got)) or 'no alert'}", "" if good else f"expected {sorted(want)}; Falco wrote {[(x['rule'], cmd(x)[:80], x['output_fields'].get('proc.exepath')) for x in new][:4]}")
    noise = [cmd(x) for x in lines() if "from memory" in x["rule"] and not cmd(x).endswith((" s0", " s1", " s2", " s4", " s5"))]; bad += bool(noise); print("ok  " if not noise else "FAIL", "the start of containers (runc) raised no alert for programs from memory", noise[:3])
finally: sh("docker", "exec", N + "-falco", "chmod", "a+rw", "/f/out.json", ok=False); clean(); os.path.exists(out) and os.remove(out); os.rmdir(d)
print("RESULT", "PASS" if not bad else f"FAIL {bad}"); sys.exit(bool(bad))
