#!/usr/bin/env python3
"""Real Falco: who started a shell in a container? Harmless commands in own containers (aisoc-cshell-*, no network). Needs docker, about one minute, 700 MB for Falco.
Checks the Falco rule for the list of production containers, its exceptions, and the two Sigma rules that look at the parent process."""
import json, os, re, subprocess, sys, tempfile, time
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tools"); sys.dont_write_bytecode = True; from sigma_eval import Rule
N, IMG, TITLE = "aisoc-cshell", "debian:trixie-slim", "AISOC shell started from outside in a listed container"; PROD, OTHER, FAL = N + "-prod", N + "-other", N + "-falco"; T = tempfile.mkdtemp(prefix="aisoc-cshell-", dir=os.environ.get("AISOC_TMP")); os.chmod(T, 0o755)
if sys.argv[1:]: sys.exit(__doc__ + "\nThis test has no options.")
def sh(*a, ok=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
    if ok and r.returncode: clean(); sys.exit(f"STOPPED {' '.join(a[:6])}: {r.stderr[-400:]}")
    return r.stdout.strip()
def clean(): subprocess.run(["docker", "rm", "-f", PROD, OTHER, FAL], capture_output=True)
clean(); small = "--network", "none", "--memory", "64m"
APP = "while true; do sh -c 'true application-job'; sleep 1; done"  # the application itself starts shells all the time
sh("docker", "run", "-d", "--name", PROD, *small, "--health-cmd", "true own-health-check", "--health-interval", "2s", IMG, "sh", "-c", APP); sh("docker", "run", "-d", "--name", OTHER, *small, IMG, "sh", "-c", APP)
ids = [sh("docker", "inspect", "-f", "{{.Id}}", x)[:12] for x in (PROD, OTHER)]; src = open(R + "protect/falco-ai-agents.yaml").read()
open(T + "/lab.yaml", "w").write(f'- list: aisoc_production_containers\n  items: [{PROD}]\n  override:\n    items: replace\n- macro: aisoc_own_container_commands\n  condition: (proc.cmdline = "sh -c true own-health-check")\n  override:\n    condition: replace\n'
    + "".join(f'- rule: {r}\n  condition: and container.id in ("{ids[0]}", "{ids[1]}")\n  override:\n    condition: append\n' for r in re.findall(r"(?m)^- rule: (.+)$", src)))
sh("docker", "run", "-d", "--name", FAL, "--privileged", "--network", "none", "--memory", "700m", "-v", "/sys/kernel/tracing:/sys/kernel/tracing:ro", "-v", "/var/run/docker.sock:/host/var/run/docker.sock:ro", "-v", "/proc:/host/proc:ro", "-v", "/etc:/host/etc:ro", "-v", f"{R}protect:/p:ro", "-v", f"{T}:/t:ro", "falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e",
   "falco", "-r", "/p/falco-ai-agents.yaml", "-r", "/t/lab.yaml", "-o", "engine.kind=modern_ebpf", "-o", "json_output=true", "-o", "base_syscalls.repair=true", "-o", "syscall_event_drops.threshold=0", "-o", "engine.modern_ebpf.cpus_for_each_buffer=8")
log = lambda: subprocess.run(["docker", "logs", FAL], capture_output=True, text=True, errors="replace"); end = time.time() + 60
while time.time() < end and "Opening 'syscall'" not in log().stderr + log().stdout: time.sleep(1)
# On a busy computer Falco needs some seconds before it sees the first event, so ask until it does
while time.time() < end + 30 and "c-start" not in log().stdout + log().stderr: subprocess.run(["docker", "exec", PROD, "sh", "-c", "true c-start"], capture_output=True); time.sleep(2)
if "c-start" not in log().stdout + log().stderr: last = (log().stderr + log().stdout)[-900:]; clean(); sys.exit("STOPPED: Falco saw no event at all in 90 seconds. This says nothing about the rules. Run the test again. Its last lines:\n" + last)
AI = "echo ===USERS===; id 2>&1 | head -3"
ex = lambda box, *a: sh("docker", "exec", *a[:-1], box, *a[-1], ok=False)
CASES = [  # name, listed-container alert?, AI-style-from-outside alert?, what we do
 ("one command", 1, 0, lambda: ex(PROD, ["sh", "-c", "true c-one"])), ("shell with a terminal", 1, 0, lambda: ex(PROD, "-t", ["bash", "-c", "true c-tty"])), ("as another user", 1, 0, lambda: ex(PROD, "-u", "nobody", ["sh", "-c", "true c-user"])),
 ("health check text with something added", 1, 0, lambda: ex(PROD, ["sh", "-c", "true own-health-check; true c-added"])), ("AI-style command", 1, 1, lambda: ex(PROD, ["bash", "-c", AI + "; true c-aiprod"])), ("AI-style command, container not on the list", 0, 1, lambda: ex(OTHER, ["bash", "-c", AI + "; true c-aiother"])),
 ("near miss: container not on the list", 0, 0, lambda: ex(OTHER, ["sh", "-c", "true c-other"])), ("near miss: a program, no shell", 0, 0, lambda: ex(PROD, ["ls", "/c-noshell"])),
 ("near miss: health check", 0, 0, lambda: None, "own-health-check"), ("near miss: shells of the application", 0, 0, lambda: None, "application-job"), ("near miss: restart of the container", 0, 0, lambda: sh("docker", "restart", "-t", "1", PROD), "while true")]
MARK = dict(zip([c[0] for c in CASES], ("c-one", "c-tty", "c-user", "c-added", "c-aiprod", "c-aiother", "c-other", "c-noshell"))); [(c[3](), time.sleep(0.3)) for c in CASES]; time.sleep(8)
runs = len(re.findall('"ExitCode":0', sh("docker", "inspect", "-f", "{{json .State.Health.Log}}", PROD))); out = log(); state = sh("docker", "inspect", "-f", "{{.State.Status}}", FAL, ok=False); clean()
E = [json.loads(l) for l in (out.stdout + out.stderr).splitlines() if l.startswith("{")]; E = [e for e in E if "proc.cmdline" in e.get("output_fields", {})]; con = Rule(R + "rules/sigma/host/proc_ai_shell_into_container.yml"); bad = 0
if state != "running": sys.exit("STOPPED: Falco does not run any more, for example because memory was low. Its last lines:\n" + "\n".join((out.stdout + out.stderr).splitlines()[-5:])[-900:])
for c in CASES:
    m = c[4] if len(c) > 4 else MARK[c[0]]; hit = [e for e in E if e["output_fields"]["proc.cmdline"].endswith(m) or len(c) > 4 and m in e["output_fields"]["proc.cmdline"] and "c-added" not in e["output_fields"]["proc.cmdline"]]
    listed = sum(e["rule"] == TITLE for e in hit); ai = sum(con.match({"CommandLine": e["output_fields"]["proc.cmdline"], "ParentImage": e["output_fields"]["proc.pexepath"], "ContainerName": e["output_fields"].get("container.name") or ""}) for e in hit)
    ok = (listed, ai) == c[1:3]; bad += not ok; print("  ok  " if ok else "  FAIL", c[0], "" if ok else (listed, ai, [(e["rule"], e["output_fields"]) for e in hit][:2]))
tty = [e["output_fields"].get("proc.tty") for e in E if "c-tty" in e["output_fields"]["proc.cmdline"]]; none = [e["output_fields"].get("proc.tty") for e in E if "c-one" in e["output_fields"]["proc.cmdline"]]; ok = bool(tty and tty[0]) and none == [0]; bad += not ok; print("  ok  " if ok else "  FAIL", "tty is not 0 only with a terminal", (tty, none))
ok = runs > 2; bad += not ok; print("  ok  " if ok else "  FAIL", f"the health check really ran ({runs} times in the record of docker)"); print("RESULT", "PASS" if not bad else f"{bad} FAILED"); sys.exit(bool(bad))
