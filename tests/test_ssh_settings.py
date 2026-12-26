#!/usr/bin/env python3
"""protect/ssh-ai-agents/ssh_settings.py: the switch-on of the SSH settings must never open a door that is closed today.
One own container with a real sshd and systemd, no network. Each case is a server with other settings of its own. "By hand" is the counter-check:
our file is copied without the script, and a real login shows what the script protects from."""
import argparse, os, re, shlex, subprocess, sys, time
sys.dont_write_bytecode = True; import systems
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; S = R + "protect/ssh-ai-agents/"; P = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); P.add_argument("--keep", action="store_true", help="leave the container for a closer look"); P.add_argument("--system", default="debian", choices=systems.SYSTEMS, help="tests/systems.py"); A = P.parse_args()
BOX, IMG = os.environ.get("AISOC_NAME", "aisoc-ssh") + "-settings" + ("-" + A.system) * (A.system != "debian"), systems.image(A.system); UNIT = systems.SSHD[A.system]; fails = []; need = lambda name, ok, why="": (print(f"  {'ok  ' if ok else 'FAIL'} {name}", "" if ok else why, flush=True), ok or fails.append(name))
def sh(*a, **k): r = subprocess.run(a, capture_output=True, text=True, errors="replace", timeout=300, **({} if "input" in k else {"stdin": subprocess.DEVNULL}), **k); return (r.stdout + r.stderr).strip()
def srv(cmd, **k):
    cmd = re.sub(r"(systemctl (?:[^;\s]+ )*?)ssh(?=[;\s]|$)", r"\1" + UNIT, cmd)  # Red Hat: sshd
    o = sh("docker", "exec", "-i", BOX, "bash", "-c", cmd, **k)
    if "is not running" in o or "No such container" in o: sys.exit("STOPPED: something stopped the test container from outside. Run the test again.")
    return o
def put(path, text): srv(f"cat > {path}", input=text)
if int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) < 2500 * 1024: sys.exit("Less than 2500 MB of memory free")
sh("docker", "rm", "-f", BOX); t0 = time.time()
sh("docker", "run", "-d", "--name", BOX, "--network", "none", "--memory", "384m", "--memory-swap", "384m", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--cap-add", "SYS_ADMIN", "--security-opt", "writable-cgroups=true", "--security-opt", "apparmor=unconfined", "-v", f"{S}:/kit:ro", IMG)
for _ in range(60):
    if srv("systemctl is-system-running") in ("running", "degraded"): break
    time.sleep(0.5)
srv("systemctl disable --now nginx fail2ban rsyslog; mkdir -p /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; for u in alice bob dave frank; do useradd -m -s /bin/bash $u; mkdir -p /home/$u/.ssh; cp /root/.ssh/id_ed25519.pub /home/$u/.ssh/authorized_keys; chown -R $u: /home/$u/.ssh; chmod 700 /home/$u/.ssh; done; "
    "groupadd ops; usermod -aG ops bob; cp -a /etc/ssh /root/ssh.orig; cp -a /etc/pam.d/sshd /root/pam.orig; mkdir /w; cp /kit/*.py /w/; systemctl enable --now ssh")
MAIN, D = "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"; LIVE = D + "00-ai-agents.conf"; KIT = open(S + "sshd-ai-agents.conf").read(); PLAN = "AllowUsers alice@127.0.0.2 bob@127.0.0.2 dave@127.0.0.3"
mine = lambda plan=PLAN, *change: (t := re.sub(r"(?m)^AllowUsers .*", plan, KIT), [t := re.sub(rf"(?m)^{c.split()[0]} .*", c, t) for c in change])[1][-1] if change else re.sub(r"(?m)^AllowUsers .*", plan, KIT)
def server(own="", ours=None, main=None, pam=""):
    """A server with its own settings: own goes into 50-own.conf, main replaces sshd_config."""
    srv(f"systemctl stop ssh-undo.timer; rm -rf /etc/ssh; cp -a /root/ssh.orig /etc/ssh; cp -a /root/pam.orig /etc/pam.d/sshd"); own and put(D + "50-own.conf", own + "\n"); main and srv(main)
    pam and srv(f"sed -i '1i {pam}' /etc/pam.d/sshd"); put("/w/sshd-ai-agents.conf", ours or mine()); srv("systemctl reset-failed ssh; systemctl reload-or-restart ssh"); time.sleep(0.3)
def ssh(user, addr="127.0.0.2"): o = srv(f"ssh -b {addr} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 {user}@127.0.0.1 echo in"); return o == "in"
tool = lambda *a: srv("cd /w && python3 ssh_settings.py " + " ".join(a)); files = lambda: srv("cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* | md5sum; ls /etc/ssh/sshd_config.d")
def by_hand(): srv(f"groupadd -rf aisoc-locked; cp /w/sshd-ai-agents.conf {LIVE}; systemctl reload ssh"); time.sleep(0.3)
def stops(name, want, danger=None, **k):
    """The script must stop with this text and change nothing. danger: (user, address) who gets in only after copying our file by hand."""
    server(**k); before = files(), danger and ssh(*danger); o = tool("on", "0.1"); same = files() == before[0] and srv("systemctl is-active ssh-undo.timer") != "active"; more = ""
    if danger: by_hand(); after = ssh(*danger); more = f". By hand: {danger[0]} from {danger[1]} was {'in' if before[1] else 'refused'}, then {'IN' if after else 'refused'}"
    need(f"{name}: stops{more}", re.search(want, o) and "Nothing was changed" in o and same and (not danger or after), o); return before[1] if danger else None

print("1. A server without special settings")
stops("example addresses left in the file", "example addresses", ours=KIT)
stops("no account of the plan exists", "Nobody could log in", ours=mine("AllowUsers nobody1@127.0.0.2"))
stops("a typing mistake in our file", "sshd refuses the new settings", ours=mine() + "\nPermitRotLogin no\n")
stops("a planned account that no line lets in: root", "root is in your plan, but PermitRootLogin", ours=mine(PLAN + " root@127.0.0.2"))
server(); w0 = ssh("dave"), ssh("frank"); c = tool("check"); o = tool("on", "0.1"); inside = ssh("alice"), ssh("dave", "127.0.0.3"); out = ssh("dave"), ssh("frank"); need("switch-on: planned logins work, others are refused. The script names the account that is not in the plan", w0 == (True, True) and inside == (True, True) and out == (False, False) and "No problem found" in c and "cannot any more: frank" in c, (c, o, inside, out))
time.sleep(7); need("nobody runs 'keep': the settings from before come back by themselves (6 s here, 5 minutes for you)", ssh("dave") and ssh("frank") and "00-ai-agents.off" in files(), files())
o = tool("on", "0.1"); k1 = tool("keep"); a = ssh("alice"); time.sleep(1); k2 = tool("keep"); time.sleep(7); need("'keep' works only after a real login", "NOT kept" in k1 and a and "Kept" in k2 and not ssh("dave") and ssh("alice"), (o, k1, k2))
put("/w/sshd-ai-agents.conf", mine(PLAN + " frank@127.0.0.2")); o = tool("on", "0.1"); f = ssh("frank"); time.sleep(7); need("a second version of our file: after the test time the first version is active again, not an open server", f and not ssh("frank") and ssh("alice") and not ssh("dave"), o)
o = tool("off"); need("off", ssh("dave") and ssh("frank"), o)
server(ours=mine("AllowUsers alice dave@127.0.0.3")); o = tool("check"); need("hint: a planned account without an address may come from the whole world", "'alice' in your AllowUsers line has no address" in o and "No problem" in o, o)
server(); srv("mv /home/dave/.ssh/authorized_keys /home/dave/k"); o = tool("check"); srv("mv /home/dave/k /home/dave/.ssh/authorized_keys"); need("hint: a planned account without a key", "dave has no key" in o, o)

print("2. AllowUsers, AllowGroups, DenyUsers that are already there")
stops("AllowUsers dave frank in sshd_config", r"'dave' in /etc/ssh/sshd_config:\d+ stays allowed, from the whole world[\s\S]*'frank' in /etc/ssh/sshd_config:\d+", ("dave", "127.0.0.9"), main=f"echo 'AllowUsers dave frank' >> {MAIN}")
stops("a wider network than planned", r"'alice@127.0.0.0/24' in /etc/ssh/sshd_config.d/50-own.conf:1", ("alice", "127.0.0.9"), own="AllowUsers alice@127.0.0.0/24")
stops("a Match block for one address", r"'frank' in /etc/ssh/sshd_config.d/50-own.conf:2", ("frank", "127.0.0.9"), own="Match Address 127.0.0.8/31\n AllowUsers frank")
stops("a Match block for a group", r"'\*' in /etc/ssh/sshd_config.d/50-own.conf:2", ("bob", "127.0.0.9"), own="Match Group ops\n AllowUsers *")
stops("DenyUsers for a planned account", r"alice is in your plan, but DenyUsers refuses this account \(/etc/ssh/sshd_config.d/50-own.conf:1\)", own="DenyUsers alice")
stops("AllowGroups without a planned account", r"alice is in your plan, but AllowGroups refuses this account", own="AllowGroups ops")
server(own="AllowUsers alice@127.0.0.2"); o = tool("check"); need("an old line that is a part of the plan does not stop the switch-on", "No problem found" in o, o)
server(own="AllowGroups ops alice dave"); o = tool("check"); need("AllowGroups with all planned accounts does not stop it either", "No problem found" in o, o)

print("3. A second factor that is already there")
TWO = "AuthenticationMethods publickey,keyboard-interactive\nKbdInteractiveAuthentication yes"
b = stops("key AND one-time code", r"stricter today.*AuthenticationMethods publickey,keyboard-interactive in /etc/ssh/sshd_config.d/50-own.conf:1.*'publickey' alone would be enough", ("alice", "127.0.0.2"), own=TWO); need("  before, the key alone was refused", b is False)
stops("the server asks questions (KbdInteractiveAuthentication yes)", "one-time codes", own="KbdInteractiveAuthentication yes")
stops("a one-time code module in PAM", "/etc/pam.d/sshd uses pam_oath", pam="auth required pam_oath.so usersfile=/etc/users.oath")
stops("two different keys are needed", "stricter today", ("alice", "127.0.0.2"), own="AuthenticationMethods publickey,publickey")
stops("logins with a key are switched off today", "PubkeyAuthentication no", ("alice", "127.0.0.2"), own="PubkeyAuthentication no")
server(own=TWO, ours=mine(PLAN, *TWO.split("\n"))); o = tool("on", "0.1"); need("with your own methods in our file it switches on, and the key alone is still refused", "are active" in o and not ssh("alice") and "publickey,keyboard-interactive" in srv("sshd -T | grep -i authenticationmethods"), o)
server(own=f"Match User bob\n AuthenticationMethods publickey,keyboard-interactive\n KbdInteractiveAuthentication yes"); b = ssh("bob"); o = tool("on", "0.1"); need("a second factor for one account in a Match block stays", not b and "are active" in o and not ssh("bob") and ssh("alice"), o)

print("4. Other settings that are stricter, or that win over ours")
stops("MaxAuthTries 2", r"MaxAuthTries is stricter today \(2\)", own="MaxAuthTries 2")
stops("UsePAM no", "UsePAM no", own="UsePAM no")
stops("no Include line", "does not read our file", main=f"sed -i '/^Include/d' {MAIN}")
stops("Include line at the end", "'passwordauthentication yes' wins over our 'no'", main=f"sed -i '/^Include/d; 1i PasswordAuthentication yes' {MAIN}; echo 'Include {D}*.conf' >> {MAIN}")
stops("a Match line that the script cannot test", r"50-own.conf:1: this script cannot test 'Match rdomain'", own="Match RDomain red\n AllowUsers frank")
server(own="Match User dave\n AllowTcpForwarding yes"); o = tool("check"); need("hint: a Match block keeps a tunnel open", re.search("allowtcpforwarding yes' wins over our 'no' for dave", o) and "No problem found" in o, o)
print(f"seconds: {time.time() - t0:.0f}\nRESULT", "FAIL" if fails else "PASS"); A.keep or sh("docker", "rm", "-f", BOX); sys.exit(bool(fails))
