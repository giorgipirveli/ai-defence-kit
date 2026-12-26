# An attacker is already inside by SSH

Somebody has the password or the key of an ordinary account, and an AI agent types the commands. The other parts of this kit only raise an alert then. This page adds these things:

| Part | For | Risk for you |
|---|---|---|
| **1. SSH settings**: keys only, fixed accounts and addresses, no tunnels | Every server | A mistake locks you out. The steps below undo themselves, and a script looks for conflicts first |
| **1b. The port of your application**: only the account of the web server may open it (`install-waf.md`, `protect/nftables-local.nft`) | Every web server | Your own jobs that call this port need an exception |
| **2. Session guard**: ends the sessions of an account that an AI agent drives, and locks its SSH login for an hour | **Only servers where no AI assistant is allowed** | It also cuts off your own people if they use an AI assistant there |

**Do part 1 first.** It does not depend on the AI model. Part 2 is the net below it, and it has holes (see "What it does not see").

Not for medical devices, industrial control or the servers they need: a named person decides there.

## 1. SSH settings

Needs `UsePAM yes` (normal), systemd and Python 3.8 or newer.

1. Keep one session open until the end, and have a console ready.
2. Change the lines marked CHANGE-ME in `protect/ssh-ai-agents/sshd-ai-agents.conf`. In the line `AllowUsers`, write every account that needs SSH, with its addresses. Do not forget backup, monitoring and Ansible.
3. Look for conflicts. This only reads:

```
cd protect/ssh-ai-agents
python3 ssh_settings.py check
```

**`STOP` means: our file would open a door that is closed today, or it would not work.** The line says which file and which line is the reason. Repair it, then start again. `HINT` lines are for you to read: for example accounts that cannot log in any more.

4. Switch on. **The settings from before come back by themselves after 5 minutes:**

```
python3 ssh_settings.py on
```

5. Open a **second** window and test every kind of login. If all is well, keep the settings. This works only after somebody has really logged in:

```
python3 ssh_settings.py keep
```

Undo later: `python3 ssh_settings.py off`. By hand: `mv /etc/ssh/sshd_config.d/00-ai-agents.conf /etc/ssh/sshd_config.d/00-ai-agents.off && systemctl reload ssh` (Red Hat: `sshd`). **If you put a file back by hand, always reload sshd.** Without the reload it does nothing.

**Do not copy the file by hand instead of steps 3 and 4.** Two things can then go wrong without any error:

- **`AllowUsers` lines add up.** If your server already has `AllowUsers admin1` somewhere, this account can still log in from the whole world, and accounts that are missing in our file stay allowed. A `Match` block can do the same.
- **Our file switches off a second factor.** It sorts first and says "a key is enough". On a server that asks for a key **and** a one-time code, a stolen key alone then works. The script stops there. Write your own `AuthenticationMethods` into our file, as shown in it. The script finds second factors in the settings of sshd and in `/etc/pam.d/sshd`. It **cannot see** one-time codes that only your directory server asks for (FreeIPA, RADIUS behind SSSD): check this yourself.

| What breaks | What to do |
|---|---|
| Logins with a password, and scripts with `sshpass` | Give every account a key first |
| Administrators with more than 2 keys in their key agent: "Too many authentication failures" | On their computer: `IdentitiesOnly yes` and `IdentityFile` for this server. Or raise `MaxAuthTries` to 6 |
| Tools that log in as root (backup, cluster) | Give them their own account, with `sudo` for the commands they need |
| Kerberos logins | See the line `AuthenticationMethods` in our file, and try one login first |
| This server as a jump host, database tunnels, VS Code Remote | They need forwarding. Do not use this file on a jump host, or allow it for one account in a `Match User` block |
| Programs that open many sessions in one connection | Raise `MaxSessions` |
| Administrators with changing addresses | Let them come through a VPN and allow its addresses |

**A stolen key file still works from an allowed address.** Better: security keys that a person must touch, and keys that only root can add. Both are in the file, switched off. We tested the second one on Rocky Linux 9: a key in the folder of root worked, a key that lay only in the home folder was refused. Keep a console open and try one login before you rely on one of them. On a system with SELinux run `restorecon -R /etc/ssh/keys` after you add a key.

## 2. Session guard

It reads the Falco log and counts like the two shell monitors of this kit, for each account in 10 minutes: 4 different agent-style commands, or 2 that start with a comment. Then it puts the account into the group `aisoc-locked`, which sshd refuses, and ends every program that this login started, also after `sudo`.

**It never locks** root, system accounts, and the accounts on your allow list. It never locks more than 3 accounts at a time (`most_locks`). It does not end services that systemd started for the whole server.

**It does end everything else that belongs to the account:**

- **Services of the account itself** (`systemctl --user`, with "linger"), and nobody starts them again. After the unlock: `systemctl start user@NUMBER`. The line `unlocked` in the log names the command.
- Programs that somebody started by hand with this account, also with `sudo`: a database, a container of `podman`. From the way it works, a cron job that runs at this moment too. **The lock does not stop cron:** in our test the next cron job of the locked account ran on time, 1 minute later.

So put accounts that run applications into `allow_users`.

**Addresses that are never locked (`allow_from`):** keep this empty if you can. The guard skips an account only if **all** its addresses are on the list: the open sessions and the logins of the last 10 minutes. A program that an attacker left running earlier is then not judged by his old address. If an attacker uses the key of a colleague who sits at an allowed address, the account is locked, and the colleague is cut off too.

### Install

Falco 0.40 or newer with `protect/falco-ai-agents.yaml` must run on the server, and part 1 must be done. Our Falco settings need about kernel 5.8 or newer (`uname -r`; from Falco's documentation). **If Falco uses the kernel module today, delete the block `engine` in the file first**, or Falco may not start and all its alerts are gone.

1. Copy the files:

```
cd protect/ssh-ai-agents
install -d -m 750 /var/log/falco
mkdir -p /etc/falco/config.d
install -m 644 falco-session-guard.yaml /etc/falco/config.d/ai-agents.yaml
install -m 755 session_guard.py /usr/local/sbin/aisoc-session-guard
install -m 600 session-guard.conf /etc/aisoc-session-guard.conf
install -m 644 aisoc-session-guard.service /etc/systemd/system/
```

   **Other accounts of the server must not read `/var/log/falco`:** command lines stand there, sometimes with passwords, and the name of your decoy account. The first line closes the folder, also an old one. The Wazuh agent and the session guard run as root and still read it. A Splunk forwarder with an own account needs one more line: `chgrp splunkfwd /var/log/falco` (write the name of its group).

2. Our Falco rules must be loaded before the rules of Falco itself (see the top of `protect/falco-ai-agents.yaml`). Restart Falco and look: `systemctl status 'falco*'`.
3. Write your emergency account, all accounts that run jobs over SSH and all accounts that run applications into `allow_users` in `/etc/aisoc-session-guard.conf`.
4. Look for mistakes. You get one line for each. Do this again after every change:

```
aisoc-session-guard check
```

5. Start it:

```
systemctl daemon-reload && systemctl enable --now aisoc-session-guard
```

6. **Test the whole chain.** Send these four harmless commands from another computer, with an ordinary account that is not on your allow list:

```
for i in 1 2 3 4; do ssh NAME@SERVER "echo '--- $i'; uptime 2>&1 | tail -$i"; done
```

Then look on the server: `tail -3 /var/log/aisoc-session-guard.json`. After a few seconds there must be a line with `would-lock`. **No line means that the guard sees nothing.** Run `check` again.

**It starts in watch mode: it only writes what it would do.** Leave it there for at least two weeks. Read every line with `would-lock`, and the programs in it: all of them would have been ended. Then write `mode = act`, run `check`, and restart the guard. In act mode it does not start if sshd does not refuse the group, if sshd was not reloaded after the last change, if no emergency account exists, or if other users can write to the Falco log.

### Undo, in one command

This stops the guard, also for the next start of the server, and unlocks everybody. **It works with a broken or missing settings file, and when the service is stopped:**

```
aisoc-session-guard off
```

Only one account: `aisoc-session-guard unlock NAME`. Who is locked, and does the lock work: `aisoc-session-guard status`.

If even the program itself is broken, this empties the list of locked accounts:

```
gpasswd -M '' aisoc-locked
```

**There is no `mode = off`.** With a mistake in the settings the guard does not watch. It writes `failed`, but it still ends the open locks at their time. If the service is stopped, locks do **not** end by themselves.

### The log

One JSON line for each action, in `/var/log/aisoc-session-guard.json`. It holds no command text, because that can contain passwords. The commands are in the Falco log.

```
{"time": "2027-01-15T10:20:25.157+00:00", "program": "aisoc-session-guard", "action": "locked", "mode": "act", "from": ["192.0.2.9"], "programs": ["(sd-pam)", "sleep", "sshd-session", "sudo", "systemd"], "ended": 10, "seconds": 0.18, "until": "2027-01-15T11:20:25+00:00", "user": "alice", "uid": 1000, "reason": "4 different agent-style commands in 10 minutes"}
```

| `action` | Meaning | Do |
|---|---|---|
| `locked` | Sessions ended, login locked | **Treat it as a break-in** until the owner of the account explains it. Change his keys before the lock ends: an attacker with the same key comes back |
| `would-lock` | The same, in watch mode | Ask the owner |
| `skipped` | It was an exception, see `why` | Ask the owner. Nobody was stopped |
| `not-effective` | Sessions ended, but **the account can log in again**, see `error`. For example sshd was not reloaded after a change | **At once:** do what `error` says, then `aisoc-session-guard status` |
| `blind` | The guard misses commands. `reason` says why: Falco has sent nothing for 30 minutes, loses events, sends empty fields, or the name in `container =` is wrong | Repair it |
| `failed` | Not started, or a lock or an unlock did not work, see `error` | Look at once |
| `started`, `unlocked` | For your records. `started` can have a `warning` | |

Each `blind` line comes at most once a day for the same reason, lost events at most once an hour. **Without an alert nobody reads this file.** This kit has two rules for it: "Session guard locked an account, or tried and failed" (high) and "Session guard would lock an account, made an exception, or is blind" (medium). What to do then: `protect/playbook.md`. In Wazuh, add this line to `/var/ossec/etc/ossec.conf` of the agent and restart the agent:

```
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/aisoc-session-guard.json</location></localfile>
```

In Splunk, send the file to the index that the macro `ai_guard` searches.

After `locked`, also look for things that the attacker left behind: `crontab -l -u NAME`, `systemctl --user -M NAME@ list-timers`, new lines in `authorized_keys`. Cron starts his programs again **also while the account is locked** (tested). Take his lines away: `crontab -r -u NAME`. This deletes the whole list, so save it first with `crontab -l -u NAME > FILE`.

## How often is it wrong?

From our recordings (`results.md`, section 3). One window is 10 commands in a row. The guard uses the columns style and comments. It does not use the columns labels and attack tool.

| Who | Windows with style / comments |
|---|---|
| The four attack tools | at least 85 to 96% / 0 to 47% |
| Other AI attackers in public recordings | 1 to 96% / 1 to 62% |
| **Coding assistants, one workstation** | **at least 29% / 0%** |
| **Claude Code, ordinary programming** | **71% / 0%** |
| Other assistants, public (Terminal-Bench, Kimi K2) | 13 to 19% / 0% |
| People: security students, honeypots | 0% / 0% |
| People: one command history of a cyber exercise, 2026 | 0.2% / 0% |

- **An administrator who uses an AI assistant on such a server will be cut off.** In one public set of ordinary Claude Code work, 71% of the windows reach the limit. Claude Code also puts its commands into a wrapper, and the guard sees that form: there we calculated 85%. Other assistants match too, with the present rules more often than with older ones. That is why it is only for servers without assistants.
- People without an assistant reached the style limit in 3 of 1,168 histories with 10 or more commands. They had typed Python code or `sed` line ranges several times in a row. We have little data from people after 2023, and none from your scripts. Deployment scripts can match, and builds with `make` or `npm` that print headings: put these accounts into `allow_users`, and use watch mode first.

## What it does not see

- **Commands typed into an open terminal, and scripts sent through standard input.** The process log then does not show the full line, so the guard counts nothing. It works for commands sent as `ssh server 'command'`, and for programs that start `bash -c` or `sh -c`. For scripts there is a rule of its own ("Script sent over SSH through standard input", medium), but it does not know every form. `protect/session-commands.rules` records every program of a login. This happened in our lab.
- **AI models that do not write in this style** (older models matched in 1% of the windows, Gemini 3 Flash in 0.2%), and attackers who avoid it. The style can be changed easily, and names, style and limits are public in this kit. **So part 1 is the protection, not the guard.**
- **The first commands.** It cannot react before the count is full. What was read or copied until then is gone.
- **Attackers with root rights.** They can stop the guard. After `sudo` it still counts for the account that logged in, but root can change everything. The same is true for members of the group `docker`.
- Programs that he runs as **another account** (`sudo -u www-data`, `sudo -u OTHER`, `su OTHER`), in a container, or through another service. If these counted, a service that was taken over could get your administrators locked.
- **An attacker who works slowly.** The guard counts only a short time back. A single command in this style still raises the alert "AI-style shell command sent over SSH".
- Commands that Falco loses. The guard then writes `blind`. **If Falco stops, the guard protects nobody, and it says so only after 30 minutes** (`silent_minutes`): let your monitoring watch the Falco service too.

It locks SSH only. The login at the console and in web applications stays open.

## What we tested

Two test programs (docker): `python3 tests/test_ssh_settings.py` for section 1 and `python3 tests/test_ssh_inside.py` for both sections (2.5 GB of free memory; the first part, `--offline`, needs no containers). A Debian 13 server with a real sshd (OpenSSH 10.0) and systemd in a container. With `--system ubuntu` and `--system rocky` the same tests run on Ubuntu 24.04 (OpenSSH 9.6, Python 3.12) and Rocky Linux 9 (OpenSSH 9.9, Python 3.9). One account sends the harmless "attack" list of this kit, another one ordinary administrator's commands.

**With the real Falco (0.45.2): two complete runs of about 3 minutes.** Falco used our rules and our settings file, but smaller buffers and a sign of life every 15 seconds. It needed at most 591 MB and reported no lost events. The longer tests use a stand-in, which writes every start of `bash` in Falco's format, with the real login number from the kernel. Falco ran in its own container there, so the line `container = host` for a Falco on the server itself was tested only with the stand-in. **Do step 6 of the installation on your server.**

| Test | Result |
|---|---|
| SSH settings: password, root with a key, account not on the list, wrong address, tunnel, use of the visitor's key agent | 6 of 6 worked before, 0 of 6 with the settings |
| Ordinary login with a key, copying a file | Works |
| Server that already has `AllowUsers` lines, `Match` blocks or a second factor | Copied by hand, our file let accounts in from a wrong address, and a key alone was enough without the second factor. `ssh_settings.py` stopped with the reason and changed nothing |
| Example names left in the settings file | The script stops |
| 25 ordinary administrator's commands | No line. Also with the real Falco |
| 16 agent-style commands, watch mode | One line `would-lock`, the account keeps working. Also with the real Falco |
| The same in act mode | Locked at the 4th different command. The open session, a program started with `sudo`, one left behind after logout, and a shared connection were ended. A new login was refused. Time from the start of that command: 0.20 to 0.43 seconds with the real Falco (six locks), 0.07 to 0.38 seconds with the stand-in. Often one more command still got an answer |
| Another administrator, and a system service that sent the same commands | Not touched |
| Root, emergency account, allowed address | Only `skipped` |
| The owner sits at an allowed address, the attacker uses his key from another one | Locked |
| A web service that was taken over and pretends to be somebody's login, as a system account, as an ordinary account, or with `su` under the name of a shell | Nobody locked |
| End of the lock by time, by hand, and with the undo command | Works |
| Undo with `mode = off` in the settings, with no settings file and a stopped service, with a full disk, and by hand | The account could log in again each time |
| sshd was not reloaded, or a `Match` block has its own `DenyGroups` | `not-effective`, not `locked` |
| Seven mistakes in the settings | `check` prints one line for each |
| Falco stops, or `container =` is wrong | One line `blind`. Also with the real Falco (we set the time to less than a minute) |
| An application as a user service with "linger" | Ended by the lock. `check` warns before, the line `unlocked` says how to start it again |
| **Recorded attack** by an AI agent on a server of our lab, calculated from the Falco log | **The guard would have acted late:** about 11 minutes after the first login, in the 6th of 15 logins. It was close: a little slower, and it would have acted only near the end. The attacker had already read the file with the decoy login and the settings of the protection |
| The guard's own counting against the Sigma rules of this kit, 20,041 command lines | Always the same answer |

**On other systems** (with the stand-in for Falco):

| System | Settings, `test_ssh_settings.py` | Guard, `test_ssh_inside.py` | From the 4th command to the lock |
|---|---|---|---|
| Debian 13, container | 33 of 33 checks | all checks | see the table above |
| Ubuntu 24.04, container | 33 of 33 | 82 of 82 | 0.37 to 0.49 seconds |
| Rocky Linux 9, container | 33 of 33 | 82 of 82 | 0.09 to 0.47 seconds |
| Rocky Linux 9.8, virtual machine, kernel 5.14, SELinux enforcing | switch on, keep, undo: root refused, the allowed account got in | session ended and new login refused, the emergency account got in. SELinux refused nothing | 0.35 seconds (one lock) |

**Begin with watch mode, and try one login of each kind before you keep the settings.** This counts most for accounts from Active Directory or LDAP, for Kerberos, for security keys, and for kernels older than 5.8: they were not part of these tests. The real Falco ran with the guard on Debian 13, on the other systems a stand-in sent its lines.
