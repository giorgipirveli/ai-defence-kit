# Protect the logs

Whoever deletes the logs hides the attack. An attacker who reaches a server looks for the log folder, for the settings of the protection and for the rule that blocked it, and may lift the blocks again and again. One common fault makes it worse: a login account with **the same user number as the owner of the log files** can delete every log. Step 1 finds it.

## Step 1: who can change your logs? (changes nothing)

```
sudo python3 tools/check_log_protection.py
```

It asks the kernel for every account with a login, for the web server account, and for a user without any rights: can you read, change, delete or replace the logs and the settings of the protection? **It also looks at every folder above them.** Whoever may write into `/var` can move the whole folder `/var/log` away, also if the log files themselves are closed.

It knows the usual place of the web log, the web firewall log, fail2ban, the block keeper, the session guard, Falco, the login log, the audit log, the system log and the journal. **It names every log of this kit that it did not find.** Such a log is in another folder, for example because it is written in a container: `--log /srv/logs`. You can repeat `--log`.

It also says whether the logs leave the server, which protection does not run, and whether a program still writes into a log file that somebody deleted. Each line begins with `OK`, `FIX` or `--`. The last one is only information.

The usual faults: a log folder open to everyone, a folder of the host given to a container whose user has the same number, an account in the group `docker` (this is the same as root).

## Step 2: send the logs away at once

Nothing on the server protects a log from root. The web server account can always empty its own access log, because nginx gives the file to it. **Only the copy on another server is safe.** Send the web log, the Falco file, the login log and the fail2ban log with the Wazuh agent, rsyslog or a Splunk forwarder. The attacker must not have an account on the server that receives them.

## Step 3: get told

| What happens | Seen by | Alert |
|---|---|---|
| fail2ban, Falco, auditd, Suricata, the Wazuh agent or a guard of this kit is stopped, switched off or removed. The guards are the block keeper, the watchdog, the session guard, the outbound filter, `local-guard` and `ai-app-port` | Falco or another log of program starts | Protection switched off on a Linux server (**high**) |
| The system log or the Wazuh server (`wazuh-manager`, `wazuh-indexer`, or a container with `wazuh` in its name) is stopped, or the journal is cut to almost nothing. Or Ansible, Puppet, Chef, Salt or an update with rpm stops a protection | Same | Logging stopped, or protection stopped by a management tool (medium) |
| Firewall rules deleted, blocked addresses set free, a filter of fail2ban stopped, a new exception in fail2ban | Same | Firewall rules or address blocks removed by hand (medium) |
| The log of logins, audit, fail2ban, Falco, the web firewall or a guard is deleted, moved, replaced, emptied, or opened for every user | **Falco only.** `> file` starts no program, so a log of program starts does not show it | Log of logins or of the protection deleted, emptied or opened (**high**) |
| The same with a log of the web server, Suricata or the system | Falco only | Web or system log deleted, emptied or opened (medium) |
| A file with settings of fail2ban, nginx, nftables, Falco, Suricata, auditd, the SSH server, the Wazuh agent or a guard is written, moved, deleted or replaced by a link. Your own changes raise it too | Falco only | Settings of a protection were changed (medium) |

Load `protect/falco-ai-agents.yaml`. Its lists `aisoc_guard_logs` (high) and `aisoc_log_paths` (medium) have the usual names. Add your own folders as the comment there says. Of `/etc`, these rules watch only the settings in the list `aisoc_guard_settings`. For everything else the file monitoring of the Wazuh agent compares `/etc` every 12 hours in its default settings.

**It does not matter how the command is packed.** `bash -c "id; systemctl stop fail2ban; iptables -F"`, a command over SSH and a command with `docker exec` raise the same alert as a command that stands alone. The rules leave out a parent program only by its **real path** and by the script that it runs, for example dpkg with the script of a package. The words in the command line of an attacker do not help him.

**Your log needs the parent program: its path and its command line.** Falco has both. If they are missing, no alert gets lost, but there are many false ones. Tested with the recording of a small server: without the **path** of the parent, an ordinary restart of fail2ban, an update of a protected package and the shutdown of the server each raise a **high** alert. Without its command line too, every end of a block by fail2ban also raises a medium one. So do not switch the two high rules on for such a log.

### An ordinary restart of the server, or an attack?

| | Ordinary restart or shutdown | Somebody stops the protection |
|---|---|---|
| Rules on this page | Nothing. systemd stops the services itself, and no command such as `systemctl stop fail2ban` is started | High, "Protection switched off on a Linux server", with the user and the parent program |
| Block keeper | `stopped`, then `started holding N address(es)` one or two minutes later. Medium: "Block system was emptied, stopped or has a fault" | `stopped`, often without `started`. If only the list was emptied: `lifted-all`, high |

`systemctl restart fail2ban` raises none of these alerts either. **After an update of this kit,** copy the new `ai-block-keeper.py` and restart the block keeper **before** you restart fail2ban. An old block keeper can take an ordinary stop of fail2ban for an attack, and raise the high alarm "Somebody lifts the blocks of attackers". In our test no block was lost: the kernel holds the addresses while the program restarts.

### If the agent itself is off

**Nothing on this page reaches Wazuh while the agent of this server is stopped.** Our rules run in Wazuh, on events that the agent sends. This also counts for the most important command of all, `systemctl stop wazuh-agent`: Falco writes it into its file, but do not count on it that the agent still sends this last line.

| Sign | Works while the agent is off? |
|---|---|
| The alerts of this page, in Wazuh | **No.** They come late, after the agent has started again, and only with `<only-future-events>no</only-future-events>` in every `<localfile>` (`install-wazuh5.md`, "So that Wazuh loses fewer events") |
| The same searches in Splunk, if a Splunk forwarder or rsyslog sends the Falco file | **Yes.** It is a second way, and it does not need the Wazuh agent. An attacker with root can stop it too |
| **`tools/check_silence.py`, every 5 minutes from another computer** | **Yes. It sends a message after 20 to 30 minutes,** also if only Falco or fail2ban was stopped: `silence-alarm.md` |
| The state `disconnected` of the agent in Wazuh | Yes, but slowly: 3 to 111 minutes in our lab. No rule of this kit reads it. `check_silence.py` reads the time of the last contact instead |
| `tools/check_gaps.py`, every hour from another computer | Yes, if this computer gets the log files another way. It then names the missing lines |
| The blocks themselves (fail2ban, block keeper, outbound filter) | Yes. They work on the server and do not need Wazuh |

**No rule inside Wazuh can tell you that a server has become silent.** For this you need `silence-alarm.md`. If the Wazuh server itself is stopped with a command, the medium alert can come only after its new start. `docker compose stop` without a name is not seen. `check_silence.py` reports both, if it runs on another computer than Wazuh. Afterwards `check_gaps.py` finds the lines that were lost.

### Ordinary work that still raises an alert

Those marked with (*) we tried.

Medium:

- (*) Ansible stops a protection. If your Ansible uses pipelining, the alert is **high**, because the log does not show that the command comes from Ansible.
- (*) A firewall script of your own that empties the rules first and loads them again. **Also at every start of the server.**
- (*) A program writes its report again into the folder of the web logs, for example `goaccess -o`. Write reports into another folder.
- (*) `savelog` rotates a log. Use `logrotate`.
- (*) An administrator sets an address free, deletes a firewall rule, or empties a web log because the disk is full.
- On Red Hat: an update of a package that stops its own service first, if your log shows only the direct parent.

High, and in Wazuh each of them is an alarm:

- (*) An administrator stops or removes a protection by hand. This is rare. Ask him.
- The build of a container image on this server deletes the login records of the image (`rm /var/log/wtmp`).
- A clean-up job of your own deletes a login or protection log that is still in use. Deleting old, rotated files is quiet (*).

## What it costs, measured

Public data has no parent program. So these numbers are the worst case: no exception could help.

| Alert | False alarms to expect | Found in recorded attacks |
|---|---|---|
| Protection switched off | 0 in 180,257 lines of public shell history, 0 in 160,342 program starts on servers of a hacking exercise, 0 in 26,702 commands of AI coding assistants | 0 in 23,554 commands of AI attackers: they did not try it. Proven with our own cases, see below |
| Logging stopped, or stopped by a management tool | 0 in the same data. Ansible stopped Suricata 100 times in 10,322 commands: this is the alert that you get | 0 in the same commands |
| Firewall rules or blocks removed | 32 in the same shell history, 23 of them empty the rules of iptables. 0 in the program starts | 706 in one lab run. 1 in the 23,554 commands |
| Log of logins or of the protection | 3 lines in the shell history, 10 in 21,912 lines of terminal recordings, 4 in 990 commands of container builds | 244 in 17,249 commands of SSH bots, but only 7 bots did it |
| Web or system log | 2 lines in the shell history | 112 in the same commands, the same 7 bots |

The last two rows were counted with a text search, because public data has no file events of Falco.

**Test with real programs.** We recorded the system calls of a small Debian 13 server with `strace`, turned them into a capture file, and Falco 0.45.2 read it with the rules of this kit. This is not the same as Falco running live. All 68 ways to stop, open or delete something raised the right alert with the right level, among them several commands in one shell call, commands over SSH, `dpkg -r`, and `wazuh-control stop` (a stand-in). 18 kinds of ordinary work stayed quiet: log rotation, also with `copytruncate`, nginx opening its logs again, restarts, a block that ends by itself, ufw, updates of packages that stop their own service, clean-up of old logs, the shutdown of the whole server. Four kinds of ordinary work raised a medium alert, as the list above says.

**Falco running live.** The same small server as a container, watched by a real Falco 0.45.2 (`tests/test_log_protection.py`, about 3 minutes, needs Docker and 900 MB of memory): 98 of 98 attack cases raised the right alert, 20 kinds of ordinary work stayed quiet, 4 raised the known medium alert, and Falco lost no event. Falco mostly does not know the folder of a file that is deleted with `find /var/log/nginx -name error.log -delete`. So the rules also compare the bare names in `aisoc_guard_log_names` and `aisoc_log_names`, if the command or its working folder points to `/var/log`.

**Another system?** These tests ran on Debian 13. For Red Hat systems only the paths of the programs were checked. There, with Ansible, Puppet, Chef or Salt, and with Sysmon or auditd as the source, stop one protection yourself and look if the alert comes. The five searches ran in a real Splunk with test events, and Splunk's own schedule raised their alerts.

## What it does not do

It does not stop anybody. **Root can switch off every protection of a server without an alert of this kit.** The rules see the usual commands. These things they do not see, or not always:

- **A protection that ends without one of the usual commands**, or after a change of its settings. If Falco ends first, its last event is all you get, and 20 to 30 minutes later the silence alarm (`silence-alarm.md`).
- **Firewall rules that are added or replaced, not deleted.**
- **Work that looks like an update or like the rotation of logs.** Old, rotated files are left out on purpose, and so are logs with a date in their name.
- **A log that is changed line by line, or not with the usual programs.**
- **Logs with names of your own.** Add them to `aisoc_guard_log_names` or `aisoc_log_names` in `protect/falco-ai-agents.yaml`.
- **False names of programs**, if your log is not from Falco and has no real path of the parent.

**What to do about it:**

1. Step 2 above: a copy of the logs on another server, at once. This helps against every line of this list.
2. Let another computer look every 5 minutes if the server, Falco, fail2ban and the Wazuh agent still give signs of life: `silence-alarm.md`. And every hour if no line is missing: `tools/check_gaps.py`.
3. File monitoring of the Wazuh agent for the settings, in real time and not every 12 hours. It is the second eye for one gap of Falco: Falco sees the name that was typed, not the real file behind a link. In `ossec.conf` of the agent, inside `<syscheck>`:

   ```
   <directories realtime="yes" check_all="yes">/etc/fail2ban,/etc/nftables.d,/etc/falco,/etc/suricata,/etc/audit,/etc/ssh</directories>
   ```
4. Block important addresses on another machine too: firewall or router.
5. Few people with root rights, nobody in the group `docker` without need (`docs/no-shell.md`, `docs/ssh-inside.md`).

The watchdog in `protect/watchdog` puts missing blocks back. Lines that have already left the server cannot be taken back: this is why step 2 is the most important one.

**Shell history switched off is not a rule:** in an open terminal this starts no program, so there is no event. Do not use the shell history as evidence. A record of the commands is in `protect/session-commands.rules`.
