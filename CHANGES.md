# What is new, and what you must do

For administrators who already use this kit. You do not need the versions between yours and the newest one: install the newest, and do the points "On your servers" of every version that is newer than yours.

## Every time, in this order

1. **Keep a copy** of the files on your servers: `cp -a /etc/fail2ban /root/before-fail2ban`, and the same for the nginx, Falco, Suricata and nftables files that you took from this kit.
2. **Check the package** (`README.md`, "Is this package unchanged?") **and unpack the new version into a new folder. Give it your own decoy names again** (`tools/set_decoys.py` with your names), and your own values in the lines with `CHANGE-ME`. A new file from this kit has only the examples. Your exceptions in `exclusions-before.conf` are your own work: compare this file by hand.
3. **Copy the files that are named below** to your servers. Test before each reload: `nginx -t`, `fail2ban-client -t`, `falco -V FILE`, `suricata -T`.
4. **Update Wazuh:** `python3 tools/install_wazuh5.py --update`. It takes 1 to 11 minutes. Do not stop it. The last line must say `THE NEW VERSION IS ACTIVE`. If it says `THE UPDATE IS NOT FINISHED`, nothing is lost: look if the manager runs, then run the same command again (`docs/install-wazuh5.md`, "The update is not finished").
   **Splunk:** replace the app, but keep its folder `local`: your switches are in it. **Did you copy a macro or a whole search into `local`?** Then your copy hides the new one. Compare it with `default/macros.conf` and `default/savedsearches.conf`, and write your index into the new text.

The order of 3 and 4 does no harm. But a new rule stays silent until its file is on the server.

## Version 15.2

- **Offline triage** keeps web and SSH evidence scoped to its log family and site where available. Conventional rotations still correlate. Reports include supporting source lines, and web response wording makes clear what the log actually recorded.
- **Bundled WAF** can emit the administrator-policy alert without enabling the ModSecurity error log. For the optional policy, reserve the 418 response at the WAF and use the instructions in `docs/close-admin-access.md`.
- **Deployment preflight** checks common placeholders and configuration-bound canary evidence, including client address handling, alert delivery and rollback. See `docs/rollout.md`.
- **AWS incident triage** follows observed role-session transitions from an event ID in exported CloudTrail. See `docs/cloud-sessions.md`.
- **Validation** includes local regression fixtures, a real WAF canary and a published measurement method in `docs/research.md`.

**On your servers.** Update nginx and WAF log formats and SIEM content together. Reapply your own site values and test the effective configuration before reloading. The optional WAF administrator policy requires the explicit change in `docs/close-admin-access.md`. Offline tools can be upgraded independently.

## Version 15.1

- **`tools/check_site_files.py`** finds more: very short web shells, programs with a name such as `x.php.jpg`, and signs anywhere in a file of up to 200 MB. Measured on 45,894 clean files: no false attack alarm.
- **Falco:** the alerts for start entries and accounts also see files that are moved or linked to their place by another way, and new containers that write into the homes of the server.
- **"Settings of a protection were changed"** also sees settings that are moved, linked or deleted by another way (`/proc/<number>/root/...`, or a container that holds a folder of the server). The same when somebody moves a folder above them. A test goes through 1,397 combinations of file, way and kind of change.

**On your servers:** copy `protect/falco-ai-agents.yaml` again.

## Version 15

**New: what attackers do after they got in** (from the reports about real campaigns of 2026)

- **They want to stay:** "Start entry added or changed" (cron, services, login scripts) and "Account or right of root added or changed". Both medium, because administrators do this too: it is the proof who changed what.
- **They steal cards:** `tools/check_site_files.py` finds changed shop files, also with their old time, web shells, and programs in pictures. As a daily job it raises alerts: `docs/check-site-files.md`.
- **They use known addresses:** "Lookup of an address of criminals who used AI agents" (high).
- **They attack others from your server:** "Container of an AI attack tool started or downloaded" (high).

**New: Windows with Wazuh 4.** 19 rules for Sysmon and the Windows security log, tested with 334 events through the real manager.

**Improved**

- The rules know 55 attack tools by name. Every new name was checked in 13.4 million ordinary requests.
- `tools/check_logs.py`: more spellings of a page with a number.
- `docs/compare.md`: a new comparison, with an attack that nobody had seen before.

**On your servers**

- **Falco:** copy `protect/falco-ai-agents.yaml` again. **fail2ban and Suricata:** copy `protect/fail2ban` and `rules/suricata/ai-agents.rules` again: they hold the new names.
- **Wazuh 4:** replace `ai-attack-agents.xml`. **Wazuh 5 and Splunk:** the normal update, see above.

## Version 14.1

**Please install this version soon, most of all with Wazuh 4.**

- **No text of an attacker keeps the rules busy.** Every pattern was written so that it reads a line only once, and tested with very long hostile commands and addresses: at most 0.2 seconds for a line in Wazuh 4, and 0.02 seconds in `tools/check_logs.py`. Repeat it: `python3 tests/test_fast_patterns.py`.
- **"A program reads many records"** also sees numbers in another spelling (`/api/orders/%31`, `/api/orders/1/.`), and `tools/check_logs.py` counts every program, also one with a name that nobody knows.
- **`tools/check_logs.py`** looks for four more kinds of commands in shell histories, and reads lines of any length to the end.
- **Wazuh 5:** the alarms "Scripting client", "Two or more client types" and "Fast burst" count for the address alone, not for each website. So a new name of the website in each request does not help an attacker.
- **`tools/send_alarms.py`** looks at the alarm on your server before it writes a name into a message.

**On your servers**

- **Wazuh 4:** replace `ai-attack-agents.xml`.
- **Wazuh 5 and Splunk:** the normal update, see above. **Do you send alarms by e-mail or chat?** Update Wazuh 5 first, then run `tools/send_alarms.py` again with your channels.

## Version 14

**New**

- **Wazuh 4 counts now: 12 alarms over time,** for example "AI agent is driving a shell", "Web firewall refused 5+ requests" and "Login by a program after a decoy page was opened". Tested with 42 short stories in the real engine of Wazuh 4.14.12. The list with the actions: `docs/install-wazuh4.md`.
- **"A program reads many records":** somebody with an ordinary login counts through `/api/orders/1`, `/2`, `/3`. Every single request looks harmless. For Wazuh 4, Splunk, Wazuh 5 (optional: `--records-alarm`) and `tools/check_logs.py`.

**Improved**

- **"False entry written into the log"** knows more messages of the SSH server.
- **"Command searches the disk for ways to become root"** knows every spelling, for example `-perm -4755` and `-perm /a+s`.
- **Wazuh 4:** a refused request that holds a false address of a visitor raises an alert of its own.

**On your servers**

- **Wazuh 4:** replace `ai-attack-agents.xml`. For an e-mail with these alarms, set `<email_alert_level>` to 10.
- **Falco:** copy `protect/falco-ai-agents.yaml` again.
- **Wazuh 5 and Splunk:** the normal update, see above. For the new alarm in Wazuh 5 add `--records-alarm`.

## Version 13.1

- **Falco:** the rule for hidden programs (started from memory, or with the name of a kernel process) now stands before all other rules for commands. So no word in a command can hide such a program.
- **"False entry written into the log of logins or of the protection"** also finds lines that somebody adds to the logs of fail2ban, the block keeper, the web firewall, Falco, the audit system and the session guard.

**On your servers:** copy `protect/falco-ai-agents.yaml` again, replace the Wazuh 4 file, and do the normal update for Wazuh 5 and Splunk.

## Version 13

**New: four alerts for an intruder who is already logged in**

- **"False entry written into the log of logins or of the protection"** (high): somebody writes made-up login failures, for example to make fail2ban block other people.
- **"Command reads the settings and keys of a running program"** (medium): `/proc/<number>/environ`.
- **"Shell opens a network connection by itself"** (medium): remote shells and loaders through `/dev/tcp`.
- **"Command searches the disk for ways to become root"** (medium): `find / -perm -4000`, `getcap -r`.

They were built from a live attack on our lab, and measured in 592,642 recorded commands: `docs/results.md`, section 3.

**Improved**

- **Wazuh 4:** a line of the kernel, of the watchdog, of fail2ban or of the web firewall counts only if this program wrote it. The same words in a user name or in a web address raise nothing. 119 alerts, 1,404 log lines tested in the real engine.
- **Web shells:** addresses with half-coded dots, such as `/index.php/.%2e/uploads/x.php`, are found too.
- **`tools/check_logs.py`** checks every form in which a server can read an address, also if it is coded twice.

**On your servers**

- **Falco:** copy `protect/falco-ai-agents.yaml` again. The four new alerts need it.
- **Wazuh 4:** replace `ai-attack-agents.xml`: `docs/install-wazuh4.md`.
- **Wazuh 5 and Splunk:** the normal update, see above.

## Version 12

**New**

- **Rules for Wazuh 4, tested in its real engine** (`rules/wazuh4`, `docs/install-wazuh4.md`): 115 alerts for web, web firewall, fail2ban, block keeper, Suricata, Falco, session guard, AWS, Azure and Kubernetes. 1,334 log lines went through Wazuh 4.14.12: every attack line gave the right alert, no harmless line gave one.
- **"Program read administration or configuration data"** (medium): somebody reads settings or administration data with a program, for example after a login with a stolen password. In two recorded ARTEX attacks it finds 8 requests. Add your own addresses to the list `ADMIN` in `tools/build_sigma.py`.

**Improved**

- **"AI agent is driving a shell"** counts commands that somebody starts from outside (`docker exec`) for the whole server, not for each container. In a live attack on our lab the alarm comes five minutes earlier.
- **Web shells:** an address such as `/index.php/../uploads/x.php` is found too.
- **Programs in memory:** a container program is an exception only if it stands in a folder of the system.
- **Kubernetes:** also containers that run at the start of a pod, and containers for a fault search.
- `tools/check_logs.py` reads addresses with `..` as the server does.

**On your servers**

- **Wazuh 4: did you copy `ai-attack-agents.xml` of version 11? Take it away before you restart the manager,** and use the new file. The manager does not start with the old one: `docs/install-wazuh4.md`.
- **Wazuh 5 and Splunk:** the normal update, see above. All other files are the same as in version 11.

## Version 11

**New**

- **"Was I attacked?" One command for old logs** (`tools/check_logs.py`, `docs/check-logs.md`). No Wazuh, no Splunk, no installation. It reads web logs of nginx, Apache, IIS, Caddy and Traefik, SSH logins, typed commands, CloudTrail, Kubernetes, Falco, and says who attacked, what they got, and what to do.
- **A fair comparison** with another large rule set, on the same recorded attacks: `docs/compare.md`.
- **Stay current:** `tools/watch_sources.py` compares once a week with a public list and names what our rules do not find yet. On GitHub it opens an issue.
- **"Attack text in the name of the browser"** (medium): Shellshock, Log4Shell and scanners such as Nikto.
- **Three kinds of web attack from one address in a minute** (Suricata, medium). It also reads what stands in a form.
- **Rules for the cloud** (`docs/cloud.md`): 18 rules for AWS, Azure and Kubernetes, and five Splunk searches that count. They look at what a stolen key does, not at names. 12 of the 18 were checked line by line with the published logs of three attacks, the others with written lines.
- **"Program file in an upload folder gave an answer"** (high): a web shell, a page through which an attacker runs commands on your server. It also finds an address with coded letters, for example `x.ph%70`.
- **A server that calls a visitor back** (Suricata, medium): the sign of a remote shell. No name is needed, and it works with HTTPS.
- **A login token without a signature** (Suricata, high).
- **Three rules for a server:** a command that searches the disk for keys (medium), a new SSH key for an account (medium), a program that runs from memory or under the name of a kernel process (high). One Splunk search for an account that looks for three kinds of secrets.
- **Names of 32 AI attack tools** in place of 7 (names that an honest program can have too give an alert, but never block), and probe texts of 24 in place of 3. They now stand in one list in `tools/build_sigma.py`, and the build writes them into the rules, fail2ban and Suricata.
- **More attack texts:** addresses that are encoded two times, the key service of other clouds, `file://` and `php://`, tokens without a signature, and Java lookups. fail2ban counts them too.

**Repaired**

- "Loader script started from an AI assistant folder" no longer fires for a file such as `setup.json`.
- "Cloud key tests access to AI models" fires only for a key, not for a mistake of your own serverless program. It works in Wazuh now too.
- The names of ARTEX no longer match other products whose name ends in the same letters.
- **Splunk:** a file that was moved had no name. See "Moved files" in `docs/install-splunk.md`.

**On your servers**

- **Falco:** copy `protect/falco-ai-agents.yaml` again (keep your own lists). **Does a program of yours start from memory?** Add it to the lists `aisoc_memory_programs` and `aisoc_memory_parents`.
- **fail2ban:** copy `filter-ai-agents.conf` again (keep your decoy names and your exceptions).
- **Suricata:** copy `ai-agents.rules` again. For the call back, `HOME_NET` must hold your servers. Exclude partners whom you call and who call you.
- **Do programs of yours stand in a folder such as `/uploads/` or `/images/`?** Exclude their paths from the new web rule first.
- **Wazuh:** there are five detectors now. The update adds `ai-attack-agents-cloud`, and divides `ai-attack-agents-web-network` into two. **Splunk:** two new macros, `ai_kube` and `ai_azure_log`.
- **Cloud:** only if you send these logs. Follow `docs/cloud.md`.

## Version 10

**New**

- **Changing and deleting only where customers need it** (`docs/write-list.md`). The kit refuses changes that customers never make, so a request to delete a record where customers only read is refused, without a change of your application. `tools/suggest_write_list.py` makes the list from your log.
- **Four alerts for a service that is taken over** (`docs/no-shell.md`): "A database service started a shell" (high), "A web or AI service started a shell or a network tool" (medium), "Program started by a service read the environment, where the keys are" (high) and "New script in a web folder" (high). They look only at who did it, not at the style of a command. Count them on your own servers before they wake somebody up.
- **Silence alarm** (`docs/silence-alarm.md`). If a server, a protection program or a log goes silent, for example because somebody with root stops Falco or the Wazuh agent, the rules see nothing any more. `tools/check_silence.py` looks every 5 minutes from another computer and sends a message after 20 to 30 minutes if a server, a protection program or a log has become silent. Splunk has two new searches for it.
- **Owner check** (`docs/owner-check.md`). nginx asks the application who owns a record before it gives it out or changes it, so a request for the record of somebody else, for example the basket of another customer, is refused, without a change of the application. The two alerts "Account asked for a record of somebody else" and "Account tried to change or delete a record of somebody else" show what it refused. **Way back:** take the website out of the first map in `nginx-owner-check.conf` and reload nginx.
- **Decoy record numbers** (`docs/decoys.md`, part 3). The first request for a number that nobody owns raises a high alert, from any address and with every method. It finds a customer with a valid login who counts through the records of others, without a change of your application. Small numbers such as 7 work too, directly behind their place in the address.
- **One attacker with several addresses:** a new optional alarm for Wazuh (`--many-addresses-alarm`) and a Splunk search. Per-address limits start again for each new address, so this alarm counts one attacker across addresses instead, on the website and at SSH, by what stays the same: the network, the program name or the account.
- **Block keeper, `--networks watch` or `hold`:** if several addresses of one network were blocked or marked in a short time, it holds the whole network for a limited time. Off by default, because honest neighbours are shut out too. The small new jail `jail-network-mark.conf` marks such addresses and blocks nobody. **Way back:** `ai-block-keeper release 198.51.100.0/24`.
- **The block keeper guards the allow list** (`docs/block-keeper.md`, "Guard the allow list"). A new exception in the allow list of fail2ban raises a high alert within seconds. With `--guard-allow-list` the entry is taken out again. A switched-off filter raises a high alert after one to three minutes.
- **Four new alerts:** "Attacker allowed: somebody changed the allow list or switched off a filter" (high), "Settings of a protection were changed" (medium), "Blocked address set free, or allow list approved, by hand" (medium) and "Whole network shut out: look for honest neighbours" (medium).
- **Ubuntu 24.04 and Rocky Linux 9:** the blocks of a web server (nginx, fail2ban, nftables, block keeper and watchdog) are tested there too, on Rocky Linux also with SELinux enforcing. **On your servers with SELinux:** load the new module `protect/fail2ban/ai-agents.cil` (`docs/behaviour-block.md`, step 7). Without it decoy points, repeat offenders and the folder for nginx behind a proxy stay silent there.
- **`docs/ssh-inside.md`:** the lock of an account does not stop its cron jobs. Look at `crontab -l -u NAME` and take them away.
- **Shorter README.** The installation steps are now in `docs/install.md`, all tested versions and limits in `docs/tested-with.md`.
- **`python3 tests/quick_check.py`** checks all rules on your own computer in some seconds, without a server. `tests/test_systems.py` tests a whole server, `tests/test_speed.py` measures what the protection costs.
- **Two new forms for webhooks** (`docs/send-alarms.md`): `slack:NAME` sends the form of the Slack documents, because the channel type Slack of Wazuh sends another header. `pagerduty-key:NAME` writes the key into the message, as the PagerDuty documents describe it. Everybody who may read the monitors can then read this key. The guide also says what Wazuh does if a receiver has a problem: **a message that is refused with error 500 is lost.**
- **The account in the log,** counted for each account and never for each address (`docs/accounts.md`), with an optional alarm `--account-alarm`.
- **"Application broke at a quote mark: probably a hole for database attacks"** (medium). It names the web address that your developers must repair.
- "A service asked the cloud for its keys" (high), "Browser sends only half of its headers" (low), and an alert for the shortened decoy key.
- **A second filter for slow attackers,** `ai-agents-waf-slow`: 5 refusals of the web firewall in 24 hours. It only watches until you switch it on.
- **Three checks that only read.** `tools/check_containers.py` finds containers that open a way out to the server. `tools/check_monitoring.py` finds open ports of your own monitoring and, if you ask for it, factory passwords. `tools/check_open_answers.py` asks a website like a visitor without a login, and names the pages it finds that return password hashes, keys, or three or more e-mail addresses. For hashes and keys it also prints the line that closes the page. No block can close such a page.
- **Keep closed alarms** (`--keep-closed-alarms` on the update). Wazuh 5.0.0 takes an alarm out of the list as soon as it is over, often after about 10 minutes. With this option the closed ones stay in the list (`docs/install-wazuh5.md`, step 6).

**Repaired and changed**

- **The installer now warns that Wazuh 5.0.0 deletes a closed alarm,** often after about 10 minutes. **On your Wazuh:** add `--keep-closed-alarms` to the update to keep them (`docs/install-wazuh5.md`, step 6).
- **Falco:** the block commands of fail2ban are no longer reported as "search for security monitoring". **On your servers:** copy `protect/falco-ai-agents.yaml`.
- **Session guard, please update:** a service that was taken over could start `su` under the name of a shell and so get another account locked, in act mode. Now only a real shell counts with root rights. **On your servers:** copy `session_guard.py` to `/usr/local/sbin/aisoc-session-guard` together with `falco-ai-agents.yaml`, and restart it.
- **Falco:** a new settings file with a name like a rotated copy (`site.1`) raises the medium alert too.
- **Update these two rules, if you use an older version with Wazuh:** "Protection switched off on a Linux server" and "Firewall rules or address blocks removed by hand". The older ones were too long. Wazuh accepts such a rule and then never uses it, so they raised no alert there. The new ones are shorter and find the same commands. The build and the installer now measure every rule and stop before one like this goes live, and `tests/test_rules_live.py` asks a running test server about every single rule. **Every one of the 98 rules was proven on a running Wazuh.** Splunk was not affected.
- **The update of Wazuh waits for the engine.** After the change of a space the engine needs some seconds to load it. Before, the installer asked too early on a busy server, stopped and put the old version back.
- **Block keeper:** `approve ENTRY` for your own exception, before you load fail2ban again. A stopped or killed fail2ban raises `filter-gone`. Thousands of blocks at the first start need one step and not half a minute. A clock that is set back holds nobody for longer.
- **Two levels are lower:** "AI-style shell command started by a web service" is medium, because an ordinary application that calls other programs can look the same. "Scripting client sent a state-changing request" is low, because the alarm counts it.
- **The Sigma rules say more:** a link to the source where there is a public one, and the log field that the rule needs. The programs in `protect` have short lines now, so that you can read them before you use them.
- 13 rules for Wazuh now also read the commands of auditd and Wazuh's own list of running programs. So a server without Falco is no longer without rules for commands.
- A new Wazuh server takes our 10 monitors without a higher limit. Before, the installer stopped, because it wanted a place for blocking too.
- One rule has a new name: "Scripting client sent a state-changing request" (before: "... makes repeated ..."), because it reports each single request.

**On your servers**

- **Falco file:** copy it again, it has four new rules. Your own programs that change the settings of fail2ban, nginx or Falco belong into its list `aisoc_setting_writers`. **First fill the lists** `JOBS_DATABASE`, `JOBS_ARCHIVE`, `JOBS_SERVICE`, `WEB_FOLDERS` and `SCRIPT_FOLDERS` in `tools/build_sigma.py` and build again, or archive commands and updates of the website raise high alerts.
- **For the decoy record numbers, the short key and the account:** `nginx-ai-agents.conf`, and with the web firewall `waf-log.conf` **together with it**. **First draw your own numbers and run `set_decoys.py --records`:** the examples are public. The nginx file now holds secrets: `chmod 600`, but with the web firewall `chown root:101` and `chmod 640`, or it does not start. For the account two header lines in your application.
- **nginx:** new file `nginx-write-list.conf`. It starts in watch mode.
- **Owner check:** copy `nginx-ai-agents.conf` again (keep your own decoy names), then follow `docs/owner-check.md`. It starts in watch mode.
- **fail2ban:** `jail-ai-waf.conf`, `ai-block.py` and `filter-ai-agents.conf`.
- **Block keeper:** `ai-block-keeper.py`. It must know the block time of the new filter. **It now also guards the allow list of fail2ban:** look once at your list, then run `ai-block-keeper approve`. After every change that you make yourself, run it again, or a high alert comes.
- **Hold whole networks:** only if you want it. `jail-network-mark.conf`, and start with `--networks watch`.
- **Outbound filter:** `nftables-egress.nft`, with your exception for programs that need the keys of the cloud.
- **auditd:** its line in `ossec.conf` needs `<log_format>audit</log_format>` (`docs/install-wazuh5.md`, "Servers without Falco").
- **Silence alarm:** `cron-ai-alive` to `/etc/cron.d/ai-alive` on every server, and `check_silence.py` with cron on another computer. In Splunk also set the macro `ai_logs`. The guide now has the exact roles for the user of this check.
- **Wazuh:** four changed rules and two changed monitors. After the update, look once at the log of the indexer (`docs/install-wazuh5.md`, "A rule can be too long as well").
- **Splunk:** for a file that was moved, `file_path` in `ai_file` must be `evt.arg.newpath`.

## Version 9

**New**

- **`tools/check_gaps.py` finds events that Wazuh lost.** When the manager stops, the events of the last seconds can disappear without a message, and also everything that is written while an agent is stopped. The program compares your log files with Wazuh and says which rules would have raised an alert. It only reads. With `--judged` it also shows events that are in Wazuh, but that no rule looked at, for example because a detector was switched off. **Two settings lose fewer events:** one on the manager, one in every agent.
- **The alarms can reach people** (`docs/send-alarms.md`): e-mail, Slack, Microsoft Teams, and a ticket or on-call system. `tools/send_alarms.py` writes the actions into our monitors. You get at most one message a minute for each monitor and channel, and only if something is new. The default setting of the Wazuh dashboard sends a message every minute as long as an alarm is open. The texts hold no user agent, path or account name, because the attacker chooses them. A test alarm every day shows if the sending works. E-mail was tested with a real Wazuh 5.0.0. For the other channels do the test in part 5 of the guide.
- **Alerts when somebody stops the protection, removes blocks or destroys logs** (`docs/protect-the-logs.md`): five rules, two of them high. `tools/check_log_protection.py` says who can change your logs.
- **Uploads that attack your server:** the web firewall now refuses XML that asks for another file (external entity) and ZIP files with a name that leaves its folder. The new alert "Web firewall refused a file or XML text that attacks the server" (medium) names it.
- **High alert "Server gave away a system file":** Suricata raises it when an answer carries a system file, such as the list of accounts of a server.
- "Blocked address goes on: an automatic program is still running" (medium). "Falco lost many events: for a moment it was partly blind" (medium). "Attack text in a web address was not refused" (medium), for every client.

**Repaired and changed**

- **Suricata findings name the visitor, not 127.0.0.1,** if Suricata listens behind your own web server. Before, all visitors fell into one alarm.
- **Block keeper:** an ordinary restart of the server no longer raises the high alarm "Somebody lifts the blocks of attackers". If a second filter blocks an address for longer, the keeper now holds it for longer. Before, `unban --all` set a repeat offender free after one hour, not after four. One line in the log could stop the keeper: `Ban NAME` of a filter that blocks names, or a network in a set of fail2ban. Now it goes on, also with a full disk or without free memory.
- **Repeat offenders:** several fail2ban filters that block one address at the same moment now count as one incident. Before, one mistake that reached three limits in one second was blocked for 4 hours. The third incident of a day still gives 4 hours.
- **Program code in web addresses** (`x' || true`, `JSON.stringify(`): the web firewall, the payload rule and the fail2ban list now know it, in the path too.
- **The update of Wazuh is safer.** Wazuh 5.0.0 has a fault: if the manager looks between two steps of an update, it can miss the new decoders. Now the tool makes the manager look again, and removes nothing old before the manager has them. If it cannot see that, it stops with `THE UPDATE IS NOT FINISHED` and keeps old and new rules at work. Then run the same command again. `--update` also names monitors whose actions would be lost.
- **A visitor can no longer raise the high alert "Administrator key or administrator login used from outside" with text in a request,** and can no longer write a false rule number, reason or path into a finding of the web firewall. The two rules of `docs/close-admin-access.md` now have marks.
- **All exceptions of the web firewall are now switched off:** each one is a small hole, and most websites need only one or two.
- **More names of secrets** are hidden in the web log (`reset_token`, `ticket`, `signature`, `SAMLResponse`). "Script sent over SSH" also finds `ssh server 'python3 -'`. The alarm "High finding" now names the server with number and name (`003:web1`).
- **Licence:** the kit now has the MIT License. All rules and decoders name "AI agent defence kit" as author.

**On your servers**

- **First of all: do you use the two administrator rules of your own web firewall?** Put the marks `(?#admin-key)` and `(?#admin-login)` into them (`docs/close-admin-access.md`) and reload nginx **before** you update Wazuh or Splunk. Without the marks this high alert stays silent.
- **Web firewall that refuses:** before you copy `exclusions-before.conf` and `exclusions-after.conf`, take away the `#` in front of the exceptions that you need (1 to 5 were on before). With the files as they come, logins with symbols in the password and requests with PUT can be refused. New: rule 10111 in `exclusions-after.conf`. Then read "Say what is allowed" in `docs/install-waf.md`: the best protection against texts that nobody knows yet.
- **Uploads:** the new rules 12 and 13 are in `exclusions-before.conf` and are switched on for everybody. Copy it together with `waf-log.conf` and fail2ban's `filter-ai-waf.conf`. Then read "Uploaded files" in `docs/install-waf.md`: the real repair is in your application.
- **Every agent:** `<only-future-events>no</only-future-events>` in every `<localfile>` of `ossec.conf`. **Manager:** `analysisd.indexer_flush_interval=2`. Both with their checks in `docs/install-wazuh5.md`, "So that Wazuh loses fewer events". Then run `check_gaps.py` every hour ("After a stop of Wazuh", with a ready file for cron).
- **Falco file:** new list of logs in it, name your own folders. Close its log folder: `install -d -m 750 /var/log/falco`. A Splunk forwarder with an own account then needs `chgrp splunkfwd /var/log/falco`. **Falco settings:** `syscall_event_drops: {threshold: 0}`, and choose the size of the buffers: head of `protect/falco-ai-agents.yaml`.
- **nginx:** `nginx-ai-agents.conf` (more names of secrets).
- **Outbound filter:** did the server restart since the first load? Then take out the line for old sessions, step 7 at the top of `nftables-egress.nft`.
- **Block keeper:** `ai-block-keeper.py`, **soon: the older ones can stop.** And `StateDirectoryMode=0700` in its service file. Then `sudo python3 tools/check_log_protection.py` once on each server.
- **fail2ban:** `filter-ai-agents.conf`, `action-ai-agents-nftables.conf` and `action-ai-agents-nginx.conf`. **First the block keeper, then fail2ban:** a restart of fail2ban lifts its blocks for a moment, and the keeper holds them.
- **Suricata:** copy `ai-agents.rules` again and do the test in `docs/install-wazuh5.md`, "Does the server give away files?". **On `lo`:** nginx must have `proxy_set_header X-Forwarded-For $remote_addr;`, and Suricata needs 127.0.0.0/8 in `HOME_NET`, or 7 signatures for web requests stay silent there. Do the test "Suricata behind your own web server" in the same guide.
- **Wazuh:** five new rules, start them like the others. **"High finding":** its groups have a new form, so alarms that are open during the update are raised once more. `--update` says that it changes ALL rules and all 12 decoders, because the author line changed. This is right, and most of them look for the same things as before. This update takes 9 to 11 minutes. The way back works too.
- **Send the alarms:** `docs/send-alarms.md`. **Do your monitors already have an action from the dashboard?** Run `python3 tools/send_alarms.py`: it warns if one sends every minute.

## Version 8

- **Wazuh: every finding of the level high now raises an alarm.** Before, a single one, for example an opened decoy, was only in the list of findings. The new monitor "High finding" takes the place of "Login attempt with the decoy account" and does its work too. The number of monitors stays 10.
- **Tests in `tests/` write to a running server only with `--live`.** `--clean` removes what a killed test left there.
- **Splunk:** one alert an hour for each address, server or account, and a new address gets its own. Also found: Splunk raises at most 500 alerts for one run of a search and hides the others.

**On your servers**

- Nothing to copy.
- **Splunk:** write `max_per_result_alerts = 0` into `limits.conf` (`docs/install-splunk.md`, step 4: it counts for the whole Splunk).
- **Wazuh: did you add an action, for example an e-mail, to the monitor "Login attempt with the decoy account"?** The update removes this monitor with its action. Write the action into the new one.

## Versions 3 to 7

| Version | New | On your servers, besides Wazuh or Splunk |
|---|---|---|
| **7** | A browser without a window ("Headless") counts as a program. Names such as `exploit` or `pentest` raise an alert. **Splunk:** events of Falco and of the session guard counted twice, a shell in a container named no server, long lines were cut, and a log with odd bytes could stay out. A scan now gives one alert an hour for each address, not one for each page | fail2ban: `filter-ai-agents.conf`. **Splunk, besides the new app:** write `TRUNCATE = 100000`, `KV_MODE = json` and `NO_BINARY_CHECK = true` into your `props.conf` for the logs of nginx, the web firewall and Falco (`docs/install-splunk.md`, step 2). `NO_BINARY_CHECK` also on the forwarder |
| **6** | Long texts can no longer hide an attack. Calls past the web firewall | `nginx-ai-agents.conf` and `waf-log.conf` **together**. `app-port.nft` |
| **5** | AI agents and AI models inside your network, shells in containers, AI-style commands over SSH, session guard, optional behaviour alarm | Falco file: **name your containers and your own jobs in it.** Session guard with all its files. SSH: now with `ssh_settings.py`. New Suricata file `ai-services.rules`: it watches nobody until you name servers |
| **4** | Decoy file, decoy key, decoy server name. `fetch()` of Node counts as a program. New jail for closed doors. It only watches until you run `ai-block on ai-agents-closed` | nginx log file, and with the web firewall `waf-log.conf` **together with it**. fail2ban: filters, jail file, `ai-block.py`. Block keeper, watchdog, Falco file, `ai-agents.rules` of Suricata |
| **3** | Logins and lists of users read by a program, decoy account, scripts over SSH, somebody lifts a block | nginx log file. fail2ban: `ai-block.py` and **both** action files. Block keeper, session guard, Falco file, `ai-agents.rules` of Suricata. New: `nftables-local.nft` |

## Four mistakes that are easy to make

- **`nginx-ai-agents.conf` and `waf-log.conf` belong together.** With only one of them new, `nginx -t` fails or the log lacks fields. In the web firewall of this kit a reload may not be enough: depending on how you replaced the file, the container still sees the old one. This is always right: `docker compose -f protect/waf/compose.yaml up -d --force-recreate`. The website is away for some seconds.
- **A new jail file needs its filters and all three action files** (`action-ai-agents-*.conf`). It also brings back the log path `/var/log/nginx/ai.json.log`. Behind our web firewall change it again (`docs/install-waf.md`, step 3). Then `fail2ban-client -t && fail2ban-client reload`, and look at `ai-block`: it shows jails that only watch.
- **`app-port.nft`: is your own nginx, Apache or HAProxy on this server?** Then its user must be in `APP_USERS`, or the website stops at once. Try it with the way back of two minutes that stands at the top of the file.
- **`ssh_settings.py` goes back by itself after 5 minutes** if you do not run it again with `keep`. Leave your old connection open until a new login works.

## Go back

| What | How |
|---|---|
| Wazuh | `python3 tools/install_wazuh5.py --update --content FOLDER`. The tool shows this folder at the end of each update. It holds rules, decoders and monitors of the version before |
| Splunk | Put the old app folder back and restart Splunk |
| nginx, fail2ban, Falco, Suricata | Put your copies from step 1 back, test, reload |
| `app-port.nft` | `systemctl disable --now ai-app-port`. Then everybody on the server reaches the application directly again |

Go back with rules and files together: old rules do not know new log texts. Every test is in `docs/results.md`.
