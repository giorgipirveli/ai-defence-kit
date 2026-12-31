# Install in Splunk

> **First choose your own decoy names.** The names in this kit are public: an attacker knows them and leaves them alone, and anybody can raise false alarms with them. Run `python3 tools/set_decoys.py`, then again with your six names (folder, export, account, file, server name and key), and with your record numbers (`--records`). It changes every search at once. Then copy the app. See `decoys.md`.

**Tested in Splunk Enterprise 10.9.0.3.** The app now has 143 searches. 141 of them found exactly the right events among 4,030 made events, and Splunk's own schedule raised all 141 alerts. The other two, "Server or protection program has become silent" and "Log of a protection program sends nothing any more", need 25 minutes of silence. For the test we cut this limit to 60 seconds, and they found the right servers (`silence-alarm.md`). A scan gives one alert and not thousands: 1,829 groups (an address and a server, or a server and an account) raised 1,829 alerts, and later runs in the same hour raised no more. A new address or account in the same hour raised its own alert. We also loaded 27,784 real log lines of an attacked test server: Splunk found the same events as our own Python program, rule by rule (`results.md`, section 1). For nginx, the web firewall, Falco, Suricata, fail2ban, the block keeper, the session guard, the watchdog and the kernel we used real log lines and the settings in `tools/splunk_lab.py`. Windows, Microsoft Entra, AWS and `ai_auth` were tested with events that already had the field names in the table below. The three searches for Suricata name the visitor behind your own web server: 36 of 36 cases for this address were right. **Your data may use other names, and then a search finds nothing and shows no error.** So do the field check in step 2.

To repeat the test in a throwaway Splunk: `SPLUNK_ACCEPT=yes python3 tests/test_splunk_live.py`. This means that you accept Splunk's licence.

**Load:** switch on only the searches for logs that you have. 58 of them start every 10 minutes and 42 every 5 minutes, in the same minutes. After one day look at the Monitoring Console, "Scheduler Activity": the number of skipped searches must be 0. If it is not, move some searches to other minutes (`cron_schedule`).

1. Copy `rules/splunk/TA-ai-attack-agents` to `$SPLUNK_HOME/etc/apps/` and restart Splunk.
2. Open `default/macros.conf`. Copy it to `local/macros.conf` and point the macros at your own data:

| Macro | Data it needs | Main fields |
|---|---|---|
| `ai_web` | Web server or proxy logs. With the web firewall of this kit its log, `/var/log/ai-waf/ai.json.log`, and not also the log behind it | `src`, `dest`, `http_method`, `http_user_agent`, `uri_path`, `uri_query`, `status`. For the login rules also `http_content_type`, `sec_fetch_mode`, `sec_ch_ua`, `accept_language`. For the decoy account `user`, the login name of a Basic login (personal data), and `decoy` for the searches about the decoy key and the decoy record numbers. `acct` and `deny` only if your application sends them (`accounts.md`). The searches read `decoy`, `acct` and `deny` from the raw line, so a visitor cannot write them with `?decoy=x`. So the raw line must be the JSON line of our log format |
| `ai_web_script` | Built from `ai_web`: requests of programs, not of browsers. A browser without a window ("Headless" in its name) counts as a program. Change it only if your log holds the headers `Accept-Language`, `Sec-Fetch-Mode` and `Sec-CH-UA` under other names. Without these headers it uses the name of the program, and an attacker with the name of a browser is not seen | the same |
| `ai_process` | Process start events with the full command line, from Linux, Windows (Sysmon event 1) and macOS | `dest`, `user`, `process`, `process_path`, `parent_process_path`, `parent_process` (full command line of the parent) |
| | **Commands of auditd are not in it by themselves.** Splunk's list of source types names no data model for `auditd`. If you add these events yourself, give them the tags `process` and `report`. auditd has no parent program: take the rules "Protection switched off", "Logging stopped", "Firewall rules removed", "Program looks for the security monitoring" and "two or more section labels" only from Falco or Sysmon for Linux, or they raise false alerts. Prove this way with one command of your own | |
| `ai_file` | File creation events, and the Falco events "AISOC decoy file opened" and "AISOC script written in a web folder" | `dest`, `user`, `file_path`, `process_path`. Falco: `file_path` is `fd.name`. A file that was moved (`evt.type` begins with `rename`) has no `fd.name`: take `evt.arg.newpath` there, or uploads in PHP raise no alert |
| `ai_dns` | DNS queries | `src`, `query` |
| `ai_dns_servers` | The same, **only for your servers** | Add a filter, for example `src=10.1.0.0/16` |
| `ai_process_servers`, `ai_file_servers` | The same as `ai_process` and `ai_file`, **only for your servers** | Add the same filter to both, for example `dest IN (web1, db1)`. Without it every developer computer with an AI assistant raises alerts |
| `ai_ids` | Suricata alerts. Behind your own web server the searches take the visitor from the header, and `packets_from` shows the address of the packet. Conditions and test: `install-wazuh5.md`, "Suricata behind your own web server" | `src`, `dest`, `signature`, and for the visitor `http.xff` and `in_iface` as in `eve.json` |
| `ai_firewall` | Kernel lines of nftables with the text `egress-blocked`, `egress-blocked-container`, `egress-blocked-cloud-keys` or `app-port-blocked` | `host` (the server), `src`, `dest`, `dest_port`. The macro reads the user number from the line (`UID=`) |
| `ai_waf` | **Raw lines** of `/var/log/ai-waf/ai.json.log`, or the error log of an own nginx with ModSecurity 3 | The macro reads them from the line. Do you send both? A refusal is still counted once. "Administrator key used from outside" needs the error log, and the marks in the two rules (`close-admin-access.md`, step 3) |
| `ai_ban` | Raw lines of `/var/log/fail2ban.log` | The macro reads them from the line |
| `ai_guard` | Raw lines of `/var/log/aisoc-session-guard.json` | The macro reads them from the line |
| `ai_keeper` | Raw lines of `/var/log/ai-block-keeper.log` and `/var/log/fail2ban.log` | The macro reads them from the line |
| `ai_watchdog` | Journal lines of the program `ai-watchdog`, and the sign of life of the server (`silence-alarm.md`, step 1) | The macro reads them from the line |
| `ai_logs` | The log files that normally always get new lines: web server, web firewall, Falco, Suricata, fail2ban, block keeper. For the search "Log of a protection program sends nothing any more". It goes into `tstats`, so only `index`, `host`, `source` and `sourcetype` may stand here | none, only the time of arrival |
| `ai_falco_login` | Raw JSON lines of Falco with `protect/falco-ai-agents.yaml` (in a folder that other users cannot read, `docs/ssh-inside.md`: it holds the name of your decoy account). The line `Falco internal: syscall event drop` comes from the same file | The macro reads them from the line |
| `ai_auth` | Login events | `src`, `dest`, `user`. For guessed SSH passwords also `action` (`failure`) and `app` or `process` (begins with `sshd`) |
| `ai_azure` | Microsoft Entra sign-in logs | `userPrincipalName`, `authenticationProtocol`, `status.errorCode` |
| `ai_azure_log` | Azure key vault (AuditEvent) and activity log (Administrative) | The macro reads the JSON as Azure writes it. More: `cloud.md` |
| `ai_aws` | AWS CloudTrail | The macro reads the JSON as AWS writes it |
| `ai_kube` | Audit log of Kubernetes | The macro reads the JSON as the API server writes it |

   **Field check:** search for each macro and look at its fields, for example `` `ai_web` | head 20 | table src dest http_method http_user_agent uri_path uri_query status decoy ``. Every column must have values, only `decoy` is normally empty: only our nginx log format writes it, and only when somebody sends the decoy key or asks for a decoy record number. If one is empty, map your field to this name first.

   **Moved files.** Falco names a file that was moved in other fields. For `ai_file` write this line in props.conf, or you do not see a web script or an SSH key that was moved to its place: `EVAL-file_path = coalesce(nullif('output_fields.fd.name',"null"), if(match('output_fields.evt.arg.newpath',"^/"),'output_fields.evt.arg.newpath',null()), nullif('output_fields.fs.path.target',"null"))`

   **The field `host`.** Our web logs have a field `host`, the name of the website. Splunk adds it to its own field `host`, the server, so `host` holds two values. For `ai_web` write `EVAL-dest = mvindex(host,0)` in props.conf, not `EVAL-dest = host`. Otherwise one request appears in two rows.

   **Long lines and odd bytes.** Without these settings an attacker can hide from Splunk, and Splunk shows no error in the search. Use one block for each source type of nginx, the web firewall and Falco:

   ```
   # props.conf. For NO_BINARY_CHECK also on the forwarder that reads the file
   [YOUR_SOURCETYPE]
   KV_MODE = json
   TRUNCATE = 100000
   NO_BINARY_CHECK = true
   ```

   | Setting | Without it (measured) | With it (measured) |
   |---|---|---|
   | `TRUNCATE = 100000` | Splunk cuts a line after 10,000 bytes. **Falco** writes the time and the name of its rule at the end of the line. A cut line loses both, so there is no alert, and Splunk files the line under a wrong time. **Web firewall:** `ai_waf` reads the end of the line, so a refused request does not count | Lines up to 99,000 bytes are complete, with the right time, and every macro sees them |
   | `KV_MODE = json` | Only the command `spath` in our macros reads the fields, and it stops after 5,000 bytes. A longer line of Falco or of the session guard can raise no alert | Splunk reads the fields to the end of the line. **The limit of 5,000 bytes does not count here** |
   | `NO_BINARY_CHECK = true` | **Splunk leaves out the whole log file as long as more than 10% of its bytes are no valid text.** Only its own log (`splunkd.log`) says so: "due to: binary" | 1,000 of 1,000 such lines arrived |

   **How long is the delay without `NO_BINARY_CHECK`?** nginx writes such bytes from a visitor into the log as they are. Splunk reads the file only when enough ordinary lines have followed. Nothing is lost, but the alerts come late, and an attacker who goes on sending such bytes keeps the file hidden. **So this setting is not optional.** This concerns a file that Splunk opens anew: after the log rotation, or after a restart of Splunk. A file that it already follows was read without a gap. Letters outside of ASCII are valid text and do no harm.

   You cannot set `KV_MODE = json`? Then write this into `limits.conf` on the search head and restart Splunk. It counts for the whole Splunk, so ask your administrator. We tested both values together:

   ```
   [spath]
   extraction_cutoff = 100000
   [kv]
   maxchars = 100000
   ```

   Two searches report long fields themselves. "Field too long for the rules" reports every web line from 5,000 bytes, also a cut one. "Command line too long for the rules" did **not** see a cut Falco line from 10,300 bytes on: only `TRUNCATE` helps there.

   **Our test used one single Splunk server.** Do you have a separate forwarder or indexer, or Splunk Cloud? Then send one long line through it and look if its end arrives.

3. Run each search over the last 30 days. Look at every hit. Exclude known API clients, monitoring systems (above all those that read `/metrics` or `/actuator`) and shared office addresses. Write the accounts of your own jobs into `OWN` in `tools/build_splunk.py` and into the list `own` in `tools/build_sigma.py`, and the **exact** text of your jobs over SSH and with `docker exec` into the lists `JOBS_SSH` and `JOBS_CONTAINER` there. Then build again.
4. **Take away the limit of 500 alerts. Do this before you enable the searches.** By default Splunk raises at most 500 alerts for one run of a search. **It then keeps back the others for an hour too, without an alert and without a message.** So an attacker who comes from more than 500 addresses at once can hide the others. Measured: 1,202 addresses in one run gave 500 alerts, and the next run kept back all 1,202.

   Write this into `limits.conf` on the search head and restart Splunk:

   ```
   [scheduler]
   max_per_result_alerts = 0
   ```

   **It counts for the whole Splunk, not only for our app.** So the app does not set it, and your administrator must decide. Measured with this setting: 1,200 new addresses in one run gave 1,200 alerts. Send them to one place that puts them together, not as 1,200 mails (`send-alarms.md`, "Splunk").

   Is it set? This command on the search head must show `max_per_result_alerts = 0`. No search of the app checks it for you:

   ```
   $SPLUNK_HOME/bin/splunk btool limits list scheduler | grep max_per_result_alerts
   ```

5. Enable the searches one at a time. **All are disabled when you install the app.** Each one alerts at most once an hour for the same source, for example for one address and one server. The searches about stopped protection and removed blocks need the parent program: its path and its command line (`parent_process_path` and `parent_process`). Without them you get many false alarms. A scan of a thousand pages gives one alert, with the first ten pages in it. Want to see every event? Run the search by hand, without the part from `| fillnull` on.
6. Send the alerts to people. The searches send no message themselves: `send-alarms.md`, "Splunk".

Leave out what you do not have. A search without data finds nothing and does no harm.

**Did you choose your own decoy names?** If not, go back to the top of this page. `python3 tools/set_decoys.py` without any option names every example that is left, and Splunk does not warn you.
