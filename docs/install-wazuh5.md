# Install on your own Wazuh 5 server

The script `tools/install_wazuh5.py` loads our content through the Wazuh API.

**What was tested**

- This version ran on Wazuh 5.0.0 in a lab with one server, with the `admin` user: dry run, load, go live, remove, load again. We started it from the unpacked release package.
- After that, real events from a real agent raised every alert (`results.md`).
- It is made for one Wazuh server. Do you have a cluster, or a server that already holds content from other people? Then use a test server first.

## What it adds

| Object | Number | Name |
|---|---|---|
| Integration | 1 | `ai-attack-agents` |
| Decoders and rules | see dry run | inside the integration |
| Detectors | 5 | `ai-attack-agents-cloud` for AWS, Azure and Kubernetes (`cloud.md`), `ai-attack-agents-web` for websites, `ai-attack-agents-network` for the network, the web firewall and the blocks, `ai-attack-agents-server` for programs and files on a server, `ai-attack-agents-windows` for Windows computers, and for commands that Wazuh collects itself on Linux servers ("Servers without Falco") |
| Monitors | see dry run | see dry run |

It also sets the root decoder of your policy, if you have none.

**Why five detectors?** Wazuh 5.0.0 takes at most 50 rules in one detector, and at most 10 detectors. All five must be switched on.

Source: `docs/ref/modules/ruleset-management/configuration.md` in the plugins of the Wazuh indexer, settings `plugins.security_analytics.max_rules_per_detector` and `plugins.security_analytics.max_detectors`.

## Before you start

**1. Check the package and unpack it.** How to check it: `README.md`, "Is this package unchanged?". Unpack it into a new folder that only you can read (`chmod 700`): after step 2 it holds your own decoy names.

**2. Change the example decoy names.** **Do not skip this step.** It needs PyYAML: `apt install python3-yaml` (Red Hat: `dnf install python3-pyyaml`). They are public: attackers know them and leave them alone, and anybody can raise false alarms with them. The installer does not stop if you forget it. Do this first, in the folder of the kit:

```
python3 tools/set_decoys.py
```

This only **suggests** new names. Run it again with your names. This changes all rules and filters:

```
python3 tools/set_decoys.py --folder NAME --export NAME --account NAME --file NAME --host NAME --key NAME
python3 tools/set_decoys.py --records N,N,N --records-at /orders       # numbers that nobody owns, see decoys.md, part 3
```

Do you want to take the changed kit to another computer? `python3 tools/make_release.py --internal` packs it again. This package holds your private names: never hand it out.

**3. Set the connection.** You need Python 3.10 or newer and the root CA file of your Wazuh indexer: the person who installed Wazuh has it. Run the installer on the Wazuh server itself, or on the computer of an administrator that may reach port 9200. No other computer should reach this port (`any-model-checklist.md`, door 17).

```
export WAZUH_URL=https://your-indexer:9200
export WAZUH_USER=admin
export WAZUH_CA=/path/root-ca.pem
```

The script asks for the password. For automatic runs, set `WAZUH_PASSWORD`.
The certificate is always checked. If you connect by another name or through a tunnel, set `WAZUH_TLS_NAME` to the name in the certificate.
The script never follows a redirect, because the password would go to another address.

## Steps

**1. Dry run.** This changes nothing.

```
python3 tools/install_wazuh5.py
```

Look at the line about monitors. **Wazuh 5.0.0 allows only 10 monitors.** Our counting monitors and your own monitors share these places, and blocking needs one more. **On a new server our 10 monitors fit exactly.** If only blocking has no place, the script says so and goes on: go to step 3. If there is no room for ours, the script shows it here, and nothing is changed. Then do step 2.

**2. Make room for the monitors.** You need this only if you have monitors of your own, or want automatic blocking. There are two ways:

- Your Wazuh administrator sends the command that the dry run shows, in the dashboard under Dev Tools. The number is: monitors in use, plus ours, plus 10.
- Or add `--raise-monitor-limit` in step 4, or to `--update`. Then the script sends the same command first, and checks the answer.

The script never changes this setting without the option. The setting stays after a restart and after `--uninstall`. More monitors need more memory, see step 8. Tested on our own small Wazuh indexer 5.0.0: a new server with the standard limit takes all 10 monitors and 3 detectors. With too few places the script stops before its first change and names the right number. On our test server the raised setting survived two restarts. The option `--raise-monitor-limit` was tested with a stand-in server: look at the line that it prints.

**3. Load into the test space.** Nothing is live yet. One sample event is tested. At least one rule must match.

```
python3 tools/install_wazuh5.py --to test
```

**4. Go live.**

```
python3 tools/install_wazuh5.py --to live --resume
```

**Optional: one more alarm.** "Behaviour of an automated attacker that adapts" looks for a program that is refused in several ways and still goes on, whatever tool or model it is. It is not installed by itself, for three reasons: it needs one more place for a monitor, its level is only medium, and in 3 of 4 recorded attacks it came with the last request. Read `results.md`, "An attacker that adapts", first. Then add `--behaviour-alarm` to the command. You can also do this later, with `--to live --resume --behaviour-alarm`. `--uninstall` removes it too.

**Optional: an alarm for each account.** "One account asked for 3+ different records of somebody else in 24 hours" counts for the account and not for the address, because an attacker can change the address with every request. It works only if your application sends two headers (`accounts.md`). It needs one more place for a monitor too. Add `--account-alarm` to the command, now or later with `--to live --resume --account-alarm`. The indexer of Wazuh 5.0.0 calculated it correctly for four accounts. **Test the whole way once on your server:** ask for three records of somebody else with one test account. The alarm must come.

**Optional: an alarm for one attacker with several addresses.** Every limit counts for one address, so a blocked attacker who comes back from a new address starts at zero. "One attacker with several addresses" counts different addresses with signs of an attack in 30 minutes, and groups them by what stays the same: the network (/24 for IPv4, /64 for IPv6), the name of the program, or the account. It needs one more place for a monitor. Add `--many-addresses-alarm` to the command, now or later with `--to live --resume --many-addresses-alarm`. The signs come from the web firewall, the closed folders and the decoys of this kit, and from refused SSH logins: Wazuh reads those by itself if the agent sends `/var/log/auth.log` (Red Hat: `/var/log/secure`). Four addresses of one network with a refused SSH login in 30 minutes are enough. Numbers: `results.md`, "One attacker with several addresses". What to do then: `protect/playbook.md`.

**Optional: an alarm for a program that counts through the records.** An attacker with an ordinary login asks for `/api/orders/1`, `/2`, `/3`, and so on. Every single request looks harmless. "A program read 10+ different pages with a number from one address in 10 minutes" sees the row. In 7.98 million requests to ordinary websites one address did this. It needs one more place for a monitor. Add `--records-alarm` to the command, now or later with `--to live --resume --records-alarm`. It reads the path only: numbers behind a question mark (`?id=1`) are not seen. **Not for a public website for data:** programs read it this way all day long.

To do steps 3 and 4 together, use `--to live` without `--resume`.

**5. Send logs.** The decoders read these formats:

| Source | Setup |
|---|---|
| nginx, one JSON event per line, `/var/log/nginx/ai.json.log` | `protect/nginx-ai-agents.conf`. Format `json` |
| Web firewall of this kit, `/var/log/ai-waf/ai.json.log` | `docs/install-waf.md`. Format `json`. Send this file **in place of** the log of the nginx behind it, or every request counts twice |
| Own nginx with ModSecurity 3: its error log, `/var/log/nginx/error.log` | Only if you do not use the web firewall of this kit. Format `syslog`. **Only this log can raise the alert "Administrator key or administrator login used from outside"**, and only with the marks in the two rules (`close-admin-access.md`, step 3) |
| fail2ban, `/var/log/fail2ban.log` | Format `syslog` |
| Block keeper, `/var/log/ai-block-keeper.log` | `docs/block-keeper.md`. Format `syslog` |
| Watchdog `ai-watchdog`, system journal | `docs/install.md`, step 7. Format `journald`, see the third line below |
| Session guard, `/var/log/aisoc-session-guard.json` | `docs/ssh-inside.md`. Format `json` |
| Falco, one JSON event per line | `protect/falco-ai-agents.yaml`. Format `json`. The file holds command lines and the name of your decoy account, so close its folder for other users: `install -d -m 750 /var/log/falco`. Fill the lists `aisoc_app_ports` and `aisoc_own_addresses` |
| auditd, `/var/log/audit/audit.log` | For servers without Falco, see "Servers without Falco" below. Format `audit`, **not** `syslog` |
| Suricata, `eve.json` | Alerts and DNS. Format `json`. Two signatures watch the way between web server and application. They need `lo` too: `suricata -i eth0 -i lo -k none --set 'vars.address-groups.HOME_NET=[YOUR-NETWORKS,127.0.0.0/8,::1]'`. **Without 127.0.0.0/8 in `HOME_NET` 7 signatures for web requests see nothing on `lo`.** Whom a finding names: see "Suricata behind your own web server" below. The signatures in `rules/suricata/ai-services.rules` watch nobody until you name your servers in `rules/ai-services.yaml`, line `servers` |
| nftables, kernel log | `protect/nftables-egress.nft`, `protect/nftables-local.nft`, `protect/waf/app-port.nft`. Format `syslog` |

For each file, add one line to `/var/ossec/etc/ossec.conf` of the agent, inside `<ossec_config>`, and restart the agent with `/var/ossec/bin/wazuh-control restart`. **Never use `systemctl restart wazuh-agent`:** it stops the agent first, and with any mistake in `ossec.conf` it does not start again. **Without its file a rule stays silent and shows no error:**

```
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/ai-waf/ai.json.log</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/var/log/fail2ban.log</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>journald</log_format><location>journald</location><filter field="SYSLOG_IDENTIFIER">^ai-watchdog$</filter></localfile>
```

**Keep `<only-future-events>no</only-future-events>` in each line.** Without it the agent never reads what was written while it was stopped. See "So that Wazuh loses fewer events".

### Servers without Falco

Wazuh collects commands in two ways of its own. 13 of our rules read them too. You need no new detector and no new monitor.

| | auditd | List of running programs |
|---|---|---|
| What you do | Install `protect/session-commands.rules` and add the line below | Nothing. The Wazuh agent sends it, once an hour |
| What it sees | Each program start that your audit rules record. Our file: everything after a login | **Only what runs at that moment.** A command of one second is almost never seen |
| Good for | AI agents, attack tools, commands in the style of an AI agent | Long runs: an AI agent, a model server, a long scan |
| Fields | Command line, program, login account. **No parent program, no container** | Command line. **No account, no program path, no parent program, no container** |

```
<localfile><only-future-events>no</only-future-events><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile>
```

**This does not replace Falco.** 10 rules stay silent here, because they must know which program started the command: AI-style commands over SSH, from a web service or in a container (also with section labels), scripts sent over SSH, AI tools started by a script or service, protection or logging stopped, firewall opened, and the search for your security monitoring. Without the parent program they would find nothing, or raise false alerts at each update. Rules about files and the rule for very long commands need Falco too.

- **The list of programs gives a finding, but not every alarm.** The two alarms that count commands ("AI agent is driving a shell", "AI attack-style comments") count for each account, and the list has no account. auditd has it.
- **Falco and auditd on one server:** there are two findings for one command, but the alarms count it once.
- **Falco and the list of programs:** if the program still runs when the next list is made, there is a second finding, up to an hour later. For a rule of the level high this can be a second alarm.
- **Sysmon for Linux** goes to the same index, so the same 13 rules can read it. Prove it with one command of your own.
- **A program that already runs when you install the agent is not reported.** Wazuh takes the first list as the normal state.
- **Do not make the interval of the list much shorter.** The setting `<interval>` of `syscollector` is one setting for everything: packages, ports, accounts and services are read again each time too. The chance to see a program that runs 1 minute is about 2% with one hour, and 20% with five minutes. A program of one second: 0.03% and 0.3%. auditd sees all of them. If you have neither Falco nor auditd, 10 or 15 minutes is a fair value. Then look at the load of the server.

**Suricata behind your own web server: who was it?** On `lo` every request comes from 127.0.0.1. The visitor stands only in the header `X-Forwarded-For`. Our decoder takes the address from there, but only if all of this is true:

- The packet comes from this computer (127.0.0.0/8 or ::1), and Suricata saw it on `lo`.
- The header holds exactly one correct address. **A list is never believed:** then the web server only adds to the header, and the first part comes from the visitor.

The event then has the visitor in `source.ip`, the address of the packet in `source.nat.ip`, and the tag `address-from-header`. In every other case `source.ip` stays the address of the packet.

**Your web server must REPLACE this header.** Without this line nginx hands over what the visitor wrote, and anybody can choose the address in your findings:

```
proxy_set_header X-Forwarded-For $remote_addr;
```

**Test it** from an outside address that may be blocked for some minutes, because the name `ARTEX-Assessment` raises alarms on purpose:

```
curl -s -o /dev/null -A ARTEX-Assessment/1.0 -H 'X-Forwarded-For: 203.0.113.5' https://YOUR-SITE/
```

Then look at the finding "Suricata reported a strong sign of an attack":

| It names | Meaning |
|---|---|
| Your address | Right |
| 203.0.113.5 | **Your web server believes the visitor.** Add the line above at once |
| 127.0.0.1 | Your web server adds to the header (`$proxy_add_x_forwarded_for`) or does not set it. Use the line above |
| The address of a proxy or a container | The packet did not come over `lo`. Look for `xff` in `event.original`. The **last** address there comes from your own proxy, the ones before it from the visitor |
| No finding | Suricata does not watch `lo`, or `HOME_NET` does not hold 127.0.0.0/8 |

- The web firewall of this kit (`protect/waf`) runs in a container with an own address, and its image adds to the header. So its visitors are **not** resolved: the fourth line of the table.
- Behind a load balancer nginx must first know the real visitor: part 0 of `protect/nginx-ai-agents.conf`.
- **A program on the server itself can write any address into this header.** So before you block an address with the tag `address-from-header`, look for the same request in the web log. The web log takes the address from the connection. Our own block through Wazuh (`tools/enable_blocking.py`) never starts because of a Suricata finding.
- **Signatures that count see all visitors on `lo` as one.** "5 requests" can come from five visitors, and the finding names only the last one. The decoy key (9100041) is reported once an hour, so a second visitor in this hour is not reported.

**Does the server give away files?** Three signatures read the **answers** of your web server. This is the most important sign of all, because it says that an attack **worked**:

| Signature | It finds | Alert |
|---|---|---|
| 9100018, 9100019 | The first line of `/etc/passwd`, readable or as base64. An attacker who can read files of a server nearly always tries this file first | "Server gave away a system file" (**high**) |
| 9100020 | A private key | "Suricata reported a weak sign ..." (medium), because some websites give out keys honestly |

- **Suricata must see the answers without encryption.** On one computer this is `lo`, with the command in the table above. Do you use the web firewall of this kit? Then add its network: `-i ai-waf`. Between two computers with TLS it sees nothing.
- **Answers can be packed.** Suricata 8 unpacks gzip, deflate and br. Suricata 7 cannot unpack br (we tried both). This line in nginx makes the application send everything unpacked, and nginx can still pack it for the visitor (`gzip on;`): `proxy_set_header Accept-Encoding "";`
- **Suricata reads only the first 100 KB of an answer.** To change this: `response-body-limit` in `suricata.yaml`. More costs memory.
- **Test it.** Write `root:x:0:0:test` into a page that only you know, open it through your website, and delete it. The alert must come within some minutes.
- **Who was it?** In an answer the server is the source and the visitor is the destination. On `lo` our decoder puts the visitor into `source.ip`, as above. In all other cases look in the web log for the same second.
- **Does your website explain Linux?** Then such lines are honest. Exclude this server in `threshold.config` of Suricata: `suppress gen_id 1, sig_id 9100018, track by_src, ip ADDRESS`. In our count 2 of 2,369 HTML pages of an ordinary computer hold such a line, both documentation, and none of 12,792 scripts.
- **Not seen:** other files (settings of the application, `win.ini` and other files of Windows), a file that is changed before it is sent (turned around, encrypted, in a picture), and an answer that the application sends to another server.

**Before you go live, name your own programs.** Otherwise they raise alerts on the first day:

- Developer computers with an AI assistant. The alerts "AI agent program started on a server", "AI coding agent used on a server" and "Program that runs a language model started on a server" are only for servers. Do not send the Falco log of developer computers. Or take the rule "AISOC AI agent or model server" and the words "aisoc_agent_folder or" out of their copy of `protect/falco-ai-agents.yaml`.
- Accounts of your own jobs (deployment tests, monitoring): list `OWN` in `tools/build_wazuh5.py`, and the list `own` in `tools/build_sigma.py`. Then run `build_sigma.py` and `build_wazuh5.py`.
- Your own jobs that send commands over SSH or with `docker exec`: put the **exact** text of each command into the lists `JOBS_SSH` and `JOBS_CONTAINER` in `tools/build_sigma.py`. Copy it from `process.command_line`. A part of the text does not work, and this is on purpose: nobody can hide behind the list with one more word. In public projects, 15 of 187 have a deployment script that raises "AI-style shell command sent over SSH".
- Your monitoring that reads `/metrics` or `/actuator`: exclude its address in the rule "Script client read files that are usually not public". Only Prometheus on `/metrics` is left out already.
- Addresses where people log in to your application: `docs/admin-logins.md`.

The web log has a field `user`: the login name of a Basic login. This is personal data, like the address of the visitor.

**Wazuh 5 compares capital letters exactly.** For an attacker `%2F` is as good as `%2f`. So our decoders write the web path, the parameters, the browser name, the content type and the DNS name in small letters, and our rules expect that. **Search for these fields in small letters too.** The line as it was sent is in `event.original`. If you write your own decoder for web logs, do the same with `lowercase(...)`.

**Wazuh 5 does not see long texts.** It stores the event, but it does not index a field above **4,096 characters**. For the parameters of a web address (`url.query`) the limit is **2,083**. No rule and no monitor finds such a field, and Wazuh shows no error. Wazuh knows this limit and describes it in public ([pull request 1575](https://github.com/wazuh/wazuh-indexer-plugins/pull/1575)). nginx accepts addresses of about 8,000 characters. So a long text can hide an attack from the rules, and we saw this on a running server. **Our decoders repair it. The rules of Wazuh itself and your own ones still have this gap:** compare with the alerts of the web firewall, which reads the whole address. Our decoders store long fields in pieces of up to 1,000 characters. Every text of up to 500 characters stands whole in one piece, so the rules see it again. Two low alerts tell you that it happened: "Field too long for the rules" and "Command line too long for the rules".

- What a search for the whole field shows is now a list of pieces. The whole line is in `event.original`.
- Your own decoder needs the same. Copy the steps with `regex_extract_all` from `decoder/ai-web/0`.
- The Wazuh agent cuts very long lines. Then the event is lost. The log format in `protect/nginx-ai-agents.conf` keeps lines below that. **After an update of the kit copy this file too, and reload nginx.**
- **What remains:** programs that record commands have limits of their own. The end of a very long command may be in no log at all. Two things help: the outbound filter `protect/nftables-egress.nft` stops the command in most cases, and the alert "Command line too long for the rules" tells you to look on the server. Suricata sees the whole address and all headers, but only the beginning of a long request body. So limit the size of a request in nginx (`client_max_body_size`), and raise `request-body-limit` in `suricata.yaml` to the same value if your server has enough memory.

**A rule can be too long as well.** Wazuh refuses a query above **32,000 characters**, and the detector writes about 46 to 54 characters behind the name of the field in every comparison. A rule with some hundred words becomes too long. It stays in the list and looks switched on, but it never runs. Only the log of the indexer says it, every minute: `Query string length exceeds max allowed length`. `tools/build_wazuh5.py` counts the length of every rule and stops above 28,000. You do not need to raise a limit. Wazuh knows this and calls it a wanted protection of the server ([pull request 1793](https://github.com/wazuh/wazuh-indexer-plugins/pull/1793), November 2026). For your own rules: write a list of words as one pattern (`|re: "word1|word2"`), but only for words that may stand anywhere in the text. In a pattern, capital letters count. To look for the fault on your server: `docker logs YOUR-INDEXER 2>&1 | grep -c "exceeds max allowed length"`. The number must not grow after the update.

**Prove that every rule runs, on a test server.** `tests/test_rules_live.py --live` sends harmless made events, at least one for each rule, and compares the findings with what must come. It takes about two minutes. **It raises real alarms, so never use it on a server that protects something.** On our test server all 98 rules were right: 918 of 918 expected findings from 1,167 events, and none too many. Then look once into the log of the indexer for refused queries:

```
grep "Query string length exceeds" /var/log/wazuh-indexer/*.log        # no line must come. In a container: docker logs NAME-OF-THE-INDEXER 2>&1 | grep "Query string length exceeds"
```

**Windows computers:** decoders of Wazuh itself read their events. So a very long Windows command is not seen by any rule. They also keep every letter. Our Windows rules hold the usual spellings in small and in capital letters, not every mixture, and the DNS rules for Sysmon only small letters. **So on Windows a silent rule proves nothing.** Do not rely on these rules alone: allow only known programs there (AppLocker or App Control for Business), and block AI services at the border (`docs/ai-models-inside.md`).

**6. Send the alarms to people.** The monitors create alerts, but they send no messages: at night nobody sees them. `send-alarms.md` shows how to send them to e-mail, Slack, Teams, and a ticket or on-call system. `tools/send_alarms.py` writes the actions for you. **Do you do it by hand? Do not keep the default setting of the dashboard.** It sends a message every minute as long as an alarm is open.

**Wazuh 5.0.0 deletes an alarm as soon as it is over.** For "High finding" that is about 10 minutes after the event. In the morning the list of alarms is empty, although something happened at night. The findings stay, but nobody told you to look. So do two things: send the alarms to people, and keep the closed ones. For the second one add `--keep-closed-alarms` to the installation or to `--update`, or run it later:

```
python3 tools/install_wazuh5.py --to live --resume --keep-closed-alarms
```

It sends one setting, `{"persistent": {"plugins.alerting.alert_history_enabled": true}}`, and checks the answer. Closed alarms then stay in the list with the state "Completed", by the default of Wazuh for 60 days. They hold addresses and account names: tell your data protection officer. The setting stays after `--uninstall`. **Way back:** the same command under Dev Tools with `null` in place of `true`. Tested on a running Wazuh 5.0.0: without the setting the list held no closed alarm at all, with it the alarms of a live attack stayed there after their end.

**Findings are for searching, monitors are for alarms.** Wazuh makes one finding for each event and rule: in our lab 79 requests within seven seconds gave 222 findings of three rules, and only two alarms: "Web firewall refused 5+ requests from one address in 10 minutes" and "High finding" (the second one calculated).

**The counting monitors are a help, not a protection.** They compare only a part of each command, and they count for each address, account or server. An attacker who works slowly or from many addresses can stay below their limits. One exception: with the web firewall and fail2ban of this kit, 5 refusals within 24 hours raise an alarm too (`install-waf.md`, "Slow attackers"). The rules, the closed doors and the outbound filter do not count.

**One finding of the level high is enough for an alarm.** The monitor "High finding: decoy used, administrator login refused, attack tool or lifted block" watches all 38 rules of this level, and logins with the decoy account. You get one alarm for each rule, server and address. The first part of its group is the name of the rule: look for this name in `protect/playbook.md`. The second part is the server, with number and name, for example `003:web1`. **Give this monitor an action first.** Tested on our test server: one request for a decoy path, alarm after 107 seconds.

- It does not report high findings of Wazuh itself, for example missing updates.
- Findings of the levels medium and low raise no alarm of their own. Some of them are counted by the other nine monitors.
- A finding has the time of its event (60 of 60 findings that we compared). If the event reaches Wazuh more than about 9 minutes late, this monitor does not see it. The finding is still there. After a failure of the agent or the server, look at the high findings yourself.

**Then the silence alarm.** An attacker with root can stop Falco or the agent, and then no rule sees anything more. `silence-alarm.md` shows how another computer tells you. It needs no place for a monitor.

**7. Watch the storage.** Wazuh gives every event to each active space.

- Every event that our root decoder accepts is stored in `wazuh-events-v5-security`. With our nginx format, this means every web request.
- If your other content accepts the same event, it is probably stored twice.
- By default, Wazuh starts a new index at 20 GB per shard and deletes the old one 1 hour later. So more events mean a shorter history, also for your other security events.

Compare the size of this index before you go live and one day later. These facts come from the source code of Wazuh 5.0.0.

**8. Give the indexer enough memory.** With only 1 GB of Java memory, the Wazuh of our lab refused 1,089 requests during an attack. Events were still stored, but the refused searches included calculations that our counting alarms use. Such an alarm can come late.

- Keep the standard of Wazuh (2 GB) or more. Do not lower it.
- Look for refusals once a week, in the dashboard under Dev Tools:

```
GET _nodes/stats/breaker?filter_path=nodes.*.breakers.parent
```

`tripped` must stay at 0. If the number grows, give the indexer more memory. In our lab this alone was not enough. Then we also raised the limit at which Wazuh refuses. This needs no restart:

```
PUT _cluster/settings
{"persistent": {"indices.breaker.total.limit": "93%"}}
```

After that we saw no refusal in the next minute, before that 218 in about two minutes. This was a small lab. With too little memory a higher limit can stop the indexer, so add memory first.

## When the script stops

In these cases, nothing is changed:

| Message | What to do |
|---|---|
| Other changes wait in a space | Promote or undo them. A promotion also copies the policy, so we do not mix yours with ours. |
| You already have a root decoder | A space has only one. Add our decoders under yours by hand. |
| The integration already exists | Use `--resume` to finish, `--update` to replace a live version, or `--uninstall`. |
| The server allows 10 monitors and has ... | Step 2 above |
| Certificate not accepted | Check `WAZUH_CA` and `WAZUH_TLS_NAME`. |
| The version is not 5.0.x, or it is unknown | Try it on a test server with the same version. Then add `--untested-version`. |

A redirect can also come in the middle of the work. Then `WAZUH_URL` points to a load balancer or another service. Set it to the indexer itself.

If loading fails, the script removes our objects from your draft space again.
If going live fails, fix the cause and use `--to live --resume`.
If the connection breaks, start with a dry run to see the state.

## Remove

```
python3 tools/install_wazuh5.py --uninstall
```

The script lists our objects and asks first. After your answer it checks everything again. If somebody changed something in the meantime, it stops. In scripts, add `--yes`.

- It removes only our integration, detectors and monitors. Your changes to them are lost, for example your own actions. **Did you switch on the daily test alarm? Run `python3 tools/send_alarms.py --remove --yes` first.** The uninstall does not remove it. Your notification channels stay.
- Old findings and alerts stay.
- It stops if your own rules, decoders or detectors depend on ours.

**The detectors.** Wazuh needs the detectors to be deleted before the rules. If the next step then fails, or if you press Ctrl-C, the script creates them again.

During this work, a copy of each one is in the current folder: `ai-attack-agents-detector-backup-<id>.json`. The script deletes the copies when they are no longer needed.

If you see **THE DETECTOR MAY BE MISSING**, act at once. The rules find nothing without it. The message shows the file and the command to create the detector by hand.

## Update


`--update` replaces an older version by the one in this folder. You do not need the old files.

```
python3 tools/install_wazuh5.py --update          # shows what will change, then asks
python3 tools/install_wazuh5.py --update --yes    # does not ask
```

How long it takes depends on what changed:

| What changed | Time, about |
|---|---|
| Rules or monitors only | 1 to 2 minutes |
| The rules are divided into other detectors | 4 minutes |
| Decoders and their rules together | 7 to 10 minutes. If the manager does not load the new decoders: up to 11 minutes, then the tool stops with a message |

Do not stop it, the waiting is needed. Do not use `--uninstall` for an update: then Wazuh loses all events of up to 2 minutes.

| Step | What happens | If it fails |
|---|---|---|
| 1 | Writes a copy of the old version to a new folder. Loads the new version into draft and test, and tries a sample event | The live rules were never touched |
| 2 | Copies the new rules to the live space, next to the old ones. Helper detectors use them. Then copies the new decoders and waits until every manager has loaded them. A manager looks every 2 minutes. If no decoder changed, there is no waiting | The old version comes back. **If the manager does not load the decoders, old and new rules both stay at work** (see "The update is not finished") |
| 3 | The detectors and monitors get the new version. New detectors are created | The old version comes back |
| 4 | Removes the helper detectors, the old text of changed rules, and everything else that the new version does not have | The new version is live. Run `--update` again |

The live space is never empty, and every rule always has a detector. If the new version divides the rules in another way, old and new detectors work together for 130 seconds. Alarms that you added to an old detector are copied to the new ones.

**When a decoder and its rule change together,** there are events of the old and of the new decoder for some time. Each needs the rule that fits. A detector looks only once a minute, and it uses the text that a rule has at that moment. So the tool keeps the old and the new text of such a rule at work side by side, until the last old event was checked. **In this time an alert can come twice,** and a monitor that counts alerts can start earlier. Rules that did not change do not come twice.

**What we measured**

| Test | Result |
|---|---|
| A stand-in server that loads decoders under the same condition as Wazuh 5.0.0, 100 updates at different moments | **None missed an event** |
| The same without the waiting for the manager | 62 of 100 updates missed events, one of them for 302 seconds. So do not stop the tool while it waits |
| Rules divided into other detectors, on an indexer of Wazuh 5.0.0. We wrote 738 events straight into the index during the update and the way back | Each event gave a finding. The update took 131 seconds, the way back 204 seconds |

On a large server, update at a quiet time. If an update fails and the old version comes back, some events of up to about 3 minutes may not be checked.

**Read the last line.** It must say `THE NEW VERSION IS ACTIVE`. After `STOPPED:` the text says which version is live. You can always run `--update` again. For scripts: the exit code is 0 if the new version is active, 3 if the update is not finished, and 1 after any other stop.

**What stays, what is lost:**

- Your own actions in our monitors stay, for example an e-mail, and also those of `tools/send_alarms.py`. This is also true when you go back to an old version. A monitor that you switched off stays off.
- If the new version no longer has a monitor, the actions in it are lost. The tool names them before it asks.
- Your changes in our rules are lost. A rule that you switched off is switched on again. The tool shows its name first.
- The tool does not touch rules, detectors and monitors of others. If one of them needs an old rule of ours, the tool stops before the first change and names it.

**To go back,** use the folder that the tool shows at the end:

```
python3 tools/install_wazuh5.py --update --content ai-attack-agents-before-20270115-142050
```

**An update needs room for monitors too.** The tool checks this before the first change, and also here you can add `--raise-monitor-limit`. See step 2 under "Steps".

**And it needs room for detectors and rules.** For some minutes there are up to 3 more detectors, and a second text of each changed rule. Wazuh 5.0.0 allows 10 detectors of your own and 200 rules in one space. The tool checks this first too, and names the setting to raise.

**If automatic blocking is on,** run `tools/enable_blocking.py` without options after the update. It shows if blocking still works.

### The update is not finished

`THE UPDATE IS NOT FINISHED, BUT NOTHING IS LOST` (exit code 3) means: the new decoders are on the server, but the tool did not see that the manager has them. **Old and new rules are both at work,** so every event is checked. An alert can come twice. The tool removes nothing old before the manager has the new decoders.

1. Look on every manager: `grep CM::Sync /var/wazuh-manager/logs/wazuh-manager.log | tail`. Good is `Successfully synchronized space 'custom'` with a time after the message. If there is nothing new, find out if the manager runs and if it reaches the indexer.
2. Run the same command again. It waits for the manager and finishes the update.

If the tool says that this user may not see the counters of the server, it can never see the manager. Then do step 1, and add `--manager-has-loaded` in step 2. Do not use this option without step 1.

**Why the tool waits so carefully.** Wazuh 5.0.0 has a fault. The manager loads a new version only if a checksum of the live space changed. But the server makes this checksum from the content of the draft space. So if new decoders go live a minute after the new rules, the checksum can stay the same, and the manager does not load them. The tool gives the policy a new date with the decoders. This changes the checksum. **If you promote your own decoders by hand in several steps, look into the log of the manager after the last step.**

### Make the manager load the decoders again

Did the manager miss new decoders, for example after a promotion by hand? Then do this once:

1. `python3 tools/install_wazuh5.py --update --load-again`. It makes every manager load the decoders again, also if nothing is new.
2. The changed rules did not check the events of some minutes. Find the time in the log of the manager: `grep CM::Sync /var/wazuh-manager/logs/wazuh-manager.log`. Take the first `Successfully synchronized space 'custom'` after the change. Check the 6 minutes before it again. If step 1 brought the first such line, check all minutes since the change. `tools/check_gaps.py` does not help here: the events are in Wazuh, only the check is missing.

### Check some minutes again

Wazuh checks an event only when it arrives. To check some minutes again, let the agent read these lines once more, from another file. Do not add them to the log file itself: fail2ban reads it too, and would count the requests twice.

On the web server, once:

```
touch /var/log/ai-again.json
chmod 640 /var/log/ai-again.json
```

Write this block into `/var/ossec/etc/ossec.conf` of the agent, then restart the agent:

```
<localfile><log_format>json</log_format><location>/var/log/ai-again.json</location><only-future-events>no</only-future-events></localfile>
```

Then copy the minutes, here 14:20 to 14:24. **Look at the time zone:** the log of the manager can be in UTC, your web log is in the time of your server.

```
grep -E '"time":"2027-01-15T14:2[0-4]' /var/log/nginx/ai.json.log >> /var/log/ai-again.json
```

The findings come within some minutes. **They carry the time of now,** the real time is in the field `event.original`. Rules that worked before find these lines a second time, so an alert can come twice. The same works for the logs of Falco and Suricata, with their own field for the time. For a log that is not JSON, such as `auth.log`, use `syslog` as format and another file.

## Check

Run the dry run again. It must show `detectors: 3 of 3`, and both monitor numbers must be the same, for example `monitors: 10 of 10`.

If a detector or monitor is missing, `--to live --resume` creates only what is missing.

## So that Wazuh loses fewer events

**Two default settings of Wazuh 5.0.0 lose events without a message.** Change both. Step 3 then finds what is still lost. We measured it in our lab, with 60 requests in each test, one a second:

| What stops | With the default | With our setting |
|---|---|---|
| The Wazuh manager | 20 of 60 lost, and 0 of 60 in a second test | 9 of 60 lost, and 0 of 60 in a second test |
| First the agent on the server, then Wazuh | 36 of 60 lost: every line from the stop of the agent to its new start | 0 of 60 lost |

**1. The manager: send more often.** It collects events in its memory and sends them every 20 seconds. At a stop, a restart or a crash it throws away what it has not sent. Write this line into `/etc/wazuh-manager/wazuh-manager-internal-options.conf` on the manager. If the line is already there, change its number (1 to 3600 seconds):

```
analysisd.indexer_flush_interval=2
```

**Check it before the restart.** With a wrong value the manager does not start:

```
/var/wazuh-manager/bin/wazuh-manager-analysisd -t; echo "end $?"
```

`end 0` is right. With a wrong value it names the line and prints `end 1`. Then restart the manager at a quiet moment. This restart can lose events too, so do step 3 afterwards. After an update of Wazuh, look if your line is still there.

- **Events can be found sooner:** after 4 to 7 seconds (six measurements). With the default it was 16 to 21 seconds (three measurements).
- **Losses get smaller, but they do not disappear.** The agent sends its lines in packages. The 9 lost requests were one package.
- **A large server needs its own measurement.** The indexer now gets more and smaller packages. In our small lab it refused none and used 72% of its Java memory. Look at `tripped` before and after (step 8 under "Steps"). If the number grows, take 5 or 10 seconds.

**2. Every agent: read later what was written while it was stopped.** The default of `<only-future-events>` is `yes`: the agent starts at the end of each log file and never reads the lines before. Write `<only-future-events>no</only-future-events>` into **every** `<localfile>` in `/var/ossec/etc/ossec.conf`, **also into the ones that were there before**, for example the one for logins. All examples of this kit have it. This command shows the entries without it. It must print nothing:

```
awk 'BEGIN{RS="</localfile>"} /<localfile>/ && !/<only-future-events[^>]*>[ \t]*no/ {sub(/.*<localfile>/, "<localfile>"); print}' /var/ossec/etc/ossec.conf
```

Entries with `<command>` do not need it. Then restart the agent with `/var/ossec/bin/wazuh-control restart`. The [reference of Wazuh](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html) names two limits:

- **If more than 10 MB of one file are waiting, the agent leaves them out.** An attacker can fill a web log on purpose. For large logs raise the limit, up to 2 GB: `<only-future-events max-size="500MB">no</only-future-events>`.
- **If the log file was changed (rotated) while the agent was stopped, the agent reads only the new file.** The rest of the old one is missing.

Lines that come later have the time of their **arrival** in Wazuh. The real time is in `event.original`.

**3. Look for what is still missing:** `tools/check_gaps.py`, after every stop and every hour. See the next section.

**Both settings do not help against an attacker who is administrator on the server.** This person can stop the agent, and then Wazuh sees nothing of this server until somebody starts it again. The same person can delete the lines before that. **So send the logs away in a second way too, at once:** with syslog to another computer, or with a second collector, for example the forwarder of Splunk. The server may only send there. It must not be able to read, change or delete anything there. This kit has no ready settings for it.

## After a stop of Wazuh

**When the Wazuh manager stops, the events of the last seconds can be lost, and Wazuh does not say so.** The section above says why, and how to make the loss smaller. Lines from the time without a manager are not lost if the agent goes on running: it sends them later.

This happened in our lab: 25 requests of an attack came shortly before a stop, and no event, finding or alarm showed them. How much is lost depends only on the moment.

**So compare the log files with Wazuh after every stop, restart, crash or update of the manager, and after every stop of an agent:**

1. Copy the log files that the agent reads from the server to the computer with this kit. **Keep their names**, and take the older files with them (`auth.log.1`, `ai.json.log.1`). They can hold passwords: copy them only over SSH, into a folder that only you can read, and delete them afterwards. Or run the program on the server itself.
2. Set the connection as in "Before you start", step 3. A user who may only read the events is enough.
3. Run it at least 3 minutes after the stop, with the name of the server in Wazuh:

```
python3 tools/check_gaps.py --agent web1 --from "2027-01-15 05:30" --to "2027-01-15 06:30" /root/log-copy
```

Without `--from` and `--to` it takes the last 24 hours. It only reads, and it changes nothing in Wazuh. An example of the answer, shortened, with invented addresses:

```
MISSING: 11 lines in 1 gap. They are in the log files, but not in Wazuh.

  2027-01-15 05:40:00 to 05:40:13  auth.log 1 of 1, egress.log 1 of 1, error.log 2 of 2, falco.json 2 of 2, nginx.json 5 of 5

Our rules would have found this in the missing lines (5 kinds of alerts, the most serious first):

  HIGH    Administrator key or administrator login used from outside
          1 x, address 203.0.113.7, 01-15 05:40:12, /ftp/../. First: error.log, line 6
```

**Treat each rule in this list like an alert:** look it up in `protect/playbook.md`. Nobody else will tell you about it.

| End | Meaning |
|---|---|
| 0 | Nothing is missing |
| 1 | Lines are missing |
| 2 | It could not check everything: no answer from Wazuh, a log file that it cannot read, an older file that is not there. **This does not mean that all is well.** The text says what to do |

**Every hour, by itself.** This also tells you when Wazuh does not answer at all. No alarm inside Wazuh can do that. Run it on the computer that gets the logs in the second way, **not on the server that it checks:** whoever takes over that server could read the password and switch the check off. Prepare it as root:

```
useradd --system gaps
install -d -o gaps -m 700 /var/lib/check-gaps
install -D -m 644 root-ca.pem /etc/check-gaps/root-ca.pem
install -m 600 /dev/null /etc/cron.d/check-gaps
groupadd --system -f ai-kit; usermod -aG ai-kit gaps; chgrp ai-kit /opt/ai-defence-kit; chmod 750 /opt/ai-defence-kit
```

The folder of the kit is closed for others. The group in the last line opens it only for the checks.

The user `gaps` must be able to read the logs, here in `/srv/logs/web1`. In Wazuh, make a user who may only read `wazuh-events-v5-*`. **Never use `admin` here.** Then write this into `/etc/cron.d/check-gaps`, with your own values:

```
MAILTO=you@example.org
WAZUH_URL=https://your-indexer:9200
WAZUH_USER=gaps-reader
WAZUH_PASSWORD=CHANGE-ME
WAZUH_CA=/etc/check-gaps/root-ca.pem
17 * * * * gaps cd /var/lib/check-gaps && python3 /opt/ai-defence-kit/tools/check_gaps.py --agent web1 --last 2 /srv/logs/web1 > web1.txt 2>&1 || cat web1.txt
```

- The last answer is always in `/var/lib/check-gaps/web1.txt`. **You get a mail only if something is missing or could not be checked.** The mail holds addresses, paths and names of rules, but no passwords and no whole lines.
- One line for each server, each with its own name, file and minute.
- The same gap comes in two mails, because each run looks at the last two hours.
- cron needs a mail program on this computer. **Test the way of the mail once:** write a wrong port into `WAZUH_URL`. After the next run a mail with `COULD NOT CHECK` must come.
- No mail can also mean that cron or the mail does not work. Look once a week at the date of `web1.txt`.

**What it does not tell you:**

- It looks only at lines that our decoders take, and at kinds of lines that Wazuh itself stored before from the same log file. The number of other lines is not shown.
- It does not calculate alarms that count, for example "5 refusals in 10 minutes".
- A line can be in Wazuh and still have no finding, because no rule looked at it. For this question take `--judged`, see the next part.
- If somebody deleted lines from the log file, it cannot know them. With the copy that left the server in the second way it finds them.
- Large logs need time and memory. 300,000 lines of nginx needed 30 seconds and 180 MB on our computer, without the time for reading them from Wazuh. Take a shorter time if you have more.

### Did our rules look at every event?

An event can be stored in Wazuh, and still no rule looked at it: a detector was switched off, the Wazuh indexer stopped in the middle of its work, or it had too little memory. Wazuh raises no alarm then. This command calculates for each stored event which of our rules must find it, and looks if Wazuh has these findings:

```
python3 tools/check_gaps.py --judged --from "2027-01-15 05:30" --to "2027-01-15 06:30"
```

It needs no log files and takes all servers, or one with `--agent web1`. Without a time it takes the last 24 hours. It only reads. It takes the rules and the detectors from the server, so your own changes count. An example from version 10, which had other detectors, shortened, with invented names:

```
detector                           rules    events  must find    found  missing
ai-attack-agents-server               37     1,195         23       23        0
ai-attack-agents-web-network          35     1,195        202      138       64

NOT JUDGED: 49 events in 2 gaps. They are in Wazuh, but 64 findings of our rules are missing.

  2027-01-15 05:44:22 to 05:44:32  web1 40 of 40
```

The end is the same: 0 nothing is missing, 1 findings are missing, 2 it could not check everything. Then:

- **Findings are missing:** treat each rule in the list like an alert. "Check some minutes again" above shows how to bring these lines to the rules once more.
- **"newer than the event"** is no fault. The rule came or was changed after this event.
- **A detector is switched off or not there:** if it was not you, find out who did it. An attacker with rights in Wazuh would do this.
- **Rules in no detector:** these are the rules that you left out. The program names them, so that nobody else can leave out one without you.

**The user** needs the right to read `wazuh-events-v5-*`, `wazuh-findings-v5-*` and `wazuh-threatintel-*`, and the role `security_analytics_read_access`. If a right is not there, the program says so and ends with 2.

**Every hour, by itself:** one more line in `/etc/cron.d/check-gaps`, for all servers together:

```
27 * * * * gaps cd /var/lib/check-gaps && python3 /opt/ai-defence-kit/tools/check_gaps.py --judged --last 2 > judged.txt 2>&1 || cat judged.txt
```

**A line in the log of the indexer can be a false alarm.** After a stop it can say `Detection coverage gap on [...]: 25 document(s) abandoned and never evaluated`. On our test server this line came once, and all 25 events had their findings: the next run had looked at them. The line can also be true. `--judged` tells you which.

**What it does not tell you:**

- It takes the events as Wazuh stored them. If the manager still had old decoders, a field can be wrong and no rule fits. It cannot see that. "The update is not finished" above is about this case.
- It does not calculate the alarms that count, and it does not see if an alarm reached you. For that see `docs/send-alarms.md`.
- It knows only the last change of a rule and of a detector. Was a rule changed twice, the time between counts as "newer than the event".
- 25,000 events needed 18 seconds and 55 MB on our computer. For a large store take short times, for example every hour.

## Automatic blocking (optional)

Do this only after one or two weeks of watching. Read `protect/playbook.md`, section 3, first.

The script `tools/enable_blocking.py` creates one response and one monitor. They work only for the servers that you name. **No other server ever blocks**, also if it raises the same alert. A blocked address loses all ports of that server, SSH too, for 10 minutes. You can change the time with `--seconds`.

The script does not see a proxy in front of your server. Behind a proxy, do not use it.

**1. Install a firewall tool on each server that may block. This step is required.**

```
apt install iptables        # Debian, Ubuntu
dnf install iptables-nft    # Red Hat and similar
```

A running `firewalld` also works, says the source code of Wazuh. We tested only `iptables`. With `firewalld` alone the script gives a `WARNING` (step 6). Without both, Wazuh can report success and block nothing.

**2. Check your own addresses, before you write them into a file.** These addresses are never blocked: administrators, offices, VPN exit, proxies, mail gateway, uptime monitor, scanners, backup, every Wazuh manager node. Give all of them to the script. It needs no server for this:

```
python3 tools/enable_blocking.py --allowlist YOUR-ADDRESS,YOUR-NETWORK
```

If an entry is wrong, the script stops and says why. If all are good, it prints the lines for step 3.

**This step protects your monitoring. With one wrong entry the whole Wazuh agent does not start. Then this server sends no logs and no alerts.**

| Right | Wrong | Why |
|---|---|---|
| `<allowlist>203.0.113.7</allowlist>` | `<allowlist>mail.example.org</allowlist>` | Only IP addresses. A name stops the agent |
| `<allowlist>203.0.113.0/24</allowlist>` | `<allowlist>203.0.113.1-203.0.113.50</allowlist>` | Only networks. A range stops the agent |
| Two lines, each with one address | `<allowlist>203.0.113.7, 203.0.113.8</allowlist>` | Two addresses in one line stop the agent |
| `<allowlist>203.0.113.7</allowlist>` | `<allowlist> 203.0.113.7 </allowlist>` | A blank stops the agent |
| `<allowlist>2001:db8:5::/48</allowlist>` | `<allowlist>0.0.0.0/0</allowlist>` | The agent takes this one. Then nobody is ever blocked |

The addresses in this table are examples. The script refuses them. Write your own.

**3. Write the lines on each server that may block. Do one server first.** Copy the old file, then edit:

```
cd /var/ossec/etc
cp -p ossec.conf ossec.conf.good
nano ossec.conf
```

Look for the part `<active-response>`. Put the lines from step 2 into it:

```
<active-response>
  <disabled>no</disabled>
  <allowlist>...</allowlist>
  <allowlist>...</allowlist>
</active-response>
```

Then restart the agent **with this command only**, and look at the result:

```
/var/ossec/bin/wazuh-control restart
/var/ossec/bin/wazuh-control status
```

- `status` must show five programs, each with `is running`. Wait two minutes, so that the server knows the new settings.
- **`Configuration error`?** The old agent still runs. But it will not start after the next reboot. Put the old file back at once: `cp -p ossec.conf.good ossec.conf`. Then go back to step 2.
- **Never use `systemctl restart wazuh-agent` here.** It stops the agent before the file is tested.

We tried this with the agent of Wazuh 5.0.0 in a container, without systemd. With a host name in the list, `wazuh-control restart` refused, and all five programs went on. After a stop and a start, as `systemctl restart` does it, none of them ran.

**4. Find the names of your servers.** This changes nothing. It also shows if blocking is ON, OFF or NOT IN ORDER:

```
python3 tools/enable_blocking.py
```

**5. Make room for one more monitor.** Wazuh 5.0.0 allows only 10 monitors. Our counting monitors and your own monitors share these places, and blocking needs one more. If there is no room, step 4 shows it. Then your Wazuh administrator sends the command that the script shows, in the dashboard under Dev Tools. The number is: monitors in use, plus 10. For example:

```
PUT _cluster/settings
{"persistent": {"plugins.alerting.monitor.max_monitors": 20}}
```

Or let our installer send it. If our rules are live already, this changes only the setting:

```
python3 tools/install_wazuh5.py --to live --resume --raise-monitor-limit
```

`enable_blocking.py` never changes the setting by itself. More monitors need more memory. On our test server the number 21 was accepted, and the setting survived two restarts of the server.

**6. Check the servers.** Give the number **and** the name, so that a typing mistake cannot reach a wrong server. Give your addresses again. Then the script also looks if they really arrived on each server:

```
python3 tools/enable_blocking.py --agents 003:web1,007:web2 --allowlist YOUR-ADDRESS,YOUR-NETWORK
```

A `WARNING` is something that the script cannot see from here. Do what it says on that server. After that, add `--checked-by-hand` in step 7. Without it, the script does not switch on.

**7. Switch it on with a short block, and prove it.**

```
python3 tools/enable_blocking.py --agents 003:web1,007:web2 --seconds 60 --yes
```

- Keep a console session open on the server, not only SSH.
- **Wait two minutes.** The monitor ignores everything that came before its first run.
- Take **another connection**, for example a laptop on a mobile phone. Never do this from your office.

Start this on the laptop and let it run. It asks your site again and again:

```
while true; do date +%T; curl -s -m 3 -o /dev/null -w '%{http_code}\n' https://YOUR-SITE/; sleep 5; done
```

In a second window on the same laptop, send one request for your decoy. A normal browser is not blocked, so use `curl`:

```
curl https://YOUR-SITE/YOUR-DECOY/test
```

One to three minutes later the first window must show `000` for about one minute. **After that the normal answer must come back.** If you see no `000` within five minutes, the block does not work. Look into `/var/ossec/logs/active-responses.log` on the server:

| You see | Meaning |
|---|---|
| `Method=iptables` or `Method=firewalld` with `Action=success` | The block works |
| `Method=hostsdeny` | **Nothing is blocked.** Go back to step 1 |
| Nothing | The response did not arrive. Run step 4 again |

**Now prove the allow list.** Do the same from an address that is on it. It must never show `000`. `/var/ossec/logs/ossec.log` must say `is the manager or in the allowlist`.

**8. Set the real time.** Run `--remove`, then step 7 without `--seconds`. Do the same to add or take away a server.

**If the script stops,** nothing is changed:

| Message | What to do |
|---|---|
| `...` is a name, is a range, holds a blank | Step 2. Do not write this entry into a file |
| the rule is not live, no detector | Finish the installation above |
| has the name ... | Wrong number. Look at the list from step 4 |
| neither iptables nor firewalld | Step 1, then restart the agent as in step 3 |
| no `<allowlist>` of its own, CHANGE-ME, not on its allow list | Steps 2 and 3 |
| is not connected | The agent does not run, perhaps after a wrong entry. Step 3. The server renews this information every 10 minutes |
| allows 10 monitors and has 10 | Step 5 |
| Do what every WARNING says | Step 6 |

**Look at the state after every change in Wazuh, and once a week:** `python3 tools/enable_blocking.py`

| First line | Meaning | Exit code |
|---|---|---|
| `switched ON` | Rules, detector, response and monitor are as they must be, and the script found no fault on the named servers | 0 |
| `switched OFF. Nothing is installed` | Nothing blocks | 0 |
| `switched OFF, but parts of it are still installed` | Somebody switched the monitor off. Use `--remove` | 1 |
| `NOT IN ORDER` | A block may not happen, may never end, or may reach other servers. The script names each difference. Changed by hand: use `--remove`, then start at step 6 | 1 |

`STOPPED` also gives exit code 1. Wrong options give 2.

**Switch it off:** `python3 tools/enable_blocking.py --remove`. Do this also before you remove the rules. If it says `COULD NOT REMOVE`, run it again until the state is `Nothing is installed`.

**Test it yourself.** `python3 tests/test_block.py` checks only the script and needs no server. With `--live` it writes to your own Wazuh test server (see the top of `tools/wazuh5.py`): two agents, one response, one monitor. **Never start this on a server that protects something.** Was the test killed? `python3 tests/test_block.py --clean` removes its containers, and the response and the monitor with the name `aisoc-test-block`. It touches nothing else. The two agents stay in the list of the manager (`block-a-NUMBER`, `block-b-NUMBER`): remove them there.

**What was tested.** On a running Wazuh 5.0.0, two complete runs passed every check of `tests/test_block.py`: both attackers were blocked after 102 and 133 seconds and let in again by themselves, an address on the allow list was never blocked, and a server without permission never blocked. The response and the monitor were made only for the approved agent, and everything was removed at the end. More numbers: `protect/playbook.md`, section 3. The state `NOT IN ORDER` and the option `--checked-by-hand` were tested with a stand-in server, the allow list also with the real agent program of Wazuh 5.0.0 in a container.

**This block is tested for Linux servers with `iptables` and for IPv4 addresses.** With firewalld, Windows or IPv6, prove it yourself with a real connection first.

## Windows computers

The six Windows rules and two of the DNS rules need Sysmon, a free Microsoft tool that records program starts, new files and name lookups.

1. Install Sysmon with `protect/sysmon-ai-agents.xml`. If you already use Sysmon, copy only the file entries into your own configuration. Check that it also records program starts (event 1) and name lookups (event 22). Without event 22 the two DNS rules see nothing.
2. Let the Wazuh agent read the Sysmon log. Add this to `ossec.conf` on the Windows computer:

```
<localfile>
  <only-future-events>no</only-future-events>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

3. Restart the agent: `Restart-Service WazuhSvc`.
4. Test it on one computer. Copy `tests/windows_cases.ps1` there and run it in PowerShell:

```
powershell -ExecutionPolicy Bypass -File windows_cases.ps1 -Live
```

Without `-Live` it does nothing, because it raises about 14 real alerts. It starts harmless programs with the names of the real ones, looks up four names on the internet and cleans up after itself. It prints a run number. Then check the alerts from the computer with this kit, with the same settings as for the installer:

```
python3 tests/test_windows.py --run NUMBER
```

It must end with `RESULT PASS`. If it says that the events did not arrive, check the agent. If they arrived but no rule matched, check the detector `ai-attack-agents-windows`.

**Where to look:** Wazuh keeps the findings of the Windows rules in the index `wazuh-findings-v5-system-activity`. All other findings of this kit are in `wazuh-findings-v5-security`. Search in both, for example with `wazuh-findings-v5-*`.

**Tested on** Windows 11 (26H2) and Windows Server 2022 with Sysmon 15.31 and the Wazuh agent 5.0.0, with these steps. On another version of Windows do step 4 first. In our test the agent used the name of the computer, not the name that we gave to its installer. Check the name in Wazuh.

**macOS:** three Sigma rules are in `rules/sigma/macos`. They have the conditions of the Linux rules and are not part of the Wazuh installation. Prove them on one Mac before you use them.
