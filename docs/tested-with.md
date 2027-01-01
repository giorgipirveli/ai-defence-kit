# What was tested, and the limits

Every test and every number: `results.md`.

## What it stops

All results are from our lab: a training shop behind this kit, live attacks by an AI agent that we started ourselves, and recorded attacks that we played again.

| Attack step | What the kit does | Measured result |
|---|---|---|
| Deletes or changes records that customers never need to change | A list of allowed changes refuses everything else, from every address and at every speed (`docs/write-list.md`) | A delete that is not on the list gets 403. 25 of 25 test requests in a real nginx answered as planned |
| Uses the administrator login or a stolen administrator key | Works only from the network of your administrators, and raises a high alert (`docs/close-admin-access.md`) | 9 of 9 requests with a stolen key or to administrator addresses refused; the login itself is refused from outside too |
| Sends many attack requests, fast | Block by behaviour (`docs/behaviour-block.md`) | Recorded ARTEX attack with 938 requests: cut off at request 218, 2.2 seconds after it reached the limit. 77% of its requests never reached the server. Second recording: 91% |
| Scans the whole website | Web firewall, four filters and the block keeper (`docs/install-waf.md`, `docs/block-keeper.md`) | Live: 66 requests answered or refused within about one second, 41 of them refused, then cut off. The block keeper holds the address for 4 hours |
| Sends files that attack your server | Upload rules of the web firewall | 43 of 43 refused, 16 of 16 honest files passed |
| Goes around the web server to the application | Closed application port (`protect/waf/app-port.nft`) | 20 of 20 direct calls with a stolen SSH account refused |
| Looks for hidden pages | Decoys that no honest visitor knows (`docs/decoys.md`) | Live: decoy refused, network alert in the same second, finding of the level high after 70 seconds, alarm after about two minutes |
| Tries database attacks | The web firewall refuses known attack texts. A rule names the address that breaks at a quote mark | Live: four database texts refused, address cut off within three seconds after the first one. A quote mark alone is allowed, because names have one. If the application answers it with error 500, a medium alert names the address for your developers |
| Opens connections from your server to the outside | Outbound filter (`protect/nftables-egress.nft`) | 54 of 54 checks right in private test networks |
| Takes over a service and starts a shell | Four alerts that look only at who did it (`docs/no-shell.md`) | Real Falco: every harmless copy of such a step was seen within one second |
| Stops your protection | Silence alarm from another computer (`docs/silence-alarm.md`) | A real agent on a running Wazuh: a protection program missing in the sign of life, and a killed agent. Both reported after 22 minutes |
| Reads or changes the records of other customers by changing a number | Owner check: nginx asks the application who owns the record, before it gives it out (`docs/owner-check.md`) | Training shop with two customers: basket of the other one **403 instead of 200**, changing and deleting refused, own basket works. In a test application that accepts many spellings of an address, 58 of 60 opened the foreign record without the check, **0 with it** |
| Changes its address after every few requests | One alarm counts the addresses that have the network, the program name or the account in common. If you want, the block keeper holds the whole network for a limited time (`docs/block-keeper.md`, `--networks`) | Real nginx, fail2ban and nftables: the network was held about one second after the fourth address. Four more addresses of it got no answer, the neighbour network stayed free. In 13.0 million requests of four public web logs the alarm came once, for a real attack. These logs hold no browser headers: count on your own traffic too |
| Attacks from 300 addresses at the same time | Block by behaviour and block keeper. For this case raise the fuse `max` (`docs/behaviour-block.md`, "Many addresses at once") | With `max = 1000`: 300 of 300 cut off, the last one within 14 seconds. **As delivered, with `max = 20`, only 20 of 300.** 20 ordinary visitors sent 1,800 requests in each run, and none failed |

**Honest visitors:** we played two recordings of a human tester in a shop, 90 and 128 requests. After the web firewall was adapted to this shop, none was refused and nobody was cut off. With the usual settings of the rule set it refused 44% of them, so do this step for your website too. During two recorded attacks an ordinary visitor sent 1,683 and 627 requests without a disturbance. Your website is different: start in watch mode, and count on your own traffic.

## Tested with

| Part | Products and versions that we ran |
|---|---|
| Wazuh | Wazuh 5.0.0: server, indexer and agent. Every rule and every counting monitor, with made events |
| Wazuh 4 | Wazuh 4.14.12, the real engine: 1,444 log lines, every attack line with the right alert, no alert for a harmless line, and 43 short stories for the 12 alarms that count (`tests/test_wazuh4.py --live`). 334 events of Windows went through the queue of the manager. Agents and the module for AWS were not part of this test |
| Splunk | Splunk Enterprise 10.9: all 150 searches, 4,153 events. Splunk's own schedule ran 148 of them. The test started the two searches for silence, with a limit of 60 seconds in place of 25 minutes |
| Network | Suricata 7.0.17 and 8.0.9: all 31 signatures that alert, with live traffic between containers. About 2,500 ordinary requests raised no alert |
| Cloud | Logs of two real break-ins and one attack in a lab, published by ThreatDefence: AWS CloudTrail, Azure key vault, Kubernetes audit log. We have not attacked a cloud ourselves |
| Programs on a server | Falco 0.45.2, auditd, systemd and OpenSSH on Debian 13. SSH settings and session guard also on Ubuntu 24.04 and Rocky Linux 9, there with written Falco lines |
| Web | nginx, ModSecurity 3 with the OWASP Core Rule Set 4.25.3 |
| Whole protected web server | Debian 13, Ubuntu 24.04 and Rocky Linux 9 with real systemd, nginx, fail2ban, nftables, block keeper and watchdog: 35 of 35 checks on each. Rocky Linux 9.8 as a virtual machine with SELinux enforcing: 36 of 36 |
| Blocks | fail2ban jails also on Debian 12 and Ubuntu 22.04 |
| Outbound proxy | Squid 7.7 |
| Windows | Windows 11 and Windows Server 2022 with Sysmon 15.31 and the Wazuh agent. Harmless programs had the names of the real ones |
| Alarms | A real Wazuh 5.0.0 sent e-mails, also with TLS and a password, and webhooks in the forms of Slack, Microsoft Teams, PagerDuty and a ticket system. The receivers of the webhooks were our own programs, made from the public documents of these services |
| Sign of life | cron, journal and systemd on Debian 12 and 13, with the log reader of the real Wazuh agent |
| Installer and tools | Python 3.10, 3.11 and newer |
| Attacks | Four rounds of live attacks by an AI agent, and two live runs of Shannon 3.6.0. Two ARTEX attacks and several scanners, recorded by other people |

## Design limits

- **One training shop and few attackers.** The live attacker was a general AI agent for the command line, in the first round for a time also Strix, on the same computer. A real ARTEX only tried to log in and asked for one file. A real Shannon was cut off during its first look around. In its second run the block was lifted again and again with administrator rights, so that run shows how fast the kit blocks again, and not how far Shannon would come without the kit. We know PentAGI from its source code and from recordings. The owner check, the hold of a whole network and the guard of the allow list were added after those lab rounds, and we proved them with our own tests, not against the live attackers. The rounds do not give a rate of stopped attacks.
- **The first requests get through.** A block needs a few bad requests first. What they can reach must be closed already.
- **A page that your application shows to everybody stays open,** also if it contains password hashes. No rule and no block of this kit closes it by itself. Look for such pages with `tools/check_open_answers.py`. It checks only the pages that it finds or that you name.
- **A login with the right password looks like you.** No filter, block or decoy of this kit stops it. Use a second factor.
- **Only your application knows who owns a record.** The web firewall and the list of allowed changes cannot decide this. The owner check asks the application, but only for the paths that you name, and only if the number stands in the path. The best repair is in the application itself.
- **Slow attackers and attackers with many addresses** stay longer under limits that count. The alarm for one attacker with several addresses needs something that stays the same: the network, the program name or the account. The closed doors, the web firewall and the list of allowed changes judge every single request, so put your effort there.
- **The shell rules see a style, and the style depends on the model.** In public recordings of attacks 92% (Claude), 62% (GPT) and 2% (Gemini) of the ten-command windows raised an alert. In one live SSH session they matched none of 29 commands. Silence is no proof of safety.
- **Ordinary AI assistants match too:** 11 to 86% of the longer sessions, depending on the model. An alert means "an AI is at work here", not "attack". Use these rules on servers, not on developer computers.
- **Names are easy to change.** Rules that look for the name of a tool find careless attackers.
- **Windows:** made for Windows 11 and Windows Server 2022, not checked on Windows 10. The rules find known worm loaders, AI tools started without approvals by other programs, changed AI settings, and PentAGI, Strix and Shannon by name (not ARTEX). They do not find an AI agent that types commands in PowerShell.
- **macOS:** three Sigma rules, marked experimental and not checked on a Mac.
- **Whoever is root on a server can stop everything on it.** Send the logs away at once, and use the silence alarm.
- **Other versions, other systems:** Splunk Cloud, separate Splunk forwarders and add-ons, Red Hat itself, AlmaLinux and Fedora are not checked (Rocky Linux 9, from the same family, is). Try them on a test system first. **Webhooks:** send one test message to your own account at Slack, Teams or PagerDuty before you rely on it (`docs/send-alarms.md`, part 5).
- **False alarms depend on your traffic.** Start in watch mode and count them there. With its default settings the web firewall also refuses honest visitors.

## Can you repeat our tests?

Most of them, on any Linux computer: `docs/results.md`, section 8. The tests are in `tests/`, the one of the watchdog in `protect/watchdog/`. Three things are not in this package:

- **The recordings.** `docs/results.md` names every source.
- **A test server with Wazuh 5.** Tests with the option `--live` need your own one: see the top of `tools/wazuh5.py`. Never use a server that protects something.
- **The container image `aisoc-target:1`** of our training shop. `tests/test_long_block.py`, `tests/local-guard/test.sh`, `protect/block-keeper/test.sh` and `tests/test_network_hold.py --live` need your own image with this name. The tests for whole systems build their images themselves from official packages (`tests/systems.py`). Ours is Debian 13 with nginx, python3, fail2ban, nftables, iproute2, openssh-server, rsyslog, procps and curl.
