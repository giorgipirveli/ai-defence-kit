# Defence kit against AI attack agents

**Free rules, blocks and guides that refuse, block and report attacks driven by AI agents** such as PentAGI, ARTEX, Strix and Shannon. For administrators and CERT teams.

It works with nginx, ModSecurity, fail2ban, nftables, Falco and Suricata, and with Wazuh 5, Wazuh 4 or Splunk for the alerts. Everything is open text.

## Was I attacked? One command

You need no installation, only Python and the logs that you already have:

```
python3 tools/check_logs.py /var/log/nginx
```

It reports suspicious activity in plain language and shows evidence to verify before deciding what happened. It reads web logs, SSH logins, typed commands, AWS CloudTrail and Kubernetes logs, and it says clearly what it could not read. The examples, test results, and evidence limits are in `docs/check-logs.md`.

## First we studied the attackers

We read the source code of these four tools and analysed 23,554 recorded commands of AI attackers. In two recorded ARTEX attacks, rules for names found nothing. Rules for behaviour found both. So the kit closes doors and counts behaviour. Its strongest parts do not depend on the tool or on the language model.

Then we wrote the rules, and hardened them in our lab with live AI attacks, round by round: `docs/how-the-rules-were-made.md`.

## What it does

- **Closes doors:** open folders, administrator pages, the application port, changes that customers never need, records of other customers.
- **Blocks attackers** by their behaviour: 10 minutes first, 4 hours for those who come again.
- **Sets traps:** decoy pages, files, keys and record numbers.
- **Watches stolen keys** in AWS, Azure and Kubernetes: `docs/cloud.md`.
- **Sees a server that calls a visitor back,** the sign of a remote shell. It needs no name and works with HTTPS.
- **Guards itself:** an alert when somebody lifts a block, changes the allow list, stops a protection program or writes false lines into its log.
- **Finds changed shop files** that steal cards, and attackers who want to stay: start entries, new accounts, new rights.
- **Tells you what to do:** every alert has a row in `protect/playbook.md`.

## Results from our lab

| Test | Result |
|---|---|
| Recorded ARTEX attack | Cut off at request 218 of 938. 77% of its requests never reached the server |
| Real Shannon 3.6.0, live | Cut off after 29 seconds. When its block was lifted, blocked again 23 of 23 times |
| Fast scan, live | Cut off within about one second, blocked for 4 hours |
| Stolen administrator key | 9 of 9 requests refused |
| Dangerous uploads | 43 of 43 refused, 16 of 16 honest files passed |
| Records of other customers, 60 spellings of the address, in a test application | 58 opened without the owner check, 0 with it |
| Log of a real break-in with stolen AWS keys, published by ThreatDefence | 1,052 lines of the attacker raise an alert, 0 of 891 lines of staff |
| Wazuh 4.14.12, real engine | 1,444 of 1,444 log lines right, and 43 of 43 short stories for the alarms that count |
| Wazuh 5.0.0 and Splunk 10.9 | 132 of 132 Wazuh rules and 150 of 150 searches found their test events |

False alarms of the web rules were counted in 13.0 million requests of public web logs. Every number: `docs/results.md`.

## Start: six steps that install nothing

1. **Check the package** (see below) and unpack it on the computer of an administrator, not on the web server, into a folder that only you can read: `chmod 700`.
2. **Look at your old logs:** `python3 tools/check_logs.py LOGS`.
3. **Do you have a shop or a website?** `python3 tools/check_site_files.py /var/www/YOUR-SITE`: did somebody change it?
4. **Find open folders and leaking pages:** `docs/close-open-folders.md`, step 1, and `python3 tools/check_open_answers.py https://YOUR-SITE`.
5. **Close doors:** `docs/any-model-checklist.md`, 17 doors, each with a test of a few minutes.
6. **Check containers and monitoring:** `sudo python3 tools/check_containers.py` and, on the server of Wazuh or Splunk, `sudo python3 tools/check_monitoring.py --passwords`. The second one tries the public factory passwords, once each: use it only on your own systems.

The organisation-wide measures are in `docs/defence-plan.md`. The research and comparison method for version 15.2 are in `docs/research.md`.

## Install

Follow `docs/install.md` step by step. For a canary deployment, use `docs/rollout.md`. The most important points:

1. **Choose your own decoy names first** (`tools/set_decoys.py`). The names in the kit are public.
2. Load the rules: `docs/install-wazuh5.md` or `docs/install-splunk.md`. In Splunk, all 150 searches are switched off at first. Still on Wazuh 4? `docs/install-wazuh4.md`.
3. Watch for one or two weeks. Let the alarms reach people: `docs/send-alarms.md`.
4. Switch on the blocks, one after the other, and prove each one with a test. **Never for medical devices, industrial control or the servers they need.**

## Limits

- **The first requests get through.** Close first what they can reach.
- **A login with the right password looks like you.** Use a second factor.
- **A page that shows secrets to everybody stays open** until you close it.
- **Whoever is root on a server can stop everything on it.** Send logs and alarms to another machine.
- **One training shop and few kinds of attackers:** the results are not a rate of stopped attacks. Your traffic is different, so start in watch mode.

All limits and all tested versions: `docs/tested-with.md`.

**More rules:** [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) publishes free rules for the names and traces of more than 80 AI attack tools, for Microsoft Sentinel and Elastic, and more for the cloud. Both sets work side by side. We ran both on the same recorded attacks: `docs/compare.md`. Some rules of this kit began with their ideas: `NOTICE`.

## What is inside

| Folder | Content |
|---|---|
| `rules/wazuh5` | 132 rules (126 for servers and network, 6 for Windows), 15 decoders, 10 counting monitors |
| `rules/splunk` | 150 searches as a Splunk app |
| `rules/sigma` | 137 Sigma rules, the source of the two above. For other products, convert these. Read the field `definition` first: 36 rules need a log field or a text that this kit makes. A rule with the words "Building block" must not raise an alert alone |
| `rules/wazuh4` | 131 alerts and 12 alarms that count, for servers that still run Wazuh 4, Linux and Windows. Tested in its real engine: `docs/install-wazuh4.md` |
| `rules/suricata`, `rules/yara` | 47 network signatures, 20 file rules |
| `protect` | Blocks, web firewall, block keeper, watchdog, Falco rules, playbook |
| `tools`, `tests` | Installer, checks, and the tests. Try `python3 tests/quick_check.py`: it needs only Python 3.10 with PyYAML, no server, and changes nothing |
| `docs` | The guides. `docs/tools` shows how each of the four tools works |

`CHANGES.md` says what is new, what to do on your servers, and how to go back.

## Is this package unchanged?

Somebody could hand out a changed copy, for example with an open door in a firewall file. So check each new version before you unpack it:

```
sha256sum -c ai-defence-kit.tar.gz.sha256
ssh-keygen -Y verify -f allowed_signers -I ai-defence-kit -n file -s ai-defence-kit.tar.gz.sig < ai-defence-kit.tar.gz
```

The first command must say `OK`. It finds a damaged download, but no attacker: he would change both files. The second one must say `Good "file" signature`. The file `allowed_signers` holds our public key:

```
ai-defence-kit namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJmlGH82fT47HXCPSOQdkHU3eGZLfqFZtfdVoGGBy3Qb
```

**Take the key from the project page, not from the place where you got the package.** Keep it: the next version must have the same key. Did you get the package from the project page itself? Then the signature protects you from the second version on, when you compare the key with the one that you kept. If the key has changed and the project page does not say why, do not install the package.

## For developers

Change the rules only in `tools/build_sigma.py`. `tools/make_release.py` then builds all rules again, looks for passwords, private addresses and broken links, and makes the package. With your own decoy names use `tools/make_release.py --internal`: such a package is only for your own organisation.

## Report a fault or a security problem

`SECURITY.md` says how. **Never write a way around a rule, or a hole in one of our programs, into a public ticket.** Do not send real log files: they hold personal data and passwords.

## No warranty

This kit comes without any warranty. The authors are not liable for damage. It can block honest visitors, cut a server off from the network or miss an attack. Do every step on a test server first, keep a way back, and never use the blocks for medical devices or industrial control. The exact legal text is in `LICENSE`.

Use it only on computers that belong to you, or where the owner has allowed it. The kit holds no attack tools. It is not made or approved by the makers of the products that it names.

## Licence

MIT License, Copyright 2026 AI agent defence kit contributors. You may use, change and pass on this kit, also in a product. Keep the copyright line and the text of `LICENSE` in every copy. `NOTICE` lists what comes from others, with the source and the licence.
