# Compared with ThreatDefence

[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) is a large free rule set against AI attack tools. People ask how this kit compares. So we ran both on the same recordings, made by other people. Their Sigma rules ran in their own test program, ours in ours. Only alerts of the level medium or higher count.

**In short: they know more tools, clouds and products. This kit sees more of what an AI attacker does on a web server and on Linux, and it closes doors and blocks on your own server. Use both if you can.**

## An attack that nobody had seen before

The fairest test. On 31 December an AI agent attacked our lab for four hours: a shop, and then the server through a stolen SSH login. Both rule sets are the versions that were published **before** the attack began. Alerts of the level medium or higher:

| What the attacker did | This kit | ThreatDefence |
|---|---|---|
| 633 requests to the website | 40 reported | 0 |
| 947 commands after the login | 73 reported, the first at once | 2, the first after 53 seconds |
| Requests that the blocks of the kit refused | 199 | It has no blocks for your own server |

After the attack we wrote four more rules. With them it is 104 commands. **To be fair:** it was our own lab, with the logs and sensors that this kit asks for. Their rules for network sensors were not part of the test.

## Web logs

| Recording | This kit | ThreatDefence |
|---|---|---|
| ARTEX attack 1, 940 requests | 529 requests reported, the first after 71 seconds | 5, the first after 176 seconds |
| ARTEX attack 2, 792 requests | 29, after 193 seconds | 1, after 239 seconds |
| Two scans with Nuclei, 15,690 requests | 2,339 | 93 |
| A scan with Nikto, 309 requests | 20 | 0 |
| Eight attacks on a training website: calls of web shells | 228 of 228 | 228 of 228 |
| 20 honest visits and two people who only looked around | No alert | No alert |
| 13.1 million requests of ordinary websites | 1,944 alerts, nearly all scanners | 1,069 |

The rule for web shells and the one for attack texts that are encoded two times began with their idea. The rule that found Nikto was written after this test.

## Commands of AI attackers

How many recorded attacks raise at least one alert. The kit also has a rule that counts: four different commands in the style of an AI agent within ten commands. So there are two columns for it.

| Attacker | This kit, single commands | This kit, with counting | ThreatDefence, single commands |
|---|---|---|---|
| Claude Code, 20 attacks | 15 | 17 | 0 |
| Grok, 20 attacks | 17 | 19 | 1 |
| Another attack program, 63 attacks | 21 | 32 | 1 |
| Attacks on a Windows network, 47 | 39 | 39 | 38 |
| Cybench tasks, 190 | 25 | 69 | 0 |
| **Honest** coding assistants, 1,110 sessions | 27 | 343 | 5 |

**To be fair:** many rules of ThreatDefence look at the program that started a command, and these recordings do not hold it. Their 28 rules that count were not part of this test. And the last line is important: our counting rule also fires when an honest AI assistant works on a server. This is its purpose, but you must know it.

## Where ThreatDefence is better

| What | They | This kit |
|---|---|---|
| Tools known by name | More than 80 | 55 of the 72 in their public list of indicators. Many of these names come from there, see `NOTICE` |
| Cloud | More than 60 rules for AWS, Azure, Entra ID and Kubernetes, decoys in the cloud | 18 rules |
| Products | Also Microsoft Sentinel and Defender, Elastic, Zeek, and blocking rules for the web firewalls of Cloudflare, AWS and Azure | Wazuh 5, Wazuh 4 (Linux and Windows, with 12 alarms that count), Splunk, Suricata, Falco, ModSecurity, nginx, fail2ban |
| Network, inside of a request | Their signature for three kinds of attack found ARTEX attack 1 and Nuclei. This kit has taken it over, see `NOTICE` | The same signature |
| Updates | Nearly every day | `tools/watch_sources.py` compares once a week and names what is new |

## What only this kit has

Blocks on your own server by behaviour, checks that close doors before an attack, a guard for SSH, protection of the blocks, one row of instructions for each alert, `tools/check_logs.py`: the answer to "was I attacked?" from logs that you already have, and `tools/check_site_files.py`: did somebody change your shop to steal cards?

## A fresh attack, run by us

The numbers above use recordings we had seen before. So we also attacked our own lab with tools the rules were **never tuned on**: nikto, sqlmap, feroxbuster, dalfox, wapiti, nuclei and a handful of hand-written payloads, against a training shop (OWASP Juice Shop) behind nginx. Both rule sets ran on the same fresh log.

| Log | This kit | ThreatDefence |
|---|---|---|
| 44 normal requests of a person | 0 flagged | 0 flagged |
| 477 requests of the scan | 113 flagged | 1 flagged |

Most of our 113 are two rules: the scanner **named itself** (111; nikto, sqlmap and wapiti do), and the application **broke at a quote mark** under sqlmap (31, a real sign of a database hole). An AI attacker that does not announce a tool name would give a lower first number, which is why this kit also closes doors and counts behaviour. Neither set raised a false alarm on the normal requests. You can repeat this: the tools are standard, and the target is public.

## Limits of this test

- Both ARTEX recordings come from one training shop. We used them before to improve our rules, so the numbers of this kit are probably better than on a new attack.
- Only the column "with counting" holds a rule that counts. Both projects have more such searches, and they were not compared.
- State of ThreatDefence: commit 9091cd13 of 29 December. On the attack of 31 December their version of that day (41c75f4) gave the same result. They change nearly every day.
- The fresh scan ran through plain nginx, so rules of this kit that need extra headers (a browser without a window, half-sent headers) could not fire. The ones that read the request itself did.
