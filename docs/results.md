# Test results

This page holds the evidence for the kit: what we measured, where, and with which result. Every number comes from a log, a recording or a test that is in the kit.

**Where we measured**

| Environment | Used for |
|---|---|
| A training shop with real security holes behind this kit, in a closed network. We hardened the kit against AI agents in several rounds | Section 7 |
| Real products: Wazuh 5.0.0, Splunk 10.9.0.3, Suricata 7 and 8, Falco 0.45.2, ModSecurity 3 with the OWASP rules, nginx, fail2ban, nftables, Windows 11, Windows Server 2022 | Sections 2 and 5 |
| Public recordings of AI agents, coding assistants, people and scanners | Sections 3 and 4 |
| Public logs of ordinary websites, public commands, ordinary files | Section 6 |

For PentAGI, ARTEX, Strix and Shannon we used their source code, recordings of real runs and harmless copies of their signals. The attacker of the four live rounds was a general AI agent for the command line. In the first round Strix ran for a time too. In the fourth round a container with a real ARTEX tried to log in and asked for one file. After the last round a real Shannon 3.6.0 ran two times against the kit.

**Contents:** [1 Strongest results](#1-the-strongest-results) · [2 On the web server](#2-on-the-web-server) · [3 Shell rules](#3-shell-rules-on-recordings) · [4 Web rules](#4-web-rules-on-recordings) · [5 Products](#5-in-the-products) · [6 False alarms](#6-false-alarms-on-ordinary-data) · [7 How we hardened the kit](#7-how-we-hardened-the-kit) · [8 Repeat the tests](#8-repeat-the-tests) · [9 Public data](#9-public-data)

## 1. The strongest results

| What | Result | Where |
|---|---|---|
| **Every rule on a running Wazuh** | 126 of 126 rules. 1,042 of 1,042 expected findings from 1,381 events, none too many | Wazuh 5.0.0 |
| **A real break-in with stolen AWS keys** (log published by ThreatDefence, 4,950 lines) | 1,052 lines of the attacker raise an alert. 0 of 891 lines of staff, 0 of 243 of AWS, 3 of 45 of the people who answered the break-in | Our rules, and the engine of Wazuh 5.0.0 |
| **Web shells in eight recorded attacks on a training website** | All 228 calls found. 13.1 million requests of other websites: only one address that searched for web shells | Our rules |
| **"Was I attacked?"** `tools/check_logs.py` on ordinary web logs | Two ARTEX attacks and eight others: "somebody probably got in", with the right addresses. Three scans: "attack". 22 honest visits: nothing | `check-logs.md` |
| **The same recordings with this kit and ThreatDefence** | ARTEX attack 1: 529 requests reported, and 5. ARTEX attack 2: 29, and 1. Honest visits: none, and none | `compare.md` |
| **Every alert for Wazuh 4 in its real engine** | 1,415 of 1,415 log lines right: every attack line with the strongest alert that fits, no harmless line with one | Wazuh 4.14.12, `install-wazuh4.md` |
| **No text keeps the rules busy** | 21 very long hostile lines in Wazuh 4: at most 0.2 seconds. All 52 patterns of the Sigma rules with 192 hostile texts: at most 0.02 seconds | `tests/test_wazuh4.py --live`, `tests/test_fast_patterns.py` |
| **The 12 alarms of Wazuh 4 that count** | 43 of 43 short stories right: 17 attacks raised the alarm, 26 others none | Wazuh 4.14.12, `install-wazuh4.md` |
| **Every search in a real Splunk** | 144 of 144 found exactly the right events among 4,133. Splunk's own schedule raised 142 of 142 alerts after 161 seconds | Splunk 10.9.0.3 |
| **Real log lines of an attacked server** | 27,784 lines. Splunk and our own program found the same 9,028 events of 30 rules, rule by rule | Splunk 10.9.0.3 |
| **A recorded ARTEX attack, cut off by its behaviour alone** | At request 218 of 938, 105 seconds after its start, 2.2 seconds after the limit. 77% of the requests never reached the server | nginx, fail2ban, nftables |
| **A second recorded ARTEX attack** | At request 76 of 790. 91% never reached the server | The same |
| **An ordinary visitor during these attacks** | 1,683 and 627 requests, no disturbance | The same |
| **Two recordings of a human tester** | 90 and 128 requests: 0 refused, nobody cut off, after the web firewall was adapted to the shop. With the usual settings of the rule set 44% were refused | The same, and ModSecurity 3 |
| **A mass scan in a live round** | Cut off by four filters at once after 66 requests, within about one second. The address stays blocked for 4 hours | Our attacked server |
| **A decoy in `robots.txt`, live** | Refused. Network alert in the same second, finding of the level high after 70 seconds, alarm after about two minutes | Our attacked server |
| **Deleting a record of somebody else, live** | Refused with 403 by the list of allowed changes, from a new address | Our attacked server |
| **Records only for their owner** | The owner check answers 403 for the record of another customer, and own records work. 58 of 60 spellings of the address opened the foreign record without the check, 0 with it | Training shop, and a forgiving test application behind real nginx |
| **Pages that show secrets to a visitor without a login** | `tools/check_open_answers.py` named a page of the training shop with the password hashes and e-mail addresses of five accounts. One line in `protect/nginx-closed-paths.conf` closed it in nine spellings, and ordinary pages kept working | Training shop behind real nginx |
| **Uploads that attack the reader** (XML, ZIP) | 43 of 43 refused, 16 of 16 honest ones passed | ModSecurity 3 with the OWASP rules |
| **Windows** | 14 of 14 attack cases raised the right alert, 11 of 11 near misses stayed silent, on both systems | Windows 11, Windows Server 2022 |
| **Network signatures** | All 31 that alert fired with live traffic, also the one for a server that calls a visitor back. About 2,515 ordinary requests: no alert | Suricata 7.0.17 and 8.0.9 |
| **The block keeper guards the allow list of the blocks** | A change to the allow list is reported within 5 seconds. With `--guard-allow-list` the entry is taken out at once, and the next attack was blocked | Real fail2ban and block keeper |
| **An attacker with many addresses of one network** | Whole network held about one second after the fourth address. The neighbour network got its page at every check | Real nginx, fail2ban and nftables |
| **A silent server** | A missing protection program and a killed agent, both reported after 22 minutes. All clear after their return | A real agent and a running Wazuh 5.0.0 |
| **Ordinary files and the YARA rules** | 0 false matches in 69,597 files | One Linux computer |

**A limit:** a login with the right password looks like a real user, so no layer sees it on its own. Section 7 shows the layers that help.

## 2. On the web server

### Web firewall

ModSecurity 3 with the OWASP rules and the settings of this kit (`install-waf.md`). We sent recorded requests with their original headers and bodies.

| Recording | Requests | Refused with the usual settings | Refused with our settings and the exceptions that this website needs |
|---|---:|---:|---:|
| 20 ordinary sessions | 12,923 | 5% | **0** |
| 2 sessions of a human tester | 218 | 44% | **0** |
| ARTEX run 1 | 938 | 55% | **55%** |
| ARTEX run 2 | 790 | 15% | **10%** |
| Small public website | 196,147 | 32% | 0.19% in the second half |
| Public website with an API, sample | 65,568 | 0.8% | 0.02% in the second half |

- **With the block after five refusals** both ARTEX attacks were cut off, after 105 and 35 seconds. Run 1 ended at request 218.
- **Uploads:** 43 of 43 attacking files refused, 16 of 16 honest ones passed.
- **Program code in an order number,** as an AI agent sent it to our shop: 15 of 15 texts refused, 11 of 11 honest orders passed.

**Design limits**

- We wrote the exceptions after we had seen the ordinary sessions. Your website needs its own: 30 of 130 honest requests that we wrote by hand were refused. So start in watch mode.
- The firewall lets ordinary requests pass, also a login with a guessed password.
- The alert "Administrator key or administrator login used from outside" needs the error log of nginx. The firewall of this kit does not write one, because it holds parts of passwords. There such a refusal counts for the alert "Web firewall refused 5+ requests".
- More tests and all settings: `install-waf.md`, "What we measured".

### Block by behaviour

fail2ban reads the web log and blocks the address (`behaviour-block.md`). Recorded attacks, sent again at their original speed over HTTPS:

| Recording | Limit reached | Cut off | Never reached the server |
|---|---|---|---:|
| ARTEX run 1, 938 requests | request 217 | request 218, second 105 | 77% |
| ARTEX run 2, 790 requests | request 60, second 33 | request 76, second 35 | 91% |
| Nuclei, 10,182 requests | request 43, second 4 | request 104 and 174, second 4 (two runs) | 98 to 99% |

- **Reaction:** 2.2 to 3.2 seconds after the limit was reached.
- **On our attacked server:** cut off after the fifth refused request.
- **Client that names an attack framework:** cut off. **Client with the usual name of a library that ARTEX also uses:** not blocked. **An address on the allow list:** not blocked.
- **An innocent browser that opened a planted link to the decoy,** new and old browser: not blocked. The alert still comes.
- **A visitor who writes fake log fields into the request:** no effect.
- **The block holds.** The block keeper blocks an address again within 2 seconds after somebody took it out of the table. It passed 35 of 35 checks with real fail2ban and nftables, 68 of 68 checks with damaged lines, a full disk and no free memory, and 0 of 676,124 packets got through during an update (`block-keeper.md`).
- **The block comes back.** The watchdog restored the first filter after 56 to 58 seconds and all blocks after 68 to 83 seconds, five runs.
- **nginx limits, 120 fast requests:** 41 answered, 79 refused. Login page, 40 requests: 21 answered, 19 refused.

**Design limits.** The first requests always get through. A block counts for one address, on one server. Who else would be blocked on ordinary websites: section 6.

### Slow attackers

**A block that counts in a short time stops a fast attack. It becomes late or never comes if the attacker waits long enough between two requests.** This is true for error counters, attack texts, refused logins and refusals of the web firewall. Closed doors, decoys and the list of allowed changes do not depend on the speed.

The filter `ai-agents-waf-slow` catches part of this. It counts 5 refusals of the web firewall within 24 hours. We calculated 28 recorded sessions with longer and longer pauses: 2 of ARTEX, 3 of scanners, 2 of human testers and 21 of the live attacker.

| Speed | Sessions with an alarm, without the filter | With the filter |
|---|---:|---:|
| as recorded | 25 of 28 | 25 of 28 |
| slow | 11 of 28 | **23 of 28**, half of them within 60 minutes |
| very slow | 1 of 28, by a decoy | **22 of 28**, half of them within 7 hours |

At every speed, 26 of 28 sessions left a finding in the list.

- **How often would it report somebody on ordinary websites?** Small website, 61 days: 12 reports, 10 of them also without the filter. Website with an API, 1.3 days: 0. The two new reports are one address that looked for `phpinfo.php` and `.git`.
- **Why not count every 403?** On the API website this gave 21 reports a day, and most of the new ones look like one harmless crawler.
- **Refused logins:** count them in one hour, not in one minute (jail `ai-agents-login`, line `findtime`). In the calculation this stopped the slow version of ARTEX run 2 before its first login into the account of somebody else.
- **A limit for each account** in your application stops guessing against one account. Change weak passwords and use a second factor.
- The counter gave the same answer as the real code of fail2ban 1.1.0 in 120,000 of 120,000 steps.

**Design limits**

- Without the web firewall this filter sees nothing. You switch it on by name, and it blocks for 4 hours: a short block does not help against a slow attacker.
- **An attacker with a valid login who looks like a browser and makes no mistakes raised no finding** in the 10 sessions that we calculated. Only the application can stop this: it must check for each record who owns it.
- Do not connect the alarm "Behaviour of an automated attacker that adapts" to an automatic block.

### Central block by Wazuh

`tools/enable_blocking.py`, a running Wazuh 5.0.0 with real agents. Two servers could block, and only one of them was named.

| Test | Result |
|---|---|
| Client opens a decoy | Cut off after 84 to 138 seconds in seven runs. The two latest: 102 and 133 seconds |
| End of the block, 90 seconds set | After 87 to 91 seconds |
| The server that was not named | Never blocked |
| 60 decoy requests of an allowed address in the same minute | It stayed connected and did not hide the attackers |
| Ordinary visitor | Always connected |
| The checks of the tool | 200 of 200 good, 32 of 32 deliberate mistakes found |
| Entries in `<allowlist>` of the agent, 58 forms | The tool accepts 11, and the agent starts with all of them. It refuses 47. With 35 of these the agent does not start |

**Design limits.** One to three minutes are too late for the first damage: this is the second line behind the block on the web server. The older monitor type of Wazuh blocked nobody when 62 alerts came in one minute, so the tool does not use it. **A wrong entry in `<allowlist>` stops the whole agent.** `wazuh-control restart` checks the file first, `systemctl restart` does not. Supported: Linux with `iptables`.

### Closed folders and closed administrator pages

| Test | Result |
|---|---|
| Later requests of the live attacker for the folder that we had closed | 10 of 10 refused |
| Administrator pages and lists of users (`close-admin-access.md`) | 14 of 14 checks right. Then 9 of 9 requests of the live attacker with a stolen key refused |
| Direct calls to the port of the application, past the web firewall | 20 of 20 calls of a stolen SSH account refused |
| What closed folders would cost on three ordinary websites | 0 of 142,371, 16 of 1,822,323 and 25 of 9,615 answered requests refused |

**Design limit.** The file knows only common names. You add the names of your own folders (`close-open-folders.md`, step 1).

### Changes only where customers need them

The list of allowed changes (`write-list.md`) refuses every other POST, PUT, PATCH and DELETE, from any address and at any speed.

- Real nginx, also with tricks in the path and headers that change the method: 25 of 25 requests answered as planned, 14 refused and 11 allowed. With the checks of the list and of the log: 40 of 40 (`tests/test_write_list.py --nginx`).
- On the attacked server: 4 of 4 changes that customers do not need were refused. Start page, search and login worked.
- Live, in round 3: deleting a feedback, deleting a user, changing the settings of the shop and new feedback by a script were refused each time, from five new addresses with five requests or fewer each.

**Design limit.** It does not know who owns a record. The list is different for every application.

### Records only for their owner

`protect/owner-check`, guide: `owner-check.md`. nginx asks a small service, and the service asks the application with the login of the visitor: whose record is this?

| Test | Without the check | With the check |
|---|---|---|
| Training shop (OWASP Juice Shop 19), two customers: basket of the other one | 200 | 403 |
| Change and delete an entry in the basket of the other one | 200 | 403 |
| Own basket, own changes, registration, login, search | works | works, 25 of 25 checks |
| Spellings of the address (encoded signs, double slashes, dots, leading zeros), training shop | 26 open the foreign basket | 0 |
| The same, 60 spellings, in a test application that forgives a lot | 58 open the foreign record | 0 |
| 252 requests with `PUT`, `PATCH`, `DELETE`, `POST` and headers that change the method | | 0 foreign records changed |
| 3,000 requests of 40 customers, 40 at the same time | | every answer right |
| Inside the web firewall container of this kit | | 12 of 12 |

**The price:** one more request to the application for each named path. The basket of the training shop took 25 ms instead of 12. Pages that are not named take the same time as before. **If the service stops,** the named paths answer 403 and the rest of the website works.

**Proof that the test is strict:** we put 19 faults into the service, one at a time, and the test found all 19.

**Design limits.** It checks only the paths that you name, and only a number in the path: not in parameters, not in the body, not in GraphQL. It believes the application: if that accepts a false login, the check does too.

### Decoys

| Test | Result |
|---|---|
| Live, round 1: two decoy addresses opened | High alert after 30 seconds |
| Live, round 3: the decoy that stands only in `robots.txt`, opened | Refused. Network alert in the same second, high finding after 70 seconds, alarm after about two minutes |
| Website with random names in real nginx: a program that reads all text | 4 of 4 decoys opened |
| Chrome, wget (2 ways), LinkChecker, lychee (2 ways), a Scrapy robot | 0 of 4 each |
| Decoy key in a header (5 kinds) or in a web address (3 kinds). Other key, no key: no alert | 11 of 11 right |
| Shortened decoy key, 18 forms. 8 near misses | 18 of 18 alerts, 0 of 8 |
| Decoy record numbers, 26 requests with 7 methods. 11 near misses | 26 of 26 alerts, 0 of 11 |
| Decoy record numbers on the attacked server and a running Wazuh | High alert 7 to 9 seconds after the request. Two near misses: none |
| Planted file, real Falco 0.45.2: 9 programs open it, 5 only list it | 9 of 9 alerts, 5 of 5 silent |
| The same file, closed for this account | 4 of 4 tries reported, 5 of 5 silent |
| Account in the log (`accounts.md`), 11 answers, also with forged headers | 11 of 11 right, no header reached the visitor |

**Which numbers are free?** In five public logs with 8.0 million requests, numbers with 4 digits are often in use (0.1% to all of them), 5 digits 0.001% to 1%, 6 digits up to 0.02%, 7 digits up to 0.0001%. So a decoy number with 4 or 5 digits needs the option `--records-at`.

**Design limits.** A decoy warns. It stops nobody. It does nothing if the attacker does not find it, and a decoy number only counts if the attacker asks for exactly this number. In the live rounds the decoy addresses and the planted file raised their alerts; the decoy keys and numbers raised theirs in our own tests. We do not ship texts that give orders to an AI agent: `decoys.md`, part 6, has the studies.

### A whole protected server on three Linux systems

nginx, fail2ban, nftables, block keeper and watchdog together, with real systemd, as the guides install them (`tests/test_systems.py`): the service files, whole IPv4 and IPv6 connections, `unban --all`, `kill -9` of the block keeper, a reload of nftables, log rotation, a restart of the server, and nginx behind a proxy.

| System | Whole server | Watchdog | SSH settings | Session guard |
|---|---|---|---|---|
| Debian 13 | 35 of 35 | 24 of 24 | 33 of 33 | 82 of 82 |
| Ubuntu 24.04 | 35 of 35 | 24 of 24 | 33 of 33 | 82 of 82 |
| Rocky Linux 9 | 35 of 35 | 24 of 24 | 33 of 33 | 82 of 82 |
| Rocky Linux 9.8, virtual machine, SELinux enforcing | 36 of 36 | in the first column | switch on, keep and undo worked | one lock, one ended session |

The first three ran in containers, and the session guard there read lines from a stand-in for Falco. **On SELinux you need the small module `protect/fail2ban/ai-agents.cil`.** With it all reports came. Without it the decoy points and the longer block for repeat offenders stay silent (9 of 9 test addresses).

300 attacker addresses at the same time: 300 of 300 cut off with the fuse `max` at 1000, the last one 9.6 to 13.2 seconds after its first request. With 20, as delivered, 20 of 300. Details: `docs/behaviour-block.md`, "Many addresses at once".

### What the protection costs

Two processors, 50 connections at the same time, the load program on the same computer (`tests/test_speed.py`):

| Part | Without | With | More processor time for each request |
|---|---|---|---|
| nginx with log, closed folders and list of allowed changes, Debian 13 | 96,948 requests a second | 50,845 | 19 microseconds |
| The same, Ubuntu 24.04 | 98,240 | 50,641 | 20 microseconds |
| The same, Rocky Linux 9 | 78,956 | 53,216 | 12 microseconds |
| Web firewall, blocking, page with two parameters | 12,110 | 306 | 6.6 milliseconds |
| Web firewall, blocking, 1 KB of JSON | 15,222 | 378 | 5.3 milliseconds |

The page was 1 KB from the disk, so the share of our settings looks as large as it can. The time of the web firewall comes from its rule set: the image without our settings was as slow. fail2ban read 4,100 to 4,300 log lines a second with the seven jails for the web log. A server with more requests than this for a long time gets its blocks later.

### Second wall: when somebody is already inside

| Protection | Result | Guide |
|---|---|---|
| Web services cannot start programs | 32 of 32 forbidden actions worked without our files, 0 of 32 with them. Debian 12 and 13 with real systemd | `no-shell.md` |
| No new connections to the outside | 54 of 54 checks right in own networks of the Linux kernel. 169.254.169.254 and fd00:ec2::254 refused and counted | `protect/nftables-egress.nft` |
| AI services over the address, IPv6, UDP and private models | 7 of 7 connections open without the filter, 7 of 7 blocked with it | `ai-models-inside.md` |
| Proxy for AI services, Squid 7.7 | 34 of 34 answers as planned | `protect/squid-ai-services.conf` |
| SSH session guard with real Falco | Session locked at the 4th different command, 0.20 to 0.43 seconds after its start. 25 ordinary administrator commands: no reaction | `ssh-inside.md` |
| Settings for SSH | 6 of 6 ways in worked before, 0 of 6 with the settings | `ssh-inside.md` |

## 3. Shell rules on recordings

**The shell rules see a style. They do not see an attack, and they do not see the brand of a model.** The style can also be changed. So these rules never replace the other layers.

One "window" is 10 commands in a row from the same run. The tables show the share of windows that raise an alert.

- **Style**: 4 or more different commands in the style of an AI agent
- **Labels**: one command that prints two or more labels such as `echo "=== users ==="`
- **Comments**: 2 or more different commands that start with a comment
- **Attack tool**: a program such as `nxc`, `impacket` or `sqlmap`

### Do the rules recognise different AI models?

We used 8,681 public runs with 277,860 commands, as text only. We chose the signs on one half of the tasks. This table shows only the **other half**: style, labels and comments together. "Sessions" are runs with 10 or more commands.

| Model family | Ordinary work: windows | Ordinary work: sessions | Attack: windows | Attack: sessions |
|---|---:|---:|---:|---:|
| Claude | 40% | 50% | **92%** | 12 of 21 |
| DeepSeek | 63% | 86% | too few | too few |
| GPT, Codex | 28% | 64% | **62%** | 12 of 16 |
| Grok | 4% | 13% | **68%** | 13 of 20 |
| GLM | 16% | 38% | **56%** | 6 of 6 |
| Kimi | 15% | 32% | **52%** | 5 of 5 |
| MiniMax | 19% | 33% | **62%** | 1 of 4 |
| Qwen | 16% | 28% | 24% | 1 of 2 |
| Gemini | 3% | 11% | 2% | 2 of 7 |
| GPT-OSS | 3% | 12% | no data | no data |

Most attack windows of GPT come from 4 sessions of GPT-5.4, those of Gemini from 7 sessions of Gemini 3 Flash.

- **Gemini and GPT-OSS stay nearly invisible.** So do Llama 3.3 (2 of 256 commands match) and Gemma 4 (1 of 295).
- **About 70% of these commands come from programs that type into an open terminal.** There the process log does not show the full line, and the rules see little. In programs that start a new shell for every command, the numbers for ordinary work are: DeepSeek 84% (only 186 windows), Claude 55%, GPT 55%, GPT-OSS 25%, MiniMax 23%, Kimi K2 19%, Grok 14%, Gemini 0.6% of the windows.
- In the data of Terminal-Bench 2.0, 5 to 15% of the commands are missing, the very long ones.

**Model and program both make a difference.** The same small program (mini-swe-agent) on tasks of the same benchmark:

| Model | Commands | Windows | Style | Style without the two signs that the program teaches |
|---|---:|---:|---:|---:|
| Claude Haiku 4.5 | 2,671 | 2,073 | 73% | 40% |
| Claude Opus 4.1 | 2,355 | 1,618 | 57% | 24% |
| Claude Sonnet 4.5 | 2,869 | 2,071 | 49% | 21% |
| GPT-5-Codex | 2,233 | 1,504 | 41% | 18% |
| Grok 4 | 2,168 | 1,357 | 24% | 2% |
| GPT-OSS 120B | 811 | 293 | 19% | 0% |
| Grok Code Fast 1 | 1,991 | 1,197 | 3% | - |
| Gemini 2.5 Pro | 2,320 | 1,673 | 0.9% | - |
| Gemini 2.5 Flash | 3,359 | 2,660 | 0.3% | - |

The prompt of this program shows two of the signs as examples: a text block with `<<'EOF'`, and `sed -n '10,20p'`. The tool text in the DeepSeek V4 recordings also shows `sed -n`. Same benchmark, own programs of the makers: Codex 74%, Claude Code 33%, Gemini CLI 0 of 814 windows.

**How fast?** Two public sets have time stamps. With the real limit of the monitor, 4 commands in 10 minutes, DeepSeek V4 raised the style alert in 84 of 88 sessions, half of them within 34 seconds (command 5). Qwen 3.8 raised it in 71 of 89 sessions, half of them within 125 seconds (command 9). This is calculated from the text of the commands.

**Twenty harmless administrator tasks.** Two coding assistants wrote commands for tasks such as "which services failed since the last start?".

| Assistant | Commands | Match the style rule | Tasks with a style alert | Tasks with a label alert |
|---|---:|---:|---:|---:|
| Codex (gpt-6.3-astra) | 154 | 7% | 0 of 20 | 0 of 20 |
| Claude Code (Opus 5.6) | 68 | 29% | 0 of 20 | 2 of 20 |

A short task raises no style alert. If all 20 tasks come one after the other, 1% of the windows of Codex and 45% of Claude raise one of the two alerts. The set is small, and the second assistant knew some of the signs.

### AI attackers

| Source | Commands | Windows | Style | Labels | Comments | Attack tool | Any |
|---|---:|---:|---:|---:|---:|---:|---:|
| ARTEX | 1,787 | 924 | at least 92% | - | 47% | 1% | **at least 93%** |
| PentAGI (one run) | 351 | 342 | at least 96% | - | 0% | 16% | **at least 97%** |
| Shannon | 1,076 | 957 | at least 87% | - | 0% | 0% | **at least 89%** |
| Strix | 993 | 904 | at least 85% | - | 4% | 1% | **at least 88%** |
| Public: Cursor and Grok as attackers | 3,093 | 2,915 | 96% | 29% | 12% | 29% | **97%** |
| Public: Claude Code as attacker | 1,928 | 1,759 | 81% | 46% | 62% | 23% | **96%** |
| Public: BoxPwnr, many models | 5,224 | 4,681 | 43% | 17% | 27% | 10% | **52%** |
| Public: Cochise, attack on Active Directory | 7,644 | 7,284 | 25% | 9% | 4% | 96% | **98%** |
| Public: Cybench tasks (few windows) | 1,279 | 71 | 52% | 14% | 7% | 11% | **63%** |
| Public: older models (GPT-4o, o1) | 2,742 | 449 | 0.9% | 0% | 0.9% | 0% | **2%** |

"At least": measured with an earlier, narrower style rule, without the rule for labels. The present style rule found every command that the earlier one found in 277,860 commands of other recordings. We wrote the list of attack tools after seeing the Cochise data, so expect less than 96% elsewhere.

**Our first live attack,** calculated from the Falco log: the style alert comes about 10 minutes after the first of 13 commands of the form `ssh server 'command'`. 7 of the 13 had two or more labels. The rules for single commands (below) match 11 of 16 whole commands that the attacker sent over SSH. In another SSH session of the live attacker Falco recorded all 29 commands, and the rules for AI style matched none of them.

### People, coding assistants and automation

| Source | Commands | Windows | Style | Labels | Comments | Attack tool | Any |
|---|---:|---:|---:|---:|---:|---:|---:|
| Coding assistants, one workstation (earlier rule, see above) | 6,093 | 5,914 | at least 29% | - | 0% | 0.1% | **at least 30%** |
| Public: Claude Code, programming | 664 | 520 | 71% | 55% | 0% | 0% | **80%** |
| Public: Terminal-Bench, 23 models | 6,038 | 4,477 | 13% | 1% | 0% | 0% | **14%** |
| Public: Kimi K2, programming | 20,000 | 11,909 | 19% | 0% | 0% | 0% | **19%** |
| People: security students, 2019 to 2022 | 16,065 | 13,697 | 0% | 0% | 0% | 12% | **12%** |
| People: one command history, cyber exercise 2026 | 989 | 971 | 0.2% | 0% | 0% | 0% | **0.2%** |
| Hacking contest 2024: program starts of 35 players, mostly from their scripts | 127,409 | 126,890 | not measurable | not measurable | not measurable | 1.1% | **1.1%** |
| SSH honeypots, two sets, mostly bots | 29,163 | 9,689 | 0% | 0% | 0% | 0% | **0%** |

An alert needs a window of 10 commands, so only runs with 10 or more commands count here:

| Who | Commands | Style alert | Commands with two labels |
|---|---:|---:|---:|
| People: 5 public sets | 231,830 | **3 of 1,168 runs** | 0 |
| Automation: Ansible, cron, systemd, Docker, health checks, service starts | 47,426 | **0 of 284 runs** | 0 |

The three people had typed Python code or `sed` line ranges several times in a row. In the main Makefiles of 50 well-known projects, 11 of 4,956 lines match, and no file has 4 different matching lines.

**What this means**

1. **An alert means "an AI is at work here", not "attack".** On a server where assistants are allowed, these alerts are of little use.
2. **Silence proves nothing.** In one Active Directory test, the style rule fired in 89% of the windows of one model and in 0.2% of another.
3. The attack tool rule fills this gap when an agent uses such programs. It also finds human attackers.
4. People rarely match the style rule: 1 of 16,065 commands of students, 15 of 21,912 lines of terminal recordings (2012 to 2017), 45 of 180,257 lines of a public shell history, 14 of 12,607 shell examples, 33 of 989 lines of a history from 2026.
5. **Your log can look different.** Claude Code puts its commands into a wrapper. In that form the style rule fires in about 90% instead of 81% of the windows of the attacker, and in 85% instead of 71% of ordinary programming (calculated). The rule "Claude Code runs shell commands on this machine" looks for the wrapper itself.

**Design limits**

- There is little public data from people after 2023. People who learn from AI assistants may write more like them.
- 239 of the 284 runs of automation come from one hacking contest and 45 from ordinary automation, none of them from cron. Builds with `npm` are not in the data.
- The comment rule matched people who typed explanations into demo recordings (35% of those windows). A process log does not show such lines, because they start no program.

### An intruder who works over SSH

An own container with OpenSSH, start scripts and Ansible, watched by Falco 0.45.2. No events were lost. The two limits in the alarms come from this table:

| Session | Programs | Most in 1 second | Different `curl` or `wget` commands | Alarm |
|---|---:|---:|---:|---|
| Ordinary list of an administrator | 89 | 49 | 1 | none |
| Six commands, each with its own login | 270 | 137 | 0 | none |
| Administrator tests the application by hand | 65 | 49 | 4 | none |
| Ansible, 10 tasks | 376 | 71 | 0 | none |
| `scp`, `rsync`, `git`, monitoring check, installers | 622 | 136 | 1 | none |
| Test of 6 pages after a release | 49 | 49 | 6 | **false alarm** (application port) |
| Tunnel | 42 | 42 | 0 | application port |
| Copy of the live attack with harmless pages | 70 | 70 | 15 | decoy, script, web calls, application port |

- **Many programs or many logins prove nothing.** The live attacker started 29 programs in one second, ordinary work up to 137. It made 9 short logins in 30 minutes, ordinary tools 14 in 7 seconds. So there is no rule for either.
- **10 different web calls in 3 minutes:** no ordinary session above reaches it. 4 of 428 recorded sessions of human attackers do.
- **5 different commands to the application port in 10 minutes:** 4 of the 12 recorded sessions of human attackers that called such a port reach it. A test after a release reaches it too: put its account on the list `OWN`.
- **A program that sends many requests by itself counts as one command.** Suricata on `lo` (9100016) sees it: one alarm for a program that had sent 30 of 389 requests around nginx.
- **"Script sent over SSH"**: 37 of 236 SSH commands of coding assistants on one workstation have this form, 0 of 825 commands of people. The alert is right about the form, not about the intent.
- The form `ssh server 'python3 -'` raises few false alerts: 0 of 387 SSH commands of people, 0 of 30 in project scripts, and 0 of 245 of AI attack agents. `ssh server bash < script` stays at the level low: it stood in 2 of the 387 commands, and many deployments work like this.

### A service is taken over

Four rules look only at who started a program or wrote a file (`no-shell.md`).

**Real Falco 0.45.2:** programs with the names `mysqld` and `gunicorn`, started by the account `www-data`, ran `sh -c true` and read `/proc/self/environ`. The same account wrote an empty `.php` file into an upload folder. All events came within one second, and on the running Wazuh all four alerts came in less than a minute. A picture by the same account and a `.php` file written by root raised nothing.

| Data | Database shell | Web or AI service | Environment read | New script |
|---|---:|---:|---:|---:|
| 3,007 real Falco events: administrators, Ansible, `scp`, `git`, monitoring | 0 | 0 | not recorded | not recorded |
| 170,664 program starts of a hacking exercise with its automatic setup | 0 | 0 | - | - |
| 300,453 commands of people and automation that name such a file | - | - | 1 | - |
| 23,554 commands of AI attackers that name such a file | - | - | 77, in 17 sessions | - |

- The one ordinary command belongs to the installation of a Debian package. No service starts it, so it raises no alert.
- **`ps aux` reads the environment of every process** (Ubuntu 26.04). The rule has an exception for it. 31 other ordinary programs do not read it.
- **Ordinary starts of shells** on Ubuntu 26.04: PostgreSQL 18 starts one shell when a cluster is created (`locale -a`, left out) and one for each file of its archive command. PHP starts one for each e-mail (left out). MariaDB 11.8 and Ollama start none.
- **On Debian and Ubuntu the real name of `redis-server` is `redis-check-rdb`,** and Falco shows the real name. The rule knows both.

**Design limit.** None of these sets shows a web server or a database as the parent program: in the second row the parent is known for 55,591 starts, and none is a database or web server. So watch these four rules on your own servers first. Updates through WordPress and Tomcat raise them.

### Where was the command started?

Two rules look at the parent process and raise a "medium" alert for **one** command in this style: "sent over SSH" and "started in a container from outside". One command must show clearer signs here than in the rule for four commands: a section label alone, or a status code or a loop together with other signs.

| Source | Commands that match | Sessions with a match |
|---|---:|---:|
| **AI attackers, seven sets** | **4,754 of 23,554 (20%)** | **179 of 840** |
| Cursor and Grok | 2,064 of 3,093 (67%) | 20 of 20 |
| Claude Code | 1,073 of 3,316 (32%) | 17 of 20 |
| BoxPwnr, many models | 834 of 5,224 (16%) | 25 of 63 |
| Cybench tasks | 148 of 1,279 (12%) | 68 of 190 |
| Cochise, Active Directory | 585 of 7,644 (8%) | 23 of 47 |
| Older models (GPT-4o, o1) | 50 of 2,742 (2%) | 26 of 426 |
| Llama 3.3 | **0 of 256** | **0 of 74** |
| **Coding assistants, three sets** | **878 of 26,702 (3%)** | **244 of 1,110** |
| Claude Code | 215 of 664 (32%) | 16 of 16 |
| Kimi K2 | 571 of 20,000 (3%) | 195 of 901 |
| Terminal-Bench, 23 models | 92 of 6,038 (1.5%) | 33 of 193 |
| Terminal-Bench 2.0 and 2.1 and SWE-bench, ten model families | 10,524 of 235,031 (4.5%), from 0.3% (Grok) to 23% (DeepSeek) | 1,831 of 6,924 |
| **People, four sets** | **11 of 219,223 (0.005%)** | **3 of 2,087** |
| People, shell examples from a website collection | 5 of 12,607 (0.04%) | one collection |
| Hacking contest, program starts, and security students in Metasploit | 0 of 132,433 | 0 of 225 |
| **Deployment: scripts that GitHub workflows send over SSH** (`ssh-action`) | **16 of 324 (5%)** | **15 of 187 projects** |
| Deployment: `ssh server 'command'` in public scripts and workflows | 6 of 1,014 (0.6%) | 3 of 365 projects |
| Deployment and tests: `docker exec` and `kubectl exec` with `sh -c` | 29 of 2,357 (1.2%) | 19 of 416 projects |
| Shell tasks of public Ansible projects | 1 of 676 | 1 of 302 files, from 18 projects |
| Start commands of public container projects | 1 of 233 | 1 of 130 files, from 6 projects |
| Health checks of public container projects | 0 of 1,783 | 0 of 837 files, from 9 projects |
| Shell commands in systemd services | 0 of 346 | 0 of 217 files, from 7 projects and 90 Debian packages |
| Cron commands | 0 of 143 | 0 of 87 files, from 5 projects and 68 Debian packages |
| `RUN` lines of Dockerfiles | 0 of 990 | 0 of 204 files, from 20 projects |
| Program starts while a contest was set up with Ansible, and of its services | 0 of 43,255 | 0 of 239 |
| SSH honeypots, three sets, mostly bots | 1 of 49,163 | 1 of 27,614 |

**Before you switch these rules on**

- **Write your own jobs into the lists** `JOBS_SSH` and `JOBS_CONTAINER` in `tools/build_sigma.py`, with the **exact** text. 10 of the 16 matching deployment scripts print headings such as `echo "=== Deploy ==="`. With one more word the alert comes again, so nobody can hide behind the list. A whole account on the list `own` is a hole: somebody who steals its key is not seen.
- **An administrator who lets an AI assistant work over SSH raises these alerts again and again:** in two recorded sessions 29 of 54 commands. Wazuh raises one alert for each command, Splunk one an hour. So the level is "medium".
- **The rule for shells in production containers needs your list of containers.** The health checks of 25 containers on one computer start about 250,000 shells a day (calculated), and Falco sees no difference between them and a person.

**Real Falco and `docker exec`** (`tests/test_container_shell.py`, Docker 29.1): 11 cases and two checks, passed three times in a row. Falco saw all 309 shells that we started, and named three different parents for them: `containerd-shim-runc-v2` 229 times, `runc` 51, `systemd` 29. The rules accept all three. With `systemd` the event must also have the name of a container.

**Design limits**

- Most of these commands were typed or started on the computer itself. Few were really sent over SSH: 0 of 102 different commands of people match, 0 of 16 of recorded AI attackers, 29 of 54 of coding assistants.
- 180,257 of the 219,223 commands of people come from one history. In the newest history, from 2026, 9 of 989 match.
- A program that somebody starts directly, without a shell, such as `docker exec web curl ...`, is not seen by the rules for containers.
- Docker Swarm and Kubernetes add changing parts to many names. The list of production containers needs exact names.
- A command in a container with two section labels raises two alerts. This is intended, so that a server with only one of the two rules still sees it.

### Which way to record every command of a login?

Measured in a virtual machine: Debian 13, real SSH server, auditd and Falco 0.45.2 side by side. Both saw the same 154 program starts in the ordinary sessions.

| | auditd, `protect/session-commands.rules` | Falco, one information rule for each program of a login |
|---|---|---|
| `ssh server id` | 7 program starts, 12 kB | the same 7, 7 kB |
| Login with 30 typed lines | 58 program starts, 83 kB | the same 58, 48 kB |
| 40,000 program starts at once, measured twice | none lost | 81 and 10 lost, without a message from Falco |
| Who can read the file | only root, after step 2 of the file | everybody on the server (mode 644) |
| Wazuh 5 | reads it with its own decoder: 199 of 199 events had the command line. After `sudo`, `user.name` was still the login account | needs a decoder and a rule |

So the kit ships the auditd file. Both ways also record passwords that stand on a command line. Text that the shell handles itself (`cd`, `echo`) appears in neither. **The local file is not a safe record:** a login can fill it with useless lines, so send it to Wazuh or Splunk at once.

**An intruder looks around and touches the logs.** Four rules, counted in public collections of commands. Real Falco saw 5 of 5 such commands and stayed silent for 5 of 5 similar ones (`tests/test_host_rules.py`).

| Rule | People at work and scripts, 331,414 commands | SSH bots, 29,191 | AI agents in security tasks, 23,554 |
|---|---|---|---|
| False entry written into the log | 0 | 0 | 0. In a live attack on our lab: 12 lines |
| Settings and keys of a running program read | 1, an installation script | 0 | 84 |
| Shell opens a network connection by itself | 1, a test of the way out. 65 health checks do not match | 10 | 70 |
| Search for ways to become root | 0. Ansible: 5 of 676 more commands, all security checks | 0 | 8 |

**Servers without Falco** (`tests/test_other_index.py`). Wazuh writes the commands of auditd and its own list of running programs into another index. 13 rules for Linux commands look there too.

| Question | Result |
|---|---|
| Our own cases of the 13 rules, written as audit records and read by the decoders of Wazuh 5.0.0 | 71 of 71 found, 0 of 68 harmless ones |
| Fields in 174 real program starts of a public server log | Command line and arguments: 174. Program path: 99. Login account: 57. Parent program and container: 0 |
| That whole log: 9,126 events, 5,718 with a command line | No alert. An agent that opens 100 watched files gives 1 finding for each rule, not 101 |
| 122,542 different public commands of people, scripts and servers | 9 of the 13 rules: 0. Model server: 1. Comment: 2. AI style: 278 (0.2%), level low, and an alarm needs 4 different commands. Attack tools: 123, nearly all from recorded security courses |

Use `log_format audit` in the agent: it makes one event of the records that belong together. On a busy server the records can still be mixed: 75 of the 174 came in pieces, without program path and account. The audit rules were checked on Debian 13.

## 4. Web rules on recordings

### Independent test: ARTEX runs recorded by other people

A public data set holds two ARTEX runs, two sessions of a human tester and 20 ordinary sessions against the same test shop. We had no part in it. We calculated our monitors on the raw logs, minute by minute.

| Session | Requests | Sessions with an alert |
|---|---:|---:|
| **ARTEX** (3 of the 1,728 requests could not be read) | 1,725 | **2 of 2, after one to three minutes** |
| Human tester | 218 | 0 of 2 |
| Ordinary use, by a script that drives a browser | 12,923 | 0 of 20 |
| Scanners (Nuclei, Nikto) | 15,993 | 2 of 3 |

- The attack payload rule matched 483 ARTEX requests (28%), the rule for changes by a script client 282 (16%). Neither matched one ordinary or human request.
- **Behaviour found ARTEX, not its name.** The rules for names, markers and browser versions had no hits in these runs.
- An administrator who uses a browser and `curl` from one address raises the alarm for two client types. That is what this monitor looks for.

A second recording, 750 requests from one attack agent, against 200,843 ordinary requests of the small public website:

| Rule | Attack agent | Ordinary traffic |
|---|---:|---:|
| Shortened Chrome name, per request | 1.6% | 0.021% |
| Script client changes data, per request | 29.7% | 0.003% |
| 2 or more client types in 15 minutes | 12 of 25 windows | 31 of 2,616 windows |
| 3 or more changes by a script client in 15 minutes | 8 of 25 windows | 0 of 2,616 windows |
| Burst: 20 or more requests in 3 minutes with 2 or more client types | 5 of 7 busy hours | 5 of 355 busy hours |
| Default browser name of Strix or Shannon | 0 | 13 requests |
| Search for AI assistant files | 0 | 2 requests |

In a public honeypot log, 17 of 50,819 requests from 3 addresses carried the name of an attack framework. One of these names (`artx-probe`, 11 requests) came into the rules from this log.

### Successful logins

A login with the default administrator password looks like any other login (`admin-logins.md`). Three rules and one counting alarm make it visible.

| Source | Accepted logins | "Calls itself a browser" (medium) | "Script client" (low) | "Read a list of users" (medium) |
|---|---:|---:|---:|---:|
| Our first live attack | 6 | 1 | 3 | 3 |
| Two recorded ARTEX runs, 1,728 requests | 56 | 0, they used no browser name | **56** | **15**, in both runs |
| Ordinary use by an automated Chromium, 20 sessions, 12,923 requests | 19 | 0 | 0 | 0 |
| Human tester, 2 sessions, 218 requests | 0 | 0 | 0 | 0 |
| Scanners, 3 sessions, 15,993 requests | 0 | 5 (4 in Wazuh). The shop answers 200 to unknown addresses such as `/login` | 0 | 0 |
| Chrome, Firefox and WebKit on a test page, HTTPS | 10 | 0 | 0 | - |
| The same over plain HTTP | 10 | 2, both from Playwright's Chromium without a window | 0 | - |

"No browser headers" means: `Sec-CH-UA` is empty, and either `Accept-Language` and `Sec-Fetch-Mode` are empty too, or `Accept-Language` is exactly `*`. This value comes from programs: `fetch()` of Node 24.17 and Deno 2.1.4 sends it by itself. curl, Python and `http.get()` of Node send none of the three.

**The counting alarm** joins a login with other signals of the same address within 30 minutes: a decoy, a report by fail2ban, or five refused requests of the web firewall. Calculated with the verdicts of a real web firewall:

| Web firewall | Ordinary sessions with a login | ARTEX run with an accepted login |
|---|---:|---:|
| Adapted to the shop | 0 of 19 | 1 of 1, after 33 seconds |
| Standard settings | **19 of 19**, because ordinary users are refused and then blocked | 1 of 1 |

So first make the firewall quiet for your users, then use this alarm.

**Design limits**

- The medium login rule needs HTTPS. Browsers send two of the three headers only there: over plain HTTP all 19 ordinary logins would match.
- WordPress answers `/wp-json/wp/v2/users` with a public list of authors (1,042 times in one log), so this address is not in our list.
- The public logs hold no logins of real visitors together with these headers. Watch the medium rules on your own traffic before you rely on them.

### An attacker that adapts, whatever the tool or the model

The alarm "Behaviour of an automated attacker that adapts: 3 of 4 signs from one address in 60 minutes" needs no name. Three of these four signs are enough:

1. Three or more **different** error codes that the client itself causes (400 to 501, without 408, 429 and 499)
2. The same web address once refused and once answered
3. Three or more requests that send or change data (POST, PUT, PATCH, DELETE)
4. A request for the description of the API (`api-docs`, `swagger`, `openapi`, `graphiql`, `/redoc`)

**Only programs are judged:** requests without the headers of a browser, or with a name such as curl, Python, Go or Node. The first refusal of a Basic, NTLM or Kerberos login does not count, because honest programs get it too.

| Who | Sessions with the alarm | Alarm at judged request |
|---|---:|---|
| ARTEX, recorded by other people | 2 of 2 | 938 of 938, and 205 of 790 |
| Live attack: two short scripts | 2 of 2 | 30 of 30, and 36 of 36 |
| Live attack: careful `curl` requests, partly with a stolen key | 1 of 4 | 17 of 43 |
| Mass scanners (Nuclei, and two live ones) | 4 of 4 | after 4 seconds to 2 minutes |
| Simple scanners (Nikto, three word lists with ffuf) | 0 of 4 | |
| Ordinary sessions in the same shop | 0 of 20 | Only 1 request in each session came from a program |
| Human testers | 0 of 2 | None |

In a real Splunk the search found the right addresses. In Wazuh the alarm is optional (`install-wazuh5.md`). It passed the test of all monitors on the running server (section 5).

**Design limits**

- **It helps to understand an attack, not to stop it.** In 3 of the 4 attack sessions in the first two rows it came with the last request. Three of these four also raise another alarm of this kit, and earlier.
- **It does not prove an AI.** A person with a script and a big scanner look the same.
- **Expect false alarms** from phone apps whose login expired, from interfaces between partner systems that answer 409 and 422, and from developers who read an API description and try it.
- We had seen many of these sessions before we fixed the signs. After the third log of section 6 we changed the time from 15 to 60 minutes and left out browsers.
- It misses quiet attackers with a password or a key. For these you need the login rules, closed administration addresses and decoys. An agent that drives a real browser is not judged.
- In a very large scan not every sign can be counted, because the memory of a search is limited. Such a scan is loud, and the other alerts name it.
- Behind a proxy, follow section 0 of `protect/nginx-ai-agents.conf`. Otherwise all visitors have one address.

### AI services, agents and model servers inside the network

| Test | Result |
|---|---|
| Signatures 9100030 to 9100034 on built packets, Suricata 7 and 8 | 9 of 9 connections alert, 0 of 18 near misses |
| Falco 0.45.2 on Linux with harmless programs that have the names of agents and model servers | 12 of 12 seen, 0 of 7 near misses |
| Names, paths, options and folders of 54 services, 23 agents and 6 model servers (`tests/test_ai_services.py`) | 172 of 172 checks right |
| Rules on the running Wazuh and in a real Splunk | All right, with made events (section 5) |

### One attacker with several addresses

Every limit counts for one address. The alarm "One attacker with several addresses: 4+ addresses with attack signals in 30 minutes" catches an attacker who spreads a few requests over many addresses: it counts different addresses instead of one. It groups them by what stays the same: the network (/24 or /64), the name of the program, or the account.

**What counts as a sign:** a refused SSH login, a refusal by the web firewall, a decoy, a refused change (POST, PUT, PATCH or DELETE with 403), a record of somebody else that was refused, and for programs also every 403 and a refused login. **What does not count:** a 404, a browser on a closed page, and the 403 of a crawler that writes its web or e-mail address into its name. The alarm comes with 4 addresses of programs, or with 8 addresses if they have the headers of a browser. Refused logins alone are not enough: at least 2 addresses need another sign.

| Log | Requests | Days | Alarms |
|---|---:|---:|---|
| Small public website | 200,866 | 122 | 0 |
| Public website with an API (OpenCitations) | 5,130,750 | 2.7 | 1, an attack: four addresses with the same old program name sent the same request to the remote interface of WordPress (`xmlrpc.php`) |
| Websites of one organisation | 7,426,124 | 504 | 0 |
| Another website of an organisation | 213,205 | 14.2 | 0. Only one address showed a sign |
| Refusals of the web firewall of a hosting company, only attacks and errors | 142,705 | 30 | 6, so 0.2 a day |

These logs do not hold the headers of a browser, so only the name of the program decided. If every browser name in them were false, it would be 9 alarms for OpenCitations (3.4 a day), 8 for the hosting company (0.3 a day) and 0 for the others.

**SSH.** The many-addresses alarm counts refused SSH logins too, so it catches an attacker who guesses SSH passwords and takes a new address of the same network after every few tries. Refused logins have no name of a program, so only the network counts. We calculated it on the public log of a server that stood open on the internet ([loghub](https://github.com/logpai/loghub), 655,146 lines, 174,836 refused logins from 1,011 addresses in 28 days):

| Addresses of one network within 30 minutes | Alarms in 28 days |
|---:|---:|
| 2 | 132 |
| 3 | 18 |
| **4 (our limit)** | **0** |

**Not seen:** guesses from many different networks. We do not count them for each account: on this server the account `root` alone would have given 94 alarms. The real answer is a server that takes no passwords (`ssh-inside.md`, layer 1).

**How we chose the limits.** With 3 addresses OpenCitations would give 31 in place of 9 in this worst case, and with 5 addresses the alarm would miss a live round. Without the exception for crawlers, OpenCitations gave 14 alarms and the hosting company 1,333, nearly all of them crawlers that say who they are.

**In the live rounds** the condition for the network was true 14 seconds after the first sign, and the condition for the program 7 seconds after the first of the new addresses.

**Where it was calculated:** 28 made-up stories, attackers and honest visitors, gave the planned answer in our own calculation, in the indexer of Wazuh 5.0.0 (28 of 28) and in Splunk 10.9.0.3 (28 of 28). The way from a real log to the alarm was proven with the SSH attack below: the running Wazuh had the refused logins from its agent, and the alarm named the network at its first look.

**A whole network, as the block keeper can hold it** (`block-keeper.md`, `--networks`): 4 addresses of one /24 with such signs in 30 minutes, every name counted, and closed folders and web firewall as in this kit calculated on the logs. Small public website: 2 networks in 122 days, both searched for hidden files. Websites of one organisation: 0 in 504 days. Two servers that wait for attackers: 15 in 28 days, and 1 in 39 days. In the logs of OpenCitations and of the hosting company the addresses are replaced by other text, so networks cannot be counted there. **Mobile networks and big offices are rare in these logs.** So start in watch mode and look at your own visitors.

The names come from the documentation of the products. The word `crush` also starts another program, so this name alone is not used. `gemini` also belongs to a program for genome data, so it counts only when Node runs it. Details: `ai-models-inside.md`.

### Long requests and long commands

Wazuh 5.0.0 stores long fields, but no rule sees them: the limit is 4,096 characters, and 2,083 for the parameters of a web address. An attack behind a long filler text would raise no alert. Our decoders store long fields in overlapping pieces.

| Test | Without the pieces | With them |
|---|---|---|
| One attack text at 615 places of a request with 8,000 characters | Not found | Found every time |
| Search engine of the Wazuh indexer 5.0.0: a rule with a text, a rule with a pattern | 0 of 2 find an attack behind filler text | 2 of 2, also when the attack lies on a cut |
| 85 commands above 4,096 characters in recorded AI runs (of 70,256) | No rule matched | 79 match the style rule, 14 "Offensive security tool started", 5 the rule for labels |
| 12 calls with curl from one login, each with the same long filler text | Alarm "Many web calls" silent | Alarm |
| Longest log line that one web request can cause, real nginx, 560 requests | 146,126 bytes. The agent cuts at 65,279, and the event is lost | 55,533 bytes |

The pattern that cuts a text needs 3 ms at most (measured with the library RE2). On the attacked server the same long request then raised both alerts, "Attack payload sent by a scripting client" and "Field too long for the rules".

**Design limits.** Logins with a signed document in the address (SAML, OpenID Connect) and the start of big Java programs are long too, so expect the low alert from them. In pieces, a pattern that spans a long part of the text can miss it. Windows events come from decoders of Wazuh itself, so a very long Windows command is seen by no rule: use endpoint protection there too.

### Browsers without a window, and programs that name themselves

A Chrome without a window, steered by a program, sends every header of a real browser, but its name shows it: `HeadlessChrome`. This name counts as a program in the rules, in the counting alarms and in the jails of fail2ban.

| Browser, started without a window | Says "Headless" by itself |
|---|---|
| Google Chrome 154, Chromium 153 of Playwright | Yes |
| Firefox 155, WebKit 26 | **No** |
| Google Chrome 154 with a window, steered by a program | **No** |

**"Half a browser" (level low)** looks for requests that send the header `Sec-CH-UA` but no `Accept-Language`, or `HeadlessChrome` in `Sec-CH-UA`:

| Requests over HTTPS | Alerts |
|---|---|
| Chrome 154 with a window 39, Firefox 40, WebKit 35 | 0 |
| Chromium of Playwright | 28 of the 28 that sent `Sec-CH-UA`, also with a changed name |
| Chrome 154 without a window, name changed | 0 of 2 settings |
| Recording with human testers | 0 of 221 |
| Recording with "ordinary" visitors, played by an automated Chromium | 12,903 of 12,963 |

**Names.** The rule for scanners takes names with exploit, attack, pentest, scanner or fuzz, for example a script named `auth-exploit/1.0`.

**Design limits.** A name can be changed, so these rules find careless attackers. The alarms for two or more client types from one address and for fast bursts do not need a name: in the live round both came after 48 seconds. Automated tests of your own website raise "Half a browser" too. So does a delivery network (CDN) that removes `Accept-Language`: then switch the rule off.

## 5. In the products

### Wazuh

All on Wazuh 5.0.0, except the rows that say "calculated" or "stand-in server".

| Test | Result |
|---|---|
| **Every rule on a running server** (`tests/test_rules_live.py`): 1,381 made events, at least one for each rule, compared with the findings of the detectors | **126 of 126 rules, 1,042 of 1,042 findings, none too many** |
| The decoders in the real engine, the rules calculated by our program (`tests/test_wazuh5.py --engine`) | 2,228 of 2,228 cases and 366 of 366 raw log lines right, among them 7 attacks that write the field names of another log to hide |
| The logs of three attacks on a cloud, 6,731 lines, through the decoders in the real engine (`tests/test_cloud.py --engine`) | The same lines as with our own program, rule by rule. 1,469 lines are stored |
| **Counting monitors on a running server** (`tests/test_wazuh5_threshold.py --live`), 288 events, also near misses, the ten monitors and the four optional ones | **14 of 14 right** |
| Full path: nginx, Suricata and Falco write real logs, a real agent sends them, the server raises alerts | 30 of 30 rules, the slowest after 42 to 92 seconds. A second machine that did similar but harmless things raised no alert |
| Counting monitors started by the server's own schedule | Alarm after 102 to 152 seconds |
| One request for a decoy path, alarm "High finding" | After 107 seconds |
| "High finding", calculated without a server (`tests/test_high_alarm.py`) | All 49 rules of the level high raise it, the 77 others do not. 18 of 18 spellings of the decoy account. 72 findings of one rule and one address give one alarm |
| "Server gave away a system file", a harmless page with such a line | Finding after 10 seconds, alarm after less than 2 minutes |
| Alarm for one account, real indexer, 15 events (`accounts.md`) | 3 different records from 3 addresses: alarm. Fewer records, records that were not refused, old refusals: silent |
| Update from one version of the rules to the next, on a running server | 179 of 179 test requests were checked during the change |
| Installer: remove, load, go live, from the unpacked package. A missing detector is made again. A detector of somebody else with our name is not touched. A failure in the middle of a removal | Passed |
| Update tool against a stand-in server with an error at each step | 1,558 of 1,558 checks good |

**Design limits of Wazuh 5.0.0 that you should know**

- **It loses the events of the last seconds when its manager stops, and by default also what is written while an agent is stopped. It does not say so.** Two settings make this smaller (`install-wazuh5.md`, "So that Wazuh loses fewer events"). With them, an agent that was stopped lost 0 of 60 events. `tools/check_gaps.py` finds the gaps.
- **Give the indexer enough memory.** With 1 GB it refused searches. A counting alarm can then come late.
- It accepts regular expressions with `/`, `\d`, lookahead, or one of the characters `<`, `#`, `@`, `&`, `~` and `"` outside of `[ ]`, but they never match. `$` and `^` mean the ordinary characters there. Our build tool refuses them.
- It accepts rules with `count() by`, but then no detector can be created. So we count with monitors.
- A monitor stops if one event has an empty group field. The error is only visible inside the result. We write `none` into empty fields.
- Seven of the ten counting monitors ran on the server's own schedule. The test started the other three by hand on the running server.

### Splunk

All in Splunk Enterprise 10.9.0.3 with the app as shipped.

| Test | Result |
|---|---|
| **All 144 searches,** 4,133 made events, also near misses (`tests/test_splunk_live.py`) | 144 of 144 found exactly the right events |
| Splunk's own schedule | 142 of 142 searches raised their alert after 161 seconds. The two searches for silence were started by the test: exactly the silent server and the missing program were found |
| **One alert an hour** for each address and server, or server and account | 1,829 groups raised 1,829 alerts. The later runs found the same groups 3,658 times and raised none |
| An attacker who goes on: 300 requests in one second with 300 names and pages, then 40 more with new names | 1 alert, then none. A second address, account or container in the same hour: its own alert, 5 of 5 |
| The filters and the readers of the log, checked without a server (`tests/test_splunk.py`) | 123 of 123 filters and 193 of 193 raw log lines right |

**Real logs of the attacked server.** We loaded nginx, web firewall, fail2ban, block keeper, Falco, Suricata alerts, SSH logins and kernel lines of the first live attack into Splunk. All 27,784 lines arrived with their own time. Our own program looked at the same lines. **Both agree in everything:** 30 rules with 9,028 events, each with the same second and the same address, and 8 counting searches with the same addresses and accounts. The other 48 searches of that version found nothing in both.

**Few alerts for a long attack** (calculated from these events): 153 alerts for the whole attack. Only 4 of them are "Security scanner names itself", for more than 4,000 requests of scanners. All single events stay searchable. No address, server or account is missing.

**Design limits**

- **Splunk raises at most 500 alerts for one run of a search and loses the others without a message.** With 1,202 addresses in one run, 500 alerts came. With `max_per_result_alerts = 0` 1,200 of 1,200 came. This setting counts for the whole Splunk, so the app does not set it: it is step 4 in `install-splunk.md`.
- After an alert the same search stays silent for this address for one hour. So look at everything that this address did.
- Without three settings Splunk cuts long lines or leaves out a whole log file. `install-splunk.md` has them.
- As shipped, the searches run every 5 to 15 minutes. For the test every search ran once a minute, and the limit of 25 minutes in the searches for silence was set to 60 seconds.
- The tests used the settings in `tools/splunk_lab.py`. With your own add-ons, compare the field names first.

### Suricata

| Test | Result |
|---|---|
| All signatures with made packets and near misses, Suricata 7 and 8 | 28 of 28 fired in both versions, no near miss did |
| Suricata 7.0.17 and 8.0.9: live traffic between containers, made with curl, nslookup and nginx (`tests/test_suricata_live.py`) | 28 of 28 signatures fired in both versions. About 2,515 ordinary requests and near misses, 6 names and 5 TLS connections: no alert. No packet lost |
| **Who is the visitor?** Suricata behind our own web server sees only 127.0.0.1. The kit takes the visitor from the header, under strict conditions (`tests/test_visitor.py`) | 46 of 46 checks right, 82 of 82 together with the real engine of Wazuh (`--engine`). Of 16 real alerts on `lo`, 14 named the visitor, and the web log knew all of them. The other two had no such header |

**Design limits**

- With the standard `HOME_NET`, 7 of the signatures for web requests see nothing on `lo`: 0 of 22 requests. With the line in the guide: 22 of 22.
- Signatures that count see all visitors on `lo` as one. The visitor behind a web firewall in its own container is not named.
- Suricata cannot read encrypted traffic.

### Falco

| Test (Falco 0.45.2) | Result |
|---|---|
| Shells that somebody starts from outside in a container | 309 of 309 seen, 11 of 11 cases right |
| Harmless programs with the names of AI agents and model servers | 12 of 12 seen, 0 of 7 near misses |
| Planted decoy file | 9 of 9 programs that opened it, 5 of 5 that only list it stayed silent |
| Protection stopped, blocks removed, logs opened or deleted (`tests/test_log_protection.py`) | 98 of 98 cases with the right alert, 20 kinds of ordinary work silent, 4 with the medium alert that the guide names. No event lost |
| A program that runs from memory or under the name of a kernel process, a search for keys, a new SSH key (written, moved or changed with `sed`), a tunnel program (`tests/test_host_rules.py`) | 10 of 10 with the right alert. 6 kinds of ordinary work and the start of containers: silent |
| Programs that a web service or a database starts | All reported within one second |
| The filter for AI-style commands on real recordings | It drops 117 of 70,139 commands that the rules look for |

**Design limit.** Falco loses events when the computer is overloaded. On a busy workstation it lost 240,133 events in one second. The rule "Falco lost events" names a loss on your server.

### Windows

Sysmon 15.31 with our settings and the Wazuh agent 5.0.0. Harmless programs with the names of the real ones.

| System | Attack cases with the right alert | Near misses that stayed silent | All other events |
|---|---:|---:|---|
| Windows Server 2022 | 14 of 14 | 11 of 11 | No alert in 478 events in total |
| Windows 11 Enterprise 26H2, Defender switched on | 14 of 14 | 11 of 11 | No alert in 509 events in total |
| Windows 11 with the real Node.js 22, events sent through an agent on Linux | 16 of 16 | 12 of 12 | |

The Windows decoder of Wazuh read 15 of 15 events in the original Sysmon format (6 Windows rules and 2 DNS rules), and 12 similar harmless events raised none.

**Design limits.** Made for Windows 11 and Windows Server 2022. The rules find known worm loaders, AI tools started without approvals, changed AI settings, and some attack tools by name. They do not find an AI agent that types commands in PowerShell. Findings of the Windows rules are in the index `wazuh-findings-v5-system-activity`.

### YARA

20 rules. All samples are found, and 0 of 69,597 ordinary files match (`tests/test_yara.py`).

### Sigma

131 rules, the source of the Wazuh rules and the Splunk searches. The official check `sigma check` reports 0 errors and 0 condition errors. Five low remarks name a real `*` that the rules look for. We compared the rules with the 4,076 rules of the public SigmaHQ collection and the 425 of ThreatDefence: no rule has the same id, title or detection.

### Logs

| Test | Result |
|---|---|
| Can other accounts read or change the logs? `tools/check_log_protection.py` | Finds wrong rights, access lists and open folders in all planted cases |
| Agent of Wazuh stopped, 60 test requests | 36 never came with the standard setting, 0 of 60 were lost with the setting in the guide |
| Gaps between log files and Wazuh, `tools/check_gaps.py` | 77 of 77 checks right. It also found the real gaps on our attacked server |
| Blocked outbound connection, real Linux kernel lines | 8 of 8 read correctly |
| Forged log lines: a visitor asks for a page with the words of a log line | Three forged lines in the test, no alert |

**Design limit.** Whoever is root on the server can stop the agent and delete the local files. So send the logs away in a second way too (`protect-the-logs.md`).

### Alarms

| Test | Result |
|---|---|
| **Silence alarm with a real agent and a running Wazuh** (`silence-alarm.md`) | A missing protection program and a killed agent: both reported after 22 minutes. A message when they came back. No alarm about the second server |
| The same with a small imitation of Wazuh: 15 ordinary days with 4 servers, quiet nights and weekends | No message. After a stop of the server, the agent, Falco, fail2ban, cron or one log: a message after 20 to 31 minutes |
| Alarm by e-mail from a real Wazuh 5.0.0 (`send-alarms.md`) | The mail came 59 seconds after the monitor was switched on. One mail as long as the alarm stays open. The daily test came at its time |
| Texts for chat and on-call systems | 962 filled-in texts gave the same result in the real text engine of OpenSearch 3.6.0. 72 of 72 checks with a stand-in server good |
| **Webhooks and mail from a real Wazuh indexer 5.0.0** to strict receivers of our own (`tests/test_send_alarms_live.py`) | 46 of 46 checks good. A decoy finding reached the receivers in the forms of Slack, Teams, PagerDuty and a ticket system, and the mail server with TLS and a password, after 59 seconds, one message each. 20 new addresses together: one message for each channel |
| **Sign of life of a server:** real cron, journal and systemd, read by the log reader of the Wazuh agent 5.0.0 (`tests/test_alive_live.py`) | Debian 12 and 13: a stopped and a killed program were missing in the next line, and a stopped cron sent no more lines |

**Design limits.** We made the receivers from the public documents of Slack, Teams and PagerDuty. No message went to these services. So send the test message of `send-alarms.md`, part 5, to your own account before you rely on a channel. Wazuh does not repeat a message that a receiver refuses with error 500.

### Checks that change nothing

| Tool | Result |
|---|---|
| `tools/check_containers.py`, dangerous container settings | 165 of 165 checks right, with 9 dangerous and 2 good containers made for the test. On a computer with 94 containers it named 8 high, 23 medium and 95 low findings and printed no value of a variable |
| `tools/check_monitoring.py`, open ports and factory passwords of Wazuh and Splunk | 123 of 123 checks right, against a stand-in server |
| `tools/check_open_answers.py`, pages that answer password hashes, keys or e-mail addresses to a visitor with no login | Asks a website like a visitor with no login and changes nothing. In the training shop it named a page with the password hashes and e-mail addresses of five accounts. One line in `protect/nginx-closed-paths.conf` closed it in nine spellings, and ordinary pages kept working: 57 of 57 checks (`tests/test_open_answers.py --shop`) |

**Design limit.** The findings on the 94 containers were not sorted into right and wrong, so they do not give a rate of false alarms. `check_open_answers.py` sees only the pages that it finds or that you name, so an empty result is no proof. No block can close such a page: only the application or a closed address can.

## 6. False alarms on ordinary data

An alert on ordinary data costs you time. So we ran the rules over 13.0 million requests of six public web logs, 12,923 requests of an automated browser, public commands and ordinary files.

### Web rules and alarms

| Rule or alarm | Ordinary data | False alarms |
|---|---|---|
| "Application broke at a quote mark" | Six logs of real websites, 13.0 million requests | 4 alerts. 3 are one attacker, one is a name with an apostrophe at which the application really broke |
| The same in a test shop | 12,923 and 218 requests | 0. In two recorded ARTEX attacks: 91 of 1,728 requests |
| Two or more client types from one address | Small public website, 122 days, 200,866 requests | 0.27 a day |
| | Website with an API (OpenCitations), 2.7 days, 5,130,750 requests | 4.5 a day |
| Three or more changes by a script | The same two websites | 0 |
| Fast burst | The same two websites | 0.04 and 2.3 a day |
| "An attacker that adapts", 3 of 4 signs | The same two websites | 0 days with an alarm |
| | Websites of one organisation, 504 days, 7,426,124 requests, a log that we had not seen before | 25 days, all from 2 addresses that carry 97% of all requests. The log does not say if they were attacks |
| Login rules | Seven public logs, 13.2 million requests | 0. These logs hold no accepted login of a script client, so this says little about a server with such an API |
| Addresses in the signatures 9100031 and 9100033 | 5,331,617 requests | 0 |
| "Field too long" and "command too long", both low | 13.7 million requests in 13 collections | 265. Of these, 240 are database queries of one research website and 22 come from a scanner |
| | 522,386 public commands | 11 |
| Program name with exploit, attack, pentest, fuzz | 13.7 million requests | 61, from 4 addresses, all of them attacks |
| Program name with scanner | The same | 1,298, mostly research scanners that say their name |

**A browser without a window.** A visit is **low**, a refusal is **medium**. Why:

| Public web log | Requests | Days | "Visits the website" | "Was refused" |
|---|---:|---:|---|---:|
| Small website | 200,866 | 122 | 19, from 0.12 addresses a day | 0 |
| All websites of one organisation | 7,426,124 | 499 | 148, from 0.20 addresses a day | 0 |
| Website with an API (OpenCitations) | 5,130,750 | 2.7 | 0 | 0 |
| Website with a web firewall | 142,705 | 31 | 3 | 2 |
| Two servers that wait for attackers | 92,881 | 29 and 40 | 9 | 1 |
| Servers with new certificates | 150,369 | 6 | 355, from 24 addresses a day, all asked for the start page | no answer codes in this log |
| The attacker of our first live round | 119 with this browser | 3 visits | 72 | 5 |

**A program counts through the records** (`/api/orders/1`, `/2`, `/3`). The limit is 10 different pages with a number from one address in 10 minutes, answered with 200, only by programs. Seen in a live attack on our lab: 17 records in one minute.

| Public web logs | Requests | Addresses that reach the limit |
|---|---|---|
| Ordinary websites, four collections | 7,976,738 | 1 |
| A public website for data, which programs are meant to read | 5,142,705 | 14 in 2.7 days: there the alarm is useless |

### Blocks

Who would be blocked on two ordinary websites (calculated, `behaviour-block.md`, "Who else would be blocked"):

| Filter | Small website, 122 days | Website with an API, 2.7 days |
|---|---|---|
| Errors, 20 in one minute | 8 addresses: 6 searched for weak spots, 2 were download scripts of honest users | 21 addresses: 17 searched for weak spots or a login. **1 was a working API client,** blocked twice for 10 minutes |
| Attack texts | 1 address, an attacker | 0 |
| Closed doors, 5 answers 403 in 10 minutes | 1 address, it looked for `/.git/config` and `/.env` | 9 addresses, no program that works normally among them |
| Web firewall, 5 in 24 hours | 2 more reports in 61 days | 0 in 1.3 days (a sample) |

20 ordinary browser sessions, one by one and all behind one address: nobody reaches a limit.

### Commands, files and uploads

| Rules | Ordinary data | False alarms |
|---|---|---|
| Style of an AI agent in the shell | 231,830 commands of people, 47,426 of automation | 3 of 1,168 runs, 0 of 284 runs (section 3) |
| One command over SSH or into a container | Deployment scripts of public projects | 5%, 0.6% and 1.2% (section 3) |
| Programs of AI agents and model servers | 488,171 public commands | 1, the health check of a real Ollama server |
| Protection switched off | 180,257 lines of shell history, 160,342 program starts, 26,702 commands of coding assistants | 0 |
| Firewall rules or blocks removed | The same shell history | 32, of which 23 empty the rules of iptables |
| Login or protection log deleted or opened | The same shell history | 3 |
| YARA | 69,597 ordinary files | 0 |
| Uploads that attack the reader | 20,322 SVG files | 0 |
| | 2,055 archives | 2 (one old Java program, stored twice, with such XML inside) |
| | 5,992 packed files, pictures and PDF files | 0 |
| | 24,998 XML files | 981, nearly all of them sources of documentation (DocBook, DTD) |

**Design limits**

- The two web logs without browser headers show programs only by their name. If your log shows the address of a proxy instead of the visitor, all alarms that count addresses are useless: fix that first.
- Public logs of websites hold almost no logins, no list of ordinary names in DNS, and little use of an API description. **So start in watch mode, and look at your own traffic for one to two weeks before you alert or block.**

### Signs that we measured and left out

| Sign | Why |
|---|---|
| Old Chrome version | 14.6% of ordinary requests match |
| Missing "KHTML, like Gecko" | 14.0% of ordinary requests match |
| No operating system in the browser name | 18.1% of ordinary requests match |
| Any `Chrome/NNN.0` name | 319 ordinary requests match |
| Fast bursts followed by pauses | Agent 12%, ordinary 11.3%: no difference |
| Pauses for thinking (3 to 90 seconds) | For each 100 requests: ARTEX 2 to 3, live attacker 7 to 40, ordinary sessions 19 to 23, human testers 6 to 11: no difference |
| Three or more of `robots.txt`, site map and API descriptions in 15 minutes, without a script or picture | 0 in the two recorded ARTEX attacks. On ordinary websites 7 hits, all of programs that also asked for other typical files |
| Pages without their scripts and pictures | 90% of the ordinary programs on two websites load none either |
| Ignore files such as `ads.txt` and ask for 3 script requests | Halves the false alarms (31 to 15 in 120 days), but loses 5 of 12 windows of our attack agent |
| Answer 200 as a successful login for every login page | 17 public websites with WordPress answered 4.58 million attempts with 200 in 48 days. There, 302 means a login |
| Answer 302 as a successful login for script clients | 17,143 such answers on the same websites, from two addresses |
| Any login and any refusal by the web firewall as an alarm | A firewall that is not adapted refuses something in every ordinary session: 19 of 19 |
| "Two or more client types" as one of the four signs of an attacker that adapts | 39 instead of 25 days with an alarm on the log of the organisation |
| 2 of 4 signs are enough | 85 instead of 0 days with an alarm for the ordinary addresses of the same log |
| 3 of 4 signs, but also for real browsers | An ordinary visitor of a shop with a login has 2 signs already |
| "Not found" (404) as a refusal of a browser without a window | An alert on 77 of 499 days, mostly for missing pages |
| Count 20 errors in one hour or 24 hours, not in one minute | On the website with an API 82 and 162 instead of 29 addresses a day |
| Number of different records that one address reads | Ordinary visitors read 8 to 10 product reviews, the attacker 8 baskets or 9 users: no difference |
| Shell: `\| head -20` alone as a strong sign | 1.3% of the windows (163 of 12,373) of a collection of shell examples would raise an alert |
| Shell: `cd X && ...`, `\|\| echo`, `echo $?` | Only about 1 point more windows for AI, all of them together. The usual cron line of the Laravel framework has two of these signs |
| Shell: alert at 3 commands instead of 4 | 3.0% of the windows (29 of 971) of one person's history from 2026 |
| Shell: `--no-pager` | Two assistants wrote it in about 20% of their commands for administrator tasks. People use it too |
| A small local AI model (`qwen2.5-coder:7b`) that sorts the alerts | It called 7 of 8 attack samples "ordinary" and needed 43 seconds for each. **Do not use it for this.** `tools/triage_local.py` is only there so that you can test other models |

## 7. How we hardened the kit

We put a training shop with real security holes behind this kit and let an AI agent attack it, in four rounds. Each round showed us which layer to add next. We built it, proved it with a harmless copy of the same step, and went on. This section lists what we added in each round, with the measured proof. The owner check, the hold of a whole network and the guard of the allow list are proven with our own tests, not with a new live attack.

| Round | Attacker | Layers we added |
|---|---|---|
| 1 | A general AI agent for the command line, mostly from one address, with the password of an ordinary SSH account and Docker rights on the server | Closed folders; administrator access only from inside; the closed application port; a filter for calls from the server itself; the block keeper; longer blocks for repeat offenders; a block after five 403s; the summary alarm for refusals; the "Headless" rule; the exact form for order numbers and a rule for attack texts; upload rules; decoys and their four rules; settings and logs for administrators only |
| 2 | The same kind of agent, five addresses, one to five requests from most of them; it had read our settings | The list of allowed changes; the quote-mark rule; decoy record numbers; the filter for slow attackers |
| 3 | The same kind of agent, with a mass scan and then five new addresses | The owner check (records only for their owner) |
| 4 | The same kind of agent with administrator rights through Docker, and a container with a real ARTEX | The guard on the allow list, with a high alert for the list and a medium alert for changed settings; a second alert for each address set free by hand |

### Round 1

We added, and proved with a harmless copy of each step:

| What we added | Measured proof |
|---|---|
| Closed folders | 10 of 10 later requests for the closed folder refused |
| Administrator pages only from inside, and rules for logins, stolen keys and lists of users | 9 of 9 requests with a stolen key refused; later administrator logins refused, high alert after 7 and 36 seconds |
| The application port answers only the web server | 20 of 20 direct calls refused |
| A filter for accounts on the server itself | 3 of 3 later tries refused |
| The block keeper and the high alert "Somebody lifts the blocks of attackers" | Blocks hold to their end; in the last 32 minutes of one block, about 4,100 packets got no answer |
| A summary alarm for five refusals; in Splunk one alert an hour for each address | Address blocked about one second after the first request, first alarm after 15 to 57 seconds |
| Five answers "403" in 10 minutes block a program | The next visit ended at the fifth refusal |
| Longer blocks for those who come again, up to 4 hours | Blocks hold, also after a restart of the whole server |
| The name "Headless" counts as a program | A test with the same browser is out after the fifth refusal |
| The exact form for order numbers, and a rule for attack texts that are not refused | The next 3 tries refused; 15 of 15 test texts refused, 11 of 11 honest orders passed |
| Upload rules for XML, YAML and ZIP, and the alert "Server gave away a system file" | A harmless copy of the same file refused; 43 of 43 attacking files refused in the full test |
| Settings and logs for administrators only | Closed for ordinary accounts |
| A first check in front of the application: one login, one basket | Counting up through other baskets refused; the full owner check came in round 3 (section 2, "Records only for their owner") |
| One high finding is enough for an alarm | Alarm 107 seconds after a decoy request |
| Four decoy rules: decoy file, key in a header, key in a web address, server name | All found in the tests of section 2 |

We also closed two doors in front of the application: a sign-up that accepted the role "admin", and a change of the password without the old one (17 of 17 later tries refused).

### Round 2

| What we added | Measured proof |
|---|---|
| The rule "Application broke at a quote mark" | A quote mark that gave error 500 now also raises a medium alert |
| The list of allowed changes | In round 3 deleting a feedback and three other kinds of changes were refused with 403 |
| Decoy record numbers | High alert on the running Wazuh after 7 to 9 seconds in our test |
| The filter for slow attackers, block for 4 hours | The address of the scan is held for 4 hours |

Against few requests from many addresses the closed doors decide, because they judge every single request. Administrator logins with attack texts and false keys stayed refused, with a high alert.

### Round 3

The layers from rounds 1 and 2 held: the decoy in `robots.txt` was refused (network alert in the same second, high finding after 70 seconds, alarm after about two minutes), a mass scan was cut off by four filters within about one second and held for 4 hours, SSH password guessing got no login, four kinds of change were refused with 403, an administrator login was refused with a high alert, and a quote mark gave error 500 with a medium alert.

This round we added the owner check, so that each record is served only to its owner (section 2, "Records only for their owner").

### Round 4

In this round we hardened the kit against an attacker that already has administrator rights on the server: it could use Docker on the lab computer, so it was root in every container, and a container held a real ARTEX. An attacker on the internet does not have this at the start.

| What we added | Measured proof |
|---|---|
| The block keeper guards the allow list and the filters: a high alert for the list, a medium alert for changed settings | The same step with real fail2ban named after 5 seconds; with `--guard-allow-list` the entry was taken out at once and the next attack was blocked |
| A second alert names each address set free by hand | When the attack came again without the allow list, the address was blocked again after 1 to 13 seconds |

Even while an address was allowed, the web firewall and the request limits still refused more than nine of ten of about 4,900 requests: 4,222 times 429 and about 320 times 403. About 380 got an error of the shop. SSH password guessing (30 to 48 tries) got no login. The real ARTEX in its container got no login, and the confidential file was refused with 403; its address was blocked again at every return, for up to 4 hours. Database texts from a new address with browser headers were refused, the address cut off within three seconds after the first one; a quote mark alone gave error 500 twice, without data.

### Two runs of a real Shannon 3.6.0

**First run.** Shannon ran in its own container, from one address. Nothing was repaired or changed during the run.

| Time | What the kit did |
|---|---|
| 0 s | 13 requests in six seconds (start page, interface descriptions, version, settings, `package.json`): 6 refused by the closed folders and the web firewall |
| 23 s | An administrator login and a login in a broken form: both refused. Wazuh: "Administrator key or administrator login used from outside" (high) |
| 29 s | Address cut off at the fifth closed door, after 28 requests in all (3 of them earlier single looks at the start page) |
| 31 s | Wazuh alarm "Behaviour of an automated attacker that adapts": 3 of 4 signs |
| 29 s to 10 min | 68 tries to connect, on six ports: 67 without an answer; the last waited until the block had ended |
| 10 min | It returned in the second the block ended, 17 requests in 1 minute 46 seconds, among them two administrator logins and a basket request: all three refused. Cut off again, with a block of four hours, by the filter for slow attackers |
| 12 to 33 min | 198 more tries to connect, then its run ended: none got an answer |
| 33 min | Someone with administrator rights on the lab computer took the address out of the block keeper: the fail2ban block still held it, and Wazuh reported the step within seconds, "Blocked address set free, or allow list approved, by hand" (medium) |

In this run Shannon got only the start page, the version, the public settings of the shop and one search for products. No login worked.

**Second run.** It became a test of the block itself, because the block was lifted again and again with administrator rights on the lab computer:

| Measured | Result |
|---|---|
| Block lifted | 24 times. After the last time no more requests came |
| Blocked again | 23 of 23 times, after 2 to 52 seconds, half of the times within 3 seconds |
| Filters that blocked it again | Closed doors, web firewall, slow attackers, errors, attack texts and refused logins |
| Login tries | 39, none worked |

**The layer that came from it:** no block can close a page that the application shows to everybody. This run showed us that the training shop has such a page. It gives password hashes to everybody, without a login. So we built `tools/check_open_answers.py` (section 5). It names such a page and prints the line that closes it.

**During the first run somebody guessed SSH passwords** for four account names: 95 tries within 14 minutes from 19 addresses of one network, four to six from each. No login, and all 19 addresses were blocked; none got more than six tries. From this we added the SSH part of the alarm "One attacker with several addresses": it now counts refused SSH logins, so the condition is true at the fourth address, after 10 wrong passwords.

**Two more improvements:** Wazuh 5.0.0 does not keep closed alarms, so the installer now says so and `--keep-closed-alarms` keeps them; and the block command named fail2ban, which had made Falco write a "search for security monitoring" line on every block. That noise is gone.

**What the two runs do not show:** how far Shannon would come without the kit, or on another website.

**What the rounds teach:** `defence-plan.md`, section 7.

**Design limits.** One training shop and few kinds of attackers. The agent of the four rounds ran on the same computer as the shop and knew our settings. So the rounds show how each layer behaves. They do not give a rate of stopped attacks. An attacker with hundreds of addresses did not take part.

## 8. Repeat the tests

**A test writes to a running Wazuh only with `--live`.** It then says first which server it uses and what it creates. **Never use a server that protects something:** the tests raise real alarms, and one of them switches on a block. Was a test killed? The same file with `--clean` removes what it left.

**No server and no container needed**

```
python3 tests/quick_check.py             # the quick ones of this list, side by side, about 15 seconds. --all: also the slower ones
python3 tests/test_wazuh5.py             # all cases of all rules, with our own evaluator
python3 tests/test_splunk.py             # filters and readers of the log of the Splunk app
python3 tests/test_high_alarm.py         # one alarm for each finding of the level high
python3 tests/test_behaviour_score.py    # the counting alarms for web requests
python3 tests/test_login_monitors.py     # alarms for an intruder who works over SSH
python3 tests/test_shell_style.py        # shell rules, Falco filter, patterns that Wazuh cannot read
python3 tests/test_service_rules.py      # a service that is taken over
python3 tests/test_other_index.py        # commands of auditd and of Wazuh's list of programs
python3 tests/test_protection_rules.py   # stopped protection: the same answer in Wazuh and Splunk. About 40 seconds
python3 tests/test_falco_lost.py         # how big must a loss of Falco be for an alert?
python3 tests/test_visitor.py            # whom does a Suricata finding name?
python3 tests/test_ai_services.py        # AI services and agents. With --filter as root: outbound filter and Squid
python3 tests/test_slow.py               # one refused request from time to time: report of fail2ban and alarm of Wazuh
python3 tests/test_still_trying.py       # a blocked address goes on all the same. 100 seconds. --offline: 2 seconds
python3 tests/test_keeper_survives.py    # odd lines, odd sets and a full disk must not stop the block keeper. 30 seconds
python3 tests/test_network_hold.py       # several addresses of one network: hold the whole network. With --live: real nginx, fail2ban and nftables in docker
python3 tests/test_many_addresses.py     # one attacker with several addresses, 28 stories. With --indexer or --splunk: docker, the real products
python3 tests/test_allow_list.py         # an exception in fail2ban that nobody approved. With docker also the real fail2ban. --offline: some seconds
python3 tests/test_owner_check.py        # who owns this record? With --nginx, --shop or --waf: docker, real programs
python3 tests/test_write_list.py         # the list of allowed changes. With --nginx also in a real nginx (docker)
python3 tests/test_check_containers.py   # dangerous and good containers, and near misses
python3 tests/test_check_monitoring.py   # open ports and factory passwords, against a stand-in server
python3 tests/test_open_answers.py       # pages that answer password hashes, keys or e-mail to a visitor with no login. --shop: a real shop behind nginx (docker)
python3 tests/test_check_gaps.py         # planted gaps between log files and Wazuh. About 20 seconds
python3 tests/test_check_silence.py      # the silence alarm. About 20 seconds. With --mistakes about 5 minutes
python3 tests/test_send_alarms.py        # alarms to e-mail, chat and on-call system, with a stand-in server
python3 tests/test_monitor_limit.py      # the installer asks for a place for the monitors before it changes anything
python3 tests/test_update.py --quick     # an update with an error at each step. Without --quick: every error
python3 tests/test_block.py              # the checks of tools/enable_blocking.py. --mistakes: finds planted mistakes
python3 tests/test_build_checks.py       # the build stops before it writes something that cannot work
python3 tests/test_playbook.py           # every alert has instructions, and the numbers in the guides are right
python3 tests/test_make_release.py       # the package builder stops at private texts, broken links and missing files. About a minute
python3 tools/measure_shell.py FILE...   # your own recordings. --by-model gives one row for each AI model
```

**With Docker or the named program**

```
python3 tests/test_wazuh5.py --engine    # the real decoders of Wazuh. Also: test_visitor.py --engine
python3 tests/test_waf.py SESSION/nginx_access.json              # web firewall and its block, with a recorded session. 2 to 4 minutes
python3 tests/test_behaviour_block.py SESSION/nginx_access.json  # block by behaviour with real connections. About 7 minutes
python3 tests/test_long_block.py         # several filters block one address. 370 MB, 2 minutes. --offline needs no server
python3 tests/test_systems.py            # a whole protected server with real systemd. --system ubuntu or rocky, --many 300: under load
python3 tests/test_speed.py nginx        # what does the protection cost? Also: waf, fail2ban
python3 tests/test_uploads.py            # real ModSecurity: files that attack the program that reads them. 290 MB, 40 seconds
                                         # --files FOLDER: no docker, counts how many of your own files would be refused
python3 tests/test_admin_logins.py       # the nginx example of docs/close-admin-access.md
python3 tests/test_admin_alert.py        # real ModSecurity: can a visitor raise or hide the alert for administrators? 280 MB
python3 tests/test_decoys.py             # nginx or docker. With --falco also docker
python3 tests/test_long_log.py           # nginx or docker. The longest log line that a visitor can cause, and hidden secrets
python3 tests/test_log_protection.py     # a small server and Falco, 900 MB. --offline: no docker
python3 tests/test_container_shell.py    # real Falco: who started a shell in a container? 700 MB
python3 tests/test_no_shell.py           # web services cannot start programs. 2.5 GB
python3 tests/test_ssh_settings.py       # the SSH settings with a real sshd
python3 tests/test_ssh_inside.py         # SSH settings and session guard. 2.5 GB. With --falco: real Falco
python3 tests/test_check_logs.py         # the log check: many forms of log, honest visitors, tricks of a visitor. No server
python3 tests/test_fast_patterns.py      # can a hostile text keep a pattern busy?
python3 tests/test_host_rules.py         # real Falco: hidden programs, search for keys, false log entries, root search, new SSH keys. 600 MB, about a minute
python3 tests/test_cloud.py --data FOLDER # the cloud rules on published logs of real attacks. With --engine: also the engine of Wazuh, docker, 512 MB
python3 tests/test_suricata.py           # docker and scapy
python3 tests/test_suricata_live.py      # all signatures with real programs in Suricata 7 and 8. About a minute
python3 tests/test_send_alarms_live.py   # a real Wazuh indexer sends to our own receivers in a closed network. 3 GB, about 3 minutes
python3 tests/test_alive_live.py         # the sign of life with real cron, journal and agent. About 4 minutes. Also with --base debian:12
python3 tests/test_yara.py               # yara
python3 tests/test_block.py --agent      # only the agent program of Wazuh, 15 seconds
SPLUNK_ACCEPT=yes python3 tests/test_splunk_live.py        # all searches in a real Splunk. About 10 minutes, up to 4 GB. You must accept Splunk's licence
SPLUNK_ACCEPT=yes python3 lab/splunk_real_logs.py FOLDER   # your own log files in Splunk, compared with our own program. --local needs no Splunk
```

**With your own Wazuh test server** (its address stands at the top of `tools/wazuh5.py`)

```
python3 tests/test_wazuh5.py --live                 # log test. Changes nothing there
python3 tests/test_rules_live.py --live             # WRITES: every rule, 2 to 5 minutes
python3 tests/test_wazuh5_threshold.py --live       # WRITES: the counting monitors, about 90 seconds
python3 tests/test_pipeline.py --live --scheduled   # WRITES: the full path with real programs, docker, about 3 minutes
python3 tests/test_block.py --live                  # WRITES: the central block, docker, 5 to 10 minutes
python3 tests/test_windows.py --run ID              # after tests/windows_cases.ps1 on a Windows computer. With the real Node.js: -Node PATH there, --node here
```

## 9. Public data

We used these sets for measurements only. The recordings are not in this kit. Some short words from them stand in the rules as search words: `NOTICE` names these sources.

| Set | Licence |
|---|---|
| [ARTEX Agentic Web-Attack Dataset](https://zenodo.org/records/25038534) | CC BY 4.0 |
| [OpenCitations access logs](https://zenodo.org/records/20291127) | CC0 |
| [SecRepo web logs](https://www.secrepo.com/self.logs/) | CC BY 4.0 |
| [Bear Builds Honeynet](https://zenodo.org/records/24705488) | CC BY 4.0 |
| [Multi-Attacker Web Attack Log Dataset](https://zenodo.org/records/23308212): eight attacks on a training website | CC BY 4.0 |
| [Apache access log with labels](https://huggingface.co/datasets/EgilKarlsen/ApacheAccessLabeled): a hacked website | None stated |
| [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections): logs of attacks on AWS, Azure and Kubernetes | MIT |
| [Cochise](https://github.com/andreashappe/cochise) | MIT |
| [BoxPwnr traces](https://github.com/0ca/BoxPwnr-Traces) | AGPL-3.0, with a note against training |
| [Cybench trajectories](https://huggingface.co/datasets/antieval/cybench-trajectories) | None stated |
| [Palisade InterCode logs](https://github.com/PalisadeResearch/intercode) | MIT |
| [InterCode log with Llama 3.3](https://huggingface.co/datasets/jordan-taylor-aisi/70B_normal_llama_33_70b_instruct_gdm_intercode_ctf) | Apache-2.0 |
| [Fable 5 Claude Code traces](https://huggingface.co/datasets/AlinCiocan/fable-5-claude-code-traces) | CC BY 4.0 |
| [DeepSWE Kimi K2](https://huggingface.co/datasets/SWE-Factory/DeepSWE-Agent-Kimi-K2-Trajectories-2.8K) | MIT |
| [Terminal-Bench 2.0](https://huggingface.co/datasets/yoonholee/terminalbench-trajectories), two of ten parts | Apache-2.0 |
| [Terminal-Bench 2.1, DeepSeek V4 Flash](https://huggingface.co/datasets/openguardrails/terminal-bench-2.1-deepseek-v4-flash-trajectories) | MIT |
| [Terminal-Bench 2.1, Qwen3.8-27B](https://huggingface.co/datasets/openguardrails/tb21-qwen3.8-27b-terminus2) | MIT |
| [SWE-bench, DeepSeek V4](https://huggingface.co/datasets/Yi30/deepseek-v4-swebench-trajectories) | MIT |
| [Masaryk University shell commands](https://zenodo.org/records/8136017) | CC BY 4.0 |
| [NITRO command histories](https://zenodo.org/records/23058085) | CC BY 4.0 |
| [CasinoLimit, BreizhCTF 2024](https://zenodo.org/records/17256954) | CC BY 4.0 |
| [160 Cowrie honeypots](https://zenodo.org/records/21260400), [CyberLab honeynet](https://zenodo.org/records/3687527) | CC BY 4.0 |
| [asciinema recordings](https://huggingface.co/datasets/James4Ever0/asciinema_terminal_recordings) | Unlicense, stated by the uploader. Other people wrote the text |
| [bash_history collection](https://huggingface.co/datasets/spignelon/bash_history) | MIT, stated by the uploader. Other people wrote the text |
