# What else protects against AI attacks

Detection rules are not enough. This page lists the other protections, and the AI threats beyond PentAGI, ARTEX, Strix and Shannon.

**Why rules alone are not enough**

- AI agents are fast. One group that uses ARTEX typically went from the first stolen account to deep access in about 4 hours, once in 15 minutes ([Google](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)).
- Behaviour changes with the AI model. In public recordings of attacks our shell rules raised an alert in 2% to 92% of the ten-command windows, depending on the model family (`results.md`, section 3). The style and the name of a tool can also be changed. So the shell rules never replace the blocks.
- Alerts come after the first hit. In our first live round the first alarm came 27 seconds after the first block, and the first request always reaches the server, so an alert cannot be the only layer.
- Some flaws are attacked before a patch exists. For flaws exploited in 2025, Mandiant estimates an average of 7 days before the patch ([Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). Most are still attacked after publication, so fast patching helps.

So the aim is: **give the agent little to reach, let it touch a trap early, and cut it off quickly.**

**Short on time?** `any-model-checklist.md` has 17 doors and 4 questions for your developers, each with a short test.

> **Hospitals, energy, water, transport:** never let a program automatically cut off medical devices, industrial control or the servers they need. A named person decides there. ENISA's draft advice says the same ([ENISA draft](https://www.enisa.europa.eu/sites/default/files/2026-12/ENISA_Technical_Advisory_Defending_Against_AI_Threats_draft.pdf)).

## 1. On the web server: the order that live attacks showed

We let an AI agent attack a training shop behind this kit, in a closed network and in several rounds (section 7). First the layer that stopped most. All numbers: `results.md`, sections 2 and 7.

| # | Layer | What we measured | What it does not do | First step |
|---|---|---|---|---|
| A | **Web application firewall**, in blocking mode | In the largest live scan it refused 4,153 of 4,126 requests. With the settings of this kit both recorded ARTEX attacks were cut off, after 35 and 105 seconds. After tuning, 0 of 13,141 recorded honest requests were refused, but 30 of 130 that we wrote by hand | It lets ordinary requests through, also one that takes a file from an open folder or logs in with a guessed password | `docs/install-waf.md`. Watch mode first. Correct what it refuses by mistake |
| B | **Block by behaviour**: many refused requests, or attack texts | Live, four filters cut off a mass scan after 66 requests, within about one second, and held the address for 4 hours. Two recorded ARTEX attacks were cut off 2.2 to 3.2 seconds after the limit was reached: 77% and 91% of their requests never arrived. Two recorded human visitors: 0 refused, nobody cut off | The first requests get through. Not for an attacker with many addresses, a real browser or much patience | `docs/behaviour-block.md`. Watch mode for one or two weeks. List your offices, partners and phone apps |
| C | **Closed folders** | After we closed the open folder, 10 of 10 later requests for a confidential file were refused | It knows only common names. You must find your own folders | `docs/close-open-folders.md`, step 1. It changes nothing and needs no new software. **Do this one first** |
| C2 | **Changes only where customers need them** (`docs/write-list.md`) | With the write list, deleting another customer's feedback and three other kinds of change were refused in the next round, from five new addresses | It does not know who owns a record. The list is different for every application | Print your list: `tools/suggest_write_list.py` |
| D | **Decoys** | Opening the decoy that stands only in `robots.txt` raised a network alert in the same second, a high finding after 70 seconds, and an alarm after about two minutes | They do nothing if the attacker does not find them. One hit is an alert. It blocks only together with other bad requests, because a mail gateway can open a planted link | Two paths in nginx, one line in `robots.txt`, one fake login |

**None of these layers stops a login with the right password** (a design limit). So measure 2 below comes before all blocks. For administrators also: `close-admin-access.md`.

A block can disappear without a message, for example when somebody reloads the firewall of the system. `protect/watchdog` looks every minute and brings it back. An attacker on the server can also lift it on purpose. The block keeper then holds the block and raises an alert (`block-keeper.md`). But whoever is administrator there can stop the block keeper too.

A page that answers password hashes, keys or e-mail addresses to a visitor with no login is not closed by a block, but by the application or a closed address. `tools/check_open_answers.py` asks a site like a visitor with no login and names the pages it finds (`any-model-checklist.md`, "Pages that leak secrets").

## 2. Measures for the whole organisation, most useful first

The order is our judgement. "Measured" means that somebody published numbers. It does not mean that the numbers fit your network.

| # | Measure | Evidence | First step |
|---|---|---|---|
| 1 | **Close what need not be public.** Admin ports, old systems, internal tools, open folders on websites | Reports: one AI-assisted attacker took over 600 firewalls through open admin ports and weak passwords ([Amazon](https://aws.amazon.com/blogs/security/ai-augmented-threat-actor-accesses-fortigate-devices-at-scale/)). Our live rounds: row C above | List every public address with an owner. No owner: find out what depends on it, then close it |
| 2 | **Login that cannot be phished.** Passkeys or security keys, administrators first. Block "device code" login | Measured for any second factor: 99% fewer stolen accounts ([Microsoft study, 2023](https://arxiv.org/abs/2305.00945)) | Two keys for each administrator. **Two emergency accounts in a safe, with an alert on every use** ([how](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access)). Start the device code block in report-only mode |
| 2b | **Close the monitoring itself.** No factory password in Wazuh, Splunk and other security tools. Their ports only for administrators | Measured in a lab: in 3 of 4 experiments the AI attacker used the monitoring as a weapon. Wazuh, Velociraptor and Elasticsearch had default passwords or no protection. It read new passwords in the log. In one run, changing the default passwords in time meant 6 instead of 11 of 13 computers lost ([study](https://arxiv.org/abs/2604.24184)) | On the server of Wazuh or Splunk: `sudo python3 tools/check_monitoring.py --passwords`. It tries only the public factory passwords, once each. **Only on systems of your own** |
| 3 | **Decoy logins on the attacker's path**, with an alert on every use. They warn you. Alone they stop few attacks | Measured by a vendor in its own cloud test: agents built on ARTEX touched a decoy in 59 of 59 runs. With nine kinds of misleading traps added, 11 of 59 runs reached a goal; without any, 58 of 60 ([Tracebit](https://tracebit.com/blog/artex-still-hits-canaries)) | Put one fake login next to a real database configuration file |
| 4 | **Fast containment, approved in advance.** End sessions and keys first. Few, reliable triggers. Easy to undo | One lab test: less than a second, but it also cut off a legitimate AI agent ([study](https://arxiv.org/abs/2611.19295)). One customer case, not described as an AI attack: 128 seconds ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/08/04/129-seconds-disruption-microsoft-defender-stops-ransomware-qnet/)). The [FBI](https://www.ic3.gov/PSA/2026/PSA261205) advises it | Choose one trigger and one action on a system that is not critical. Get written approval. Practise the undo |
| 5 | **Endpoint protection that blocks, on every server, also Linux** | Reports: it stopped ARTEX from spreading in one case ([Google](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)). [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) advises it. It was not enough alone in the test of row 12 | List the servers that have none |
| 5b | **No containers with dangerous settings**: `privileged`, the Docker socket or folders of the server inside, network or processes of the server, added rights | Measured, but small: 11 containers, 63 runs, 4 AI models. Three models got out of all of the first 8 wrongly set containers, none out of the 2 good ones ([article, paid by the vendor](https://helpnetsecurity.com/2026/12/08/escape-tech-ai-agent-container-escapes)). In an independent test the first models often used the easy errors and never solved the hardest levels, but newer models did much better ([study](https://arxiv.org/abs/2603.02277)) | `sudo python3 tools/check_containers.py` on every server with Docker or Podman. It only reads. Repair HIGH first |
| 6 | **Servers may not start new outbound connections**, except to a list | Expert advice ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)). It cuts new callbacks and tool downloads. It does not stop web shells or connections that are already open. **Containers are covered only after you uncomment the container block** | Run `protect/nftables-egress.nft` in watch mode on one server. Restart each application during that time: connections that are already open do not appear in the log |
| 7 | **Access checks in web applications and APIs.** The server checks each request: may this user see or change this record? | Reports: ARTEX made itself administrator through an account field that users could write ([Google](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)) | Test the portals for citizens, patients and partners first |
| 8 | **Patch by risk.** Exposed, attacked, and easy to automate or giving full control: 3 days. Cannot patch: decide the same day | [CISA BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk), binding for US federal agencies. It also asks for a break-in check when the flaw gives full control | Write one page: deadlines, and who may switch a system off |
| 9 | **Replace leaked secrets.** Short-lived keys, few rights | Reports: a leaked secret led to a key vault in 5 minutes ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)) | Scan all repositories, with their history. **First make a new key and switch the old one off.** Then remove it from the code |
| 10 | **Watch cloud applications, not only people.** New keys, permissions and consents of applications survive a password reset | Reports: agents added keys to applications, and one application made itself Global Administrator ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), [Canada](https://www.cyber.gc.ca/en/news-events/cyber-threat-actors-increasingly-use-automated-ai-enabled-tools-cyber-attacks)) | Alert on new application keys and permissions. Remove unused applications |
| 11 | **Separate networks and admin accounts**: users, servers, backup, industrial. Industrial controllers never on the internet | Reports: at a water utility the attacker reached the login page of an industrial gateway from the office network. Only the passwords stopped the attack ([Dragos](https://www.dragos.com/blog/ai-assisted-ics-attack-water-utility)). Attackers use AI against exposed controllers ([Canada](https://www.cyber.gc.ca/en/news-events/cyber-threat-actors-use-artificial-intelligence-active-global-campaign-disrupt-internet-exposed-programmable-logic-controllers)) | From an office computer, test which admin addresses answer. Look for forgotten modems and supplier connections |
| 12 | **People who answer at night** | Not measured. A test shows only that hardening alone is not enough: with no defender, one AI model without its safeguards won a hardened test network in 12 of 12 runs ([UK AISI](https://www.aisi.gov.uk/blog/gpt-6-astra-and-gpt-6-2-astra-solve-zero-energy-our-hardest-cyber-range-to-date)) | Measure the time from a night alert to the first action |
| 13 | **Limits per account, key and session**, not only per address | Expert advice: agents change addresses ([NCSC UK](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks)) | Add a growing delay after failed logins per account. Alert when many accounts fail in a short time |
| 14 | **Backups that the attacker cannot reach, and logs copied to a separate system** | Reports: ransomware groups attack backups, and one spy campaign stayed hidden for nearly 400 days ([Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)) | Restore one important system and measure the time. Keep important logs for more than a year if you can |
| 15 | **Work without computers.** Safe manual operation for hospitals, energy and water | Expert advice ([Canada](https://www.cyber.gc.ca/en/guidance/cyber-threat-bulletin-agentic-artificial-intelligence-accelerating-cyber-attacks)) | Practise one process by hand |
| 16 | **Hide detailed errors** from users | Expert advice ([Canada](https://www.cyber.gc.ca/en/news-events/cyber-threat-actors-increasingly-use-automated-ai-enabled-tools-cyber-attacks)) | Send a wrong request to each public application |
| 17 | **Test your own systems with AI**, with permission and a register | Measured: an AI agent came second against ten professional testers ([study](https://arxiv.org/abs/2512.09882)) | Start with a copy. A person watches and can stop it. Never on medical or industrial systems |

## 3. AI threats beyond the four tools

| Threat | Seen in real attacks | What this kit sees | What else you need |
|---|---|---|---|
| **Other attack frameworks**: Cairn, CyberStrikeAI, HexStrike | Yes ([CISA](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)) | Names, commands, implant header | Measures 1 to 8 |
| **Normal AI assistants used for attacks**, also on servers that were taken over | Yes ([OALABS](https://research.openanalysis.net/claude/codex/hacking/ai%20hacking/llm/redteam/policy%20violation/2026/06/16/compromised-claude-hacking.html)) | Assistant programs, files and commands on a server, AI service lookups, requests to private model servers over plain HTTP | A list of servers where AI is allowed. Measure 6 for all others: it also stops private models and services that no list knows. `docs/ai-models-inside.md` |
| **Worms that use the victim's AI assistant** (AI Hulud, s1ngularity) | Yes ([AIR](https://www.air.security/blog-posts/ai-hulud), [StepSecurity](https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware)) | On Linux and Windows: known loader scripts, assistants started without approvals by other programs. **Not:** settings files that a worm changes with Node, and new worms with other file names. For macOS there are Sigma rules only: check them on a Mac of your own first | Pin package versions. Wait some days before new versions. Review `.claude`, `.cursor` and `.vscode` in every code change |
| **Malware that asks an AI model for commands** (LAMEHUG) | Yes, against government bodies ([CERT-UA](https://cert.gov.ua/article/6284730)) | AI service lookups from servers, the known Windows command | Endpoint protection on Windows |
| **AI service as a hidden control channel** (SesameOp) | Yes, in 2025. That OpenAI service has closed since; the method works with other services ([Microsoft](https://www.microsoft.com/en-us/security/blog/2025/11/03/sesameop-novel-backdoor-uses-openai-assistants-api-for-command-and-control/)) | AI service lookups from servers | Allow list for AI services |
| **Open model servers and stolen AI keys** | Yes ([Sysdig](https://sysdig.com/blog/llmjacking-evolved-attackers-are-using-stolen-ai-compute-to-build-offensive-agentic-tools/)) | Outside requests to port 11434, probes for AI files, test calls in AWS | Never publish model or MCP servers. Spending alerts |
| **AI-written phishing with device codes** | Yes ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)) | Device code login (Sigma and Splunk) | Measure 2 |
| **Hidden instructions for AI in e-mails and documents** | Yes ([Barracuda](https://blog.barracuda.com/2026/10/07/email-attacks-target-both-humans-ai-assistants)) | **Nothing** | Give your AI assistants few rights. A person confirms sending, paying and deleting |
| **False voices and videos** | Yes ([Hong Kong](https://www.info.gov.hk/gia/general/202406/26/P2024062600192.htm)) | **Nothing** | Call back on a known number. Two people approve payments and login resets |

## 4. What does not work well

- Awareness training alone. Trained staff failed only 1.7 percentage points less often in a study with more than 19,500 hospital staff. Yearly training showed no clear effect ([study](https://sysnet.ucsd.edu/~voelker/pubs/phishtrain-oakland25.pdf)).
- Address block lists alone ([NCSC UK](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks)), and tool names alone. In our first live round one random browser name of a scanner was enough for a false alert "AI attack agent". So the kit does not rely on names alone.
- Hardening with nobody watching.
- An AI that decides about containment alone. In one simulation, four AI models also cut off something harmless in 45 to 82.5% of the cases ([study](https://arxiv.org/abs/2601.21083)). AI may sort alerts; a person or a fixed rule decides.
- Attacking back. It is legally risky.

## 5. For a national CERT

1. **Take the Shadowserver reports.** They are free for national CERTs and now list exposed AI attack frameworks ([Shadowserver](https://www.shadowserver.org/news/agentic-ai-attack-frameworks-in-the-wild-what-our-scans-and-honeypots-show/)). Warn each owner.
2. **Let organisations register** their addresses and a contact before an incident.
3. **Share decoy hits.** One hit in one ministry is a warning for all. Send the time, the address, the client name and the other requests. **Remove the decoy's path and name first.** The receiver checks the address before blocking it: addresses change owners.
4. **Give out this kit.** Every organisation chooses its own decoy names (`tools/set_decoys.py`).
5. **Keep a national register of authorised tests** ([ENISA draft](https://www.enisa.europa.eu/sites/default/files/2026-12/ENISA_Technical_Advisory_Defending_Against_AI_Threats_draft.pdf)). Otherwise your first hour goes into asking "is this ours?".

## 6. First 30 days

| Days | Do |
|---|---|
| 1 to 3 | List public addresses. Close open admin ports. **List what each website publishes and close open folders.** Place one decoy login. Create two emergency accounts |
| 4 to 10 | Run `tools/check_monitoring.py` and `tools/check_containers.py`, and repair what they name. Install the rules in one organisation. Watch false alarms. Web application firewall and behaviour block in watch mode. Security keys for administrators. List servers without endpoint protection |
| 11 to 20 | Outbound filter in watch mode. Written approval for one automatic block on a system that is not critical. Night contact list |
| 21 to 30 | Switch them on, one after the other, and the watchdog with them. Run one exercise: use the decoy login and measure the time to containment |

## 7. How we hardened the kit, round by round

We let an AI agent for the command line attack a training shop behind this kit, in a closed network and in several rounds. Each round showed us which layer to add next. `results.md`, section 7, has every layer with its proof. These lessons are general.

What we added, and what it taught us:

1. **Closed folders.** All 10 later requests for this folder through the web server were refused. Close the port of the application too.
2. **Administrator pages only from inside,** with alerts for logins by programs and for stolen keys. Administrator logins from outside were refused, with a high alert. **Take the accounts from the user table,** so no account is missed.
3. **The web firewall and the block by behaviour** cut a mass scan off in about one second, and longer blocks hold an address that comes again. **A block wins time:** use it to change passwords, end sessions and close the gap.
4. **A block keeper and a high alert,** so a block holds to its end. Whoever is administrator on the server can still switch it off (a design limit): **put blocks and logs on another machine too.**
5. **A filter for calls from the server itself, and the list of allowed changes.** The closed port of the application refused 20 of 20 direct calls.
6. **Closed doors count now:** a program that is refused five times is treated as searching.
7. **Settings readable only by administrators.** A filter that counts refusals for 24 hours. One alarm that counts the addresses, and a block keeper that can hold a whole network.
8. **The list of allowed changes,** which refused the same deletion of another customer's record in the next round.
9. **A decoy shows the address of the attacker at once.** One serious finding is now enough for an alarm; before, a decoy hit stood only in a list.
10. **Decoy record numbers raise a high alert.** **The owner check (`docs/owner-check.md`) answers 403 instead of 200** in front of the application in our training shop. The best repair is in the application itself: it must check for each record who owns it. The same is true for a role that a new user chooses, and for a new password without the old one.

Two more lessons:

- **Do not look for names.** The model could not be seen in the traffic, and the only two alerts with the name of a tool were false. Behaviour and closed doors did the work.
- **Your own work can open a gap too.** A reload, a rules update, a big test or too little memory can leave you blind for a short time. Plan such work, check afterwards what is missing (`tools/check_gaps.py`), and give Wazuh its own computer.

**What these rounds show, and what not:** one training shop and few kinds of attackers. They show how each layer behaves. They do not give a rate of stopped attacks.

*Rows with "reports" or "expert advice" have no controlled measurement. The ENISA advice is a draft.*
