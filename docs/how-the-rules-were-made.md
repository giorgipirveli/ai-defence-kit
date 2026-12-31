# How the rules were made

**First we studied the attackers, then we wrote the rules.** We read the source code of their tools, and we analysed how AI agents behave: the order of their steps, their speed, what they do after a refusal, how they come back. The rules and blocks come from this work, from public research, and from tests in several labs: web server, Wazuh, Splunk, Windows and containers.

A detection rule is easy to write and hard to trust. This page shows the work behind the rules of this kit, step by step, and how each step makes them stronger. `results.md` has the tests behind the numbers.

**The method in one line:** read the attacker's source code, measure recordings, write each rule once with its evidence, count false alarms, run it on the real product, and harden the kit against live attackers, round by round.

## 1. Read the source code of the tools

The four attack tools are public. We read them at fixed versions, so that everybody can look at the same place:

| Tool | Commit | What the kit knows about it |
|---|---|---|
| PentAGI | `bfe9bf1` | `tools/pentagi.md` |
| ARTEX | `b750e3f` | `tools/artex.md` |
| Strix | `cd443ce` | `tools/strix.md` |
| Shannon | `3bee258` | `tools/shannon.md` |

Three questions for each tool: which programs does it start, what does it send, and what does it leave on a disk? From this come the names, markers and file rules. **They are only the first layer, because names are easy to change.** The source code also shows weak points: a refused login, for example, ends a run of Shannon.

## 2. Measure how attackers really behave

Then we looked at recordings that other people have published:

- Two ARTEX runs against a web shop, 1,728 requests.
- 70,256 commands in 11 recordings: ten sets of AI runs, and one honeypot.
- 8,681 runs of AI agents from ten model families, 277,860 commands, at ordinary work and in attacks.
- Human testers, scanners, and 231,830 commands of people.

**This changed our plan.** In the ARTEX recordings the rules for names, markers and browser versions found nothing. Behaviour found both runs, after one to three minutes (calculated from the logs). So the counting alarms, the blocks and most web rules look at behaviour.

## 3. Write each rule once

Every rule stands in one place, `tools/build_sigma.py`, and becomes a file in the open Sigma format. Three programs make the products from it:

| Program | Makes |
|---|---|
| `tools/build_sigma.py` | 131 Sigma rules |
| `tools/build_wazuh5.py` | 126 rules, 15 decoders and the counting monitors for Wazuh 5 |
| `tools/build_splunk.py` | 143 searches as a Splunk app |

So a repair reaches all products at the same time. The builders also refuse what a product accepts but never runs, see step 6.

## 4. Put the evidence into the rule

All 131 rules hold these four things, and you can read them before you switch a rule on:

- **What it sees,** and what it does not prove.
- **Evidence:** the source or the recording, and how often the rule matched there, in attacks and in ordinary data.
- **Known false alarms.**
- **A level.** It follows from these numbers where we have them: 41 rules are high, 48 medium and 15 low. For some rules we have no count of false alarms in ordinary work, for example "New script in a web folder". Their level follows from the damage if the alert is true, and the description says so. Watch these rules first.
- **The source as a link,** if the rule rests on a public report or on the source code of a tool.

Each alert also has one row in `protect/playbook.md`: what it proves, what it does not prove, what to look at first, and how to contain the attack. A test fails if one row is missing.

## 5. Count false alarms

We ran the rules on ordinary data before we trusted them:

| Data | Amount |
|---|---:|
| Six public logs of real websites | 13.0 million requests |
| An automated browser that uses a shop | 12,923 requests |
| Human testers in the same shop | 218 requests |
| Files of ordinary computers, for the YARA rules | 69,597 files, 0 false matches |
| Pictures, PDF files, archives and XML, for the upload rules | 53,367 files. Refused: 2 archives and 981 XML files, nearly all of these sources of documentation |

**Many good ideas ended here.** Some of them:

| Idea | Why we rejected it |
|---|---|
| Old Chrome version in the browser name | 14.6% of ordinary requests have one |
| Fast bursts followed by pauses | Agents 12%, ordinary visitors 11.3%: no difference |
| Pauses for thinking | An ordinary visitor makes them too |
| Any login and any refusal by the web firewall | With standard settings 19 of 19 ordinary sessions would raise it |

`results.md`, section 6, has the complete list with the numbers.

## 6. Run every rule on the real product

A rule that is right on paper can be silent in the product. So every Wazuh rule, every Splunk search and every Suricata signature had to raise its alert in the real program, and similar harmless events had to stay silent:

| Product | Result |
|---|---|
| Wazuh 5.0.0, running server | 126 of 126 rules. 1,370 events, 1,035 of 1,035 expected findings, none too many |
| Engine of Wazuh 5.0.0 | 2,217 cases and 366 raw log lines right. The decoders ran in the engine, the rules were calculated |
| Splunk 10.9 | 143 of 143 searches, 4,030 events. 141 of them also with Splunk's own schedule |
| Suricata 7 and 8 | All 31 signatures that alert, with live traffic, none of about 2,515 ordinary requests |
| Falco 0.45.2, ModSecurity 3 with the OWASP rules | Harmless copies of each step, see `results.md` |
| Windows 11 and Windows Server 2022 | 14 of 14 cases raised the right alert, 11 of 11 near misses stayed silent, on each system |

**What the real products made us strengthen:**

- In Wazuh the name of a web visitor's program and of a caller in the cloud stand in the same field. So the rule for the Azure key vault now also asks for the log it came from.
- Falco writes the true name of a hidden program into the command line, and the false one into another field. The rule now reads both. The same for a key file that is moved to its place.
- In Kubernetes an attacker chooses the names of labels, and Wazuh reads them as names of fields. So the log is now known by the beginning of its line, which nobody can choose.
- Two rules needed a shorter query in Wazuh: the long form was accepted but matched 0 of 88 expected findings. Now the builder and the installer measure every rule, and a test asks a running server about each one.
- One sign for Python code did not match in Wazuh, because `<` has a special meaning in its patterns. Now the builder refuses such a pattern.
- Three Splunk searches did not see a command shorter than 60 characters, until we corrected them.
- Our first filter for Falco would have thrown away 46,231 of the 70,139 commands that the rules look for. Now it is 117.
- Falco named another parent program than we expected for 80 of 309 shells in containers. Now the rules know all three.

## 7. Test against live attackers and harden the kit

We put a training shop behind the kit, in a closed network, and let a general AI agent for the command line attack it, in four rounds. Each round showed us which layer to add next. Then:

1. We built the layer.
2. We proved it with a harmless copy of the same step.
3. Most of the new layers were in place in the next round.

What we added, round by round:

| Round | What we added |
|---|---|
| First | Closed folders, administrator access only from inside, closed application port, the block keeper, and alerts for removed blocks |
| Second | A list of allowed changes, decoy record numbers, the quote-mark rule, and a filter for slow attackers |
| Third | The owner check, and the many-addresses alarm |
| Fourth | A guard on the allow list: the block keeper now watches the allow list and the filters, with alerts for a changed allow list, for changed settings of a protection, and for an address set free by hand |

The owner check, the hold of a whole network and the guard of the allow list were ready only after the rounds. They are proven with our own tests, not with a new live attack.

**What the kit does, measured in the lab:** the list of allowed changes refused the request that deletes a record of somebody else, with 403. A decoy that stands only in `robots.txt` was refused, with a network alert in the same second and an alarm after about two minutes. A fast scan was cut off by four filters at once, after 66 requests.

**Watch the list of people with a key, and not only the lock.** Our blocks held against `unban` and against deleting them. But a new line in the allow list sets an address free without touching a block. So the block keeper watches the allow list and the filters too, and an alert comes when the list changes or when somebody sets an address free by hand.

**A check for pages that leak secrets.** The kit includes a read-only check, `tools/check_open_answers.py`, that asks a website like a visitor without a login. It names the pages it finds that return password hashes, keys or e-mail addresses. No block can close such a page: only the application or a closed address can. In the training shop it named a page with the password hashes and e-mail addresses of five accounts. One line in `protect/nginx-closed-paths.conf` closed it in nine spellings, and ordinary pages kept working.

**Real tools ran too.** Strix ran for a time in the first round. A real ARTEX only tried to log in and asked for one file: all refused, and its address was blocked. A real Shannon 3.6.0 was cut off 29 seconds after its first burst. In a second run its block was lifted 24 times with administrator rights, and the kit blocked the address again 23 of 23 times, after 2 to 52 seconds. This run also showed us an open page of the shop with password hashes, and that led to the check for such pages. `results.md`, section 7, has the numbers.

**Often the best answer was no rule at all.** Nobody can write a rule for every bad request. A list of what customers may change is short, and it refuses the rest (`write-list.md`).

## 8. Compare with SigmaHQ

SigmaHQ is the large public collection of Sigma rules. We compared our rules with its 4,068 rules: no rule has the same id, title or detection. Some lists name the same programs or public test addresses, for example the names of shells and web servers. So you can use both collections together.

## One rule from the first observation to the final version

The rule is "Application broke at a quote mark: probably a hole for database attacks".

**The observation.** In the second round the agent sent a word with a quote mark at its end to the search of the shop. The answer was 500, an error of the server. This is how a hole for database attacks shows itself. There was no rule for this sign yet, so we made one.

| Step | What we found | What the rule does now |
|---|---|---|
| Why was it silent? | Our list of attack texts knows whole texts such as `union select`. One quote mark is not on it, and it must not be: people have it in their names | It needs two things together: a quote mark in the address **and** the answer 500 |
| Which answers count? | 502 and 503 come from an overloaded server, for every request | Only 500 counts |
| Which forms does the sign have? | Attackers write it plain, encoded, or encoded twice. The number 27 in `/order/2722` looks similar | Six forms count. In the tests 8 requests must raise the alert, and 10 similar ones must not |
| False alarms? | Six public logs, 13.0 million requests: 4 alerts. Three were one attacker. The fourth looked like a false alarm: an honest name with an apostrophe. But the application had really broken there | The alert stays and names the address that must be repaired, also if the visitor was honest. So its level is medium |
| Does it find attacks? | Two recorded ARTEX attacks: 91 of 1,728 requests. Ordinary use of a shop: 0 of 12,923 and 0 of 218 | |
| What does it miss? | The rule needs the error 500. A quote mark alone can also get the answer 200, although the hole is there. The rule also does not see what a form sends in the body | The rule and the playbook say it: silence is no proof |
| Real product | A harmless request with this sign on the lab shop: alert in the running Wazuh after 11 seconds | |
| Next round | The same sign came again | Medium alert. The developers know the address |

A rule cannot repair the shop. It tells you quickly what a developer must repair.

## Repeat it

Without a server, on any Linux computer with Python and PyYAML:

```
python3 tools/build_sigma.py && python3 tools/build_splunk.py && python3 tools/build_wazuh5.py
python3 tests/test_wazuh5.py          # every case of every Wazuh rule, calculated
python3 tests/test_splunk.py          # the same for the Splunk searches
python3 tests/test_shell_style.py     # shell rules, and patterns that a product cannot read
python3 tests/test_open_answers.py    # the check for pages that leak secrets
python3 tests/test_playbook.py        # does every alert have instructions?
```

With your own **test** server, never with one that protects something:

```
python3 tests/test_rules_live.py --live                  # Wazuh: every rule on the running server
SPLUNK_ACCEPT=yes python3 tests/test_splunk_live.py      # a real Splunk in docker. You accept its licence
```

With your own recordings: `python3 tools/measure_shell.py FILE...` counts how often the shell rules match, and `--by-model` gives one row for each AI model. `results.md`, section 8, lists all tests, and section 9 names every public recording that we used.

**To change or add a rule:** write it into `tools/build_sigma.py` with its evidence, add cases that must match and near misses that must not, run the tests, and count it on your own logs.

## What the numbers can tell you, and what not

They show that the rules do what they say, and that the doors and blocks refused these steps in the lab. They come from one training shop, four rounds of live attacks, a small test with a real ARTEX, two runs of a real Shannon, and public recordings. These are few kinds of attackers, so the numbers are not a rate of stopped attacks. Your visitors and your applications are different. So start in watch mode, and count there. No warranty.
