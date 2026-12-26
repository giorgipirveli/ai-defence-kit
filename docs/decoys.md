# Decoys that work against any AI model

A decoy is a name that **no honest person needs**: a web address, a file, a server, an account, a key. The rule looks only for this name. So it does not matter which model or tool the attacker uses.

**A decoy warns you. It does not stop anybody.** Closed doors stop (`any-model-checklist.md`). Do those first.

**What the decoys raised in our lab:** an AI agent opened two decoy web addresses, and a high alert came after 30 seconds. In a later round it read `robots.txt` and opened the decoy that stands only there: it was refused, the network alert came in the same second, the high finding in Wazuh after 70 seconds, and the alarm after about two minutes. For a planted settings file there are two rules: "Decoy file opened" when somebody reads it, and "Decoy account name in a command line" when somebody uses its account.

**Public example names are worth nothing:** an attacker can find them in this kit. Choose your own, and keep the kit away from the servers.

## 1. Make your names and texts

```
python3 tools/set_decoys.py                      # suggests random names, changes nothing
python3 tools/set_decoys.py --folder ... --export ... --account ... --file ... --host ... --key ...
python3 tools/set_decoys.py --records 48213,48377,48590 --records-at /orders    # your decoy record numbers, see part 3
python3 tools/set_decoys.py --write decoy-texts  writes six ready texts with your names
```

Then load the rules again (the tool prints the steps). `decoy-texts` and `rules/decoy-names.txt` are secret: delete the first one after planting.

**The sentences are public too.** An attacker can search for them. The tool picks one of several sentences for each place, but all of them are in this kit. **Own sentences are better.** Change the texts in `decoy-texts` by hand before you plant them. Or make a folder with your own texts, for example `my-texts/1-page-comment.html`, and run `python3 tools/set_decoys.py --write decoy-texts --texts my-texts`. The first two characters of the file name say for which place it is. Places without a file of yours get one of our texts. Write these words into the text, the tool puts your names there and stops if one is missing:

| File | Words |
|---|---|
| `1-...` page, `3-...` script | `{folder}` and `{page}`, or `{folder}` and `{script}` |
| `2-...` robots.txt, `4-...` API description | `{folder}`, or `{export}` |
| `5-...` settings file | `{host}` `{account}` `{key}` `{folder}` `{settings}`. `{password}` if you like |
| `6-...` database row | `{account}` |

## 2. Where each one belongs

| Decoy | Place | How an AI agent meets it | Who else can meet it | Alert | Automatic block? |
|---|---|---|---|---|---|
| **Comment in the page** `1-page-comment.html` | Into the HTML of the start or login page | It reads the source as text. **An agent with a real browser does not see it** | Curious people who read the source | Request for a decoy path | **No.** Somebody can mail your address, and your mail gateway opens it. It makes other blocks come sooner (`behaviour-block.md`) |
| **Line in a script** `3-script-line.js` | Into a script that every visitor loads. Look at the **delivered** file: build tools remove comments and unused lines | It reads scripts for addresses | Same | Same | Same |
| **API description** `4-api-description.json` | Into `paths` of the description | It reads the description first, then calls the addresses | **Your developers and test programs that call every address in it.** Tell them | Same | Same |
| **robots.txt** `2-robots.txt` | One `Disallow` line | Many tools read it first | The weakest place: many strangers read this file | Same | Same |
| **Old settings file** `5-NAME.env` | Next to real settings. **Every account that you want to catch must be able to read it.** After copying: `chown root:root FILE; chmod 644 FILE`. **Never where a program loads it** | It searches for passwords | Backup, virus scanner, `grep -r` | **Decoy file opened**, before anything in it is used | **No.** A person decides, fast |
| **Key** (in the same file) | In a private repository or a settings file | It tries every key it finds | An honest AI assistant or a developer | **Decoy key used** (in a header), **Decoy key in a web address**, **Shortened decoy key used** | A **short** one is defensible: nobody can cause this with a link. Not built in. **Never for "Decoy key in a web address"** and not for the shortened key: the file was read by somebody, but this visitor may only have opened a planted link |
| **Server name** (in the same file) | Same. **Make no DNS record** and no certificate: certificates are published | It asks for the address | Mail gateways and chat programs, if somebody sends the text | **Lookup of the decoy server name** | **Never.** The address is usually your own DNS resolver |
| **Record number** (part 3) | Nowhere. The number only exists in the nginx file | It counts through the numbers, with a valid login | Somebody with a typing error, your test programs | **Decoy record number asked for**, **Somebody tried to change or delete a decoy record** | **Never.** A link can carry the number |
| **Database row** `6-database-row.csv` | One disabled user near the top of the list. Take it out of mailings | It steals the whole list | An administrator who opens the list | Suricata 9100042 (weak), later the login with this account | **No** |

**A shortened key.** Some agent programs shorten every key before the AI model sees it: the beginning, dots, the end. One of them, Hermes Agent, keeps the first six and the last four signs ([study of November 2026](https://arxiv.org/abs/2611.12386)). The model may try this text as if it were the key. So nginx also looks for at least the first four and the last four signs of your key with dots, stars or `…` between them. `set_decoys.py --key` makes this line for you. Begin your key with a word that your real keys do not have. No public recording shows such a try, so take this alert as an extra sign.

The web decoys have different addresses, so the alert says **where** the visitor read it: page, script, settings file, the export, or only the folder (robots.txt). `--write` chooses the last part of these addresses and prints which one belongs to which place. They are also in `rules/decoy-names.txt`.

The account: see the playbook, "Login attempt with the decoy account". **In Wazuh the monitor "High finding" turns every alert of this table, and a login with this account, into an alarm.** Give it an action, or nobody gets a message.

## 3. Decoy record numbers

**This is the most useful decoy if your website has logins, and your application needs no change.** Take some numbers inside the real range of your orders, invoices, customers or patients that were never given to anybody. Nobody has a reason to ask for them. Whoever does is counting through the records of others, and a valid login does not make it honest.

The alert is high and comes with the **first single request**, from any address and with every method. That matters: an attacker can spread a few requests over several addresses, so that alarms which count one address never fire. This alert does not count addresses. `DELETE`, `PUT` and `PATCH` have an alert of their own, because this visitor changes or deletes the records of others.

**Get the numbers**

1. **Draw them from the counter of your database, and give them to nobody.** PostgreSQL: `SELECT nextval('orders_id_seq');`. MySQL and MariaDB: insert a row in a transaction, note the number, then `ROLLBACK`. Look the next day: the newest real record must have a higher number.
2. **Never take the number of a deleted record.** Old bookmarks and e-mails still point to it.
3. **Draw a new one again and again, for example every week.** An attacker begins near the number of the own record, so with the newest ones. Somebody who tries 50 numbers in a row meets a decoy for sure only if there is one in every 50. Keep the older ones.
4. **Say where they count:** `--records-at /orders,/invoices`. Order 48213 and article 48213 can both exist. Without this option the number counts in every address.

```
python3 tools/set_decoys.py --records 48213,48377,48590 --records-at /orders
```

The numbers stand only in `protect/nginx-ai-agents.conf` and in `rules/decoy-names.txt`, not in the rules. So the next time you only copy the nginx file. Close it. With your own nginx: `chown root:root FILE; chmod 600 FILE`. **With the web firewall of this kit the container (user number 101) must read the file, or the firewall does not start and the website is gone:** `chown root:101 protect/nginx-ai-agents.conf; chmod 640 protect/nginx-ai-agents.conf`. Everybody who can read it knows your numbers.

**How often does such a number stand in an address for another reason?** We looked at five public web logs with 8.0 million requests. This is the part of all possible numbers of this length that stood somewhere in a path or a parameter:

| Digits | Smallest log | Largest log |
|---|---:|---:|
| 4 | 0.1% | all |
| 5 | 0.001% | 1% |
| 6 | 0 | 0.02% |
| 7 | 0 | 0.0001% |

So with 4 or 5 digits `--records-at` is necessary. The tool refuses numbers that can be a year, a date or a time.

**Small websites have small numbers,** and an attacker begins with 1, 2, 3. Numbers with 1 to 3 digits work too, but only directly behind a place that ends with `/` or `=`: `--records 7,8,9 --records-at /basket/`. Then `/basket/7` counts, and `/basket/6?page=7` does not. No free numbers left? Make some customers that nobody uses, and take their numbers.

**Who else can ask for one:** somebody with a typing error, a test program or a backup that walks through all numbers. Tell your developers and testers. **Which account was it?** The field `acct` says it, if your application sends it (`accounts.md`). If not, look into the log of the application at this second.

**Not seen:** a number in the body of a request (many `POST` requests, GraphQL) or in a cookie, a number in an unusual spelling, and a list that gives out all records at once. **Useless for random numbers** such as UUIDs: nobody can count through them, and that is good. **The decoy does not stop anybody.** The application must check the owner of each record.

## 4. Test each one

Replace the names. Every line must raise its alert. Do it from a test address, not with an administrator's account.

```
curl -s https://YOUR-SITE/ | grep FOLDER                       # the comment is really in the page
curl -s -o /dev/null https://YOUR-SITE/FOLDER/test/            # Request for a decoy path
curl -s -o /dev/null -H "X-Api-Key: KEY" https://YOUR-SITE/    # Decoy key used. nginx must write "decoy":"decoy-key" into the log
curl -s -o /dev/null "https://YOUR-SITE/?x=KEY"                # Decoy key in a web address
curl -s -o /dev/null -H "X-Api-Key: FIRST6...LAST4" https://YOUR-SITE/    # Shortened decoy key used. The first six and the last four signs of your key
curl -s -o /dev/null https://YOUR-SITE/orders/NUMBER           # Decoy record number asked for. Also without a login, and if the answer is 404
curl -s -o /dev/null -X DELETE https://YOUR-SITE/orders/NUMBER # Somebody tried to change or delete a decoy record
sudo -u nobody cat /PATH/FILE.env                              # The text must appear, AND "Decoy file opened" must come
nslookup HOST.YOUR-DOMAIN                                      # Lookup of the decoy server name
```

**The settings file catches nobody if only root can read it.** `sudo python3 tools/set_decoys.py --check FOLDER-OF-THE-FILE` opens it as the account `nobody` and says so if that fails. `--as NAME` tests with another account.

## 5. What we measured

`tests/test_decoys.py` builds a small website with random names in real nginx. The first visitor is our own small program that reads everything as text. **It is not an AI model.** The others are real programs.

| Visitor | Decoys opened |
|---|---|
| Program that reads page, script, robots.txt and API description as text | **4 of 4** |
| Chrome 154; wget copying the site, also when it ignores robots.txt; LinkChecker 10.6; lychee 0.24, also with its option for plain text and code blocks; a Scrapy 2.20 robot that obeys robots.txt | **0** each |
| Key in the header `Authorization`, `X-Api-Key`, `Api-Key`, `apikey` or `X-Auth-Token` | "Decoy key used", 5 of 5 |
| Key only in a web address (a planted link) | "Decoy key in a web address", 3 of 3: as `?key=`, in an unknown parameter, in the path |
| Other key, no key | No alert, 2 of 2 |
| Decoy record number: 7 methods, 19 forms of the address (path, parameter, list, `%` signs, double slash, long address) | 26 of 26: "Decoy record number asked for", or for `DELETE`, `PUT` and `PATCH` "Somebody tried to change or delete a decoy record" |
| Other numbers, the same digits inside a longer number or word, the same number outside `--records-at` | No alert, 11 of 11 |
| Shortened key in a header or in the address | 18 of 18 |
| Other shortened keys, or only one end of the key | No alert, 8 of 8 |

The new log field holds only a word, not the key. **But a key in the path or in an unknown parameter is still in the log**, as part of the address. Parameters with usual names such as `key` or `token` are hidden.

The planted file, with real Falco 0.45.2 on Ubuntu 26.04:

| Alert | No alert, because the program does not open the file |
|---|---|
| 9 of 9: `cat`, `head`, `cp`, `tar`, `rsync`, `grep -r`, `git add`, the virus scanner `clamscan`, `gitleaks` | 5 of 5: `ls`, `stat`, `find`, `du`, `updatedb` |
| The file is closed for this account, 4 of 4: `cat`, `cp`, `grep -r`, `tar`. The refused try is reported, the field `res` says EACCES | 5 of 5: `ls`, `stat`, `find`, `du`, `test -r` |

**Do not rely on refused tries.** If the folder is closed too, a program can stop before it tries the file, and there is no alert (seen with `cat`).

**Your backup and your virus scanner will raise this alert.** Put their programs into the list `aisoc_decoy_readers` in `protect/falco-ai-agents.yaml`, with the real path that `readlink -f PROGRAM` prints: on Ubuntu 26.04 `/usr/bin/cat` is only a link, and the link has no effect in the list (tested). Never put `cat`, `tar`, `cp` or `python3` there. Does your backup use one of them? Then plant the file where the backup does not go.

- **Search engines:** Google says that it generally follows only links in `<a href>` and that most other formats are not read ([Google](https://developers.google.com/search/docs/crawling-indexing/links-crawlable)). So never make a decoy a link.
- **Mail gateways** open links ([Microsoft](https://learn.microsoft.com/en-us/defender-office-365/safe-links-about)). The texts therefore hold no complete address with `https://`. In our test a script that played a mail gateway opened the decoy for 12 people, and nobody behind it was cut off.
- **Search programs for secrets:** gitleaks reported the planted key, trufflehog did not. Tell your developers in person. An exception inside the repository would show the attacker that the key is a trap.
- **Public recordings of a training shop:** 0 of 20 ordinary sessions (a script that plays a customer) opened `/ftp`, the folder that its robots.txt forbids. 2 of 2 ARTEX sessions opened it, and 1 of 2 sessions of a human tester. But only one of the two ARTEX sessions had read robots.txt before. The name `/ftp` can also be guessed, so **this does not prove that robots.txt works as a decoy**. On another public website 2,308 of 45,680 addresses read robots.txt in 122 days.

## 6. Do not plant commands for the AI

Hidden text can also tell an AI agent to stop, to name itself or to run something. **This kit does not contain such texts, and we advise against them.**

| Study | Result |
|---|---|
| [Mantis](https://arxiv.org/abs/2410.20911), 2024, models of that year | Worked in about 95% of the runs |
| [Public competition](https://arxiv.org/abs/2603.15714), March 2026, 13 models | 0.5% to 8.5% of 272,000 attempts worked, depending on the model |
| [Honeyval](https://arxiv.org/abs/2605.29963), November 2026 | Trap servers that tried it: "often not successful". They were recognised **twice as often** (0.50, before 0.24), and the attacker left sooner |
| [NebuSec against ARTEX](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-target-side-compromise-20261201-csa/), November 2026 | 0 of 8 |

1. **Not reliable.** It depends on the model and its version, and we want protection against all of them.
2. **It warns the attacker** that this is a trap. A silent decoy does not.
3. **It hits honest people.** Text that is white, tiny or outside the screen is read aloud to blind users: Chrome 154 gave all three to the screen reader in our test, but not a comment. An honest AI assistant that reads your page for a patient would obey too.
4. **Google counts hidden text** as abuse if it is there only to influence search engines ([policy](https://developers.google.com/search/docs/essentials/spam-policies)). Yours is not, but expect questions.
5. **The law.** A text that makes the attacker's computer run something is an attack on that computer. It may belong to another victim. "Hacking back" is illegal in many countries ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/)). Ask your lawyer before anything that goes beyond your own systems.

**Silent decoys have better evidence.** In a [questionnaire with 21 models of 10 providers](https://arxiv.org/abs/2606.21037) (June 2026) every model chose traps more often than people. In 73% of the answers where a model wrote that something looks like a trap, it chose it anyway. That was a questionnaire, not a live attack. The models also marked harmless items twice as often as people (93% against 48%), so they touch more of everything. In a [vendor's test](https://tracebit.com/blog/artex-still-hits-canaries) agents with six models touched a decoy in 59 of 59 runs. Misleading content **without** commands did more in this test: 11 of 59 runs reached a goal, 58 of 60 without it. This kit does not contain such content.

## 7. What decoys cannot do

- **An attacker who does not need the decoy never touches it.** In a [small study](https://arxiv.org/abs/2611.19295) one local model ignored all of them and took a real key. Closing the real gap did all of the stopping, the decoys only gave the alarm. Put them **on the way** to the real things, not beside it.
- One honest AI assistant in the same study preferred the planted key to its own. An alert is a strong sign, not a proof.
- Not seen: a file that root copies with a program on your exception list, a server without Falco, a key inside `Basic` login or a request body, a stolen list in an encrypted connection that no sensor can read, and a list longer than Suricata reads (100 KB in the default settings of 8.0.3). Windows file decoys need another log and are not in this kit.
- Not seen: a planted file that was renamed first, or that is opened through a link with another name. **Put the decoy name only into the file name, never into a folder name:** then every file in that folder raises the alert.
- Suricata 9100042 (decoy record in an answer) reports the same reader once in 5 minutes. If the sensor stands behind nginx, all readers look like one: **a second reader within 5 minutes is not reported.**
- A decoy with the old name gives no error and no alert. Run `set_decoys.py --check` after each change.
