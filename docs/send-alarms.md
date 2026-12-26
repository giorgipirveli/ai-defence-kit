# Send the alarms to people

Without this step our alarms are only inside Wazuh. At night nobody sees them, **and in the morning they are gone:** Wazuh 5.0.0 deletes an alarm when it is over, often after about 10 minutes. The option `--keep-closed-alarms` keeps them (`install-wazuh5.md`, step 6). This guide sends them to **e-mail**, to a **team chat** (Slack, Microsoft Teams) and to a **ticket or on-call system**.

**What was tested:** a real Wazuh 5.0.0 has sent these alarms by e-mail and by webhook, in the forms of Slack, Microsoft Teams, PagerDuty and a ticket system. The receivers were our own programs. They check each message as strictly as the public documents of these services describe it. Your own account at such a service is not part of this: do part 5 before you trust it.

You need: Wazuh 5.0.0 with our monitors (`install-wazuh5.md`), and an account that may change monitors and channels. **Use the same account as for the installation:** a monitor runs with the rights of the person who saved it last.

The short way:

1. Decide who is woken up at night (part 1).
2. Make the channels in the dashboard (part 2).
3. Connect them to our monitors with `tools/send_alarms.py` (part 3), or by hand (part 4).
4. Raise a real alarm and look if it arrives (part 5).
5. Switch on the daily test alarm (part 6).

## Part 1: who is woken up at night?

Only two of our alarms should wake somebody up:

| Alarm | Why at night |
|---|---|
| **High finding: decoy used, administrator login refused, attack tool or lifted block** | One event is enough. Ordinary visitors do not cause these events. An update of WordPress or Tomcat can (rule "New script in a web folder"): watch for one or two weeks first |
| **Successful login and attack signals from one address in 30 minutes** | The attacker may already be inside |

All others can wait for the morning. They need a person who knows the system.

- **Watch for one or two weeks first.** Send everything to e-mail only. Exclude your scanners and shared addresses. Then connect the on-call system.
- **An outsider can raise "High finding" on purpose.** One request for a decoy path is enough. So he can wake you up. You get at most one message a minute for each monitor, and an on-call system can put them together into one incident (part 2).
- **A third one for some servers:** "AI agent is driving a shell". Take it only if nobody may use an AI assistant on your servers. The tool does not count it as urgent. Add it by hand (part 4).
- Decide now who may isolate a server at night. Write the name and the phone number next to the playbook.

## Part 2: make the channels

In the dashboard: **Explore > Notifications > Channels > Create channel**.

Give each channel a simple name, for example `Security mail`. The tool and this guide use only the name.

**Who can read the secrets?** The address of a webhook is a secret: whoever has it can write into your chat. Wazuh shows webhook addresses and keys to every account that may read the notification settings. Give this right to few people.

### E-mail

1. Channel type: **Email**. Sender type: **SMTP sender**. Press **Create SMTP sender**.
2. Fill in the sender name (only a-z, 0-9, `-` and `_`), the e-mail address, the host and the port. Encryption method: **SSL/TLS**. With STARTTLS the program does not insist on encryption. With "None" it never logs in.
3. Does your mail server need a password? It does not go into the dashboard. Type these commands on **every** indexer node. `NAME` is the sender name. Each of the first two commands asks for the value:

   ```
   sudo /usr/share/wazuh-indexer/bin/opensearch-keystore add opensearch.notifications.core.email.NAME.username
   sudo /usr/share/wazuh-indexer/bin/opensearch-keystore add opensearch.notifications.core.email.NAME.password
   sudo chown root:wazuh-indexer /etc/wazuh-indexer/opensearch.keystore
   sudo chmod 640 /etc/wazuh-indexer/opensearch.keystore
   ```

   **Do not forget the last two.** Without them the indexer cannot read the file. Then, in the dashboard under Dev Tools: `POST _nodes/reload_secure_settings`

4. Add the receivers under **Default recipients**. Use an address of a team, not of one person.

**Do not use a mail server that the attacker could stop together with Wazuh.** E-mail alone wakes nobody up.

### Slack

1. Make an "Incoming Webhook" in Slack for one channel. Copy its address.
2. In Wazuh: channel type **Custom webhook**, method **POST**, and paste the address into **Webhook URL**. The header `Content-Type: application/json` must be there.
3. In our tool, write the format before the name: `slack:Security room`.

This sends exactly the form that the Slack documents describe. **Wazuh also has a channel type "Slack".** Our tool can use it too (only its name, without `slack:`). But it sends the header `Content-Type: text/plain`, and the Slack documents ask for `application/json`. A strict receiver refused it in our test.

### Microsoft Teams

Microsoft stopped the old Teams connectors in May 2026. Use the new way:

1. In Teams, open **Workflows** for the channel and make a flow that posts to the channel when a webhook request arrives. Copy its address.
2. In Wazuh: channel type **Custom webhook**, method **POST**, and paste the address into **Webhook URL**. The header `Content-Type: application/json` must be there.

**Do not take the channel type "Microsoft Teams".** It sends plain text. The documents of Microsoft name only cards. Our text for Teams is an "Adaptive Card", which Microsoft names as accepted. Teams takes at most 28 KB for one message. Ours stay under 4 KB, also with 1,000 new alarms.

### PagerDuty

There are two ways to give your integration key. **Send a test by the first way (part 5). If the tool says `FAILED`, take the second one.**

**1. The key in a header.** Wazuh already has a channel for it: `PagerDuty Channel`. It is muted. Unmute it. Edit it and write your integration key into the header `X-Routing-Key`. In our tool: `pagerduty:PagerDuty Channel`. This is the way of the Wazuh guide. The public documents of PagerDuty do not mention this header. A receiver that keeps to these documents answers with error 400.

**2. The key in the message.** This is the way of the PagerDuty documents. Type the key first, then use the format `pagerduty-key`:

```
read -rs PAGERDUTY_KEY && export PAGERDUTY_KEY
python3 tools/send_alarms.py --test "pagerduty-key:PagerDuty Channel" --yes
```

**The price:** Wazuh then stores the key in each monitor and in each safety copy of our tools. Everybody who may read the monitors can read it. The tool never prints it. Set `PAGERDUTY_KEY` again for each later call with `--urgent` or `--all`.

Our message always has the same `dedup_key` for the same monitor. So a second alarm goes into the open incident and does not call again. **Close the incident only when the work is done.**

### Another ticket or on-call system

Channel type **Custom webhook**, method **POST**, the address of your system, and its key as a header. Our format `json` sends these fields: `title`, `key`, `severity` (`critical` or `warning`), `first` (the first group), `text`. Tell your system to read them. `key` is the same for all alarms of one monitor. Use it to put them together. Answer with a code from 200 to 299.

**Jira** has a muted channel in Wazuh, `Jira Channel`. Jira wants its own form with project and type of the issue. Our format `json` does not fit there. Send it to a program or an automation rule that makes the issue.

### A receiver inside your own network

Wazuh refuses webhooks to private addresses (10.x, 172.16-31.x, 192.168.x, 127.x): `Host of url is denied`. This protects your network. E-mail is not refused.

The setting is `opensearch.notifications.core.http.host_deny_list`. **Your value replaces the whole list.** So read the full list first, in the dashboard under Dev Tools:

```
GET _cluster/settings?include_defaults=true&filter_path=**.host_deny_list
```

Copy it, take out only the range of your receiver, and send it back. No restart is needed:

```
PUT _cluster/settings
{"persistent": {"opensearch.notifications.core.http.host_deny_list": ["127.0.0.0/8", "169.254.0.0/16", "... all the others ..."]}}
```

Never take out `169.254.0.0/16`: in a cloud, keys of the server are there. The way back: the same command with `null` in place of the list.

### What Wazuh does if the receiver has a problem

Measured with Wazuh 5.0.0 and receivers of our own:

| The receiver | Wazuh |
|---|---|
| answers 500, or closes the connection | does not try again. **The message is lost** |
| answers 503 | tries once more after one second |
| answers 429 (too many messages) with `Retry-After: 30` | waits 30 seconds and tries once more |
| sends it to another address (301, 302, 307, 308) | does not follow. So your key does not go to a stranger. Write the final address into the channel |
| has a certificate of an unknown authority, for another name, or too old | sends nothing |
| has an address with `http://` | sends the text and the key **unprotected**. Always write `https://` |

**Does your receiver have a certificate of your own authority?** Then the Java of the indexer must know this authority, on every node. After an update of Wazuh, test it again:

```
sudo /usr/share/wazuh-indexer/jdk/bin/keytool -importcert -cacerts -storepass changeit -alias our-ca -file our-ca.pem
sudo systemctl restart wazuh-indexer
```

## Part 3: connect them with the tool

The tool is simpler and safer than 10 monitors by hand: the default setting of the dashboard sends a message every minute (part 4). The connection is set as in `install-wazuh5.md`, "Set the connection". The tool never reads the address or the key of a channel.

**1. Look.** This changes nothing:

```
python3 tools/send_alarms.py
```

**2. See the plan.** This changes nothing either. Here everything goes to e-mail, and the two urgent alarms also go to the on-call system and to Teams:

```
python3 tools/send_alarms.py --all "Security mail" --urgent "pagerduty:PagerDuty Channel" --urgent "teams:Security chat"
```

A **Custom webhook** needs its format before the name: `slack:`, `teams:`, `pagerduty:`, `pagerduty-key:` or `json:`. E-mail and the channel type Slack need nothing.

**3. Do it.** The same command with `--yes`.

- Your own actions in the monitors stay. The names of ours begin with `AI defence kit:`.
- Another call with `--all` or `--urgent` **replaces** the choice before it. So always name all channels.
- If somebody changes a monitor in the same moment, the tool stops and does not overwrite it. Then run the same command again.

**To undo it:** `python3 tools/send_alarms.py --remove --yes`. This takes out our actions and the daily test alarm. Your channels and your own actions stay.

**An update of the kit** (`install_wazuh5.py --update`) keeps the actions, yours and ours. If a new version no longer has a monitor, its actions are lost. The tool names them first.

## Part 4: or by hand in the dashboard

**The trap:** the default setting is "Per alert" with "De-duplicated" and "New". **Then a message goes out every minute, for every alarm, as long as it is open.** Calculated from the source code and in our test with a stand-in server: two alarms that stay open for one hour give 120 messages. With the settings below: 2.

1. Print the texts. This needs no server: `python3 tools/send_alarms.py --texts mail`. Others: `slack`, `teams`, `pagerduty`, `pagerduty-key` and `json` for a Custom webhook, `chat` for the channel type Slack.
2. In the dashboard: **Explore > Alerting > Monitors**, open the monitor, **Edit**, and in its trigger **Add notification**.
3. Choose the channel. Paste the subject and the message. **No empty line before or after it.**
4. Under **Perform action** choose **Per execution**.
5. Press **Update**. Change nothing else in the monitor.

**The first and the last mark of the text are important:** `{{#ctx.newAlerts.0}}` and `{{/ctx.newAlerts.0}}`. They mean: send only if an alarm is new. With "Per execution" and without these marks you get a message every minute.

- **Do not write your own text with `newAlerts.1` or a higher number.** If there is only one alarm, the server reports an error and **sends nothing**.
- **`{{#ctx.newAlerts.size}}` does not work as a condition.** It is also true for 0.

**Errors in the log of the indexer are normal here.** While an alarm is open and nothing is new, the server writes `Error running` once a minute for each action. This is how it skips the message.

### Do we need throttling?

No. "Per execution" already limits it: **at most one message a minute for each monitor and channel**, no matter how many addresses attack. The throttling of the dashboard works only with "Per alert", and it counts each address alone. It does not help against an attack from many addresses.

| Attack | Our setting | Other setting |
|---|---|---|
| 2 alarms stay open for 1 hour | 2 messages | 120 (default of the dashboard) |
| 200 addresses in one minute. The alarms stay open for 10 minutes | 1 message | 11 (default of the dashboard) |
| 20 new addresses every minute for 1 hour | 60 messages | 1,200 ("Per alert", only "New") |

Calculated with our stand-in server, which follows the source code of Wazuh 5.0.0. On a real one we measured: one alarm that stays open sent one message to each channel and no second one. 20 new addresses in one minute: one message to each channel, and it says 20.

**60 messages in an hour are still many.** For the on-call system the `dedup_key` makes one incident of them. In the chat they stay 60. A message says only that something is new: after the first one, work in Wazuh and not in the chat.

## Part 5: test it

**Do all three.** Each one proves something else.

**1. The way out.** This sends one message now. It leaves nothing in Wazuh:

```
python3 tools/send_alarms.py --test "Security mail" --yes
```

For a webhook with its format: `--test "teams:Security chat"`. The tool says `sent` if the receiver took the message. **Then look if it is really there.** Teams and mail servers can take a message and still not show it: look into the spam folder too.

The button **Send test message** of a channel sends plain text. Teams and PagerDuty want another form, so for them the button proves nothing.

**2. A real alarm.** From a test address that is not on your list of exceptions, ask for your decoy path. `FOLDER` is the name of **your** decoy folder (`decoys.md`):

```
curl -s -o /dev/null https://YOUR-SITE/FOLDER/test/
```

The alarm "High finding" must arrive at every urgent channel. In our lab the alarm was in Wazuh after 107 seconds. **Do you use blocking? Then this address may be blocked.** Use one that you can lose for some hours.

**3. The person.** Do it once at night, without telling the exact hour. Does the phone ring? Does the person know what to do?

**Test calmly.** Wazuh takes only 75 new templates in 5 minutes, and all monitors share this number. Many test runs in a short time can stop the real alarms for some minutes. The log of the indexer then says `Too many dynamic script compilations`. Wait 5 minutes.

**The test does not arrive, or it ends with "no result after 3 minutes"?** The message is sent by the Wazuh **indexer**, not by your computer. Its way to your mail, chat or ticket server must be open. We ran into this ourselves: the firewall of the mail server did not let the indexer in. Test the way from there.

### What the message says

```
New alarms: 2. Time: 2026-01-02T03:04:05.123Z (UTC).

Server, address, rule:
- 003:web1,198.51.100.7,Decoy key used
- 003:web1,198.51.100.71,Decoy key used

Do this first. Is it an authorised test? If not: Find the row of this rule in the playbook. ...
```

`003:web1` is the number and the name of the Wazuh agent. Only e-mail lists all new alarms. The others show the first one and the number.

**Some things are missing on purpose.** An attacker chooses the user agent, the path, the name of the website, and often the name of an account or a container. If he writes a web address or `<!channel>` there, it could become a link or a call to everybody in your chat. A person who is tired could press on it. So our messages hold only:

- the name of the monitor and of the rule: from this kit
- the number and name of the server: from you. **Does the name look like a web address (`web1.example.org`)?** Then the chat or the mail program may make a link of it. This is your own name, not one of the attacker
- the address of the visitor. It is only as true as your log. Behind a proxy see `install-wazuh5.md`
- the time and the number of alarms

For the alarms about accounts and websites, the message says: look into Wazuh. **If you write your own text, do not add fields from the log.** `sample_documents` is empty for our monitors anyway.

### What does the person do who gets it?

1. **Is it an authorised test?** Look at your list.
2. Open Wazuh **by your own bookmark**, not by a link from a message. Anybody who knows the address of the webhook can write a false alarm.
3. Open `../protect/playbook.md`, part 2, "First 15 minutes". Look for the name of the rule or of the monitor. Each one has a row: what it proves, what to check first, what to block.
4. Write down times and actions.
5. "Acknowledge" the alarm in Wazuh, so that others see that somebody works on it. **Never do this with the daily test alarm** (part 6).

## Part 6: notice that the sending is broken

**Wazuh does not tell you when a message was not sent, and it does not send it again later.** The alarm in the dashboard looks normal. The error is only in the log of the indexer. So a wrong password or a deleted webhook can stay hidden for months. Silence looks the same as "no attack".

**1. A test alarm every day:**

```
python3 tools/send_alarms.py --daily-test "Security mail" --daily-test "teams:Security chat" --daily-time 08:00 --yes
```

- The time is **UTC**. The tool makes one more monitor, "AI attack agents: daily test alarm". It needs one free place.
- **One person must notice if it is missing.** Write this into the morning list: "Is the test alarm there?" Better: a service outside your network that calls you if the daily message does not come.
- **Do not acknowledge this alarm in Wazuh.** Then Wazuh stops sending it. It stays open there for ever. This is normal.
- **Not to the on-call system:** a daily test opens an incident there and may call the person on duty. If nobody closes it, the next tests go into the same incident and prove nothing. Use `--test` once a month there, and tell the person first.

It proves: Wazuh runs monitors, and the channel works. **It does not prove that events arrive or that our rules work.** For that: the real alarm of part 5 once a month, `tools/check_gaps.py` every hour (`install-wazuh5.md`, "After a stop of Wazuh"), and `tools/check_silence.py` every 5 minutes: it tells you when a server, Falco or fail2ban has become silent (`silence-alarm.md`).

**2. Once a week, and after each change in Wazuh:** `python3 tools/send_alarms.py`. It changes nothing. It warns about channels that are gone or muted, monitors that are switched off, urgent alarms that go to nobody, and actions that send every minute. The exit code is then 1, so a job can watch it.

**A message is missing?** Look here:

| What you see | Usual cause |
|---|---|
| `--test` says `FAILED` with `Host of url is denied` | Private address, see part 2 |
| `FAILED` with `Bad Request` | The receiver does not take the form: a wrong format before the name, or PagerDuty wants the key in the message (part 2) |
| `FAILED` with `Unsupported Media Type` | The header `Content-Type: application/json` is missing. The channel type Slack never sends it: take a Custom webhook |
| `FAILED` with `Too Many Requests` | Too many messages in a short time. Slack takes about one a second. Send only the urgent alarms there |
| `FAILED` with `certificate_unknown` or `certificate_expired` | The certificate of the receiver, see part 2 |
| `FAILED` with `Found`, `Temporary Redirect` or `Permanent Redirect` | The address has moved. Write the new one into the channel |
| `FAILED` for e-mail | Password not in the keystore of every node, or the two commands for the rights are missing |
| `sent`, but nothing arrives | Spam folder, the flow in Teams is switched off, or a wrong format before the name |
| The test arrives, a real alarm does not | The alarm was already open, so it is not new. Or the action has another text or setting than in part 4 |
| Nothing at all | In the log of the indexer, look for `notifications:` and `Error running` |

## Splunk

Our searches raise alerts in Splunk, but they send nothing. In Splunk, edit the alert and add an action ("trigger action").

- **Not to every search.** Begin with those of the severity high (`alert.severity = 4` in `savedsearches.conf`, 42 searches). Wake somebody up only for the decoys, "Server gave away a system file", "Administrator key or administrator login used from outside", "Somebody lifts the blocks of attackers", "Protection switched off on a Linux server", "Server or protection program has become silent", "Log of logins or of the protection deleted, emptied or opened", "Session guard locked an account, or tried and failed" and "Successful login and attack signals from one address in 30 min".
- **E-mail:** action **Send email**. Subject: `Splunk alarm: $name$`. In the message use only `$name$`, `$trigger_date$`, `$result.src$` and `$result.dest$`. Do not include the results as a table: it holds the user agent, the path and the command line, and these come from the attacker. Some searches have no `src` or no `dest`: then this place stays empty.
- **Webhook:** action **Webhook**. From Splunk 9.0 on, an administrator must first add the address to the webhook allow list. Splunk sends a fixed JSON with the search name, a link and **the whole first result row**, so also texts of the attacker. Your ticket system must show it as plain text. Do not point it at Slack or Teams: they expect another form. They need their own app in Splunk.
- **Floods:** each search alerts once an hour for the same source. **But each new address is a new alert, and so a new message.** 1,200 addresses can give 1,200 mails. For the searches about addresses, send the webhook to a system that puts alerts with the same `search_name` together, and no mail.
- **Is the sending broken?** Make your own search that always has a result, for example `| makeresults`, at 08:00 every day, with the same action.

The names in `$ $`, the content of the webhook and the allow list come from the Splunk 10.0 manual. The rest is our advice. We sent nothing with it.

## What was tested

**Tested:**

- **With a real Wazuh 5.0.0 and a mail server of our own:** the test message of `--test`, an alarm of a monitor (the mail came 59 seconds after we switched it on), one mail and not more while the alarm stays open, the daily test at its time, and a clean removal. All other monitors and channels stayed as they were.
- **`tests/test_send_alarms_live.py`: a real Wazuh indexer 5.0.0 sends to receivers of our own,** in a closed network, so nothing goes to the real services. 46 of 46 checks good. Slack, Teams, PagerDuty and the ticket system took the test message and a real alarm of our monitors, and one mail came with TLS and a password. The commands for the keystore in part 2 are the ones that the test runs. The table "What Wazuh does if the receiver has a problem" comes from there. You can repeat it: it needs docker and about 3 GB of memory.
- **How strict the receivers are:** `tests/webhook_receivers.py`. They check the address, the header, the required fields, the size limits, the characters with a special meaning, and the number of messages in a second. They were made from the public documents. The real services may be milder.
- `tests/test_send_alarms.py` with a stand-in server: plan, writing, undo, errors in the middle, two people at the same time, floods, the daily test. Your own actions stay.
- `tests/test_update.py`: the actions stay after an update, after an error at each step of an update, and after going back to the old version.
- 962 filled-in texts gave the same result in the real text engine of OpenSearch 3.6.0 (Mustache). Wazuh 5.0.0 is built on this version.

**Prove these yourself with part 5:**

- Your own account at Slack, Teams, PagerDuty or your ticket system. Above all: does your PagerDuty take the key from the header `X-Routing-Key`?
- The steps in the dashboard. The names of menus and buttons come from its source code.
- The part about Splunk. It comes from the manual of Splunk 10.0.

**Sources:** source code of `wazuh-indexer-alerting`, `wazuh-indexer-notifications`, `wazuh-indexer-common-utils`, `wazuh-dashboard-alerting` and `wazuh-dashboard-notifications`, version 5.0.0. Wazuh guide: "Migrating Integratord to Dashboard Notifications", and the reference of the notifications module. Microsoft: "Retirement of Office 365 connectors within Microsoft Teams", "Create an Incoming Webhook". Slack: "Sending messages using incoming webhooks", "Rate limits", "Formatting message text". PagerDuty: "Events API v2 overview", "Send an alert event". Splunk Enterprise 10.0: "Alerting Manual".
