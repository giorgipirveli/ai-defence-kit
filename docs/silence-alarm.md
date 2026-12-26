# Silence alarm: a server says nothing any more

An attacker with root can stop Falco, the Wazuh agent or the system log. Then this server sends nothing, and no rule can see anything. **Without the steps on this page nobody is told.**

`tools/check_silence.py` looks every 5 minutes from **another** computer. Root on the attacked server cannot stop it. It only reads in Wazuh. It needs no place for a monitor and no new rule.

**It does not stop anybody, and it is slow:** the message comes 20 to 30 minutes after the stop. The alert "Protection switched off on a Linux server" is much faster (`protect-the-logs.md`), but it needs an agent that still runs.

## What it watches

| Sign | Where it comes from | Message after |
|---|---|---|
| The Wazuh agent | The Wazuh manager writes every 10 minutes when each agent had its last contact. Nothing on the server is needed | 20 to 30 minutes |
| The sign of life of the server | A line that cron on the server writes every 5 minutes (step 1). It comes also when no visitor comes | 25 to 30 minutes |
| Falco, fail2ban, Suricata, block keeper, nginx and your own services | The same line names the services that run now. A name that was there before is missing | 25 to 30 minutes |
| Each log: nginx, web firewall, Falco, Suricata, fail2ban, block keeper | The program learns for **7 days** how long the pauses of each log are | Three times the longest pause, but at least 25 minutes. A log with pauses of more than 8 hours is not watched |
| Wazuh itself | The indexer does not answer, or the manager writes no status report | 20 to 25 minutes, 25 to 45 minutes |

If a whole server is silent, you get one message, not one for each log.

## Step 1: the sign of life, on every server

```
install -m 644 protect/watchdog/cron-ai-alive /etc/cron.d/ai-alive
```

The new name must have no dot, or cron leaves the file out. The server needs `cron` and `logger`. Wait 5 minutes and look:

```
journalctl -t ai-watchdog -g item=alive -n 3
```

The newest line comes first. It must look like `ai-watchdog-ok item=alive up: ai-block-keeper fail2ban falco-modern-bpf`. **Is a protection program missing in it?** Then add the name of its service in `/etc/cron.d/ai-alive`.

The agent must send these lines. It is the same entry as for the watchdog. If you have it already, there is nothing to do:

```
<localfile><only-future-events>no</only-future-events><log_format>journald</log_format><location>journald</location><filter field="SYSLOG_IDENTIFIER">^ai-watchdog$</filter></localfile>
```

**Install the agent on the server itself.** In our test the agent image of Wazuh in a container of its own, with only the folder of the journal, read no lines.

**Does Falco or the web firewall run in a container?** Then systemd does not know it. Add one more line to `/etc/cron.d/ai-alive`, with the names of your containers (only small letters, numbers, `-` and `_`):

```
*/5 * * * * root logger -i -t ai-watchdog "ai-watchdog-ok item=alive up: $(docker ps --filter status=running --filter name=falco --filter name=waf --format '{{.Names}}' | tr '\n' ' ')"
```

## Step 2: a sign of life in the logs (recommended)

The line of step 1 says that a program **runs**. It does not say that its log arrives. For that, a log needs lines also in a quiet night:

- **Falco** can write a line every 15 minutes. Take the block `metrics` from `protect/ssh-ai-agents/falco-session-guard.yaml` into the settings of Falco.
- **nginx or the web firewall:** let cron open your own website. Take the address that goes through the web firewall:

  ```
  */5 * * * * root curl -s -o /dev/null -m 10 http://127.0.0.1/
  ```

Both raise no finding of this kit. After one week the program knows the rhythm of these logs and watches them.

## Step 3: the check, on another computer

Take the Wazuh server or the computer that already runs `check_gaps.py`. **Never a server that is watched.** Its clock must be right. Prepare it as root:

```
useradd --system silence
install -d -o silence -m 700 /var/lib/ai-silence
install -D -m 644 root-ca.pem /etc/ai-silence/root-ca.pem
install -m 600 /dev/null /etc/cron.d/ai-silence
groupadd --system -f ai-kit; usermod -aG ai-kit silence; chgrp ai-kit /opt/ai-defence-kit; chmod 750 /opt/ai-defence-kit
```

The folder of the kit is closed for others. The group in the last line opens it only for the checks.

In Wazuh, make a user who may only read `wazuh-metrics-agents` and `wazuh-events-v5-*`. In the dashboard, under Dev Tools, with your own password:

```
PUT _plugins/_security/api/roles/silence_reader
{"index_permissions": [{"index_patterns": ["wazuh-metrics-agents*", "wazuh-events-v5-*"], "allowed_actions": ["indices:data/read/search*"]}]}
```

```
PUT _plugins/_security/api/internalusers/silence-reader
{"password": "CHANGE-ME"}
```

```
PUT _plugins/_security/api/rolesmapping/silence_reader
{"users": ["silence-reader"]}
```

Then write this into `/etc/cron.d/ai-silence`, with your own values:

```
MAILTO=you@example.org
WAZUH_URL=https://your-indexer:9200
WAZUH_USER=silence-reader
WAZUH_PASSWORD=CHANGE-ME
WAZUH_CA=/etc/ai-silence/root-ca.pem
*/5 * * * * silence python3 /opt/ai-defence-kit/tools/check_silence.py --run --state /var/lib/ai-silence/state.json
2 8 * * * silence python3 /opt/ai-defence-kit/tools/check_silence.py --run --always --state /var/lib/ai-silence/state.json
```

- **You get a mail only if something is new:** a silence, its end, or once a day a reminder as long as it lasts. cron needs a mail program on this computer.
- **The second line sends a message every morning, also if all is well.** One person must notice if it is missing. Then this program does not run, and silence means nothing.
- **It must run every 5 minutes.** With longer pauses it judges nothing, and each mail says so.
- **Start it while all servers run.** What is already silent at the first run is not watched. The first mail names these servers.

**Or through the channels of Wazuh:** add `--tell "Security mail"` or `--tell "pagerduty:PagerDuty Channel"` to both lines. The names are as in `send-alarms.md`, part 3. The program then lets Wazuh send one message and leaves nothing in Wazuh. For this the user needs a second role:

```
PUT _plugins/_security/api/roles/silence_teller
{"cluster_permissions": ["cluster:admin/opendistro/alerting/monitor/execute", "cluster:admin/opensearch/notifications/channels/get", "cluster:admin/opensearch/notifications/configs/get"]}
```

```
PUT _plugins/_security/api/rolesmapping/silence_teller
{"users": ["silence-reader"]}
```

**The price:** Wazuh sends only if this user may also read the settings of the channels, with their webhook addresses and keys. So whoever reads the password in `/etc/cron.d/ai-silence` can read these too. Without `--tell`, leave the second role out.

**Keep `MAILTO` too:** if Wazuh itself is off, only the mail of cron can say so.

## Step 4: test it

1. Look at the list. This changes nothing. Every server must have an agent and a sign of life:

   ```
   export WAZUH_URL=https://your-indexer:9200 WAZUH_USER=silence-reader WAZUH_CA=/etc/ai-silence/root-ca.pem
   runuser -u silence -- python3 /opt/ai-defence-kit/tools/check_silence.py --state /var/lib/ai-silence/state.json
   ```

   Do it as root. It asks for the password.
2. On a **test server**, stop fail2ban: `systemctl stop fail2ban`. A message must come within 30 minutes. Start it again: a second message says that it is back.
3. Stop the agent of the test server. A message must come within 30 minutes.

## Planned work

A restart of up to 15 minutes raises no alarm: a server, the agent, Falco or Wazuh. For longer work say it **before**, on the computer with the check:

```
sudo -u silence python3 /opt/ai-defence-kit/tools/check_silence.py --pause web1 60 --state /var/lib/ai-silence/state.json
```

Always as the user `silence`, as cron does it.

- No alarm about `web1` for 60 minutes. `all` means every server. The longest pause is 480 minutes.
- **The pause ends by itself.** Is the server still silent 20 to 30 minutes after its end? Then the message comes.
- The pause is stored on this computer. The attacked server cannot set it.
- **A server or a program is gone for ever?** First take it away, then `--forget web1`, or `--forget web1:suricata` for one program or log. If it sends again, it is watched again.
- **A log has another rhythm now,** for example after a move of the website? `--forget web1:nginx`. The program learns it again for a week.

## The message came. What now?

1. Is it planned work? Ask your colleagues.
2. **The agent said goodbye** means: somebody stopped it in the ordinary way, or the server was shut down. Without this sentence it was killed, or the network or the power is gone.
3. Look from outside: does the server answer? What did Wazuh get from it in the last 30 minutes before the silence?
4. Nobody can explain it: treat it as an attack with root rights. `protect/playbook.md` has a row for it.
5. Later, look for lost lines with `check_gaps.py` (`install-wazuh5.md`, "After a stop of Wazuh").

## Splunk

The app has two searches. Both are switched off at first:

- **"Server or protection program has become silent"** (high) needs step 1 and the macro `ai_watchdog`. If a server is silent, you get one alert, not one for each program.
- **"Log of a protection program sends nothing any more"** (medium) needs the macro `ai_logs`: write your index and your log files into it. It learns from the last 7 days.

They use the time when Splunk got the line, not the time in the line. For planned work there is no pause: expect the alert. A dead server raises alerts for one day, one an hour.

## What an attacker with root can still do

**This check finds somebody who stops the protection. It does not find somebody who imitates it.**

- **He can write the sign of life himself.** It is only a line of text. Somebody with root can imitate it, and the lines of step 2 too. Then this check stays silent.
- **He can keep Falco running and take out its rules,** or let Falco see less. It still sends signs of life. Watch `/etc/falco` with the file monitoring of the agent.
- **He can send all signs of life and leave out only the lines about himself.**
- **He has 20 to 30 minutes** before the message.
- **The name `ai-watchdog` is no proof.** Other accounts of the server can write such lines too, so the line proves only that somebody wrote it. The program keeps at most 20 names for each server, and a name can never be a link.
- **An attacker with rights in Wazuh, or on the computer with the check,** can switch everything off. Use another password and another account there.

A secret in the line would not help: root can read it. Better is a second look from outside, for example your monitoring that opens the website, and a copy of the logs on another server (`protect-the-logs.md`, step 2).

## What was tested

**Tested:**

- `tests/test_check_silence.py`: a small imitation of Wazuh plays 15 ordinary days with 4 servers, with quiet nights and weekends: no message. Then stops of the server, the agent, Falco, fail2ban, cron and one log: a message after 20 to 31 minutes, for Falco a second one about its log. Restarts, a lost status report, three hours without Wazuh and planned work: no false alarm about a server.
- **The sign of life on a real system (`tests/test_alive_live.py`):** Debian 12 and Debian 13, each with its own systemd, cron, journal, fail2ban and nginx, and the log reader of the real Wazuh agent 5.0.0. The file as it is wrote its lines 5 minutes apart. With the line set to every minute: fail2ban was stopped, and the next line did not name it. nginx was killed, and its name was missing too. cron was stopped, and no line came any more. The agent read every line, and our decoder understands them (calculated with our own Python copy of the decoder).
- No rule of this kit fires on the commands of the cron line.
- The questions to Wazuh ran on a real Wazuh 5.0.0 in our lab, only reading. Between the runs the agents of four test containers went away. The program named all four, 22 to 33 minutes after their last contact, and said nothing about the server that still ran. 65 old agents were named as "not watched".

- **On a real Wazuh indexer 5.0.0 (`tests/test_send_alarms_live.py`):** the user with only the first role of step 3 can run the check, and cannot write events or read channels. With the second role, `--tell` sent the message to receivers in the form of Slack and of a ticket system.
- **A real agent and a running Wazuh 5.0.0, a check every 5 minutes.** Our own program wrote the signs of life into a log file. One program was missing in the sign of life: alarm 22 minutes after the first line without it. The agent was killed: alarm after 22 minutes. Both came back, and a message said so, 2 and 12 minutes later. A second server ran the whole time without a change: no alarm about it.

**Prove these on your own server:**

- A week of learning with your own logs, and more than 70 agents.
- **Both Splunk searches with their real times of 25 minutes and 7 days.** In a real Splunk 10.9.0.3 they ran with 60 seconds in place of 25 minutes: one of two servers fell silent, and on the other one a program was missing. Both were found, and nothing else (`tests/test_splunk_live.py --silence`).
- Windows servers: the agent is watched there too, but there is no sign of life for programs.
