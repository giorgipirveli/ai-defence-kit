# Wazuh 4

Do you still run **Wazuh 4**? Then use the rules in `rules/wazuh4`. They come from the same source as the rules for Wazuh 5.

**Tested in the real engine of Wazuh 4.14.12:** it loads the rules without a warning. 1,444 log lines, made from every test event of this kit, went through it. Every attack line gave the right alert, and no harmless line gave one. Repeat it: `python3 tests/test_wazuh4.py --live`.

## What you get

- **131 alerts:** web server, web firewall, fail2ban and the block keeper, Suricata, Falco, the session guard, AWS, Azure and Kubernetes.
- **12 alarms that count over time,** see below. Tested with 43 short stories in the real engine: 17 attacks raised the right alarm, 26 others raised none.
- **Windows:** 19 of these alerts read Sysmon and the Windows security log. Tested with 334 events that went through the queue of a real manager, as an agent sends them.
- **Not here:** the alert for lost Falco events, because it compares two numbers. The rules for macOS, and the alarms that compare several client types or many addresses, need Wazuh 5 or Splunk.
- **One event gives one alert.** This is the way of Wazuh 4. If an event has several signs, you see the strongest one.
- Blocks, decoys, web firewall, Falco and Suricata files are the same for both versions.

## The alarms that count

They have the level 10, two of them 11. An e-mail comes only from the level on that you set in `<email_alert_level>`: 12 at first. **Set it to 10** if you want an e-mail for these alarms.

| Number | Alarm | What to do: row in `protect/playbook.md` |
|---|---|---|
| 108050 | AI agent is driving a shell: 6+ commands by one user in 10 minutes | AI agent is driving a shell |
| 108051 | AI attack-style comments: 4+ commands in 10 minutes | AI attack-style comments |
| 108052 | Scripting client: 3+ state-changing requests in 15 minutes | Scripting client: 3+ state-changing requests |
| 108053, 108054 | Web firewall refused 5+ requests from one address in 10 minutes | Web firewall refused 5+ requests |
| 108055 | 10+ curl or wget commands by one user in 3 minutes | Many web calls from one login |
| 108056 | 5+ commands to the application port in 10 minutes | Login goes around the web server |
| 108057 | One account asked 3+ times for records of somebody else in 24 hours | One account asked for 3+ different records |
| 108058 | A program reads many records: 10+ pages with a number in 10 minutes | A program read 10+ different pages with a number |
| 108059, 108060, 108061 | Login by a program after the web firewall refused 5+ requests, after a decoy, or after an attack text or a scanner | Successful login and attack signals |

- **Wazuh 4 compares a command or an address only with the last one.** So the alarms say "6+ commands" and not "6 different commands". One command again and again raises none.
- **One event has one alert, so only weak alerts are counted.** A refused request with an attack text raises the stronger alert for the text. You see it, but it does not count as one of the "5+ refusals".
- **Error log of nginx: never block automatically with the address of the alert.** Wazuh takes the first address in the line, and a visitor can write a false one into the request. The alert "holds a false address" (108043) names such lines. The JSON log of this kit does not have this problem, and nginx does not cut its lines.
- **They count for each server by itself.** One attack on five servers is counted five times.
- **An exception,** for example a partner whose program reads many records: write it into `/var/ossec/etc/rules/local_rules.xml`. Without the line `<field ...>` the alarm is off for everybody. That is right for a website that gives public data to programs.

```xml
<group name="local,">
  <rule id="100500" level="0"><if_sid>108058</if_sid><field name="src_ip" type="pcre2">^203[.]0[.]113[.]9$</field><description>Our partner reads orders</description></rule>
</group>
```

## Install

Try it on a test server first. **A mistake in a rule file stops the whole manager.** So step 2 tests before the restart.

**1. Copy the rules** to the manager:

```
cp rules/wazuh4/ai-attack-agents.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/ai-attack-agents.xml
chmod 660 /var/ossec/etc/rules/ai-attack-agents.xml
```

The rules have numbers from 108000 to 119999. Do you have own rules with such numbers? Then change `BASE` in `tools/build_wazuh4.py` and build again.

**2. Test, and restart only if the test is good:**

```
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

With an error message: take the file away again, and nothing has happened. In Docker: `docker exec NAME /var/ossec/bin/wazuh-analysisd -t`, then restart the container.

**3. Send the logs.** On each server, in `/var/ossec/etc/ossec.conf` of the agent. Take only the lines for logs that you have:

```xml
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/nginx/ai.json.log</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/falco/falco.json</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/suricata/eve.json</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/var/log/fail2ban.log</location></localfile>
```

**On Windows** the agent needs Sysmon with `protect/sysmon-ai-agents.xml`, and this line in its `ossec.conf`:

```xml
<localfile><only-future-events>no</only-future-events><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
```

Without Sysmon the rules read event 4688 of the security log, if Windows writes the command line into it (group policy "Include command line in process creation events").

`docs/install.md` says how each log is made. AWS works with the module `aws-s3` of Wazuh and with plain CloudTrail files.

**4. Prove it.** Call your website once with the name of a scanner, and look for the alert "Security scanner names itself":

```
curl -A 'sqlmap/1.9' https://YOUR-SITE/
```

**5. Watch for one or two weeks** before you act on an alert automatically. The levels: 12 is high, 8 is medium, 4 is a weak sign that proves nothing alone. `protect/playbook.md` has a row for every alert.

## The way back

```
rm /var/ossec/etc/rules/ai-attack-agents.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

## Did you copy the file of version 11?

Take it away. It used a field name that Wazuh 4 does not allow, and the manager does not start with it. The file from version 12 on is built and tested in another way.
