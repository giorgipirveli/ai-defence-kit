# Wazuh 4

Do you still run **Wazuh 4**? Then use the rules in `rules/wazuh4`. They come from the same source as the rules for Wazuh 5.

**Tested in the real engine of Wazuh 4.14.12:** it loads the rules without a warning. 1,334 log lines, made from every test event of this kit, went through it. Every attack line gave the right alert, and no harmless line gave one. Repeat it: `python3 tests/test_wazuh4.py --live`.

## What you get

- **115 alerts:** web server, web firewall, fail2ban and the block keeper, Suricata, Falco, the session guard, AWS, Azure and Kubernetes.
- **Not here:** the alert for lost Falco events, because it compares two numbers. The rules for Windows and macOS, and the alarms that count over time, need Wazuh 5 or Splunk.
- **One event gives one alert.** This is the way of Wazuh 4. If an event has several signs, you see the strongest one.
- Blocks, decoys, web firewall, Falco and Suricata files are the same for both versions.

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
