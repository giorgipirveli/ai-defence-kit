# Wazuh 4

Wazuh 5 changed how rules work. If you still run **Wazuh 4.x**, use the rules in `rules/wazuh4/` instead of `rules/wazuh5/`. They are built from the same source and catch the same attacks, written as classic Wazuh rules (XML) with PCRE2.

**Read this first.** These rules were built by `tools/build_wazuh4.py` and checked **offline**: every rule fires on exactly the same test events as its Wazuh 5 and Splunk version (131,032 checks, `tests/test_wazuh4.py`). They were **not yet proven on a real Wazuh 4 server by us**, because that needs a large image download. Before you rely on them, pull the image and run the test (last part of this page). Start in watch mode, as with every part of this kit.

## What is and is not here

- **320 rules for 88 alerts.** Web, server (Falco) and cloud.
- **Five alerts are not here**, because their "or"/"not" logic would need hundreds of flat Wazuh 4 rules. The file lists them in a comment at the top. For these, use Wazuh 5 or Splunk: "AI-style shell command started by a web service", "Firewall rules or address blocks removed by hand", "Logging stopped, or protection stopped by a management tool", "Protection switched off on a Linux server", "A web or AI service started a shell or a network tool".
- The blocks, decoys, the web firewall, Suricata and YARA do **not** change: they do not depend on the Wazuh version. Only the alert rules differ.

## Install

**1. The rules.** Copy the file to the manager and set the owner:

```
cp rules/wazuh4/ai-attack-agents.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/ai-attack-agents.xml   # on some systems the user is ossec
```

**2. Read the kit's JSON logs.** Wazuh 4 turns a JSON log line into fields by itself. On the server that writes a log of this kit (the web server, the Falco host, the computer that collects the cloud logs), add a block to `/var/ossec/etc/ossec.conf` for each log, with `<log_format>json</log_format>`:

```xml
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/nginx/ai.json.log</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>json</log_format><location>/var/log/falco/events.json</location></localfile>
```

(`<only-future-events>no</only-future-events>` lets Wazuh read the lines that are already in the log, not only new ones.)

The rules read the same field names that stand in the log: for the web log `uri`, `args`, `ua`, `status`, `method`; for Falco `output_fields.proc.cmdline` and so on; for the cloud the names that AWS, Kubernetes and Azure write. You do not need a decoder.

**3. Restart and watch.**

```
/var/ossec/bin/wazuh-control restart
```

The alerts appear with the groups `ai_attack_agents` and `ai_attack_agents_web` (or `_host`, `_cloud`). Send them where your other alerts go. Watch for one or two weeks before you act on them, and look for alerts on your own monitoring, backups and tests: put those addresses or paths on your allow list, or leave out the rule.

## Two things to check on your server

- **A rule with "not" and a missing field.** A few rules say "this field must *not* match". Wazuh versions have handled a **missing** field differently here. The test in the last part sends such a case; look that it behaves as you expect before you trust these rules.
- **A proxy or CDN that removes `Accept-Language`.** Then the rule "Browser sends only half of its headers" can fire for every visitor. Let the proxy pass the header on, or leave that rule out. This is the same note as for Wazuh 5.

## Prove it on your own Wazuh 4

Pull the image once, on a normal connection (it is large):

```
docker pull wazuh/wazuh-manager:4.14.0
python3 tests/test_wazuh4.py --live
```

The test has two parts. The first runs always and needs no server: it proves the rules match the same events as the rest of the kit. The second starts `wazuh-logtest` inside the image, loads these rules and sends a few sample events, and checks that they fire. Without `--live` the second part is skipped; without the image it says so and skips.

You can also test one line by hand:

```
echo '{"src_ip":"203.0.113.9","method":"GET","uri":"/x","args":"q=1","status":"200","ua":"sqlmap/1.9"}' \
  | /var/ossec/bin/wazuh-logtest
```

It must name a rule of the group `ai_attack_agents`.

## When you move to Wazuh 5

Use `rules/wazuh5/` and `docs/install-wazuh5.md`. The Wazuh 5 set has all alerts, the counting monitors and the cloud decoders. The Wazuh 4 rules are here only so that you are not without protection until you upgrade.
