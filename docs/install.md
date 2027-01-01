# Install, in this order

1. **Choose your own decoy names. Do not skip this step.** You need Python 3.10 or newer and PyYAML: `apt install python3-yaml` (Red Hat: `dnf install python3-pyyaml`). The names in this kit are public examples: attackers know them and leave them alone, and anybody can raise false alarms with them. Nothing stops working if you forget it. `set_decoys.py`, `build_sigma.py`, `enable_blocking.py` and `ai-block` warn you.
   - `python3 tools/set_decoys.py` only **suggests** names. Then run it with your names, and it changes all rules and filters:
     `python3 tools/set_decoys.py --folder NAME --export NAME --account NAME --file NAME --host NAME --key NAME`
   - `--write NEW-FOLDER` makes six ready texts to plant. `docs/decoys.md` says where.
   - **Does your website have logins?** Then add record numbers that nobody owns: `--records N,N,N --records-at /orders`. One request for one of them shows who counts through the records of others (`docs/decoys.md`, part 3).
   - The tool prints what to do on your servers. Do the same after every later change. At the end copy `tools/set_decoys.py` and `rules/decoy-names.txt` to the server, into two folders `tools` and `rules` next to each other that only root can read. Run `python3 tools/set_decoys.py --check /etc /var/www` there as root: it says if an example name is left. Then delete both. Without the second file the answer is wrong.
   - **Now the kit holds your secrets.** Close its folder (`chmod 700`), and never put your copy into a public repository.
   - **Every other line with `CHANGE-ME` is a public example too:** `grep -rn CHANGE-ME protect rules tools`. An example that you leave raises no error, and then the protection does nothing.
   - **Tell the rules where people log in:** `docs/admin-logins.md`, step 4.
2. **Send the logs:** `protect/nginx-ai-agents.conf` (commands: `docs/behaviour-block.md`, part 1, step 1), `protect/falco-ai-agents.yaml`, `rules/suricata/ai-agents.rules`. For servers that need no AI service also `rules/suricata/ai-services.rules`: **it watches nobody until you name these servers** in `rules/ai-services.yaml`, line `servers`. For Windows computers also `protect/sysmon-ai-agents.xml`.
3. **Load the rules:** `docs/install-wazuh5.md` or `docs/install-splunk.md` (still on Wazuh 4? `docs/install-wazuh4.md`). **Do you use AWS, Azure or Kubernetes?** Then also `docs/cloud.md`.
4. **Watch for one or two weeks.** Exclude your scanners, API clients and shared addresses.
5. **Read `protect/playbook.md` with your analysts:** it has one row for every alert. **Then let the alarms reach people:** `docs/send-alarms.md`. Without this step they stay inside Wazuh or Splunk, and at night nobody sees them.
6. **Switch on blocking,** one step at a time, in the order of the table below. Verify your canary evidence with `tools/check_rollout.py` before expanding rollout. See `docs/rollout.md`. **Never let it cut off medical devices, industrial control or the servers they need.**
7. **Install the watchdog on every server with layer 1, 2, 6 or 6b.** As root: `install -m 755 protect/watchdog/ai-watchdog.py /usr/local/sbin/ai-watchdog && ai-watchdog --install`. **Before you take away a filter by hand, pause it:** `systemctl stop ai-watchdog.timer`. Otherwise the filter comes back within a minute. Reloading the firewall of the system (`systemctl reload nftables`) removes these blocks without a message, and fail2ban still says "banned". The watchdog looks every minute: in our tests the first filter was back after 56 to 58 seconds, all blocks after 68 to 83.
   - Run `ai-watchdog --dry-run`: every filter that you use must say `ok`, not `skip`.
   - It checks only blocks made with nftables. Ordinary `sshd` jails often use iptables: set `banaction = nftables` for them.
   - Send the journal to Wazuh or Splunk (`docs/install-wazuh5.md`, step "Send logs"): two rules read the lines of the watchdog. No line for a whole day means that it does not run, and no rule sees that.
   - Against somebody who lifts blocks on purpose: `docs/block-keeper.md`.
   - **Who can delete your logs?** `sudo python3 tools/check_log_protection.py` on every server. It changes nothing. More: `docs/protect-the-logs.md`.
   - **Who tells you that a server is silent?** With root an attacker can stop Falco and the agent. `docs/silence-alarm.md`: one line of cron on every server, and one program on another computer.
8. **Prove every block with a real connection** from a test address that must fail. Do this also when nginx runs in a container or behind a proxy: there a block can be "on" and do nothing.

## The blocks of step 6

| Order | Layer | File | Know this first |
|---|---|---|---|
| 1 | Web application firewall | `docs/install-waf.md`, `protect/waf` | Cut off both recorded ARTEX attacks, after 35 and 105 seconds. After tuning it refused 0 of 13,141 recorded honest requests, but 30 of 130 made-up honest ones: watch first. **It does not see guessed or default passwords** |
| 2 | Block by behaviour | `docs/behaviour-block.md` | **It does not prevent the first hit.** Starts in watch mode |
| 3 | Closed folders | `protect/nginx-closed-paths.conf` | Works at once, for common names and the folders that **you** name. Calculated on three ordinary websites it would refuse 0 of 142,371, 16 of 1.8 million and 25 of 9,615 answered requests. Starts in watch mode |
| 3b | Changing and deleting only where customers need it | `docs/write-list.md`, `protect/nginx-write-list.conf`, `tools/suggest_write_list.py` | Works at once. **It is as good as your list, and it does not know who owns a record.** Starts in watch mode |
| 3c | Records only for their owner | `docs/owner-check.md`, `protect/owner-check` | Works at once, from the first request. **Only for the paths that you name, and it costs one more request to your application for each of them.** Starts in watch mode |
| 4 | Decoys | `docs/decoys.md`, `tools/set_decoys.py`, `protect/nginx-ai-agents.conf` | One hit raises an alert. On the web server it does **not** block alone, because a mail gateway can open a planted link. It makes layer 2 react sooner |
| 5 | Central block by Wazuh, only on the servers that you name | `tools/enable_blocking.py` | Expect one to three minutes. **Every Linux server that may block needs the package `iptables`.** Name each server: `--agents ID:NAME`. Wazuh allows only 10 monitors, so make room first. **A wrong entry in `<allowlist>` stops the whole agent:** check your addresses with `--allowlist` |
| 6 | No new outbound connections from servers | `protect/nftables-egress.nft` | Works at once. Has a watch mode. **Containers only after you uncomment the container block** |
| 6b | SSH users cannot call the website from the server itself. Without this they get around every block of their address | `protect/nftables-local.nft` | Works at once. First look which accounts need it, see the file |
| 7 | Request limits | `protect/nginx-ai-agents.conf` | They slow an attack, they do not stop it. Only on the paths that you name. Starts in watch mode |

## Second wall: somebody is already inside

**First: no default passwords** (`docs/admin-logins.md`). Then:

- `docs/no-shell.md`: web services cannot start programs.
- `docs/ssh-inside.md`: stolen SSH logins. Its session guard was tested in containers with a real Falco and harmless commands: **leave it in watch mode for at least two weeks.**
- `docs/ai-models-inside.md`: AI agents and AI services in your own network, with any language model.

## How the parts work together

```
 ATTACKER, driven by an AI agent
    |
    v
 1  CLOSED DOORS     administrator network, closed folders, list of        works from the
                     allowed changes, owner check for paths you name       first request
 2  WEB FIREWALL     attack texts, dangerous uploads, oversized requests
 3  BLOCK            fail2ban counts behaviour, nftables drops the
                     address for 10 minutes, repeaters for 4 hours
 4  DECOYS           a page, a login, a key, a record number that
                     no honest visitor ever touches
 5  SECOND WALL      services cannot start programs, SSH sessions are
                     guarded, servers cannot connect to the outside
 6  GUARDS           watchdog, guard of the allow list, silence alarm:
                     they notice when somebody switches off 1 to 5
    |
    |  every layer writes a log
    v
 WAZUH 5 or SPLUNK   rules for each event, alarms that count,  -->  e-mail, team chat, ticket or
                     one row of the playbook for every alert        on-call system, then a person
```

Most layers work without the others. The block keeper and the watchdog need fail2ban, and the filter for slow attackers needs the web firewall. An attacker who gets past one layer still meets the next. Every layer writes a log.
