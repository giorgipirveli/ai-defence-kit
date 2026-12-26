# ARTEX

Source: github.com/BaaRai/ARTEX, commit `b750e3f`, 2026-12-24. This page describes the source code at this commit, with file and line behind each fact. A later version can behave differently.

## 1. How one run works

1. The operator opens a web panel (port 8787) and enters a goal with a target URL. PostgreSQL stores the data. `docker-compose.yml:12,57,150`
2. The panel sends one GET to the target. For goals with words like "console" or "flags", it also sends HEAD to `/login`, `/signup`, `/app` and `/docs`. `server/target_fingerprint.go:35,461`
3. The operator chooses the language model. A planner role creates small jobs. Three workers do them by default. `server/manager.go:430`
4. For each task, `artex-runner` starts a worker container and an outbound proxy. `sandbox/docker.go:1797,1917`
5. The worker has curl, ffuf, python3, netcat and its own `nmap`. `Dockerfile.worker:65,125,143` Nuclei and sqlmap are only in the panel image. `Dockerfile:210-212`
6. Built-in tools send raw, parallel and SQL injection requests. `agent/wiretools.go:73`
7. A recording proxy, on by default, sees the web traffic. `server/manager.go:442`
8. The run ends when the goals are proven. One worker run lasts at most 1200 seconds by default. `db/schema.sql:858` Cost limits are off by default. `agent/budget.go:17`

## 2. What a defender can see

| Signal | Visible at | On by default? | How easily it changes | Our rule |
|---|---|---|---|---|
| User agent `norma/0.4` (Norma v0.4.15, `tool/webfetch.go:236`) | Target (web) | Yes | Code change | `web_ai_agent_declared_user_agent.yml`, Suricata 9100001 |
| User agent `Mozilla/5.0 (spa-api-recon)` `harvest_static.py:23` | Target (web) | If used | Easy | Same |
| User agent `ARTEX-Assessment/1.0` `config/task_user_agents.go:15` | Target (web) | No | Setting | Same |
| User agent `Fuzz Faster U Fool` (ffuf) | Target (web) | If used | Easy | `web_scanner_user_agent.yml` |
| User agent with `HeadlessChrome` | Target (web) | Not in the default setup | Easy | `web_headless_browser.yml` (low) and `web_headless_browser_refused.yml` (medium). Many other programs send it |
| Rare path words, such as `/api/poison-queue` `wordlists/api.txt:289`, `agent/worker.go:359` | Target (web) | Yes, the worker prompt names its word list | Easy | none |
| `HEAD / HTTP/1.0`, port always in Host, no user agent `server/target_health_probe.go:298` | Target (web) | After the target stops answering | Code change | none. Our nginx log now records both parts (`http_host`, `protocol`) for a search by hand |
| Content-Type with `x-ark=1` or `charset=ibm037` `wire/waf_evasion.go:199,232` | Target (web) | When it tests a web firewall | Code change | none |
| One parameter ending in `'`, `''`, `'\|\|'`, `' '`, `'+'` in turn `agent/probe_tools.go:297` | Target (web) | If used | Code change | none |
| `oob_` and 32 hex characters inside a request `oob/oob.go:274` | Target (web) | No | Code change | `web_ai_agent_markers.yml` (address), Suricata 9100004, 9100009 (address, body) |
| Outbound call to `/oob/oob_…` | Target (network) | No | Prefix is a setting | `web_ai_agent_markers.yml`, Suricata 9100004 |
| TCP connections to up to 1000 ports, 16 at once `cmd/artex-nmap/main.go:42` | Target (network) | If used | Easy | none |
| `artex-exec-wrap`, `artex-runner`, `artex-egress-proxy` | Operator host | With the sandbox | Rebuild | `proc_artex_exec_wrapper.yml`, Falco |
| Files in `/egress-audit/` `docker-compose.yml:188` | Operator host | With the sandbox | Setting | `file_ai_agent_workspace.yml`, Falco |
| Version check to `api.github.com` `server/update_check.go:18` | DNS, operator host | No | Setting | none |

We found no fixed ARTEX file or process on the target host.

## 3. How to stop it

| What ARTEX needs | What you can do | Why it works |
|---|---|---|
| The target answers | Drop connections from a confirmed attacker address. A 403 is not enough. | After 5 failed connections in 30 seconds, then 10 more in 15 seconds, it sends up to two probes. With no answer, it pauses the task. It does not pause if another target still answers. `traffic/target_health.go:24-34`, `server/stagnation.go:527` |
| High speed | Send 429 with `Retry-After: 30`. | It holds requests to your host for up to 30 seconds. Without the header, the first pause is 1 second. One plain 403 does not slow it. `egress/backoff.go:19-21,190` |
| Password attempts | Answer wrong passwords with 401 or 403. Keep your own lockout. | It stops for 30 minutes after 2 refused logins, but only for accounts the operator supplied. `traffic/login_guard.go:35` |
| Reading your site first | Put a decoy path in `robots.txt` or a script. | Its prompt says to read them first. `agent/recon_brief.go:13` |
| Trust in what it finds | Give decoys the same response headers as real pages. | It treats a path seen only in an HTML comment as hidden. A 200 answer without your usual headers can mark it as a trap. The first hit still alerts. `traffic/deception.go:248,775` |
| Logins it finds | Put a fake login in a decoy file. Alert on every use. | Its attack plan goes from reading files to signing in. `agent/capability_chain.go:50,70` |
| Callbacks from your server | Allow outbound traffic to known hosts only. | The operator sets the callback address and port. Blocking one port is not enough. `oob/oob.go:64` |
| Weak points | Use parameterised SQL. Check object access for every account. Make one-time actions atomic. | It has tools for SQL injection, account comparison and parallel requests. `agent/wiretools.go:73`, `traffic/wire_hints.go:127` |

## 4. What we measured with recorded ARTEX runs

Two public recordings, 938 and 790 requests, sent again at their original speed (`../results.md`, sections 2 and 4):

| Protection | Run 1 | Run 2 |
|---|---|---|
| Block by behaviour | Cut off at request 218, after 105 seconds. 77% of the requests never reached the server | Cut off at request 76, after 35 seconds. 91% never reached the server |
| Web firewall, without a block | 55% refused | 10% refused |
| Alarms in Wazuh and Splunk, calculated | Yes | Yes, both after one to three minutes |

**The names and markers of section 2 had no hits in these runs.** The behaviour gave ARTEX away. In the shell, at least 93% of the ten-command windows of recorded ARTEX runs raise an alert.

## 5. Design limits: what our rules do not see

- ARTEX without its sandbox, or the panel program `/app/artex`, in Wazuh and Splunk. The YARA rules cover its files.
- The attacker's machine.
- Single requests with curl or Go user agents and no known attack text.
- A callback token inside a request **header**.
- Port scans. Use the normal scan rules of your firewall or Suricata rule set.
- Web traffic that the sensor cannot decrypt.

For a signal marked "none" we have no rate of false alarms. Measure it on your own traffic before you write a rule for it.
