# Strix

Source: github.com/usestrix/strix, commit `cd443ce` (2026-12-22). This page describes the source code at this commit, with file and line behind each fact. A later version can behave differently.
Short names: `SK/` = `strix/skills/`, `prompt` = `strix/agents/prompts/system_prompt.jinja`.

## 1. What it is and how a run works

Strix is a command-line program. AI agents test a website, an address or source code.

1. The operator gives a target and a model. Any LiteLLM model works (`docs/llm-providers/overview.mdx`).
2. If the URL has two or more path parts, Strix first checks if it is a Git repository (`strix/interface/utils.py:1127-1134,1177`).
3. Strix starts one Kali container (`strix/config/settings.py:213`). All agents share it (`prompt:293`).
4. The container starts the Caido proxy on port 48080. Web tools use it (`containers/docker-entrypoint.sh:24-51,88-97`).
5. A root agent plans. It creates other agents to do the tests (`prompt:6-9`).
6. First phase: subdomains, ports, crawling (`prompt:320-326`).
7. Second phase: one agent per weakness type and component (`prompt:337`).
8. Another agent must prove each finding (`prompt:339,410`).
9. Reports go to `strix_runs/<run>/` (`strix/core/paths.py:8-23`).

The default mode is `deep` (`strix/interface/cli_args.py:235`).

Main programs: curl, Python, Chromium, nmap, naabu, httpx, katana, ffuf, nuclei, sqlmap, interactsh-client (`containers/Dockerfile:16-26,51-69`).

## 2. What a defender can see

| Signal | Where visible | On by default? | How easily it changes | Our rule |
|---|---|---|---|---|
| Browser: Linux, `Chrome/131.0.0.0` (`containers/Dockerfile:125`) | Target web server | Yes | One setting | `web_ai_agent_fixed_browser.yml`, SID 9100012 (weak) |
| Katana crawler: Mac, `Chrome/113.0.0.0` (version pinned, `Dockerfile:22`; text read in Katana v1.8.0) | Target web server | If the agent uses it | One option | none |
| `git/2.43.0` asks for `/info/refs?service=git-upload-pack` (`utils.py:1128-1130`) | Target web server | Only for longer URLs | Code change | none |
| curl or Python sends changes or attack text (`SK/tooling/python.md:76-80`) | Target web server | Common choice | One header | `web_script_client_state_changes.yml`, `web_script_client_attack_payload.yml`, SID 9100006 |
| `Fuzz Faster U Fool` in the user agent (ffuf) | Target web server | If the agent uses it | One option | `web_scanner_user_agent.yml` |
| `sqlmap/` in the user agent | Target web server | Only without `--random-agent`. The guide's basic command uses that option (`SK/tooling/sqlmap.md:34`) | One option | `web_scanner_user_agent.yml` |
| Test text `strix-nfkc` (`SK/vulnerabilities/xss.md:72`) | Target web server | Agent's choice | One word | none |
| Decoy from `robots.txt` opened (`SK/tooling/katana.md:48`) | Target web server | If the agent crawls | Agent's choice | `web_decoy_path.yml`, SID 9100005 |
| Server looks up `*.oast.fun` (`SK/vulnerabilities/rce.md:44-45`) | DNS, target network | In blind tests | Other callback server | `dns_oast_callback.yml`, SID 9100011 |
| Port scan, 300 packets per second (`SK/tooling/naabu.md:35`) | Target network | If the agent scans | One option | none |
| `strix.gateway.scarf.sh` (`strix/telemetry/scarf.py:29`) | DNS near the operator | Yes | One setting | `dns_ai_agent_services.yml`, SID 9100007, 9100008 |
| `caido-cli --allow-guests --import-ca-cert` | Operator host | Yes | One setting | `proc_strix_or_shannon.yml`, Falco |
| `strix_runs/<run>/.state/agents.db` (`strix/core/runner.py:343`) | Operator host | Yes | Code change | `file_ai_agent_workspace.yml`, Falco |

## 3. How to stop it

| Strix depends on | What to do |
|---|---|
| Fast requests. Its guides use 50 per second (`SK/tooling/ffuf.md:33`, `katana.md:48`, `nuclei.md:36`). | Limit requests. Our nginx example allows 10 per second on `/api/`, with a burst of 40. It starts in watch mode: set `limit_req_dry_run` to `off` after you have checked the log. The ffuf example ignores code 429, so it misses limited pages. |
| Limits that count only the IP address (`SK/vulnerabilities/weak_password_detection.md:88`). | Limit and lock by account and session too. |
| Default passwords. It tries them first (`weak_password_detection.md:189`). | Remove them. Require a second factor. |
| Callbacks that prove blind bugs (`SK/vulnerabilities/ssrf.md:126-129`). | Block outbound DNS and web traffic from servers, except an allow list. |
| Proof for every finding (`prompt:207`). | Fix the weak points that give proof: metadata service, XML external entities, open API descriptions. |
| Public hints: `robots.txt`, scripts, API files (`katana.md:48`, `SK/vulnerabilities/information_disclosure.md:52`). | Put decoy paths there. Answer 403: the ffuf example reports 403 as a hit. |
| Shared notes, including working passwords (`prompt:238`). | Plant fake credentials. Alert on any use. |
| Answers within 10 seconds, one retry (`katana.md:48`). Replays wait 30 seconds (`strix/tools/proxy/caido_api.py:330`). | Answer decoys slowly. Protect your own connection limit. |
| A reachable host. It is told not to repeat requests to a dead host (`prompt:513`). | After an alert, drop the address at the firewall. |

Warnings:

- Limits slow Strix but do not end the run (`prompt:94,202`).
- Each agent has 500 turns by default. There is no default cost limit (`settings.py:15`, `cli_args.py:303`). Wasted turns cost the operator money.
- Do not rely on page text that asks the agent to stop. Web pages cannot change its scope (`strix/agents/prompts/scope.jinja:6`).

The suggested reverse shell listener is port 4444 (`rce.md:243`). By default Strix publishes only the Caido port, on `127.0.0.1` (`strix/runtime/session_manager.py:373`, `docker_client.py:274-277`). Block unknown outbound ports anyway.

## 4. What we measured

In recorded Strix runs with 993 commands, at least 88% of the ten-command windows raise a shell alert (`../results.md`, section 3). 13 of 200,866 ordinary requests of a small public website had the default browser name of Strix or Shannon, and 104 of 5,130,750 on a website with an API. So this signal is weak, and its rule has the level low.

## 5. Design limits: what our rules do not see

- nuclei and the Go tool httpx. They send random browser names (read in their source).
- sqlmap with `--random-agent`.
- A browser name that the operator changed.
- Attack text in a POST body. Access logs normally omit it.
- Port scans. Use the normal scan rules of your firewall or Suricata rule set.
- Strix on a network you do not control. The DNS, process and file rules need sensors there.
- The tool's name. Most target signals show only a scanner or script.

How often each signal appears depends on the model and the task.
