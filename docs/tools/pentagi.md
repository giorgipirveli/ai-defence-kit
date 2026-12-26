# PentAGI

Source: github.com/vxcontrol/pentagi, commit `bfe9bf1` (2026-12-05). This page describes the source code at this commit, with file and line behind each fact. A later version can behave differently.
Paths start at `backend/pkg/` unless they start with `examples/` or `.env`.

## 1. What it is and how a run works

PentAGI is a server that lets AI models run security tools in a container.

1. The operator types a task in the web interface.
2. A model picks the container image. The default for attack work is `vxcontrol/kali-linux` (`config/config.go:68,74`).
3. PentAGI starts one worker container per flow, named `pentagi-terminal-<number>` (`tools/terminal.go:605`).
4. A model splits the task into subtasks. The planned limit is 15 (`providers/provider.go:38`).
5. Subtasks run one after another. The plan is updated after each one (`controller/task.go:385-411`).
6. Agents (pentester, coder, installer, searcher and others) run shell commands in the worker (`tools/terminal.go:193`).
7. Web pages are opened by a separate `scraper` container (`tools/browser.go:382-509`).
8. A model writes the report.

By default no person is asked during the run (`ASK_USER=false`, `config/config.go:25`).

The attack prompt lists nmap, masscan, gobuster, ffuf, feroxbuster, nikto, sqlmap, wpscan, nuclei, hydra, Metasploit and more (`templates/prompts/pentester.tmpl:279-310`). The model chooses. No tool is forced.

## 2. What a defender can see

| Signal | Where visible | On by default? | How easily it changes | Our rule |
|---|---|---|---|---|
| Server connects out to TCP port 28000-29999 | Target network | Yes, if a callback is used | One setting (`DOCKER_PORTS_BASE`) | SID 9100010 |
| Scanner names in the user agent (`sqlmap/`, `gobuster/`, `Fuzz Faster U Fool`) | Target web server | Depends on the tool chosen | One option per tool | `web_scanner_user_agent.yml` |
| Lookup of `oast.fun`, `oast.pro` and similar | DNS, target network | Only if nuclei or Interactsh is used | One option | `dns_oast_callback.yml`, SID 9100011 |
| Attack text sent by curl or Python | Target web server | Depends on the model | Easy | `web_script_client_attack_payload.yml` |
| Many POST, PUT or DELETE requests from a script | Target web server | Depends on the model | Easy | `web_script_client_state_changes.yml`, SID 9100006 |
| `XSS_TEST_123` in a field | Target web server | No, example prompt only (`examples/prompts/base_web_pentest.md:25`) | Easy | none |
| AI-style shell commands after a break-in | Target host | Depends on the model | Medium | `proc_ai_shell_idiom_from_web_service.yml`, the shell monitors, `proc_offensive_tool.yml` |
| Command wrapper with `trap "" HUP` | Operator host | Yes | Needs a code change | `proc_pentagi_exec_wrapper.yml` |
| Lookup of `update.pentagi.com`, every 3 hours | DNS, operator network | Yes (`config/config.go:280-282`) | One setting | `dns_ai_agent_services.yml`, SID 9100007, 9100008 |
| User agent `PentAGI/1.0` | Operator's SearXNG search server | No | Needs a code change | `web_ai_agent_declared_user_agent.yml`, SID 9100001 |

`PentAGI/1.0` is **not sent to the target**. It goes only to SearXNG (`tools/searchers/searxng.go:121`).

Scanner names and `oast.*` names come from the public source of those tools, not from PentAGI.

## 3. How to stop it

| It depends on | What the source does | What to do |
|---|---|---|
| Callbacks reach the operator | Each flow gets two TCP ports: base 28000 + flow number x 2, and the next one (`docker/client.go:122-133`). In the default network mode, other ports are not forwarded (`providers/helpers.go:925-935`). | Block all outbound traffic from servers. Allow only what is needed. Alert on 28000-29999. |
| Outside callback services | The example prompt names Interactsh (`base_web_pentest.md:42`). | Make servers use your DNS resolver. Block the `oast.*` names there. |
| Fast answers | PentAGI waits at most about 1200 seconds for one command, often less. Then it gets only partial output (`tools/terminal.go:89-96,288-325`). The command itself may keep running. | Use rate limits (`protect/nginx-ai-agents.conf`, after you switch off its watch mode). They reduce what the agent learns. They do not stop a scan. |
| Enough steps | Main agents get 100 tool calls, helpers get 20 (`config/config.go:317-318`). Seven identical calls in a row stop the agent (`providers/performer.go:342`). | Remove easy wins. Each failed try uses a step. |
| Password guessing | The prompt lists hydra, medusa and patator (`pentester.tmpl:288`). | Use account lockout, MFA and login limits per account. |
| Trust in what it finds | It is told to collect all pages, endpoints and parameters (`pentester.tmpl:445`). | List a decoy path in `robots.txt` as disallowed. Never use a visible link. Put fake credentials in decoy files. Alert on any use (`web_decoy_path.yml`, `auth_decoy_account.yml`). |
| Known weak points | It can search for public exploits (`pentester.tmpl:25`). | Patch internet-facing systems first. Remove default passwords. |

Two limits to know:

- The code has no special handling for a 429 or 403 from the target. The model reads the output and decides. The 10-try wait loop is only for the AI provider (`providers/provider/wrapper.go:22,165`).
- We found no money limit in the settings file. Do not expect cost to stop a run.

## 4. What we measured

In one recorded PentAGI run with 351 commands, at least 97% of the ten-command windows raise a shell alert, 16% because of the name of an attack tool (`../results.md`, section 3). The signature for the callback ports (9100010) and those for the names fired on made packets in Suricata 7 and 8.

## 5. Design limits: what our rules do not see

- Commands of a model that does not write in the AI style. This depends on the model, not on PentAGI (see `../results.md`).
- PentAGI files and containers on an operator host, such as `screenshots/flow-<n>/` (`tools/browser.go:363-371`), in Wazuh and Splunk. The YARA rules cover its files.
- Callback ports, when the operator changed them.
- The operator's machine, when it is outside your network.
- Attack text in a POST body. The Sigma web rules do not read the body.
- Port scans. Use the normal scan rules of your firewall or Suricata rule set.
- Which tool made a request. Curl from PentAGI looks like any other curl.

The user agent of the scraper browser is not in this table, because its source is in another repository.
