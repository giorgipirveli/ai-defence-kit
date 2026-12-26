# Shannon

Source: github.com/KeygraphHQ/shannon, commit `3bee258`, 2026-12-21. This page describes the source code at this commit, with file and line behind each fact. A later version can behave differently.
Short paths: `C/` = `apps/cli/src/`, `W/` = `apps/worker/src/`, `P/` = `apps/worker/prompts/`.

## 1. What it is and how a run works

Shannon is an open-source AI pentest tool. A normal run needs the target URL and a copy of the source code (`C/index.ts:225`).

1. The operator's machine starts two containers: `shannon-temporal` (job control) and `shannon-worker-<id>` (`apps/cli/infra/compose.yml:7-8`, `C/commands/start.ts:365`).
2. The start check sends one model request, then one `HEAD` to the target (`W/services/preflight.ts:389-431`). For some providers, including the default one, a second model request then checks if the provider allows attack work (`W/services/cyber-access-verification.ts`).
3. If a login is configured, a browser logs in and saves the session (`P/validate-authentication.txt:25-32`).
4. Agents read the code. Then a browser maps the live site (`P/recon.txt:118-133`).
5. Five analysis agents work in parallel: injection, XSS, login, access rights, SSRF. An attack agent follows each one that found something. A sixth lane takes other findings (`W/temporal/workflows.ts:784-816,1446-1457`).
6. A report is written.

Default model: `anthropic:claude-sonnet-4-6`; it can be changed (`W/ai/models.ts:84`).
Programs: Chromium, `playwright-cli`, `curl`, Python 3, Node 22 (`Dockerfile:51-65,119`). The image does not install sqlmap, nmap or nuclei.
Run time: about 1 to 1.5 hours, says the project (`docs/safety.md:50`).

The option `--exp-php2shell` only sends a PHP crash test. It needs no code or model (`C/commands/start.ts:281-290`).

## 2. What a defender can see

"Measured" means: we sent the same request settings with plain Node 22 or the Playwright library to our own listener. The other rows come from the source code.

| Signal | Visible at | Default? | Change needs | Our rule |
|---|---|---|---|---|
| `HEAD` without `User-Agent` (measured) | Web server | Yes | Code edit | none |
| Browser says `Chrome/124.0.0.0` on Linux (`W/ai/playwright-config-writer.ts:68`), `Sec-CH-UA` shows another version (measured: 149) | Web server, HTTPS only | Yes | Config file | `web_ai_agent_fixed_browser.yml`, SID 9100012 (browser name only, weak) |
| Requests come from `curl/8.23.0-DEV` (seen in a live run of version 3.6.0). A released curl does not end in `-DEV` | Web server | Yes, model chooses | Easy | No rule: only a hint for a search |
| Attack text from `curl/` or `Python-urllib/` | Web server | Yes, model chooses | Easy | `web_script_client_attack_payload.yml`, `web_script_client_state_changes.yml`, SID 9100006 |
| User agent `node` (measured) | Web server | If model writes Node scripts | Easy | `web_script_client_state_changes.yml`, `web_script_client_attack_payload.yml`, SID 9100006 |
| `169.254.169.254` or `metadata.google.internal` in a POST body (`P/exploit-ssrf.txt:290-299`) | Web server, target network | If SSRF is suspected | Prompt edit | none for bodies |
| One session cookie used by browser and `curl` (expected from the prompts) | Web server | If login is configured | Hard | none |
| `----shannonPhp2shellProbe` in `Content-Type` (`C/exp-php2shell/multipart.ts:26`) | Web server | No, option | Code edit | `web_ai_agent_markers.yml`, SID 9100003 |
| Shell command from the web service | Target host | After a successful attack | Model habit | `proc_ai_shell_idiom_from_web_service.yml` |
| `temporal/worker.js --task-queue --workflow-id` | Operator host | Yes | Code edit | `proc_strix_or_shannon.yml` |
| Files in `.shannon/deliverables/` | Operator host | Yes | Code edit | `file_ai_agent_workspace.yml` |
| Lookup of `pi.dev` (also used by other Pi software) | DNS, operator side | Yes | Unknown | none |

## 3. How to stop it

| Shannon needs | What to do | Why |
|---|---|---|
| Source code | Keep repositories private. Block `/.git/`. Change secrets found in leaked code. | The attack plan comes from the code. |
| An answer to the first `HEAD` | Close the connection without a reply when `HEAD` has no user agent (nginx: `return 444`). Check your monitoring first. Do this on the device that ends the client connection: behind a CDN or load balancer, set it there. | Any status passes, even 403. No reply in 10 seconds, or a closed connection, ends the run without retry (`W/services/preflight.ts:59,418-428`, `W/services/error-handling.ts:350-351`). |
| A working login | Disable stolen accounts quickly. | A rejected login ends the run (`W/services/error-handling.ts:347-348`). Runs without a login skip this check. |
| Many login attempts | Limit by account and by address. Add lockout. | The prompt gives 200 attempts as example proof (`P/exploit-auth.txt:238`). It says to work around limits (`:263`), so use several. |
| Time | Answer slowly on login and decoy paths. | One command: 600 seconds at most (`W/ai/extensions/bash-timeout/index.ts:19`). One agent: 2 hours by default, up to 5 tries (`W/types/run-limits.ts:19`, `W/temporal/workflows.ts:105-109`). We found no cost limit. |
| Trust in the code | Put a fake admin route and a fake key in the repository. Alert on use (`web_decoy_path.yml`, `auth_decoy_account.yml`). | No prompt mentions `robots.txt`, so a decoy only there is weaker. |
| Outbound access from your server | Allow only needed destinations. Block the metadata address. | No fixed callback host or port exists. Shared rules forbid callbacks (`P/shared/_exploit-scope.txt:8-10`); the SSRF prompt recommends them (`P/exploit-ssrf.txt:365-367`). |
| Large PHP uploads (option) | Update PHP. Keep nginx's default 1 MB body limit. | The full test body is about 7.4 MB. The source calls the small one too small to crash PHP (`C/exp-php2shell/probe.ts:78-79`). |

Also report attacks to the model provider. A provider refusal at the start ends the run (`W/temporal/workflows.ts:116-118`).

## 4. What we measured

In recorded Shannon runs with 1,076 commands, at least 89% of the ten-command windows raise a shell alert (`../results.md`, section 3). 13 of 200,866 ordinary requests of a small public website had the default browser name of Strix or Shannon, and 104 of 5,130,750 on a website with an API. So this signal is weak, and its rule has the level low.

## 5. Design limits: what our rules do not see

- The start `HEAD`, and the difference between the browser name and `Sec-CH-UA`.
- Attack text in POST bodies. Web rules read only the query string.
- Slow, normal-looking browser use with a valid account.
- Code analysis. It sends nothing to the target.
- Host and file signals on the attacker's own machine.

The version of Chromium in the published image can differ. Measure these signals on your own traffic before you block with them.
