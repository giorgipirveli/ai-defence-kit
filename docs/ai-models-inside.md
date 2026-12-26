# AI models and AI agents inside your network

This page is about two cases:

- An intruder starts an AI agent on one of your computers, or uses the one that is already installed.
- A program on your server asks a language model for its next commands.

The model can be Claude, GPT, Gemini, DeepSeek, Qwen, Kimi, Llama or any other. **You usually cannot see which one.** Claude Code, for example, also works with the DeepSeek service ([DeepSeek](https://api-docs.deepseek.com)). So nothing here depends on the name of the model.

All product facts come from the documentation or source code of the makers. The sources are in `rules/ai-services.yaml`.

## 1. The short answer

1. **Servers: block all new outbound connections, allow a short list.** `protect/nftables-egress.nft`. This is the protection. It does not need to know any AI service.
2. **AI only for named servers and named people, through one proxy.** `protect/squid-ai-services.conf`.
3. **Lists and alerts come last.** They show careless use. A list of AI services is never complete.

## 2. Why a list is not enough

The public catalogue [models.dev](https://models.dev) named 330 services when we compared it with ours. Our list has 54 makers with 96 names. And a list says nothing about:

- a model on the attacker's own server or on another computer in your network
- a connection to an IP address without a name
- a model that runs on the infected server itself
- a lookup that your proxy makes, or an encrypted DNS lookup

The outbound filter does not care. We tested it with two network namespaces of Linux (`tests/test_ai_services.py --filter`):

| New connection from the server to | Without the filter | With the filter |
|---|---|---|
| A model service by its IP address, port 443 and 8443 | open | **blocked** |
| The same over UDP 443 (HTTP/3, encrypted DNS) | open | **blocked** |
| The same over IPv6 | open | **blocked** |
| A private model in the internal network: ports 11434, 8000, 9931 | open | **blocked** |
| The approved proxy | open | open |

**What the filter does not stop:**

- **A model on the server itself.** Connections inside one computer are always allowed. The alert "Program that runs a language model started on a server" can show it.
- An attacker who has the rights of root. He can delete the filter. `protect/watchdog` loads it again and writes a line.
- An attacker who sends every command himself through an inbound connection, for example a web shell. The agent then runs on **his** computer, and no AI connection leaves your network. That is the usual case for PentAGI, ARTEX, Strix and Shannon.
- **An SSH login with port forwarding.** The connection to the model then leaves from the computer of the attacker or from another server. Close the forwarding: `protect/ssh-ai-agents/sshd-ai-agents.conf`, `docs/ssh-inside.md`.
- **Data hidden in DNS questions to your own resolver.** The filter must allow this resolver, and the resolver asks the internet. Log the questions there.
- Misuse of a service that you allow. Look at the amount of data and at the time of day.
- Containers, until you uncomment the container block in the file.

## 3. Allow AI only for named servers and people

1. Write a list: who needs which service, on which computer, and who is responsible. Everything else is "not allowed".
2. Block direct outbound connections. Servers: `protect/nftables-egress.nft`. Offices: your border firewall, also UDP 443 and DNS to foreign resolvers. Without this step everybody can go around the proxy.
3. Put `protect/squid-ai-services.conf` on the proxy and change the lines marked CHANGE-ME. In our test with Squid 7.7:

| Who | Goes to | Answer |
|---|---|---|
| Named server | the service with a contract | allowed |
| Named server | another AI service, any website, an IP address, another port | refused |
| Office computer without permission | an ordinary website, HTTPS or plain HTTP | allowed |
| Office computer without permission | any AI service of the list | refused |
| Everybody | an IP address without a name, HTTPS or plain HTTP, any port, also written as `0x0a370009` or `171376649` | refused |

   If people open an internal website by its IP address, this stops working. The file shows how to allow that one address.
4. Add the proxy to `app4` in the filter of the named servers. Give the other servers no way to the proxy.
5. Use one key for each server, with a spending limit. Then you can switch off one server.

The proxy sees the name of the service, not the text. Reading the text needs a gateway that opens the encryption. Ask your data protection officer first.

**A cloud service with a private address** (Amazon Bedrock offers this) looks like a computer in your own network. Allow it for the named servers only, like any other address.

## 4. Your own assistants: keep the questions on

An assistant that asks before each command gives a person the chance to say no. These files need administrator rights, and the user cannot change them. The keys come from the documentation of the makers. **Prove each file on one computer first:** start the tool with the option that switches the questions off. It must refuse, or go on asking.

**Claude Code**, `/etc/claude-code/managed-settings.json` (Windows: `C:\Program Files\ClaudeCode\managed-settings.json`):

```json
{
  "permissions": { "disableBypassPermissionsMode": "disable" },
  "disableAutoMode": "disable",
  "allowManagedPermissionRulesOnly": true,
  "allowManagedHooksOnly": true,
  "allowManagedMcpServersOnly": true,
  "allowedMcpServers": [],
  "allowedProviders": ["anthropic"]
}
```

The empty list `allowedMcpServers` blocks every tool server (MCP) that a user adds. Without this line there is no limit, also with the line above it. Write the servers that you allow into it. Set `allowedProviders` to the service that you have a contract with. If your assistants use a gateway, read the documentation of this key first.

**Codex**, `/etc/codex/requirements.toml`:

```toml
allowed_approval_policies = ["untrusted", "on-request"]
allowed_sandbox_modes = ["read-only", "workspace-write"]
```

**Gemini CLI**, `/etc/gemini-cli/settings.json` (Windows: `C:\ProgramData\gemini-cli\settings.json`):

```json
{ "security": { "disableYoloMode": true } }
```

| Tool | Can an administrator force the questions? |
|---|---|
| Copilot CLI | Yes, `permissions.disableBypassPermissionsMode` with the value `disable`, sent by your device management |
| Grok Build | Yes, `/etc/grok/requirements.toml` |
| Qwen Code | **No real lock.** `/etc/qwen-code/settings.json` (Windows: `C:\ProgramData\qwen-code\settings.json`) with `tools.approvalMode` set to `"default"` makes it ask, and this goes before all settings of the user. But the options `--yolo` and `--approval-mode` still go around it, so watch for them |
| OpenCode, Goose, Amp, Pi, and Cline when it is started with a task | **They do not ask by default.** We found no setting that a user cannot change. Do not install them on servers |

Also:

- Never run an assistant as root, as a service account or as a domain administrator.
- Use a container or a virtual machine without passwords, keys and production access.
- Treat every file, web page, ticket and e-mail that the assistant reads as possible instructions of a stranger.
- Review changes of `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.mcp.json`, `.claude`, `.codex` and `.gemini` like program code.
- Write down where assistants are allowed. Without this list an analyst cannot judge the alerts.

## 5. What an intruder can do with an installed assistant

He needs no malware. The assistant is a trusted, signed program that already has:

- **the rights of its user**: files, saved passwords, SSH keys, cloud logins, code repositories
- **a paid login**. The bill and the log carry your name
- **an allowed way out** to the model service. The traffic looks like ordinary work
- **the history of older sessions**, often with passwords and internal addresses
- **tool servers (MCP)** that reach mail, tickets or databases

It is real: worms started the victim's own assistant without questions to search for secrets ([StepSecurity](https://www.stepsecurity.io/blog/supply-chain-security-alert-popular-nx-build-system-package-compromised-with-data-stealing-malware)). Attackers also installed assistants on servers that they had taken over ([OALABS](https://research.openanalysis.net/claude/codex/hacking/ai%20hacking/llm/redteam/policy%20violation/2026/06/16/compromised-claude-hacking.html)).

So: few rights, questions on, old sessions deleted, keys that you can switch off one by one.

## 6. What the kit sees

All of these are for **servers**. On developer computers they match every day.

| Alert or signature | Sees | Does not see |
|---|---|---|
| Server looks up a public AI model service | 96 names, in DNS | See section 2 |

All signatures of this table raise one alert: "Server talks to an AI model service (Suricata)".

| Signature | Sees | Does not see |
|---|---|---|
| 9100030 TLS to a public AI model service | The same names in the TLS greeting, also behind encrypted DNS | A hidden name (ECH), a connection without a name, the way through a proxy |
| 9100031 to 9100033 | Requests to a model over **plain HTTP** on any port and any address: typical for vLLM, llama.cpp, LM Studio and Ollama in the internal network | Everything inside HTTPS |
| 9100034 | Connections to port 11434, which IANA lists for Ollama | A server with another port |

| Alert | Sees | Does not see |
|---|---|---|
| AI agent program started on a server | 18 program names, 36 install folders, also inside a project (`node_modules/.bin`, `npx`), and the text that Gemini CLI puts in front of each command. The name `gemini` counts only if Node runs it, because a program for genome data has the same name | A renamed program in another folder. An own script that calls a model |
| AI coding agent used on a server | 19 session folders, log folders and databases of 17 agents. A folder that only belongs to a project, such as `.kiro` or `.factory/skills`, does not count | Another folder, switched-off history. Kiro and Grok Build: we found no exact folder, so only their program is seen |
| AI command-line tool started with approvals switched off | 33 options, `--yolo` with the name of a known tool, `--allow-all` with Copilot, `-y` directly after the name or at the end (Gemini, Qwen, Kimi, Crush), and Cline when it is started with a task | The same choice in a settings file. A `-y` in the middle of a command. On Windows also: `-y` at the end, and Cline |
| Program that runs a language model started on a server | Ollama, llama.cpp, vLLM, LM Studio, SGLang, Text Generation Inference | A model inside another program |

**Why no alert for port 8000, 8080 or 1234?** Other software uses these ports every day, and llama.cpp changed its default from 8080 to 9931. The form of the request is a better sign than the port.

**False alarms.** 488,171 public commands of people, scripts and servers: 1 hit, a health check of a real Ollama server. Many of these commands are older than AI agents, so this shows only that the names do not collide with ordinary programs. The rules were tested with harmless stand-in programs that have the same names and command lines. The paths of 9100031 and 9100033: 0 hits in 5.3 million ordinary web requests. **For the name list there is no such number,** because we have no ordinary DNS data. Watch it for one or two weeks before you alert.

## 7. After an alert

1. Is AI allowed on this computer? Look at your list.
2. Which program was it? On Linux many agents mark the programs that they start. This shows the marks of running programs, as root:

```
grep -lzE '^(CLAUDECODE|CODEX_THREAD_ID|GEMINI_CLI|QWEN_CODE|GOOSE_TERMINAL|CRUSH|CURSOR_AGENT|AI_AGENT)=' /proc/[0-9]*/environ 2>/dev/null
```

3. Not allowed: end the session, keep the session folder as evidence, change the keys that the user could read. The row of the alert in `protect/playbook.md` has the details.

## 8. Keep the list up to date

One file holds all names: `rules/ai-services.yaml`. Look at it every three months.

```
python3 tools/ai_services.py --catalog api.json      # what is missing? Download https://models.dev/api.json first
python3 tools/build_sigma.py && python3 tools/build_splunk.py && python3 tools/build_wazuh5.py
python3 tests/test_ai_services.py
```

**Tell the signatures which servers to watch.** In the line `servers` of the same file, write your servers that need no AI service. At first it holds an example network that nobody has: the signatures load on every sensor, but **they watch nobody until you change this line**. Then build again.

**Do you run an AI application for other people, for example an AI gateway or a workflow tool?** The list `applications` in the same file names LiteLLM, Langflow, Flowise, Open WebUI, vLLM, Node-RED and Ollama. If one of them starts a shell, or a program under it reads the keys in the environment, there is an alert (`docs/no-shell.md`, "Four alerts for a service that is taken over"). Is your application missing? Add a line.

`build_sigma.py` also writes `rules/suricata/ai-services.rules` and one block in `protect/falco-ai-agents.yaml`. Copy both to your sensors again. Make the list of the proxy again: `python3 tools/ai_services.py --squid`.
