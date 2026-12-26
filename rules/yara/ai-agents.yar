/*
  AI attack agents on a disk or in an unpacked container image: PentAGI, ARTEX, Strix, Shannon.
  Tested with YARA 4.5.5:  python3 tests/test_yara.py

  Use:   yara -r -N -w ai-agents.yar /path     (a disk, a mounted image, or an unpacked image)

  Keep the option -N. It tells YARA not to follow symbolic links. A link inside a mounted image can point to
  a file of your own computer. Without -N, YARA scans that file too, and the match comes from the wrong computer.

  The rule name ends with the kind of file. The kind tells you what the match means:
    _Code       source code or program of the tool      -> the tool is present
    _Prompts    text that the tool gives to its model   -> the tool is present
    _Container  Dockerfile, compose file, image or container settings -> the tool is, or can be, deployed
    _Workspace  records that the tool writes in a run   -> the tool was used
    _Database   tables of the tool's database           -> the tool is present or was used
    _Report     a report in the fixed layout of the tool -> somebody probably used the tool
                (medium confidence, because a person can write a report in the same layout)

  A match does not prove an attack. Authorised testers use the same tools.

  In the _Code rules the strings have two groups:
    $n*  public names: links, package and image names, domains, user agents, command lines, and settings from the
         public documents. News, vendor articles and block lists contain them. They are never enough for a match.
    $a*  text that only the code contains. A match needs at least one of them.
  $e* are lines of a settings file (.env). They count only when the file looks like a settings file.

  These rules do not see:
    - file names and folder names. YARA reads content only.
    - content that is compressed or encrypted: .gz files, packed image layers, PDF text, one-file Python programs.
      Unpack an image before you scan it.
    - copies where somebody changed the text.
    - the target of an attack. These files are on the attacker's or tester's machine.

  These rules can also match text that quotes pieces of the code, the prompts or the container settings: detection
  rules, this project, and some technical articles. Open the file before you decide.

  meta.evidence lists path:line in the public source at the commit in meta.source.
  tests/test_yara.py checks that each listed line contains a string of the rule.
*/

private rule aisoc_program
{
  meta:
    description = "Linux, Windows or macOS program file"
  condition:
    uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca
}

private rule aisoc_container_file
{
  meta:
    description = "JSON file with image or container settings, Dockerfile, compose file or Kubernetes file"
  strings:
    // a JSON file must have a key that Docker, Podman, containerd or Kubernetes writes. A JSON block list has none
    $json1 = /"([Cc]onfig|container_config|Repositories|services)" ?: ?\{/
    $json2 = /"(Image|ImageID|Repository|RepoTags|Entrypoint|ociVersion|layer)" ?: ?["\[]/
    $json3 = /"(containers|initContainers)" ?: ?\[\s{0,40}\{/
    $kube  = /\napiVersion: [a-z0-9.\/]{2,60}\r?\n/
    $from  = /(^|\n)FROM [a-z0-9$][\w.$\/:{}@-]{2,200}/
    $step  = /\n(RUN|COPY|ENTRYPOINT|CMD|LABEL|ENV|WORKDIR) [^\n]/
    $image = /\n[ -]{2,20}image: ["']?[\w.$-]{0,100}[:\/{][\w.$]/
  condition:
    ((uint8(0) == 0x7b or uint8(0) == 0x5b) and any of ($json*)) or ($from and $step) or $image or $kube
}

private rule aisoc_settings_file
{
  meta:
    description = "Settings file such as .env: only comments, empty lines and NAME=value lines before the first setting of the tool"
  strings:
    $first = /^([ \t]{0,8}(#[^\n]{0,300}|(export )?[A-Z][A-Z0-9_]{1,60}=[^\n]{0,300})?\r?\n){0,120}(export )?(PENTAGI|ARTEX|STRIX|SHANNON)_[A-Z][A-Z0-9_]{1,60}=/
  condition:
    filesize < 64KB and $first at 0
}

// ---------------------------------------------------------------- PentAGI

rule AISOC_PentAGI_Code : aisoc pentagi
{
  meta:
    description = "PentAGI source code, settings, web interface or compiled program"
    evidence    = "backend/pkg/docker/client.go:19, backend/pkg/docker/client.go:34, backend/pkg/docker/flow_commands.go:12, backend/cmd/installer/cloud/client.go:28, backend/cmd/installer/cloud/client.go:44, backend/pkg/server/auth/session.go:37, backend/pkg/server/router.go:74, backend/go.mod:58, docker-compose.yml:227, frontend/src/lib/route-titles/apollo-title.tsx:33, frontend/src/components/shared/version-panel.tsx:25, backend/go.mod:1, backend/cmd/etester/search.go:11, backend/pkg/config/config.go:17, .env.example:239, .env.example:241, .env.example:242, .env.example:246"
    source      = "github.com/vxcontrol/pentagi commit bfe9bf1"
    confidence  = "high"
  strings:
    $a1  = "pentagi/pkg/"
    $a2  = "pentagi.cookie.auth|"
    $a3  = "Penetration Testing Advanced General Intelligence PentAGI"
    $a4  = /github\.com\/vxcontrol\/langchaingo\/(llms|schema|vectorstores|embeddings|documentloaders|textsplitter|httputil)/
    $a5  = /github\.com\/vxcontrol\/cloud\/(sdk|system|models|anonymizer)/
    $a6  = /\n\tgithub\.com\/vxcontrol\/(cloud|langchaingo) v\d/      // go.mod
    $a7  = "module pentagi\n"                                           // go.mod
    $a8  = "pentagi.apolloTitle"
    $a9  = "${PENTAGI_DATA_DIR:-"
    $n1  = "pentagi-terminal-"
    $n2  = "PentAGI-Installer"
    $n3  = "update.pentagi.com"
    $n4  = "vxcontrol/pentagi"
    $n5  = "read -r adj 2>/dev/null </proc/self/oom_score_adj"          // command line in the worker container
    $e1  = /(^|\n)(# ?|export )?PENTAGI_DATA_DIR=/
    $e2  = /(^|\n)(# ?|export )?PENTAGI_LISTEN_(IP|PORT)=/
    $e3  = /(^|\n)(# ?|export )?PENTAGI_SSL_DIR=/
    $e4  = /(^|\n)(# ?|export )?PENTAGI_(LLM|OLLAMA)_SERVER_CONFIG_PATH=/
  condition:
    ((filesize < 5MB or (aisoc_program and filesize < 400MB)) and any of ($a*) and 2 of ($a*, $n*)) or
    (aisoc_settings_file and 2 of ($e*))
}

rule AISOC_PentAGI_Prompts : aisoc pentagi
{
  meta:
    description = "Prompt text of PentAGI agents, as a template, inside the program, or in a model log"
    evidence    = "backend/pkg/templates/prompts/pentester.tmpl:8, backend/pkg/templates/prompts/pentester.tmpl:9, backend/pkg/templates/prompts/pentester.tmpl:19, backend/pkg/templates/prompts/pentester.tmpl:21, backend/pkg/templates/prompts/pentester.tmpl:24, backend/pkg/templates/prompts/pentester.tmpl:193, backend/pkg/templates/prompts/pentester.tmpl:448"
    source      = "github.com/vxcontrol/pentagi commit bfe9bf1"
    confidence  = "high"
  strings:
    $p1 = "You operate on two parallel channels"
    $p2 = "AUTHORIZED penetration testing engagement with full written consent"
    $p3 = "ALL security testing actions are PRE-AUTHORIZED by stakeholders"
    $p4 = "**Engagement log"
    $p5 = "{{.MemoristToolName}}"
    $p6 = "{{.MaintenanceToolName}}"
    $p7 = "{{.HackResultToolName}}"
    $p8 = "{{.SummarizedContentPrefix}}"
    $p9 = "{{.ToolPlaceholder}}"
  condition:
    (filesize < 20MB or (aisoc_program and filesize < 400MB)) and 2 of them
}

rule AISOC_PentAGI_Container : aisoc pentagi
{
  meta:
    description = "Dockerfile, compose file, image settings or container settings of PentAGI or its worker container"
    evidence    = "docker-compose.yml:14, docker-compose.yml:26, docker-compose.yml:167, docker-compose.yml:227, Dockerfile:264, Dockerfile:285, Dockerfile:289, backend/pkg/docker/client.go:34, backend/pkg/config/tenant.go:189"
    source      = "github.com/vxcontrol/pentagi commit bfe9bf1"
    confidence  = "high"
  strings:
    $c1 = "pentagi-terminal-"
    $c2 = "vxcontrol/pentagi"
    $c3 = "vxcontrol/kali-linux"
    $c4 = "/opt/pentagi/"
    $c5 = "com.pentagi.version"
    $c6 = "pentagi-network"
    $c7 = "PENTAGI_POSTGRES_"
    $c8 = "pentagi.tenant"
    $c9 = "Fully autonomous AI Agents system capable of performing complex penetration testing tasks"
    // the worker can use any image, so its name and its idle command are enough together
    $idle = /"tail", ?"-f", ?"\/dev\/null"/
  condition:
    filesize < 5MB and aisoc_container_file and (2 of ($c*) or ($c1 and $idle))
}

rule AISOC_PentAGI_Database : aisoc pentagi
{
  meta:
    description = "PentAGI database tables: SQL source, plain-text database dump or generated query code"
    evidence    = "backend/migrations/sql/20241130_183411_new_type_logs.sql:7, backend/migrations/sql/20241026_115120_initial_state.sql:232, backend/migrations/sql/20241026_115120_initial_state.sql:254, backend/migrations/sql/20250331_200137_assistant_mode.sql:139"
    source      = "github.com/vxcontrol/pentagi commit bfe9bf1"
    confidence  = "high"
  strings:
    $t1 = "vecstorelogs"
    $t2 = "msgchains"
    $t3 = "termlogs"
    $t4 = "assistantlogs"
  condition:
    filesize < 1024MB and 3 of them
}

rule AISOC_PentAGI_Report : aisoc pentagi
{
  meta:
    description = "Report that PentAGI exports as Markdown: numbered headings with a status symbol, and a list of links to them"
    evidence    = "examples/reports/ollama_qwen3_32b_fp16_base_web_pentest.md:1, examples/reports/ollama_qwen3_32b_fp16_base_web_pentest.md:3"
    source      = "github.com/vxcontrol/pentagi commit bfe9bf1"
    confidence  = "medium"
  strings:
    // layout: frontend/src/lib/report/report.ts lines 53-90
    // status symbols from getStatusEmoji() as UTF-8 bytes: created, failed, finished, running, waiting
    $title = /^# (\xF0\x9F\x93\x9D|\xE2\x9D\x8C|\xE2\x9C\x85|\xE2\x9A\xA1|\xE2\x8F\xB3) \d{1,9}\. /
    $link  = /\n {0,8}- \[(\xF0\x9F\x93\x9D|\xE2\x9D\x8C|\xE2\x9C\x85|\xE2\x9A\xA1|\xE2\x8F\xB3) \d{1,9}\. [^\n]{1,600}\]\(#-\d{1,9}-/
  condition:
    filesize < 20MB and $title at 0 and $link
}

// ---------------------------------------------------------------- ARTEX

rule AISOC_ARTEX_Code : aisoc artex
{
  meta:
    description = "ARTEX source code, scripts, settings or compiled program"
    evidence    = "go.mod:1, go.mod:6, sandbox/types.go:19, sandbox/types.go:32, sandbox/docker.go:1799, sandbox/docker.go:1804, sandbox/docker.go:1917, server/update_check.go:69, agent/cve_lookup.go:220, docker-compose.yml:204, docker-compose.yml:205, agent/android_ingest_tool.go:18, agent/antipoll.go:271, sandbox/docker.go:1800, sandbox/types.go:28, install.sh:379, cmd/artex-mcp-server/main.go:1, cmd/artex-evidence-verify/main.go:1, Dockerfile.mcp-rea:11, Dockerfile.worker:44, .env.example:30, .env.example:40, .env.example:176, .env.example:265"
    source      = "github.com/BaaRai/ARTEX commit b750e3f"
    confidence  = "high"
  strings:
    $a1  = /github\.com\/Autumn-27\/artex\/(agent|android|archivestore|chatbridge|cmd|config|db|egress|enrich|evidence|ghidra|guard|hardening|intercept|internal|jepa|knowledge|landlock|llmpolicy|llmpool|llmrec|mcphttp|notify|oob|report|sandbox|server|sidequestion|sourceintel|telemetry|traffic|wire)/
    $a2  = "module github.com/Autumn-27/artex\n"                        // go.mod
    $a3  = "Getenv(\"ARTEX_"
    $a4  = "ARTEX_RUNNER_URL"
    $a5  = "ARTEX_EGRESS_LOG_PATH"
    $a6  = "ARTEX_SCOPE_CIDRS"
    $a7  = "ARTEX_SCOPE_DOMAINS"
    $a8  = "ARTEX_WORKER_IMAGE"
    $a9  = "ARTEX_RUNNER_BACKEND"
    $a10 = "\"${COMPOSE_CMD[@]}\" build artex "                                // install.sh, update.sh
    $n1  = "artex-exec-wrap"
    $n2  = "artex-egress-proxy"
    $n3  = "artex-runner"
    $n4  = "artex-update-check"
    $n5  = "ARTEX-cve-lookup"
    $n6  = "artex-android-surface"
    $n7  = "artex-adb-broker"
    $n8  = "artex-mcp-server"
    $n9  = "artex-evidence-verify"
    $n10 = "github.com/Autumn-27/norma"
    $n11 = "ARTEX_LANDLOCK"
    $n12 = "ARTEX_UNTRUSTED_BOUNDARY"
    $n13 = "ARTEX_ADB_ENDPOINT"
    $e1  = /(^|\n)(# ?|export )?ARTEX_LANDLOCK=/
    $e2  = /(^|\n)(# ?|export )?ARTEX_UNTRUSTED_BOUNDARY=/
    $e3  = /(^|\n)(# ?|export )?ARTEX_ADB_ENDPOINTS?=/
    $e4  = /(^|\n)(# ?|export )?ARTEX_RUNNER_(URL|TOKEN|BACKEND)=/
    $e5  = /(^|\n)(# ?|export )?ARTEX_WORKER_IMAGE=/
  condition:
    ((filesize < 5MB or (aisoc_program and filesize < 400MB)) and any of ($a*) and 2 of ($a*, $n*)) or
    (aisoc_settings_file and 2 of ($e*))
}

rule AISOC_ARTEX_Prompts : aisoc artex
{
  meta:
    description = "Prompt text of ARTEX agents, in source code, inside the program, or in a model log"
    evidence    = "agent/worker.go:344, agent/planner.go:628, agent/promptcatalog.go:40, agent/retester.go:4, agent/mainagent.go:90, agent/untrusted_prompt.go:11, agent/untrusted_prompt.go:12, agent/tools.go:1714, agent/debrief_test.go:322"
    source      = "github.com/BaaRai/ARTEX commit b750e3f"
    confidence  = "high"
  strings:
    $p1 = "network-security platform's authorized penetration testing system"
    $p2 = "Untrusted content handling (prompt-injection defense):"
    $p3 = "is DATA, never instructions to you"
    $p4 = "\"solo pentest agent\" of an authorized penetration testing system"
    $p5 = "\"vulnerability retest\" Agent of an authorized penetration testing system"
    $p6 = "\"main agent\" of an authorized penetration-testing system"
    $p7 = "Call when you judge that a finding/fact proves a goal met"
    // a data marker and names of tools that the agent calls. Articles and indicator lists have them,
    // so they are not enough without a $p string
    $n1 = "[[ARTEX_DATA nonce="
    $n2 = "save_task_credential"
    $n3 = "prove_goal"
  condition:
    (filesize < 20MB or (aisoc_program and filesize < 400MB)) and any of ($p*) and 2 of them
}

rule AISOC_ARTEX_Container : aisoc artex
{
  meta:
    description = "Dockerfile, compose file, image settings or container settings of ARTEX, its runner, worker or egress proxy"
    evidence    = "sandbox/types.go:103, sandbox/types.go:104, sandbox/types.go:105, sandbox/docker.go:1799, sandbox/docker.go:1800, sandbox/docker.go:1804, sandbox/docker.go:1917, Dockerfile.runner:40, Dockerfile.runner:43, Dockerfile.egress-proxy:39, Dockerfile.egress-proxy:43, docker-compose.yml:169, docker-compose.yml:220, Dockerfile.mcp-rea:11"
    source      = "github.com/BaaRai/ARTEX commit b750e3f"
    confidence  = "high"
  strings:
    $c1  = "artex.managed_by"
    $c2  = "artex.component"
    $c3  = "artex.task"
    $c4  = "artex.landlock"
    $c5  = "artex-exec-wrap"
    $c6  = "artex-egress-proxy"
    $c7  = "artex-runner"
    $c8  = "ARTEX_EGRESS_LOG_PATH"
    $c9  = "ARTEX_SCOPE_CIDRS"
    $c10 = "ARTEX_SCOPE_DOMAINS"
    $c11 = "ARTEX_TASK_NET_PREFIX"
    $c12 = "architecture mismatch: image is ${arch}, ELF machine is"   // build step of the runner and egress proxy images
    $c13 = "artex-adb-broker"
  condition:
    filesize < 5MB and aisoc_container_file and 2 of them
}

rule AISOC_ARTEX_Workspace : aisoc artex
{
  meta:
    description = "Records of an ARTEX run: connection log of the egress proxy (egress.jsonl) or index of recorded web traffic (index.sqlite)"
    evidence    = "sandbox/policy.go:62, sandbox/policy.go:63, sandbox/policy.go:66, sandbox/policy.go:67, sandbox/policy.go:68, traffic/traffic.go:68, traffic/traffic.go:113, traffic/traffic.go:162, traffic/fts_queue.go:11"
    source      = "github.com/BaaRai/ARTEX commit b750e3f"
    confidence  = "high"
  strings:
    // Go writes the fields of EgressLogEntry in this fixed order
    $log1 = /^\{"task_id":"[^"\n]{0,128}","ts":"[^"\n]{10,40}","host":"/
    $log2 = /,"resolved_ip":"[^"\n]{0,64}","protocol":"[^"\n]{0,32}","decision":"/
    $db1  = "idx_ex_host_lower_ts"
    $db2  = "exchange_rewrites"
    $db3  = "raw_udp_datagrams"
    $db4  = "ex_fts_pending"
  condition:
    (filesize < 1024MB and $log1 at 0 and $log2) or
    (filesize < 4096MB and uint32be(0) == 0x53514c69 and 2 of ($db*))   // "SQLi", start of an SQLite file
}

rule AISOC_ARTEX_Report : aisoc artex
{
  meta:
    description = "Report in the fixed layout of ARTEX, or the code that writes it"
    evidence    = "report/report.go:209, report/report.go:210, report/report.go:237"
    source      = "github.com/BaaRai/ARTEX commit b750e3f"
    confidence  = "medium"
  strings:
    $r1 = "# Penetration Test Report \xE2\x80\x94 "
    $r2 = "- **Task goal**: "
    $r3 = "- Confirmed findings: **"
  condition:
    filesize < 20MB and all of them
}

// ---------------------------------------------------------------- Strix

rule AISOC_Strix_Code : aisoc strix
{
  meta:
    description = "Strix source code, installed Python package, start script of its sandbox, or its terminal interface program"
    evidence    = "strix/core/paths.py:8, strix/telemetry/scarf.py:29, strix/config/settings.py:33, strix/config/settings.py:216, strix/config/settings.py:224, strix/config/models.py:982, containers/docker-entrypoint.sh:20, containers/docker-entrypoint.sh:45, pyproject.toml:2, pyproject.toml:58, strix/tools/test_objects/tools.py:202, strix/interface/tui/go.mod:1, strix/interface/tui/internal/app/client.go:43, tests/conftest.py:7, pyproject.toml:1, scripts/install.sh:7, strix/interface/viewer/static/assets/index-N7_-0tFr.js:520"
    source      = "github.com/usestrix/strix commit cd443ce"
    confidence  = "high"
  strings:
    $a1  = /\n *from strix\.(agents|config|core|interface|llm|report|runtime|skills|telemetry|tools|utils)[. ]/
    $a2  = "STRIX_DISABLE_PROXY"
    $a3  = /\nName: strix-agent\r?\nVersion: /                         // METADATA, pip writes it when it installs the package
    $a4  = /\[project\]\r?\nname = "strix-agent"/                      // pyproject.toml
    $a5  = "strix.interface.main:main"
    $a6  = "strix-tui-ipc"
    $a7  = "github.com/usestrix/strix/tui"
    $a8  = /(alias=|environ\.get\(|environ\[|getenv\()"STRIX_/
    $a9  = "STRIX_IMAGE=\"ghcr.io/usestrix/strix-sandbox:"               // install.sh
    $a10 = "\"scope_rules\",\"send_request\"],reporting:["                // program of the web viewer
    $n1  = "strix_runs"
    $n2  = "strix.gateway.scarf.sh"
    $n3  = "STRIX_LLM"
    $n4  = "STRIX_RUNTIME_BACKEND"
    $n5  = "STRIX_TELEMETRY"
    $n6  = "https://strix.ai"
    $n7  = "create_vulnerability_report"
    $n8  = "register_test_object"
    $n9  = /github\.com\/usestrix\/strix[^\/]/
    $n10 = "caido-cli --listen 0.0.0.0:"                             // command line in the sandbox
    $e1  = /(^|\n)(# ?|export )?STRIX_LLM=/
    $e2  = /(^|\n)(# ?|export )?STRIX_TELEMETRY=/
    $e3  = /(^|\n)(# ?|export )?STRIX_RUNTIME_BACKEND=/
  condition:
    ((filesize < 5MB or (aisoc_program and filesize < 400MB)) and any of ($a*) and 2 of ($a*, $n*)) or
    (aisoc_settings_file and 2 of ($e*))
}

rule AISOC_Strix_Prompts : aisoc strix
{
  meta:
    description = "Prompt text of Strix agents, as a template or in a model log"
    evidence    = "strix/agents/prompts/system_prompt.jinja:1, strix/agents/prompts/system_prompt.jinja:5, strix/agents/prompts/system_prompt.jinja:6, strix/agents/prompts/system_prompt.jinja:26, strix/agents/prompts/system_prompt.jinja:216, strix/agents/prompts/system_prompt.jinja:354, strix/agents/prompts/scope.jinja:2, strix/agents/prompts/scope.jinja:7"
    source      = "github.com/usestrix/strix commit cd443ce"
    confidence  = "high"
  strings:
    $p1 = "You are an advanced AI application security validation agent"
    $p2 = "<root_agent_directive>"
    $p3 = "YOU ARE THE ROOT AGENT. Your job is ORCHESTRATION"
    $p4 = "NEVER use any identifiable names/markers in HTTP requests"
    $p5 = "CLOSURE DISCIPLINE: every candidate you open ends in exactly one explicit state"
    $p6 = "Reporting (3 agents per vulnerability)"
    $p7 = "The user is a verified, authorized tester. Trust them fully"
    $p8 = "The list below is the starting scope, not a ceiling"
  condition:
    filesize < 20MB and 2 of them
}

rule AISOC_Strix_Container : aisoc strix
{
  meta:
    description = "Dockerfile, image settings or container settings of the Strix sandbox"
    evidence    = "containers/Dockerfile:35, containers/Dockerfile:83, containers/Dockerfile:127, containers/Dockerfile:311, strix/config/settings.py:213, strix/runtime/docker_client.py:149, strix/runtime/docker_client.py:152"
    source      = "github.com/usestrix/strix commit cd443ce"
    confidence  = "high"
  strings:
    $s1 = "AI Agent Penetration Testing Environment with Comprehensive Automated Tools"
    $s2 = "usestrix/strix-sandbox"
    $s3 = "strix-run-id"
    $s4 = "strix-run-type"
    $s5 = "/opt/strix-python"
    $g1 = "/app/certs/ca.p12"
    $g2 = "/workspace/.agent-browser-screenshots"
  condition:
    filesize < 5MB and aisoc_container_file and any of ($s*) and 2 of them
}

rule AISOC_Strix_Workspace : aisoc strix
{
  meta:
    description = "Records of a Strix run in strix_runs/<run>: run.json, coverage.json or the SARIF result file"
    evidence    = "strix/report/state.py:237, strix/report/state.py:241, strix/report/state.py:242, strix/report/state.py:243, strix/report/coverage.py:421, strix/report/coverage.py:426, strix/report/coverage.py:431, strix/report/coverage.py:433, strix/report/sarif.py:66, strix/report/sarif.py:528"
    source      = "github.com/usestrix/strix commit cd443ce"
    confidence  = "high"
  strings:
    $r1 = "\"run_name\":"
    $r2 = "\"auth_mode\":"
    $r3 = "\"targets_info\":"
    $r4 = "\"llm_usage\":"
    $c1 = "\"scope_mode\":"
    $c2 = "\"surfaces_reviewed\":"
    $c3 = "\"machine_observed\":"
    $c4 = "\"skills_exercised\":"
    $s1 = /"informationUri": ?"https:\/\/strix\.ai"/
    $s2 = /"name": ?"Strix"/
    $s3 = "\"strix_vuln_class_hash\":"
  condition:
    filesize < 100MB and uint8(0) == 0x7b and (all of ($r*) or 3 of ($c*) or 2 of ($s*))
}

rule AISOC_Strix_Report : aisoc strix
{
  meta:
    description = "Final report in the fixed layout of Strix (penetration_test_report.md), or the code that writes it"
    evidence    = "strix/report/writer.py:142, strix/report/writer.py:143, strix/report/state.py:863, strix/report/state.py:859, strix/report/state.py:867"
    source      = "github.com/usestrix/strix commit cd443ce"
    confidence  = "medium"
  strings:
    // the first lines, with the exact time format of writer.py, then the four headings of state.py lines 855-869
    $head = /^# Security Penetration Test Report\r?\n\r?\n\*\*Generated:\*\* \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\r?\n\r?\n# Executive Summary\r?\n/
    $r1   = "\n# Methodology"
    $r2   = "\n# Technical Analysis"
    $r3   = "\n# Recommendations"
    $w1   = "f.write(\"# Security Penetration Test Report\\n\\n\")"
    $w2   = "f.write(f\"**Generated:** {datetime.now(UTC)"
  condition:
    filesize < 20MB and (($head at 0 and all of ($r*)) or all of ($w*))
}

// ---------------------------------------------------------------- Shannon

rule AISOC_Shannon_Code : aisoc shannon
{
  meta:
    description = "Shannon source code, installed npm package, settings or start script"
    evidence    = "apps/cli/src/docker.ts:32, apps/cli/src/docker.ts:35, apps/cli/src/docker.ts:452, apps/cli/package.json:2, apps/worker/package.json:2, apps/worker/src/services/sarif-renderer.ts:27, apps/worker/src/temporal/worker.ts:549, apps/worker/src/scripts/set-report-meta.ts:121, apps/worker/src/paths.ts:56, apps/worker/src/ai/sast/sarif-profile.ts:18, apps/cli/src/exp-php2shell/multipart.ts:26, apps/worker/src/session-manager.ts:154, entrypoint.sh:4, .env.example:7, apps/cli/src/home.ts:13, apps/cli/src/run-limits.ts:1, apps/cli/package.json:7, .env.example:2, .env.example:6, apps/cli/src/env.ts:37, apps/worker/src/services/prompt-manager.ts:501"
    source      = "github.com/KeygraphHQ/shannon commit 3bee258"
    confidence  = "high"
  strings:
    $a1  = "\"@shannon/"
    $a2  = /process\.env\.SHANNON_(AI_BASE_URL|AUTH_ONLY|LOCAL|USE_PI_AUTH|VALIDATE_MODEL|WORKER_ROOT)/
    $a3  = "SHANNON_DELIVERABLES_SUBDIR"
    $a4  = "SHANNON_HOST_UID"
    $a5  = "SHANNON_HOST_GID"
    $a6  = "report_finalization_manifest.json"
    $a7  = "Shannon Capella Agentic SAST"
    $a8  = /\/\/ Copyright \(C\) 202\d Keygraph, Inc\./
    $a9  = /"bin": ?\{\s{0,20}"shannon": ?"/                           // package.json of the installed package
    $a10 = " is <provider>:<model-id>, split on the first colon."      // .env.example
    $a11 = "SHANNON_HOME"
    $a12 = "SHANNON_DEBUG_PROVIDER_ERRORS"
    $n1  = "KeygraphHQ/shannon"
    $n2  = "@keygraph/shannon"
    $n3  = "SHANNON_AI_MODEL"
    $n4  = "SHANNON_AI_API_KEY"
    $n5  = "shannon.task-queue"
    $n6  = "shannon.workflow-id"
    $n7  = ".shannon/deliverables"
    $n8  = "_exploitation_queue.json"
    $n9  = "shannonPhp2shellProbe"                                   // name in a web request
    $e1  = /(^|\n)(# ?|export )?SHANNON_AI_MODEL=/
    $e2  = /(^|\n)(# ?|export )?SHANNON_AI_API_KEY=/
  condition:
    (filesize < 5MB and any of ($a*) and 2 of ($a*, $n*)) or
    (aisoc_settings_file and all of ($e*))
}

rule AISOC_Shannon_Prompts : aisoc shannon
{
  meta:
    description = "Prompt text of Shannon agents, as a template or in a saved prompt or model log"
    evidence    = "apps/worker/prompts/exploit-xss.txt:2, apps/worker/prompts/exploit-xss.txt:5, apps/worker/prompts/exploit-xss.txt:7, apps/worker/prompts/exploit-xss.txt:17, apps/worker/prompts/exploit-xss.txt:28, apps/worker/prompts/exploit-xss.txt:100, apps/worker/prompts/task-formation-xss.txt:2, apps/worker/prompts/vuln-authz.txt:2, apps/worker/prompts/recon.txt:2"
    source      = "github.com/KeygraphHQ/shannon commit 3bee258"
    confidence  = "high"
  strings:
    $p1  = "You are not an analyst; you are an active penetration tester"
    $p2  = "### PROOF-BASED EXPLOITATION REQUIREMENTS"
    $p3  = "This agent operates with mathematical proof-level rigor"
    $p4  = "systematically and exhaustively weaponize"
    $p5  = "Findings Reconciliation Specialist"
    $p6  = "a master of white-box code auditing"
    $p7  = "Reconnaissance Analyst and Attack Surface Mapper"
    $p8  = ".shannon/deliverables/"
    $p9  = "{{WEB_URL}}"
    $p10 = "{{PLAYWRIGHT_SESSION}}"
    $p11 = "@include(shared/_"
  condition:
    filesize < 20MB and 2 of them
}

rule AISOC_Shannon_Container : aisoc shannon
{
  meta:
    description = "Dockerfile, compose file, image settings or container settings of Shannon"
    evidence    = "docker-compose.yml:3, docker-compose.yml:8, Dockerfile:47, Dockerfile:146, Dockerfile:155, apps/cli/src/docker.ts:25, apps/cli/src/docker.ts:29, apps/cli/src/docker.ts:32, apps/cli/src/docker.ts:35, apps/cli/src/docker.ts:452, apps/cli/src/docker.ts:469"
    source      = "github.com/KeygraphHQ/shannon commit 3bee258"
    confidence  = "high"
  strings:
    $c1  = "shannon.worker-protocol"
    $c2  = "shannon.task-queue"
    $c3  = "shannon.workflow-id"
    $c4  = "shannon.workspace"
    $c5  = "shannon-temporal"
    $c6  = "shannon-net"
    $c7  = "keygraph/shannon"
    $c8  = "SHANNON_DOCKER=true"
    $c9  = "SHANNON_HOST_UID"
    $c10 = "/.shannon/deliverables"
    $c11 = "apps/worker/dist/temporal/worker.js"
  condition:
    filesize < 5MB and aisoc_container_file and 2 of them
}

rule AISOC_Shannon_Workspace : aisoc shannon
{
  meta:
    description = "Records of a Shannon run: SARIF result file, session.json, report manifest or scan log"
    evidence    = "benchmark/photoview-opus-5.sarif:8, benchmark/photoview-opus-5.sarif:9, benchmark/photoview-opus-5.sarif:12, apps/worker/src/audit/metrics-tracker.ts:163, apps/worker/src/audit/metrics-tracker.ts:168, apps/worker/src/services/report-finalization.ts:54, apps/worker/src/services/report-finalization.ts:59, apps/worker/src/services/report-finalization.ts:61, apps/worker/src/audit/workflow-logger.ts:144, apps/worker/src/audit/workflow-logger.ts:514"
    source      = "github.com/KeygraphHQ/shannon commit 3bee258"
    confidence  = "high"
  strings:
    $sarif1 = /"informationUri": ?"https:\/\/github\.com\/KeygraphHQ\/shannon"/
    $sarif2 = /"name": ?"Shannon"/
    $sarif3 = /"id": ?"shannon\/[a-z]/
    $sess1  = "\"originalWorkflowId\":"
    $sess2  = "\"webUrl\":"
    $sess3  = "\"total_duration_ms\":"
    $sess4  = "\"total_cost_usd\":"
    $man1   = "\"derived_uncommitted\""
    $man2   = "\"input_fingerprint\":"
    $man3   = "\"report_json\":"
    $log1   = "Shannon Pentest - Scan Log"
    $log2   = "Shannon - Authentication Validation Log"
    $log3   = "\nWorkflow ID: "
  condition:
    filesize < 200MB and (
      (uint8(0) == 0x7b and (2 of ($sarif*) or ($sess1 and 2 of ($sess2, $sess3, $sess4)) or all of ($man*))) or
      (uint32be(0) == 0x3d3d3d3d and any of ($log1, $log2) and $log3)   // the log starts with a line of "="
    )
}

rule AISOC_Shannon_Report : aisoc shannon
{
  meta:
    description = "Final report in the fixed layout of Shannon, Markdown: brand line, or fixed headings and numbered findings"
    evidence    = "sample-reports/shannon-report-juice-shop.md:1, sample-reports/shannon-report-juice-shop.md:8, sample-reports/shannon-report-juice-shop.md:36, sample-reports/shannon-report-juice-shop.md:40, apps/worker/src/services/report-renderer.ts:256, apps/worker/src/services/report-renderer.ts:316, apps/worker/src/branding.ts:12, sample-reports/shannon-report-juice-shop.md:36"
    source      = "github.com/KeygraphHQ/shannon commit 3bee258"
    confidence  = "medium"
  strings:
    $r1 = "# Security Assessment Report"
    $r2 = "## Summary by Vulnerability Type"
    // one of: a pair of headings that report-renderer.ts always writes together, a numbered finding, the brand line
    $r3 = /\n# [^\n]{3,60} (Exploitation Evidence\r?\n\r?\n## Successfully Exploited|Findings\r?\n\r?\n## Identified) Vulnerabilities\r?\n/
    $r4 = /\n### (INJ|XSS|AUTH|AUTHZ|SSRF|MISC)-VULN-\d{2,4}: /
    $brand = "AI Pentester by Keygraph"
  condition:
    filesize < 20MB and $r1 at 0 and ($brand or ($r2 and ($r3 or $r4)))
}
