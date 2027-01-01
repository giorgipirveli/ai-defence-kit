# Research behind version 15.2

The public investigations describe attacks that move across application, identity, host, and cloud boundaries. Those boundaries provide useful signals across different frameworks. Tool names and command style are supporting context for triage.

| Evidence | Defensive change or coverage |
|---|---|
| The FBI and Google Threat Intelligence reported fast progression between initial access and follow-on activity across multiple systems. | Review controls that apply on the first request. Protect origin ports and administrative routes. Measure time to analyst notification and to containment separately. |
| Microsoft observed compromised application identities and new credentials or permissions that preserved access. | Follow AWS role transitions using recorded session identity. For Entra deployments, collect service-principal sign-ins, application credential and permission changes, and sensitive Azure resource activity into the same investigation. See `docs/cloud-sessions.md` and `docs/cloud.md`. |
| Microsoft reported that agent conversations can provide additional investigative context. | Treat them as sensitive supporting evidence. Use service logs, application authorization records, and cloud audit records to substantiate impact. |
| OWASP logging guidance calls for correlation identifiers, outcome details and exclusion of sensitive data. | The WAF records a request ID and a structured administrator-policy decision. Offline triage reports source and line references with qualified wording. |
| ThreatDefence covers a broader set of indicators and integrations. The two codebases have distinct sensors and release cadences. | Compare overlapping controls with identical inputs and disclose sensor differences. This kit adds origin controls, safe rollout checks, offline triage and a response playbook. |

Sources

- [FBI December 2026 advisory](https://www.ic3.gov/PSA/2026/PSA261205)
- [Google Threat Intelligence on agentic offensive frameworks](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [Microsoft investigation of the ConnectWise campaign](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)
- [Microsoft investigation of agent conversations](https://www.microsoft.com/en-us/security/blog/2026/12/23/behind-the-prompts-what-agentic-attackers-own-conversations-reveal/)
- [Microsoft Entra security operations for applications](https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [ThreatDefence detection project](https://github.com/ThreatDefence/agentic-attack-detections)
- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)

## Measure coverage by outcome

For each release candidate, record the commit, detection engine and version, sensors, collection fields, protection mode and excluded scenarios. Freeze the cases before tuning, and ship safe fixtures or hashes and provenance for licensed replay data. Measure how many incidents reached the analyst, the time of the first usable alert, whether the policy applied before the first confirmed impact, false alerts per site-day, and refused legitimate client journeys. Track authentication, administrative access, upload and rollback results separately. Keep synthetic acceptance tests and previously seen recordings distinct from independently collected evaluation scenarios.

The version 15.2 regression checks use simulated log records and benign requests against an isolated WAF. The older experience with real products is in `docs/results.md`. WAF rollout acceptance is described in `docs/rollout.md`.
