# Cloud: AWS, Azure and Kubernetes

Attackers with AI agents often need no hole in your website. They use a **stolen key**. In the cloud a key is enough to read data, to run commands on servers and to make new accounts. The FBI and Microsoft describe such attacks with ARTEX.

These rules look at **what a key does**, not at the name of a tool. They work the same for a person, a script and every AI model.

## First close these doors

No rule replaces them. Most useful first:

1. **No long-lived keys.** People sign in with your company login and a second factor. Programs get a role. Then a stolen key does not exist, or it ends after some hours.
2. **Servers on AWS: only IMDSv2.** Then a simple hole in a website does not give away the key of the server.
3. **Few rights for each application.** An application that needs one storage folder gets this folder, not all.
4. **Kubernetes: no token where none is needed.** Write `automountServiceAccountToken: false`. Most applications never talk to the cluster.
5. **No passwords in the start data of servers** (EC2 user data), in Terraform state files, or in code.
6. **Send the logs to an account that attackers cannot reach.** Else they switch them off first.

## The rules

| Alert | Level | Log |
|---|---|---|
| AWS key ran a command on a server | high | CloudTrail |
| AWS key made a new way in | high | CloudTrail |
| AWS key tried the administrator role of the whole organisation | high | CloudTrail |
| Logging or threat detection in AWS switched off | high | CloudTrail |
| Root account of AWS used | high | CloudTrail |
| AWS key asked for the rights of all accounts, opened data or network to the outside, copied a disk or a database | medium | CloudTrail |
| Cloud key tests access to AI models | medium | CloudTrail |
| Account of a Kubernetes application asked for its rights, gave out rights, made a token, started a command in a container | medium | Audit log of the cluster |
| Kubernetes container with power over the server started | medium | Audit log, with the text of the request |
| Azure key vault read by a script program | high | Key vault: AuditEvent |
| Azure application ran a command on a virtual machine, logging in Azure switched off | high | Activity log: Administrative |
| Azure application listed the keys of storage, websites or AI services | medium | Activity log: Administrative |

**Only in Splunk:** five more searches count over time. A key that is refused at many calls, a key that reads many secrets, a Kubernetes account that tries its limits, an application that empties a vault, and one address that tries many Entra accounts.

"Key" means: a long-lived key of a user, or the key of a server. Staff who sign in through a company login (IAM Identity Center) are not hit. Users of AWS itself (IAM) who sign in with a password **are** hit, because AWS gives them the same id as their keys. **Do people or programs still work in this way?** Then exclude them first, one by one. This is also your list for door 1.

What to do after an alert: `protect/playbook.md`, "Login and cloud alerts".

## Set it up

**1. Collect the logs.** The rules read the original JSON, one event in each line, with the fields in the order in which the service writes them.

| Log | Switch on |
|---|---|
| AWS | CloudTrail for all regions, management events |
| Kubernetes | An audit policy. At least level `Metadata` for `secrets`, `serviceaccounts/token`, `pods/exec`, `pods/attach`, `selfsubjectrulesreviews`, and `Request` for `pods`, `deployments`, `daemonsets`, `statefulsets`, `replicasets`, `jobs`, `cronjobs`, `rolebindings`, `clusterrolebindings` |
| Azure | Diagnostic setting of each key vault (`AuditEvent`), and of the subscription (`Administrative`) |

**2a. Wazuh 5.** The rules are part of the package and have their own detector. Three small decoders of this kit keep only the few lines that a rule needs. Do you use the cloud integrations of Wazuh too? They are switched off at first. If you switch them on, these few lines are stored twice.

**2b. Splunk.** Look at three macros: `ai_aws`, `ai_kube`, `ai_azure_log`. Write your index and source type into them.

**3. Prove it.** In AWS, with a test key without rights:

```
aws iam get-account-authorization-details --profile test-key
```

The answer is `AccessDenied`. CloudTrail needs up to 15 minutes. Then the alert "AWS key asked for the rights of all accounts" must come.

In Kubernetes, with the account of a test application:

```
kubectl auth can-i --list --as=system:serviceaccount:default:default
```

This one stays **silent**, because the log names you and not the account. Run it inside a container of the application, and the alert comes.

**4. Watch for one or two weeks.** Exclude your own automation by its key, role or account, never by its address alone.

## How we tested

ThreatDefence published the logs of two real break-ins and one attack in a lab, with a label on each line. We sent every line through our rules and through the real engine of Wazuh 5.0.0:

| Log | Lines of the attacker that raise an alert | Others |
|---|---|---|
| AWS, stolen keys, 4,950 lines | 1,052 | 3 lines of the people who answered the break-in. None of 891 lines of staff and 243 of AWS |
| Azure key vault, stolen application login, 166 lines | 149 of 149 | 17 lines of the people who answered the break-in, who used scripts. These lines hold no ordinary application |
| Kubernetes, stolen token, 1,597 lines | 13 | 18 lines of the deployment program, all "started a command in a container". Exclude it. None of 1,311 lines of the cluster and the applications |

In the AWS break-in the first alert would have come 71 minutes after the first use of a stolen key, and the first command on a server 82 minutes after that.

Repeat it: the top of `tests/test_cloud.py`.

## Limits

- **An attacker who takes a role with the stolen key (`AssumeRole`) gets another id.** From then on the rules with "key" in their name do not see him. The same is true for stolen logins of serverless programs and containers. Use `tools/check_cloud_sessions.py` with the CloudTrail event ID to follow observed role transitions offline. See `docs/cloud-sessions.md`. GuardDuty findings also provide incident leads.
- **Six of the 18 rules were checked only with lines that we wrote ourselves:** the root account, switched-off logs in AWS and Azure, the two other rules for the Azure activity log, and the test of AI models. The published logs have no such line.
- In this AWS account, staff signed in without keys. Where people work with keys, more alerts come.
- Google Cloud, Okta and Microsoft 365 are not covered. The free rules of [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) have more for the cloud.
