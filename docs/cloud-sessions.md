# Follow an AWS incident through assumed roles

Export the CloudTrail logs that cover the affected accounts and time window. Take an event ID from the incident alert, GuardDuty investigation, or CloudTrail. Then run the offline investigation:

```sh
python3 tools/check_cloud_sessions.py --event-id 00000000-0000-4000-8000-000000000001 --hours 24 cloudtrail/
```

The report follows observed STS role assumptions using the issued access-key identifier, the target AWS account, and the role principal. It can follow a chain across accounts if the exports contain each successful role assumption and the destination activity. It lists sensitive calls and their outcome with the AWS event IDs needed to verify them. The output omits credential identifiers, tokens and request parameters. Use `--json` to attach the timeline to a restricted case record.

Use a CloudTrail event ID to start from any known event for the suspected credential. The report covers forward activity from that event. It requires CloudTrail exports that include the relevant STS responses and destination calls. Missing regions, accounts, management or data-event types limit the result. Unsupported or incomplete identity data stops a link. The report bounds an observed child session to 12 hours, and AWS sessions can expire sooner. An API call without an error code needs incident context to establish its effect or authorization.

Exit 0 means the report finished. Exit 1 means some input was unreadable or the export had ambiguous session identifiers. Exit 2 means the investigation could not start. Archive the original logs in the incident evidence store.

[AWS CloudTrail identity reference](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) · [AWS guidance for compromised credentials](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)
