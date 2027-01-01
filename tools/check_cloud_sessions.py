#!/usr/bin/env python3
"""Follow a known CloudTrail event through observed AWS STS role sessions.

Reads exported logs offline. See docs/cloud-sessions.md.
"""
import argparse
import lzma
import zlib
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
import sys

from check_logs import TooBig, files, lines_of, parse

KEY = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16,124}")
ACCOUNT = re.compile(r"[0-9]{12}")
EVENT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
ASSUMES = frozenset({"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"})
ACTIONS = {
    "cloudtrail.amazonaws.com": {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"},
    "guardduty.amazonaws.com": {"DeleteDetector", "UpdateDetector"},
    "iam.amazonaws.com": {"CreateAccessKey", "CreateLoginProfile", "UpdateAssumeRolePolicy",
                          "AttachRolePolicy", "PutRolePolicy", "AddUserToGroup", "CreatePolicyVersion"},
    "secretsmanager.amazonaws.com": {"GetSecretValue", "BatchGetSecretValue"},
    "ssm.amazonaws.com": {"SendCommand", "StartSession", "GetParameter", "GetParametersByPath"},
    "kms.amazonaws.com": {"ScheduleKeyDeletion", "DisableKey", "PutKeyPolicy"},
}
LIMIT = 1_000_000
MAX_SESSION = 12 * 3600


def matched(pattern, value):
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


@dataclass(frozen=True)
class Event:
    id: str
    time: int
    source: str
    action: str
    key: str | None
    account: str | None
    principal: str | None
    refused: bool
    issued_key: str | None
    issued_account: str | None
    issued_principal: str | None

    @property
    def identity(self):
        return (self.account, self.key) if self.account and self.key else None

    @property
    def issued_identity(self):
        if self.refused or self.source != "sts.amazonaws.com" or self.action not in ASSUMES:
            return None
        if not self.issued_key or not self.issued_account or not self.issued_principal:
            return None
        return self.issued_account, self.issued_key

    def public(self):
        return {"event_id": self.id, "time": datetime.fromtimestamp(self.time, timezone.utc).isoformat(),
                "service": self.source, "action": self.action, "account": self.account,
                "outcome": "refused" if self.refused else "recorded without an AWS error code"}


def from_event(time, fields):
    event_id = matched(EVENT_ID, fields.get("eventID"))
    source, action = fields.get("eventSource"), fields.get("eventName")
    if not event_id or not time or not isinstance(source, str) or not isinstance(action, str):
        return None
    if not re.fullmatch(r"[a-z0-9.-]{1,100}\.amazonaws\.com(?:\.cn)?", source) or not re.fullmatch(r"[A-Za-z0-9_]{1,140}", action):
        return None
    key = matched(KEY, fields.get("userIdentity.accessKeyId"))
    account = matched(ACCOUNT, fields.get("userIdentity.accountId"))
    issued_arn = fields.get("responseElements.assumedRoleUser.arn")
    issued = re.fullmatch(r"arn:[a-z0-9-]+:sts::([0-9]{12}):assumed-role/[^\s]+", issued_arn) if isinstance(issued_arn, str) else None
    principal = fields.get("userIdentity.principalId")
    child_principal = fields.get("responseElements.assumedRoleUser.assumedRoleId")
    return Event(event_id.lower(), time, source, action, key, account,
                 principal if isinstance(principal, str) else None, bool(fields.get("errorCode")),
                 matched(KEY, fields.get("responseElements.credentials.accessKeyId")) if issued else None,
                 issued[1] if issued else None, child_principal if isinstance(child_principal, str) else None)


def follow(events, seed_id, hours):
    by_id, by_identity, issuers = {}, defaultdict(list), defaultdict(set)
    for event in events:
        if event.id in by_id and by_id[event.id] != event:
            raise ValueError("conflicting copies of a CloudTrail event ID")
        if event.id in by_id:
            continue
        by_id[event.id] = event
        if event.identity:
            by_identity[event.identity].append(event)
        if event.issued_identity:
            issuers[event.issued_identity].add(event.id)
    seed = by_id.get(seed_id.lower())
    if seed is None:
        raise ValueError("the seed event was not found")
    if not seed.identity and seed.issued_identity and len(issuers[seed.issued_identity]) != 1:
        raise ValueError("the seed has an ambiguous issued session")
    if not seed.identity and not seed.issued_identity:
        raise ValueError("the seed has no correlation-capable AWS credential or issued session")
    stop = seed.time + hours * 3600
    queue = deque()
    if seed.identity:
        queue.append((seed.identity, seed.principal, seed.time, stop, ()))
    else:
        queue.append((seed.issued_identity, seed.issued_principal, seed.time,
                      min(stop, seed.time + MAX_SESSION), (seed.id,)))
    seen, actions, sessions = set(), [], {}
    if not seed.identity:
        sessions[seed.id] = seed.public()
    while queue:
        identity, principal, start, end, chain = queue.popleft()
        if identity in seen:
            continue
        seen.add(identity)
        for event in sorted(by_identity[identity], key=lambda event: (event.time, event.id)):
            if not start <= event.time <= end or (principal and event.principal != principal):
                continue
            if event.action in ACTIONS.get(event.source, ()):
                actions.append({**event.public(), "via_sts_events": list(chain)})
            child = event.issued_identity
            if child and len(issuers[child]) == 1 and child not in seen:
                sessions[event.id] = event.public()
                queue.append((child, event.issued_principal, event.time,
                              min(stop, event.time + MAX_SESSION), (*chain, event.id)))
    return {"seed": seed.public(), "sessions": sorted(sessions.values(), key=lambda event: (event["time"], event["event_id"])),
            "sensitive_actions": sorted(actions, key=lambda event: (event["time"], event["event_id"])),
            "ambiguous_session_keys": sum(len(ids) > 1 for ids in issuers.values())}


def load(paths):
    candidates, skipped = files(paths)
    events, partial = [], len(skipped)
    for path in candidates:
        try:
            for row in parse(path, lines_of(path), {"at": 1}):
                if row[0] == "?":
                    partial += 1
                if row[0] != "cloud" or "eventSource" not in row[3]:
                    continue
                if event := from_event(row[2], row[3]):
                    events.append(event)
                    if len(events) > LIMIT:
                        raise ValueError("use a narrower export with at most one million events")
                else:
                    partial += 1
        except (OSError, EOFError, TooBig, lzma.LZMAError, zlib.error):
            partial += 1
    return events, partial


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event-id", required=True, help="the event ID of a known incident lead")
    parser.add_argument("--hours", type=int, choices=range(1, 169), metavar="1-168", default=24)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    if not matched(EVENT_ID, args.event_id):
        parser.error("--event-id must be a CloudTrail event UUID")
    try:
        events, partial = load(args.paths)
        result = follow(events, args.event_id, args.hours)
    except (OSError, EOFError, RecursionError, OverflowError) as error:
        print(f"NO CLOUDTRAIL RESULT ({type(error).__name__})", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"NO CLOUDTRAIL RESULT: {error}", file=sys.stderr)
        return 2
    result.update(events_read=len(events), unread_files_or_entries=partial)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"CloudTrail event {result['seed']['event_id']}: {len(result['sessions'])} observed role transitions")
        for event in result["sensitive_actions"]:
            print(f"  {event['time']} {event['account']} {event['service']} {event['action']} ({event['outcome']}) {event['event_id']}")
        print(f"{len(events)} CloudTrail events read, {partial} unread files or entries, "
              f"{result['ambiguous_session_keys']} ambiguous sessions. Results reflect the supplied logs.")
    return int(bool(partial or result["ambiguous_session_keys"]))


if __name__ == "__main__":
    sys.exit(main())
