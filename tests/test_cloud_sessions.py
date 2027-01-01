from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_cloud_sessions import follow, load


PARENT = "AKIA" + "A" * 16
CHILD = "ASIA" + "B" * 16
GRANDCHILD = "ASIA" + "C" * 16
ONE, TWO, THREE = "111122223333", "111122223334", "111122223335"
ROOT_TIME = 1798797600


def uid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def event(n, seconds, key, account, principal, source="ssm", name="SendCommand", child=None):
    record = {"eventID": uid(n), "eventTime": datetime.fromtimestamp(ROOT_TIME + seconds, timezone.utc).isoformat(),
              "eventSource": source + ".amazonaws.com", "eventName": name,
              "userIdentity": {"type": "AssumedRole", "accountId": account, "accessKeyId": key, "principalId": principal}}
    if child:
        key, account, principal = child
        record["responseElements"] = {
            "credentials": {"accessKeyId": key, "sessionToken": "synthetic-test-token"},
            "assumedRoleUser": {"arn": f"arn:aws:sts::{account}:assumed-role/IRSession/test", "assumedRoleId": principal},
        }
    return record


class CloudSessions(unittest.TestCase):
    def setUp(self):
        self.seed = event(1, 0, PARENT, ONE, "operator", "iam", "ListRoles")
        self.first = event(2, 10, PARENT, ONE, "operator", "sts", "AssumeRole", (CHILD, TWO, "role:second"))
        self.second = event(3, 20, CHILD, TWO, "role:second", "sts", "AssumeRole", (GRANDCHILD, THREE, "role:third"))
        self.action = event(4, 30, GRANDCHILD, THREE, "role:third")

    def run_export(self, records):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trail.json.gz"
            with gzip.open(path, "wt", encoding="utf-8") as stream:
                json.dump({"Records": records}, stream)
            events, skipped = load([str(path)])
        self.assertEqual(skipped, 0)
        return follow(events, uid(1), 24)

    def test_links_only_observed_identity_and_time(self):
        result = self.run_export([
            self.action, self.second, self.seed, self.first, self.first,
            event(5, 18, GRANDCHILD, THREE, "role:third"),
            event(6, 40, GRANDCHILD, TWO, "role:third"),
            event(7, 41, GRANDCHILD, THREE, "other"),
            event(8, 13 * 3600, GRANDCHILD, THREE, "role:third"),
        ])
        self.assertEqual([item["event_id"] for item in result["sessions"]], [uid(2), uid(3)])
        self.assertEqual([item["event_id"] for item in result["sensitive_actions"]], [uid(4)])
        self.assertEqual(result["sensitive_actions"][0]["via_sts_events"], [uid(2), uid(3)])
        serialized = json.dumps(result)
        for private in (PARENT, CHILD, GRANDCHILD, "synthetic-test-token"):
            self.assertNotIn(private, serialized)

    def test_refused_issuance_is_not_followed(self):
        self.first["errorCode"] = "AccessDenied"
        result = self.run_export([self.seed, self.first, self.second, self.action])
        self.assertEqual(result["sessions"], [])
        self.assertEqual(result["sensitive_actions"], [])

    def test_ambiguous_issuance_is_skipped(self):
        duplicate = dict(self.first, eventID=uid(10))
        result = self.run_export([self.seed, self.first, duplicate, self.second, self.action])
        self.assertEqual(result["ambiguous_session_keys"], 1)
        self.assertEqual(result["sessions"], [])
        self.assertEqual(result["sensitive_actions"], [])


if __name__ == "__main__":
    unittest.main()
