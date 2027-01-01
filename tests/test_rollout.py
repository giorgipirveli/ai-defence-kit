import copy
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_rollout import REQUIRED, configuration_problems, evidence_problems, fingerprint, snapshot


class Rollout(unittest.TestCase):
    now = datetime(2027, 1, 1, 10, tzinfo=timezone.utc)

    def setUp(self):
        common = {"expected_client_ip": "192.0.2.17", "logged_client_ip": "192.0.2.17"}
        self.evidence = {
            "config_sha256": "digest", "topology": "proxy", "observed_at": self.now.isoformat(),
            "cases": {
                "normal": dict(common, expected_status=200, observed_status=200),
                "authenticated": {"expected_status": 200, "observed_status": 200,
                                  "expected_client_ip": "192.0.2.18", "logged_client_ip": "192.0.2.18"},
                "policy-denial": dict(common, expected_status=418, observed_status=418,
                                      request_id="abc", alert_request_id="abc"),
                "rollback": {"expected_status": 200, "observed_status": 200, "known_good_restored": True}
            }
        }

    def problems(self, evidence=None, required=REQUIRED):
        return evidence_problems(evidence if evidence is not None else self.evidence,
                                 "digest", "proxy", required, self.now)

    def test_complete_and_bound_to_configuration(self):
        self.assertEqual(self.problems(), [])
        self.evidence["config_sha256"] = "previous"
        self.assertIn("different configuration", "\n".join(self.problems()))

    def test_old_missing_or_inconsistent_observations(self):
        for case, key, value in (
            ("normal", "logged_client_ip", "192.0.2.1"),
            ("authenticated", "observed_status", 403),
            ("policy-denial", "alert_request_id", "other"),
            ("policy-denial", "expected_status", 500),
            ("rollback", "known_good_restored", False),
        ):
            evidence = copy.deepcopy(self.evidence)
            evidence["cases"][case][key] = value
            self.assertTrue(any(issue.startswith(case) for issue in self.problems(evidence)))
        self.assertIn("upload: no observation", self.problems(required=REQUIRED | {"upload"}))
        self.evidence["observed_at"] = "2026-01-01T10:00:00Z"
        self.assertTrue(self.problems())

    def test_examples_and_config_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "site.conf"
            config.write_text("# CHANGE-ME\nserver_name shop.internal;\n")
            original = snapshot([config])
            self.assertEqual(configuration_problems(original), [])
            previous = fingerprint(original)
            config.write_text("SERVER_NAME: www.example.org # use your domain\nset_real_ip_from ::/0;\n")
            new = snapshot([config])
            self.assertNotEqual(fingerprint(new), previous)
            self.assertEqual(len(configuration_problems(new)), 2)
            self.assertEqual(configuration_problems(original), [])
            self.assertEqual(fingerprint(original), previous)


if __name__ == "__main__":
    unittest.main()
