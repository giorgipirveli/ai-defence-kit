# Check a web rollout before expanding it

Start in watch mode. Deploy the candidate to one canary service and keep its previous configuration ready. Use real client workflows that cover sign-in, the API, and any uploads or browser connections the service depends on. Record a controlled policy refusal against a test route and verify the alert's request ID in the SOC. Rehearse restoring the previous configuration and verify that the service recovers.

Use the read-only gate with the effective configuration files, including ingress settings, the WAF profile, active rule files and exceptions:

```sh
python3 tools/check_rollout.py --topology proxy --config site.conf --config compose.yaml
```

Copy the printed digest into a local deployment evidence file. The first run reports incomplete evidence and exits 1. Add observed outcomes in this shape. Use real observations from your canary.

```json
{
  "config_sha256": "digest printed by the tool",
  "topology": "proxy",
  "observed_at": "2027-01-01T10:00:00Z",
  "cases": {
    "normal": {"expected_status": 200, "observed_status": 200, "expected_client_ip": "192.0.2.17", "logged_client_ip": "192.0.2.17"},
    "authenticated": {"expected_status": 200, "observed_status": 200, "expected_client_ip": "192.0.2.18", "logged_client_ip": "192.0.2.18"},
    "policy-denial": {"expected_status": 418, "observed_status": 418, "expected_client_ip": "192.0.2.17", "logged_client_ip": "192.0.2.17", "request_id": "canary-request-id", "alert_request_id": "canary-request-id"},
    "rollback": {"expected_status": 200, "observed_status": 200, "known_good_restored": true}
  }
}
```

Run the same command with `--evidence evidence.json`. Use `--require-case NAME` for each additional application journey. For a proxied service, observations must cover two known client addresses so that a proxy address accidentally logged as the visitor can be detected. Exit 0 means the supplied configuration and evidence passed. Exit 1 means they need review. Exit 2 means the tool could not read the inputs. Use `--json` for automation.

The gate checks supplied evidence and common configuration mistakes. Keep evidence files private and record only outcomes and request IDs. Each new configuration requires new canary evidence. Continue measuring false refusals and alert delivery after rollout.

[OWASP security logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
