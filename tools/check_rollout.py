#!/usr/bin/env python3
"""Check evidence before promoting a WAF or web blocking configuration.

Reads local files only. See docs/rollout.md for the evidence format.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


REQUIRED = frozenset({"normal", "authenticated", "policy-denial", "rollback"})
DNS_EXAMPLE = re.compile(r"\b(?:[\w-]+\.)*example\.(?:org|net|com)\b", re.IGNORECASE)
DOC_IPS = tuple(ipaddress.ip_network(net) for net in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
MAX_FILE = 8 * 1024 * 1024


def local_file(path):
    if not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("file exceeds the 8 MiB limit")
    return data


def snapshot(paths):
    """Read each resolved configuration file once per check."""
    return {path: local_file(path) for path in sorted(set(p.resolve() for p in paths))}


def fingerprint(configs):
    """Hash the supplied effective configuration, binding file names and contents."""
    digest = hashlib.sha256()
    for path, data in sorted(configs.items()):
        name = str(path).encode("utf-8", "surrogateescape")
        digest.update(len(name).to_bytes(8, "big"))
        digest.update(name)
        digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def configuration_problems(configs):
    issues = []
    for path, data in configs.items():
        content = data.decode("utf-8")
        for number, line in enumerate(content.splitlines(), 1):
            active = line.split("#", 1)[0]
            if not active.strip():
                continue
            # Detect documentation examples only in address-bearing directives.
            address_directive = re.search(
                r"\b(?:BACKEND|SERVER_NAME|proxy_pass|set_real_ip_from|ignoreip)\b", active)
            documentation_address = False
            if address_directive:
                for token in re.findall(r"\d{1,3}(?:\.\d{1,3}){3}|2001:db8:[\da-f:]*", active, re.I):
                    try:
                        addr = ipaddress.ip_address(token)
                    except ValueError:
                        continue
                    documentation_address |= any(addr in net for net in DOC_IPS)
            if "CHANGE-ME" in active or (address_directive and (DNS_EXAMPLE.search(active) or documentation_address)):
                issues.append(f"{path.name}:{number}: active example or placeholder")
            if re.match(r"\s*set_real_ip_from\s+(?:0\.0\.0\.0/0|::/0|unix:)\s*;", active):
                issues.append(f"{path.name}:{number}: verify proxy trust is restricted to the actual ingress")
    return issues


def address(value):
    try:
        return ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return None


def evidence_problems(evidence, digest, topology, required, now):
    if not isinstance(evidence, dict):
        return ["Evidence must be a JSON object"]
    issues = []
    if evidence.get("config_sha256") != digest:
        issues.append("Evidence is for a different configuration")
    if evidence.get("topology") != topology:
        issues.append("Evidence is for a different ingress topology")
    try:
        stamp = datetime.fromisoformat(evidence["observed_at"].replace("Z", "+00:00"))
        if not now - timedelta(days=7) <= stamp <= now + timedelta(minutes=5):
            issues.append("Collect current evidence from the canary")
    except (KeyError, ValueError, TypeError, AttributeError):
        issues.append("Evidence must include an observation time with a UTC offset")
    cases = evidence.get("cases")
    if not isinstance(cases, dict):
        return issues + ["Evidence must include a cases object"]
    for name in sorted(required):
        case = cases.get(name)
        if not isinstance(case, dict):
            issues.append(f"{name}: no observation")
            continue
        expected, observed = case.get("expected_status"), case.get("observed_status")
        valid = type(expected) is int and expected == observed and type(observed) is int
        if name == "policy-denial":
            valid = valid and expected in (400, 401, 403, 404, 405, 406, 413, 415, 418, 429)
            request_id = case.get("request_id")
            if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id) or request_id != case.get("alert_request_id"):
                issues.append("policy-denial: the request ID must match the observed SOC alert")
        else:
            valid = valid and 200 <= expected < 400
        if not valid:
            issues.append(f"{name}: unexpected HTTP outcome")
        if name != "rollback":
            peer, logged = address(case.get("expected_client_ip")), address(case.get("logged_client_ip"))
            if peer is None or peer != logged:
                issues.append(f"{name}: the logged client IP differs from the known client")
        elif case.get("known_good_restored") is not True:
            issues.append("rollback: confirm the known-good configuration was restored")
    if topology == "proxy":
        clients = {address(cases.get(case, {}).get("expected_client_ip"))
                   for case in REQUIRED - {"rollback"} if isinstance(cases.get(case), dict)}
        if len(clients - {None}) < 2:
            issues.append("proxy: collect observations from two different known client IPs")
    return issues


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", action="append", type=Path, required=True, help="effective deployment configuration file, repeat for each file")
    parser.add_argument("--topology", choices=("direct", "proxy"), required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--require-case", action="append", default=[], help="additional named legitimate client journey")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        configs = snapshot(args.config)
        digest = fingerprint(configs)
        issues = configuration_problems(configs)
        required = REQUIRED | set(args.require_case)
        if args.evidence:
            evidence = json.loads(local_file(args.evidence))
            issues += evidence_problems(evidence, digest, args.topology, required, datetime.now(timezone.utc))
        else:
            issues.append("Collect evidence from the canary before promoting")
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        # Parsing errors and filesystem diagnostics can contain sensitive configuration values.
        print(f"ROLLOUT CHECK COULD NOT READ THE INPUT ({type(error).__name__})", file=sys.stderr)
        return 2
    result = {"config_sha256": digest, "ready": not issues, "issues": issues}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Configuration SHA-256 {digest}")
        for issue in issues:
            print(f"- {issue}")
        print("ROLLOUT EVIDENCE PASSED" if result["ready"] else "ROLLOUT EVIDENCE INCOMPLETE")
    return int(bool(issues))


if __name__ == "__main__":
    sys.exit(main())
