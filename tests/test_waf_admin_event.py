#!/usr/bin/env python3
"""Run harmless HTTP canaries through the pinned nginx/ModSecurity image."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
IMAGE = re.search(r"(?m)^\s+image: (\S+)", (ROOT / "protect/waf/compose.yaml").read_text())[1]
NGINX = """
load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;
daemon off;
master_process off;
pid /tmp/aisoc-nginx.pid;
error_log /tmp/aisoc-error.log crit;
events {}
http {
    client_body_temp_path /tmp/client_body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fastcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    include /review/nginx-ai-agents.conf;
    include /review/waf-log.conf;
    server {
        listen 127.0.0.1:8098;
        access_log off;
        location / { return 200; }
        location = /upstream-418 { return 418; }
    }
    server {
        listen 127.0.0.1:8099;
        modsecurity on;
        modsecurity_rules_file /review/policy.conf;
        location / { proxy_pass http://127.0.0.1:8098; }
    }
    server {
        listen 127.0.0.1:8100;
        modsecurity on;
        modsecurity_rules_file /review/watch.conf;
        location / { proxy_pass http://127.0.0.1:8098; }
    }
}
"""
POLICY = """
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS:email "@streq canary-admin@example.org" "id:10002,phase:2,nolog,deny,status:418"
"""
SHELL = """
set -eu
nginx -t -c /review/nginx.conf
nginx -c /review/nginx.conf &
worker=$!
trap 'kill "$worker" 2>/dev/null || true' EXIT
for attempt in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8098/ >/dev/null; then break; fi
    sleep .1
done
for route in normal upstream-418; do
    curl -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:8099/$route"
done
curl -sS -o /dev/null -w '%{http_code}\n' --data 'email=canary-admin@example.org&password=private-canary-nonce' "http://127.0.0.1:8099/login?q=private-query-nonce"
curl -sS -o /dev/null -w '%{http_code}\n' --data 'email=ordinary@example.org' http://127.0.0.1:8099/login
curl -sS -o /dev/null -w '%{http_code}\n' --data 'email=canary-admin@example.org' http://127.0.0.1:8100/login
cat /tmp/aisoc-waf.jsonl /tmp/aisoc-error.log
"""


def main():
    if "--live" not in sys.argv:
        print("Use --live to start an isolated, network-disabled container.")
        return
    with tempfile.TemporaryDirectory(prefix="aisoc-waf-canary-") as directory:
        os.chmod(directory, 0o755)
        folder = Path(directory)
        (folder / "nginx.conf").write_text(NGINX)
        (folder / "policy.conf").write_text(POLICY)
        (folder / "watch.conf").write_text(POLICY.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"))
        (folder / "nginx-ai-agents.conf").write_bytes((ROOT / "protect/nginx-ai-agents.conf").read_bytes())
        waf_log = (ROOT / "protect/waf/waf-log.conf").read_text()
        (folder / "waf-log.conf").write_text(waf_log.replace("/var/log/ai-waf/ai.json.log", "/tmp/aisoc-waf.jsonl"))
        result = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "--entrypoint", "/bin/sh",
                                 "-v", f"{directory}:/review:ro", IMAGE, "-c", SHELL],
                                capture_output=True, encoding="utf-8", timeout=45)
    if result.returncode:
        raise SystemExit(result.stderr)
    rows = result.stdout.splitlines()
    assert rows[:5] == ["200", "418", "418", "200", "200"], rows
    events = [json.loads(line) for line in rows[5:] if line.startswith("{")]
    assert [event["waf"] for event in events] == ["", "", "blocked-admin", "", ""], events
    assert len({event["request_id"] for event in events}) == 5
    assert all(re.fullmatch(r"[a-f0-9]{32}", event["request_id"]) for event in events)
    assert all(marker not in result.stdout for marker in ("canary-admin", "private-canary-nonce", "private-query-nonce"))
    assert not any(events[2][key] for key in ("uri", "uri_decoded", "args", "referer", "user", "ua"))
    print("PASS: real bundled WAF classified five requests and omitted submitted credentials")


if __name__ == "__main__":
    main()
