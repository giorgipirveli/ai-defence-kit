#!/usr/bin/env python3
"""Small client for the Wazuh 5 content API (integrations, decoders, rules, promote, logtest). ONLY FOR A TEST SERVER on this computer.

The tests with --live and "build_wazuh5.py --deploy" use it. It does not check the certificate, so it speaks only to 127.0.0.1. tools/install_wazuh5.py has an own client, which checks it.
To repeat these tests, install the Docker version of Wazuh 5 (single node) for tests only, with the indexer on port 19200 of 127.0.0.1. Then name its folder:
  TEST_WAZUH=/srv/test-wazuh python3 tests/test_wazuh5.py --live          (the folder that holds "single-node". Without the variable: lab/wazuh5 in this kit)
tests/test_block.py and tests/test_pipeline.py also start agents. They need the network aisoc-wazuh5_default, the containers aisoc-wazuh-indexer and aisoc-wazuh-manager, and the API of the manager on port 15500.
The package holds no such server"""
import os; HOME_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import base64, json, re, ssl, subprocess, sys, time, urllib.error, urllib.request

LAB = os.environ.get("TEST_WAZUH") or HOME_DIR + "/lab/wazuh5"  # no password stands in this kit: it is read from the files of your test server
ENV = LAB + "/single-node/config/credentials/indexer.env"
URL = "https://127.0.0.1:19200"
CM = "/_plugins/_content_manager"

class Wazuh:
    def __init__(self, url=URL, password=None):
        if not re.match(r"https://(127\.0\.0\.1|localhost)(:\d+)?(/|$)", url): sys.exit(f"STOPPED: {url} is not on this computer. This client does not check the certificate. Use tools/install_wazuh5.py")
        if password is None:
            r = subprocess.run(["sudo", "-n", "cat", ENV], capture_output=True, text=True); text = r.stdout
            if r.returncode: sys.exit(f"STOPPED: this part needs your own Wazuh TEST server, and {ENV} cannot be read ({r.stderr.strip()[:200]}). How to name its folder: see the top of tools/wazuh5.py")
            password = next(l.split("=", 1)[1] for l in text.splitlines() if l.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="))
        self.url, self.auth = url, "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
        self.ctx = ssl.create_default_context(); self.ctx.check_hostname = False; self.ctx.verify_mode = ssl.CERT_NONE  # the test server made its certificate itself. Only for 127.0.0.1, see above

    def call(self, method, path, body=None, timeout=60):
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as r:
                raw = r.read(); return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try: return e.code, json.loads(raw)
            except ValueError: return e.code, raw

    def cm(self, method, path, body=None): return self.call(method, CM + path, body)

    def promote(self, source):
        code, preview = self.cm("GET", f"/promote?space={source}")
        if code != 200: return code, preview
        return self.cm("POST", "/promote", {"space": source, "changes": preview.get("changes", preview)})

def live(creates, offline="Nothing was tested."):
    """For the files in tests/ that write to a server that already exists. They go on only with --live, and they say first where they write and what they create."""
    if "--live" not in sys.argv: print(f"{offline} The live part did NOT run. It writes to a running Wazuh ({URL}) and creates {creates}. Never use a server that protects something. To start it: add --live"); return False
    print(f"LIVE: writes to {URL}. Creates {creates}.", flush=True); return True

def drop_monitor(w, mid, wait=10):
    """Delete a monitor and its open alerts. Wazuh 5.0.0 keeps the open alerts of a deleted monitor for ever, and they hide the real ones.
    So first take away its actions, set every condition to false and run it once: then the alerts end. If that fails, delete it all the same."""
    mo = "/_plugins/_alerting/monitors"; code, r = w.call("GET", f"{mo}/{mid}")
    if code == 200 and isinstance(r, dict) and r.get("monitor", {}).get("triggers"):
        m = r["monitor"]; still = lambda: [x for x in (w.call("GET", f"{mo}/alerts?size=1&alertState=ACTIVE&monitorId={mid}")[1] or {}).get("alerts", [])]
        for t in m["triggers"]:
            for kind in t.values(): kind["actions"] = []; kind.get("condition", {}).get("script", {}).update(source="return false")
        if still() and w.call("PUT", f"{mo}/{mid}", m)[0] == 200:
            w.call("POST", f"{mo}/{mid}/_execute?dryrun=false"); end = time.time() + wait
            while still() and time.time() < end: time.sleep(.5)
    return w.call("DELETE", f"{mo}/{mid}")

if __name__ == "__main__":
    w = Wazuh(); body = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
    print(json.dumps(w.call(sys.argv[1], sys.argv[2], body), indent=1)[:6000])
