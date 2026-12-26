#!/usr/bin/env python3
"""Receivers of our own that check a webhook as strictly as the public documents of Slack, Microsoft Teams, PagerDuty and a ticket system describe it. Nothing here speaks to the real services.
tests/test_send_alarms.py asks the functions directly. tests/test_send_alarms_live.py starts this file in a container, behind the names of the real services, in a network without a way out.

Sources. Slack: "Sending messages using incoming webhooks", "Rate limits", "Formatting message text". Microsoft: "Create an Incoming Webhook" (Workflows), the schema of Adaptive Cards 1.0. PagerDuty: "Send an alert event", "Events API v2 overview".
Where a document names no answer text, the text here is a guess and no test reads it."""
import collections, http.server, json, os, re, ssl, sys, threading, time
KEY = "0123456789abcdef0123456789abcdef"  # an integration key of PagerDuty has 32 characters. This one is invented
class Refuse(Exception):
    def __init__(s, code, why): s.code, s.why = code, why; super().__init__(f"{code} {why}")
def unique(pairs):
    if len({k for k, _ in pairs}) < len(pairs): raise ValueError("one key is there twice")
    return dict(pairs)
def load(head, body, code=400, why="invalid_payload"):
    if head.get("content-type", "").split(";")[0].strip().lower() != "application/json": raise Refuse(415, "the header Content-Type is not application/json")
    try: o = json.loads(body.decode("utf-8"), object_pairs_hook=unique)
    except ValueError as e: raise Refuse(code, f"{why}: {e}") from None
    if not isinstance(o, dict): raise Refuse(code, why)
    return o
def words(x, name, most=None):
    if not isinstance(x, str) or not x.strip(): raise Refuse(400, f"'{name}' is missing or blank")
    if most and len(x) > most: raise Refuse(400, f"'{name}' has more than {most} characters")
    if "{{" in x: raise Refuse(400, f"'{name}' holds a mark that nobody filled in")
def slack(path, head, body):
    if not re.fullmatch(r"/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", path): raise Refuse(404, "no_service")
    o = load(head, body)
    if not o.get("text"): raise Refuse(400, "no_text")
    if not set(o) <= {"text", "blocks", "attachments", "thread_ts", "mrkdwn", "username", "icon_emoji", "icon_url", "channel", "unfurl_links", "unfurl_media", "response_type"}: raise Refuse(400, "invalid_payload")
    words(o["text"], "text", 40000)
    if re.search(r"<!(?:channel|here|everyone)|@(?:channel|here|everyone)\b", o["text"]): raise Refuse(400, "calls everybody")
    if re.search(r"<|>|&(?!amp;|lt;|gt;)", o["text"]): raise Refuse(400, "a control character of Slack that is not escaped")
    return 200, "text/plain", "ok", o["text"]
def card(e):  # what the schema of Adaptive Cards 1.0 allows for a TextBlock
    if e.get("type") != "TextBlock": raise Refuse(400, "a part of the card that is no TextBlock")
    if not set(e) <= {"type", "text", "color", "horizontalAlignment", "isSubtle", "maxLines", "size", "weight", "wrap", "id", "spacing", "separator"}: raise Refuse(400, f"unknown fields {sorted(e)}")
    if str(e.get("weight", "default")).lower() not in ("default", "lighter", "bolder") or not isinstance(e.get("wrap", False), bool): raise Refuse(400, "weight or wrap")
    words(e.get("text"), "text")
    if re.search(r"\[[^\]]*\]\(|https?://", e["text"]): raise Refuse(400, "a link in the text")
def teams(path, head, body):
    if not re.fullmatch(r"/workflows/[0-9a-f]{32}/triggers/manual/paths/invoke\?api-version=2016-06-01&sp=[^&]+&sv=1\.0&sig=[\w%-]+", path): raise Refuse(401, "the address has no good signature")
    if len(body) > 28 * 1024: raise Refuse(413, "Request Entity too large")
    o = load(head, body)
    if o.get("type") != "message" or not isinstance(o.get("attachments"), list) or not o["attachments"]: raise Refuse(400, "no message with attachments")
    for a in o["attachments"]:
        if a.get("contentType") != "application/vnd.microsoft.card.adaptive": raise Refuse(400, "contentType")
        c = a.get("content")
        if not isinstance(c, dict) or c.get("type") != "AdaptiveCard" or not re.fullmatch(r"1\.\d", str(c.get("version"))) or not isinstance(c.get("body"), list) or not c["body"]: raise Refuse(400, "no Adaptive Card")
        if c.get("$schema") != "http://adaptivecards.io/schemas/adaptive-card.json": raise Refuse(400, "$schema")
        for e in c["body"]: card(e)
    return 202, "text/plain", "", "\n".join(e["text"] for a in o["attachments"] for e in a["content"]["body"])
def pagerduty(path, head, body, key_in_header=False):
    """key_in_header: also take the key from the header X-Routing-Key, as the guide of Wazuh describes it. The public documents of PagerDuty name only the field routing_key"""
    if path != "/v2/enqueue": raise Refuse(404, "Not Found")
    if len(body) > 512 * 1024: raise Refuse(413, "more than 512 KB")
    o = load(head, body, why="Event object is invalid"); key = o.get("routing_key") or key_in_header and head.get("x-routing-key"); errors = []
    if not key: errors.append("'routing_key' is missing or blank")
    elif not re.fullmatch(r"[0-9A-Za-z]{32}", key): errors.append("'routing_key' must have 32 characters")
    if o.get("event_action") not in ("trigger", "acknowledge", "resolve"): errors.append("'event_action' must be trigger, acknowledge or resolve")
    p = o.get("payload")
    if not isinstance(p, dict): errors.append("'payload' is missing or blank"); p = {}
    for k in ("summary", "source"):
        if not isinstance(p.get(k), str) or not p[k].strip(): errors.append(f"'payload.{k}' is missing or blank")
    if len(p.get("summary") or "") > 1024: errors.append("'payload.summary' is too long")
    if p.get("severity") not in ("critical", "error", "warning", "info"): errors.append("'payload.severity' is not a severity")
    if len(o.get("dedup_key") or "") > 255: errors.append("'dedup_key' is too long")
    if not isinstance(p.get("custom_details", {}), dict): errors.append("'payload.custom_details' is no object")
    if not set(o) <= {"routing_key", "event_action", "dedup_key", "payload", "images", "links", "client", "client_url"} or not set(p) <= {"summary", "source", "severity", "timestamp", "component", "group", "class", "custom_details"}: errors.append("unknown fields")
    if errors: raise Refuse(400, json.dumps({"status": "invalid event", "message": "Event object is invalid", "errors": errors}))
    if key != KEY: raise Refuse(400, json.dumps({"status": "invalid key", "message": "Event object is invalid", "errors": ["Invalid routing key"]}))
    words(p["summary"], "summary"); return 202, "application/json", json.dumps({"status": "success", "message": "Event processed", "dedup_key": o.get("dedup_key") or "new"}), p["summary"]
def ticket(path, head, body):
    if path != "/api/alarms": raise Refuse(404, "Not Found")
    if head.get("x-api-key") != KEY: raise Refuse(401, "no key")
    o = load(head, body)
    if set(o) != {"title", "key", "severity", "first", "text"}: raise Refuse(422, f"fields {sorted(o)}")
    for k, most in (("title", 255), ("key", 255), ("severity", 20), ("first", 2000), ("text", 10000)): words(o[k], k, most)
    if o["severity"] not in ("critical", "warning", "info"): raise Refuse(422, "severity")
    return 201, "application/json", '{"id": 1}', o["text"]
SERVICES = {"hooks.slack.com": (slack, 1, 3), "prod-00.westeurope.logic.azure.com": (teams, 4, 4), "events.pagerduty.com": (pagerduty, 100, 100), "header.pagerduty.example": (lambda *a: pagerduty(*a, key_in_header=True), 100, 100), "tickets.example.org": (ticket, 100, 100)}  # service: check, requests in a second, short burst
def judge(host, path, head, body, code=None):
    """What the service answers: (code, content type, text, what a person reads)"""
    try: return SERVICES[host][0](path, head, body)
    except Refuse as e: return e.code, "text/plain", e.why, None


def serve(folder):
    """443: good certificate. 8443: from a stranger. 8444: for another name. 8445: too old. 80: without TLS. Everything that arrives goes into FOLDER/requests"""
    seen, lock = collections.defaultdict(list), threading.Lock(); log = open(folder + "/requests", "a", buffering=1)
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(s, *a): pass
        def answer(s, code, kind, text, more=()):
            s.send_response(code); s.send_header("Content-Type", kind); s.send_header("Content-Length", str(len(text.encode()))); [s.send_header(*x) for x in more]; s.end_headers(); s.wfile.write(text.encode())
        def do_POST(s):
            head = {k.lower(): v for k, v in s.headers.items()}; body = s.rfile.read(int(head.get("content-length") or 0)); host = head.get("host", "").split(":")[0]; more, note = (), None
            if s.path.startswith("/fault/"):
                what = s.path.split("/")[2]; code, kind, text = {"500": 500, "503": 503, "429": 429, "once": 503, "301": 301, "302": 302, "307": 307, "308": 308, "204": 204}.get(what, 200), "text/plain", "" if what == "204" else "stand-in fault"
                if what == "slow": time.sleep(70)
                if what == "429": more = (("Retry-After", "30"),)
                if what in ("301", "302", "307", "308"): more = (("Location", "https://tickets.example.org/api/alarms"),)
                if what == "once":
                    with lock: seen["once"].append(1); code = 503 if len(seen["once"]) == 1 else 200
            elif host in SERVICES:
                code, kind, text, note = judge(host, s.path, head, body); f, rate, burst = SERVICES[host]; now = time.time()
                with lock:
                    seen[host] = [t for t in seen[host] if now - t < (3 if rate == 1 else 1)]
                    if len(seen[host]) >= burst: code, kind, text, more = 429, "text/plain", "rate_limited", (("Retry-After", "1"),)
                    else: seen[host].append(now)
            else: code, kind, text = 404, "text/plain", "unknown host"
            log.write(json.dumps({"time": time.time(), "port": s.server.server_port, "host": host, "path": s.path, "method": s.command, "head": head, "body": body.decode("utf-8", "replace"), "code": code, "answer": text, "read": note}) + "\n")
            if s.path.startswith("/fault/close"): s.close_connection = True; return
            s.answer(code, kind, text, more)
        do_GET = do_PUT = do_POST
    for port, cert in ((443, "good"), (8443, "stranger"), (8444, "other-name"), (8445, "old"), (80, None)):
        w = http.server.ThreadingHTTPServer(("", port), H)
        if cert: c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(f"{folder}/{cert}.pem", f"{folder}/{cert}.key"); w.socket = c.wrap_socket(w.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=w.serve_forever, daemon=True).start()
    print("ready", flush=True); threading.Event().wait()
if __name__ == "__main__": serve(sys.argv[1])
