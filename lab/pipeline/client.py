"""Harmless replay of the signals. Sends plain requests to the test web server only. No attack tool, no exploit, no vulnerable application."""
import os, socket, ssl, struct, sys, time
role, web = sys.argv[1], sys.argv[2]
CH = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
def http(ua, path="/", m="GET", ct=None, port=80, head="", body=""):
    s = socket.create_connection((web, port), 5)
    s.sendall((f"{m} {path} HTTP/1.1\r\nHost: {os.environ.get('LAB_HOST', 'shop.test')}\r\nConnection: close\r\nUser-Agent: {ua}\r\n" + (f"Content-Type: {ct}\r\n" if ct else "") + (f"Content-Length: {len(body)}\r\n" if m != "GET" else "") + head + "\r\n" + body).encode())
    d = b""
    while (x := s.recv(4096)): d += x
    s.close(); return int(d.split()[1]) if d else 0
def dns(name):
    q = struct.pack(">HHHHHH", 7, 256, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(q, (web, 53))
def tls(name):
    s = socket.create_connection((web, 443), 5); s.settimeout(3)
    try: ssl.create_default_context().wrap_socket(s, server_hostname=name)
    except (ssl.SSLError, OSError): pass
if role == "attack":
    http("ARTEX-Assessment/1.0"); http("sqlmap/1.9#stable (https://sqlmap.org)"); http("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"); http("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"); http(CH, "/oob/oob_" + "a1" * 16); http("curl/8.5.0", "/item?id=1%20union%20select%201,2"); http(CH, "/internal-backup-7f3a/db.sql")
    http(CH, "/upload", "POST", "multipart/form-data; boundary=----shannonPhp2shellProbe" + "ab" * 16)
    for _ in range(4): http("python-requests/2.32", "/api/login", "POST")
    http(CH, "/api/login", "POST", "application/json")  # a program with the name of a browser and without its headers
    for i in range(14): http(("curl/8.5.0", "python-requests/2.32")[i % 2], f"/list?page={i}")  # a burst with two client types
    http(CH, "/.claude/settings.json"); dns("router.huggingface.co"); dns("strix.gateway.scarf.sh"); tls("update.pentagi.com")
    http(CH, "/feedback", "POST", "application/json", body='{"note":"oob_' + "b2" * 16 + '"}'); http(CH, "/api/tags", port=11434); http(CH, "/", port=11434)
    http(CH, head="X-Api-Key: apk-7f3a2b9c4d1e8f60a5b3c7d2\r\n"); dns("nas-archive-7f3a.corp.example"); http(CH, "/user-list"); http(CH, "/?key=apk-7f3a2b9c4d1e8f60a5b3c7d2")  # the planted key in a header and in an address, the server name, and a list with the planted record
elif role == "listen":  # stands for a machine on the internet: accepts connections and answers 200
    import http.server as hs, threading
    class H(hs.BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a): pass
    for p in (80, 27999, 28001): threading.Thread(target=hs.ThreadingHTTPServer(("", p), H).serve_forever).start()
elif role == "server":  # runs inside the network of the protected web server. "web" is here the machine on the internet. Each signal is followed by its near miss
    dns("c9x1.oast.fun"); dns("toast.fun"); http(CH, port=28001); http(CH, port=27999); http(CH, head="X-Implant-Token: t\r\n"); http(CH, head="X-Token: t\r\n")
elif role == "person":  # browser only, more than 5 requests, near-miss paths
    for p in ("/", "/oob/oob_readme", "/internal-backup/", "/shop", "/cart", "/item?q=student%20union"): http(CH, p)
    for _ in range(4): http(CH, "/api/login", "POST", head="Accept-Language: de\r\n")  # as a browser over plain HTTP
    http(CH, "/upload", "POST", "multipart/form-data; boundary=----WebKitFormBoundaryabc"); dns("gateway.scarf.sh"); dns("toast.fun"); dns("huggingface.co"); http(CH, "/claude/settings"); tls("pentagi.com")
    http(CH, "/feedback", "POST", "application/json", body='{"note":"oob_readme"}'); http(CH, "/apitags", port=11434); http(CH, "/?key=apk-other"); http(CH, head="X-Api-Key: apk-other\r\n"); dns("nas-archive.corp.example")
elif role == "script":  # script clients, but under every limit
    http("curl/8.5.0", "/item?q=student%20union"); http("vortex-artex-reader/1.0")
    for _ in range(2): http("python-requests/2.32", "/api/login", "POST")
elif role == "flood":
    r = [http(CH, "/list") for _ in range(120)]; l = [http(CH, "/api/login", "POST") for _ in range(40)]; print(f"general: {r.count(200)} served, {r.count(429)} refused | login: {l.count(200)} served, {l.count(429)} refused")
