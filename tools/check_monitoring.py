#!/usr/bin/env python3
"""Is our own monitoring open to an attacker? Wazuh and Splunk know every server, every alert and many passwords. Changes no setting.
Run it on the server of Wazuh or Splunk itself, as root.

  sudo python3 check_monitoring.py                 1. on which addresses do Wazuh and Splunk listen?   3. is the certificate check switched off somewhere?
  check_monitoring.py --passwords                  also 2: do the factory passwords still work? Tries them on this computer (127.0.0.1)
  check_monitoring.py --passwords --address NAME   the same on ONE other computer of yours, that you name
        --setup docker                             your Wazuh 4 came as Docker containers: they have other factory passwords
        --ports api=55000,indexer=9200             only these services, on these ports. Possible: api, indexer, dashboard, splunk
        --ca FILE                                  check the certificate with this file. Without it an attacker in between could give a false answer
  --closed 443,9200        you have tested from an ordinary computer that a firewall closes these ports. Then they are no longer reported
  --runs wazuh             Wazuh (or splunk) runs here, but this program does not notice it by itself. Can be given twice
  --look FILE_OR_FOLDER    look for a switched-off certificate check here too. Can be repeated
  --ss FILE                a saved output of "ss -ltn", for example from another server
  --root FOLDER            look at the settings of a server in a folder, for example a mounted disk

--passwords BELONGS ONLY ON SYSTEMS OF YOUR OWN, or where the owner has allowed it in writing. On other systems it can be a crime.
It sends no password before the service has shown that it is Wazuh or Splunk. Then it tries, once for each account, the one password that stands in the public documentation of the maker. It has no list of
other passwords and knows no other product. Each try stands in the log of the product as a failed login: tell your colleagues first. Do not repeat it all the time: Splunk can lock an account after some failures.

Each line begins with OK, FIX, -- (only information) or ?? (could not be checked).
Exit code: 0 = nothing to fix, 1 = something to fix, 2 = nothing to fix was found, but something could not be checked.
Not seen: your firewall, weak passwords of your own, other accounts, a missing second factor, and who really logged in."""
import argparse, base64, glob, http.client, ipaddress, json, os, re, socket, ssl, subprocess, sys, urllib.parse

bad = unsure = 0
def line(kind, text, todo=""):
    global bad, unsure; bad += kind == "FIX"; unsure += kind == "??"; print(f"{kind:4}{text}" + (f"\n    -> {todo}" if todo else ""), flush=True)
def stop(text): sys.stdout.flush(); print("STOPPED: " + text, file=sys.stderr); sys.exit(2)

# ---- 1. addresses. For administrators only: (product, name, what an attacker finds there, where to change the address)
ADMIN = {443: ("wazuh", "Wazuh dashboard", "every alert, and the settings", "server.host in /etc/wazuh-dashboard/opensearch_dashboards.yml"), 9200: ("wazuh", "Wazuh indexer", "all events and alerts. Whoever may write there can delete them", "network.host in /etc/wazuh-indexer/opensearch.yml"),
         55000: ("wazuh", "Wazuh API", "the control of the manager and of its agents", "host in the api.yaml of the manager"), 8000: ("splunk", "Splunk Web", "every search, and the settings", "server.socket_host in web.conf"), 8089: ("splunk", "Splunk management port", "the control of Splunk", "mgmtHostPort in web.conf, or SPLUNK_BINDIP in splunk-launch.conf")}
# Your servers send to these. They must be open, but only for your servers
DATA = {1514: ("wazuh", "Wazuh, events of the agents", ""), 1515: ("wazuh", "Wazuh, new agents", " Without a password for new agents, everybody who reaches it can add a false one."), 8088: ("splunk", "Splunk, events by HTTP", ""), 9997: ("splunk", "Splunk, events of the forwarders", "")}
# Many other programs use these ports as well. They count only with a second sign: another port, or a folder
SHARED = {443: ((55000, 1514, 1515), ("/etc/wazuh-dashboard", "/usr/share/wazuh-dashboard")), 8000: ((8089, 9997), ("/opt/splunk/etc",)), 8089: ((8000, 9997), ("/opt/splunk/etc", "/opt/splunkforwarder/etc"))}


def listening(text):
    """{port: [addresses]} from the output of "ss -ltn"."""
    out = {}
    for l in text.splitlines():
        f = l.split()
        if len(f) < 5 or f[0] != "LISTEN": continue
        host, _, port = f[3].rpartition(":")
        if port.isdigit(): out.setdefault(int(port), []).append(re.sub(r"%.*", "", host.strip("[]").replace("]", "")) or "*")
    return out


def local(host):
    """Does this address belong to the computer itself?"""
    if host.lower().rstrip(".") == "localhost": return True
    try: ip = ipaddress.ip_address(host)
    except ValueError: return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def public(host):
    try: return ipaddress.ip_address(host).is_global
    except ValueError: return False


def addresses(a):
    print("1. On which addresses do Wazuh and Splunk listen?")
    if a.ss:
        try: text = open(a.ss, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError) as e: return line("??", f"the file of --ss cannot be read ({type(e).__name__})")
    else:
        try: r = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=30, env={**os.environ, "LC_ALL": "C"}); text = r.stdout if not r.returncode else ""
        except (OSError, subprocess.TimeoutExpired): text = ""
    if not re.search(r"(?m)^State\s|^LISTEN\s", text): return line("??", "no answer from the program ss, or no output of \"ss -ltn\"", "Install iproute2 (Debian, Ubuntu) or iproute (Red Hat).")
    ports = listening(text); shown = 0
    for port in sorted({*ADMIN, *DATA} & set(ports)):
        product, name = (ADMIN.get(port) or DATA[port])[:2]; where = list(dict.fromkeys(ports[port])); far = [x for x in where if not local(x)]; shown += 1
        if not far: line("OK", f"{port} {name}: only this computer itself reaches it ({', '.join(where)})"); continue
        if port in SHARED and product not in a.runs and not any(p in ports for p in SHARED[port][0]) and not any(os.path.exists(a.root + d) for d in SHARED[port][1]): line("--", f"{port} is open, but nothing else here looks like {product.title()}. Probably another program. It is the {name}? Then use --runs {product}"); continue
        everywhere = any(x in ("*", "0.0.0.0", "::") for x in far)
        text = f"{port} {name}: listens on " + ("all addresses of this computer" if everywhere else ", ".join(far)) + (". This is a public address of the internet" if any(map(public, far)) else "")
        if port in a.closed: line("--", text + ". You say that a firewall closes it for everybody except " + ("administrators" if port in ADMIN else "your servers") + ". Test it again after each change of the network")
        elif port in ADMIN: line("FIX", f"{text}. An attacker finds here: {ADMIN[port][2]}", f"Close it for everybody except administrators: with a firewall, or with another address ({ADMIN[port][3]}; Docker: \"127.0.0.1:{port}:{port}\").\n       Then this must fail on an ordinary computer: curl -k -m 5 https://THIS-SERVER:{port}/   It fails? Then use --closed {port}")
        else: line("--", f"{text}. Your servers need it, nobody else.{DATA[port][2]} This program does not see your firewall. On an ordinary computer this must fail: nc -z -w 5 THIS-SERVER {port}")
    if not shown: line("--", "none of the ports of Wazuh and Splunk is open here. Run this program on the server of Wazuh or Splunk")


# ---- 2. factory passwords. ONE for each account, as the maker's own documentation prints it. Do not add others: this is a check of the own monitoring, not a tool for guessing
W = "https://documentation.wazuh.com/4.14/"
FACTORY = {"api": [("wazuh", "wazuh"), ("wazuh-wui", "wazuh-wui")],                 # W + user-manual/api/securing-api.html
           "indexer": [("admin", "admin"), ("kibanaserver", "kibanaserver")],       # W + installation-guide/wazuh-dashboard/step-by-step.html, and the page of DOCKER
           "splunk": [("admin", "changeme")]}                                       # Splunk before 7.1: https://docs.splunk.com/Documentation/Splunk/7.0.1/Security/Secureyouradminaccount
DOCKER = {"wazuh-wui": "MyS3cr37P450r.*-", "admin": "SecretPassword"}               # W + deployment-options/docker/changing-default-password.html
SERVICES = {"api": ("Wazuh API", 55000), "indexer": ("Wazuh indexer", 9200), "dashboard": ("Wazuh dashboard", 443), "splunk": ("Splunk", 8089)}


class Web:
    """Speaks to one port of one address. Follows no redirect, so nothing goes to another computer."""
    def __init__(self, ip, port, name, ca):
        self.ip, self.port, self.name, self.kind = ip, port, name, "https"; self.tls = ssl.create_default_context(cafile=ca)
        if not ca: self.tls.check_hostname = False; self.tls.verify_mode = ssl.CERT_NONE  # we send only passwords that are public. The output says that the certificate was not checked
    def ask(self, method, path, headers=None, body=None):
        """-> (code, headers, text)"""
        c = http.client.HTTPConnection(self.ip, self.port, timeout=8); host = f"[{self.name}]" if ":" in self.name else self.name
        try:
            c.connect()
            if self.kind == "https": c.sock = self.tls.wrap_socket(c.sock, server_hostname=self.name)
            c.request(method, path, body, {"Host": f"{host}:{self.port}", **(headers or {})}); r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(65536).decode("utf-8", "replace")
        finally: c.close()


def known(service, w):
    """Has the service shown who it is? Asked without a password."""
    code, head, _ = w.ask("GET", {"dashboard": "/app/login", "splunk": "/services/server/info"}.get(service, "/"))
    if service == "api": return head.get("server") == "Wazuh"
    if service == "indexer": return code == 401 and "opensearch security" in head.get("www-authenticate", "").lower()
    if service == "dashboard": return "osd-name" in head
    return head.get("server", "").lower() == "splunkd"


def login(service, w, account, password):
    """One try. -> True: it works, False: refused, a text: not clear"""
    basic = {"Authorization": "Basic " + base64.b64encode(f"{account}:{password}".encode()).decode()}; js = {"Content-Type": "application/json", "osd-xsrf": "true"}
    if service == "api": code, _, text = w.ask("POST", "/security/user/authenticate", basic)
    elif service == "indexer": code, _, text = w.ask("GET", "/_plugins/_security/authinfo", basic)
    elif service == "dashboard": code, _, text = w.ask("POST", "/auth/login", js, json.dumps({"username": account, "password": password}))
    else: code, _, text = w.ask("POST", "/services/auth/login", {"Content-Type": "application/x-www-form-urlencoded"}, urllib.parse.urlencode({"username": account, "password": password}))
    if service == "splunk" and "with the default password" in text: return True  # Splunk refuses this login from another computer, and tells everybody why
    if code == 401: return False
    if code == 200:  # some servers answer 200 to everything
        try: d = json.loads(text)
        except ValueError: d = {}
        d = d if isinstance(d, dict) else {}; data = d.get("data")
        if {"api": isinstance(data, dict) and bool(data.get("token")), "indexer": d.get("user_name") == account, "dashboard": d.get("username") == account, "splunk": "<sessionKey>" in text or bool(d.get("sessionKey"))}[service]: return True
        return "the answer 200, but no sign of a login"
    return f"the answer {code}" + (". This address or account is locked at the moment" if code in (403, 429) else "")


def passwords(a):
    print("\n2. Do the factory passwords still work?"); here = a.address or "127.0.0.1"
    try: ip = "127.0.0.1" if here.lower() == "localhost" else socket.getaddrinfo(here, None, type=socket.SOCK_STREAM)[0][4][0]  # one address only, also if the name has more
    except (OSError, UnicodeError): return line("??", f"the address {here} is not known")
    if ipaddress.ip_address(ip.split("%")[0]).is_unspecified or ipaddress.ip_address(ip.split("%")[0]).is_multicast: stop("--address needs the address of one computer.")
    print(f"    Only for systems of your own. Computer: {here}" + (f" ({ip})" if ip != here else "") + f". At most one login for each account: {', '.join(a.ports)}." + ("" if a.ca else " The certificate is not checked."))
    done, reached = set(), 0
    for service, port in a.ports.items():
        title = f"{SERVICES[service][0]}, port {port}"; w = Web(ip, port, here, a.ca); shared = service in ("indexer", "dashboard")
        accounts = [(n, DOCKER.get(n, p) if a.setup == "docker" and service != "splunk" else p) for n, p in FACTORY["indexer" if shared else service]]; todo = [x for x in accounts if ("indexer" if shared else service, x[0]) not in done]
        if not todo: line("--", f"{title}: has the same accounts as the indexer. Not tried a second time"); continue
        try:
            try: ours = known(service, w)
            except ssl.SSLCertVerificationError: raise
            except ssl.SSLError: w.kind = "http"; title += " (without encryption)"; ours = known(service, w)
        except ssl.SSLCertVerificationError as e: reached += 1; line("??", f"{title}: the certificate was not accepted ({e.verify_message}). No password was sent"); continue
        except ConnectionRefusedError: line("--", f"{title}: nothing answers there"); continue
        except (OSError, http.client.HTTPException) as e: reached += 1; line("??", f"{title}: no useful answer ({type(e).__name__}). No password was sent"); continue
        reached += 1
        if not ours: line("??", f"{title}: something answers, but it does not look like {SERVICES[service][0]}. No password was sent"); continue
        for account, password in todo:
            done.add(("indexer" if shared else service, account))  # before the try: whatever happens, there is no second one
            try: got = login(service, w, account, password)
            except (OSError, http.client.HTTPException) as e: got = f"no answer ({type(e).__name__})"
            if got is True: line("FIX", f"{title}: THE FACTORY PASSWORD OF THE ACCOUNT {account} STILL WORKS. Everybody can read it in the documentation", "Change it now: " + ("https://docs.splunk.com/Documentation/Splunk/latest/Security/Secureyouradminaccount" if service == "splunk" else W + ("deployment-options/docker/changing-default-password.html" if a.setup == "docker" else "user-manual/user-administration/password-management.html")) + "\n       Could strangers reach this port? Then treat the system as broken into: look at all logins of this account")
            elif got is False: line("OK", f"{title}: the factory password of the account {account} is refused")
            else: line("??", f"{title}, account {account}: not clear, {got}")
    if not reached: line("??", "none of these services answers, so nothing was tried", "Run it on the server of Wazuh or Splunk, or name other ports with --ports.")
    elif any(s != "splunk" for s, _ in done): print("    Wazuh 5 makes random passwords when it is installed. Look at them all the same: an update from Wazuh 4 can keep the old ones." + ("" if a.setup else " Wazuh 4 in Docker has other ones: --setup docker, some minutes later."))


# ---- 3. certificate check. Without it the program also talks to an attacker who stands in between, and gives him its password
SETTINGS = ["/etc/filebeat/*.yml", "/etc/wazuh-dashboard/*.yml", "/usr/share/wazuh-dashboard/data/wazuh/config/*.yml", "/etc/wazuh-indexer/*.yml", "/var/ossec/etc/ossec.conf", "/var/ossec/integrations/*", "/var/wazuh-manager/etc/*.conf", "/opt/splunk*/etc/system/local/*.conf", "/opt/splunk*/etc/*apps/*/local/*.conf",
            "/etc/falco/*.yaml", "/etc/falco/config.d/*.yaml", "/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf", "/etc/fluent-bit/*", "/etc/vector/*", "/etc/promtail/*", "/etc/alloy/*", "/etc/elastic-agent/*.yml"]
SCRIPTS = ["/etc/crontab", "/etc/cron.*/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.d/*.conf", "/etc/default/*", "/etc/check-gaps/*", "/usr/local/bin/*", "/usr/local/sbin/*"]
ABOUT = re.compile(r"wazuh|splunk|opensearch|filebeat|falco|ai-defence|check_gaps|send_alarms", re.I)  # in SCRIPTS only files that speak about the monitoring count
CALLS = {"curl with -k or --insecure": r"\bcurl\b(?:[^|;&]|&(?![&\s]))*?\s(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?=\s|$|[\"')])", "wget with --no-check-certificate": r"\bwget\b[^|;&]*--no-check-certificate"}
OFF = {"verify=False": r"\bverify\s*=\s*False\b", "CERT_NONE": r"\bCERT_NONE\b", "an SSL context without a check": r"_create_unverified_context", "check_hostname = False": r"check_hostname\s*=\s*False", "NODE_TLS_REJECT_UNAUTHORIZED=0": r"NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:]\s*[\"']?0", "PYTHONHTTPSVERIFY=0": r"PYTHONHTTPSVERIFY[\"']?\s*[=:]\s*[\"']?0",
       "verification mode: none": r"verification_?mode[\"']?\s*:\s*[\"']?none\b", "insecure: true": r"(?:^|[\s_\"'])insecure(?:_?skip_?verify)?[\"']?\s*[:=]\s*[\"']?true\b", "verify certificate: false": r"verify_(?:certificate|hostname)[\"']?\s*[:=]\s*[\"']?false\b", "tls.verify off": r"tls\.verify\s+(?:off|false)\b",
       "sslVerifyServerCert = false": r"^\s*sslVerifyServerCert\s*=\s*(?:false|0)\b", "StreamDriverAuthMode anon": r"StreamDriverAuthMode[\"'=\s]+anon\b", "WAZUH_URL with http:// (no encryption at all)": r"\bWAZUH_URL\s*=\s*[\"']?http://(?!127\.|localhost\b|\[::1\])"}
CALLS, OFF = {k: re.compile(v) for k, v in CALLS.items()}, {k: re.compile(v, re.I) for k, v in OFF.items()}
def only_local(text): hosts = re.findall(r"https?://(?:[^\s/@\"']*@)?(\[[^\]]+\]|[^\s/:\"',\]]+)", text); return bool(hosts) and all(local(h.strip("[]")) for h in hosts)


def switched_off(path, text):
    """[(line number, name of the setting, only to this computer itself?)]. Never the line: a password can stand in it."""
    out = []; clean = [("" if re.match(r"\s*(?:#|;|//|<!--)", l) else l) for l in text.splitlines()]; whole = only_local("\n".join(clean))
    for i in range(len(clean) - 1, 0, -1):  # a command over several lines counts as one, at its first line
        if clean[i - 1].endswith("\\"): clean[i - 1] = clean[i - 1][:-1] + " " + clean[i]; clean[i] = ""
    for i, l in enumerate(clean, 1):
        out += [(i, k, only_local(l)) for k, p in CALLS.items() if p.search(l)] + [(i, k, whole) for k, p in OFF.items() if p.search(l)]
    if os.path.basename(path) == "outputs.conf":  # here the maker's default is "false"
        part = re.split(r"(?m)^\s*\[", "\n".join(clean)); tls = r"(?mi)^\s*(?:useSSL\s*=\s*(?:true|1)|clientCert\s*=)"; on = r"(?mi)^\s*sslVerifyServerCert\s*=\s*(?:true|1)\b"
        first = [x for x in part if x.startswith("tcpout]")]; good = lambda x: any(re.search(on, y) for y in (part if x in first else first))  # a group takes over the settings of [tcpout]
        if any(re.search(tls, x) and not re.search(r"(?mi)^\s*sslVerifyServerCert", x) and not good(x) for x in part): out.append((1, "sslVerifyServerCert is missing, and without it Splunk does not check", False))
    return out


def certificates(a):
    print("\n3. Is the certificate check switched off in the settings of our own tools?"); n = 0; closed, seen = [], set()
    if not a.root:
        url = urllib.parse.urlsplit(os.environ.get("WAZUH_URL", ""))
        if url.scheme == "http" and not local(url.hostname or ""): line("FIX", "the variable WAZUH_URL in this terminal begins with http://: the password goes through the network without encryption", "Use https:// and WAZUH_CA (docs/install-wazuh5.md).")
    own = [f for p in a.look for f in ([os.path.join(d, x) for d, _, fs in os.walk(p) for x in fs] if os.path.isdir(p) else [p])]; before = bad
    for p in a.look:
        if not os.path.exists(p): line("??", "a file or folder of --look does not exist")
    for path, general in [(f, False) for f in own] + [(f, g) for ps, g in ((SETTINGS, False), (SCRIPTS, True)) for p in ps for f in sorted(glob.glob(glob.escape(a.root) + p))]:
        real = os.path.realpath(path)
        if real in seen or not os.path.isfile(path): continue
        seen.add(real); short = path[len(a.root):] if path not in own else path
        try:
            if os.path.getsize(path) > 2_000_000: continue  # a program, not a setting
            raw = open(path, "rb").read()
        except OSError: closed.append(short); continue
        text = raw.decode("utf-8", "replace")
        if b"\0" in raw or general and not ABOUT.search(short + "\n" + text): continue
        n += 1
        for i, what, here in switched_off(path, text):
            if here: line("--", f"{short}, line {i}: {what}. It speaks only to this computer itself")
            else: line("FIX", f"{short}, line {i}: {what}", "Switch the check on, and give the program the file of your own certificate authority (CA).")
    if os.geteuid() and not a.root: line("??", "not started as root: closed folders such as /var/ossec were not seen", "Run it with sudo.")
    if closed: line("??", f"{len(closed)} files cannot be read, for example {closed[0]}", "Run it with sudo.")
    if n and bad == before: line("OK", f"{n} files with settings of the monitoring: nothing found")
    if not n and not closed: line("--", "no settings of the monitoring were found in the usual places. They are elsewhere? Name them with --look")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--passwords", action="store_true"); p.add_argument("--address"); p.add_argument("--setup", choices=("docker",)); p.add_argument("--ports"); p.add_argument("--ca"); p.add_argument("--closed", default="")
    p.add_argument("--runs", action="append", default=[], choices=("wazuh", "splunk")); p.add_argument("--look", action="append", default=[]); p.add_argument("--ss"); p.add_argument("--root", default=""); a = p.parse_args(); a.root = a.root.rstrip("/")
    if not a.passwords and (a.address or a.setup or a.ports or a.ca): stop("--address, --setup, --ports and --ca belong to --passwords.")
    if a.address is not None and not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*", a.address): stop("--address takes ONE computer, by its name or number. No lists and no networks.")
    try: a.closed = {int(x) for x in a.closed.split(",") if x.strip()}
    except ValueError: stop("--closed needs numbers of ports, such as 443,9200")
    if a.closed - {*ADMIN, *DATA}: stop("--closed knows only these ports: " + ", ".join(map(str, sorted({*ADMIN, *DATA}))))
    if a.ports:
        x = [y.strip().partition("=") for y in a.ports.split(",")]
        if any(s not in SERVICES or not n.isdigit() or not 0 < int(n) < 65536 for s, _, n in x) or len({s for s, _, _ in x}) < len(x): stop("--ports is written like this: api=55000,indexer=9200. Possible: " + ", ".join(SERVICES) + ". Each only once.")
        a.ports = {s: int(n) for s, _, n in x}
        a.ports = {s: a.ports[s] for s in SERVICES if s in a.ports}  # the indexer before the dashboard: they share their accounts
    else: a.ports = {s: n for s, (_, n) in SERVICES.items()}
    if a.ca and not os.path.isfile(a.ca): stop("the file of --ca does not exist.")
    addresses(a)
    if a.passwords: passwords(a)
    else: print("\n2. Factory passwords: not tried. On your own system: --passwords")
    certificates(a)
    end = f"{bad} to fix." if bad else "Nothing to fix was found." if unsure else "Nothing to fix in what was checked."
    print(f"\n{end}" + (f" {unsure} could not be checked (??)." if unsure else "") + " What this program does not see: --help"); sys.exit(1 if bad else 2 if unsure else 0)


if __name__ == "__main__": main()
