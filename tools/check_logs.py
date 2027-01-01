#!/usr/bin/env python3
"""Was this server attacked? Reads log files that you already have, and answers in plain words. It needs no Wazuh, no Splunk and no installation, only Python 3.10.

  python3 tools/check_logs.py /var/log/nginx                      a folder, or single files, also packed ones (.gz .bz2 .xz)
  python3 tools/check_logs.py /var/log/apache2 /var/log/auth.log
  python3 tools/check_logs.py cloudtrail/ --days 7                only the last 7 days of the log
  --ignore 192.0.2.10,198.51.100.0/24    your own scanner, your monitoring, your office
  --ignore-path /images/resize.php       your own program in a folder for pictures or uploads
  --all           also single weak signs     --json     for programs     --utc     times in UTC and not in the time of this computer

It reads: web logs of nginx and Apache (combined, common, with the name of the site in front), IIS, Caddy, Traefik, the JSON log of this kit, the same inside logs of Docker
and syslog, logins over SSH (auth.log, secure), histories of commands (.bash_history), Falco, Suricata alerts, AWS CloudTrail, the audit log of Kubernetes, Azure key vault and activity log.

It changes nothing and sends nothing anywhere. It shows addresses and paths, but never the parameters of a request, because they can hold passwords.
A quiet answer is no proof: a web log does not hold what somebody sent in a form, and an attacker with root can change a log.
End: 0 nothing found, 1 something to look at, or a part that it could not read, 2 an attack, 3 signs that somebody got in, 4 it could not read the logs."""
import argparse, bisect, bz2, calendar, collections as C, functools, gzip, ipaddress, itertools, json, lzma, os, re, stat, sys, time
from multiprocessing import Pool
from urllib.parse import unquote, unquote_plus
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from sigma_eval import PIECE, Rule, _one
from read_logs import MON, moment
RULES = H + "/rules/all-rules.json"; PLAYBOOK = H + "/protect/playbook.md"

# ---------- 1. reading: every line becomes (kind, address, time, event with the field names of the rules, size of the answer)
# A line that this program cannot read is never dropped in silence: ("?", why). A line of a log that holds nothing for us, for example an error log: ("-",)
MOST = 12  # places that are kept for each sign
LONG, HUGE = 1 << 20, 1 << 26  # a line is cut at 1 MB. JSON is read up to 64 MB, because AWS writes a whole file as one line
BLOCK, SIGNS = 100_000, 1 << 24  # one piece of work: so many lines or so many signs
WEB = re.compile(r'(?:[\w.*-]+(?::\d+)? (?=[0-9a-fA-F.:]{3,45},? ))?([0-9a-fA-F.:]{3,45}|[\w.-]+)((?:, ?[^ ,]+)*) \S+ .{1,4096}? ?\[(?:(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)|(\d{4}-\d\d-\d\dT[^\]]{8,30}))\] "((?:[^"\\]|\\.)*)" (?:(?=[\w.-]*[A-Za-z])[\w.-]+(?::\d+)? )?(\d{3}) (\d+|-)(?:(?: [^" ]+){0,6} "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
SSH = re.compile(r"(?:message repeated (\d{1,6}) times: \[ )?(Accepted|Failed) (\w[\w-]*)(?:/[\w.-]+)? for (invalid user )?(.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2)?(?:: .*)?\]?$")  # the visitor writes the account name, also "x from 192.0.2.1 port 22". So the last address counts
HEAD = re.compile(r"(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)) [\w.:-]+ ([\w./()-]+)(?:\[\d+\])?: ?")  # the beginning that syslog writes
CONTAINER = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d) std(?:out|err) [FP] ")
OTHER = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\w+\] |\[[A-Z][a-z]{2} [A-Z][a-z]{2} \d\d [\d:.]+ \d{4}\] |#")  # error logs of nginx and Apache, remarks
ASKED = re.compile(r"HTTP/\d|\b(?:GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS) /")
REQUEST = re.compile(r"\[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:")  # the time of a web log. A visitor can write the beginning of a line (X-Forwarded-For), so that it looks like a remark
STRIP = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202f\u2066-\u2069\ufeff\ud800-\udfff]")
PROGRAM = r"\.(?:php[3457]?|phtml|phar|pht|jspx?|aspx?|ashx|cgi)"
def clean(text, n=90):
    """A visitor writes into the log. So signs that steer a terminal are taken out before anything is shown."""
    text = STRIP.sub("?", str(text)); return text if len(text) <= n else text[:n - 3] + "..."
@functools.lru_cache(200000)
def short(f): f = STRIP.sub("?", str(f)); return f if len(f) <= 90 else "..." + f[-87:]
def shown_path(p):
    """Behind the name of a program stand parameters too"""
    return clean(re.sub(rf"(?i)({PROGRAM})/.+", r"\1/...", p))
def flat(o, p="", out=None):
    out = {} if out is None else out
    if isinstance(o, dict):
        for k, v in o.items(): flat(v, f"{p}{k}.", out)
    elif isinstance(o, list):
        for v in o: flat(v, p, out)
    elif p[:-1] in out: x = out[p[:-1]]; out[p[:-1]] = (x if isinstance(x, list) else [x]) + [o]
    else: out[p[:-1]] = o
    return out
def address(ip): return ip if re.fullmatch(r"[\w.:-]{1,255}", str(ip)) else "an address with odd signs"  # a visitor or a broken program wrote it
def web(ip, t, method, uri, status, agent, size, more=(), site=None):
    path, _, query = uri.partition("?"); return "web", address(bare(str(ip))), t, {"cs-method": method, "cs-uri-stem": path[:16_000], "cs-uri-query": query[:16_000], "sc-status": status, "cs-user-agent": agent, **dict(more), "_site": site}, size
def iso(text): return moment('{"time":"%s"}' % str(text)[:40])
def local(d, mon, y, hh, mm, ss, sign, zh, zm): return calendar.timegm((int(y), MON[mon], int(d), int(hh), int(mm), int(ss))) - int(sign + "1") * (int(zh) * 3600 + int(zm) * 60)
def any_time(v):
    """The time of a JSON log: seconds, ISO, or the form of a web log"""
    if isinstance(v, (int, float)) or re.fullmatch(r"\d{9,11}(\.\d+)?", str(v)): v = float(v); return int(v / 1000 if v > 1e11 else v)
    m = re.match(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)", str(v)); return local(*m.groups()) if m and m[2] in MON else iso(v)
def bare(x):
    """An address without its port"""
    x = x.strip(); m = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::\d+)?|(\d+\.\d+\.\d+\.\d+):\d+", x); return (m[1] or m[2]) if m else x
INSIDE = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
def inside(x):
    """An address of a private network"""
    a = ipaddress.ip_address(x); a = getattr(a, "ipv4_mapped", None) or a; return any(a in n for n in INSIDE if n.version == a.version)
def plain_ip(x):
    try: return bool(ipaddress.ip_address(bare(x)))
    except ValueError: return False
def visitor(chain):
    """X-Forwarded-For: the visitor can write the first addresses. The last public one was written by your own proxy"""
    L = [bare(x) for x in chain.split(",") if plain_ip(x)]; return next((x for x in reversed(L) if not inside(x)), L[0] if L else chain.split(",")[0].strip())
def behind(ip, header):
    """The header counts only if the connection came from an own proxy"""
    return visitor(f"{header},{ip}") if header and plain_ip(ip) and inside(bare(ip)) else ip
JSON_WEB = {"ip": ("request.client_ip", "request.remote_ip", "ClientHost", "remote_addr", "client_ip", "clientip", "client.ip", "source.ip", "src_ip", "remote_ip"), "method": ("request.method", "RequestMethod", "request_method", "method", "http.request.method"),
            "uri": ("request.uri", "RequestPath", "request_uri", "uri", "url.original", "url", "path"), "line": ("request", "request_line"), "status": ("status", "DownstreamStatus", "status_code", "http.response.status_code"),
            "ua": ("request.headers.User-Agent", "request_User-Agent", "http_user_agent", "user_agent", "user_agent.original", "agent", "ua"), "size": ("size", "DownstreamContentSize", "body_bytes_sent", "bytes_sent", "bytes"),
            "t": ("ts", "StartUTC", "time_iso8601", "time_local", "msec", "@timestamp", "timestamp", "time")}
def from_json(j):
    text = lambda v: "" if v is None else str(v)
    if "src_ip" in j and "ua" in j and "method" in j:  # the web log of this kit
        names = (("content_type", "cs-content-type"), ("user", "cs-username"), ("decoy", "cs-decoy"), ("deny", "cs-deny"), ("scheme", "cs-scheme"), ("sec_fetch_mode", "cs-sec-fetch-mode"), ("accept_language", "cs-accept-language"), ("sec_ch_ua", "cs-sec-ch-ua"))
        return web(text(j["src_ip"]), iso(j.get("time")), text(j.get("method")), text(j.get("uri")) + "?" + text(j.get("args")), text(j.get("status")), text(j["ua"]), text(j.get("bytes")) or None, ((b, text(j[a])) for a, b in names if j.get(a) is not None), site=j.get("server_name") or j.get("host"))
    if "eventName" in j and "userIdentity" in j:
        u = j["userIdentity"] if isinstance(j["userIdentity"], dict) else {"type": j["userIdentity"]}; return "cloud", clean(u.get("arn") or u.get("principalId") or u.get("type") or "unknown", 120), iso(j.get("eventTime")), flat(j), None
    if "objectRef" in j or text(j.get("apiVersion")).startswith("audit.k8s.io"): return "cloud", clean((j.get("user") or {}).get("username", "unknown"), 120), iso(j.get("requestReceivedTimestamp")), flat(j), None
    if "operationName" in j and "category" in j:
        e = flat(j)
        if j["category"] == "AppServiceHTTPLogs": return web(text(e.get("properties.CIp", "?")), iso(j.get("time")), text(e.get("properties.CsMethod")), f"{text(e.get('properties.CsUriStem'))}?{text(e.get('properties.CsUriQuery'))}", text(e.get("properties.ScStatus")), text(e.get("properties.UserAgent")).replace("+", " "), None)
        return "cloud", clean("application " + text(e.get("identity.claim.appid") or e.get("identity.claims.appid") or "unknown"), 120), iso(j.get("time")), e, None
    if "event_type" in j:
        if j["event_type"] == "http" and isinstance(j.get("http"), dict) and j["http"].get("status"):
            w = j["http"]; return web(text(j.get("src_ip")), iso(j.get("timestamp")), text(w.get("http_method")), text(w.get("url")), text(w["status"]), text(w.get("http_user_agent")), text(w["length"]) if w.get("length") is not None else None)
        if j["event_type"] != "alert": return ("-",)
        a = j.get("alert") or {}; return "alarm", address(j.get("src_ip")), iso(j.get("timestamp")), {"Signature": text(a.get("signature"))}, None
    if "output_fields" in j:
        o = j["output_fields"] or {}; names = (("proc.cmdline", "CommandLine"), ("proc.pexepath", "ParentImage"), ("proc.pcmdline", "ParentCommandLine"), ("proc.exepath", "Image"), ("fd.name", "TargetFilename"), ("user.name", "User"), ("container.name", "ContainerName"))
        e = {b: o[a] for a, b in names if o.get(a) is not None}
        if "TargetFilename" not in e and (o.get("evt.arg.newpath") or o.get("fs.path.target")): e["TargetFilename"] = o.get("evt.arg.newpath") or o["fs.path.target"]
        return "host", clean(f"{o.get('user.name') or 'unknown'} on {j.get('hostname') or 'this server'}", 120), iso(j.get("time")), e, None
    e = flat(j); g = {k: next((e[n] for n in names if e.get(n) not in (None, "")), None) for k, names in JSON_WEB.items()}  # Caddy, Traefik, nginx with an own JSON form
    if isinstance(g["line"], str) and g["uri"] is None and len(r := g["line"].split(" ")) > 1: g["method"], g["uri"] = r[0], r[1]
    if g["ip"] and g["uri"] is not None and re.fullmatch(r"\d{3}", text(g["status"])):
        ua = g["ua"][0] if isinstance(g["ua"], list) else g["ua"]; return web(behind(text(g["ip"]), text(e.get("http_x_forwarded_for"))), any_time(g["t"]), text(g["method"]), text(g["uri"]), text(g["status"]), text(ua) if ua != "-" else "", None if g["size"] is None else text(g["size"]), site=e.get("server_name") or e.get("server.address") or e.get("RouterName") or e.get("request.host"))
    if {"group", "refused"} <= set(j) or "digestStartTime" in j: return ("-",)  # other logs of this kit, and the check sums of CloudTrail
    return "?", "JSON of an unknown kind"
class TooBig(Exception): pass
def opened(path):
    how = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}.get(os.path.splitext(path)[1], open)
    with how(path, "rb") as f: code = {b"\xff\xfe": "utf-16", b"\xfe\xff": "utf-16"}.get(f.read(2), "utf-8-sig")  # PowerShell writes UTF-16
    return how(path, "rt", encoding=code, errors="replace", newline="\n"), how is not open
def lines_of(path):
    """Broken signs do not stop it. A line of more than 1 MB is cut, JSON only at 64 MB. A JSON document over many lines comes as one line"""
    f, packed = opened(path); size = os.path.getsize(path); read = 0; first = True
    with f:
        while l := f.readline(LONG):
            if l[0] in "{[" and len(l) == LONG and l[-1] != "\n":
                l += f.readline(HUGE - LONG)
                if l[-1] != "\n" and f.read(1): raise TooBig("one line has more than 64 MB")
            if first and l.strip() and l.lstrip()[0] in "{[":
                try: json.loads(l)
                except (ValueError, RecursionError):
                    if len(l) < 4096:
                        rest = f.read(HUGE)
                        if len(rest) == HUGE: raise TooBig("one JSON document has more than 64 MB")
                        try: json.loads(l + rest); yield (l + rest).replace("\n", " "); return
                        except (ValueError, RecursionError): yield l; yield from rest.splitlines(True); return
            first = first and not l.strip(); read += len(l)
            if packed and read > 1 << 28 and read > 200 * size: raise TooBig("it becomes more than 200 times larger when it is unpacked")
            yield l
def typed(l):
    """A line of a history, as the rules see it: typed in a shell, and the program itself, without sudo"""
    plain = re.sub(r"^\s*(sudo|doas)\s+(-\S+\s+)*", "", l); return {"typed": l, "CommandLine": list(dict.fromkeys((l, plain))), "Image": ["/usr/bin/bash", "/usr/bin/" + program(plain)], "ParentImage": "/usr/bin/bash"}
def parse(path, lines, state, deep=0):
    """state: what a file says once for all its lines (the fields of IIS, the time in a history)"""
    history = re.search(r"_history(\.\d+)?(\.(gz|bz2|xz))?$", path)
    for i, l in enumerate(lines):
        whole = l[-1:] == "\n"; l = l.rstrip("\r\n")
        if not l or not l.strip("\0 \t"): yield ("-",); continue
        try:
            if history:
                if re.fullmatch(r"#\d{9,11}", l): state["t"] = int(l[1:]); yield ("-",); continue
                yield "command", clean(os.path.basename(os.path.dirname(os.path.abspath(path))) or "?", 60), state.get("t"), typed(l), None; continue
            if (m := CONTAINER.match(l)) and not deep: yield from parse(path, [l[m.end():] + "\n"], state, 1); continue
            if l[0] in "{[" and not OTHER.match(l):
                try:
                    try: j = json.loads(l)
                    except ValueError:
                        if "\\x" not in l: raise
                        j = json.loads(re.sub(r"\\x([0-9A-Fa-f]{2})", r"\\u00\1", l))  # nginx without escape=json
                except (ValueError, RecursionError): yield ("?", "broken or cut off JSON") if whole or len(l) >= 2000 or state.get("at", 1) == 1 and i == 0 else ("-",); continue
                if isinstance(j, dict) and isinstance(j.get("log"), str) and "stream" in j and not deep: yield from parse(path, [j["log"].rstrip("\n") + "\n"], state, 1); continue  # Docker
                many = next((j[k] for k in ("Records", "records", "Events", "items") if isinstance(j.get(k), list)), [j]) if isinstance(j, dict) else j
                odd = 0
                for x in many:
                    if odd >= 10_000: yield "?", "a document with thousands of unknown entries, the rest was not read"; break
                    try:
                        if isinstance(x, dict) and isinstance(x.get("CloudTrailEvent"), str): x = json.loads(x["CloudTrailEvent"])  # aws cloudtrail lookup-events
                        e = from_json(x) if isinstance(x, dict) else ("?", "JSON of an unknown kind"); odd += e[0] == "?"; yield e
                    except Exception as y: yield "?", f"JSON with an odd value ({y.__class__.__name__})"
                continue
            if l.startswith("#Fields:") and not REQUEST.search(l): state["iis"] = l.split()[1:]; yield ("-",); continue
            if "iis" in state and l[0] != "#":
                v = l.split(" ")
                if len(v) == len(state["iis"]):
                    d = dict(zip(state["iis"], v)); g = lambda k: "" if d.get(k, "-") == "-" else d[k]
                    yield web(g("c-ip"), iso(f"{d.get('date')} {d.get('time')}"), g("cs-method"), g("cs-uri-stem") + "?" + g("cs-uri-query"), g("sc-status"), g("cs(User-Agent)").replace("+", " "), g("sc-bytes") or None, site=g("s-sitename") or g("s-computername")); continue
            h = HEAD.match(l)
            if h and h[1] in ("sshd", "sshd-session") and len(l) < 4000 and not REQUEST.search(l) and (m := SSH.match(l, h.end())): yield "ssh", m[6], moment(l), {"ok": m[2] == "Accepted", "user": m[5], "how": m[3], "n": int(m[1] or 1), "_site": l[:h.start(1)].split()[-1]}, None; continue
            if h and l[h.end():h.end() + 1] in "{[" and not deep: yield from parse(path, [l[h.end():] + "\n" * whole], state, 1); continue
            m = WEB.match(l[h.end():] if h else l)
            if m and (m[12] or m[4] in MON):
                ip, more, *when, day, req, st, size, _, ua = m.groups(); r = req.split(" "); front = m.string[:m.start(3 if m[3] else 12) - 1]
                if "," in front and not (more and "," not in front[m.end(2) - m.start():] and all(map(plain_ip, (ip + more).split(",")))): yield "?", "an address with odd signs in front"; continue
                yield web(visitor(ip + more) if more else ip, iso(day) if day else local(*when), r[0] if len(r) > 1 else "", " ".join(r[1:-1]) if len(r) > 2 else r[-1], st, "" if ua in (None, "-") else ua, size, site=m.string[:m.start(1)].strip()); continue
            if not whole and len(l) < 2000 and not (state.get("at", 1) == 1 and i == 0): yield ("-",); continue  # the last line, somebody is still writing it
            if not REQUEST.search(l) and (OTHER.match(l) and (l[0] != "#" or not ASKED.search(l)) or h and not ASKED.search(l) and not re.match(r"(?i)(nginx|httpd|apache|haproxy|caddy|traefik)", os.path.basename(h[1]))): yield ("-",); continue
            yield "?", "unknown form"
        except Exception as x: yield "?", f"odd line ({x.__class__.__name__})"

# ---------- 2. counting: one part of a file gives a small table, and the tables of all parts are added up
LOGIN = re.compile(r"/(wp-login\.php|login(\.php|\.aspx?|\.jsp)?/?|log-?in|sign[_-]?in/?|sessions?/new|session|authenticate|(rest/)?user/login|api/(auth/)?login|auth/login|accounts?/login|admin/login|administrator/index\.php|j_security_check)$", re.I)
TOKEN = re.compile(r"/(oauth2?/(v\d/)?token|connect/token|api/token|token)/?$", re.I)  # apps ask here for a new token all day: only refusals count
API = re.compile(r"/(api|rest|graphql|v\d)/", re.I)
DOCS = re.compile(r"api-docs|swagger|openapi|graphiql|/redoc", re.I)
SCANNED = re.compile(r"(?i)\.(env|git|svn|sql|bak|old|orig|swp|zip|tar|t?gz|7z|rar|ini|log|config|yml|pem|key)\b|backup|phpmyadmin|adminer|wp-(admin|config|includes|content/plugins)|cgi-bin|/admin|/manager/|/actuator|/vendor/|phpinfo|/config|/console|/debug|/\.")
NUMBERED = re.compile(r"/[0-9]{1,12}$")  # one record: /api/orders/17
def record(p):
    """The page of one record without its other spellings: /17/, /17/. and /17;a=b are /17. Empty: no number at the end"""
    p = re.sub(r";[^/]*", "", p).rstrip("/."); return p if NUMBERED.search(p) else ""
HEALTH = re.compile(r"(?i)/(metrics|health\w*|actuator/(health|prometheus|info)|server-status|nginx_status|stub_status|fpm-status|status)/?$")
FOLDER = re.compile(r"(?i)/(uploads?|userfiles|attachments|avatars|images|img)/")
@functools.lru_cache(100000)
def uploaded(path):
    """The folder, if a program file stands behind a folder for uploads or pictures"""
    m = FOLDER.search(path); return m[1].lower() if m and ENDS.search(path, m.end() - 1) else ""
def short_way(p):
    """Without //, /./ and /dir/../, like a server"""
    if "//" in p or "/./" in p: p = re.sub(r"/(?:\.?/)+", "/", p)
    for _ in range(40):
        q = re.sub(r"/(?!\.\./)[^/]+/\.\.(?:/|$)", "/", p, count=1)
        if q == p: break
        p = q
    return p
@functools.lru_cache(200000)
def as_served(path):
    """The path as the server reads it: it decodes ONCE, so x.ph%70 is x.php, and then /a/../b is /b"""
    return short_way(unquote(path) if "%" in path else path)
@functools.lru_cache(200000)
def forms(path):
    """Every form in which some server could read this path. One of them is enough: a path that hides something in one form shows it in another"""
    a = unquote(path) if "%" in path else path; b = unquote(a) if "%" in a else a; return tuple(dict.fromkeys((path, a, b, short_way(path), short_way(a), short_way(b))))
SECRET = re.compile(r"(?i)/(?:\.env(?:\.[\w-]+)?|\.git/(?:config|HEAD)|\.aws/credentials|\.ssh/\w+|id_rsa|\.htpasswd|wp-config\.php\.\w+|[\w.-]{1,80}\.(?:sql|sql\.gz|pem|kdbx|bak))$")
STATIC = re.compile(r"(?i)\.(m?js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf)$")
ENDS = re.compile(rf"(?i){PROGRAM}(?:/|$)")
SURE = re.compile(r"(?i)(?:/[\w./-]{0,60}/)?(whoami|id|uname(?: -\w{1,5})?|ipconfig(?: /all)?|ifconfig|hostname|systeminfo|net (?:user|localgroup)\b.{0,40}|ps (?:aux|-ef)|ls (?:-|/|\.\./|~).{0,40}|(?:cat|head|tail|type|more) (?:/|\.\./|~|c:).{0,60}|dir c:.{0,40}|find / .{0,40}|(?:wget|curl) .{0,60}|n?cat? -.{0,60}|(?:ba|z|da)?sh -[ci].{0,60}|powershell\b.{0,60}|cmd(?:\.exe)? /c.{0,60}|python3? -c.{0,60}|perl -e.{0,60}|chmod [+0-7]\S{0,8} \S.{0,40}|rm -.{0,40})(?:\s*$|\s*[;|&<>])")
SOFT = re.compile(r"(?i)(?:ls|cat|find|dir|type|chmod|pwd|ps|echo|net|wget|curl)(?:\s|[;|&]|$)")
CALLS, SEARCH = {"cmd", "exec", "command", "execute", "shell", "system", "run", "runcmd", "c"}, {"q", "s", "search", "query", "term", "keyword", "keywords", "text", "title"}
def shell_command(query):
    """(command, sure) if a parameter holds a command for a shell. A field for a search does not count, and "id" only behind a name such as cmd: sort=id is ordinary"""
    soft = None
    for p in [x for x in query[:20000].split("&") if x][:300]:
        k, eq, v = p.partition("="); k, v = (k.lower(), v) if eq else ("", k); v = unquote_plus(v[:600]).strip()
        if k in SEARCH or not v: continue
        if (m := SURE.match(v)) and (k in CALLS or not eq and "?" + v == "?" + query.strip() and m[1].lower() != "id" or m[1].lower() not in ("id", "hostname", "whoami", "uname", "ifconfig", "ipconfig", "systeminfo")): return m[1][:60], True
        if k in CALLS and SOFT.match(v): soft = soft or (v[:60], False)
    return soft
KINDS = [("the password file", re.compile(r"/etc/(shadow|passwd)")), (".env files", re.compile(r"\.env\b")), ("SSH keys", re.compile(r"\.ssh/|id_rsa|id_ed25519")), ("cloud keys", re.compile(r"\.aws/|AKIA|aws_secret|gcloud|\.azure", re.I)), ("container keys", re.compile(r"\.kube/|serviceaccount/token|\.docker/config")), ("saved logins", re.compile(r"\.pgpass|\.my\.cnf|\.netrc|wp-config|\.git-credentials"))]
UPLOAD, IDIOM = "Program file in an upload folder gave an answer", "Shell command written in the style of an AI agent"
def family(a):
    for n, p in (("curl", "^curl/"), ("Python", "(?i)^python|aiohttp"), ("Go", "^Go-http"), ("a bare Mozilla/5.0", "^Mozilla/5\\.0$"), ("Node", "^(node|axios/|node-fetch)"), ("a browser without a window", "(?i)headless")):
        if re.search(p, a): return n
    return "a browser" if a.startswith("Mozilla/") else ""
family = functools.lru_cache(5000)(family)
@functools.lru_cache(100000)
def household(ip):
    """One visitor. With IPv6 everybody owns a whole /64 and can take a new address for each request"""
    try: a = ipaddress.ip_address(ip)
    except ValueError: return ip
    if a.version == 4: return ip
    return str(a.ipv4_mapped) if a.ipv4_mapped else str(ipaddress.ip_network(f"{a}/64", strict=False))
def program(command):
    """The name of the program in a command. Not NAME=value in front of it: this can be a password"""
    command = re.sub(r"^\s*(?:(?:sudo|env|export)\s+)?(?:[A-Za-z_]\w*=(?:'[^']*'|\"[^\"]*\"|\S*)\s*)+", "", command[:5000])
    for w in command.split():
        if re.match(r"[A-Za-z_]\w*=", w) or w in ("sudo", "env", "nohup", "time"): continue
        return w.split("/")[-1] if not re.search(r"[=:@]", w) else "?"
    return "?"
def has(v, words): return any(x in v for x in words)
def quick(rule, condition):
    """The same answer as Rule.match(), but prepared once, and each value of a field is looked at only once. tests/test_check_logs.py compares both on all cases of the kit."""
    def one(mods, want):
        want = want if isinstance(want, list) else [want]
        if "re" in mods or "all" in mods or not all(isinstance(x, (str, int, float)) for x in want): return lambda v: (all if "all" in mods else any)(_one(v, mods, x) for x in want)
        low = tuple(str(x).lower() for x in want)
        if "contains" in mods: return lambda v: has(str(v).lower(), low)
        if "startswith" in mods: return lambda v: str(v).lower().startswith(low)
        if "endswith" in mods: return lambda v: str(v).lower().endswith(low)
        return lambda v: any(_one(v, mods, x) for x in want)
    parts = {}
    for name, sel in rule.sel.items():
        parts[name] = []
        for k, want in sel.items():
            f, *m = k.split("|"); w = want if isinstance(want, list) else [want]; whole = "all" in m
            parts[name].append((f, functools.lru_cache(20000)(one([x for x in m if x != "all"], want)) if not whole else (lambda v, m=m, w=w: all(_one(v, m, x) for x in w))))
    test = eval("lambda S: " + re.sub(r"\b(?!and\b|or\b|not\b)([a-z]\w*)\b", r"S('\1')", condition), {"__builtins__": {}})
    def match(e):
        def S(name):
            for f, t in parts[name]:
                if f not in e: return False
                v = e[f]
                if not (any(map(t, v)) if isinstance(v, list) else t(v)): return False
            return True
        return bool(test(S))
    return match
COMMANDS = {"Shell command with two or more section labels", "Offensive security tool started", "Command searches the disk for keys and passwords", IDIOM, "Protection switched off on a Linux server", "Firewall rules or address blocks removed by hand", "AI command-line tool started with approvals switched off", "False entry written into the log of logins or of the protection", "Command reads the settings and keys of a running program", "Shell opens a network connection by itself", "Command searches the disk for ways to become root"}
@functools.lru_cache(1)
def rules():
    """{group of logs: [(name, rule)]}. The file is written by tools/build_sigma.py from the same source as all other rules"""
    out = C.defaultdict(list)
    for r in json.load(open(RULES, encoding="utf-8")): out[{"web": "web", "host": "host", "cloud": "cloud", "network": "alarm"}.get(r["group"], "")].append((r["title"], quick(Rule(r["title"], det=r["detection"]), r["detection"]["condition"])))
    out["command"] = [x for x in out["host"] if x[0] in COMMANDS]; return out
def refused(e):
    """Did the cloud say no?"""
    code = e.get("responseStatus.code") or e.get("properties.statusCode") or e.get("resultSignature") or ""
    return bool(e.get("errorCode")) or bool(re.match(r"[45]\d\d$|Forbidden|Unauthorized", str(code))) or str(e.get("resultType", "")).lower() in ("failure", "failed")
def new_box(): return {"n": 0, "bad": 0, "missing": set(), "no": 0, "page": 0, "yes": 0, "calls": 0, "tokens": 0, "families": set(), "codes": set(), "ok": set(), "refused": set(), "writes": 0, "docs": 0, "nums": set()}
def log_family(path):
    """Only conventional rotations of the same file share its source scope."""
    path = os.path.abspath(path)
    return re.sub(r"(?<=\.log)\.\d+$|(?<=/secure)\.\d+$", "", re.sub(r"\.(?:gz|bz2|xz)$", "", path))

def log_scope(kind, family, event):
    if kind in ("web", "ssh", "command", "alarm"):
        site = event.get("_site")
        return family, site.lower() if isinstance(site, str) else ""
    if kind == "cloud" and "eventSource" in event:
        return "AWS", str(event.get("userIdentity.accountId") or event.get("recipientAccountId") or "")
    if kind == "cloud":
        # Local files supply the scope when the event does not identify the tenant or cluster.
        return family, ""
    return "", ""

def part(job):
    """(path, number of the first line, lines, state, since, addresses to leave out, paths to leave out) -> tables"""
    path, start, lines, state, since, ignore, mypaths = job; R = rules(); seen = {}; family_path = log_family(path); net = [ipaddress.ip_network(x, strict=False) for x in ignore]
    who, box, sizes, files, n, first, last, unread, root = {}, {}, C.defaultdict(set), {}, C.Counter(), None, None, {}, C.defaultdict(set)
    @functools.lru_cache(100000)
    def mine(ip):
        try: a = ipaddress.ip_address(ip)
        except ValueError: return False
        return any(a in x for x in net if x.version == a.version)
    def hits(kind, e):
        key = (kind, *map(str, e.values())) if kind == "web" else None; h = seen.get(key)
        if h is None:
            h = [t for t, match in R[kind] if match(e)]
            if kind == "web":
                for x in forms(e["cs-uri-stem"])[1:]: h += [t for t, match in R[kind] if t not in h and match({**e, "cs-uri-stem": x})]  # x.ph%70 is x.php for the server
            if key and len(seen) < 300000: seen[key] = h
        return h
    at = [start]
    def counted():  # the number of the line for messages
        for i, l in enumerate(lines): at[0] = start + i; yield l
    for x in parse(path, counted(), {**state, "at": start}):
        if x[0] == "-": n["-"] += 1; continue
        if x[0] == "?": u = unread.setdefault(path, [0, at[0], x[1]]); u[0] += 1; continue
        try:
            kind, ip, t, e, size = x; n[kind] += 1; t = t if t and 0 < t < 4102444800 else None  # after the year 2100: unknown
            if since and t and t < since or mine(ip): continue
            if t: first, last = min(first or t, t), max(last or t, t)
            real, ip = ip, household(ip) if kind in ("web", "ssh", "alarm") else ip
            scope = log_scope(kind, family_path, e)
            w = who.get((kind, scope, ip))
            if w is None: w = who[kind, scope, ip] = {"n": 0, "first": t, "last": t, "agents": C.Counter(), "hits": {}, "ips": set(), "files": {}, "ran": {}, "secret": {}, "others": C.Counter(), "evidence": {}}
            w["n"] += e.get("n", 1) if kind == "ssh" else 1
            if len(w["ips"]) < 1000: w["ips"].add(real)
            if t: w["first"], w["last"] = min(w["first"] or t, t), max(w["last"] or t, t)
            found = [] if kind == "ssh" else hits(kind, e); path_ = e.get("cs-uri-stem", ""); st = str(e.get("sc-status", "")); plain = as_served(path_) if kind == "web" else ""; show = shown_path(as_served(path_) if "//" in path_ or "/./" in path_ else path_)
            if kind == "web":
                cmd = shell_command(e["cs-uri-query"]) if e["cs-uri-query"] else None; up = next((x for x in (plain, *forms(path_)) if uploaded(x)), plain); folder = uploaded(up)
                if plain in mypaths: found = [f for f in found if f != UPLOAD]; cmd = None
                if UPLOAD in found:
                    f = w["files"].setdefault(show, [0, False, set(), up]) if len(w["files"]) < 200 or show in w["files"] else [0, False, set(), up]
                    f[0] += 1; f[1] = f[1] or bool(cmd and cmd[1]) or e["cs-method"] == "POST" and folder not in ("images", "img"); len(f[2]) < 6 and f[2].add(size)
                if folder and ((scope, show) in files or len(files) < 20000):
                    f = files.setdefault((scope, show), [None, None, set()])
                    if st[:1] == "2": f[0] = min(filter(None, (f[0], t)), default=None); len(f[2]) < 60 and f[2].add(ip)
                    elif st in ("404", "410"): f[1] = min(filter(None, (f[1], t)), default=None)
                if cmd and (show in w["ran"] or len(w["ran"]) < 50):
                    r = w["ran"].setdefault(show, [0, 0, set(), False]); r[0] += 1; r[3] = r[3] or cmd[1]
                    if st[:1] == "2": r[1] += 1; len(r[2]) < 20 and cmd[1] and r[2].add((cmd[0], size))
                if st == "200" and size not in ("0", "-"):
                    if plain == "/": len(root[scope]) < 50 and root[scope].add(size)
                    elif SECRET.search(plain) and len(w["secret"]) < 50: w["secret"][show] = size
            no = kind == "cloud" and refused(e)
            for title in found:
                h = w["hits"].setdefault(title, [0, [], 0]); h[0] += 1; h[2] += no
                place = (show, st, size) if kind == "web" else (clean(str(e.get("eventName") or e.get("operationName") or f"{e.get('verb', '')} {e.get('objectRef.resource', '')}".strip() or e.get("TargetFilename") or ("CommandLine" in e and program(str(e.get("typed") or e["CommandLine"]))) or e.get("Signature", "")), 60), "", None)
                if len(h[1]) < MOST and not any(p[0] == place[0] for p in h[1]): h[1].append(place)
            reason = "Matched detection" if found else ""
            if kind == "web":
                if e["cs-method"] == "POST" and LOGIN.search(plain):
                    reason = "Login endpoint response"
                elif st == "200" and SECRET.search(plain):
                    reason = "Response for a potentially sensitive path"
                elif cmd or UPLOAD in found:
                    reason = "Request associated with a possible web shell"
            elif kind == "ssh":
                reason = "SSH login accepted" if e["ok"] else "SSH login refused"
            if reason:
                evidence_key = (reason, st, show if reason == "Request associated with a possible web shell" else "")
                if evidence_key not in w["evidence"] and len(w["evidence"]) < MOST:
                    w["evidence"][evidence_key] = {"file": clean(path, 300), "line": at[0], "time": t,
                                                    "reason": reason, "path": show or None, "status": st or None}
            if kind == "alarm" and not found and not e["Signature"].startswith(("SURICATA ", "AISOC")): w["others"][clean(e["Signature"], 70)] += 1
            elif kind == "web":
                a = e["cs-user-agent"]
                if len(w["agents"]) < 40 or a in w["agents"]: w["agents"][a[:300]] += 1
                if st == "200" and size not in (None, "-", "0") and len(sizes[scope, size]) < 30: sizes[scope, size].add(show)
                b = box.get(k := (scope, ip, int((t or 0) // 300)))
                if b is None: b = box[k] = new_box()
                b["n"] += 1
                if st[:1] in ("4", "5"):
                    b["bad"] += 1; b["codes"].add(st)
                    if len(b["missing"]) < 200: b["missing"].add(show)
                if len(b["ok"]) < 500: b["ok" if st[:1] == "2" else "refused"].add(show)
                if f := family(a): b["families"].add(f)
                if f != "a browser" and st[:1] == "2" and e["cs-method"] == "GET" and len(b["nums"]) < 200 and (page := record(plain)): b["nums"].add(page)
                if e["cs-method"] in ("POST", "PUT", "PATCH", "DELETE"): b["writes"] += 1
                if e["cs-method"] == "POST":
                    if LOGIN.search(plain):  # 200 at a form: the form came again, so the password was wrong. 200 at an API: it was right
                        if st in ("400", "401", "403", "422", "423", "429"): b["no"] += 1
                        elif st == "200" and not API.search(plain) and "json" not in str(e.get("cs-content-type", "")): b["page"] += 1
                        elif st[:1] in ("2", "3"): b["yes"] += 1
                    elif TOKEN.search(plain): b["tokens"] += st in ("400", "401", "403", "429")
                    elif plain.endswith("/xmlrpc.php"): b["calls"] += 1
                if DOCS.search(plain): b["docs"] += 1
            elif kind == "ssh":
                b = box.setdefault((scope, ip, "ssh"), {"wrong": [], "names": set(), "good": []})
                if e["ok"]: len(b["good"]) < 1000 and b["good"].append((t or 0, e["user"], e["how"]))
                else: b["wrong"].append((t or 0, e["n"])); len(b["names"]) < 500 and b["names"].add(e["user"])
            elif kind in ("host", "command"):
                c = str(e.get("typed") or e.get("CommandLine", "")); b = box.setdefault((scope, ip, "commands"), {"kinds": set(), "style": [], "long": set()})
                if len(c) > PIECE and len(b["long"]) < 100: b["long"].add(len(c))
                b["kinds"] |= {k for k, p in KINDS if p.search(c)}; b["style"].append(c.strip()[-60:] if IDIOM in found else None)
                if len(b["style"]) > 20000: del b["style"][:10000]
        except Exception as y: u = unread.setdefault(path, [0, at[0], f"odd value ({y.__class__.__name__})"]); u[0] += 1
    edge = {int((first or 0) // 300), int((last or 0) // 300)}
    box = {k: b for k, b in box.items() if not isinstance(k[2], int) or k[2] in edge or b["bad"] >= 5 or b["no"] + b["page"] + b["yes"] or b["calls"] >= 20 or b["tokens"] >= 20 or len(b["families"]) > 1 or b["writes"] >= 3 or b["docs"] or len(b["nums"]) >= 5}
    return who, box, {s: p for s, p in sizes.items() if len(p) > 3}, files, n, first, last, unread, root
low = lambda *x: min(filter(None, x), default=None)
high = lambda *x: max(filter(None, x), default=None)
def fresh(): return {"who": {}, "box": {}, "sizes": C.defaultdict(set), "files": {}, "n": C.Counter(), "first": None, "last": None, "unread": {}, "root": C.defaultdict(set)}
def add(total, new):
    who, box, sizes, files, n, first, last, unread, root = new; W, B, S, F, U = total["who"], total["box"], total["sizes"], total["files"], total["unread"]; total["n"].update(n)
    for scope, values in root.items(): total["root"][scope] |= values
    for k, w in who.items():
        x = W.get(k)
        if x is None: W[k] = w; continue
        x["n"] += w["n"]; x["agents"].update(w["agents"]); x["first"], x["last"] = low(x["first"], w["first"]), high(x["last"], w["last"]); x["others"].update(w["others"])
        if len(x["ips"]) < 1000: x["ips"] |= w["ips"]
        for t, (c, p, no) in w["hits"].items(): y = x["hits"].setdefault(t, [0, [], 0]); y[0] += c; y[2] += no; y[1] += [z for z in p if not any(z[0] == q[0] for q in y[1])][:MOST - len(y[1])]
        for f, (c, strong, z, plain) in w["files"].items(): y = x["files"].setdefault(f, [0, False, set(), plain]); y[0] += c; y[1] = y[1] or strong; y[2] |= z
        for f, (c, good, z, sure) in w["ran"].items(): y = x["ran"].setdefault(f, [0, 0, set(), False]); y[0] += c; y[1] += good; y[2] |= z; y[3] = y[3] or sure
        x["secret"].update(w["secret"])
        for key, event in w["evidence"].items():
            if len(x["evidence"]) < MOST: x["evidence"].setdefault(key, event)
    for k, b in box.items():
        x = B.get(k)
        if x is None: B[k] = b; continue
        for f, v in b.items(): x[f] = x[f] | v if isinstance(v, set) else x[f] + v
    for s, p in sizes.items(): S[s] |= p
    for f, (good, gone, z) in files.items(): y = F.setdefault(f, [None, None, set()]); y[0], y[1] = low(y[0], good), low(y[1], gone); y[2] |= z
    for f, (c, line, why) in unread.items(): y = U.setdefault(f, [0, line, why]); y[0] += c
    total["first"], total["last"] = low(total["first"], first), high(total["last"], last)

# ---------- 3. the answer
IN, ATTACK, LOOK, WEAK = 3, 2, 1, 0
SAYS = {3: "SOMEBODY PROBABLY GOT IN", 2: "ATTACK", 1: "LOOK AT THIS", 0: "WEAK SIGN"}
AI_SIGNS = {"AI attack framework names itself in the user agent": "it names itself as an AI attack tool", "Marker string of an AI attack framework in a request": "a test text of an AI attack tool", "Shortened Chrome version in the browser name, as AI models write it": "a browser name in the short form that AI models write", "Shell command with two or more section labels": "commands with section labels, as AI agents write them"}
LOGGED_IN = ("Successful login by a script client", "Successful login by a program that calls itself a browser")
SHORT = "Shortened Chrome version in the browser name, as AI models write it"
NAMES = {"Security scanner names itself", SHORT, "Old browser name that Strix and Shannon also use", "Remote-controlled browser visits the website", "Remote-controlled browser was refused by the website", "Field too long for the rules: somebody may hide something in it"}  # a name proves little
PAYLOAD = {"Attack payload sent by a scripting client", "Attack text in a web address was not refused", "Attack text in the name of the browser"}
QUOTE = "Application broke at a quote mark: probably a hole for database attacks"
GIVES = {"Script client read files that are usually not public", "Attack text in a web address was not refused", "Program read a list of users", "Request for a decoy path nobody should know"}
RUNNING = {"A database service started a shell", "Program started from memory or under the name of a kernel process", "ARTEX sandbox command wrapper or runner", "Cairn or CyberStrikeAI component on a host", "PentAGI command wrapper", "Strix or Shannon running on a host"}  # Falco saw it on this server: somebody is inside
RIGHTS = {"AWS key asked for the rights of all accounts", "AWS key tried the administrator role of the whole organisation", "Account of a Kubernetes application asked for the list of its rights"}
@functools.lru_cache(1)
def advice():
    """{title: (first check, containment)} from the playbook"""
    out = {}
    for l in open(PLAYBOOK, encoding="utf-8"):
        c = [x.strip() for x in l.strip().strip("|").split("|")]
        if l.startswith("|") and len(c) >= 5:
            for t in (c[0], *c[0].split("; ")): out.setdefault(t.removesuffix(" (Splunk)"), (c[-2], c[-1]))  # some rows stand for several alerts
    return out
def times(n): return "once" if n == 1 else f"{n:,} times"
def proxies(total):
    """Likely proxy addresses, judged independently for each web log source."""
    by_scope = C.defaultdict(dict)
    for (kind, scope, ip), w in total["who"].items():
        if kind == "web":
            by_scope[scope][ip] = w
    result = {}
    for scope, clients in by_scope.items():
        count = sum(w["n"] for w in clients.values())
        ip = max(clients, key=lambda key: clients[key]["n"])
        candidate = ip.split("/")[0]
        if count >= 100 and plain_ip(candidate) and inside(candidate) and clients[ip]["n"] > .5 * count and len(clients[ip]["agents"]) >= 15:
            result[scope] = ip
    return result

def proxy(total):
    return next(iter(proxies(total).values()), None)

def guessed(five, browsers):
    """(level, sentence) for logins at a website. Only the answers tell a guess from an office: many refusals, then few logins that worked"""
    out = []; no, page, yes = (sum(b[k] for _, b in five) for k in ("no", "page", "yes")); most = {k: max((b[k] for _, b in five), default=0) for k in ("no", "page", "yes", "calls", "tokens")}; box = dict(five)
    if most["no"] >= 10 or most["page"] >= 10: out.append((ATTACK if max(most["no"], most["page"]) >= 200 or (most["no"] >= 20 or most["page"] >= 30) and browsers < max(most["no"], most["page"]) / 3 else LOOK, f"Guessed passwords: {max(most['no'], most['page'])} wrong logins in 5 minutes, {no + page:,} in all"))
    elif most["yes"] >= 10: out.append((ATTACK if most["yes"] >= 100 and browsers < most["yes"] / 3 else LOOK, f"Many logins: {most['yes']} in 5 minutes, and all got the same kind of answer. An office behind one address, or a program that guesses passwords"))
    if most["calls"] >= 100: out.append((ATTACK if most["calls"] >= 300 else LOOK, f"Guessed passwords over xmlrpc.php: {most['calls']} calls in 5 minutes"))
    if most["tokens"] >= 50: out.append((LOOK, f"Asked for a login token with a wrong key: {most['tokens']} times in 5 minutes. A broken app, or a program that guesses"))
    came = 0
    for k, b in five:
        if not b["yes"]: continue
        hour = [box[i] for i in range(k - 12, k + 1) if i in box]; wrong, good = sum(x["no"] + x["page"] for x in hour), sum(x["yes"] for x in hour)
        if wrong >= 15 and good <= max(2, min(20, wrong // 10)): came += b["yes"]
    if came: out.append((IN, f"After many wrong logins, {came} looked successful") if came <= 100 else (ATTACK, f"{came:,} of the logins got another answer than the rest. Look at these: did one of them work?"))
    return out
def shells(w, files, same, many):
    """Files in folders for uploads that gave an answer: [(level, path)], and the ones that look like a part of the website"""
    out, own = [], []
    rare = sum(1 for f, (g, _, c) in files.items() if g and len(c) < 5)  # many different programs that nearly nobody calls: somebody puts them there
    for f, (n, strong, sizes, plain) in w["files"].items():
        good, gone, callers = files.get(f, (None, None, set())); full = any(s not in ("0", "-") for s in sizes); up = uploaded(plain); new = gone and good and gone < good
        if many or sizes and all(s in same for s in sizes): out.append((ATTACK if many else LOOK, f, n)); continue  # this website answers 200 to every name, so it proves nothing
        if strong and full or full and up and (up not in ("images", "img") or new or rare >= 5) and len(callers) < 50 and not re.search(r"/attachments/(?:download/)?\d+/", plain): out.append((IN, f, n))
        elif not full: out.append((ATTACK if strong else LOOK, f, n))
        elif len(callers) >= 5: own.append(f)
        else: out.append((LOOK, f, n))
    return out, own
def judge(total):
    levels = {r["title"]: r["level"] for r in json.load(open(RULES, encoding="utf-8"))}
    boxes, same_sizes, site_files = C.defaultdict(list), C.defaultdict(set), C.defaultdict(dict)
    out = []
    mine = C.Counter()
    fronts = proxies(total)
    for (scope, size), paths in total["sizes"].items():
        if len(paths) >= 15: same_sizes[scope].add(size)
    for (scope, path), details in total["files"].items(): site_files[scope][path] = details
    for (scope, ip, w), b in total["box"].items(): boxes[scope, ip, w if isinstance(w, str) else "web"].append((w, b))
    for (kind, scope, ip), w in total["who"].items():
        front, same = fronts.get(scope), same_sizes[scope]
        did, got, ai, level, hits = [], [], [], None, w["hits"]; big = {t for t in hits if levels.get(t) in ("high", "medium") and t not in NAMES}
        def say(n, text, of=None): nonlocal level; did.append((n, text, of)); level = max(level if level is not None else -1, n)
        payloads = sum(hits[t][0] for t in PAYLOAD if t in hits); quotes = hits.get(QUOTE, (0,))[0]
        for t, (n, places, no) in sorted(hits.items(), key=lambda x: -x[1][0]):
            real = [p for p in places if p[0] != "/" and not (p[2] is not None and p[2] in same)]; lv = levels.get(t, "low"); more = len(big - {t}); names = f" ({', '.join(sorted({p[0] for p in places})[:4])})"
            if t in AI_SIGNS: ai.append(AI_SIGNS[t])
            if t == IDIOM: continue
            if t in GIVES: got += [p for p in real if p[1][:1] == "2"]
            if kind == "web" and t == UPLOAD:
                found, own = shells(w, site_files[scope], same, len(w["files"]) >= MOST); mine.update((scope, f) for f in own)
                for l in sorted({l for l, *_ in found}, reverse=True): say(l, {IN: f"{t}: {times(sum(n for x, _, n in found if x == l))}", ATTACK: "Asked for many program files in folders for uploads. This website answers every name", LOOK: "A program file in a folder for pictures or uploads answered. Is it yours?"}[l] + ("" if l == ATTACK else f" ({', '.join(f for x, f, _ in found if x == l)[:120]})"), t)
                continue
            if kind == "cloud":
                bad = "" if not no else ", all refused" if no == n else f", {no} of them refused"
                say(LOOK if lv == "low" else ATTACK if n >= 3 or more else LOOK, f"{t}: {times(n)}{bad}{names}", t); continue
            if kind == "command": say(LOOK, f"{t}: {times(n)}{names}", t); continue
            if kind == "host" and lv == "high": say(IN if t in RUNNING else LOOK if t == "Protection switched off on a Linux server" and not more else ATTACK, f"{t}: {times(n)}{names}", t); continue
            if t == QUOTE: l = ATTACK if n >= 10 or n >= 3 and more else LOOK
            elif t in PAYLOAD: l = ATTACK if n >= 3 or more else LOOK
            elif t == SHORT or lv == "low": l = WEAK
            elif kind == "web" and all(HEALTH.search(p[0]) for p in places) and not more: l = WEAK  # your monitoring
            elif lv == "high": l = ATTACK
            elif t in NAMES: l = LOOK
            else: l = ATTACK if n >= 3 and (len(places) >= 3 or payloads >= 3) or payloads and more > 1 else LOOK
            say(l, f"{t}: {times(n)}{names if kind != 'web' else ''}", t)
        ok = {t for t in big if hits[t][2] < hits[t][0]}
        if kind == "cloud" and ok & RIGHTS and (len(ok) >= 3 or any(levels.get(t) == "high" for t in ok - RIGHTS)): say(IN, "Several steps of an attack with one key: it looked at its rights, and then it used them")
        elif kind == "cloud" and len(ok) >= 3: say(IN if any("switched off" in t for t in ok) else ATTACK, f"{len(ok)} different steps with one key that attackers take too. Your own program for the setup of the cloud does this as well")
        if kind == "command" and len(big) >= 3: say(ATTACK, "Several kinds of attack commands in one history")
        if w["others"]: say(LOOK, "Alerts of other Suricata rules: " + ", ".join(f"{t} ({times(n)})" for t, n in w["others"].most_common(3)))
        if kind == "web":
            five = boxes.get((scope, ip, "web"), []); hour = C.defaultdict(lambda: {"n": 0, "codes": set(), "ok": set(), "refused": set(), "writes": 0, "docs": 0, "families": set()})
            for k, b in five:
                x = hour[k // 12]; x["n"] += b["n"]; x["writes"] += b["writes"]; x["docs"] += b["docs"]
                for f in ("codes", "ok", "refused", "families"): x[f] |= b[f]
            browser = any(a.startswith(("Mozilla/5.0 (", "Mozilla/4.0 (")) and "Headless" not in a for a in w["agents"])
            open_ = {f: z for f, z in w["secret"].items() if z not in same and z not in total["root"][scope]}
            if open_: say(ATTACK if len(open_) >= 3 else LOOK, f"HTTP 200 for potentially sensitive paths: {', '.join(list(open_)[:4])}"); got += [(f, "200", z) for f, z in open_.items()]
            for f, (n, good, z, sure) in w["ran"].items():
                if not sure:
                    if good: say(WEAK if re.search(r"(?i)elfinder|connector|file-?manager", f) else LOOK, f"Words that can be shell commands went to a page: {f}, {times(n)}")
                    continue
                ways, sizes = {c for c, _ in z}, {s for _, s in z if s not in same}
                if good and len(ways) >= 2 and len(sizes) >= 2 and ENDS.search(f): say(IN, f"A page ran shell commands: {f}, {len(ways)} different commands with different answers")
                elif good: say(ATTACK, f"Sent shell commands to a page, and it answered: {f}, {times(good)}")
                else: say(ATTACK if n >= 3 else LOOK, f"Sent shell commands to a page that did not answer: {f}, {times(n)}")
            miss = max((b["missing"] for _, b in five if b["bad"] >= .7 * b["n"]), key=len, default=set())
            if len(miss) >= 30: say(ATTACK if sum(bool(SCANNED.search(p) and not STATIC.search(p) or uploaded(p)) for p in miss) >= 10 or payloads >= 3 else LOOK, f"Guessed names of pages: {len(miss)}{' or more' if len(miss) >= 200 else ''} different ones in 5 minutes that do not exist")
            for n, text in guessed(five, sum(a.startswith("Mozilla/5.0 (") for a in w["agents"])): say(min(n, LOOK) if ip == front else ATTACK if n == LOOK and payloads >= 3 else n, text)
            row = {k: b["nums"] for k, b in five}; read = max((row[k] | row.get(k + 1, set()) for k in row), key=len, default=set())
            if len(read) >= 10 and ip != front: say(LOOK, f"A program read {len(read)}{' or more' if len(read) >= 200 else ''} different pages with a number in 10 minutes, so perhaps the records of others: {', '.join(shown_path(x) for x in sorted(read, key=lambda x: (len(x), x))[:4])}")
            came = sum(hits[t][0] for t in LOGGED_IN if t in hits)
            if came and (payloads >= 3 or quotes >= 10) and ip != front: say(IN, f"HTTP responses looked like successful logins: {times(came)}")
            fam = max((sorted(x["families"]) for x in hour.values()), key=len, default=[])
            if ip != front and (len(fam) >= 3 or len(fam) == 2 and level is not None and level > WEAK): ai.append("several kinds of programs from one address: " + ", ".join(fam))
            for x in hour.values():
                if x["n"] >= 5 and (len(x["codes"]) >= 3) + bool(x["ok"] & x["refused"]) + (x["writes"] >= 3) + (x["docs"] > 0) >= 3 and not (browser and len(x["families"]) < 2): say(LOOK if payloads or big else WEAK, "Behaves like a program that adapts: it reads the answers, changes its requests and tries again"); break
        elif kind == "ssh":
            for _, b in boxes.get((scope, ip, "ssh"), []):
                wrong = sorted(b["wrong"]); total_ = sum(n for _, n in wrong); T = [t for t, _ in wrong]; sums = [0, *itertools.accumulate(n for _, n in wrong)]
                between = lambda a, z: sums[bisect.bisect_right(T, z)] - sums[bisect.bisect_left(T, a)]
                day = max((between(t, t + 86400) for t in T[::max(1, len(T) // 2000)]), default=0)
                if day >= 10: say(ATTACK if day >= 50 or total_ >= 50 and len(b["names"]) >= 5 else LOOK, f"Guessed SSH passwords: {total_:,} wrong logins for {len(b['names'])} account name{'s' * (len(b['names']) != 1)}")
                late = sorted((t, u) for t, u, how in b["good"] if how in ("password", "keyboard-interactive") and (between(t - 3600, t) >= 15 and sum(t - 3600 <= g[0] <= t for g in b["good"]) <= max(2, between(t - 3600, t) // 5) or between(t - 86400, t) >= 50 and len(b["names"]) >= 5))
                if late: say(IN, f"Then a login with a password worked: account {clean(late[0][1], 40)}, {shown(late[0][0])}")
        elif kind in ("host", "command"):
            for _, b in boxes.get((scope, ip, "commands"), []):
                if b["long"]: say(LOOK, f"Very long commands: {len(b['long'])}, the longest with {max(b['long']):,} signs. Somebody can hide something in such a line, so read it by hand")
                if len(b["kinds"]) >= 3 and hits: say(ATTACK, "Looked for several kinds of secrets: " + ", ".join(sorted(b["kinds"])))
                if any(len(set(b["style"][i:i + 10]) - {None}) >= 4 for i in range(max(1, len(b["style"]) - 9))): ai.append("commands in the style of an AI agent, one after the other"); say(LOOK, "An AI agent, honest or not, probably typed commands here")
        if level is None: continue
        best = {t: n for n, _, t in did if t}; name = ip if "/" not in ip or kind not in ("web", "ssh", "alarm") else next(iter(w["ips"])) if len(w["ips"]) == 1 else f"{ip} ({len(w['ips']):,}{' or more' if len(w['ips']) >= 1000 else ''} addresses)"
        out.append({"level": level, "kind": kind, "who": name, "source": clean(scope[0], 300), "site": clean(scope[1], 160), "evidence": list(w["evidence"].values()), "requests": w["n"], "first": w["first"], "last": w["last"], "did": [t for _, t, _ in sorted(did, key=lambda x: -x[0])], "got": [{"path": a, "status": b, "bytes": c} for a, b, c in {p[0]: p for p in reversed(got)}.values()], "ai": ai, "titles": sorted((t for t in best if t in advice()), key=lambda t: (-best[t], -{"high": 3, "medium": 2}.get(levels.get(t), 0)))})
    # Combine repeated reports of a possible web shell only within a single log scope.
    repeated = C.defaultdict(list)
    for finding in out:
        if finding["kind"] == "web" and finding["level"] == IN and len(finding["did"]) == 1 and finding["did"][0].startswith(UPLOAD):
            repeated[finding["source"], finding["site"]].append(finding)
    for (source, site), callers in repeated.items():
        if len(callers) < 4:
            continue
        paths = C.defaultdict(set)
        for finding in callers:
            for event in finding["evidence"]:
                if event["path"] and str(event["status"]).startswith("2"):
                    paths[event["path"]].add(finding["who"])
        if not paths:
            continue
        out = [finding for finding in out if finding not in callers]
        out.append({"level": IN, "kind": "file", "source": source, "site": site,
                    "who": f"{len(paths)} program file{'s' if len(paths) != 1 else ''} in a folder for uploads or pictures gave answers to {len(callers)} addresses",
                    "requests": sum(finding["requests"] for finding in callers),
                    "first": low(*(finding["first"] for finding in callers)),
                    "last": high(*(finding["last"] for finding in callers)),
                    "did": [f"{path}: {len(ips)} address{'es' if len(ips) != 1 else ''}, for example {min(ips)}" for path, ips in sorted(paths.items())],
                    "got": [], "evidence": [event for finding in callers[:MOST] for event in finding["evidence"][:1]],
                    "ai": [], "titles": [UPLOAD]})
    for scope, f in mine: out.append({"level": LOOK, "kind": "file", "who": f, "requests": 0, "first": None, "last": None, "did": [f"A program in a folder for pictures, and {len(site_files[scope][f][2])}{' or more' * (len(site_files[scope][f][2]) >= 60)} visitors called it like a part of the website. Do you know it? Then: --ignore-path"], "got": [], "ai": [], "titles": [UPLOAD]})
    return sorted(out, key=lambda x: (-x["level"], -(x["last"] or 0)))
UTC = False
def shown(t): return "time unknown" if not t else time.strftime("%Y-%m-%d %H:%M", time.gmtime(t) if UTC else time.localtime(t))
WHAT = {"web": "request", "ssh": "login", "cloud": "call", "host": "event", "command": "command", "alarm": "alert"}
OWN = {"Guessed passwords": "Limit logins for each account and each address, and ask for a second factor: `docs/behaviour-block.md`", "Guessed SSH": "Allow SSH only with keys: `docs/ssh-inside.md`", "Guessed names": "Which of its requests got the answer 200? Close what need not be public: `docs/close-open-folders.md`", "Behaves like": "Look at all its requests in the order of time", "Many logins": "Is it your office or a partner? Then leave it out: --ignore ADDRESS", "Alerts of other": "Look up the alert in the rule set that it comes from", "Sent shell": "Open the page yourself. Is it yours? If not, treat it like a web shell: `protect/playbook.md`, section 4", "A page ran": "Take the server off the network, but do not switch it off. Save evidence first: `protect/playbook.md`, section 4"}
def report(found, total, all_, skipped, out=print):
    n = total["n"]; words = {"web": "requests", "ssh": "SSH logins", "cloud": "calls in the cloud", "host": "events of Falco", "command": "commands", "alarm": "alerts of Suricata"}; bad = total["unread"]
    out(f"Read {', '.join(f'{n[k]:,} {w}' for k, w in words.items() if n[k])}. From {shown(total['first'])} to {shown(total['last'])}{' UTC' if UTC else ''}.\n"); show = [x for x in found if x["level"] > WEAK or all_]; rest = len(found) - len(show)
    if bad or skipped:
        out("NOT EVERYTHING COULD BE READ. An attack in these lines would not be seen here:"); [out(f"   - {short(f)}: {c:,} line{'s' * (c > 1)}, the first is line {line:,} ({why})") for f, (c, line, why) in sorted(bad.items(), key=lambda x: -x[1][0])[:12]]; [out(f"   - {short(f)}: {why}") for f, why in skipped[:12]]
        if len(bad) > 12 or len(skipped) > 12: out("   - and more: --json shows all")
        out("")
    for (source, site), ip in proxies(total).items():
        out(f"NOTE: most requests in {short(source)}{f' ({clean(site)})' if site else ''} come from {ip}. This is probably your own proxy. Verify the client address in the web server log.\n")
    if not show: out("NOTHING FOUND that looks like an attack" + (" in the lines that it could read." if bad or skipped else ".") + (f" {rest} addresses or accounts have single weak signs: --all shows them." if rest else "") + "\nThis is no proof: a web log does not hold what somebody sent in a form.")
    for i, x in enumerate(show[:40], 1):
        k = WHAT.get(x["kind"]); out(f"{i}. {SAYS[x['level']]}: {x['who']}" + (f", {x['requests']:,} {k}{'s' if x['requests'] > 1 else ''}" if k else "") + (f", {shown(x['first'])} to {shown(x['last'])}" if x["first"] else ""))
        for d in x["did"][:8]: out(f"   - {d}")
        if x.get("source"): out(f"   Source: {short(x['source'])}" + (f" ({x['site']})" if x.get("site") else ""))
        for event in x.get("evidence", [])[:4]:
            status = f" (HTTP {event['status']})" if event["status"] else ""
            out(f"   Evidence: {short(event['file'])}:{event['line']} {event['reason']}{status}")
        if x["got"]: out("   Web responses to verify: " + ", ".join(f"{g['path']}" + (f" ({g['bytes']} bytes)" if g["bytes"] not in (None, "-") else "") for g in x["got"][:5]))
        if x["ai"]: out("   Signs of an AI agent, no proof: " + "; ".join(x["ai"][:4]))
        tip = next((v for d in x["did"] for k_, v in OWN.items() if d.startswith(k_)), None)
        if tip and (not x["titles"] or x["did"][0].startswith(tuple(OWN))): out(f"   What to do: {tip}")
        elif x["titles"]: out(f"   First check: {advice()[x['titles'][0]][0]}\n   What to do: {advice()[x['titles'][0]][1]}")
        out("")
    if len(show) > 40: out(f"... and {len(show) - 40} more. --json shows all.\n")
    if show: out("The playbook has one row for each alert: protect/playbook.md. Before you clean anything, save the evidence: section 4.")
NO_LOG = re.compile(r"\.(sqlite3?|db|pcap\d*|png|jpe?g|gif|ico|svg|html?|css|js|py|sh|conf|md)$|(^|/)(wtmp|btmp|lastlog|faillog|dpkg\.log|alternatives\.log|bootstrap\.log|fontconfig\.log)[\w.-]*$|^/var/log/apt/")
PACKED = re.compile(r"\.(zst|zip|tar|tgz|7z|rar|lz4|journal)$|\.tar\.\w+$")
def files(paths):
    """(files to read, [(file, why not)]). It follows no links inside a folder: who may write there could lead it to other files, or in a circle"""
    out, skipped = [], []
    def one(p, named):
        if os.path.islink(p) and not named: return skipped.append((p, "a link, not followed. Name the file itself if you need it"))
        if not stat.S_ISREG(os.stat(p).st_mode): return skipped.append((p, "not an ordinary file")) if named else None
        if PACKED.search(p): return skipped.append((p, "a form that this program cannot unpack" if not p.endswith(".journal") else "the journal of systemd. Write it as text first: journalctl -u ssh > ssh.log"))
        if named or not NO_LOG.search(p): out.append(p)
    for p in paths:
        try:
            if os.path.isdir(p):
                for d, ds, fs in os.walk(p, onerror=lambda x: skipped.append((x.filename, "cannot be opened. With sudo it may work"))):
                    ds.sort(); skipped.extend((os.path.join(d, x), "a link to a folder, not followed") for x in ds if os.path.islink(os.path.join(d, x))); [one(os.path.join(d, f), False) for f in sorted(fs)]
            elif os.path.exists(p): one(p, True)
            else: skipped.append((p, "no such file"))
        except OSError as x: skipped.append((p, f"{x.__class__.__name__}"))
    return list(dict.fromkeys(out)), skipped
def jobs(paths, since, ignore, mypaths, skipped, size=BLOCK):
    for p in paths:
        state, block, signs, start, at = {}, [], 0, 1, 0
        try:
            for l in lines_of(p):
                block.append(l); signs += len(l); at += 1
                if len(block) >= size or signs >= SIGNS:
                    yield p, start, block, dict(state), since, ignore, mypaths
                    for x in block:
                        if x.startswith("#Fields:") and not REQUEST.search(x): state = {"iis": x.split()[1:]}
                    block, signs, start = [], 0, at + 1
        except (OSError, EOFError, UnicodeError, lzma.LZMAError, TooBig, MemoryError, ValueError) as x: skipped.append((p, f"{'line ' + format(at + 1, ',') + ' and the rest: ' if at else ''}{x if isinstance(x, TooBig) else 'no permission. With sudo it may work' if isinstance(x, PermissionError) else 'broken or cut off, ' + x.__class__.__name__}"))
        if block: yield p, start, block, dict(state), since, ignore, mypaths
def newest(path):
    """The newest time in the last lines"""
    try: return max((x[2] for x in parse(path, C.deque(lines_of(path), 200), {"at": 2}) if len(x) > 2 and x[2] and x[2] < time.time() + 86400), default=0)  # not a time that lies in the future: anybody can write one into a history
    except (OSError, EOFError, UnicodeError, lzma.LZMAError, TooBig, MemoryError, ValueError): return 0
def main(argv=None, out=print):
    global UTC
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("paths", nargs="+"); a.add_argument("--days", type=float); a.add_argument("--ignore", default=""); a.add_argument("--ignore-path", default=""); [a.add_argument(x, action="store_true") for x in ("--all", "--json", "--utc")]; a = a.parse_args(argv); UTC = a.utc
    ignore, mypaths = ([x.strip() for x in v.split(",") if x.strip()] for v in (a.ignore, a.ignore_path))
    try: [ipaddress.ip_network(x, strict=False) for x in ignore]
    except ValueError as x: print(f"--ignore: {clean(x)}", file=sys.stderr); return 4
    total = fresh(); since = None; F, skipped = files(a.paths)
    if a.days:  # count back from the newest line of the logs, not from today: these can be copies of an old server
        new = max(map(newest, [f for f in F if "_history" not in os.path.basename(f)] or F), default=0); since = new - a.days * 86400 if new else None
        if not new: print("--days: no line has a time that can be true. So everything is read", file=sys.stderr)
    todo = jobs(F, since, ignore, mypaths, skipped); some = list(itertools.islice(todo, 2))
    if len(some) < 2: [add(total, part(j)) for j in some]
    else:
        with Pool(min(8, os.cpu_count() or 1)) as pool:
            for r in pool.imap(part, itertools.chain(some, todo)): add(total, r)
    if not sum(v for k, v in total["n"].items() if k != "-"):
        if total["n"]["-"] and not total["unread"] and not skipped: out(json.dumps({"read": {}, "not_read": [], "found": []}) if a.json else f"NOTHING TO JUDGE: {total['n']['-']:,} lines, but no request, no login and no command in them."); return 0
        print("NO ANSWER: no line in a form that this program knows. See the list at the top: --help", file=sys.stderr); [print(f"  {short(f)}: {why}", file=sys.stderr) for f, why in [*skipped, *((f, f"line {l}: {w}") for f, (_, l, w) in total["unread"].items())][:12]]; return 4
    found = judge(total)
    if a.json: out(json.dumps({"read": {k: v for k, v in total["n"].items() if k != "-"}, "not_read": [{"file": clean(f, 300), "lines": c, "first": l, "why": w} for f, (c, l, w) in total["unread"].items()] + [{"file": clean(f, 300), "why": w} for f, w in skipped], "proxy": proxy(total), "from": total["first"], "to": total["last"], "found": [{**x, "says": SAYS[x["level"]]} for x in found if x["level"] > WEAK or a.all]}, indent=1))
    else: report(found, total, a.all, skipped, out)
    return max(max((x["level"] for x in found), default=0), 1 if total["unread"] or skipped else 0)
if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr): s.reconfigure(errors="replace")  # the window of Windows does not know every letter
    try: sys.exit(main())
    except BrokenPipeError: sys.stderr.close(); sys.exit(0)
    except (Exception, KeyboardInterrupt) as x: print(f"NO ANSWER: the program stopped with an error ({x.__class__.__name__}: {clean(x)}). Do not read this as \"nothing found\".", file=sys.stderr); sys.exit(4)
