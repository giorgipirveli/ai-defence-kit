#!/usr/bin/env python3
"""Which pages of YOUR website give password hashes, keys or e-mail addresses to everybody? Asks like a visitor without a login, and changes nothing.

  python3 tools/check_open_answers.py https://www.example.org                                   reads the start page and its scripts, and asks the addresses that stand there
  ... --log /var/log/nginx/ai.json.log                                                          also the addresses that were answered in this log (this kit's format, or the usual one of nginx and Apache)
  ... --paths list.txt                                                                          also your own list, one path in a line. Best: every address of your API
  ... --address 127.0.0.1                                                                       on the web server itself: fail2ban leaves this address alone, so the check is not blocked

Only GET, only this website, one request after the other. Addresses with words such as logout, delete or unsubscribe are left out. It prints addresses, names of fields and counts, never a value.
More: --except FILE (paths that you have checked, one in a line), --max 300 (requests), --pause 0.2 (seconds), --insecure (own certificate, only in a lab), --json
It ends with 0 if it found nothing, with 1 if it found something, and with 2 if it could not check. Use it only on websites that you are responsible for."""
import argparse, http.client, ipaddress, json, re, ssl, sys, time, urllib.parse
SIZE = 5_000_000; REFUSED = 4  # bytes read of one answer. Refusals before it stops: the fifth one would block this computer
SKIP = re.compile(r"(?i)log-?_?(?:out|off)|sign-?_?(?:out|off)|delete|remove|destroy|drop|reset|unsubscribe|cancel|confirm|activate|disable|shutdown|restart|purge|clear|revoke|approve|/pay(?:/|$)|checkout")
FILES = re.compile(r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp[34]|webm|pdf|zip|gz|wasm)$")
IN_SCRIPT = re.compile(r"""["'`}]((?:/[A-Za-z0-9_.~-]{1,60}){1,6})/?(?=["'`?$])""")
HASH = re.compile(r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$[^\s\"'<>]{20,}|\$(?:1|5|6|y|7|P|H|S)\$[./A-Za-z0-9$=]{20,}|pbkdf2[_:-]sha\d+[$:][^\s\"'<>]{20,}|\{(?:S?SHA(?:256|512)?|SMD5|PBKDF2[^}]*)\}[A-Za-z0-9+/=]{20,}")
KEYFILE = re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"); HEX = re.compile(r"(?i)(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{56}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})")
PASSWORD = re.compile(r"(?:user|account|login|admin|hashed|encrypted|old|new|plain|current|db|database)?(?:password|passwd|passwort|kennwort|pwd|passphrase|passcode|pass)(?:hash|digest|hashed|encrypted|plain|md5|sha1|sha256)?")
SECRET = re.compile(r"(?:totp|otp|mfa|2fa|twofactor)(?:secret|seed|key)|(?:client|api|app|shared|webhook|jwt|signing|aws)?secret(?:key|accesskey)?|(?:api|private|access|encryption|signing)key|(?:access|refresh|session|auth|bearer|reset|api|deluxe|remember|invite)token")
MAIL = re.compile(r"(?<![\w.+*•-])[A-Za-z0-9][\w.+-]{0,63}@((?:[A-Za-z0-9-]{1,63}\.)+(?!(?:png|jpe?g|gif|svg|webp|avif|ico|js|css|map)\b)[A-Za-z]{2,24})\b")
plain = lambda k: re.sub(r"[^a-z0-9]", "", str(k).lower())
masked = lambda v: len(v) < 4 or len(set(v)) == 1 or bool(re.search(r"[*•]{3}|(?i:x{6}|redacted|hidden|removed|masked)", v))
clean = lambda s, n=90: "".join(c if c.isprintable() else "?" for c in str(s))[:n]

def records(x, at="", deep=0):
    """Every object in a JSON text, with its place: (place, object)"""
    if deep > 40: return
    if isinstance(x, dict):
        yield at, x
        for k, v in x.items():
            if isinstance(v, (dict, list)): yield from records(v, f"{at}.{k}" if at else str(k), deep + 1)
    elif isinstance(x, list):
        for v in x:
            if isinstance(v, (dict, list)): yield from records(v, at, deep + 1)

def look(text, site=""):
    """One answer -> [(level, what, count)]. Never a value"""
    found = {}; people = set()
    def add(level, what, n=1): found[level, what] = found.get((level, what), 0) + n
    try: data = json.loads(text) if text.lstrip()[:1] in ("{", "[") else None
    except (ValueError, RecursionError): data = None
    seen = 0
    for at, r in records(data) if data is not None else ():
        person = any(isinstance(v, str) and MAIL.search(v) for v in r.values()) or any(plain(k) in ("id", "userid", "username", "login") and v not in (None, "") for k, v in r.items())
        for k, v in r.items():
            if not isinstance(v, str) or masked(v): continue
            name, field = plain(k), clean(f"{at}.{k}" if at else k)
            if HASH.search(v): add("HIGH", f"password hash in the field {field}"); seen += len(HASH.findall(v))
            elif PASSWORD.fullmatch(name) and HEX.fullmatch(v.strip()): add("HIGH", f"password hash in the field {field}")
            elif PASSWORD.fullmatch(name) and person: add("HIGH", f"filled password field {field}")
            elif SECRET.fullmatch(name) and len(v) >= 12 and not re.search(r"\s", v): add("HIGH", f"filled secret field {field}")
    rest = len(HASH.findall(text)) - seen
    if rest > 0: add("HIGH", "password hash in the text", rest)
    if KEYFILE.search(text): add("HIGH", "private key in the text", len(KEYFILE.findall(text)))
    own = ".".join(site.lower().split(".")[-2:])
    for m in MAIL.finditer(text):
        if not own or not (m[1].lower() == own or m[1].lower().endswith("." + own)): people.add(m[0].lower())
    if len(people) >= 3: add("LOOK", "different e-mail addresses that are not of your own domain", len(people))
    return sorted((lv, what, n) for (lv, what), n in found.items())

def from_log(lines):
    """Addresses that a visitor really got, without parameters: those can hold secrets. At most three with different numbers"""
    n = {}
    for l in lines:
        if l.startswith("{"):
            try: d = json.loads(l); m, u, s = d["method"], d["uri"], int(d["status"])
            except (ValueError, KeyError, TypeError): continue
        else:
            q = re.search(r'"(GET) (/[^\s"?]*)[^"]*" (\d{3}) ', l)
            if not q: continue
            m, u, s = q[1], q[2], int(q[3])
        if m != "GET" or not 200 <= s < 300 or not isinstance(u, str): continue
        u = u.split("?")[0]; g = n.setdefault(re.sub(r"\d+|[0-9a-fA-F-]{24,}", "N", u), [])
        if u not in g and len(g) < 3: g.append(u)
    return [u for g in n.values() for u in g]

class Site:
    def __init__(s, url, address=None, insecure=False, pause=0.2):
        p = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
        if p.scheme not in ("http", "https") or not p.hostname: raise ValueError(f"not a web address: {clean(url)}")
        s.tls, s.name, s.port, s.address, s.pause = p.scheme == "https", p.hostname, p.port, address, pause
        s.ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()  # noqa: S323  only with --insecure
        s.asked = 0; s.refused = 0
    def get(s, path):
        """-> status, type, text, target of a redirect. Always this website, whatever a redirect says"""
        time.sleep(s.pause if s.asked else 0); s.asked += 1; port = s.port or (443 if s.tls else 80); name = f"[{s.name}]" if ":" in s.name else s.name
        c = http.client.HTTPConnection(s.address or s.name, port, timeout=15)
        try:
            c.connect()
            if s.tls: c.sock = s.ctx.wrap_socket(c.sock, server_hostname=s.name)
            c.request("GET", urllib.parse.quote(path, safe="/%:@!$&'()*+,;=~-._?"), headers={"Host": name if port in (80, 443) else f"{name}:{port}", "User-Agent": "open-answers-check (read only)", "Accept": "application/json, text/html;q=0.9, */*;q=0.5"})
            r = c.getresponse(); kind = (r.headers.get("Content-Type") or "").lower()
            if re.match(r"(?:image|audio|video|font)/|text/event-stream", kind): return r.status, kind, "", None
            return r.status, kind, r.read(SIZE).decode("utf-8", "replace"), r.headers.get("Location")
        finally: c.close()
    def page(s, path):
        """Follows up to three redirects on this website"""
        for _ in range(4):
            st, kind, text, to = s.get(path)
            if st not in (301, 302, 303, 307, 308) or not to: return st, kind, text
            q = urllib.parse.urlsplit(urllib.parse.urljoin(f"{'https' if s.tls else 'http'}://{s.name}{f':{s.port}' if s.port else ''}{path}", to))
            if q.hostname != s.name or q.scheme not in ("http", "https") or SKIP.search(q.path): return st, kind, ""
            if (q.scheme == "https") != s.tls or q.port != s.port:
                if s.tls: return st, kind, ""   # never from https back to http
                s.tls, s.port = q.scheme == "https", q.port
            path = (q.path or "/") + (f"?{q.query}" if q.query else "")
        return st, kind, ""

def scripts(html, site):
    """Paths of the scripts of this website"""
    for m in re.finditer(r"""(?i)<(?:script|link)\b[^>]{0,400}?(?:src|href)\s*=\s*["']?([^"'\s>]+)""", html):
        q = urllib.parse.urlsplit(urllib.parse.urljoin(f"https://{site.name}/", m[1]))
        if q.hostname == site.name and re.search(r"(?i)\.m?js$", q.path): yield q.path

def check(site, paths, limit, except_=(), say=lambda *_: None):
    """-> [(path, status, findings)], problem or None. The start page and its scripts first, then the paths"""
    out, todo, done, problem = [], ["/"], set(), None; js = []; ok = 0; local = False
    try: local = ipaddress.ip_address(site.address or "0.0.0.0").is_loopback
    except ValueError: pass
    def ask(p):
        nonlocal problem, ok
        try: st, kind, text = site.page(p)
        except (OSError, http.client.HTTPException, ValueError) as e:
            site.refused += 1; say(f"no answer: {clean(p)} ({type(e).__name__})")
            if p == "/" and not ok or site.refused >= REFUSED and not local: problem = f"the website does not answer ({type(e).__name__}: {clean(e, 120)})"
            return None
        ok += 1
        if st in (403, 429):
            site.refused += 1
            if (site.refused >= REFUSED or st == 429) and not local: problem = f"stopped after {site.refused} refusals, so that your own protection does not block this computer. Run it on the web server with --address 127.0.0.1"
        return st, kind, text
    def judge(p, a):
        f = look(a[2], site.name)
        if f and p not in except_: out.append((p, a[0], f))
    a = ask("/"); done.add("/")
    if a:
        judge("/", a); js = list(dict.fromkeys(scripts(a[2], site)))[:30]
    known = list(paths)
    for p in js:
        if problem or site.asked >= limit: break
        b = ask(p); done.add(p)
        if b and b[0] == 200: judge(p, b); known += [m[1] for m in IN_SCRIPT.finditer(b[2])]
    if a: known += [m[1] for m in IN_SCRIPT.finditer(a[2])]
    todo = [p for p in dict.fromkeys(known) if p.startswith("/") and not p.startswith("//") and p not in done and not FILES.search(p)]; left = [p for p in todo if SKIP.search(p)]; todo = [p for p in todo if not SKIP.search(p)]
    n = 0
    for p in todo:
        if problem or site.asked >= limit: break
        n += 1; b = ask(p)
        if b: judge(p, b)
    return out, problem, {"asked": site.asked, "scripts": len(js), "addresses": n + 1, "not_asked": len(todo) - n, "left_out": left}

def nginx_line(path):
    """The line for group "own" in protect/nginx-closed-paths.conf"""
    return f'"~*^{re.escape(urllib.parse.unquote(path).rstrip("/")).replace(chr(34), "").replace(chr(92) + "-", "-")}(?:[/;%]|$)"  own;'

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument("site"); ap.add_argument("--log", action="append", default=[]); ap.add_argument("--paths"); ap.add_argument("--address")
    ap.add_argument("--except", dest="exc"); ap.add_argument("--max", type=int, default=300); ap.add_argument("--pause", type=float, default=0.2); ap.add_argument("--insecure", action="store_true"); ap.add_argument("--json", action="store_true"); o = ap.parse_args()
    read = lambda f: [l.strip() for l in open(f, encoding="utf-8", errors="replace") if l.strip() and not l.startswith("#")]
    try:
        site = Site(o.site, o.address, o.insecure, max(0, o.pause)); own = read(o.paths) if o.paths else []; exc = set(read(o.exc)) if o.exc else set()
        for f in o.log:
            with open(f, encoding="utf-8", errors="replace") as h: own += from_log(h)
    except (OSError, ValueError) as e: print(f"COULD NOT CHECK: {e}"); sys.exit(2)
    res, problem, info = check(site, own, max(1, o.max), exc, lambda t: o.json or print(t, file=sys.stderr))
    if o.json: print(json.dumps({"site": site.name, "problem": problem, **info, "found": [{"path": p, "status": st, "findings": [{"level": a, "what": b, "count": n} for a, b, n in f]} for p, st, f in res]})); sys.exit(1 if res else 2 if problem else 0)
    for p, st, f in sorted(res, key=lambda r: r[2][0][0] != "HIGH"):
        print(f"\n{f[0][0]}  {clean(p)}   everybody can read this (status {st})"); [print(f"      {n:5} x {what}") for _, what, n in f]
        if f[0][0] == "HIGH": print(f"      Close it now, in group \"own\" of protect/nginx-closed-paths.conf:  {nginx_line(p)}")
    if any(f[0][0] == "HIGH" for *_, f in res): print("\nThe line closes the page for everybody. If visitors need the page, the application must leave these fields out. Were the pages open for some time? Then new passwords and new keys are needed too.")
    print(f"\n{info['addresses']} addresses and {info['scripts']} scripts of {site.name} read without a login, {len(res)} with a finding."
          + (f" NOT ASKED because of --max: {info['not_asked']}." if info["not_asked"] and not problem else "") + (f" Left out, look yourself: {', '.join(clean(p, 60) for p in info['left_out'][:12])}." if info["left_out"] else ""))
    if problem: print(f"NOT COMPLETE: {problem}")
    if info["addresses"] < 5 and not problem: print("Only a few addresses were known. Give more with --log or --paths, or this result means little.")
    sys.exit(1 if res else 2 if problem else 0)
