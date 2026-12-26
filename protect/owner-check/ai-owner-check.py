#!/usr/bin/env python3
"""Owner check: does this record belong to the customer who asks for it? For nginx (auth_request). Read docs/owner-check.md first.

  ai-owner-check.py run [--settings FILE] [--socket FILE] [--key FILE]     the service
  ai-owner-check.py check [--settings FILE]                                reads the settings and says what it understood
  ai-owner-check.py nginx [--settings FILE]                                writes the list of paths for nginx. Again after every change of a path
  ai-owner-check.py try [--settings FILE]                                  asks once, without nginx. Standard input: "GET /rest/basket/1", then one header in each line

For the paths in the settings it asks the APPLICATION for the record, with the login of the visitor. Only an answer 200 of the application counts,
so the application itself has checked the login. Then the owner in this answer must be the account of the visitor. Same for PUT, PATCH, DELETE and POST: first look, then decide.
It answers nginx with 204 (go on), 401 (not logged in) or 403 (refused). It never writes a token, a cookie or a parameter into a log. Python 3.10 or newer, no other packages."""

import argparse, base64, collections, hashlib, hmac, http.client, http.server, json, os, re, secrets, signal, socket, sys, threading, time, unicodedata, urllib.parse

SETTINGS = "/etc/ai-owner-check/owner-check.conf"
SOCKET = "/run/ai-owner-check/owner.sock"
KEY = "/var/lib/ai-owner-check/key"
NUMBERS = {
    "timeout": 3.0,
    "cache": 3.0,
    "threads": 200,
    "max_answer": 1048576,
}  # seconds, seconds, requests at once, bytes
BROKEN = (
    "timeout",
    "application-down",
    "application-5",
)  # the application gave no usable answer. Only these can be let through with the setting "allow" in nginx
WORD = r"[A-Za-z0-9._~@:+,=-]+"
UNRESERVED = re.compile(
    r"%(?:2[DE]|3\d|[46][1-9A-F]|[57][0-9A]|5F|7E)", re.I
)  # an ordinary program never writes these signs with %
SCRIPT = re.compile(r"\.(?:php\d?|phtml|f?cgi|pl|py|dll)$")
STEP = re.compile(r'(?:"([^"]+)"|([^.\[\]">]+))?(\[\]|\[any\])?(?:\.|$)')


class Bad(Exception):
    """The answer is no. The text is the reason in the log."""


# ---------- settings
Line = collections.namedtuple("Line", "text parts kind hops source account staff")


def steps(text):
    """data.items[].UserId -> [("data", ""), ("items", "[]"), ("UserId", "")]. A name with a dot stands in quotes."""
    out, at = [], 0
    while at < len(text):
        m = STEP.match(text, at)
        if not m or m.end() == at or not (m[1] or m[2] or m[3]):
            raise ValueError(f"cannot read the field {text!r}")
        out.append((m[1] or m[2] or "", m[3] or ""))
        at = m.end()
    if not out or text.endswith("."):
        raise ValueError(f"cannot read the field {text!r}")
    return out


def path_parts(text):
    parts = text.strip("/").split("/")
    if not text.startswith("/") or not all(p == "{id}" or re.fullmatch(WORD, p) and p.strip(".") for p in parts):
        raise ValueError(
            f"cannot read the path {text!r}. Write it without parameters, with {{id}} at the place of the record number"
        )
    return [p if p == "{id}" else p.casefold() for p in parts]


class Words:
    """The names of a path in this order, anywhere in a text. Without a regular expression: a long address could keep that busy for half a minute."""

    def __init__(self, names, end):
        self.names = names
        self.end = end

    def search(self, text):
        for n in self.names:
            _, found, text = text.partition(n)
            if not found:
                return False
        return not self.end or bool(text[1:].strip("/ "))


class Settings:
    def __init__(self, text):
        self.lines, self.app, self.cut, self.ca, self.alg = [], None, "", None, []
        self.__dict__.update(NUMBERS)
        for n, raw in enumerate(text.splitlines(), 1):
            w = re.sub(r"(?:^|\s)#.*", "", raw).split()
            if not w:
                continue
            try:
                self.read(w)
            except (ValueError, IndexError) as e:
                raise ValueError(
                    f"line {n}: {e if isinstance(e, ValueError) else 'something is missing'}: {raw.strip()[:120]}"
                ) from None
        if not self.app:
            raise ValueError(
                "the line 'app' is missing: the address of your application, for example: app http://127.0.0.1:3000"
            )
        if not any(x.kind == "path" for x in self.lines):
            raise ValueError("no path is named, so nothing is checked")
        twice = [x.text for x, n in ((x, [y.parts for y in self.lines].count(x.parts)) for x in self.lines) if n > 1]
        if twice:
            raise ValueError(f"named twice: {twice[0]}")
        self.lines.sort(
            key=lambda x: (-len(x.parts), x.parts.count("{id}"))
        )  # the line that fits the most parts of the address wins, and a name wins over {id}
        named = [
            ([p for p in x.parts if p != "{id}"], ".+[^/ ]" if x.parts[-1] == "{id}" else "")
            for x in self.lines
            if x.kind == "path"
        ]
        self.words = [Words(n, end) for n, end in named]
        self.maps = self.nginx_maps(named)
        self.id = hashlib.sha256(self.maps.encode()).hexdigest()[:12]
        self.maps += f'map "" $ai_owner_list {{ default "{self.id}"; }}\n'
        self.tls = None
        if self.app.scheme == "https":
            import ssl

            self.tls = ssl.create_default_context(cafile=self.ca)

    def read(self, w):
        k, *v = w
        most = {"path": 4, "jwt_alg": 20}.get(k, 1)
        if len(v) > most:
            raise ValueError(f"too much text: {' '.join(v[most:])}")
        if k == "app":
            u = urllib.parse.urlsplit(v[0])
            if u.scheme not in ("http", "https") or not u.hostname or u.path.strip("/") or u.query or u.username:
                raise ValueError("write the address like this: http://127.0.0.1:3000")
            u.port
            self.app = u
        elif k == "cut":
            path_parts(v[0])
            self.cut = v[0].rstrip("/")
        elif k == "ca":
            self.ca = v[0]
        elif k == "jwt_alg":
            self.alg = [x.upper() for x in v]
        elif k in NUMBERS:
            x = type(NUMBERS[k])(v[0])
            low, high = {"timeout": (0.1, 30), "cache": (0, 60), "threads": (4, 500), "max_answer": (1000, 50_000_000)}[
                k
            ]
            if not low <= x <= high:
                raise ValueError(f"{k} must be between {low} and {high}")
            setattr(self, k, x)
        elif k == "open":
            self.lines.append(Line(v[0], path_parts(v[0]), "open", None, None, None, None))
        elif k == "path":
            parts = path_parts(v[0])
            hops = v[1].split(">")
            fields = hops[::2]
            between = hops[1::2]
            how, _, rest = v[2].partition(":")
            cookie = None
            if len(hops) % 2 == 0 or not all(
                x.startswith("/") and x.count("{}") == 1 and re.fullmatch(r"(?:/(?:" + WORD + r"|\{\}))+", x)
                for x in between
            ):
                raise ValueError("write a chain like this: data.BasketId>/rest/basket/{}>data.UserId")
            hops = [steps(f) for f in fields]
            if any(l for h in hops[:-1] for _, l in h):
                raise ValueError("a list can stand only at the end of a chain")
            if how == "cookie":
                cookie, _, rest = rest.partition(":")
            if how == "ask":
                where, _, rest = rest.partition(":")
                path_parts(where)
                cookie = where
            if how not in ("bearer", "cookie", "ask") or not rest or cookie == "" or any(l for _, l in steps(rest)):
                raise ValueError("the account must be bearer:FIELD, cookie:NAME:FIELD or ask:/PATH:FIELD")
            staff = None
            for x in v[3:]:
                f, _, names = x.removeprefix("staff=").rpartition(":")
                if not x.startswith("staff=") or not f or not names:
                    raise ValueError("write it like this: staff=data.role:admin,support")
                staff = (steps(f), set(names.split(",")))
            self.lines.append(Line(v[0], parts, "path", (hops, between), (how, cookie), steps(rest), staff))
        else:
            raise ValueError(f"unknown word {k!r}")

    def nginx_maps(self, named):
        """A coarse filter for nginx: which requests are shown to the service at all. It may catch too much, never too little."""
        same = {
            "s": r"(?:s|\xC5\xBF)",
            "k": r"(?:k|\xE2\x84\xAA)",
            "i": r"(?:i|\xC4\xB0|\xC4\xB1)",
        }  # some applications read these foreign letters as s, k and i
        rows = sorted(
            {
                "^" + "".join("(?>.*?" + "".join(same.get(c, re.escape(c)) for c in p) + ")" for p in n) + end
                for n, end in named
            }
        )  # (?> never goes back: ".*" between the names needs seconds for a long address, and nginx gives up and lets it through
        rows = "".join(f'  "~*(?s){r}" 1;\n' for r in rows)
        return (
            "# Made by: ai-owner-check.py nginx. Do not change it by hand. Run the command again after every change of a path, then reload nginx.\n"
            'map $uri $ai_owner_ask_1 {\n  default 0;\n  "~(?s)%[0-9A-Fa-f][0-9A-Fa-f]|[\\x00-\\x1F\\x7F]|\\xC2[\\xAA\\xBA]|[\\xC7\\xCA\\xCB]|\\xE1[\\xB4-\\xB6]|\\xE2[\\x81\\x82\\x84\\x85\\x91-\\x93\\xB1]|\\xE3[\\x88-\\x8F]|\\xEF[\\xAC\\xBC\\xBD]|\\xF0\\x9D|\\xF0\\x9F[\\x84-\\x86]" 1;\n'
            + rows
            + "}\n"
            'map "$ai_owner_raw $http_x_original_url $http_x_rewrite_url" $ai_owner_ask {\n  default $ai_owner_ask_1;\n  "~#" 1;\n  "~^[^ ]* .*[^ ]" 1;\n'
            + rows
            + "}\n"
        )


# ---------- the address
def fold(text):
    return "".join(
        c
        for c in unicodedata.normalize("NFKC", text).casefold().replace("\u0131", "i").replace("\u0307", "")
        if unicodedata.category(c)[0] != "C"
    )


def decode(text):
    return urllib.parse.unquote_to_bytes(text.encode("latin-1", "replace")).decode("utf-8", "replace")


def parts_of(raw):
    """The parts of an ordinary address, or None: two programs could read this address in two ways."""
    if not re.fullmatch(r"(?:/(?:[A-Za-z0-9._~!$&'()*+,=:@-]|%[0-9A-Fa-f]{2})+)+/?", raw) or UNRESERVED.search(raw):
        return None
    out = [decode(p) for p in raw.strip("/").split("/")]
    if any(
        not p.strip(".")
        or re.search(r"[/\\;?#\x00-\x1f\x7f\ufffd\u0130\u0131]|%[0-9A-Fa-f]{2}", p)
        or unicodedata.normalize("NFKC", p) != p
        for p in out
    ):
        return None
    return [p.strip().casefold() for p in out]


def fits(part, want):
    return want == "{id}" or part == want or part.startswith(want + ".")


def hidden(s, x):
    """Is a named path in this text, in any spelling?"""
    for _ in range(6):
        if any(w.search(fold(x)) for w in s.words):
            return True
        x, old = decode(x), x
        if x == old:
            break
    return False


def find(s, raw):
    """-> (line, address to ask) or (None, "")."""
    parts = parts_of(raw)
    if parts is None:
        if hidden(s, raw):
            raise Bad("spelling")
        return None, ""
    fit = lambda p: next(
        (
            l
            for l in s.lines
            if len(p) >= (n := len(l.parts)) and all(map(fits, p, l.parts)) and (len(p) == n or "{id}" in l.parts)
        ),
        None,
    )
    if l := fit(parts):
        n = len(l.parts)
        return l, raw if len(parts) == n else "/" + "/".join(raw.strip("/").split("/")[:n])
    if any(SCRIPT.search(p) and fit(parts[i:]) for i, p in enumerate(parts, 1)):
        raise Bad("spelling")  # /index.php/orders/5 is /orders/5 for many PHP programs
    return None, ""


# ---------- the answer
def text_of(v):
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if isinstance(v, bool) or not isinstance(v, (int, str)) or not str(v).strip():
        raise Bad("no-owner-field")
    return str(v)


def one(doc, keys):
    for k, _ in keys:
        if not isinstance(doc, dict) or k not in doc:
            raise Bad("no-owner-field")
        doc = doc[k]
    return text_of(doc)


def owned(doc, keys, who, empty):
    """True: his. False: of somebody else. Every record of a list must be his ([]), or he is one of several owners ([any])."""
    if not keys:
        return hmac.compare_digest(text_of(doc).encode("utf-8", "replace"), who.encode("utf-8", "replace"))
    (k, many), rest = keys[0], keys[1:]
    if k:
        if not isinstance(doc, dict) or k not in doc:
            raise Bad("no-owner-field")
        doc = doc[k]
    if not many:
        return owned(doc, rest, who, empty)
    if not isinstance(doc, list):
        raise Bad("no-owner-field")
    if not doc:
        if empty:
            return True
        raise Bad("no-owner-field")
    got = [owned(x, rest, who, empty) for x in doc]
    return all(got) if many == "[]" else any(got)


def token_of(s, how, name, head):
    """-> (the content of the token, the ONLY login that the application gets for the check). Nobody has checked the token yet: it counts only after an answer 200 of the application."""
    if how == "bearer":
        if not head.get("Authorization"):
            raise Bad("not-logged-in")
        m = re.fullmatch(r"Bearer +(\S+)", head["Authorization"], re.I)
        t = m[1] if m else ""
        send = {"Authorization": "Bearer " + t}
    else:
        got = [
            v.strip() for k, _, v in (c.partition("=") for c in head.get("Cookie", "").split(";")) if k.strip() == name
        ]
        if not got:
            raise Bad("not-logged-in")
        if len(set(got)) > 1:
            raise Bad("two-logins")
        t = got[0]
        send = {"Cookie": f"{name}={t}"}
    if not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", t, re.A):
        raise Bad("token")  # without a signature it does not fit
    try:
        h, p = (json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))) for x in t.split(".")[:2])
        alg = h["alg"].upper()
        p.keys()
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Bad("token") from None
    if alg == "NONE" or s.alg and alg not in s.alg:
        raise Bad("token")
    return p, send


class Store:
    """Small memory for some seconds. The key is a hash of the address AND the login, so one account never gets the answer of another one."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.d = collections.OrderedDict()
        self.lock = threading.Lock()

    def get(self, k):
        with self.lock:
            v = self.d.get(k)
        return v[1] if v and v[0] > time.monotonic() else None

    def put(self, k, v):
        if not self.seconds:
            return
        with self.lock:
            self.d.pop(k, None)
            self.d[k] = (time.monotonic() + self.seconds, v)
            while len(self.d) > 20000:
                self.d.popitem(last=False)


class Service:
    def __init__(self, settings, key=b""):
        self.s = settings
        self.key = key or secrets.token_bytes(32)
        self.salt = secrets.token_bytes(16)
        self.store = Store(settings.cache)
        self.busy = collections.Counter()
        self.running = collections.Counter()
        self.lock = threading.Lock()
        self.turn = threading.Condition(self.lock)
        self.local = threading.local()
        self.said = {}

    def hashed(self, x):
        return hashlib.blake2b(json.dumps(x).encode(), key=self.salt, digest_size=16).digest()

    def account(self, who):
        return hmac.new(self.key, who.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:24]

    def get(self, path, head, end):
        """One GET to the application -> its JSON. Everything but 200 is a Bad."""
        s = self.s
        for again in (False, True):
            c = getattr(self.local, "c", None)
            used = c is not None
            left = end - time.monotonic()
            if left <= 0:
                raise Bad("timeout")
            if not c:
                c = (
                    http.client.HTTPSConnection(s.app.hostname, s.app.port, context=s.tls)
                    if s.tls
                    else http.client.HTTPConnection(s.app.hostname, s.app.port)
                )
            self.local.c = None
            try:
                c.timeout = left
                if c.sock:
                    c.sock.settimeout(left)
                c.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
                for k, v in head.items():
                    c.putheader(k, v.encode("latin-1"))
                c.endheaders()
                r = c.getresponse()
                if r.status != 200:
                    c.close()
                    raise Bad(f"application-{r.status}")
                body = b""
                while part := r.read1(65536):
                    body += part
                    if len(body) > s.max_answer:
                        c.close()
                        raise Bad("too-big")
                    if (left := end - time.monotonic()) <= 0:
                        raise TimeoutError
                    if c.sock:
                        c.sock.settimeout(left)
                if r.length:
                    raise http.client.IncompleteRead(body)
                r.close()
                if c.sock:
                    self.local.c = c
                break
            except TimeoutError:
                c.close()
                raise Bad("timeout") from None
            except (OSError, http.client.HTTPException, ValueError):
                c.close()
                if used and not again:
                    continue  # the application had closed the old connection
                raise Bad("application-down") from None
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            raise Bad("no-json") from None

    def decide(self, method, uri, head, override="", other=""):
        """-> (reason, line, hashed account). own, staff, open, not-named and new are a yes."""
        s = self.s
        raw, mark, query = uri.partition("?")
        line = None
        who = ""
        waited = False
        if any(
            fold(decode(p.partition("=")[0])).replace("-", "_") in ("_method", "x_http_method_override")
            for p in query.split("&")
        ):
            override = "1"
        try:
            if any(hidden(s, x) for x in other.split()):
                raise Bad("spelling")
            line, ask = find(s, raw)
            if not line:
                return "not-named", None, ""
            if line.kind == "open":
                return "open", line, ""
            if method == "OPTIONS" and not override and not head.get("Authorization") and not head.get("Cookie"):
                return (
                    "open",
                    line,
                    "",
                )  # the question of a browser before a call from another website. It never carries a login. With a login it is checked: some programs never look at the method
            read = method in ("GET", "HEAD") and not override
            if "{id}" not in line.parts and method == "POST" and not override:
                return "new", line, ""  # a new record in a list
            (hops, between), (how, name) = line.hops, line.source
            base = {k: v for k, v in head.items() if k not in ("Authorization", "Cookie") and v}
            if how == "ask":
                claims = None
                send = {k: v for k, v in head.items() if v}
            else:
                claims, login = token_of(s, how, name, head)
                send = {**base, **login}
            send |= {"Accept": "application/json", "X-Kit-Owner-Check": "1"}
            exact = ask == raw
            if s.cut and (ask == s.cut or ask.startswith(s.cut + "/")):
                ask = ask[len(s.cut) :] or "/"
            asks = [ask]
            if (
                mark
                and exact
                and (
                    q := "&".join(
                        p
                        for p in query.split("&")
                        if fold(decode(p.partition("=")[0])).replace("-", "_")
                        not in ("_method", "x_http_method_override")
                    )
                )
            ):
                asks.append(
                    ask
                    + "?"
                    + urllib.parse.quote(
                        q, safe="".join(map(chr, range(33, 127))), encoding="latin-1", errors="replace"
                    )
                )
            all_ = self.hashed(
                {k: v for k, v in send.items() if k not in ("User-Agent", "X-Forwarded-For", "X-Real-IP")}
            ).hex()
            key = self.hashed([line.text, asks, all_])
            login = self.hashed([send.get("Authorization"), send.get("Cookie")])
            if read and (old := self.store.get(key)):
                return old[0], line, old[1]
            end = time.monotonic() + s.timeout
            go = False
            with self.lock:
                if self.busy[login] >= s.threads // 2:
                    raise Bad(
                        "busy"
                    )  # one login must not take all places: a quarter of them works, another quarter waits
                self.busy[login] += 1
            try:
                with self.turn:
                    waited = self.running[login] >= s.threads // 4
                    if not self.turn.wait_for(lambda: self.running[login] < s.threads // 4, s.timeout):
                        raise Bad("busy")
                    self.running[login] += 1
                    go = True
                docs = [
                    self.get(a, send, end) for a in asks
                ]  # with parameters it asks twice: the answer with them and the one without them must both be his
                if how == "ask":
                    k = self.hashed([name, all_])
                    claims = self.store.get(k)
                    if claims is None:
                        claims = self.get(name, send, end)
                        self.store.put(k, claims)
                try:
                    who = one(claims, line.account)
                except Bad:
                    raise Bad("no-account") from None
                mine = True
                if line.staff:
                    try:
                        have = claims
                        for k, _ in line.staff[0]:
                            have = have.get(k) if isinstance(have, dict) else None
                        if any(
                            isinstance(x, (str, int)) and str(x) in line.staff[1]
                            for x in (have if isinstance(have, list) else [have])
                        ):
                            self.store.put(key, ("staff", self.account(who)))
                            return "staff", line, self.account(who)
                    except Bad:
                        pass
                for doc in docs:
                    for keys, next_ in zip(hops, between):
                        v = one(doc, keys)
                        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", v):
                            raise Bad("no-owner-field")
                        doc = self.get(next_.replace("{}", v), send, end)
                    mine = owned(doc, hops[-1], who, read) and mine
            finally:
                with self.lock:
                    self.busy[login] -= 1
                    self.running[login] -= go
                    self.turn.notify_all()
                    if not self.busy[login]:
                        del self.busy[login], self.running[login]
            reason = "own" if mine else "owner"
            self.store.put(key, (reason, self.account(who)))
            return reason, line, self.account(who)
        except Bad as e:
            return "busy" if waited and str(e) == "timeout" else str(e), line, self.account(who) if who else ""

    def now_and_then(self, what, text):
        with self.lock:
            if self.said.get(what, -99) > time.monotonic() - 60:
                return
            self.said[what] = time.monotonic()
        print(json.dumps({"ai_owner_check": "warning", "text": text}), flush=True)


YES = ("own", "staff", "open", "not-named", "new")


def status(reason):
    return (
        204
        if reason in YES
        else 401
        if reason == "not-logged-in"
        or reason in ("application-401", "application-302", "application-303", "application-307")
        else 403
    )


class Handler(http.server.BaseHTTPRequestHandler):
    """One question of nginx. All values come from the lines proxy_set_header in nginx-owner-check-server.conf."""

    service = None

    def log_message(self, *a):
        pass  # the ordinary log of this class would write the address

    def do_GET(self):
        h = self.headers
        sv = Handler.service
        x = lambda k: h.get("X-Kit-" + k, "")
        t = time.monotonic()
        head = {
            k: v
            for k, v in h.items()
            if not k.lower().startswith("x-kit-")
            and k.lower()
            not in (
                "connection",
                "content-length",
                "transfer-encoding",
                "accept",
                "accept-encoding",
                "te",
                "upgrade",
                "expect",
                "range",
            )
            and v
        }
        head = {{"authorization": "Authorization", "cookie": "Cookie"}.get(k.lower(), k): v for k, v in head.items()}
        if x("Loop"):
            reason, line, acct = "loop", None, ""
            sv.now_and_then(
                "loop",
                "the line 'app' leads back to a website with this check. Write the address of the application itself",
            )
        else:
            try:
                reason, line, acct = sv.decide(x("Method"), x("Uri"), head, x("Override"), x("Other-Uri"))
            except Exception as e:
                reason, line, acct = "fault", None, ""
                sv.now_and_then(
                    "fault",
                    f"fault in the program: {type(e).__name__}, line {e.__traceback__.tb_lineno if e.__traceback__ else 0}",
                )
        if x("List") and x("List") != sv.s.id:
            sv.now_and_then(
                "list",
                "nginx has another list of paths than this service. Run 'ai-owner-check.py nginx' again, reload nginx and this service",
            )
        code = status(reason)
        block = x("Mode") != "watch"
        go = code == 204 or not block or x("Error") == "allow" and reason.startswith(BROKEN)
        if code != 204:
            print(
                json.dumps(
                    {
                        "ai_owner_check": "refused" if not go else "would-refuse" if not block else "let-through",
                        "reason": reason,
                        "method": x("Method")[:20],
                        "path": x("Uri").partition("?")[0][:200],
                        "line": line.text if line else "",
                        "site": h.get("Host", "")[:100],
                        "ip": h.get("X-Real-IP", "")[:50],
                        "acct": acct,
                        "ms": round((time.monotonic() - t) * 1000),
                    }
                ),
                flush=True,
            )
        self.send_response_only(204 if go else code)
        if acct:
            self.send_header("X-Kit-Account", acct)
        if reason == "owner":
            self.send_header("X-Kit-Deny", "owner")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


def serve(sock):
    while True:
        try:
            c, _ = sock.accept()
        except OSError:
            time.sleep(0.05)
            continue
        try:
            c.settimeout(5)
            Handler(c, ("nginx", 0), None)
        except OSError:
            pass
        except Exception as e:
            print(
                json.dumps(
                    {"ai_owner_check": "warning", "text": f"fault with one question of nginx: {type(e).__name__}"}
                ),
                flush=True,
            )
        finally:
            c.close()


def the_key(path):
    try:
        if not os.path.exists(path):
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(secrets.token_bytes(32))
        k = open(path, "rb").read()
        if len(k) >= 32:
            return k
    except OSError as e:
        print(
            json.dumps(
                {
                    "ai_owner_check": "warning",
                    "text": f"cannot use the key file {path}: {e.strerror}. The hashed accounts in the log change with every start",
                }
            ),
            flush=True,
        )
    return b""


def load(path):
    try:
        return Settings(open(path, encoding="utf-8").read())
    except (OSError, ValueError) as e:
        raise ValueError(f"{path}: {e.strerror if isinstance(e, OSError) else e}") from None


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("do", choices=("run", "check", "nginx", "try"))
    p.add_argument("--settings", default=SETTINGS)
    p.add_argument("--socket", default=SOCKET, help="a file, or ADDRESS:PORT")
    p.add_argument("--key", default=KEY)
    a = p.parse_args()
    try:
        s = load(a.settings)
    except ValueError as e:
        sys.exit(f"STOPPED. {e}")
    if a.do == "nginx":
        print(s.maps, end="")
        return
    if a.do == "check":
        print(
            f"application {s.app.geturl()}, {s.threads} requests at once, {s.timeout:g} seconds, memory {s.cache:g} seconds, list {s.id}"
        )
        for l in s.lines:
            print(
                f"  {l.kind}  {l.text}"
                + ("" if l.kind == "open" or "{id}" not in l.parts else "  and everything below it")
            )
        return
    if a.do == "try":
        first, *rest = sys.stdin.read().splitlines()
        m, u = first.split(None, 1)
        head = {k.strip().title(): v.strip() for k, _, v in (x.partition(":") for x in rest if x.strip())}
        head.setdefault("Host", s.app.netloc)
        r, l, acct = Service(s).decide(m, u.strip(), head)
        print(f"{status(r)}  {r}" + (f"  (line: {l.text})" if l else ""))
        return
    Handler.service = Service(s, key := the_key(a.key))
    if ":" in a.socket and "/" not in a.socket:
        host, port = a.socket.rsplit(":", 1)
        sock = socket.create_server((host, int(port)), backlog=1024)
    else:
        if os.path.exists(a.socket):
            os.unlink(a.socket)
        old = os.umask(0o117)
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(a.socket)
        os.umask(old)
        sock.listen(1024)  # only the user of the service and the group of nginx may ask

    def again(*_):
        try:
            n = load(a.settings)
        except ValueError as e:
            print(json.dumps({"ai_owner_check": "warning", "text": f"the old settings stay. {e}"}), flush=True)
            return
        n.threads = s.threads
        Handler.service = Service(n, key)
        print(json.dumps({"ai_owner_check": "settings read again", "list": n.id}), flush=True)

    signal.signal(signal.SIGHUP, again)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    for _ in range(s.threads):
        threading.Thread(target=serve, args=(sock,), daemon=True).start()
    print(
        json.dumps({"ai_owner_check": "started", "paths": sum(l.kind == "path" for l in s.lines), "list": s.id}),
        flush=True,
    )
    while True:
        signal.pause()


if __name__ == "__main__":
    main()
