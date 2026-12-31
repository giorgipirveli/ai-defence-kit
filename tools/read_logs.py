#!/usr/bin/env python3
"""Read raw log lines without a server.

moment(line)         the time that stands in a log line
Decoders(list)       runs the decoders of rules/wazuh5/bundle.json in Python. fields(line) gives the fields as Wazuh stores them,
                     or None if our entry point does not take the line: then Wazuh leaves it out on purpose.
It knows only what our own decoders use. Something new in them stops it with a sentence, so that it never guesses."""
import calendar, json, re, time
MON = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
ISO = re.compile(r"(\d{4})[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(?:(Z)|([+-])(\d\d):?(\d\d))?")
def when(line, year=None):
    """(seconds since 1970, True if the line names its time zone). Without a zone the time is read as UTC. (None, False): no time in the line. year: for lines without one, as in auth.log. Default: the newest year that does not lie in the future"""
    m = re.match(r"([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d)", line)
    if m and m[1] in MON:
        t = lambda y: calendar.timegm((y, MON[m[1]], *map(int, m.groups()[1:]))); now = time.time()
        if year: return t(year), False
        y = time.gmtime(now).tm_year; return (t(y) if t(y) <= now + 86400 else t(y - 1)), False
    m = re.search(r'^\{"time(?:stamp)?": ?"([^"]+)"', line) or re.search(r'"time": ?"([^"]+)"[,}]', line) or re.match(r"(\d{4}[-/]\d\d[-/]\d\d[T ]\S+)", line); x = ISO.match(m[1]) if m else None
    if not x: return None, False
    try: t = calendar.timegm(tuple(map(int, x.groups()[:6])))
    except ValueError: return None, False
    return t - (int(x[8] + "1") * (int(x[9]) * 3600 + int(x[10]) * 60) if x[8] else 0), bool(x[7] or x[8])
def moment(line, year=None): return when(line, year)[0]

class Unknown(Exception): pass
TYPED = {"source.ip": r"[0-9A-Fa-f.:]+", "destination.ip": r"[0-9A-Fa-f.:]+", "source.port": r"\d+", "destination.port": r"\d+", "http.response.status_code": r"\d+"}
def pattern(p):
    """A parse expression of Wazuh as a Python pattern: <field> takes the text up to the next fixed sign"""
    names, out = [], ""
    for i, part in enumerate(re.split(r"<([a-z_][\w.]*|_)>", p)):
        if i % 2: names.append(part); out += f"({TYPED.get(part, '.*?')})"
        else: out += re.escape(part)
    return re.compile(out, re.S), names
def regex(p):
    p = p.replace("\\\\", "\\"); n = re.fullmatch(r"\^(?:\\C\{(\d+)\})+", p)
    if n: size = sum(map(int, re.findall(r"\\C\{(\d+)\}", p))); return lambda v: len(v.encode("utf-8", "replace")) >= size  # \C of RE2 is one byte. Python has no sign for it
    if "\\C" in p: raise Unknown(f"the pattern {p[:60]!r}")
    x = re.compile(p); return lambda v: x.search(v) is not None
def split(text, sep):
    """Split at sep, but not inside '...'"""
    out, start, quoted, i = [], 0, False, 0
    while i < len(text):
        if text[i] == "'": quoted = not quoted
        elif not quoted and text.startswith(sep, i): out.append(text[start:i]); i += len(sep); start = i; continue
        i += 1
    return out + [text[start:]]
bare = lambda a: a[1:-1] if len(a) > 1 and a[0] == a[-1] == "'" else a
class Decoders:
    def __init__(self, decoders):
        on = [d for d in decoders if d.get("enabled", True)]; roots = [d for d in on if not d.get("parents")]
        if len(roots) != 1 or any(d.get("parents", [roots[0]["name"]]) != [roots[0]["name"]] for d in on): raise Unknown("this tree of decoders")
        self.root = (roots[0]["name"], self.check(roots[0]["check"]), self.stages(roots[0])); self.children = [(d["name"], self.check(d["check"]), self.stages(d)) for d in on if d.get("parents")]
    # ---- conditions
    def one(self, field, want):
        get = self.ref(field)
        if not isinstance(want, str) or not (m := re.fullmatch(r"(contains|starts_with|regex_match|regex_not_match)\((.*)\)", want, re.S)): return lambda e: get(e) == want
        arg = bare(m[2]); test = {"contains": lambda v: arg in v, "starts_with": lambda v: v.startswith(arg), "regex_match": regex(arg) if m[1] == "regex_match" else None, "regex_not_match": (lambda v, r=regex(arg): not r(v)) if m[1] == "regex_not_match" else None}[m[1]]
        return lambda e: isinstance(v := get(e), str) and test(v)
    def check(self, c):
        if c is None: return lambda e: True
        if isinstance(c, list): a = [self.one(f, w) for x in c for f, w in x.items()]; return lambda e: all(t(e) for t in a)
        a, word, look = [], [], []
        for x in split(c, " OR "):
            m = re.fullmatch(r"(contains|regex_match|starts_with)\(\$([\w.]+), (.*)\)", x.strip(), re.S)
            if not m or " AND " in x: raise Unknown(f"the condition {x[:60]!r}")
            a.append(self.one(m[2], f"{m[1]}({m[3]})"))
            if m[2] == "event.original" and m[1] == "contains": word.append(bare(m[3]))
            elif m[2] == "event.original" and m[1] == "regex_match" and "\\C" not in m[3]: look.append(re.compile(bare(m[3]).replace("\\\\", "\\")).search)
        if len(word) + len(look) < len(a): return lambda e: any(t(e) for t in a)
        def quick(e):  # the same, but fast: a log of Suricata has millions of lines that nobody takes
            v = e["event.original"]
            for x in word:
                if x in v: return True
            for x in look:
                if x(v): return True
            return False
        return quick
    # ---- values
    def ref(self, path):
        parts = [p.replace("\\.", ".") for p in re.split(r"(?<!\\)\.", path)]
        def get(e):
            for n in range(len(parts), 0, -1):  # the event is flat (source.ip), and _j is a tree
                if (k := ".".join(parts[:n])) in e:
                    v = e[k]
                    for p in parts[n:]:
                        if isinstance(v, dict) and p in v: v = v[p]
                        elif isinstance(v, list) and p.isdigit() and int(p) < len(v): v = v[int(p)]
                        else: return None
                    return v
        return get
    def value(self, v):
        """a function (event, old value) -> new value. None: the field stays as it is"""
        if not isinstance(v, str): return lambda e, old: v
        if v.startswith("$"): g = self.ref(v[1:]); return lambda e, old: g(e)
        m = re.fullmatch(r"([a-z_]+)\((.*)\)", v, re.S)
        if not m: return lambda e, old: v
        f, args = m[1], [m[2]] if m[1] == "array_append" else [a.strip() for a in split(m[2], ",")]; g = [self.ref(a[1:]) if a.startswith("$") else (lambda e, a=bare(a): a) for a in args]
        def text(h):  # all parts must be texts, or the field stays as it is
            def run(e, old): x = [k(e) for k in g]; return h(*x) if all(isinstance(y, str) for y in x) else None
            return run
        aslist = lambda old: old if isinstance(old, list) else [] if old is None else [old]
        if f == "lowercase": return text(lambda a: a.lower())
        if f == "concat": return text(lambda *a: "".join(a))
        if f == "array_append": return lambda e, old: aslist(old) + [x for k in g if (x := k(e)) is not None]
        if f == "array_append_unique": return lambda e, old: aslist(old) + [x for k in g if (x := k(e)) is not None and x not in aslist(old)]
        if f == "merge": return lambda e, old: list(dict.fromkeys(aslist(old) + aslist(g[0](e))))  # Wazuh leaves out equal values here (seen on a live server)
        if f == "parse_json": return text(tree)
        if f == "regex_extract": p = re.compile(bare(args[1])); return lambda e, old: x[1] if isinstance(a := g[0](e), str) and (x := p.search(a)) else None
        if f == "regex_extract_all": p = re.compile(bare(args[1])); return lambda e, old: (p.findall(a) or None) if isinstance(a := g[0](e), str) else None
        raise Unknown(f"the function {f}()")
    def stages(self, d):
        out = []
        for s in d.get("normalize", []):
            if set(s) - {"check", "map", "parse|event.original"}: raise Unknown(f"{sorted(s)} in {d['name']}")
            out.append((self.check(s.get("check")), [pattern(p) for p in s.get("parse|event.original", [])], [(k, self.value(v)) for x in s.get("map", []) for k, v in x.items()]))
        return out
    @staticmethod
    def run(stages, e):
        for test, parsers, maps in stages:
            if not test(e): continue
            for p, names in parsers:
                if m := p.fullmatch(e["event.original"]): e.update({n: x for n, x in zip(names, m.groups()) if n != "_"}); break
            for k, f in maps:
                if (v := f(e, e.get(k))) is not None: e[k] = v
    def taker(self, line):
        """The name of our decoder for this line, or None: Wazuh leaves it out on purpose"""
        e = {"event.original": line}; return next((n for n, t, _ in self.children if t(e)), self.root[0]) if self.root[1](e) else None
    def fields(self, line):
        e = {"event.original": line}
        if not self.root[1](e): return None
        self.run(self.root[2], e); e["decoder"] = self.root[0]
        for name, test, stages in self.children:
            if test(e): self.run(stages, e); e["decoder"] = name; break
        return {k: v for k, v in e.items() if k[:1] != "_"}
def tree(text):
    try: return json.loads(text)
    except ValueError: return None
