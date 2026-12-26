#!/usr/bin/env python3
"""Evaluate the project's Sigma subset (contains/startswith/endswith/re/all, and/or/not) on Python dicts.

Rule(path)                    like Sigma and Splunk: capital letters do not count, except in "re"
Rule(name, det=..., exact=1)  like Wazuh 5.0.0: every capital letter counts. det is the detection part of a rule in rules/wazuh5/bundle.json.
                              Texts above the length limit of Wazuh are not seen, as on the server"""
import functools, re
LIMIT = {"url.query": 2083, "event.original": 0}; OTHER = 4096  # ignore_above in the index template of Wazuh 5.0.0. event.original is not searchable at all
def stored(ev):
    """The fields that Wazuh 5.0.0 puts into its index. A longer text is left out. In a list the limit counts for each value (keyword fields of OpenSearch). Java counts some signs, such as emoji, twice."""
    out = {}
    for f, v in ev.items():
        most = LIMIT.get(f, OTHER); keep = [x for x in (v if isinstance(v, list) else [v]) if not isinstance(x, str) or len(x) * 2 <= most or len(x) + sum(c > "\uffff" for c in x) <= most]
        if keep: out[f] = keep if isinstance(v, list) else v
    return out
@functools.lru_cache(maxsize=None)
def lucene(p):
    """A pattern as Wazuh 5.0.0 reads it (OSQueryBackend.toLuceneRegex, and tried on the server), as a Python pattern for the whole text. None: it never matches."""
    a, z = p.startswith("^"), p.endswith("$") and (len(p) - len(p[:-1].rstrip("\\")) - 1) % 2 == 0; p = p[a:len(p) - z]; out, inside = "", False
    for c in p:
        if c == "\\": out += c * 2; continue  # every backslash is doubled on the way, so it only means itself
        if not inside and c in '/<#@&~"': return None
        out += "\\" + c if c in "^$" and not inside else c; inside = c == "[" or inside and c != "]"
    return ("" if a else ".*") + f"({out})" + ("" if z else ".*")
def _one(val, mods, want, exact=False):
    v, w = str(val), str(want)
    if "re" in mods and exact: w = lucene(w); return w is not None and re.fullmatch(w, v, re.S) is not None
    if "re" in mods: return re.search(w, v, re.S) is not None  # a dot also matches a line break, as in Wazuh 5
    if not exact: v, w = v.lower(), w.lower()
    if "contains" in mods: return w in v
    if "startswith" in mods: return v.startswith(w)
    if "endswith" in mods: return v.endswith(w)
    # an exact text, as Sigma and Wazuh 5 read it: * is any text, ? is one sign, \* and \? are the real signs
    if not re.search(r"[*?\\]", w): return v == w
    part = lambda m: ".*" if m[0] == "*" else "." if m[0] == "?" else re.escape(m[1] or m[0])
    return re.fullmatch(re.sub(r"\\([*?\\])|.", part, w, flags=re.S), v, re.S) is not None
def _sel(sel, ev, exact=False):
    for k, want in sel.items():  # a field with several values, for example tags, matches with any of them
        f, *m = k.split("|"); w = want if isinstance(want, list) else [want]
        if f not in ev: return False
        if not (all if "all" in m else any)(any(_one(v, m, x, exact) for v in (ev[f] if isinstance(ev[f], list) else [ev[f]])) for x in w): return False
    return True
class Rule:
    def __init__(self, path, det=None, exact=False):
        if not det: import yaml  # only for the files in rules/sigma. tools/check_gaps.py must run without extra packages
        self.path, self.d, self.exact = path, None if det else yaml.safe_load(open(path)), exact; det = det or self.d["detection"]
        self.sel = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
        if not re.fullmatch(r"[a-z0-9_() ]+", det["condition"]) or "__" in det["condition"]: raise ValueError(f"{path}: the condition of this rule may hold only names, and, or, not and brackets")  # it is run as Python below, and check_gaps.py also reads rules from other folders
        self.code = compile(re.sub(r"\b(?!and\b|or\b|not\b)([a-z]\w*)\b", r"S('\1')", det["condition"]), path, "eval")
    def match(self, ev, cut=True):
        """cut=False: stored() was used on this event before"""
        if self.exact and cut: ev = stored(ev)
        return bool(eval(self.code, {"S": lambda n: _sel(self.sel[n], ev, self.exact), "__builtins__": {}}))
