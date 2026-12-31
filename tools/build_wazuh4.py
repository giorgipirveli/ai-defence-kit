#!/usr/bin/env python3
"""Build Wazuh 4.x rules (classic XML) from the Sigma source, for sites that still run Wazuh 4.

Wazuh 4 reads our JSON logs (set log_format to "json" in ossec.conf, see docs/install-wazuh4.md), so every field of the log
is available to a rule. One Sigma rule becomes one or more <rule> elements: an "or" makes sibling rules, a "not" is turned
into its parts with De Morgan's law. Every field is matched with PCRE2, the same engine the rules were written for.

  python3 tools/build_wazuh4.py            writes rules/wazuh4/ai-attack-agents.xml and prints how many rules it made

It changes no other file. tests/test_wazuh4.py proves two things: offline, that each built rule fires on exactly the same
events as its Sigma rule; and, with the wazuh/wazuh-manager:4.x image, that the real wazuh-logtest loads and matches them.
Until that image is pulled, Wazuh 4 is built and checked offline only, not yet proven on the real engine.
"""
import glob, html, os, re, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True
from sigma_eval import Rule

# Which Sigma groups have a JSON log that a Wazuh 4 agent can read. Windows, macOS and identity need their own log sources: later.
GROUPS = ("web", "host", "cloud")
# Sigma field name -> the JSON key that stands in the log. Web: our nginx log. Host: Falco. Cloud: CloudTrail, Kubernetes, Azure (already flat).
FIELD = {
    "cs-uri-stem": "uri", "cs-uri-query": "args", "cs-user-agent": "ua", "sc-status": "status", "cs-method": "method",
    "cs-content-type": "content_type", "cs-accept-language": "accept_language", "cs-sec-ch-ua": "sec_ch_ua",
    "cs-sec-fetch-mode": "sec_fetch_mode", "cs-scheme": "scheme", "cs-username": "user", "cs-decoy": "decoy", "cs-deny": "deny",
    "CommandLine": "output_fields.proc.cmdline", "Image": "output_fields.proc.exepath", "ParentImage": "output_fields.proc.pexepath",
    "ParentCommandLine": "output_fields.proc.pcmdline", "TargetFilename": "output_fields.fd.name", "User": "output_fields.user.name",
    "ContainerName": "output_fields.container.name", "QueryName": "query",
}
LEVEL = {"high": 12, "medium": 8, "low": 5, "informational": 3}
BASE = 110000  # our Wazuh 4 rule ids start here. Change the base in rules/wazuh4 if it clashes with your own rules

def wildcard(v):
    """A Sigma exact value with * and ? becomes a PCRE2 pattern, anchored at both ends."""
    out = ""
    for part in re.split(r"(\\\*|\\\?|\*|\?)", v):
        out += {"*": ".*", "?": ".", "\\*": re.escape("*"), "\\?": re.escape("?")}.get(part, re.escape(part))
    return "^" + out + "$"

def pcre(mods, values):
    """One field condition of a Sigma selection -> a PCRE2 pattern that matches the same strings.
    A dot always covers a line break (as Sigma reads it, re.S). A plain text match ignores case; a |re pattern keeps its case, because Sigma does."""
    vals = values if isinstance(values, list) else [values]
    flag = "(?s)" if "re" in mods else "(?si)"
    if "all" in mods:  # every value must be in the field: one pattern with look-ahead for each
        return flag + "".join(f"(?=.*{one(mods, v)})" for v in vals)
    return flag + "(?:" + "|".join(one(mods, v) for v in vals) + ")"

def one(mods, v):
    v = str(v)
    if "re" in mods: return v  # already a regular expression
    e = re.escape(v)
    if "contains" in mods: return e
    if "startswith" in mods: return "^" + e
    if "endswith" in mods: return e + "$"
    return wildcard(v)  # exact, keeps Sigma wildcards

def literals(sel):
    """A selection -> the list of (field, pattern) that must all hold. A field keeps its modifiers off, into the pattern."""
    out = []
    for key, values in sel.items():
        field, *mods = key.split("|"); mods = [m for m in mods if m != "all"]; allm = "all" in key.split("|")
        out.append((field, pcre(mods + (["all"] if allm else []), values)))
    return out

# ---------- the condition becomes a disjunctive normal form over field-literals (an OR of ANDs) ----------
def tokens(cond): return re.findall(r"\w+|[()]", cond)
def parse(ts):
    """expr := term (or term)* ; term := factor (and factor)* ; factor := not? atom ; atom := name | ( expr )"""
    pos = 0
    def peek(): return ts[pos] if pos < len(ts) else None
    def take(): nonlocal pos; pos += 1; return ts[pos - 1]
    def atom():
        t = take()
        if t == "(": e = expr(); take(); return e  # eat ")"
        return ("name", t)
    def factor():
        if peek() == "not": take(); return ("not", factor())
        return atom()
    def term():
        node = factor()
        while peek() == "and": take(); node = ("and", node, factor())
        return node
    def expr():
        node = term()
        while peek() == "or": take(); node = ("or", node, term())
        return node
    return expr()

def product(a, b):
    out = []
    for x in a:
        for y in b:
            m = dict(x)
            if any(k in m and m[k] != neg for k, neg in y.items()): continue  # a literal both wanted and not wanted: impossible
            m.update(y); out.append(m)
    return out
def negate(dnf):
    """not (OR of ANDs) = AND of (OR of flipped literals) -> multiply out to a new OR of ANDs."""
    res = [{}]
    for term in dnf: res = product(res, [{k: not v} for k, v in term.items()])
    return res
def dnf(node, sels):
    k = node[0]
    if k == "name": return [{(f, p): False for f, p in literals(sels[node[1]])}]  # a selection is an AND of its field-literals (one term, every field required)
    if k == "not": return negate(dnf(node[1], sels))
    if k == "and": return product(dnf(node[1], sels), dnf(node[2], sels))
    if k == "or": return dnf(node[1], sels) + dnf(node[2], sels)

def terms_of(rule):
    """[ [ (field, pattern, negated) ... ] ... ] : one list per Wazuh rule, each an AND of field conditions."""
    out = []
    for term in dnf(parse(tokens(rule.d["detection"]["condition"])), rule.sel):
        out.append(sorted(((f, p, neg) for (f, p), neg in term.items()), key=lambda x: (x[2], x[0])))
    seen = set(); keep = []
    for t in out:  # the same term can appear twice after multiplying out
        key = tuple(t)
        if key not in seen: seen.add(key); keep.append(t)
    return keep

def xml(rules, skipped):
    out = ['<!-- AI agent defence kit: rules for Wazuh 4.x. Built from the Sigma source by tools/build_wazuh4.py. Do not edit by hand. -->',
           '<!-- Wazuh 4 reads the JSON logs of this kit; docs/install-wazuh4.md shows the localfile settings. Each rule matches JSON fields with PCRE2. -->']
    if skipped:
        out.append('<!-- These alerts are not here: their "or"/"not" logic would need hundreds of flat Wazuh 4 rules. Use Wazuh 5 or Splunk for them: -->')
        out += [f'<!--   {html.escape(t)} -->' for t, _ in skipped]
    out.append('<group name="ai_attack_agents,">')
    rid = BASE
    for title, level, group, term in rules:
        rid += 1; out.append(f'  <rule id="{rid}" level="{LEVEL.get(level, 8)}">')
        out.append(f'    <description>{html.escape(title)}</description>')
        for field, pat, neg in term:
            name = FIELD.get(field, field); neg = ' negate="yes"' if neg else ""
            out.append(f'    <field name="{html.escape(name)}" type="pcre2"{neg}>{html.escape(pat)}</field>')
        out.append(f'    <group>ai_attack_agents_{group},</group>')
        out.append('  </rule>')
    out.append('</group>'); return "\n".join(out) + "\n"

CAP = 48  # an alert that needs more than this many flat Wazuh 4 rules is left to Wazuh 5 and Splunk, so the file stays small and readable

def build():
    rules = []; skipped = []
    for group in GROUPS:
        for path in sorted(glob.glob(f"{H}/rules/sigma/{group}/*.yml")):
            r = Rule(path); ts = terms_of(r); title = r.d["title"]
            if len(ts) > CAP: skipped.append((title, len(ts))); continue
            for term in ts: rules.append((title, r.d["level"], group, term))
    os.makedirs(f"{H}/rules/wazuh4", exist_ok=True)
    open(f"{H}/rules/wazuh4/ai-attack-agents.xml", "w", encoding="utf-8").write(xml(rules, skipped))
    titles = {t for t, *_ in rules}
    print(f"{len(rules)} Wazuh 4 rules for {len(titles)} alerts written to rules/wazuh4/ai-attack-agents.xml")
    if skipped: print(f"{len(skipped)} alerts stay with Wazuh 5 and Splunk (too branched for Wazuh 4): {', '.join(t for t, _ in skipped)}")
    return rules, skipped

if __name__ == "__main__": build()
