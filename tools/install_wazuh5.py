#!/usr/bin/env python3
"""Install the content on your own Wazuh 5 server. Default: a dry run that changes nothing.

  export WAZUH_URL=https://indexer:9200       the Wazuh indexer, not the dashboard
  export WAZUH_USER=admin                     default: admin
  export WAZUH_CA=/path/root-ca.pem           CA that signed the server certificate
  export WAZUH_TLS_NAME=indexer.example.org   only if the certificate has another name than WAZUH_URL
  The password is asked for, or taken from WAZUH_PASSWORD.

  install_wazuh5.py                      show the current state and what would change
  install_wazuh5.py --to test            load into draft and test, nothing goes live
  install_wazuh5.py --to live            also activate, create the detector and the monitors
  install_wazuh5.py --to live --resume   go live with content that an earlier run left in test
  install_wazuh5.py --update             replace the installed version by this one, without a break. Also goes back to an older one
  install_wazuh5.py --uninstall          list our own objects, ask, then remove them
  --content FOLDER                       use this folder in place of rules/wazuh5, for example the copy that --update made of the old version
  --untested-version                     also write to a server that is not version 5.0.x
  --behaviour-alarm                      with --to live, --update or a dry run: also the optional alarm for a program that adapts (docs/install-wazuh5.md)
  --account-alarm                        the same for the optional alarm for one account that asks for records of others (docs/accounts.md)
  --many-addresses-alarm                 the same for the optional alarm for one attacker who comes back from new addresses (docs/install-wazuh5.md)
  --records-alarm                        the same for the optional alarm for a program that counts through the records (docs/install-wazuh5.md)
  --raise-monitor-limit                  with --to live or --update: raise the number of monitors that the server allows, if there is no place for ours
  --keep-closed-alarms                   with --to live or --update: Wazuh keeps an alarm in its list after it is over. By itself it deletes it
  --manager-has-loaded                   with --update, after a stop with exit code 3: you saw in the log of every manager that it loaded the new decoders
  --load-again                           with --update: make every manager load the decoders again, also if nothing is new

Exit codes: 0 good. 1 stopped, the message says what the server holds now. 2 wrong options.
3 only with --update: the manager has not loaded the new decoders yet. The old and the new rules are both live. Run the same command again.

It needs only this file, tools/wazuh5.py and the folder rules/wazuh5. It never resets your draft space.
It stops if an integration with the same name exists, if other changes are waiting in your spaces, or if
you already have another root decoder."""
import argparse, base64, copy, datetime, getpass, http.client, json, os, re, shlex, signal, ssl, sys, time, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wazuh5

CONTENT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "wazuh5")
NAME = None  # the title of our integration. read_content() takes it from bundle.json
VERSION = "5.0."  # the script was tested with 5.0.0
SPACES, NEXT = ("draft", "test", "custom"), {"draft": "test", "test": "custom"}
KINDS = ("integrations", "rules", "decoders", "kvdbs", "filters")
OURS = ("integrations", "rules", "decoders")
DETECTORS, RULES, MONITORS = "/_plugins/_security_analytics/detectors", "/_plugins/_security_analytics/rules", "/_plugins/_alerting/monitors"
SPEC = []  # our detectors: name ending, index and rule titles. read_content() takes them from bundle.json
BACKUP = os.path.abspath("ai-attack-agents-detector-backup")
# The names of all monitors that this kit ever had. --update removes one of them only if this version does not have it any more.
# If you rename or drop a monitor, leave its old name here. Never write a name here that somebody else could use.
KNOWN_MONITORS = """AI agent is driving a shell: 4+ different agent-style commands by one user in 10 minutes
AI agent is driving a shell: 4+ agent-style commands by one user in 10 minutes
Scripting client: 3+ state-changing requests from one address in 15 minutes
Two or more client types from one address in 15 minutes
Fast burst from one address with two or more client types: 20+ requests in 3 minutes
Fast burst from one address with two or more client types: 20+ requests in 1 minute
AI attack-style labels: 5+ different labelled commands by one user in 10 minutes
AI attack-style labels: 5+ labelled commands by one user in 10 minutes
AI attack-style comments: 2+ different commands that start with a comment by one user in 10 minutes
AI attack-style comments: 2+ commands that start with a comment by one user in 10 minutes
Login attempt with the decoy account
Many web calls from one login: 10+ different curl or wget commands by one user in 3 minutes
Login goes around the web server: tunnel, or 5+ different commands to the application port in 10 minutes
Web firewall refused 5+ requests from one address in 10 minutes
Successful login and attack signals from one address in 30 minutes
Behaviour of an automated attacker that adapts: 3 of 4 signs from one address in 60 minutes
One account asked for 3+ different records of somebody else in 24 hours
One attacker with several addresses: 4+ addresses with attack signals in 30 minutes
High finding: decoy used, administrator login refused, attack tool or lifted block""".split("\n")
KNOWN_AUTHORS = {"AI agent defence kit"}  # the author in the rules and decoders of all versions, also of older ones
KNOWN_DETECTORS = ("", "-windows", "-web-network", "-server", "-cloud", "-web", "-network")  # the name endings of all detectors that this kit ever had. "" had all rules for servers and network, until they were too many for one detector
RUN = 65  # seconds. A detector looks once a minute at the new events
OVERLAP = 2 * RUN  # an old detector may go when the new one has looked once and the old one has looked again after that. We do not know if a new detector also checks the events between its creation and its first look
LAG, LOOK = 30, 125  # seconds. LAG: an event can need this long from the manager to the index (live: up to 18). LOOK: every manager looks for new content once in this time. It is also more than LAG + RUN
WAIT = 240  # seconds that we wait for a load of the manager, two times
HELPER = "-update"  # NAME-update...: a detector that exists only during an update. The next --update removes one that was left
# One line in the full log format of protect/nginx-ai-agents.conf, because a decoder may ask for any of its fields.
SAMPLE = {"time": "2026-01-01T00:00:00+00:00", "src_ip": "203.0.113.7", "method": "GET", "uri": "/", "uri_decoded": "/", "args": "", "status": 200, "host": "www.example.org",
          "http_host": "www.example.org", "protocol": "HTTP/1.1", "ua": "artex-enrich/1.0", "referer": "", "accept_language": "", "sec_ch_ua": "", "sec_fetch_mode": "", "content_type": ""}


class Stop(Exception):
    """A problem to show to the user without a traceback."""


class NotLoaded(Stop):
    """No manager loaded the new decoders. Not an error that needs the old version back: both versions are at work. Exit code 3."""


class NoAnswer(Stop):
    """The connection failed, so we do not know if the server did the work."""


def reason(e):
    """One line for the user, also for an interruption or an error that nobody expected."""
    return str(e) if isinstance(e, Stop) else "interrupted" if isinstance(e, KeyboardInterrupt) else f"unexpected error {type(e).__name__}: {e}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Python would follow a redirect and send the password to the new address, also over plain http. So stop at every redirect."""

    def http_error_302(self, req, fp, code, msg, headers):
        raise Stop(f"the server sent a redirect to another address (HTTP {code}, {str(headers.get('Location'))[:200]!r}). It was not followed. WAZUH_URL must be the indexer itself.")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class VerifiedTLS(ssl.SSLContext):
    """Always checks the certificate chain and the name. `name` replaces the host of the URL in the name check."""
    name = None

    def wrap_socket(self, sock, *args, **kw):
        if self.name: kw["server_hostname"] = self.name
        return super().wrap_socket(sock, *args, **kw)


class Client(wazuh5.Wazuh):
    """The lab client reads the lab password, skips certificate checks and follows redirects. This one does none of that."""

    def __init__(self, url, user, password, ca=None, tls_name=None):
        self.url, self.auth = url, "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = VerifiedTLS(ssl.PROTOCOL_TLS_CLIENT)  # this protocol switches on CERT_REQUIRED and check_hostname
        self.ctx.name = tls_name
        self.ctx.load_verify_locations(cafile=ca) if ca else self.ctx.load_default_certs()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.ctx), NoRedirect)

    def send(self, method, path, body, timeout):
        req = urllib.request.Request(self.url + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=timeout) as r:
                raw = r.read(); return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try: return e.code, json.loads(raw)
            except ValueError: return e.code, raw

    def call(self, method, path, body=None, timeout=60):
        try:
            for pause in (5, 10, 20, 0):
                r = self.send(method, path, body, timeout)
                # A busy server answers 429. Ask again if it is a read, or if the server refused the request before it did any work.
                if r[0] != 429 or not pause or not (method == "GET" or path.split("?")[0].endswith("_search") or "<http_request>" in str(r[1])): break
                print(f"  the server is busy, waiting {pause} seconds"); time.sleep(pause)
        except (OSError, http.client.HTTPException) as e:
            cause = getattr(e, "reason", None) or e
            if isinstance(cause, ssl.SSLCertVerificationError):
                raise Stop(f"the server certificate was not accepted: {cause.verify_message}. Set WAZUH_CA to your root CA file. If only the name differs, set WAZUH_TLS_NAME.") from None
            raise NoAnswer(f"no answer from {self.url} ({cause}). Run this script without options to see the current state.") from None
        except ValueError:
            raise Stop(f"{self.url} did not answer with JSON. WAZUH_URL must be the Wazuh indexer (port 9200), not the dashboard.") from None
        if r[0] == 401: raise Stop("wrong user name or password.")
        return r


def need(answer, what, *keys):
    """The body of a good answer, or the part of it that `keys` lead to. Every other answer becomes a Stop, so that the clean-up runs."""
    code, body = answer
    if 200 <= code < 300:
        part = body
        for k in keys:
            try: part = part[k]
            except (LookupError, TypeError): raise Stop(f"{what}: the server answered HTTP {code}, but the answer has no '{k}': {json.dumps(body)[:300]}") from None
        return part
    text = body.get("message") or body.get("error") or body if isinstance(body, dict) else body
    raise Stop(f"{what}: HTTP {code}: {text if isinstance(text, str) else json.dumps(text)[:600]}" + (" The user needs more rights." if code == 403 else ""))


# ---- read the server ------------------------------------------------------------------------------------------------
def search(w, path, query=None):
    # Without track_total_hits the server stops counting at 10,000, and a list that was cut there looks complete.
    answer = w.call("POST", path, {"size": 10000, "track_total_hits": True, "query": query or {"match_all": {}}})
    hits, total = need(answer, f"read {path}", "hits", "hits"), need(answer, f"read {path}", "hits", "total", "value")
    if total > len(hits): raise Stop(f"{path} holds {total} objects. This script can read only {len(hits)}.")
    return hits


def documents(w, kind, space):
    return [h["_source"]["document"] for h in search(w, f"/wazuh-threatintel-{kind}/_search", {"term": {"space.name": space}})]


def policy_of(w, space):
    found = documents(w, "policies", space)
    if len(found) != 1: raise Stop(f"the {space} space has {len(found)} policies, expected 1. Is this Wazuh 5?")
    return found[0]


def unwrap(hit, key): return {**(hit["_source"].get(key) or hit["_source"]), "_id": hit["_id"]}


def detector_names(): return [NAME + d["suffix"] for d in SPEC]


def is_ours(d): return d.get("name") in detector_names() and str(d.get("detector_type")).lower() == NAME.lower()  # the name alone is not enough: only our integration has this type


def is_helper(d): return str(d.get("name")) in [NAME + HELPER + x for x in KNOWN_DETECTORS] and str(d.get("detector_type")).lower() == NAME.lower()


def detector_ids(w, name=None): return {d["_id"] for d in (unwrap(h, "detector") for h in search(w, DETECTORS + "/_search")) if (is_ours(d) or is_helper(d)) and name in (None, d["name"])}


class State:
    def __init__(self, w, bundle, monitors):
        try: self.read(w, monitors)
        except (LookupError, TypeError, AttributeError) as e: raise Stop(f"the server sent an answer that this script does not understand ({type(e).__name__}: {e}). Is this Wazuh 5.0?") from None

    def read(self, w, monitors):
        self.policy, self.integration, self.others, self.rules, self.decoders = {}, {}, {}, {}, {}
        for s in SPACES:
            all_ = documents(w, "integrations", s); mine = [d for d in all_ if d["metadata"]["title"] == NAME]
            self.policy[s], self.integration[s], self.others[s] = policy_of(w, s), mine[0] if mine else None, len(all_) - len(mine)
            self.rules[s], self.decoders[s] = documents(w, "rules", s), documents(w, "decoders", s)
        # An object is ours only if our integration lists it. Its id is the same in every space.
        self.ours = {k: {i for d in self.integration.values() if d for i in (d.get(k) or [])} for k in ("rules", "decoders", "kvdbs")}
        self.ours["integrations"], self.ours["filters"] = {d["id"] for d in self.integration.values() if d}, set()
        self.tables = [f"{k[:-1]} {d['id']}" for k in ("kvdbs", "filters") for d in documents(w, k, "draft") if d["id"] not in self.ours[k]]
        types = {m["name"]: m["monitor_type"] for m in monitors}; self.monitor_names = set(types)
        everything = [unwrap(h, "detector") for h in search(w, DETECTORS + "/_search")]
        self.all_detectors, self.detectors = everything, [d for d in everything if is_ours(d)]; self.strangers = sorted(d["name"] for d in everything if d.get("name") in detector_names() and not is_ours(d))
        self.borrowers = sorted(d["name"] for d in everything if not is_ours(d) and used_rules(d) & self.ours["rules"])
        self.old_detectors = [d for d in everything if not is_ours(d) and (d.get("name") in [NAME + x for x in KNOWN_DETECTORS] or is_helper(d)) and str(d.get("detector_type")).lower() == NAME.lower() and used_rules(d) <= self.ours["rules"]]
        listed = [unwrap(h, "monitor") for h in search(w, MONITORS + "/_search")]; found = [m for m in listed if looks_ours(m)]
        self.all_monitors = [m for m in listed if m.get("type") != "workflow" and m.get("owner") != "security_analytics" and m.get("monitor_type")]
        self.monitors = [m for m in found if m.get("name") in types and m.get("monitor_type") == types[m["name"]]]
        self.old_monitors = [m for m in found if m.get("name") in KNOWN_MONITORS and m["name"] not in types]
        self.waiting = {s: foreign_changes(w, s, self.ours)[1] for s in NEXT}

    def where(self): return [s for s in SPACES if self.integration[s]]

    def monitors_found(self): return {m["name"] for m in self.monitors}

    def objects(self): return self.where(), self.ours, sorted(o["_id"] for o in self.detectors + self.monitors)


def used_rules(detector):
    return {r["id"] for i in detector.get("inputs") or [] for r in i["detector_input"].get("custom_rules") or []}


def index_of(detector): return detector["inputs"][0]["detector_input"]["indices"][0]


def rule_ids_for(spec, st):
    """During an update the live space can hold the old and the new text of a rule under one title. The first space, draft, knows which one counts."""
    return {r["id"] for s in SPACES[SPACES.index(st.where()[0]):][:1] for r in st.rules[s] if r["id"] in st.ours["rules"] and r["metadata"]["title"] in spec["rules"]} if st.where() else set()


def detector_faults(st):
    """A detector that is there but does not do its work: twice there, switched off, another index or other rules."""
    out = []
    for spec in SPEC:
        name = NAME + spec["suffix"]; have = [d for d in st.detectors if d["name"] == name]
        if len(have) > 1: out.append(f"the detector {name} is there {len(have)} times ({', '.join(d['_id'] for d in have)}). Every alert comes more than once. Delete the extra ones.")
        for d in have:
            if not d.get("enabled"): out.append(f"the detector {name} is switched off. Switch it on.")
            if {i for x in d.get("inputs") or [] for i in x["detector_input"].get("indices") or []} != {spec["index"]}: out.append(f"the detector {name} does not read {spec['index']}. Correct it with --update.")
            if used_rules(d) != rule_ids_for(spec, st): out.append(f"the detector {name} does not use exactly our rules. Correct it with --update.")
    return out


def neutral(policy, ours):
    """The policy without the parts that we own and without its dates."""
    p = json.loads(json.dumps(policy)); [p["metadata"].pop(k, None) for k in ("date", "modified")]  # on a new server the dates can differ by a second
    p["integrations"] = [i for i in p.get("integrations") or [] if i not in ours["integrations"]]
    if not p.get("root_decoder") or p["root_decoder"] in ours["decoders"]: p["root_decoder"] = None
    return p


def foreign_changes(w, source, ours):
    """The waiting changes from one space to the next, and a readable list of those that are not ours."""
    changes = need(w.cm("GET", f"/promote?space={source}"), f"compare {source} with {NEXT[source]}", "changes")
    foreign = [f"{c['operation']} {kind[:-1]} {c['id']}" for kind in KINDS for c in changes.get(kind) or [] if c["id"] not in ours[kind]]
    if changes.get("policy") and neutral(policy_of(w, source), ours) != neutral(policy_of(w, NEXT[source]), ours):
        foreign.append("changed policy settings")
    return changes, foreign


def plain(d):
    """An object as text, without its id and the parts that the server fills in."""
    return json.dumps({**{k: v for k, v in d.items() if k != "id"}, "metadata": {k: v for k, v in d["metadata"].items() if k not in ("date", "modified", "supports")}}, sort_keys=True)


def same_content(st, space, bundle):
    """True if our objects in this space are exactly the ones in rules/wazuh5/bundle.json."""
    if not st.integration[space]: return False
    return all(sorted(plain(d) for d in have if d["id"] in st.ours[k]) == sorted(plain(d) for d in bundle[k])
               for k, have in (("rules", st.rules[space]), ("decoders", st.decoders[space])))


# ---- decide ---------------------------------------------------------------------------------------------------------
def waiting_problem(st, source):
    listed = st.waiting[source]
    return [f"{len(listed)} other change(s) wait to go from {source} to {NEXT[source]}: " + "; ".join(listed[:5]) + (" ..." if len(listed) > 5 else "") + ". Promote or undo them first, then run this again."] if listed else []


def install_problems(st, bundle, live):
    if st.strangers: return [f"another detector already has our name: {', '.join(st.strangers)}. It is not ours, so we do not touch it. Rename it first."]
    if st.integration["test"] and not same_content(st, "test", bundle): return [f"{NAME} is installed with other content than this release, in: {', '.join(st.where())}. To replace it, use --update."]
    if st.where():
        done = st.integration["custom"] and {d["name"] for d in st.detectors} == set(detector_names()) and st.monitors_found() == st.monitor_names
        return [f"the integration {NAME} already exists in: {', '.join(st.where())}. " + (
            "It is live." + (" Parts of an older version are left. Remove them with --update." if st.old_monitors or st.old_detectors else "") if done else "To finish or go live with it, use --to live --resume." if st.integration["test"] else "An earlier run did not finish.") + " To replace it, use --update if it is live, or --uninstall."]
    out = waiting_problem(st, "draft") + (waiting_problem(st, "test") if live else [])
    root = st.policy["draft"].get("root_decoder")
    if root:
        name = next((d["name"] for d in st.decoders["draft"] if d["id"] == root), root)
        out.append(f"your draft space already has the root decoder {name}. A space has only one. Add our decoders under yours by hand.")
    clash = sorted({r["metadata"]["title"] for r in st.rules["draft"]} & {r["metadata"]["title"] for r in bundle["rules"]}) + sorted({d["name"] for d in st.decoders["draft"]} & {d["name"] for d in bundle["decoders"]})
    if clash: out.append("your draft space already has objects with these names: " + "; ".join(clash))
    if live and (st.detectors or st.monitors): out.append("our detector or monitors are still there from an earlier installation. Remove them with --uninstall.")
    return out


def resume_problems(w, st, bundle):
    if not st.integration["test"]: return ["there is nothing in the test space to resume. Use --to live, or --uninstall if parts of our content are left."]
    out = waiting_problem(st, "draft") + waiting_problem(st, "test")
    if not same_content(st, "test", bundle): out.append("our content in the test space differs from rules/wazuh5/bundle.json. Use --uninstall, then --to live.")
    if any(foreign_changes(w, "draft", st.ours)[0].values()): out.append("our content in draft and test differs. Use --uninstall, then --to live.")
    out += detector_faults(st)
    if st.strangers: out.append(f"another detector already has our name: {', '.join(st.strangers)}. Rename it first.")
    if st.integration["custom"] and not same_content(st, "custom", bundle): out.append("the live content is another version. Use --update.")
    return out


def uninstall_problems(st, bundle):
    out = waiting_problem(st, "draft") + waiting_problem(st, "test")
    titles, sigma, names = {r["metadata"]["title"] for r in bundle["rules"]}, {r["sigma_id"] for r in bundle["rules"]}, {d["name"] for d in bundle["decoders"]}
    extra = {r["metadata"]["title"] for s in SPACES for r in st.rules[s] if r["id"] in st.ours["rules"] and r["metadata"]["title"] not in titles and r.get("sigma_id") not in sigma}
    extra |= {d["name"] for s in SPACES for d in st.decoders[s] if d["id"] in st.ours["decoders"] and d["name"] not in names} | {f"kvdb {i}" for i in st.ours["kvdbs"]}
    if extra: out.append(f"the integration {NAME} also holds objects that are not in this release: " + "; ".join(sorted(extra)) + ". Move or delete them first, or use the release that installed them.")
    others = [d for d in st.decoders["draft"] if d["id"] not in st.ours["decoders"]]
    if st.policy["draft"].get("root_decoder") in st.ours["decoders"] and (others or st.tables): out.append("other content in your draft space needs our root decoder: " + "; ".join([d["name"] for d in others] + st.tables) + ". Set another root decoder first.")
    elif children := [d["name"] for d in others if names & set(d.get("parents") or [])]: out.append("these decoders are built on ours: " + "; ".join(children) + ". Change their parents first.")
    if st.detectors and not os.access(os.getcwd(), os.W_OK): out.append(f"cannot write to {os.getcwd()}. A copy of the detector is kept there during the work. Start this from another folder.")
    if BLOCK in {m.get("name") for m in st.all_monitors}: out.append("blocking is still installed. Run tools/enable_blocking.py --remove first.")
    if st.old_detectors: out.append("a detector of an older version is still there: " + "; ".join(d["name"] for d in st.old_detectors) + ". Run --update first, it removes this detector.")
    elif st.borrowers: out.append("these detectors use our rules: " + "; ".join(st.borrowers) + ". Take our rules out of them first.")
    return out


LIMIT, BLOCK = "plugins.alerting.monitor.max_monitors", "AI attack agents: short block"  # the setting of the server, and the monitor of tools/enable_blocking.py
HISTORY = "plugins.alerting.alert_history_enabled"  # false in Wazuh 5.0.0
DAILY = "AI attack agents: daily test alarm"  # the monitor of tools/send_alarms.py
SPACE_LIMIT = "plugins.content_manager.max_rules"  # rules of all teams in one space
DETECTOR_LIMIT, RULE_LIMIT = "plugins.security_analytics.max_detectors", "plugins.security_analytics.max_rules_per_detector"


def setting(w, name):
    """The value of a number in the settings of the server, and where it is set."""
    found = need(w.call("GET", "/_cluster/settings?include_defaults=true&flat_settings=true"), "read the settings of the server")
    return next(((int(found[s][name]), s) for s in ("transient", "persistent", "defaults") if name in (found.get(s) or {})), (None, None))


def closed_alarms(w, keep=False):
    """Wazuh 5.0.0 deletes an alarm as soon as its time is over: for "High finding" that is about 10 minutes after the event. Say it, or switch the history on if keep is set."""
    def state():
        found = need(w.call("GET", "/_cluster/settings?include_defaults=true&flat_settings=true"), "read the settings of the server")
        return next((str(found[s][HISTORY]).lower() for s in ("transient", "persistent", "defaults") if HISTORY in (found.get(s) or {})), None)
    now = state()
    if now == "true": return keep and print("  done: the server already keeps closed alarms")
    if keep:
        need(w.call("PUT", "/_cluster/settings", {"persistent": {HISTORY: True}}), "switch on the history of alarms")
        if state() != "true": raise Stop(f"the server did not take the setting {HISTORY}, perhaps because a transient one goes before it. The rules are live, only closed alarms are not kept.")
        print("  done: the server now keeps closed alarms, by itself for 60 days")
    elif now == "false": print("  NOTE: this server deletes an alarm when it is over, often after about 10 minutes. Send the alarms to people (docs/send-alarms.md), and to keep the closed ones: python3 tools/install_wazuh5.py --to live --resume --keep-closed-alarms")


def detector_room(w, st, helpers=0):
    """Wazuh 5.0.0 allows 10 detectors, and 50 rules in each of them. An update creates the new detectors before it removes the old ones. Returns the problems."""
    missing = set(detector_names()) - {d["name"] for d in st.detectors}; used = [d for d in st.all_detectors if str(d.get("source")).lower() != "standard"]  # those of Wazuh itself do not count
    if not missing and not helpers: return []
    most, rules = setting(w, DETECTOR_LIMIT)[0], setting(w, RULE_LIMIT)[0]; biggest = max(len(set(d["rules"])) for d in SPEC)
    return ([f"the server allows {most} detectors and has {len(used)}. We need {len(missing) + helpers} more" + (f", {helpers} of them only during the update" if helpers else "") + f". Raise {DETECTOR_LIMIT}, or remove detectors that you do not need."] if most is not None and len(used) + len(missing) + helpers > most else []) + (
        [f"the server allows {rules} rules in one detector, but one of ours has {biggest}. Raise {RULE_LIMIT}."] if rules is not None and biggest > rules else [])


def monitor_room(w, st, raise_it=False):
    """Wazuh 5.0.0 allows 10 monitors and refuses the next one, so an installation or an update would stop in the middle. Ask before the first change.
    There must be a place for each of our monitors that is not there yet. Returns the problem as a list, or raises the limit if raise_it is set.
    If only blocking has no place, nothing stops: then this only says how to make one. So the standard limit is enough for our monitors."""
    there = st.all_monitors; going = len(st.old_monitors)  # an update removes the old ones first
    missing, used, (limit, where) = len(st.monitor_names - st.monitors_found()), len(there), setting(w, LIMIT); wanted = missing + (BLOCK not in {m.get("name") for m in there}); new = used + missing + 10
    if limit is None: print(f"  NOTE: the server does not show {LIMIT}. Wazuh 5.0.0 allows 10 monitors. {used} are in use" + (f", and {wanted} more are needed." if wanted else "."))
    if limit is None or not wanted or used - going + wanted <= limit: return []
    if (full := used - going + missing) <= limit and not raise_it:
        print(f"  NOTE: blocking has no place yet, {full} of {limit} monitors are in use" + (" after this" if missing else "") + f". Before you use tools/enable_blocking.py: python3 tools/install_wazuh5.py --to live --resume --raise-monitor-limit"); return []
    if not raise_it:
        return [f"the server allows {limit} monitors and has {used}" + (f", {going} of them old ones of ours that will go" if going else "") + f". We need {wanted} more places: {missing} for our monitors" + (" and 1 for blocking" if wanted > missing else "") + ". Your Wazuh administrator can raise the limit in the dashboard, under Dev Tools:\n\n"
                f'PUT _cluster/settings\n{{"persistent": {{"{LIMIT}": {new}}}}}\n\n    Or add --raise-monitor-limit, then this script sends exactly this command.']
    need(w.call("PUT", "/_cluster/settings", {"persistent": {LIMIT: new}}), "raise the limit of monitors")
    now, where = setting(w, LIMIT)
    if now is None or now < used - going + wanted: raise Stop(f"the server still allows only {now} monitors" + (f", because a transient setting {LIMIT} goes before the permanent one. Remove it first" if where == "transient" else "") + f". The permanent limit is now {new}. Nothing else was changed.")
    print(f"  done: the server now allows {now} monitors, before {limit}"); return []


# ---- change the server ----------------------------------------------------------------------------------------------
def put_policy(w, ours, root, modified=None):
    """Change only the root decoder of the draft policy. The policy is read again just before the write, so a setting that somebody
    else changed in the meantime is kept. The lists are left out, so the server keeps the stored ones."""
    policy = policy_of(w, "draft"); now = policy.get("root_decoder") or None
    if now and now not in ours["decoders"]:
        if root: raise Stop("somebody else set a root decoder in your draft space at the same time.")
        return  # not ours, so it stays
    if not (now or root or modified): return  # nothing to change
    meta = {k: policy["metadata"].get(k) or v for k, v in {"title": "Custom space", "author": "Custom", "description": "Custom space", "documentation": "", "references": []}.items()}
    if modified: meta["modified"] = modified
    need(w.cm("PUT", "/policy/draft", {"resource": {"metadata": meta, "root_decoder": root, **{k: bool(policy.get(k)) for k in ("enabled", "index_unclassified_events", "index_discarded_events")}}}), "set the root decoder")


def settle(w, space, ours, present, root=None):
    """Searches on the server lag about a second behind writes, and a promotion is built from a search: an early one can miss
    rules without an error. So wait until the space holds all of our objects (present), or none of them."""
    for _ in range(30):
        policy = policy_of(w, space); held = {k: {d["id"]: d for d in documents(w, k, space) if d["id"] in ours[k]} for k in OURS}
        listed = ours["integrations"] & set(policy.get("integrations") or [])
        if not present: good = not listed and not any(held.values()) and policy.get("root_decoder") not in ours["decoders"]
        else: good = listed == ours["integrations"] and all(set(held[k]) == ours[k] for k in OURS) and (not root or policy.get("root_decoder") == root) and \
            all({i for d in held["integrations"].values() for i in d.get(k) or []} == ours[k] for k in ("rules", "decoders"))
        if good: return
        time.sleep(1)
    raise Stop(f"the {space} space does not {'hold all' if present else 'let go'} of our objects after 30 seconds.")


def promote(w, source, ours, present, root=None, ready=None, part=None):
    """Copy only our changes to the next space, then check that they arrived.
    ready(space): another check than settle(). part(changes): takes out what must wait."""
    ready = ready or (lambda space: settle(w, space, ours, present, root)); ready(source)
    for attempt in range(5):
        changes, foreign = foreign_changes(w, source, ours)
        if foreign: raise Stop(f"somebody else changed the {source} space at the same time: " + "; ".join(foreign[:5]))
        if part: part(changes)
        if not any(changes.values()): return print(f"  done: {NEXT[source]} already has the same content as {source}")
        r = w.call("POST", wazuh5.CM + "/promote", {"space": source, "changes": changes}, timeout=600)
        if r[0] == 400 and "Refresh the promotion preview" in str(r[1]) and attempt < 4: time.sleep(2); continue  # nothing was written
        need(r, f"promote {source} to {NEXT[source]}"); break
    ready(NEXT[source])
    print(f"  done: {source} -> {NEXT[source]}")


def clear_draft(w, ours):
    """Delete our objects from the draft space. A copy in another space has another key there, so it cannot be hit."""
    put_policy(w, ours, None)
    for kind in ("rules", "decoders", "integrations"):  # an integration can be deleted only when it is empty
        for i in sorted(ours[kind]):
            r = w.cm("DELETE", f"/{kind}/{i}")
            if r[0] != 404: need(r, f"delete {kind[:-1]} {i} from draft")
    settle(w, "draft", ours, False)


def load(w, st, bundle, monitors):
    """Load into draft, then promote to test. If this fails, draft is put back as it was. Returns the integration id."""
    before, made, promoting = st.policy["draft"], {k: set() for k in KINDS}, False
    def add(kind, resource, what):
        body = {"resource": resource} if kind == "integrations" else {"integration": iid, "resource": resource}
        i = need(w.cm("POST", f"/{kind}", body), f"create {what}", "message")
        if not i or not isinstance(i, str): raise Stop(f"create {what}: the server did not answer with an id.")
        made[kind].add(i); return i
    try:
        iid = add("integrations", bundle["integration"], "the integration")
        ids = {d["name"]: add("decoders", d, d["name"]) for d in bundle["decoders"]}
        for r in bundle["rules"]: add("rules", r, f"the rule '{r['metadata']['title']}'")
        settle(w, "draft", made, True)  # before the policy is written: the server fills in its integration list from a search
        root = ids[next(d["name"] for d in bundle["decoders"] if not d.get("parents"))]; put_policy(w, made, root)
        print(f"  done: draft has {len(ids)} decoders and {len(made['rules'])} rules")
        promoting = True; promote(w, "draft", made, True, root)
        return iid
    except (Exception, KeyboardInterrupt) as e:
        why, left = reason(e), "Nothing is live."
        if promoting and isinstance(e, (NoAnswer, KeyboardInterrupt)):
            raise Stop(f"{why} The step from draft to test may or may not be finished. Run this script without options, then use --to live --resume or --uninstall.") from None
        print("  failed, removing our objects from draft again")
        try:
            time.sleep(3); now = State(w, bundle, monitors)  # also finds an object whose answer got lost
            if now.integration["test"]: left = "Parts of our content are in the test space. Remove them with --uninstall. Nothing is live."
            clear_draft(w, {k: made[k] | now.ours[k] for k in KINDS})
            if neutral(policy_of(w, "draft"), now.ours) == neutral(before, now.ours): put_policy(w, now.ours, None, before["metadata"].get("modified"))  # give the old change date back
        except (Exception, KeyboardInterrupt) as second:
            raise Stop(f"{why} | The clean-up of draft failed too: {reason(second)} | Nothing is live. Use --uninstall to remove what is left.") from None
        raise Stop(f"{why} | Our objects were removed from your draft space again. {left}") from None


def log_test(w, iid):
    body = {"integration": iid, "space": "test", "queue": 1, "location": "/var/log/nginx/ai.json", "event": json.dumps(SAMPLE, separators=(",", ":")), "trace_level": "NONE"}
    try:
        empty = 0
        for turn in range(13):
            answer = w.cm("POST", "/logtest", body)
            try: engine = answer[1]["message"]["normalization"]["error"]["code"] == "ENGINE_ERROR"
            except (LookupError, TypeError): engine = False
            if engine and turn < 12: time.sleep(5); continue  # the engine is loading the new test space: it needs some seconds, on a busy server more
            hits = [m["rule"]["title"] for m in need(answer, "log test", "message", "detection", "matches")]
            if hits: break
            empty += 1  # a server that is short of memory also answers "nothing found"
            if empty == 3: raise Stop("the log test in the test space found nothing for our sample event, in 3 tries. A server without enough memory can be the reason, see step 8 in docs/install-wazuh5.md.")
            time.sleep(5)
        else: raise Stop("the log test never found our sample event. See step 8 in docs/install-wazuh5.md.")
    except Stop as e: raise Stop(f"{e} | Our content stays in the draft and test spaces. This run activated nothing. Use --uninstall, or --to live --resume to try again.") from None
    print("  done: log test, a sample event matched:", "; ".join(hits))


def detector_body(spec, st):
    """One detector. Its rules are given by title in bundle.json, the server wants their ids."""
    rule_ids = rule_ids_for(spec, st)
    if len(rule_ids) != len(set(spec["rules"])): raise Stop(f"the detector {NAME + spec['suffix']} needs {len(set(spec['rules']))} rules, but {len(rule_ids)} were found.")
    return {"type": "detector", "name": NAME + spec["suffix"], "detector_type": NAME, "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "triggers": [],
            "inputs": [{"detector_input": {"description": "AI attack agents", "indices": [spec["index"]], "custom_rules": [{"id": i} for i in sorted(rule_ids)], "pre_packaged_rules": []}}]}


LONGEST_QUERY = 32000  # search.query.max_query_string_length of a new server
GIVEN = False  # the content comes from --content


def query_length(rule):
    """The length of the query as the detector will use it: Wazuh writes "_INDEX_ID" behind every field name (ID: 22 characters). None: the server did not show the query."""
    value = lambda key: [x["value"] if isinstance(x, dict) else str(x) for x in rule.get(key) or []]
    text, names = " ".join(value("queries")), set(value("query_field_names"))
    if not text or not names: return None
    return len(text) + sum(len(re.findall(r"(?<![\w.])" + re.escape(n) + ":", text)) for n in names) * (max(len(d["index"]) for d in SPEC) + 24)


def wait_for_rules(w, ids, space):
    """Wazuh only logs it when Security Analytics did not take a rule, so look for all of them. Asks for our own rules only, never for all rules.
    A query above the limit is worse: the server takes the rule, and it never finds anything. Only the log of the indexer says so. So we count, before anything is live."""
    query = {"bool": {"filter": [{"terms": {"rule.document.id": sorted(ids)}}, {"term": {"rule.space": space}}]}}
    for _ in range(15):
        sources = [h["_source"] for h in search(w, RULES + "/_search?pre_packaged=false", query)]
        found = {(s.get("document") or s["rule"]["document"])["id"] for s in sources}
        if ids <= found: break
        time.sleep(2)
    else: raise Stop(f"{len(ids - found)} of our {len(ids)} rules in the {space} space did not reach Security Analytics.")
    if space != "test": return
    size = {(s.get("metadata") or {}).get("title") or (s.get("document") or {}).get("id"): query_length(s) for s in sources}; long = sorted(t for t, n in size.items() if n and n > LONGEST_QUERY); unknown = sum(n is None for n in size.values())
    if long: what = f"{len(long)} of our rules have a query above the limit of {LONGEST_QUERY} characters, so they never find anything on this server: {'; '.join(long)}."
    if long and not GIVEN: raise Stop(what + " Nothing of this version is live.")
    if long: return print("  NOTE:", what)  # an older version, brought back with --content: it must stay possible
    print(f"  done: the longest query of our rules has {max((n for n in size.values() if n), default=0)} characters, the server takes {LONGEST_QUERY}" + (f". NOTE: the server did not show the query of {unknown} rules" if unknown else ""))


def create_detector(w, body):
    """Create it, then wait until the server lists it. If the answer got lost, the detector may exist, so look before giving up."""
    known, lost = detector_ids(w, body["name"]), None
    try: need(w.call("POST", DETECTORS, body, timeout=120), "create the detector")
    except NoAnswer as e: lost = e
    for _ in range(15):
        if detector_ids(w, body["name"]) - known: return
        time.sleep(2)
    raise lost or Stop("the server accepted the detector, but does not list it.")


def try_monitor(w, m):
    trial = need(w.call("POST", MONITORS + "/_execute?dryrun=true", m), f"try the monitor '{m['name']}'")
    errors = [e for e in [trial.get("error"), (trial.get("input_results") or {}).get("error"), *(t.get("error") for t in (trial.get("trigger_results") or {}).values())] if e]
    if errors: raise Stop(f"the monitor '{m['name']}' does not run: {json.dumps(errors)[:400]}")


def go_live(w, st, monitors):
    """test -> custom, then the detector and the monitors. Keeps what is already there."""
    hint, live = "To continue after you fixed the cause, use --to live --resume. To undo, use --uninstall.", bool(st.integration["custom"])
    there = {d["name"] for d in st.detectors}; detector = there == set(detector_names())
    try:
        if not live: wait_for_rules(w, st.ours["rules"], "test")  # a problem with the rules must show up before anything is live
        live = True; promote(w, "test", st.ours, True)
        if not detector:
            wait_for_rules(w, st.ours["rules"], "custom")
            for spec in SPEC:
                if NAME + spec["suffix"] in there: continue
                create_detector(w, detector_body(spec, st)); there.add(NAME + spec["suffix"]); print("  done: detector", NAME + spec["suffix"])
            detector = True
        have = st.monitors_found()
        for m in monitors:
            if m["name"] in have: continue
            try_monitor(w, m); need(w.call("POST", MONITORS, m), f"create the monitor '{m['name']}'"); print("  done: monitor", m["name"])
    except (Exception, KeyboardInterrupt) as e:
        state = "Nothing is live." if not live else "The detectors are in place." if detector else f"Working: {', '.join(sorted(there)) or 'no detector'}. Missing or not confirmed: {', '.join(n for n in detector_names() if n not in there)}. Rules without their detector find nothing."
        raise Stop(f"{reason(e)} | {state} {hint}") from None


def save_detectors(detectors):
    """Write a copy of each detector before anything is changed. The file name holds the id, so no copy replaces another one."""
    saved = {}
    try:
        for d in detectors:
            path = f"{BACKUP}-{re.sub('[^A-Za-z0-9_-]', '_', d['_id'])}.json"
            with open(path, "x", encoding="utf-8") as f: saved[path] = d; json.dump(detector_copy(d), f, indent=1)  # "x": a copy from an earlier, failed run is never replaced
    except OSError as e:
        forget(saved); raise Stop(f"nothing was changed. Cannot write a copy of the detector: {e}. If the file is a copy from an earlier run, move it to a safe place first. Otherwise start this from another folder.") from None
    return saved


def looks_ours(m):
    """Another team can use the same monitor name. Ours has a trigger with exactly that name and reads only Wazuh findings or events."""
    first = next(iter((m.get("triggers") or [{}])[0].values()), {}) if m.get("triggers") else {}
    names = [i for x in m.get("inputs") or [] for i in (x.get("search") or {}).get("indices") or []]
    return first.get("name") == m["name"] and bool(names) and all(i.startswith(("wazuh-findings-v5", "wazuh-events-v5")) for i in names)


def detector_copy(d): return {k: d[k] for k in ("type", "name", "detector_type", "enabled", "threat_intel_enabled", "schedule", "inputs", "triggers") if k in d}


def forget(paths):
    for p in paths:
        if os.path.exists(p): os.remove(p)


def by_hand(w, paths):
    """The commands that create the detectors again. They check the certificate in the same way as this script."""
    ca, name, u = os.environ.get("WAZUH_CA"), os.environ.get("WAZUH_TLS_NAME"), urllib.parse.urlsplit(w.url)
    host, port, url = u.netloc.rsplit(":", 1)[0] if u.port else u.netloc, u.port or 443, w.url
    if name: url = f"https://{name}:{port}{u.path}"
    command = ["curl", *(["--cacert", os.path.abspath(ca)] if ca else []), *(["--connect-to", f"{name}:{port}:{host}:{port}"] if name else []),
               "-u", os.environ.get("WAZUH_USER", "admin"), "-H", "Content-Type: application/json", "-X", "POST", url + DETECTORS, "-d"]
    return "\n".join("  " + shlex.join([*command, "@" + p]) for p in paths)


def restore_detectors(w, st, saved, tried, gone, unsure, why):
    """The live rules may still be there without their detector. Create again exactly the detectors that are gone. Always ends with Stop.
    saved: the copies, path -> detector. tried: the paths we sent a delete for. gone: those that the server confirmed. unsure: the one of them without a clear answer, or None."""
    todo, keep = {p: saved[p] for p in tried}, set()
    try:
        for _ in range(5 if unsure else 1):  # searches lag behind, and a delete without an answer may still be at work
            time.sleep(3); present = detector_ids(w)
            if unsure and saved[unsure]["_id"] not in present: break
        else: keep = {unsure} if unsure else set()  # still there, but the lost delete may come through later
        todo = {p: d for p, d in todo.items() if p in gone or d["_id"] not in present}  # the search can still show a deleted one
        if st.ours["integrations"] & {d["id"] for d in documents(w, "integrations", "custom")}:
            for path, d in list(todo.items()): create_detector(w, detector_copy(d)); del todo[path]
            end = "The detector is in place, so detection still works. Fix the cause, then run --uninstall again."
        else: end = "The live rules are already removed. Run --uninstall again to remove the rest."
    except (Exception, KeyboardInterrupt) as second:
        forget(set(saved) - set(todo) - keep)
        raise Stop(f"{why} | THE DETECTOR MAY BE MISSING. Without it the live rules find nothing. Creating it again failed: {reason(second)}\n"
                   f"Run this script without options. If it shows fewer than {len(saved)} detector(s), create what is missing by hand (curl asks for the password). Do not use curl -k.\n{by_hand(w, todo)}\n"
                   "Copy of the detector:\n  " + "\n  ".join(set(todo) | keep) + "\nWhen the detector is back, run --uninstall again.") from None
    forget(set(saved) - keep)
    raise Stop(f"{why} | {end}" + (f" The answer to one delete got lost, so check the detector again in 5 minutes with a run without options. A copy is in {unsure}." if keep else ""))


def uninstall(w, st):
    saved, tried, gone, unsure = save_detectors(st.detectors), [], set(), None
    try:
        if st.where():
            clear_draft(w, st.ours); print("  done: removed from draft")
            promote(w, "draft", st.ours, False)
        # Wazuh does not remove live rules while a detector depends on them, so the detector has to go first.
        for path, d in saved.items():
            tried.append(path); unsure = path; r = w.call("DELETE", f"{DETECTORS}/{d['_id']}", timeout=120); unsure = None
            if r[0] != 404: need(r, "delete the detector")
            gone.add(path); print("  done: detector removed:", d["name"])
        if st.where(): promote(w, "test", st.ours, False)
    except (Exception, KeyboardInterrupt) as e:
        if tried: restore_detectors(w, st, saved, tried, gone, unsure, reason(e))
        forget(saved); raise Stop(f"{reason(e)} | The detector and the live rules were not touched. Fix the cause, then run --uninstall again.") from None
    forget(saved)
    for m in st.monitors:
        r = wazuh5.drop_monitor(w, m["_id"])  # with its open alerts, or they stay in the list for ever
        if r[0] != 404: need(r, f"delete the monitor '{m['name']}'")
        print("  done: monitor removed:", m["name"])


# ---- replace the installed version ------------------------------------------------------------------------------------
# The live space is never empty, and a detector always has rules.
# A detector looks once a minute at all new events, and it uses the text that a rule has at that moment. If a rule and its decoder change together, there are for
# some time events of the old and of the new decoder. So old and new rules must both be at work, from before the manager loads the new decoders until the last old event was checked:
#   1. draft and test get the new version. A changed rule comes as a new object, and the old one stays. A sample event is tried. Nothing live has changed yet.
#   2. live: the new rules, with helper detectors that use only them. Then the decoders. Wait until each manager has loaded them and the old detectors have looked once more.
#      If we do not see that the manager has them, the update stops here with exit code 3. Old and new rules stay at work, and the next --update waits again before it removes anything.
#   3. live: the detectors get the rules of the new version, then the monitors. The helpers work two minutes longer. Until here every error puts the old version back.
#   4. the parts that the new version does not have are removed.
# If no decoder changes, there are no old and new events, so step 2 needs no helpers and no waiting.
def name_of(kind, d): return d["name"] if kind == "decoders" else d["metadata"]["title"]


def held(st, kind, space): return {d["id"]: d for d in getattr(st, kind)[space] if d["id"] in st.ours[kind]}


class Plan:
    """What the draft space needs to hold this version. change: id -> new content. add: new objects. drop: ids that only the old version has."""
    def __init__(self, st, bundle):
        self.change, self.add, self.drop = {}, {}, {}
        for k in ("decoders", "rules"):
            have, want = {name_of(k, d): d for d in held(st, k, "draft").values()}, {name_of(k, d): d for d in bundle[k]}
            self.change[k] = {have[n]["id"]: d for n, d in want.items() if n in have and plain(have[n]) != plain(d)}
            self.add[k] = [d for n, d in want.items() if n not in have]
            keep = {d["id"] for n, d in have.items() if n in want}
            self.drop[k] = {d["id"]: d for s in SPACES for d in held(st, k, s).values() if d["id"] not in keep}  # also the old text of a rule, if an update did not finish


def update_problems(w, st, bundle):
    where, ids = st.where(), {d["id"] for d in st.integration.values() if d}
    if not st.integration["custom"]: return [f"{NAME} is not live on this server. " + ("Use --to live --resume or --uninstall." if where or st.detectors or st.monitors else "Use --to live.")]
    if len(where) != len(SPACES) or len(ids) != 1: return [f"{NAME} must be in draft, test and custom with the same id. It is in: {', '.join(where)}. Use --uninstall, then --to live."]
    out, plan = waiting_problem(st, "draft") + waiting_problem(st, "test"), Plan(st, bundle)
    if st.strangers: out.append(f"another detector already has our name: {', '.join(st.strangers)}. It is not ours, so we do not touch it. Rename it first.")
    root = st.policy["draft"].get("root_decoder")
    if root not in st.ours["decoders"]: out.append("the root decoder of your draft space is not ours. Work on it by hand.")
    # An older version may have rules that we do not know. Ours have one of our authors, and a Sigma id or a name like decoder/ai-...
    authors = KNOWN_AUTHORS | {bundle["integration"]["metadata"]["author"]}
    foreign = [name_of(k, d) for k in plan.drop for d in plan.drop[k].values() if d["metadata"].get("author") not in authors or not (d.get("sigma_id") if k == "rules" else d["name"].startswith("decoder/ai-"))] + [f"kvdb {i}" for i in sorted(st.ours["kvdbs"])]
    if foreign: out.append(f"the integration {NAME} also holds objects that are not from us: " + "; ".join(sorted(set(foreign))) + ". Move them to an integration of your own first.")
    mine = {d["metadata"]["title"] for d in bundle["rules"]}, {d["name"] for d in bundle["decoders"]}
    clash = sorted(({r["metadata"]["title"] for r in st.rules["draft"] if r["id"] not in st.ours["rules"]} & mine[0]) | ({d["name"] for d in st.decoders["draft"] if d["id"] not in st.ours["decoders"]} & mine[1]))
    if clash: out.append("your draft space already has other objects with these names: " + "; ".join(clash))
    gone = {d["name"] for d in plan.drop["decoders"].values()}
    if children := [d["name"] for d in st.decoders["draft"] if d["id"] not in st.ours["decoders"] and gone & set(d.get("parents") or [])]: out.append("these decoders are built on decoders that the new version does not have: " + "; ".join(children) + ". Change their parents first.")
    lost = set(plan.drop["rules"]); old = {d["_id"] for d in st.old_detectors}
    if users := [d["name"] for d in st.all_detectors if not is_ours(d) and d["_id"] not in old and used_rules(d) & lost]: out.append("these detectors use rules that the new version does not have: " + "; ".join(sorted(users)) + ". Take these rules out first: " + "; ".join(sorted({name_of("rules", d) for d in plan.drop["rules"].values()})))
    most, more = setting(w, SPACE_LIMIT)[0], len(both_texts(st, plan)) + len(plan.add["rules"])
    if more and most is not None and len(st.rules["draft"]) + more > most: out.append(f"the server allows {most} rules in one space and has {len(st.rules['draft'])}. During the update we need {more} more. Raise {SPACE_LIMIT}.")
    return out + [f for f in detector_faults(st) if " times (" in f]


def up_to_date(st, bundle):
    return all(same_content(st, s, bundle) for s in SPACES) and not detector_faults(st) and {d["name"] for d in st.detectors} == set(detector_names()) and not st.old_detectors and not st.old_monitors and not unloaded(st)


def save_version(st):
    """Write the live version as a content folder, so that --update --content FOLDER brings it back."""
    def clean(d): return {**{k: v for k, v in d.items() if k != "id"}, "metadata": {k: v for k, v in d["metadata"].items() if k not in ("date", "modified", "supports")}}
    titles = {i: d["metadata"]["title"] for i, d in held(st, "rules", "custom").items()}; parents = {d["name"]: d.get("parents") or [] for d in held(st, "decoders", "custom").values()}
    def order(d): return max([1 + depth(p) for p in d.get("parents") or []], default=0), d["name"]
    def depth(name, n=0): return 0 if n > 20 else max([1 + depth(p, n + 1) for p in parents.get(name, [])], default=0)
    spec, taken = [], {}
    in_use = [i for d in st.old_detectors + st.detectors if not is_helper(d) for i in used_rules(d)]; rank = lambda i: in_use[::-1].index(i) if i in in_use else len(in_use)
    texts = {}
    for i in sorted(titles, key=rank, reverse=True): texts[titles[i]] = i  # one text for each title: the one that a detector uses
    titles = {i: t for t, i in texts.items()}
    for d in [d for d in st.detectors + st.old_detectors if not is_helper(d)]:  # after an update that did not finish, the detectors of both versions are there. Then each rule goes into the copy once
        index = index_of(d); rules = {i for i in used_rules(d) if i in titles} - (taken.get(index, set()) if d in st.old_detectors else set()); taken.setdefault(index, set()).update(rules)
        if rules: spec.append({"suffix": d["name"][len(NAME):], "index": index, "rules": sorted(titles[i] for i in rules)})
    old = {"integration": {k: v for k, v in clean(st.integration["custom"]).items() if k not in OURS + KINDS}, "decoders": sorted(map(clean, held(st, "decoders", "custom").values()), key=order), "rules": [clean(d) for i, d in held(st, "rules", "custom").items() if i in titles], "detectors": spec}
    monitors = [monitor_copy(m) for m in st.monitors + st.old_monitors]
    folder = os.path.abspath(f"{NAME}-before-{time.strftime('%Y%m%d-%H%M%S')}")
    try:
        os.mkdir(folder, 0o700)  # the copy can hold your own decoy names
        for name, data in (("bundle.json", old), ("monitors.json", monitors)):
            with open(os.path.join(folder, name), "x", encoding="utf-8") as f: json.dump(data, f, indent=1, ensure_ascii=False)
    except OSError as e: raise Stop(f"nothing was changed. Cannot write a copy of the old version: {e}. Start this from another folder.") from None
    return folder


def monitor_copy(m): return {k: m[k] for k in ("type", "name", "monitor_type", "enabled", "schedule", "inputs", "triggers") if k in m}


def merged_monitor(new, have):
    """The new monitor in place of the old one. What you set stays: on or off, and your actions, for example an e-mail. The trigger ids stay too, so open alerts are closed as usual.
    The actions on the server count, not the ones in `new`: a copy of an older version (--content) holds the actions of that day."""
    new = copy.deepcopy(new); new["enabled"] = have.get("enabled", True); old = {t.get("name"): t for x in have.get("triggers") or [] for t in x.values()}
    for t in (t for x in new.get("triggers") or [] for t in x.values()):
        if t.get("name") in old: t["id"] = old[t["name"]]["id"]; t["actions"] = old[t["name"]].get("actions") or []
    return new


def arrived(w, space, iid, want, gone, root):
    """Like settle(), but it also compares the content: a search that is a second old would show the old text of a changed rule.
    want: kind -> id -> text of the object, or None if any text is good. gone: kind -> ids that must not be there."""
    for _ in range(40):
        now = {k: {d["id"]: plain(d) for d in documents(w, k, space)} for k in want}; item = next((d for d in documents(w, "integrations", space) if d["id"] == iid), {}); policy = policy_of(w, space)
        wrong = [i for k in want for i, text in want[k].items() if i not in now[k] or text not in (None, now[k][i])] + [i for k in gone for i in gone[k] if i in now[k]]
        if not wrong and iid in (policy.get("integrations") or []) and policy.get("root_decoder") == root and all(set(item.get(k) or []) == set(want[k]) for k in want): return
        time.sleep(1)
    raise Stop(f"the {space} space does not show the expected content after 40 seconds ({len(wrong)} objects differ).")


def copy_on(w, source, ours, ready, part=None):
    """promote(), but a lost answer is no error if the content arrives all the same."""
    try: promote(w, source, ours, True, ready=ready, part=part)
    except NoAnswer as e:
        print("  the answer got lost, looking at the server"); time.sleep(5)
        try: ready(NEXT[source])
        except NoAnswer: raise e from None
        print(f"  done: {source} -> {NEXT[source]}")


def put_detector(w, d, body):
    need(w.call("PUT", f"{DETECTORS}/{d['_id']}", body, timeout=120), f"change the detector {d['name']}")
    for _ in range(15):
        if any(used_rules(x) == used_rules(body) for x in (unwrap(h, "detector") for h in search(w, DETECTORS + "/_search", {"ids": {"values": [d["_id"]]}}))): return
        time.sleep(2)
    raise Stop(f"the server took the new rules of the detector {d['name']}, but does not list them.")


def inherited(body, old):
    """Alarms that you added to an old detector. Each new detector that takes over some of its rules gets them too."""
    out = []
    for t in (t for d in old if index_of(d) == index_of(body) and used_rules(d) & used_rules(body) for t in d.get("triggers") or []):
        t = {k: v for k, v in t.items() if k != "id"}
        if t not in out: out.append(t)
    return out


def reads(w):
    """Two counters of the server: searches in the policies, and snapshots ("point in time") of the decoders that were closed. A manager looks at the policies every 2 minutes. Only when it loads
    a version it takes a snapshot of the decoders, reads them and closes it. The pages of the dashboard read both too, but without a snapshot. None: this user may not see them."""
    code, r = w.call("GET", "/wazuh-threatintel-policies,wazuh-threatintel-decoders/_stats/search")
    try: return [next(x["total"]["search"][what] for n, x in r["indices"].items() if part in n) for part, what in (("policies", "query_total"), ("decoders", "point_in_time_total"))] if code == 200 else None
    except (LookupError, TypeError, AttributeError, StopIteration): return None


def wait_for_managers(w, before):
    """Wait until every manager has the version that is live now. The server does not tell us, and a load can fail. So we look for this: a manager loads, and then for LOOK seconds nobody loads,
    although a manager looks. A manager that looks and does not load has this version. One that failed, or a second one that was not there yet, would load in this time.
    before: the counters from before the last change. We must not search in the policies ourselves in the meantime. Returns the seconds until the last load. None: nobody loaded. False: somebody loaded, but it did not end well."""
    start, last, looked = time.time(), None, False
    while before and time.time() < (last or start) + WAIT and time.time() < start + 3 * WAIT:
        time.sleep(2.5); now = reads(w) or before
        if now[1] > before[1]:
            if not last: print(f"  a manager loads them, after {round(time.time() - start)} seconds. Waiting {LOOK} seconds more, until we know that every manager has them and the old detectors have checked the last old events")
            last, looked = time.time(), False
        elif now[0] > before[0] and last and time.time() > last + 30: looked = True  # not a search that still belongs to the load
        before = now
        if looked and time.time() >= last + LOOK: return round(last - start)
    return False if last else None


def stamp_policy(w, ours, root):
    """Give the draft policy a new date. Why: the manager loads the live space only if the hash of the space changed. Wazuh 5.0.0 makes this hash from the policy of the live space, but it takes
    the hashes of the integration, the decoders and the rules from the DRAFT space (SpaceService.getDocumentSource asks for the id of an object, and only the copy in draft has this id as its key).
    So if draft is already finished, decoders that go live later do not change the hash, and the manager does not load them. A policy with a new date does change it. Returns the date."""
    date = datetime.datetime.fromtimestamp(time.time(), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"); put_policy(w, ours, root, date); return date


def date_of(policy): return policy["metadata"].get("modified")


def unloaded(st):
    """True if an earlier update stopped before we saw the managers load the new decoders. Its signs: the policy in draft has another date than the live one, a helper detector, or the old text of a rule."""
    return date_of(st.policy["draft"]) != date_of(st.policy["custom"]) or any(is_helper(d) for d in st.old_detectors) or bool(parked(st))


def parked(st):
    """Rules that wait for their removal: in draft they have "(old, time)" in the title, and the live space still uses their old text. A title can be there only once in draft."""
    return {i for i, d in held(st, "rules", "draft").items() if re.search(r" \(old, [^()]+\)$", d["metadata"]["title"])}


def load_decoders(w, ours, root, date, before, back):
    """Wait until every manager has the live space. If we do not see it, give the space a new hash once and wait again. date: the date of the live policy. before: the counters from before the
    promotion. While we wait, the policy in draft has a newer date than the live one: if this run dies, the next one sees that. Returns the seconds, or stops with NotLoaded."""
    for again in (False, True):
        newer = stamp_policy(w, ours, root); print(f"  the new decoders are in the live space. Waiting for the manager, at most {WAIT // 60} minutes. Old and new rules work in the meantime.")
        seconds = wait_for_managers(w, before)
        if seconds is not None and seconds is not False: put_policy(w, ours, root, date); return seconds
        before = reads(w)
        if again or not before or seconds is False: break  # a new hash does not help a manager that fails
        print("  we did not see that the manager has them. Giving the live space a new hash, so that it looks again")
        def dated(space):
            for _ in range(40):
                if date_of(policy_of(w, space)) == newer: return
                time.sleep(1)
            raise Stop(f"the {space} space does not show the new date of the policy after 40 seconds.")
        def policy_only(changes): changes.update({k: [] for k in changes if k != "policy"})
        for source in NEXT: copy_on(w, source, ours, dated, policy_only)
        date = newer
    raise NotLoaded("THE UPDATE IS NOT FINISHED, BUT NOTHING IS LOST. " + ("We did not see that the manager has the new decoders." if before else "This user may not see the counters of the server, so we cannot see if the manager has loaded the new decoders.") + """
  - The old and the new rules are both live. Nothing of the old version was removed, so every event is checked before and after the manager loads. An alert can come twice.
  - Look on every manager: grep CM::Sync /var/wazuh-manager/logs/wazuh-manager.log | tail
    Good is "Successfully synchronized space 'custom'" with a time after this message. If there is nothing new: does the manager run, and does it reach the indexer?
  - Then run the same command again. It waits for the manager and finishes the update.""" + ("" if before else " Add --manager-has-loaded, because it cannot see this itself.") + f"\n  - Or go back to the old version: --update --content {back}")


def new_decoders(plan): return any(x["decoders"] for x in (plan.change, plan.add, plan.drop))


def both_texts(st, plan):
    """Changed rules that need their old text until the last event of the old decoders was checked. If only the level or the description changed, one text is enough."""
    old = held(st, "rules", "draft"); return {i for i, d in plan.change["rules"].items() if new_decoders(plan) and any(old[i].get(k) != d.get(k) for k in ("detection", "logsource"))}


def helpers_needed(st, plan):
    titles = {plan.change["rules"][i]["metadata"]["title"] for i in both_texts(st, plan)} | {d["metadata"]["title"] for d in plan.add["rules"]}
    return sum(bool(titles & set(spec["rules"])) for spec in SPEC) if new_decoders(plan) else 0


def with_rules(body, ids): return {**body, "inputs": [{"detector_input": {**body["inputs"][0]["detector_input"], "custom_rules": [{"id": i} for i in sorted(ids)]}}]}


def update(w, st, bundle, monitors, seen=False, load_again=False):
    """seen: the user saw that the manager has loaded the decoders that are live now. load_again: the user is not sure about that."""
    iid, plan, ours = st.integration["custom"]["id"], Plan(st, bundle), {k: set(v) for k, v in st.ours.items()}
    folder = save_version(st); print("  done: a copy of the old version is in", folder)
    step, live, born, date, left_over = "draft", False, time.time(), None, unloaded(st); there = {d["name"]: plain(d) for d in held(st, "decoders", "custom").values()}; top = next(d["name"] for d in bundle["decoders"] if not d.get("parents"))
    decoders = any(there.get(d["name"]) != plain(d) for d in bundle["decoders"]) or name_of("decoders", held(st, "decoders", "custom").get(st.policy["custom"].get("root_decoder")) or {"name": None}) != top
    if not decoders and left_over and not seen: decoders = True; print("  An earlier update did not finish. So we wait again until the manager has the new decoders. Until then nothing old is removed.")
    if not decoders and load_again: decoders = True
    if not decoders and left_over: print(f"  You saw the manager load the new decoders. Waiting {LAG + RUN} seconds, until the old detectors have checked the last events before that"); time.sleep(LAG + RUN)
    if helpers_needed(st, plan): print("  Decoders and rules change together. So the old and the new rules work side by side for some minutes, and the update takes about 9 to 11 minutes. Do not stop it.")
    try:
        # ---- 1. draft and test
        texts = {k: {i: plain(d) for i, d in held(st, k, "draft").items()} for k in ("decoders", "rules")}; names = {k: {name_of(k, d): i for i, d in held(st, k, "draft").items()} for k in texts}
        def create(k, d):
            i = need(w.cm("POST", f"/{k}", {"integration": iid, "resource": d}), f"create '{name_of(k, d)}'", "message")
            if not i or not isinstance(i, str): raise Stop(f"create '{name_of(k, d)}': the server did not answer with an id.")
            ours[k].add(i); names[k][name_of(k, d)] = i; texts[k][i] = plain(d); return i
        def change(k, i, d): need(w.cm("PUT", f"/{k}/{i}", {"resource": d}), f"change '{name_of(k, d)}' in draft"); texts[k][i] = plain(d)
        for i, d in plan.change["decoders"].items(): change("decoders", i, d)
        for d in plan.add["decoders"]: create("decoders", d)
        mine = {d["_id"] for d in st.detectors + st.old_detectors}; lent = {i for d in st.all_detectors if d["_id"] not in mine for i in used_rules(d)}  # a detector of somebody else uses it, so it keeps its id
        double = both_texts(st, plan); was, stamp = {}, time.strftime("%Y%m%d-%H%M%S")  # was: new id -> old id
        for i, d in plan.change["rules"].items():
            if i in double & lent: print(f"  NOTE: a detector of somebody else uses the rule '{name_of('rules', d)}'. So it has only one text, and it may not check some events during this update.")
            if i not in double - lent: change("rules", i, d); continue
            old = held(st, "rules", "draft")[i]  # a title can be there only once in draft. This title does not leave draft, the live rule keeps its own
            change("rules", i, {**{k: v for k, v in old.items() if k != "id"}, "metadata": {**old["metadata"], "title": f"{old['metadata']['title']} (old, {stamp})"}}); was[create("rules", d)] = i
        for d in plan.add["rules"]: create("rules", d)
        final = {k: {names[k][name_of(k, d)] for d in bundle[k]} for k in texts}; drop = {k: ours[k] - final[k] for k in texts}
        root = names["decoders"][next(d["name"] for d in bundle["decoders"] if not d.get("parents"))]; old_root = st.policy["draft"].get("root_decoder")
        if root != old_root: arrived(w, "draft", iid, texts, {}, old_root)
        if root != old_root or decoders: date = stamp_policy(w, ours, root)
        count = lambda part: " and ".join(f"{len(part[k])} {k[:-1] if len(part[k]) == 1 else k}" for k in ("rules", "decoders")); gone = sum(map(len, drop.values())) - len(was)
        print(f"  done: the new version is in draft, the live rules are still the old ones. Different from the old version: {count(plan.change)} changed, {count(plan.add)} new" + (f", {gone} that the new version does not have" if gone else ""))
        if was: print(f"  {len(was)} changed rule{'' if len(was) == 1 else 's'}: old and new text will be live side by side during the update, so you can see a rule twice. In draft the old one has \"(old, {stamp})\" in its title. The last step removes the old text.")
        want = {k: {i: None if i in drop[k] else t for i, t in texts[k].items()} for k in texts}
        def new_only(changes):  # the old parts stay in test and custom as they are, until the last step
            for k in texts: changes[k] = [c for c in changes.get(k) or [] if c["id"] not in drop[k] or c["operation"] == "add"]
        ready = lambda space: arrived(w, space, iid, texts if space == "draft" else want, {}, root)
        step = "test"; copy_on(w, "draft", ours, ready, new_only); wait_for_rules(w, set(want["rules"]), "test"); log_test(w, iid)
        # ---- 2. live: new rules with their helpers, then the decoders
        now = State(w, bundle, monitors); live_text = {i: plain(d) for i, d in held(now, "rules", "custom").items()}
        late = {i for i, text in want["rules"].items() if i in live_text and text not in (None, live_text[i])}
        step, live, seconds, helpers = "live", True, None, []
        if decoders:
            def rules_only(changes): new_only(changes); changes.update({k: [c for c in changes.get(k) or [] if k == "rules" and c["operation"] == "add"] for k in changes})
            copy_on(w, "test", ours, lambda space: ready(space) if space == "test" else wait_for_rules(w, final["rules"] & set(want["rules"]), "custom"), rules_only)
            covered = {i for d in now.detectors + now.old_detectors if d.get("enabled") for i in used_rules(d)}
            for spec in SPEC:
                body = detector_body(spec, now); fresh = {r["id"] for r in body["inputs"][0]["detector_input"]["custom_rules"]} - covered
                if not fresh: continue
                before = with_rules(body, {was.get(i, i) for i in rule_ids_for(spec, now)})
                helper = {**with_rules(body, fresh), "name": NAME + HELPER + spec["suffix"], "triggers": inherited(before, now.detectors + now.old_detectors)}; create_detector(w, helper); helpers.append(helper["name"])
            if helpers: print(f"  done: {len(helpers)} helper detectors use the new rules. The old rules work too. Until the end of the update an alert can come twice. Waiting {RUN} seconds for their first look"); time.sleep(RUN)
            half = {**want, "rules": {**want["rules"], **{i: live_text[i] for i in late}}}
            def not_late(changes): new_only(changes); changes["rules"] = [c for c in changes["rules"] if c["id"] not in late]
            before = reads(w); copy_on(w, "test", ours, lambda space: arrived(w, space, iid, half, {}, root) if space == "custom" else ready(space), not_late)
            seconds = load_decoders(w, ours, root, date, before, "and the folder that the first run named" if left_over else shlex.quote(folder))
        # ---- 3. live: the detectors and the monitors
        copy_on(w, "test", ours, ready, new_only); wait_for_rules(w, final["rules"], "custom")
        now = State(w, bundle, monitors); there = {d["name"]: d for d in now.detectors}
        for spec in SPEC:  # the new detectors first, so that every rule always has one
            body = detector_body(spec, now)
            if body["name"] not in there: create_detector(w, {**body, "triggers": inherited(with_rules(body, {was.get(r, r) for r in used_rules(body)}), now.old_detectors)}); born = time.time(); print("  done: new detector", body["name"])
        for spec in SPEC:
            body = detector_body(spec, now); d = there.get(body["name"])
            if not d: continue
            if used_rules(d) == used_rules(body) and d["inputs"][0]["detector_input"].get("indices") == [spec["index"]]: continue
            put_detector(w, d, {**detector_copy(d), "inputs": body["inputs"]}); born = time.time(); print("  done: detector", body["name"], "has the rules of the new version")
        for m in monitors: try_monitor(w, m)
        # The old monitors go before the new ones come: Wazuh 5.0.0 allows only 10. A monitor looks back over many minutes, so a few seconds without it cost nothing.
        for m in now.old_monitors:
            r = wazuh5.drop_monitor(w, m["_id"])
            if r[0] != 404: need(r, f"delete the old monitor '{m['name']}'")
            print("  done: old monitor removed:", m["name"])
        for m in monitors:
            have = [x for x in now.monitors if x["name"] == m["name"]]
            for x in have: need(w.call("PUT", f"{MONITORS}/{x['_id']}", merged_monitor(m, x)), f"change the monitor '{m['name']}'")
            if not have: need(w.call("POST", MONITORS, m), f"create the monitor '{m['name']}'")
        print(f"  done: {len(monitors)} monitors")
    except NotLoaded: raise  # both versions are at work, and they stay
    except (Exception, KeyboardInterrupt) as e:
        why = reason(e); print("  failed:", why, "\n  putting the old version back"); put_back(w, st, bundle, monitors, ours, live, folder, why)
    try:
        # ---- 4. what only the old version has
        rest = round(OVERLAP - (time.time() - born))
        if now.old_detectors and rest > 0: print(f"  Old and new detectors work together for {rest} seconds, so that no event is missed. In this time an alert can come twice."); time.sleep(rest)
        for d in now.old_detectors:
            r = w.call("DELETE", f"{DETECTORS}/{d['_id']}", timeout=120)
            if r[0] != 404: need(r, f"delete the detector {d['name']}")
            print("  done:", "helper" if is_helper(d) else "old detector", "removed:", d["name"])
        if any(drop.values()):
            for k in ("rules", "decoders"):
                for i in sorted(drop[k]):
                    r = w.cm("DELETE", f"/{k}/{i}")
                    if r[0] != 404: need(r, f"delete the old {k[:-1]} {i} from draft")
            left = {k: {i: want[k][i] for i in final[k]} for k in want}; ready = lambda space: arrived(w, space, iid, left, drop, root)
            for source in NEXT: copy_on(w, source, ours, ready)
            print(f"  done: {sum(map(len, drop.values()))} objects of the old version removed")
        time.sleep(2); end = State(w, bundle, monitors)
        if not up_to_date(end, bundle) or end.monitors_found() != end.monitor_names: raise Stop("the last check found a difference between the server and this version.")
    except (Exception, KeyboardInterrupt) as e:
        raise Stop(f"{reason(e)} | THE NEW VERSION IS LIVE and works. Only the removal of old parts is not finished. Run --update again. The old version is in {folder}") from None
    return seconds, decoders, folder


def put_back(w, st, bundle, monitors, ours, live, folder, why):
    """Bring every space, the detectors and the monitors back to `st`, the state before the update. It reads the server first, so it works after every step. Always ends with Stop."""
    iid = st.integration["custom"]["id"]; problem = None
    for attempt in range(3):
        try:
            time.sleep(3 + 12 * attempt); now = State(w, bundle, monitors)
            for k in ("decoders", "rules"): ours[k] |= now.ours[k]  # also an object whose answer got lost
            old = {k: {i: d for i, d in held(st, k, "custom").items() if i in held(st, k, "draft")} for k in ("decoders", "rules")}  # what was live
            if live:  # first the detectors and monitors: they must not need a rule that goes away
                before = {d["_id"]: d for d in st.detectors}
                for d in now.detectors:
                    if d["_id"] not in before: need(w.call("DELETE", f"{DETECTORS}/{d['_id']}", timeout=120), "delete the new detector")
                    elif used_rules(d) != used_rules(before[d["_id"]]): put_detector(w, d, detector_copy(before[d["_id"]]))
                for d in now.old_detectors:
                    if d["_id"] not in {x["_id"] for x in st.old_detectors}: need(w.call("DELETE", f"{DETECTORS}/{d['_id']}", timeout=120), "delete the helper detector")
                known = {m["_id"]: m for m in st.monitors + st.old_monitors}; present = {m["_id"] for m in now.monitors + now.old_monitors}
                for m in now.monitors:
                    if m["_id"] not in known: need(wazuh5.drop_monitor(w, m["_id"]), "delete the new monitor")
                    elif monitor_copy(m) != monitor_copy(known[m["_id"]]): need(w.call("PUT", f"{MONITORS}/{m['_id']}", monitor_copy(known[m["_id"]])), f"put the monitor '{m['name']}' back")
                names = {m["name"] for m in now.old_monitors}
                for i, m in known.items():
                    if i not in present and m["name"] not in names: need(w.call("POST", MONITORS, monitor_copy(m)), f"create the old monitor '{m['name']}' again")
            gone = {k: ours[k] - set(old[k]) for k in ("rules", "decoders")}; waits = parked(st) & set(old["rules"]); in_draft = {"decoders": old["decoders"], "rules": {**old["rules"], **{i: held(st, "rules", "draft")[i] for i in waits}}}
            def remove(k):
                for i in sorted(gone[k]):
                    r = w.cm("DELETE", f"/{k}/{i}")
                    if r[0] != 404: need(r, f"delete {k[:-1]} {i} from draft")
            remove("rules")  # before the old ones get their titles back: a title can be there only once
            for k in ("decoders", "rules"):
                have = {d["id"]: d for d in documents(w, k, "draft")}
                for i, d in in_draft[k].items():
                    if i in have and plain(have[i]) != plain(d): need(w.cm("PUT", f"/{k}/{i}", {"resource": {x: v for x, v in d.items() if x != "id"}}), f"put '{name_of(k, d)}' back")
            root = st.policy["custom"].get("root_decoder")
            if policy_of(w, "draft").get("root_decoder") != root or date_of(policy_of(w, "draft")) != date_of(st.policy["draft"]): put_policy(w, ours, root, st.policy["draft"]["metadata"].get("modified"))
            remove("decoders")
            want = {part: {k: {i: plain(d) for i, d in objects[k].items()} for k in gone} for part, objects in (("draft", in_draft), ("others", old))}; ready = lambda space: arrived(w, space, iid, want.get(space) or want["others"], gone, root)
            def not_waiting(changes): changes["rules"] = [c for c in changes.get("rules") or [] if c["id"] not in waits]
            copy_on(w, "draft", ours, ready, not_waiting)
            if live: copy_on(w, "test", ours, ready, not_waiting)
            if unloaded(st): stamp_policy(w, ours, root)  # the sign for the next run
            problem = None; break
        except (Exception, KeyboardInterrupt) as second: problem = reason(second); print("  not finished:", problem)
    if problem:
        raise Stop(f"{why} | PUTTING THE OLD VERSION BACK FAILED TOO: {problem}\n" + ("The live space holds parts of both versions. Most rules work, but check it now." if live else "The live space was not touched: the old version works. Only draft and test hold parts of the new version.") +
                   f"\nRun this script without options to see the state. Then run --update again, or bring the old version back with: --update --content {shlex.quote(folder)}")
    if unloaded(st): raise Stop(f"{why} | Everything is as it was before this run: an earlier update is not finished, and old and new rules are both live. Run --update again.")
    raise Stop(f"{why} | The old version is back in all spaces." + (" The manager takes it at its next look, in at most 2 minutes." if live else " The live space was never touched.") + f" A copy of it is in {folder}")


# ---- talk to the user -----------------------------------------------------------------------------------------------
def server_versions(w):
    code, plugins = w.call("GET", "/_cat/plugins?format=json&h=component,version")  # one line for each node
    return sorted({p["version"] for p in plugins if p.get("component") == "wazuh-indexer-content-manager"}) if code == 200 and isinstance(plugins, list) else []


def version_problems(versions):
    if versions and all(v.startswith(VERSION) for v in versions): return []
    return [f"the content manager on this server has the version {', '.join(versions) or 'unknown'}. This script was made for {VERSION}x. Try it on a test server first, then add --untested-version."]


def show(st):
    for s in SPACES:
        print(f"  {s:7} ours: {'yes' if st.integration[s] else 'no':4} other integrations: {st.others[s]:<4}" + (f" other changes waiting: {len(st.waiting[s])}" if s in NEXT else ""))
    found = {d["name"] for d in st.detectors}; extra = len(st.detectors) - len(found)
    print(f"  detectors: {len(found)} of {len(SPEC)}" + (f" (and {extra} too many)" if extra else "") + (f" (missing: {', '.join(n for n in detector_names() if n not in found)})" if 0 < len(found) < len(SPEC) else "") + f", monitors: {len(st.monitors_found())} of {len(st.monitor_names)}, root decoder in draft: " + ("ours" if st.policy["draft"].get("root_decoder") in st.ours["decoders"] else "another one" if st.policy["draft"].get("root_decoder") else "none"))
    if BLOCK in {m.get("name") for m in st.all_monitors}: print("  blocking: its monitor is there. Its state: python3 tools/enable_blocking.py")
    if DAILY in {m.get("name") for m in st.all_monitors}: print("  messages: the daily test alarm is there. Only tools/send_alarms.py --remove takes it out")
    for f in detector_faults(st): print("  WARNING:", f)
    if all(st.integration.values()) and unloaded(st): print("  NOTE: an update did not finish. Old and new rules may both be live. Run --update again.")
    if not st.policy["draft"].get("enabled"): print("  NOTE: the policy of your draft space is switched off (enabled: false). Our rules will not run until you switch it on.")


def blocked(problems):
    if problems: raise Stop("nothing was changed.\n  - " + "\n  - ".join(problems))


def read_content(folder=None):
    global NAME, CONTENT, GIVEN
    CONTENT, GIVEN = folder or CONTENT, bool(folder)
    try:
        bundle, monitors = (json.load(open(os.path.join(CONTENT, f), encoding="utf-8")) for f in ("bundle.json", "monitors.json"))
        if "-7f3a" in json.dumps(bundle): print("  WARNING: the decoy names are still the public examples of this kit. Attackers can read them. Run tools/set_decoys.py first.")
        NAME = bundle["integration"]["metadata"]["title"]; SPEC[:] = bundle["detectors"]
        if not SPEC or not all(d["index"].startswith("wazuh-events-v5-") and d["rules"] for d in SPEC): raise ValueError("the list of detectors is not complete")
    except (OSError, ValueError, LookupError, TypeError) as e: raise Stop(f"cannot read our content in {CONTENT}: {e}. The folder rules/wazuh5 must be next to tools.") from None
    return bundle, monitors


OPTIONAL = {"behaviour_alarm": "Behaviour of an automated attacker that adapts: 3 of 4 signs from one address in 60 minutes", "account_alarm": "One account asked for 3+ different records of somebody else in 24 hours", "many_addresses_alarm": "One attacker with several addresses: 4+ addresses with attack signals in 30 minutes", "records_alarm": "A program read 10+ different pages with a number from one address in 10 minutes"}  # option -> monitor of monitors-optional.json


def optional_monitors(w, monitors, wanted):
    """The alarms that are installed only with --behaviour-alarm, --account-alarm, --many-addresses-alarm or --records-alarm. Each one needs one more place for a monitor. wanted: these options.
    If one is on the server already, it belongs to our monitors: an update renews it, a removal removes it."""
    path, names = os.path.join(CONTENT, "monitors-optional.json"), {m["name"] for m in monitors}
    try: extra = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []; new = [m for m in extra if m["name"] not in names]
    except (OSError, ValueError, LookupError, TypeError) as e: raise Stop(f"cannot read our optional alarms in {CONTENT}: {e}") from None
    if none := [o for o in wanted if OPTIONAL[o] not in {m["name"] for m in extra}]: raise Stop(f"nothing was changed. The folder {CONTENT} has no optional alarm for --{none[0].replace('_', '-')}.")
    there = {m.get("name") for m in (unwrap(h, "monitor") for h in search(w, MONITORS + "/_search")) if looks_ours(m)} if new else set()
    return [m for m in new if m["name"] in there or m["name"] in {OPTIONAL[o] for o in wanted}]


def connect():
    url = os.environ.get("WAZUH_URL", "").rstrip("/")
    if not url: raise Stop("WAZUH_URL is not set. Set the connection first: docs/install-wazuh5.md, \"Set the connection\"")
    if not url.startswith("https://") or "@" in url: raise Stop("WAZUH_URL must start with https:// and must not hold a password.")
    ca = os.environ.get("WAZUH_CA")
    password = os.environ.get("WAZUH_PASSWORD")
    if not password:
        if not sys.stdin.isatty(): raise Stop("there is no terminal to ask for the password. Set WAZUH_PASSWORD.")
        password = getpass.getpass("Password: ")
    try: return Client(url, os.environ.get("WAZUH_USER", "admin"), password, ca, os.environ.get("WAZUH_TLS_NAME"))
    except OSError as e: raise Stop(f"cannot read the CA file {ca}: {e}") from None


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--to", choices=("test", "live")); g.add_argument("--uninstall", action="store_true"); g.add_argument("--update", action="store_true")
    p.add_argument("--content", metavar="FOLDER", help="a folder with bundle.json and monitors.json, in place of rules/wazuh5")
    p.add_argument("--resume", action="store_true", help="only with --to live"); p.add_argument("--yes", action="store_true", help="only with --uninstall or --update: do not ask")
    p.add_argument("--untested-version", action="store_true", help=f"also write to a server that is not version {VERSION}x")
    p.add_argument("--raise-monitor-limit", action="store_true", help="with --to live or --update: raise the number of monitors that the server allows, if there is no place for ours")
    p.add_argument("--keep-closed-alarms", action="store_true", help="with --to live or --update: Wazuh keeps an alarm in its list after it is over. By itself it deletes it")
    p.add_argument("--manager-has-loaded", action="store_true", help="with --update, after a stop with exit code 3: you saw in the log of every manager that it loaded the new decoders")
    p.add_argument("--load-again", action="store_true", help="with --update: make every manager load the decoders again, also if nothing is new")
    p.add_argument("--behaviour-alarm", action="store_true", help="with --to live, --update or a dry run: also install the optional alarm for a program that adapts")
    p.add_argument("--account-alarm", action="store_true", help="with --to live, --update or a dry run: also install the optional alarm for one account that asks for records of others")
    p.add_argument("--many-addresses-alarm", action="store_true", help="with --to live, --update or a dry run: also install the optional alarm for one attacker who comes back from new addresses")
    p.add_argument("--records-alarm", action="store_true", help="with --to live, --update or a dry run: also install the optional alarm for a program that counts through the records")
    a = p.parse_args(); extra = [o for o in OPTIONAL if getattr(a, o)]
    if extra and (a.uninstall or a.to == "test"): p.error(f"--{extra[0].replace('_', '-')} works with --to live, --update or a dry run")
    if a.raise_monitor_limit and a.to != "live" and not a.update: p.error("--raise-monitor-limit needs --to live or --update")
    if a.keep_closed_alarms and a.to != "live" and not a.update: p.error("--keep-closed-alarms needs --to live or --update")
    if (a.manager_has_loaded or a.load_again) and not a.update: p.error("--manager-has-loaded and --load-again need --update")
    if a.manager_has_loaded and a.load_again: p.error("--manager-has-loaded and --load-again do not go together")
    if a.resume and a.to != "live": p.error("--resume needs --to live")
    if a.yes and not (a.uninstall or a.update): p.error("--yes needs --uninstall or --update")
    bundle, monitors = read_content(a.content)
    w = connect(); versions = server_versions(w); wrong_version = [] if a.untested_version else version_problems(versions)
    print("Server:", w.url, "| content manager", ", ".join(versions) or "version unknown", "" if all(v.startswith("5.0.0") for v in versions) else "| NOTE: tested only with 5.0.0")
    monitors += optional_monitors(w, monitors, extra); st = State(w, bundle, monitors); show(st)
    if a.uninstall:
        if not (st.where() or st.detectors or st.monitors): return print("Nothing of ours is installed.")
        blocked(wrong_version + uninstall_problems(st, bundle))
        print(f"Will be removed: integration {NAME} from {', '.join(st.where()) or 'no space'} with {len(st.ours['rules'])} rules and {len(st.ours['decoders'])} decoders, {len(st.detectors)} detector(s) and {len(st.monitors)} monitors. Changes that you made to them are lost.")
        if not a.yes:
            if not sys.stdin.isatty(): return print("Nothing was changed. Add --yes to remove them without a question.")
            if input("Type yes to remove them: ").strip().lower() != "yes": return print("Nothing was changed.")
            before, st = st, State(w, bundle, monitors)  # the question may have been open for a long time, so check everything again
            blocked(uninstall_problems(st, bundle))
            if st.objects() != before.objects(): raise Stop("our objects on the server changed while the question was open. Nothing was changed. Run --uninstall again.")
        uninstall(w, st); return print("Removed. Findings and alerts that already exist were kept.")
    if a.update:
        blocked(wrong_version + update_problems(w, st, bundle) + detector_room(w, st, helpers_needed(st, Plan(st, bundle)) if st.integration["custom"] else 0) + ([] if a.raise_monitor_limit else monitor_room(w, st))); plan = Plan(st, bundle)
        # The server stores a monitor in another form than we send it, so we cannot see if its text is the same.
        if up_to_date(st, bundle) and st.monitors_found() == st.monitor_names: print("The rules and detectors of this version are already live. Only the monitors will be written again.")
        else: print(f"Will be done: change {len(plan.change['rules'])} rules and {len(plan.change['decoders'])} decoders, add {len(plan.add['rules'])} and {len(plan.add['decoders'])}, remove {len(plan.drop['rules'])} and {len(plan.drop['decoders'])}. Then {len(SPEC)} detectors and {len(monitors)} monitors get the new version, {len(st.old_detectors)} and {len(st.old_monitors)} old ones are removed.")
        print("The live space is never empty. Changes that you made to our rules are lost. Your actions in our monitors stay.")
        if talking := [m["name"] for m in st.old_monitors if any(t.get("actions") for x in m.get("triggers") or [] for t in x.values())]: print("  NOTE: these monitors send messages, but the new version does not have them. Their actions are lost: " + "; ".join(talking) + ". After the update, see where each alarm goes: python3 tools/send_alarms.py")
        if a.raise_monitor_limit and monitor_room(w, st): print(f"  NOTE: there are too few places for monitors. The setting {LIMIT} will be raised first.")
        off = [r["metadata"]["title"] for r in held(st, "rules", "custom").values() if not r.get("enabled", True)]
        if off: print("  NOTE: these rules are switched off now. The new version switches them on again if it has them: " + "; ".join(off))
        if quiet := [d["name"] for d in st.old_detectors if not d.get("enabled")]: print("  NOTE: this detector is switched off now: " + "; ".join(quiet) + ". The new ones that take over its rules will be on.")
        if not a.yes:
            if not sys.stdin.isatty(): return print("Nothing was changed. Add --yes to update without a question.")
            if input("Type yes to update: ").strip().lower() != "yes": return print("Nothing was changed.")
            before, st = st, State(w, bundle, monitors); blocked(update_problems(w, st, bundle))
            if st.objects() != before.objects(): raise Stop("our objects on the server changed while the question was open. Nothing was changed. Run --update again.")
        if a.raise_monitor_limit: monitor_room(w, st, True)
        seconds, decoders, folder = update(w, st, bundle, monitors, a.manager_has_loaded, a.load_again); show(State(w, bundle, monitors)); closed_alarms(w, a.keep_closed_alarms)
        print("THE NEW VERSION IS ACTIVE." + (f" The manager loaded it after {seconds} seconds." if decoders else ""))
        return print(f"To go back: --update --content {shlex.quote(folder)}")
    for index in ([] if a.to == "test" else [d["index"] for d in SPEC]):
        if w.call("GET", f"/{index}/_count")[0] == 404: print(f"  NOTE: the index {index} does not exist yet. The detector needs it.")
    if a.resume:
        problems = wrong_version + resume_problems(w, st, bundle) + detector_room(w, st); blocked(problems + ([] if problems and a.raise_monitor_limit else monitor_room(w, st, a.raise_monitor_limit))); log_test(w, st.integration["test"]["id"]); go_live(w, st, monitors); closed_alarms(w, a.keep_closed_alarms)
        return print("Live. Integration", st.integration["test"]["id"])
    problems = wrong_version + install_problems(st, bundle, a.to != "test")
    if a.to != "test": problems += detector_room(w, st)
    if a.to != "test" and not (problems and a.raise_monitor_limit): problems += monitor_room(w, st, a.raise_monitor_limit)  # raises the limit only if nothing else is in the way
    if not a.to:
        if problems: return print("Dry run, nothing was changed. An installation would stop here:\n  - " + "\n  - ".join(problems))
        print(f"Dry run, nothing was changed. No problems found.\n  --to test would add 1 integration ({NAME}), {len(bundle['decoders'])} decoders and {len(bundle['rules'])} rules to draft and test, and set the root decoder of your policy.\n  --to live would also copy them to custom, create {len(SPEC)} detectors and {len(monitors)} monitors:")
        for m in monitors: print("     ", m["name"])
        return
    blocked(problems)
    iid = load(w, st, bundle, monitors); log_test(w, iid)
    if a.to == "test": return print(f"In the test space. Nothing is live. Integration {iid}\nNext: --to live --resume, or --uninstall.")
    go_live(w, State(w, bundle, monitors), monitors); closed_alarms(w, a.keep_closed_alarms); print("Live. Integration", iid)


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)  # keep the order of messages when the output goes to a file
    for sig in (signal.SIGTERM, getattr(signal, "SIGHUP", signal.SIGTERM)):  # treat "kill" and a lost terminal like Ctrl-C, so that the clean-up runs
        if signal.getsignal(sig) != signal.SIG_IGN: signal.signal(sig, signal.default_int_handler)
    try: main()
    except NotLoaded as e: print(f"STOPPED: {e}", file=sys.stderr); sys.exit(3)
    except Stop as e: sys.exit(f"STOPPED: {e}")
    except EOFError: sys.exit("STOPPED: no answer to the question. Nothing was changed.")  # questions come only before the first change
    except KeyboardInterrupt: sys.exit("STOPPED: interrupted. Run this script without options to see the current state.")
