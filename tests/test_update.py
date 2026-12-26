#!/usr/bin/env python3
"""Tests of tools/install_wazuh5.py --update against a stand-in server: no Wazuh, no container.

  test_update.py            every error at every step, 100 updates with a clock: about 1 to 2 minutes
  test_update.py --quick    the same with fewer steps: about 20 seconds
  test_update.py --jobs=1   uses only one process: 4 to 5 times slower. Without it there are up to 8, each with about 50 MB

The stand-in server follows the source code of the content manager 5.0.0. It looks after every call: is the live space empty, and does a detector have no rules?
After every error the old version must be back, or the new one must be live, and the tool must say which. A second --update must then work.
A second stand-in, Timed, has a clock: one event per second, a manager that looks for new decoders every 2 minutes, and detectors that look once a minute. A rule
and its decoder change together, and every event must be checked with the rule that fits its decoder.
The manager loads the live space only if its hash changed. The hash is made as in Wazuh 5.0.0: from the policy of the live space, but from the decoders and rules of the DRAFT space.
The manager can also be late, fail to load, or never look: then nothing of the old version may go."""
import contextlib, copy, io, json, os, sys, tempfile, time, types, uuid, zlib, pickle
QUICK, JOBS = "--quick" in sys.argv, next((int(a[7:]) for a in sys.argv if a.startswith("--jobs=")), min(8, os.cpu_count() or 1))
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"; sys.path.insert(0, R + "tools"); import install_wazuh5 as iw, send_alarms, wazuh5
CM, SA, MO = wazuh5.CM, "/_plugins/_security_analytics", iw.MONITORS
NEW = json.load(open(R + "rules/wazuh5/bundle.json", encoding="utf-8")), json.load(open(R + "rules/wazuh5/monitors.json", encoding="utf-8"))


def older(one=True, author="AI agent defence kit"):
    """An older version, made from this one. author: the name in every rule and decoder of older versions. So here every object of the old version differs from the new one. one: the rules for servers and network are in one detector with the old name, as in older versions.
    Up to 6 rules and 1 decoder changed (3 of the rules look for something else than now), 4 rules and 1 monitor not there yet, 2 rules, 1 decoder and 1 monitor that this version does not have."""
    b, m = copy.deepcopy(NEW); *parts, windows = b["detectors"]
    for d in [b["integration"], *b["rules"], *b["decoders"]]: d["metadata"]["author"] = author
    if one: parts = [{"suffix": "", "index": parts[0]["index"], "rules": [t for d in parts for t in d["rules"]]}]; b["detectors"] = [*parts, windows]
    linux = parts[0]["rules"]
    for r in b["rules"][:3]: r["level"] = "low" if r["level"] != "low" else "high"
    for t in {parts[0]["rules"][0], parts[-1]["rules"][-1], windows["rules"][0]}: r = next(r for r in b["rules"] if r["metadata"]["title"] == t); r["detection"] = {**r["detection"], "condition": f"old and ({r['detection']['condition']})"}
    for r in [r for r in b["rules"] if r["metadata"]["title"] in set(linux) - set(windows["rules"])][5:max(9, 7 + len(linux) - 50)]: b["rules"].remove(r); linux.remove(r["metadata"]["title"])
    for n in (1, 2): r = copy.deepcopy(b["rules"][0]); r["metadata"]["title"] = f"Old rule {n}"; r["sigma_id"] = str(uuid.UUID(int=n)); b["rules"].append(r); linux.append(f"Old rule {n}")
    b["decoders"][-1]["metadata"]["description"] = "old text"; d = copy.deepcopy(b["decoders"][-1]); d["name"] = "decoder/ai-old/0"; b["decoders"].append(d)
    m.pop(); x = copy.deepcopy(m[0]); x["name"] = iw.KNOWN_MONITORS[6]; next(iter(x["triggers"][0].values()))["name"] = x["name"]; m.append(x)
    return b, m


TOO_LONG, LONG = None, 3  # title of a rule, and the number of comparisons in its query

class Fake(iw.Client):
    def __init__(self):
        self.url, self.n, self.fault, self.dead, self.bad, self.ids, self.sa, self.det, self.mon, self.count, self.born, self.log = "https://stand-in", 0, {}, None, [], 0, {}, {}, {}, 0, {}, []
        self.hash, self.has, self.looks = {}, None, [0, 0, 0]  # hash of each space, hash that the manager has, counters
        self.space = {s: {"policies": {"p": {"id": "p", "enabled": True, "metadata": {"title": "t", "date": f"2026-01-01T00:00:3{n}Z", "modified": "2026-01-01T00:00:30Z"}, "integrations": ["other"], "root_decoder": None}}, "integrations": {"other": {"id": "other", "metadata": {"title": "other-team"}, "rules": ["x1"], "decoders": []}},
                          "rules": {"x1": {"id": "x1", "metadata": {"title": "Rule of another team"}}}, "decoders": {}, "kvdbs": {}, "filters": {}} for n, s in enumerate(iw.SPACES)}
        self.mon["x"] = {"name": NEW[1][0]["name"], "monitor_type": "bucket_level_monitor", "triggers": [{"t": {"name": "other", "actions": ["mail"]}}], "inputs": []}
        self.mon["y"] = {"name": "Many failed logins", "monitor_type": "bucket_level_monitor", "triggers": [{"t": {"name": "Many failed logins", "actions": ["mail"]}}], "inputs": [{"search": {"indices": ["wazuh-events-v5-security"]}}]}
        self.det["z"] = {"name": "detector of another team", "detector_type": "other-team", "enabled": True, "inputs": [{"detector_input": {"indices": ["wazuh-events-v5-security"], "custom_rules": [{"id": "x1"}]}}]}

    def new_id(self): self.ids += 1; return f"id{self.ids}"

    def hash_of(self, space):
        """As SpaceService.calculateAndUpdate in 5.0.0: the policy of this space, but the objects in it are always read from draft."""
        policy, d = self.space[space]["policies"]["p"], self.space["draft"]; parts = [policy]
        for x in filter(None, (d["integrations"].get(i) for i in policy["integrations"])): parts += [x] + [d[k].get(i) for k in ("decoders", "kvdbs", "rules") for i in x.get(k, [])]
        return hash(json.dumps(parts, sort_keys=True))

    def look(self):
        """The manager looks at the policies. It takes a snapshot of the decoders only if the hash is another one. Returns True if it loads."""
        self.looks[0] += 5
        if self.has == self.hash.get("custom"): return False
        self.looks[1] += 5; self.looks[2] += 1; return True

    def counters(self): return 200, {"indices": {f"wazuh-threatintel-{k}": {"total": {"search": {"query_total": n, "point_in_time_total": p}}} for k, n, p in (("policies", self.looks[0], 0), ("decoders", *self.looks[1:]))}}

    def watch(self):
        """After every call: the promise of --update."""
        c = self.space["custom"]; mine = [d for d in c["integrations"].values() if d["metadata"]["title"] == iw.NAME]
        if not mine or not mine[0]["rules"] or not mine[0]["decoders"] or c["policies"]["p"]["root_decoder"] not in c["decoders"]: self.bad.append("the live space was empty")
        ours = [d for d in self.det.values() if d["name"].startswith(iw.NAME)]
        for d in ours:
            if not iw.used_rules(d) or iw.used_rules(d) - set(c["rules"]): self.bad.append(f"the detector {d['name']} had no rules or a rule that is not live")
        for index, titles in ALWAYS.items():
            if lost := titles - {c["rules"][i]["metadata"]["title"] for d in ours if d["enabled"] and iw.index_of(d) == index for i in iw.used_rules(d) if i in c["rules"]}: self.bad.append(f"without a detector: {sorted(lost)}")

    def leaves(self, i, new):
        """A detector goes away or loses rules. Each of them needs another detector that is there for more than a minute. If not, events of the last minute are missed."""
        d = self.det[i]; c = self.space["custom"]["rules"]; titles = lambda x: {c[r]["metadata"]["title"] for r in iw.used_rules(x) if r in c}  # a changed rule can have a new id
        for t in titles(d) - (titles(new) if new else set()):
            if t in ALWAYS.get(iw.index_of(d), ()) and not any(k != i and x["enabled"] and iw.index_of(x) == iw.index_of(d) and t in titles(x) and CLOCK[0] - self.born.get(k, -999) > 60 for k, x in self.det.items()):
                return self.bad.append(f"the detector {d['name']} lost a rule before another one had looked for a minute")

    def send(self, method, path, body, timeout):
        body, p = copy.deepcopy(body), path.split("?")[0]; write = method in ("PUT", "DELETE") or (method == "POST" and not p.endswith(("_search", "_execute", "/logtest"))); how = None
        if write:
            self.n += 1; self.log.append(f"{method} {p}"); how = self.fault.pop(self.n, self.dead if self.dead and self.n > self.dead[0] else None)
            if isinstance(how, tuple): how = how[1]
        if how == "error": return 500, {"message": "stand-in error"}
        if how == "busy": return 429, {"error": "Data too large <http_request>"}
        if how == "busy-inside": return 429, {"error": "Data too large <transport_request>"}
        if how == "lost-before": raise OSError("connection lost")
        if how == "ctrl-c": raise KeyboardInterrupt
        r = self.answer(method, p, path, body or {})
        if self.live: self.watch()
        if write and p.endswith("/promote") and body["space"] == "test": self.log.append("changed rules live" if any(c["operation"] == "update" for c in body["changes"].get("rules", [])) else "live space changed")
        if how == "lost-after": raise OSError("connection lost")
        return copy.deepcopy(r)
    live = False; loading = 0  # loading: so many log tests come before the engine has the new test space

    def answer(self, method, p, path, body):
        hits = lambda docs: (200, {"hits": {"total": {"value": len(docs)}, "hits": docs}}); last = p.rsplit("/", 1)[1]
        if p.startswith("/wazuh-threatintel-") and p.endswith("/_search"): return hits([{"_source": {"document": d}} for d in self.space[body["query"]["term"]["space.name"]][p.split("-")[2].split("/")[0]].values()])
        if p.endswith("/_stats/search"):
            self.count += 1; self.log.append("look at the counters")
            if self.count % 4 == 0 and self.look(): self.has = self.hash["custom"]
            return self.counters()
        if p == "/_cluster/settings" and method == "PUT": self.most = body["persistent"][iw.LIMIT]; return 200, {}
        if p == "/_cluster/settings": return 200, {"transient": {}, "persistent": {}, "defaults": {iw.LIMIT: str(self.most), iw.DETECTOR_LIMIT: "10", iw.RULE_LIMIT: "50", getattr(iw, "SPACE_LIMIT", "none"): "200"}}
        if p.startswith(CM):
            kind = p[len(CM) + 1:].split("/")[0]; d = self.space["draft"]
            if kind == "logtest" and self.loading > 0: self.loading -= 1; return 200, {"message": {"normalization": {"status": "error", "error": {"message": "The 'test' environment does not exist.", "code": "ENGINE_ERROR"}}, "detection": {"status": "skipped", "reason": "Engine processing failed"}}, "status": 200}
            if kind == "logtest": return 200, {"message": {"detection": {"matches": [{"rule": {"title": "tool name"}}]}}} if not self.silent else {"message": {"detection": {"matches": []}}}
            if kind == "policy": x = body["resource"]; d["policies"]["p"].update(root_decoder=x["root_decoder"]); d["policies"]["p"]["metadata"]["modified"] = x["metadata"].get("modified") or f"the server's time {self.new_id()}"; return 200, {}
            if kind == "promote": return (200, {"changes": self.changes(path.split("=")[1])}) if method == "GET" else self.promote(body["space"], body["changes"])
            field = (lambda x: x["name"]) if kind == "decoders" else (lambda x: x["metadata"]["title"])
            if method == "POST":
                if kind != "decoders" and any(field(x) == field(body["resource"]) for x in d[kind].values()): return 409, {"message": "title exists"}
                i = self.new_id(); d[kind][i] = {**body["resource"], "id": i}
                if kind == "integrations": d[kind][i].update(rules=[], decoders=[], kvdbs=[]); d["policies"]["p"]["integrations"].append(i)
                else: d["integrations"][body["integration"]][kind].append(i)
                return 201, {"message": i}
            if last not in d[kind]: return 404, {"message": "not found"}
            if method == "PUT":
                if kind == "rules" and any(i != last and field(x) == field(body["resource"]) for i, x in d[kind].items()): return 409, {"message": "title exists on change"}
                d[kind][last] = {**body["resource"], "id": last}; return 200, {"message": last}
            del d[kind][last]
            for x in [d["policies"]["p"]] if kind == "integrations" else d["integrations"].values(): x[kind] = [i for i in x.get(kind, []) if i != last]
            return 200, {}
        if p == SA + "/rules/_search": want = body["query"]["bool"]["filter"]; box = self.space[want[1]["term"]["rule.space"]]["rules"]; title = lambda i: box[i].get("metadata", {}).get("title"); return hits([{"_source": {"document": {"id": i}, "metadata": {"title": title(i)}, "query_field_names": [{"value": "process.command_line"}], "queries": [{"value": " OR ".join(["(process.command_line: *x*)"] * (LONG if title(i) == TOO_LONG else 3))}]}} for i in want[0]["terms"]["rule.document.id"] if i in box])
        box = self.det if p.startswith(SA) else self.mon; key = "detector" if box is self.det else "monitor"
        if p.endswith("/_search"): only = body["query"].get("ids", {}).get("values"); return hits([{"_id": i, "_source": {key: x}} for i, x in box.items() if not only or i in only])
        if p.endswith("/_execute"): return 200, {}
        if p.endswith("/alerts"): return 200, {"alerts": []}
        if method == "POST" and box is self.mon and len(box) >= self.most: return 400, {"message": f"This request would create more than the allowed monitors [{self.most}]."}
        if box is self.det and method in ("POST", "PUT"):
            if len(iw.used_rules(body)) > 50: return 400, {"message": f"Detector cannot have more than 50 rules, but found {len(iw.used_rules(body))}"}
            if method == "POST" and len(box) >= 10: return 400, {"message": "This request would create more than the allowed detectors [10]."}
        if method == "POST": i = self.new_id(); box[i] = body; self.born[i] = CLOCK[0]; [t.setdefault("id", self.new_id()) for x in body.get("triggers") or [] for t in ([x] if box is self.det else x.values())]; return 201, {"_id": i}
        if last not in box: return 404, {"message": "not found"}
        if box is self.det and self.live and method in ("PUT", "DELETE"): self.leaves(last, body if method == "PUT" else None)
        if method == "PUT": box[last] = body
        if method == "DELETE": del box[last]
        return 200, {key: box.get(last)}
    silent, most = False, len(NEW[1]) + 3  # exactly enough for our monitors, the two of the other team and one for blocking

    def changes(self, source):
        a, b = self.space[source], self.space[iw.NEXT[source]]; out = {}
        for k in iw.KINDS: out[k] = [{"operation": "add" if i not in b[k] else "update", "id": i} for i, d in a[k].items() if b[k].get(i) != d] + [{"operation": "remove", "id": i} for i in b[k] if i not in a[k]]
        return {**out, "policy": [{"operation": "update", "id": "p"}] if a["policies"] != b["policies"] else []}

    def promote(self, source, changes):
        a, b = self.space[source], self.space[iw.NEXT[source]]; gone = {c["id"] for c in changes.get("rules", []) if c["operation"] == "remove"}
        for k in iw.KINDS:
            for c in changes.get(k, []):
                if (c["operation"] == "add" and c["id"] in b[k]) or (c["operation"] != "add" and c["id"] not in b[k]) or (c["operation"] != "remove" and c["id"] not in a[k]): return 400, {"message": f"does not match {k} {c}"}
        if b is self.space["custom"]:
            if any(a["rules"][c["id"]].get("detection") != b["rules"][c["id"]].get("detection") for c in changes.get("rules", []) if c["operation"] == "update"): self.log.append("a live rule finds something else")
            for d in self.det.values():
                if iw.used_rules(d) and iw.used_rules(d) <= gone: return 400, {"message": "a detector would be left without rules"}
                for x in d["inputs"]: x["detector_input"]["custom_rules"] = [r for r in x["detector_input"]["custom_rules"] if r["id"] not in gone]
        for k in iw.KINDS:
            for c in changes.get(k, []): b[k].pop(c["id"]) if c["operation"] == "remove" else b[k].update({c["id"]: copy.deepcopy(a[k][c["id"]])})
        if changes.get("policy"): b["policies"] = copy.deepcopy(a["policies"])
        self.hash[iw.NEXT[source]] = self.hash_of(iw.NEXT[source]); return 200, {}


SAME = set()  # titles of rules that find the same in both versions


class Timed(Fake):
    """The same server with a clock. A changed rule finds an event only if the manager read this event with the decoders of the same version."""
    down, broken, dies, mute = 0, 0, False, False  # the manager does not look before this moment. It looks, but the load fails before this moment. It stops at the first load that fails. The user may not see the counters
    def begin(self, manager, spread, first):
        """manager: second of its 2 minutes. spread: gives each detector its own second of the minute. first: a new detector starts to look at its creation (True) or only at its first run (False)."""
        self.manager, self.spread, self.first, self.now, self.events, self.position, self.known, self.seen = manager, spread, first, int(CLOCK[0]), [], {}, {}, (None, {}); self.loaded, self.has = self.decoders(), self.hash["custom"]; self.live = True; self.move()

    def decoders(self): return {iw.plain(d) for d in self.space["custom"]["decoders"].values()}

    def finds(self, d):
        """version of the decoders -> (index, title) that this detector finds"""
        out, live = {v: set() for v in TEXTS}, self.space["custom"]["rules"]
        for r in [live[i] for i in iw.used_rules(d) if i in live] if d["enabled"] else []:
            if self.known.get(r["id"], [None])[0] is not r: text = json.dumps([r["detection"], r["logsource"]], sort_keys=True); self.known[r["id"]] = r, [v for v, texts in TEXTS.items() if texts.get(r["metadata"]["title"]) == text or r["metadata"]["title"] in SAME]
            for v in self.known[r["id"]][1]: out[v].add((iw.index_of(d), r["metadata"]["title"]))
        return out

    def move(self):
        """Everything that happened since the last call."""
        if self.now >= CLOCK[0]: return
        if self.seen[0] != self.n: self.seen = self.n, {i: self.finds(d) for i, d in self.det.items() if d["name"].startswith(iw.NAME)}
        have = self.seen[1]; self.position = {i: x for i, x in self.position.items() if i in have}
        for i in have: self.position.setdefault(i, self.now if self.first else None)
        while self.now < CLOCK[0]:
            self.now += 1
            if self.now % 120 == self.manager and self.now >= self.down and self.look():
                if self.now >= self.broken: self.loaded, self.has = self.decoders(), self.hash["custom"]
                elif self.dies: self.down = 1e9
            self.events.append((self.now, self.now // 10 * 10 + 18, "new" if NEW_DECODER in self.loaded else "old", set()))  # sent, in the index (the manager writes every 10 seconds), version
            for i, finds in have.items():
                if self.now % 60 != zlib.crc32(f"{i} {self.spread}".encode()) % 60: continue
                for _, arrived, version, found in self.events[-200:] if self.position[i] is not None else []:
                    if self.position[i] < arrived <= self.now: found |= finds[version]
                self.position[i] = self.now

    def send(self, method, path, body, timeout):
        if not self.live: return super().send(method, path, body, timeout)
        self.move(); changes = body["changes"].get("rules", []) if path.endswith("/promote") and method == "POST" and body["space"] == "test" else []
        CLOCK[0] += .2 + sum({"update": .8, "add": .4, "remove": .2}[c["operation"]] for c in changes); self.move()  # measured: 35 seconds for 21 changed rules
        r = super().send(method, path, body, timeout); CLOCK[0] += .2 + .8 * sum(c["operation"] == "update" for c in changes); return r

    def answer(self, method, p, path, body):
        if self.live and p.endswith("/_stats/search"): return self.counters() if not self.mute else (403, {"message": "no permissions"})
        return super().answer(method, p, path, body)

    def missed(self):
        """Events that a rule of both versions did not check. Stops the clock."""
        CLOCK[0] += 200; self.move(); self.live = False; want = {(i, t) for i, titles in ALWAYS.items() for t in titles}
        return [(sent, version, sorted({t for _, t in want - found})) for sent, _, version, found in self.events[70:-100] if want - found]


def view(f):
    """What works on the server, without ids: content of the live space, rules of each detector, monitors. And everything of the other team."""
    c = f.space["custom"]; ours = next((d for d in c["integrations"].values() if d["metadata"]["title"] == iw.NAME), {"rules": [], "decoders": []}); title = {i: d["metadata"]["title"] for i, d in c["rules"].items()}
    def bare(m): m = copy.deepcopy(m); [t.pop("id", 0) for x in m["triggers"] for t in x.values()]; return iw.monitor_copy({"enabled": True, **m})
    return json.dumps([sorted(iw.plain(c[k][i]) for k in ("rules", "decoders") for i in ours[k]), sorted((d["name"], sorted(title.get(i, i) for i in iw.used_rules(d)), [{k: v for k, v in t.items() if k != "id"} for t in d.get("triggers") or []]) for d in f.det.values()), sorted(json.dumps(bare(m), sort_keys=True) for m in f.mon.values())], sort_keys=True)


def others(f): return json.dumps([[f.space[s]["integrations"].get("other"), f.space[s]["rules"].get("x1"), "other" in f.space[s]["policies"]["p"]["integrations"]] for s in iw.SPACES] + [f.mon.get("x"), f.mon.get("y"), f.det.get("z")])


def folder(content):
    d = tempfile.mkdtemp(dir=TMP); [json.dump(x, open(f"{d}/{n}.json", "w")) for n, x in zip(("bundle", "monitors"), content)]; return d


def run(f, *options):
    """One call of the tool. Returns its text and the reason of a stop."""
    out = io.StringIO(); iw.connect, iw.server_versions, sys.argv = lambda: f, lambda w: ["5.0.0"], ["install_wazuh5.py", *options]; iw.CONTENT = R + "rules/wazuh5"
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try: iw.main(); why = ""
        except iw.Stop as e: why = str(e)
    return out.getvalue(), why


def always(a, b):
    """index -> titles of the rules that both versions have: they must have a detector at every moment."""
    of = lambda x, index: {t for d in x["detectors"] if d["index"] == index for t in d["rules"]}
    return {i: of(a, i) & of(b, i) for i in {d["index"] for d in NEW[0]["detectors"]}}


CLOCK = [0.0]
def sleep(s): CLOCK[0] += s
def moment(): CLOCK[0] += 1e-6; return CLOCK[0]  # never the same time twice
iw.time = wazuh5.time = types.SimpleNamespace(sleep=sleep, time=moment, strftime=lambda _: str(uuid.uuid4())[:8])
bad, total = [], 0
def spread(work, items):
    """work(item) for each item, in some processes side by side. Each one has its own copy of everything. Returns the answers in the order of the items."""
    global bad, total
    items, pipes, answers = list(items), [], {}; many = min(JOBS, len(items)); sys.stdout.flush()
    if many < 2: return [work(x) for x in items]
    for k in range(many):
        r, w = os.pipe()
        if os.fork() == 0:
            bad, total, text, mine = [], 0, io.StringIO(), {}
            with contextlib.redirect_stdout(text):
                try: mine = {i: work(items[i]) for i in range(k, len(items), many)}
                except BaseException as e: check(False, f"the test itself stopped: {e!r}")
            with os.fdopen(w, "wb") as f: pickle.dump((bad, total, text.getvalue(), mine), f)
            os._exit(0)
        os.close(w); pipes.append(r)
    for r in pipes:
        with os.fdopen(r, "rb") as f: b, t, text, mine = pickle.load(f)
        os.wait(); print(text, end=""); bad += b; total += t; answers.update(mine)
    return [answers[i] for i in sorted(answers)]
def check(good, text, more=""):
    global total; total += 1
    if not good: bad.append(text); print("  WRONG:", text, str(more)[-700:])


with tempfile.TemporaryDirectory() as TMP:
    os.chdir(TMP); old = older(); ALWAYS = always(old[0], NEW[0]); OLD = folder(old); base = Fake(); text, why = run(base, "--to", "live", "--content", OLD); assert not why, why
    mail = next(i for i, m in base.mon.items() if m["name"] == NEW[1][1]["name"] and i != "x"); next(iter(base.mon[mail]["triggers"][0].values()))["actions"] = MESSAGES = [{"name": "my e-mail"}, send_alarms.action(("mail", "c1", "Security mail"), send_alarms.alarm_text("mail", NEW[1][1]["name"]), True)]  # view() holds them too: so after every error below they must be there again
    main = next(d for d in base.det.values() if d["name"] == iw.NAME); main["triggers"] = [{"id": "t1", "name": "my own alarm", "types": ["ai-attack-agents"], "actions": [{"id": "a1", "name": "my e-mail"}]}]; CLOCK[0] += 999
    base.live = True; before, team = view(base), others(base)
    def start(): f = copy.deepcopy(base); f.n = 0; f.log = []; return f

    f = start(); text, why = run(f, "--update", "--yes"); after, writes, log = view(f), f.n, [x for x in f.log if x[:4] in ("PUT ", "POST", "DELE")]
    at = lambda x: f.log.index(x) if x in f.log else -1; first = at("live space changed"); looks = [i for i, x in enumerate(f.log) if x == "look at the counters"]; seen = looks[1]  # the first look is just before the decoders go live
    check("".join(f.log[first + 1:first + 2]).endswith("/detectors") and "live space changed" in f.log[first + 1:seen], "the new rules and their helpers come before the new decoders", f.log[first:seen])
    check("a live rule finds something else" not in f.log and at("changed rules live") > seen, "a live rule gets no new detection part. A new level comes after the decoders", f.log)
    check(not why and "THE NEW VERSION IS ACTIVE" in text and not f.bad and others(f) == team, "a normal update", why + text + str(f.bad))
    said = next((x for x in text.splitlines() if "the live rules are still the old ones" in x), ""); check("changed, " in said and " new, " in said and "that the new version does not have" in said and "changed rules: old and new text will be live side by side during the update" in text, "the tool says what is different, that nothing is live yet, and that old and new rules stand side by side", text)
    st = iw.State(f, *NEW); check(iw.up_to_date(st, NEW[0]) and st.monitors_found() == st.monitor_names, "exactly the new version is there afterwards")
    check(next(iter(f.mon[mail]["triggers"][0].values()))["actions"] == MESSAGES, "an action of the user and one of tools/send_alarms.py stay in our monitor")
    f = start(); gone = next(m for m in f.mon.values() if m["name"] == iw.KNOWN_MONITORS[6]); next(iter(gone["triggers"][0].values()))["actions"] = [{"name": "my chat"}]; had = view(f); more, why = run(f, "--update", "--yes"); check(not why and view(f) == after and f"Their actions are lost: {gone['name']}." in more and "Their actions are lost" not in text, "a monitor that goes away with an action is named", why + more)
    more, why = run(f, "--update", "--yes", "--content", more.split("--content ")[-1].strip()); check(not why and view(f) == had, "the saved copy brings it back with its action", why); f = start(); text, why = run(f, "--update", "--yes"); log = [x for x in f.log if x[:4] in ("PUT ", "POST", "DELE")]
    det = "".join({"POST": "+", "PUT": "=", "DELETE": "-"}[x.split(" ")[0]] for x in log if "/detectors" in x); parts = len(NEW[0]["detectors"]); check(det.strip("+") in ("=" + "-" * det.count("-"), "-" * det.count("-")) and parts <= det.count("+") <= 2 * parts - 1 and det.count("-") == det.count("+") - parts + 2, "the new detectors come first, the old one and the helpers go last", det)
    names = {d["name"]: d for d in f.det.values() if d["name"].startswith(iw.NAME)}; check(set(names) == {iw.NAME + d["suffix"] for d in NEW[0]["detectors"]} and iw.NAME not in names, "one detector for servers became two", list(names))
    check(all([t["name"] for t in d["triggers"]] == ([] if n.endswith("-windows") else ["my own alarm"]) for n, d in names.items()), "an alarm of the user in the old detector is in both new ones", names)
    f.log = []; text, why = run(f, "--update"); check("already live" in text and f.n == writes, "a second update says that this version is live", why + text)
    text, why = run(f, "--update", "--yes"); check(not why and view(f) == after and all("/monitors/" in x for x in f.log), "a second update writes only the monitors", why + str(f.log))
    m = copy.deepcopy(NEW[1]); m[2]["inputs"][0]["search"]["query"]["size"] = 7; text, why = run(f, "--update", "--yes", "--content", folder((NEW[0], m))); check(not why and any(x["inputs"] == m[2]["inputs"] for x in f.mon.values()), "a new text of a monitor arrives", why)
    TOO_LONG = NEW[0]["rules"][3]["metadata"]["title"]; custom = lambda f: json.dumps([f.space["custom"], f.det, f.mon], sort_keys=True); each = len("(process.command_line: *x*) OR ") + len("_wazuh-events-v5-security_") + 22  # what Wazuh makes of one comparison
    f = start(); had = custom(f); LONG = 32000 // each + 60; text, why = run(f, "--update", "--yes"); check("above the limit of 32000" in why and TOO_LONG in why and custom(f) == had, "a rule that is too long for the server: the tool stops before anything is live", why + text)
    f = start(); LONG = 32000 // (each + 8) - 60; text, why = run(f, "--update", "--yes"); check(not why and "the longest query of our rules has" in text, "a rule just below the limit goes live", why)
    f = start(); LONG = 32000 // each + 60; text, why = run(f, "--update", "--yes", "--content", folder(NEW)); check(not why and "NOTE: 1 of our rules" in text and TOO_LONG in text, "a version given with --content goes live with a note: the way back stays open", why + text); LONG = 3
    f = start(); text, why = run(f, "--update", "--yes")
    saved = text.split("--content ")[-1].strip(); text, why = run(f, "--update", "--yes", "--content", saved); check(not why and view(f) == before and not f.bad and others(f) == team, "the saved copy brings the old version back", why + str(f.bad))
    f = start(); text, why = run(f, "--update", "--yes"); saved = text.split("--content ")[-1].strip(); acts = lambda: next(iter(f.mon[mail]["triggers"][0].values())); acts()["actions"] = NOW = [{"name": "my new pager"}]
    text, why = run(f, "--update", "--yes", "--content", saved); check(not why and acts()["actions"] == NOW, "back to the old version: the actions of today stay, not those of the copy", why + str(acts()["actions"]))
    f = start(); text, why = run(f, "--update"); check("Nothing was changed" in text and f.n == 0, "without --yes and without a terminal nothing is changed", why + text)
    text, why = run(f, "--to", "live"); check("use --update" in why and f.n == 0, "--to live points to --update", why)

    def refused(name, change, part):
        f = start(); change(f); keep = view(f); f.live = False; text, why = run(f, "--update", "--yes"); check("nothing was changed" in why and part in why and f.n == 0 and view(f) == keep, name, why + text)
    def mine(f, s="draft"): return next(d for d in f.space[s]["integrations"].values() if d["metadata"]["title"] == iw.NAME)
    def their_rule(f): [(f.space[s]["rules"].update(x9={"id": "x9", "metadata": {"title": "Own rule", "author": "somebody"}}), mine(f, s)["rules"].append("x9")) for s in iw.SPACES]
    def their_detector(f): f.det["z"]["inputs"][0]["detector_input"]["custom_rules"].append({"id": next(i for i, r in f.space["custom"]["rules"].items() if r["metadata"]["title"] == "Old rule 1")})
    refused("a rule of somebody else in our integration", their_rule, "not from us: Own rule")
    refused("a detector of somebody else needs an old rule", their_detector, "Old rule 1")
    refused("other changes are waiting", lambda f: f.space["draft"]["rules"].update(x2={"id": "x2", "metadata": {"title": "new"}}), "other change(s) wait")
    refused("not live", lambda f: [f.space[s].update(integrations={}) for s in iw.SPACES], "is not live")
    refused("no room for the monitors", lambda f: setattr(f, "most", f.most - 2), "plugins.alerting.monitor.max_monitors")
    def many(f, n): [f.space[s]["rules"].update({f"q{i}": {"id": f"q{i}", "metadata": {"title": f"their rule {i}"}} for i in range(n)}) for s in iw.SPACES]
    refused("too many rules of other people", lambda f: many(f, 200 - len(f.space["draft"]["rules"])), "plugins.content_manager.max_rules")
    refused("no place for the helper detectors", lambda f: f.det.update({f"q{i}": {**f.det["z"], "name": f"other {i}"} for i in range(4)}), "only during the update")
    f = start(); f.dead = (next(i for i, x in enumerate(log) if x.startswith("DELETE") and "/detectors/" in x), "error"); text, why = run(f, "--update", "--yes"); f.dead = None; both = [r["metadata"]["title"] for r in f.space["custom"]["rules"].values()]
    check("THE NEW VERSION IS LIVE" in why and len(both) > len(set(both)), "the last step fails: old and new texts are still live", why)
    text, why = run(f, "--update", "--yes"); saved = text.split("--content ")[-1].strip(); twice = [r["metadata"]["title"] for r in json.load(open(saved + "/bundle.json"))["rules"]]; check(not why and len(twice) == len(set(twice)), "the copy has each rule once", why)
    text, why = run(f, "--update", "--yes", "--content", saved); check(not why and set(twice) == set(both) - {"Rule of another team"} == {r["metadata"]["title"] for i, r in f.space["custom"]["rules"].items() if i != "x1"}, "this copy brings back every rule that was live", why + str(set(twice) ^ set(both)))
    refused("too many detectors of other people", lambda f: f.det.update({f"q{i}": {**f.det["z"], "name": f"other {i}"} for i in range(6)}), "the server allows 10 detectors and has 9")
    f = start(); f.most = 10; text, why = run(f, "--update", "--yes", "--raise-monitor-limit"); check(not why and f.log[0] == "PUT /_cluster/settings" and "raised first" in text and view(f) == after and not f.bad, "--raise-monitor-limit raises the limit before the first change", why + str(f.log[:2]))
    f = start(); f.most = 10; text, why = run(f, "--update", "--raise-monitor-limit"); check(f.n == 0 and "Nothing was changed" in text, "without a yes the limit stays", text)
    refused("another root decoder", lambda f: [f.space[s]["policies"]["p"].update(root_decoder="r9") for s in iw.SPACES], "root decoder")
    f = start(); f.loading = 5; text, why = run(f, "--update", "--yes"); check(not why and view(f) == after and not f.bad, "the engine still loads the test space: the installer waits", why)
    f = start(); f.loading = 10 ** 6; text, why = run(f, "--update", "--yes"); check("old version is back" in why and "ENGINE_ERROR" in why and view(f) == before and not f.bad, "  ... the engine never has it: the old version stays live", why)
    f = start(); f.silent = True; text, why = run(f, "--update", "--yes"); check("old version is back" in why and "never touched" in why and view(f) == before and not f.bad and others(f) == team, "the log test finds nothing", why)

    for n in [i + 1 for i, x in enumerate(log) if x.endswith("/promote")]:
        f = start(); f.fault = {n: "lost-after"}; text, why = run(f, "--update", "--yes"); check(not why and view(f) == after and not f.bad, f"a promotion worked, but its answer got lost: write {n}", why)
    # ---- a rule and its decoder change together: is every event checked?
    def clock(base, options, manager, spread, first, **trouble):
        """The server two minutes before an update. trouble: seconds from now, or True."""
        global TEXTS, NEW_DECODER
        now, there = json.load(open(f"{options[1]}/bundle.json")) if options else NEW[0], {d["name"]: d for d in base.space["custom"]["decoders"].values()}; SAME.clear()
        find = lambda r: json.dumps([r["detection"], r["logsource"]], sort_keys=True); a, b = ({r["metadata"]["title"]: find(r) for r in rules if "detection" in r} for rules in (base.space["custom"]["rules"].values(), now["rules"]))
        SAME.update(t for t in a if a[t] == b.get(t)); TEXTS = {"old": a, "new": b}; NEW_DECODER = next((iw.plain(d) for d in now["decoders"] if d["name"] in there and iw.plain(there[d["name"]]) != iw.plain(d)), None)
        f = Timed(); f.__dict__.update(copy.deepcopy(base).__dict__); f.log = []; CLOCK[0] = float(int(CLOCK[0]) // 120 * 120 + 240); f.begin(manager, spread, first); CLOCK[0] += 130; f.move()
        for k, x in trouble.items(): setattr(f, k, x if x is True else CLOCK[0] + x)
        return f
    def timed(base, options, manager, spread, first):
        f = clock(base, options, manager, spread, first); start = CLOCK[0]; text, why = run(f, "--update", "--yes", *options); return f, why, CLOCK[0] - start, f.missed()
    def clocked(way, base, options, after, step):
        """The update at many moments of the manager and of the detectors."""
        gaps, times = [], []
        def one(n):
            f, why, took, gap = timed(base, options, n * 37 % 120, n, bool(n % 2)); check(not why and view(f) == after and not f.bad, f"{way}, with a clock, number {n}", why + str(sorted(set(f.bad)))); return n, took, gap
        for n, took, gap in spread(one, range(0, 10 if QUICK else 60, step if not QUICK else 1)):
            times.append(took)
            if gap: gaps.append((n, len(gap), gap[0][1:], gap[-1][1:]))
        check(not gaps, f"{way}: every event is checked with the rule that fits its decoder", f"{len(gaps)} of {len(times)} updates missed events, at most {max([x[1] for x in gaps] or [0])} seconds, for example {gaps[:1]}")
        print(f"{way}, with a clock: {len(times)} updates, {len(times) - len(gaps)} of them checked every event. Each took {min(times):.0f} to {max(times):.0f} seconds")
    keep = {k: getattr(iw, k, 0) for k in ("LAG", "LOOK", "RUN", "OVERLAP", "wait_for_managers")}
    for waits in (("wait_for_managers", "RUN"), ("OVERLAP",)): [setattr(iw, k, 0 if k.isupper() else lambda *_: 1) for k in waits]; check(any(timed(base, (), n * 37 % 120, n, False)[3] for n in range(5)), f"without waiting ({', '.join(waits)}) this test sees missed events"); [setattr(iw, k, v) for k, v in keep.items()]
    # ---- the manager loads late, fails, or never looks: nothing of the old version may go before it has the new decoders
    NEVER, NotLoaded = 1e9, getattr(iw, "NotLoaded", ())
    def update(f, *options):
        """One update. Returns its end: new, not loaded (exit code 3), or stopped."""
        global SAID
        out = io.StringIO(); iw.connect, sys.argv = lambda: f, ["install_wazuh5.py", "--update", "--yes", *options]; iw.CONTENT = R + "rules/wazuh5"
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try: iw.main(); end = "new"
            except NotLoaded as e: end = "not loaded"; print(e)
            except iw.Stop as e: end = "stopped"; print(e)
        SAID = out.getvalue(); return end
    def both(f, what):
        """The old and the new version are both at work, and the tool does not say that the new one is active."""
        old_ones = {i: d for i, d in base.det.items() if d["name"].startswith(iw.NAME)}; c = f.space["custom"]; texts = {json.dumps([r["detection"], r["logsource"]], sort_keys=True) for d in f.det.values() if d["enabled"] for i in iw.used_rules(d) if "detection" in (r := c["rules"].get(i, {}))}
        need = {x for v in TEXTS.values() for x in v.values()}; check(all(f.det.get(i) == d for i, d in old_ones.items()) and set(base.space["custom"]["rules"]) <= set(c["rules"]) and need <= texts, f"{what}: all old and new rules are at work", str(len(need - texts)))
        check("ACTIVE" not in SAID and "NOT FINISHED" in SAID and "grep CM::Sync" in SAID and "run the same command again" in SAID, f"{what}: the tool says that it is not finished, and what to do", SAID)
    def lost(f, what): gap = f.missed(); check(not gap and not f.bad, f"{what}: every event is checked", f"{len(gap)} events, for example {gap[:1]} {sorted(set(f.bad))}")
    def moments(work): spread(work, range(0, 6 if QUICK else 24))
    def never(n):
        what = f"the manager never looks, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), down=NEVER); check(update(f) == "not loaded", what, SAID); both(f, what)
        check(update(f) == "not loaded", what + ", second update", SAID); both(f, what + ", second update")
        g = copy.deepcopy(f); now = CLOCK[0]; f.down = 0; check(update(f) == "new" and view(f) == after and "ACTIVE. The manager loaded it" in SAID, what + ", then it works again and the next update finishes", SAID); lost(f, what)
        CLOCK[0] = now; g.down = 0; check(update(g, "--content", OLD) == "new" and view(g) == before, what + ", then back to the old version", SAID); lost(g, what + ", back")
    def late(n):
        what = f"the manager looks {60 * (n % 7 + 2)} seconds too late, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), down=60 * (n % 7 + 2)); end = update(f)
        if end == "not loaded": both(f, what); end = update(f)
        check(end == "new" and view(f) == after, what, SAID); lost(f, what)
    def fails(n):
        what = f"the load fails for {120 * (n % 5 + 1)} seconds, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), broken=120 * (n % 5 + 1)); end = update(f)
        if end == "not loaded": both(f, what); end = update(f)
        check(end == "new" and view(f) == after, what, SAID); lost(f, what)
    def always_fails(n):
        what = f"every load fails, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), broken=NEVER); check(update(f) == "not loaded", what, SAID); both(f, what); f.broken = 0; check(update(f) == "new" and view(f) == after, what + ", then it works", SAID); lost(f, what)
    def dies(n):
        what = f"the manager starts to load and dies, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), broken=NEVER, dies=True); check(update(f) == "not loaded", what, SAID); both(f, what); f.broken, f.down = 0, 0; check(update(f) == "new" and view(f) == after, what + ", then it works", SAID); lost(f, what)
    def no_counters(n):
        what = f"the user may not see the counters, number {n}"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), mute=True); check(update(f) == "not loaded" and "--manager-has-loaded" in SAID, what, SAID); both(f, what)
        check(update(f) == "not loaded", what + ", again without the option", SAID); both(f, what); CLOCK[0] += 125; check(update(f, "--manager-has-loaded") == "new" and view(f) == after, what + ", then with --manager-has-loaded", SAID); lost(f, what)
    def load_again(n):
        """The state after an older version of the tool: the new content is live, but the manager still has the old decoders, and the hash is the same."""
        what = f"a manager with old decoders, number {n}"; f = clock(done, (), n * 37 % 120, n, bool(n % 2)); f.loaded = {"old"}; check(update(f) == "new" and f.loaded == {"old"}, what + ": an ordinary update does not see it", SAID)
        check(update(f, "--load-again") == "new" and f.loaded == f.decoders() and view(f) == after and not f.bad and "ACTIVE. The manager loaded it" in SAID, what + ": --load-again brings the new ones", SAID)
    def error_after(n):
        what = f"the manager never looks, then an error at write {n + 1} of the second update"; f = clock(base, (), n * 37 % 120, n, bool(n % 2), down=NEVER); update(f); f.n = 0; f.fault = {n + 1: "error"}; end = update(f); f.fault = {}
        check(end == "not loaded" or end == "stopped" and "Everything is as it was before this run" in SAID and "FAILED TOO" not in SAID, what + ": everything is as before", SAID); check(update(f) == "not loaded", what + ": the third update still waits", SAID); both(f, what); f.down = 0; check(update(f) == "new" and view(f) == after, what + ": the fourth update finishes", SAID); lost(f, what)
    if NotLoaded: [moments(x) for x in (never, late, fails, always_fails, dies, no_counters)]; spread(error_after, range(0, 9, 3 if QUICK else 1)); done = start(); run(done, "--update", "--yes"); done.live = True; CLOCK[0] += 999; spread(load_again, range(4)); print("a manager that is late, fails or never looks: tested")
    else: check(False, "the tool has no own end for a manager that did not load")
    # ---- every error at every write
    def storm(way, base, options, before, after, step):
        """One error at every write (or every step-th). Then the old version must be back or the new one live, and the next --update must work."""
        ends = {"new": 0, "old": 0, "new, old parts left": 0}; team = others(base); f = copy.deepcopy(base); f.n, f.log = 0, []; text, why = run(f, "--update", "--yes", *options); writes, log = f.n, [x for x in f.log if x[:4] in ("PUT ", "POST", "DELE")]
        check(not why and view(f) == after and not f.bad and others(f) == team, way, why + str(f.bad))
        def one(x):
                how, n = x; f = copy.deepcopy(base); f.n, f.log = 0, []; f.fault = {n: how}; text, why = run(f, "--update", "--yes", *options); what = f"{way}: {how} at write {n} ({log[n - 1]})"; now = view(f)
                state = "new" if not why else "new, old parts left" if "THE NEW VERSION IS LIVE" in why else "old" if "old version is back" in why else "?"
                good = {"new": now == after, "old": now == before, "new, old parts left": True, "?": False}[state]
                check(good and not f.bad and others(f) == team, what, f"{state} {why} {sorted(set(f.bad))}")
                check(state == "new" if how == "busy" else True, "a busy server is asked again: " + what, why)
                f.fault = {}; text, why = run(f, "--update", "--yes", *options); check(not why and view(f) == after and not f.bad and others(f) == team, "a second update after " + what, why + str(sorted(set(f.bad)))); return state
        for state in spread(one, [(how, n) for how in ("error", "busy", "busy-inside", "lost-before", "lost-after", "ctrl-c") for n in range(1, writes + 1, step)]): ends[state] = ends.get(state, 0) + 1
        print(f"{way}: {writes} writes. After an error at one of them: {ends}")
    clocked("one detector becomes two", base, (), after, 1)
    storm("from one detector to two", base, (), before, after, 5 if QUICK else 1)
    up = start(); run(up, "--update", "--yes"); up.live = True; CLOCK[0] += 999
    clocked("two detectors become one", up, ("--content", OLD), before, 3)
    storm("back from two detectors to one", up, ("--content", OLD), after, before, 7 if QUICK else 2)
    later = older(one=False); ALWAYS = always(later[0], NEW[0]); same = Fake(); text, why = run(same, "--to", "live", "--content", folder(later)); check(not why, "install the version with two detectors", why); same.live = True; CLOCK[0] += 999; f = copy.deepcopy(same); run(f, "--update", "--yes")
    clocked("two detectors before and after", same, (), view(f), 3)
    storm("two detectors before and after", same, (), view(same), view(f), 9 if QUICK else 3); ALWAYS = always(old[0], NEW[0]); quick = QUICK
    # ---- from one write on, the server refuses everything
    def refuses(n):
        f = start(); f.dead = (n, "error"); text, why = run(f, "--update", "--yes"); what = f"the server refuses every write after number {n}"
        check(why and ("FAILED TOO" in why or "THE NEW VERSION IS LIVE" in why or "old version is back" in why) and not f.bad and others(f) == team, what, why + str(sorted(set(f.bad))))
        f.dead = None; back = copy.deepcopy(f); text, why = run(f, "--update", "--yes"); check(not why and view(f) == after and not f.bad, "a second update after: " + what, why + str(sorted(set(f.bad))))
        text, why = run(back, "--update", "--yes", "--content", OLD); check(not why and not back.bad and others(back) == team, "the old version again after: " + what, why)
    spread(refuses, range(0, writes, 7 if quick else 2))
    extra = json.load(open(R + "rules/wazuh5/monitors-optional.json", encoding="utf-8"))[0]["name"]; has = lambda f: sum(m["name"] == extra for m in f.mon.values())
    f = start(); f.most -= 1; text, why = run(f, "--update", "--yes", "--behaviour-alarm"); check("nothing was changed" in why and "max_monitors" in why and f.n == 0, "the optional alarm needs one more place", why)
    f.most += 1; text, why = run(f, "--update", "--yes", "--behaviour-alarm"); check(not why and has(f) == 1, "--update --behaviour-alarm adds the optional alarm", why)
    for m in f.mon.values(): m.update({"enabled": False} if m["name"] == extra else {})
    text, why = run(f, "--update", "--yes"); check(not why and has(f) == 1 and f"monitors: {len(NEW[1]) + 1} of {len(NEW[1]) + 1}" in text, "a later update without the option keeps it", why + text)
    g = copy.deepcopy(f); text, why = run(g, "--update", "--yes", "--content", OLD); check(not why and has(g) == 0, "an older version without this alarm removes it", why)
    f.live = False; text, why = run(f, "--uninstall", "--yes"); check(not why and has(f) == 0 and others(f) == team, "--uninstall removes it too", why)
    f = start(); run(f, "--update", "--yes"); f.live = False; text, why = run(f, "--uninstall", "--yes"); check(not why and others(f) == team and not any(d["metadata"]["title"] == iw.NAME for s in iw.SPACES for d in f.space[s]["integrations"].values()) and len(f.det) == 1 and len(f.mon) == 2, "--uninstall still works", why + text)
    missing = [m["name"] for m in NEW[1] + [{"name": extra}] if m["name"] not in iw.KNOWN_MONITORS]; check(not missing, "every monitor is in KNOWN_MONITORS", missing)
    check(all(d["suffix"] in iw.KNOWN_DETECTORS for d in NEW[0]["detectors"]), "every detector ending is in KNOWN_DETECTORS"); os.chdir("/")
print(f"checks: {total - len(bad)} of {total} good"); sys.exit("RESULT FAIL" if bad else print("RESULT PASS (stand-in server only)"))
