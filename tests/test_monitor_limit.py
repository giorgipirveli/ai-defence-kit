#!/usr/bin/env python3
"""tools/install_wazuh5.py looks for a place for our monitors before it changes anything, and says that Wazuh deletes closed alarms. Tested against a stand-in server: no Wazuh, no container, one second."""
import contextlib, io, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/tools"); import install_wazuh5 as iw
bundle, monitors = iw.read_content(); OURS = len(monitors); KEY = "plugins.alerting.monitor.max_monitors"; HIST = iw.HISTORY


class Fake:
    """Answers like an indexer, writes down every change. strangers: monitors of other people. ours: how many of our monitors are there. installed: our content is in the test space."""
    url = "https://stand-in"
    def __init__(self, limit=10, strangers=0, ours=0, block=False, installed=False, waiting=False, where="defaults", stuck=False, code=200, more={}):
        self.settings, self.writes, self.stuck, self.code = {"transient": {}, "persistent": {}, "defaults": {}}, [], stuck, code
        if limit is not None: self.settings[where][KEY] = str(limit)
        self.settings["defaults"].update({iw.DETECTOR_LIMIT: "10", iw.RULE_LIMIT: "50"}, **more)
        self.monitors = [{"name": f"other {i}", "monitor_type": "bucket_level_monitor"} for i in range(strangers)] + monitors[:ours] + [{"name": iw.BLOCK, "monitor_type": "doc_level_monitor"}] * block + [{"name": "inside a detector", "owner": "security_analytics"}] * 5
        self.changes = {"rules": [{"operation": "add", "id": "of somebody else"}]} if waiting else {}
        self.docs = {"policies": [{"metadata": {}, "enabled": True, "integrations": [], "root_decoder": None}], "integrations": [], "rules": [], "decoders": [], "kvdbs": [], "filters": []}
        if installed:
            self.docs["rules"], self.docs["decoders"] = [{**r, "id": "r%d" % i} for i, r in enumerate(bundle["rules"])], [{**d, "id": "d%d" % i} for i, d in enumerate(bundle["decoders"])]
            self.docs["integrations"] = [{**bundle["integration"], "id": "i1", "rules": [r["id"] for r in self.docs["rules"]], "decoders": [d["id"] for d in self.docs["decoders"]]}]

    def cm(self, method, path, body=None, **_): return self.call(method, "/cm" + path, body)

    def call(self, method, path, body=None, timeout=60):
        p = path.split("?")[0]; hits = lambda docs: (200, {"hits": {"total": {"value": len(docs)}, "hits": docs}})
        if p == "/_cat/plugins": return 200, [{"component": "wazuh-indexer-content-manager", "version": "5.0.0.1"}]
        if p == "/_cluster/settings" and method == "GET": return self.code, self.settings
        if p == "/_cluster/settings":
            self.writes.append(("limit", body)); assert list(body) == ["persistent"] and list(body["persistent"]) in ([KEY], [HIST]); name = list(body["persistent"])[0]
            if not self.stuck: self.settings["persistent"][name] = str(body["persistent"][name]).lower()
            return 200, {}
        if p == "/cm/promote" and method == "GET": return 200, {"changes": self.changes}
        if p.startswith("/wazuh-threatintel-"): kind = p.split("-")[2].split("/")[0]; return hits([{"_source": {"document": d}} for d in self.docs[kind]])
        if p == iw.MONITORS + "/_search": return hits([{"_id": f"m{i}", "_source": {"monitor": m}} for i, m in enumerate(self.monitors)])
        if p == iw.DETECTORS + "/_search": return hits([])
        if p.endswith("/_count"): return 200, {}
        raise AssertionError(f"unexpected call {method} {path}")


def run(f, *options):
    """What was printed, and the changes in their order. The steps that load and activate are only written down."""
    out, sys.argv = io.StringIO(), ["install_wazuh5.py", *options]; iw.connect = lambda: f
    iw.load, iw.log_test, iw.go_live = lambda *a: f.writes.append("load") or "i1", lambda *a: None, lambda *a: f.writes.append("live")
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try: iw.main()
        except iw.Stop as e: print("STOPPED:", e)
        except SystemExit as e: print("EXIT", e.code)
    return out.getvalue(), f.writes


LIVE, RAISE, GO = ("--to", "live"), "--raise-monitor-limit", ["load", "live"]; to = lambda n: ("limit", {"persistent": {KEY: n}}); KEEP, OFF, ON = "--keep-closed-alarms", {HIST: "false"}, ("limit", {"persistent": {HIST: True}}); TELL = "NOTE: this server deletes an alarm when it is over"; NO = "STOPPED: nothing was changed"
CASES = [  # what is tested, the server, the options, texts that must be printed, the changes
    ("exactly enough: ours and one for blocking", dict(limit=OURS + 1), LIVE, ["Live."], GO),
    ("a new server with the standard limit: ours fit, only blocking has no place", dict(limit=OURS), LIVE, ["NOTE: blocking has no place yet, %d of %d" % (OURS, OURS), "after this", RAISE, "Live."], GO),
    ("our monitors are not more than Wazuh allows by itself", dict(limit=10), LIVE, ["NOTE: blocking has no place yet", "Live."], GO),
    ("the same, make a place for blocking at once", dict(limit=OURS), (*LIVE, RAISE), [f"now allows {OURS + 10} monitors, before {OURS}", "Live."], [to(OURS + 10), *GO]),
    ("one place too few for ours", dict(limit=OURS - 1), LIVE, [NO, f"allows {OURS - 1} monitors and has 0", f'"{KEY}": {OURS + 10}', "and 1 for blocking", RAISE], []),
    ("the default of Wazuh, 3 monitors of other people", dict(strangers=3), LIVE, [NO, "allows 10 monitors and has 3", f'"{KEY}": {OURS + 13}'], []),
    ("the same, raise it: the limit comes first", dict(strangers=3), (*LIVE, RAISE), [f"now allows {OURS + 13} monitors, before 10", "Live."], [to(OURS + 13), *GO]),
    ("enough, with the option: the setting stays as it is", dict(limit=50), (*LIVE, RAISE), ["Live."], GO),
    ("dry run", dict(strangers=3), (), ["An installation would stop here", f"We need {OURS + 1} more places"], []),
    ("dry run on a new server", {}, (), ["NOTE: blocking has no place yet", "No problems found"], []),
    ("dry run, enough", dict(limit=50), (), ["No problems found"], []),
    ("only the test space needs no monitors", {}, ("--to", "test"), ["In the test space"], ["load"]),
    ("another problem: the limit is not raised either", dict(waiting=True), (*LIVE, RAISE), [NO, "other change(s) wait"], []),
    ("blocking is there already", dict(limit=OURS + 1, block=True), LIVE, ["Live."], GO),
    ("continue: some of ours are there, too few places", dict(limit=OURS - 1, ours=4, installed=True), (*LIVE, "--resume"), [NO, f"has 4. We need {OURS - 3} more places"], []),
    ("continue, raise it", dict(limit=OURS, ours=4, installed=True), (*LIVE, "--resume", RAISE), ["Live."], [to(OURS + 10), "live"]),
    ("continue: all of ours are there", dict(limit=OURS, ours=OURS, installed=True), (*LIVE, "--resume"), ["NOTE: blocking has no place yet, %d of %d" % (OURS, OURS), "--to live --resume --raise-monitor-limit", "Live."], ["live"]),
    ("the same, make a place for blocking", dict(limit=OURS, ours=OURS, installed=True), (*LIVE, "--resume", RAISE), [f"now allows {OURS + 10} monitors, before {OURS}", "Live."], [to(OURS + 10), "live"]),
    ("all are there and blocking too", dict(limit=OURS + 1, ours=OURS, installed=True, block=True), (*LIVE, "--resume"), ["blocking: its monitor is there", "Live."], ["live"]),
    ("removal while blocking is on", dict(limit=OURS + 1, ours=OURS, installed=True, block=True), ("--uninstall", "--yes"), [NO, "Run tools/enable_blocking.py --remove first"], []),
    ("with the optional alarm: one place more", dict(limit=OURS), (*LIVE, "--behaviour-alarm"), [NO, f"We need {OURS + 2} more places"], []),
    ("with the optional alarm, enough", dict(limit=OURS + 2), (*LIVE, "--behaviour-alarm"), ["Live."], GO),
    ("later: only the optional alarm is missing", dict(limit=OURS + 2, ours=OURS, installed=True), (*LIVE, "--resume", "--behaviour-alarm"), [f"monitors: {OURS} of {OURS + 1}", "Live."], ["live"]),
    ("two optional alarms: two places more", dict(limit=OURS + 1), (*LIVE, "--many-addresses-alarm", "--account-alarm"), [NO, f"We need {OURS + 3} more places"], []),
    ("the optional alarm for many addresses, enough", dict(limit=OURS + 2), (*LIVE, "--many-addresses-alarm"), ["Live."], GO),
    ("the optional alarm for records, enough", dict(limit=OURS + 2), (*LIVE, "--records-alarm"), ["Live."], GO),
    ("the optional alarm is not for the test space", {}, ("--to", "test", "--behaviour-alarm"), ["--behaviour-alarm works with --to live, --update", "EXIT 2"], []),
    ("a transient setting goes before ours", dict(where="transient"), (*LIVE, RAISE), ["STOPPED: the server still allows only 10", "transient setting"], [to(OURS + 10)]),
    ("the server does not take the new value", dict(stuck=True), (*LIVE, RAISE), ["STOPPED: the server still allows only 10"], [to(OURS + 10)]),
    ("the server does not show the setting", dict(limit=None), LIVE, ["NOTE: the server does not show", "Live."], GO),
    ("no right to read the settings", dict(code=403), LIVE, ["STOPPED: read the settings", "needs more rights"], []),
    ("too many detectors already", dict(limit=50, more={iw.DETECTOR_LIMIT: "1"}), LIVE, [NO, "allows 1 detectors and has 0"], []),
    ("fewer rules in one detector than we need", dict(limit=50, more={iw.RULE_LIMIT: "5"}), LIVE, [NO, "allows 5 rules in one detector"], []),
    ("the option without --to live", {}, (RAISE,), [f"{RAISE} needs --to live or --update", "EXIT 2"], []),
    ("closed alarms are deleted: say it", dict(limit=50, more=OFF), LIVE, [TELL, KEEP, "Live."], GO),
    ("the same when an installation goes on", dict(limit=50, ours=4, installed=True, more=OFF), (*LIVE, "--resume"), [TELL, "Live."], ["live"]),
    ("keep them: the setting comes after the rules", dict(limit=50, more=OFF), (*LIVE, KEEP), ["now keeps closed alarms", "Live."], [*GO, ON]),
    ("they are kept already", dict(limit=50, more={HIST: "true"}), (*LIVE, KEEP), ["already keeps closed alarms", "Live."], GO),
    ("the server does not take it", dict(limit=50, stuck=True, more=OFF), (*LIVE, KEEP), ["STOPPED: the server did not take the setting", "The rules are live"], [*GO, ON]),
    ("the dry run and the test space do not speak of it", dict(limit=50, more=OFF), ("--to", "test"), ["In the test space"], ["load"]),
    ("the option for closed alarms without --to live", {}, (KEEP,), [f"{KEEP} needs --to live or --update", "EXIT 2"], [])]
bad = 0
for name, server, options, texts, changes in CASES:
    out, writes = run(Fake(**server), *options); ok = all(t in out for t in texts) and writes == changes and all((x in out) == any(x in t for t in texts) for x in ("has no place yet", TELL)); bad += not ok; print("ok  " if ok else "FAIL", name, "" if ok else f"\n{out}\n{writes}")
print(f"{len(CASES) - bad} of {len(CASES)} cases good"); print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
