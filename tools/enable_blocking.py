#!/usr/bin/env python3
"""Automatic short block with Wazuh 5: when a server that YOU named reports a strong alert, that server blocks the address for some minutes.
Nothing changes without --yes. Read protect/playbook.md section 3 first. The connection is set as for install_wazuh5.py.

  enable_blocking.py                                  show if blocking is ON, OFF or NOT IN ORDER, and list all agents as ID:NAME
  enable_blocking.py --allowlist 203.0.113.7,...      check your own addresses and print the lines for ossec.conf. Needs no server
  enable_blocking.py --agents 003:web1,007:web2       check these servers, change nothing. With --allowlist: also if each server has these addresses
  enable_blocking.py --agents 003:web1 --yes          switch blocking on for them. No other server ever blocks
  enable_blocking.py --remove                         switch it off and remove it

Name web servers only. Never name medical devices, industrial control or the servers they need.
Exit code 0: done, or everything is in order (ON, or nothing installed). 1: STOPPED, NOT IN ORDER, or with --agents a WARNING is still open. 2: wrong options."""
import argparse, ipaddress, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from set_decoys import public
from wazuh5 import drop_monitor
from install_wazuh5 import DETECTORS, LIMIT, Stop, connect, documents, policy_of, search, setting, unwrap, used_rules
# Weak alerts must never block. A decoy address can be hidden in a link or picture, so that an innocent visitor opens it.
# The decoy alert therefore blocks only if the request came over HTTPS without any of the headers that browsers send (tag from our decoder).
# A service that opens links has no such headers either: a mail gateway, a chat preview, a search engine, an uptime monitor. It CAN be blocked,
# and with it everybody behind the same address. So put your own ones on the allow list.
# The alert "Marker string of an AI attack framework" does not block: a planted marker link also reaches crawlers that obey robots.txt.
# norma/ is the default name of a library that ordinary programs use too: it raises the alert, but it never blocks.
STRONG = {"Request for a decoy path nobody should know": 'tags:"no-browser-headers"', "AI attack framework names itself in the user agent": 'NOT tags:"library-user-agent"'}
TAGS = ("no-browser-headers", "library-user-agent")  # both come from our decoder
NAME, KIND = "AI attack agents: short block", "active_response_monitor"  # other monitor types answer only ONE alert when more than 50 come in one minute
CH, MO = "/_plugins/_notifications/configs", "/_plugins/_alerting/monitors"
FIREWALL = {"iptables": ["iptables", "iptables-nft", "iptables-legacy"], "firewalld": ["firewalld"]}  # packages. iptables-libs is not enough
BUILT_IN = [ipaddress.ip_network(x) for x in ("127.0.0.0/8", "::1", "0.0.0.0", "::")]  # the agent adds these by itself
EXAMPLES = [ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]  # used in documentation only
WIDEST = {4: 8, 6: 7}  # a network with a smaller number after the "/" is no network of yours. /0 is the whole Internet
AGENT = re.compile(r"(\d{3,}):([A-Za-z0-9._-]{2,128})")
on = lambda x: "ON" if x else "OFF"
RESTART = "/var/ossec/bin/wazuh-control restart"  # tests the settings first, and does not stop the agent if they are wrong. "systemctl restart" stops it first
listed = lambda agents: ", ".join(f"{i}:{n}" for i, n in sorted(agents.items()))


# ---- the allow list ---------------------------------------------------------------------------------------------------
def network(text):
    """The network of one <allowlist> entry, or ValueError with a text for the user. One entry that Wazuh 5.0.0 does not understand keeps the WHOLE agent from starting,
    and then nobody watches this server. So we are a little stricter than Wazuh: `tests/test_block.py --agent` compares this function with the real agent."""
    if not text: raise ValueError("is empty")
    if re.search(r"[\s,;]", text): raise ValueError("holds a blank, a comma or a semicolon. Write one address in each entry")
    address, slash, bits = text.partition("/")
    try: ip = ipaddress.ip_address(address)
    except ValueError:
        if re.fullmatch(r"[0-9a-fA-F.:]+[-*][0-9a-fA-F.:*]*", address): raise ValueError("is a range. Write a network, for example 10.20.30.0/24") from None
        if re.search(r"[g-zG-Z_!]", address): raise ValueError("is a name or a word. Write the IP address") from None
        raise ValueError("is not a complete IP address. Look for a typing mistake") from None
    if address == "::": raise ValueError("is not the address of a computer")  # Wazuh stops at "::/64"
    if ip.version == 6 and ("." in address or "%" in address): raise ValueError("mixes two kinds of addresses, or names a network card. Write a plain IPv4 or IPv6 address")
    mask = f"{int(ipaddress.ip_address(bits)):032b}" if ip.version == 4 and re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", bits) and all(str(int(x)) == x and int(x) < 256 for x in bits.split(".")) else ""
    if mask and "01" not in mask: bits = str(mask.count("1"))  # 255.255.255.0 is 24
    if slash and not (re.fullmatch(r"[0-9]|[1-9][0-9]{1,2}", bits) and int(bits) <= ip.max_prefixlen): raise ValueError(f"has a wrong number after the /. It goes up to {ip.max_prefixlen}, for example {'10.20.30.0/24' if ip.version == 4 else 'fd00:1234::/32'}")
    net = ipaddress.ip_network(f"{ip}/{bits if slash else ip.max_prefixlen}", strict=False)
    if net.prefixlen < WIDEST[net.version]: raise ValueError("covers a very large part of the Internet, so attackers there are never blocked. Write only your own networks")
    if any(net.version == e.version and net.subnet_of(e) for e in EXAMPLES): raise ValueError("is an example address from a guide (CHANGE-ME). Write your real address")
    return net


def entries(texts):
    """({network: text}, faults) of some <allowlist> entries."""
    good, bad = {}, []
    for x in texts:
        try: good[network(x)] = x
        except ValueError as e: bad.append(f"'{x}' {e}.")
    return good, bad


# ---- what we create ---------------------------------------------------------------------------------------------------
def channel(name, seconds): return {"config": {"name": name, "description": "Short block of one address", "config_type": "active_response", "is_enabled": True, "active_response": {"executable": "block-ip", "location": "local", "type": "stateful", "stateful_timeout": seconds}}}


def block_query(agents):
    """Only findings from the named agents. The manager writes the id and the name, so text in a web request cannot change them. Id AND name: a new server that gets an old id is not approved."""
    if not agents: raise Stop("no agent was named.")
    return "(" + " OR ".join(f'(wazuh.agent.id:"{i}" AND wazuh.agent.name:"{n}")' for i, n in sorted(agents.items())) + ") AND (" + " OR ".join(f'(wazuh.rule.title:"{t}" AND {only})' for t, only in STRONG.items()) + ")"


def block_monitor(name, channel_id, agents):
    return {"type": "monitor", "monitor_type": KIND, "name": name, "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"doc_level_input": {"description": "Strong alerts of approved agents only", "indices": ["wazuh-findings-v5-security"], "queries": [{"id": "strong", "name": "strong", "fields": [], "query": block_query(agents), "tags": []}]}}],
            "triggers": [{"document_level_trigger": {"name": name, "severity": "1", "condition": {"script": {"source": "query[name=strong]", "lang": "painless"}},
                "actions": [{"name": "block", "destination_id": channel_id, "message_template": {"source": "{{ctx.alerts.0.related_doc_ids}}", "lang": "mustache"}, "subject_template": {"source": name, "lang": "mustache"}, "throttle_enabled": False,
                             "action_execution_policy": {"action_execution_scope": {"per_alert": {"actionable_alerts": ["NEW"]}}}}]}}]}


# ---- what is there ----------------------------------------------------------------------------------------------------
def existing(w, name=NAME):
    """Our own channels and monitors with their ids, found by exact name and type."""
    r = w.call("GET", CH + "?config_type=active_response&max_items=1000"); q = w.call("POST", MO + "/_search", {"size": 1000, "query": {"match_phrase": {"monitor.name": name}}})
    if r[0] != 200 or q[0] not in (200, 404): raise Stop(f"cannot read the current state: {str(r)[:200]} {str(q)[:200]}")
    hits = q[1]["hits"]["hits"] if q[0] == 200 else []
    return [(c["config_id"], c["config"]) for c in r[1]["config_list"] if c["config"]["name"] == name], [(h["_id"], m) for h in hits for m in [unwrap(h, "monitor")] if m.get("name") == name]


def approved(monitor):
    """The agents that this monitor may reach, or None if its query is not exactly as we make it."""
    try: q = monitor["inputs"][0]["doc_level_input"]["queries"][0]["query"]; agents = dict(re.findall(r'wazuh\.agent\.id:"(\d+)" AND wazuh\.agent\.name:"([^"]+)"', q))
    except (LookupError, TypeError): return None
    return agents if agents and q == block_query(agents) else None


MEANS = {  # end of the field name -> what a change there does
    ".enabled": "it is switched off", "is_enabled": "it is switched off", "monitor_type": "it answers only ONE alert when more than 50 come in one minute", ".actions": "it does not start our response, exactly once", "destination_id": "it starts another response, not ours",
    "condition.script.source": "it may never start the response", "schedule.period.interval": "it does not run every minute", "schedule.period.unit": "it does not run every minute", "indices": "it does not look at our alerts",
    "throttle_enabled": "some attackers are not blocked", "actionable_alerts": "it does not answer every new alert", "executable": "it starts another program, not the block", "location": "the block runs on other computers too, or on none of ours",
    "response.type": "a block never ends", "stateful_timeout": "a block must last 60 to 3600 seconds"}


def different(want, got, path=""):
    """[(field, found, needed)] for every field that we create. Fields that only the server adds do not count."""
    if isinstance(want, dict) and isinstance(got, dict): return [x for k, v in want.items() for x in different(v, got.get(k), f"{path}.{k}")]
    if isinstance(want, list) and isinstance(got, list) and len(want) == len(got): return [x for v, g in zip(want, got) for x in different(v, g, path)]
    return [] if want == got else [(path, got, want)]


def faults(channels, mons):
    """Everything that is not as this script made it: changed by hand, made by an older version, or removed only halfway."""
    if len(channels) != 1 or len(mons) != 1: return [f"there are {len(channels)} responses and {len(mons)} monitors. There must be one of each"]
    (cid, c), (_, m) = channels[0], mons[0]; agents, seconds = approved(m), (c.get("active_response") or {}).get("stateful_timeout")
    out = [] if agents else ["monitor: its list of servers and alerts is not ours. It may reach EVERY agent"]
    found = [("response", x) for x in different(channel(c["name"], seconds if isinstance(seconds, int) and 60 <= seconds <= 3600 else 600)["config"], c)] + [("monitor", x) for x in different(block_monitor(m["name"], cid, agents or {"?": "?"}), m) if agents or not x[0].endswith(".query")]
    return out + [f"{what}: {next((t for k, t in MEANS.items() if path.endswith(k)), 'it was changed')}. Field {path.lstrip('.')} is {json.dumps(got)[:90]}, needed is {json.dumps(want)[:90]}" for what, (path, got, want) in found]


def show(channels, mons, problems=(), unsure=()):
    """Prints the state. True only if a block can really happen: both parts are there exactly as we make them, and nothing else is in the way."""
    wrong = faults(channels, mons) if channels or mons else []; good = bool(mons) and not wrong and not problems
    print("Blocking is switched ON" + (", but this script cannot see if a block works on every server. Read each WARNING." if unsure else ".") if good else "Blocking is switched OFF. Nothing is installed." if not channels and not mons else "Blocking is switched OFF, but parts of it are still installed." if not any(m.get("enabled") for _, m in mons)
          else "Blocking is NOT IN ORDER. Do not rely on it, and do not think that it is off.")
    for i, c in channels: print(f"  response {on(c.get('is_enabled'))}  {i}  blocks for {(c.get('active_response') or {}).get('stateful_timeout')} seconds")
    for i, m in mons: print(f"  monitor  {on(m.get('enabled'))}  {i}  approved servers: {listed(approved(m) or {}) or 'unknown'}")
    if wrong: print("Changed by hand, made by an older version, or removed only halfway. Use --remove, then create it again:\n  - " + "\n  - ".join(wrong))
    return good


def live_problems(w):
    """Why no strong alert could be made now: rules, detectors and decoder must be live and switched on. Only reads."""
    out, policy = [], policy_of(w, "custom")
    used = [d for d in documents(w, "integrations", "custom") if d["id"] in (policy.get("integrations") or []) and d.get("enabled") is not False]
    if not policy.get("enabled"): out.append("the live space (custom) is switched off, so no rule runs.")
    rules, detectors = documents(w, "rules", "custom"), [unwrap(h, "detector") for h in search(w, DETECTORS + "/_search")]
    for t in STRONG:
        ids = {r["id"] for r in rules if r["metadata"]["title"] == t}; live = {r["id"] for r in rules if r["id"] in ids and r.get("enabled") and any(r["id"] in (d.get("rules") or []) for d in used)}
        if not live: out.append(f"the rule '{t}' is {'there, but switched off' if ids else 'not live'}. See docs/install-wazuh5.md."); continue
        ours = [d for d in detectors if used_rules(d) & live and any("wazuh-events-v5-security" in x["detector_input"].get("indices", []) for x in d.get("inputs") or [])]
        if not any(d.get("enabled") for d in ours): out.append(f"no detector that is switched on uses the rule '{t}'." + (f" Switch on: {', '.join(d['name'] for d in ours)}." if ours else " See docs/install-wazuh5.md."))
    decoders = json.dumps([d for d in documents(w, "decoders", "custom") if any(d["id"] in (i.get("decoders") or []) for i in used)])
    out += [f"the live decoder does not set the tag '{t}'. It is from an older version. Install the new one first." for t in TAGS if t not in decoders]
    return out


def no_place(w):
    """Wazuh 5.0.0 allows only 10 monitors by default, and our counting monitors use them too. The monitors inside detectors do not count."""
    limit, there = setting(w, LIMIT)[0], [unwrap(h, "monitor") for h in search(w, MO + "/_search")]; used = sum(m.get("type") != "workflow" and m.get("owner") != "security_analytics" and bool(m.get("monitor_type")) for m in there)
    if limit is None or used < limit: return []
    return [f"the server allows {limit} monitors and has {used}. We need 1 more place for blocking. Your Wazuh administrator can raise the limit in the dashboard, under Dev Tools:\n\n"
            f'PUT _cluster/settings\n{{"persistent": {{"{LIMIT}": {used + 10}}}}}\n\n    See docs/install-wazuh5.md, "Automatic blocking", step 5.']


def known_agents(w, ids=None):
    """id -> names, system and status, from the inventory and from the newest status report of the last day."""
    out, which = {}, {"terms": {"wazuh.agent.id": sorted(ids)}} if ids else {"match_all": {}}
    r = w.call("POST", "/wazuh-metrics-agents/_search", {"size": 10000, "sort": [{"@timestamp": "desc"}], "collapse": {"field": "wazuh.agent.id"}, "query": {"bool": {"filter": [which, {"range": {"@timestamp": {"gte": "now-1d"}}}]}}})
    for h in search(w, "/wazuh-states-inventory-system/_search", which) + (r[1]["hits"]["hits"] if r[0] == 200 else []):  # the status report is only extra
        a = h["_source"]["wazuh"]["agent"]; e = out.setdefault(a["id"], {"names": set(), "os": "", "status": ""})
        if a.get("name"): e["names"].add(a["name"])
        e["os"], e["status"] = ((a.get("host") or {}).get("os") or {}).get("type") or e["os"], a.get("status") or e["status"]
    return out


def agent_problems(w, agents, wanted=()):
    """(problems, warnings) of the named servers. The server keeps what each agent reported about itself: its packages and its own ossec.conf. wanted: networks that must be on each allow list.
    A warning is something that this script cannot see. Somebody must look at the server."""
    bad, warn, known = [], [], known_agents(w, agents)
    conf = {h["_id"]: h["_source"]["wazuh"]["agent"] for h in search(w, "/wazuh-agent-config/_search", {"terms": {"wazuh.agent.id": sorted(agents)}})}
    r = w.call("POST", "/wazuh-states-inventory-packages/_search", {"size": 0, "query": {"terms": {"wazuh.agent.id": sorted(agents)}}, "aggs": {"a": {"terms": {"field": "wazuh.agent.id", "size": 10000}, "aggs": {k: {"filter": {"terms": {"package.name": v}}} for k, v in FIREWALL.items()}}}})
    packages = {b["key"]: {k for k in FIREWALL if b[k]["doc_count"]} for b in r[1]["aggregations"]["a"]["buckets"]} if r[0] == 200 else {}
    for i, n in sorted(agents.items()):
        k, who = known.get(i), f"agent {i}:{n}"
        if int(i) == 0: bad.append(f"{who}: this is the Wazuh manager itself. Never block there."); continue
        if not k: bad.append(f"{who}: the server does not know this id. Look at the list without --agents."); continue
        if k["names"] != {n}: bad.append(f"{who}: on the server this id has the name {' and '.join(sorted(k['names'])) or '?'}. Did you mean another server?"); continue
        if k["status"] == "disconnected": bad.append(f"{who}: is not connected, so nobody watches it and it cannot block. Did it stop after a change in ossec.conf? Look there: /var/ossec/bin/wazuh-control status. The server renews this information every 10 minutes.")
        ar = (((conf.get(i) or {}).get("configuration") or {}).get("content") or {}).get("execd", {}).get("active-response")
        if not ar: warn.append(f"{who}: sent no report of its ossec.conf. Check by hand: active response is on, and your own addresses are in <allowlist>.")
        else:
            nets, wrong = entries(ar.get("allowlist") or []); own = [x for x in nets if x not in BUILT_IN]; missing = [str(x) for x in wanted if not any(x.version == n.version and x.subnet_of(n) for n in nets)]
            if ar.get("disabled") != "no": bad.append(f"{who}: active response is switched off in its ossec.conf. If somebody did this on purpose, do not name this server.")
            if wrong: bad.append(f"{who}: wrong entry in its <allowlist>: " + " ".join(wrong))
            elif not own: bad.append(f"{who}: has no <allowlist> of its own. An administrator, a proxy or your mail gateway could be cut off, SSH too. See docs/install-wazuh5.md, then restart the agent and wait two minutes.")
            if missing: bad.append(f"{who}: these addresses are not on its allow list: {', '.join(missing)}. Did the agent restart without an error? Then wait two minutes.")
            if again := ar.get("repeated_offenders"): warn.append(f"{who}: its ossec.conf has <repeated_offenders>. An address that comes back is blocked for {', '.join(map(str, again))} minutes, not for the time that you set here.")
        if k["os"] in ("windows", "macos", "unix"): warn.append(f"{who}: this kit is tested for blocking on Linux only. Prove it on {k['os']} with a real connection.")
        elif i not in packages: warn.append(f"{who}: sent no list of its packages. Check by hand that iptables is installed.")
        elif not packages[i]: bad.append(f"{who}: has neither iptables nor firewalld. Wazuh would at best write /etc/hosts.deny, which nginx ignores, and still report success. Install the package iptables, restart the agent and wait two minutes.")
        elif packages[i] == {"firewalld"}: warn.append(f"{who}: has firewalld, but not iptables. If firewalld does not run, nothing is blocked. Check there: systemctl is-active firewalld. Or install iptables, which we tested.")
    return bad, warn


# ---- change the server ------------------------------------------------------------------------------------------------
def remove(w, channels, mons):
    """Takes ids. Monitors first: a monitor without its channel would only write errors."""
    bad = [f"{MO}/{i}" for i in mons if drop_monitor(w, i)[0] not in (200, 404)] + [f"{CH}/{i}" for i in channels if w.call("DELETE", f"{CH}/{i}")[0] not in (200, 404)]
    print("removed" if not bad else f"COULD NOT REMOVE: {bad}. Run this script with --remove until it says that nothing is installed."); return bool(bad)


def create(w, name, seconds, agents):
    """Create both, then look on the server that both are ON. If anything fails, take both away again."""
    r = w.call("POST", CH + "/", channel(name, seconds))
    if r[0] != 200: raise Stop(f"the response was not created: {str(r)[:300]}")
    c, m = r[1]["config_id"], None
    try:
        r = w.call("POST", MO, block_monitor(name, c, agents))
        if r[0] not in (200, 201): raise Stop(f"the monitor was not created: {str(r)[:300]}")
        m = r[1]["_id"]
        for _ in range(20):  # a search lags about a second behind
            a, b = existing(w, name); wrong = faults(a, b)
            if not wrong and (a[0][0], b[0][0], approved(b[0][1])) == (c, m, agents): return c, m
            time.sleep(1)
        raise Stop(f"the server does not show the response and the monitor as we made them: {'; '.join(wrong) or 'they belong to somebody else'}.")
    except BaseException as e:
        try: left = remove(w, [c], [m] if m else [i for i, _ in existing(w, name)[1]])
        except Stop as x: left = x
        if left: raise Stop(f"{e} | THE BLOCK MAY BE ON. Run this script with --remove until it says that nothing is installed.") from None
        raise


def agent_list(text):
    agents = {}
    for x in filter(None, (x.strip() for x in text.split(","))):
        m = AGENT.fullmatch(x)
        if not m: raise argparse.ArgumentTypeError(f"'{x}' is not ID:NAME, for example 003:web1. There is no 'all'.")
        if m[1] in agents: raise argparse.ArgumentTypeError(f"the id {m[1]} is there twice")
        agents[m[1]] = m[2]
    if not agents: raise argparse.ArgumentTypeError("name at least one server")
    return agents


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--agents", type=agent_list, metavar="ID:NAME,...", help="the servers that may block"); p.add_argument("--yes", action="store_true", help="create the response and the monitor")
    p.add_argument("--remove", action="store_true", help="remove both"); p.add_argument("--seconds", type=int, default=600, help="length of a block, 60 to 3600 (default 600)")
    p.add_argument("--allowlist", metavar="ADDRESS,...", help="your own addresses and networks. Alone: check them and print the lines for ossec.conf")
    p.add_argument("--checked-by-hand", action="store_true", help="with --yes: you did what every WARNING says")
    a = p.parse_args(argv)
    if not 60 <= a.seconds <= 3600: p.error("--seconds must be between 60 and 3600")
    if a.yes and not a.agents: p.error("--yes needs --agents: name every server that may block")
    if a.remove and (a.yes or a.agents or a.allowlist is not None): p.error("--remove goes alone")
    try:
        wanted, wrong = entries([x.strip() for x in a.allowlist.split(",")]) if a.allowlist is not None else ({}, [])
        if wrong: raise Stop("nothing was changed. Do not write these entries into ossec.conf. A wrong entry can stop the whole Wazuh agent, and then nobody watches this server:\n  - " + "\n  - ".join(wrong))
        if wanted and not a.agents:
            print("Nothing was changed. All entries are good. Write these lines into /var/ossec/etc/ossec.conf of each server that may block, inside <active-response>:\n\n" + "\n".join(f"    <allowlist>{x}</allowlist>" for x in wanted.values()))
            return print(f"\nThen run there: {RESTART}\nIt tests the file first. Never use systemctl for this: with a wrong file it stops the agent, and the agent does not start again.")
        w = connect(); channels, mons = existing(w)
        if a.remove: show(channels, mons); return remove(w, [i for i, _ in channels], [i for i, _ in mons]) if channels or mons else 0
        problems, warnings = live_problems(w), []; there = approved(mons[0][1]) if len(mons) == 1 else None
        if there: b, warnings = agent_problems(w, there); problems += b  # a server can lose its firewall or its allow list later
        good = show(channels, mons, problems, warnings)
        if not channels and not mons: problems += no_place(w)
        if a.agents and not channels and not mons: b, warnings = agent_problems(w, a.agents, wanted); problems += b
        for x in warnings: print("  WARNING:", x)
        if problems: print("Blocking cannot work safely now:\n  - " + "\n  - ".join(problems))
        if not a.agents:
            print("Agents on this server, as ID:NAME:")
            for i, k in sorted(known_agents(w).items()): print(f"  {i}:{' or '.join(sorted(k['names'])) or '?'}  {k['os']}  {k['status']}")
            print("Nothing was changed."); return 0 if good or not channels and not mons else 1
        if channels or mons: raise Stop("nothing was changed. It already exists. Use --remove first.")
        print(f"These servers would block the source address of a request, on all ports, for {a.seconds} seconds: {listed(a.agents)}\nAfter one of these alerts:")
        for t in STRONG: print("  -", t, "(not if a browser made the request)" if "browser" in STRONG[t] else "")
        print("Behind a proxy or load balancer do not use it: the block would hit the proxy.")
        if x := public(): print("  WARNING: the decoy names in this kit are still the PUBLIC EXAMPLES (" + ", ".join(x) + "). Everybody can send a program of somebody else to these addresses, and it is blocked then. Change them first: tools/set_decoys.py")
        if problems: raise Stop("nothing was changed. Correct the points above first.")
        if warnings and not a.checked_by_hand: raise Stop("nothing was changed. This script cannot see if a block works there. Do what every WARNING says, then add --checked-by-hand.")
        if not a.yes: return print("Nothing was changed. No problem was found. Add --yes to switch it on.")
        create(w, NAME, a.seconds, a.agents); show(*existing(w))
        print("Created. The rules, the detector, the response and the monitor are ON. NOT PROVEN YET that a block works. Test it now:\n"
              "  1. Wait two minutes: the monitor ignores everything that came before its first run. Use --seconds 60 for the test. Keep a console session open on the server, not only SSH.\n"
              "  2. Take ANOTHER connection, for example a laptop on a mobile phone, never your office. Start this there and let it run:\n"
              "     while true; do date +%T; curl -s -m 3 -o /dev/null -w '%{http_code}\\n' https://YOUR-SITE/; sleep 5; done\n"
              "  3. In a second window on the same laptop, once: curl https://YOUR-SITE/YOUR-DECOY/test\n     A normal browser is not blocked, so do not test with one.\n"
              "  4. One to three minutes later the first window must show 000, for as long as you set with --seconds. After that the normal answer must come back.\n"
              "  5. /var/ossec/logs/active-responses.log on the server must say Method=iptables or Method=firewalld with Action=success. With Method=hostsdeny nothing is blocked.\n"
              "  6. Do steps 2 and 3 again from an address on your allow list. It must never show 000.\n"
              "Switch it off with --remove.")
    except Stop as e: print("STOPPED:", e); return 1


if __name__ == "__main__": sys.exit(main())
