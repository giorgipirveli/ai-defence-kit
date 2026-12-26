#!/usr/bin/env python3
"""Reads rules/ai-services.yaml, the one list of AI services, AI command-line agents and local model programs. tools/build_sigma.py uses it for all rules.

  python3 tools/ai_services.py --domains            the names of the services, one per line, for people and DNS filters
  python3 tools/ai_services.py --squid              the same as patterns for protect/squid-ai-services.conf
  python3 tools/ai_services.py --catalog api.json   services of the public catalogue https://models.dev/api.json that the list does not know. Only reads the file"""
import os, re, sys, yaml
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); D = yaml.safe_load(open(H + "/rules/ai-services.yaml"))
KEYS = {"services": "name hosts source", "agents": "name programs through commands packages word noask short asks folders shell env note source", "model_servers": "name programs commands port note source", "applications": "name text programs note source"}
for part, keys in KEYS.items():  # a typing mistake must stop the build. YAML itself turns the words on, off, yes and no into true and false
    for e in D[part]:
        bad = [k for k in e if k not in keys.split()] + [k for k in ("name", "source") if not isinstance(e.get(k), str)] + [v for k, l in e.items() if isinstance(l, list) for v in l if not isinstance(v, str) or len(v) < 2]
        if bad: sys.exit(f"rules/ai-services.yaml, {part}, {e.get('name')}: {bad}")
SERVERS = D["servers"]
if not SERVERS or not all(isinstance(s, str) and re.fullmatch(r"!?(\$[A-Z][A-Z0-9_]*|[0-9a-fA-F.:]+(/[0-9]{1,3})?)", s) for s in SERVERS): sys.exit(f"rules/ai-services.yaml, servers: {SERVERS} is not a list of addresses, networks or variables")
BINS = ("/bin/", "/.bin/")  # installed for all users, or in the folder of one project (node_modules/.bin, npx)
uniq = lambda x: list(dict.fromkeys(x)); each = lambda part, key: uniq(v for a in D[part] for v in a.get(key) or [])
HOSTS = each("services", "hosts"); EXACT = [h for h in HOSTS if "*" not in h]; BELOW = [h[1:] for h in HOSTS if h.startswith("*")]; MIDDLE = [h.split("*") for h in HOSTS if "*" in h[1:]]
for h in HOSTS: assert re.fullmatch(r"(\*[.-])?[a-z0-9.-]+(\*\.[a-z0-9.-]+)?", h) and h.count("*") <= 1 and "." in h, f"{h}: use small letters, and one star at the start or in the middle"
FLAGS, WORDS = each("agents", "noask"), uniq(a["word"] for a in D["agents"] if a.get("word")); PROGRAMS, PACKAGES, FOLDERS = each("agents", "programs"), each("agents", "packages"), each("agents", "folders")
THROUGH, COMMANDS, SHORT = each("agents", "through"), each("agents", "commands"), [a["word"] for a in D["agents"] if a.get("short") == "-y"]
SHELL, MODEL_PROGRAMS, MODEL_COMMANDS = each("agents", "shell"), each("model_servers", "programs"), each("model_servers", "commands"); APP_TEXTS, APP_PROGRAMS = each("applications", "text"), each("applications", "programs")
def known(host): return host in EXACT or any(host.endswith(b) for b in BELOW) or any(host.startswith(a) and host.endswith(b) for a, b in MIDDLE)
PATTERNS = [h.replace(".", r"\.").replace("*", "[a-z0-9.-]+") for h in HOSTS]  # a star stands for one or more parts of the name
def regex(): return "/^(?:" + "|".join(PATTERNS) + r")\.?$/i"  # for Suricata: all names in one expression
def started(names, folders=(), text=(), through=()):
    """Sigma detection for a program that was started: by its name, through node or python, from its install folder, or by a text that only this program uses. through: names that count only if node or bun runs them."""
    s = {"name": {"CommandLine": names}, "first": {"CommandLine|startswith": [n + " " for n in names]}, "file": {"Image|endswith": ["/" + n for n in names]},
         "via": {"Image|contains": ["/node", "/bun", "/python"]}, "path": {"CommandLine|contains": [b + n + " " for b in BINS for n in names] + list(folders)}, "last": {"CommandLine|endswith": [b + n for b in BINS for n in names]}}
    if through: s |= {"js": {"Image|contains": ["/node", "/bun"]}, "jspath": {"CommandLine|contains": [b + n + " " for b in BINS for n in through]}, "jslast": {"CommandLine|endswith": [b + n for b in BINS for n in through]}}
    if folders: s["folder"] = {"Image|contains": list(folders)}
    if text: s["text"] = {"CommandLine|contains": list(text)}
    return {**s, "condition": "name or first or file or (via and (path or last))" + " or (js and (jspath or jslast))" * bool(through) + " or folder" * bool(folders) + " or text" * bool(text)}
# Options after which an agent does not ask any more. Used by three rules. The short "-y" counts only at the end of a command that begins with the name: "npx -y qwen" and "apt install qwen -y" mean something else.
LONG = {"flag": {"CommandLine|contains": FLAGS}, "yolo": {"CommandLine|contains": " --yolo"}, "tool": {"CommandLine|contains": WORDS}, "allow": {"CommandLine|contains": " --allow-all"}, "copilot": {"CommandLine|contains": "copilot"}}
LONG_IF = "flag or (yolo and tool) or (allow and copilot)"
# Cline with a task runs without questions by itself (docs.cline.bot/cli/cli-reference): so every start with a task counts, except its own commands and the options that switch the questions on.
SUB, LAST = "auth plugin skill connect mcp hook schedule hub config local history".split(), "update doctor version h".split()
OFF = {**LONG, "yes": {"CommandLine|endswith": [" -y", " -y -"]}, "begin": {"CommandLine|startswith": [n + " " for n in SHORT]}, "path": {"CommandLine|contains": [b + n + " " for b in BINS for n in SHORT]},
       "cline": {"CommandLine|startswith": "cline "}, "clinepath": {"CommandLine|contains": [b + "cline " for b in BINS]}, "asks": {"CommandLine|contains": [" --auto-approve false", " --auto-approve=false", " --act", " --plan", " -p "]},
       "command": {"CommandLine|contains": [f"cline {s} " for s in SUB] + [f"cline {s} -" for s in LAST] + ["cline doctor fix", "cline doctor log", "cline --version", "cline -V", "cline --help", "cline -h"]}, "only": {"CommandLine|endswith": [f"cline {s}" for s in SUB + LAST]}}
OFF_IF = LONG_IF + " or (yes and (begin or path)) or ((cline or clinepath) and not asks and not command and not only)"
q = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
has = lambda field, values: " or ".join(f"{field} contains {q(v)}" for v in values)
ends = lambda field, values: " or ".join(f"{field} endswith {q(v)}" for v in values)
RUNS = lambda field: has(field, ["/python", "/node", "/bun"])
def falco():
    """The macros between the two marks in protect/falco-ai-agents.yaml."""
    run = lambda names: f"proc.name in ({', '.join(names)}) or " + " or ".join(f"proc.exepath endswith /{n}" for n in names) + ' or ((proc.exepath contains "/node" or proc.exepath contains "/bun" or proc.exepath contains "/python") and (' + has("proc.cmdline", [b + n for b in BINS for n in names])
    text = {"aisoc_agent": run(PROGRAMS) + " or " + has("proc.cmdline", PACKAGES) + ")) or " + has("proc.exepath", PACKAGES) + " or " + has("proc.cmdline", SHELL + COMMANDS) + ' or ((proc.exepath contains "/node" or proc.exepath contains "/bun") and (' + has("proc.cmdline", [b + n for b in BINS for n in THROUGH]) + "))", "aisoc_model_server": run(MODEL_PROGRAMS) + ")) or " + has("proc.cmdline", [c.strip() for c in MODEL_COMMANDS]),
            "aisoc_agent_off": has("proc.cmdline", FLAGS) + " or ((" + ends("proc.cmdline", OFF["yes"]["CommandLine|endswith"]) + ") and (" + " or ".join(f"proc.cmdline startswith {q(v)}" for v in OFF["begin"]["CommandLine|startswith"]) + " or " + has("proc.cmdline", OFF["path"]["CommandLine|contains"]) + "))", "aisoc_agent_folder": has("fd.name", FOLDERS),
            # the parent, any program above it, and the program itself. RUNS: the interpreters of these applications
            "aisoc_ai_app_parent": f"(({RUNS('proc.pexepath')}) and ({has('proc.pcmdline', APP_TEXTS)})) or {ends('proc.pexepath', ['/' + n for n in APP_PROGRAMS])}",
            "aisoc_ai_app_above": f"({has('proc.acmdline', APP_TEXTS)}) or {ends('proc.aexepath', ['/' + n for n in APP_PROGRAMS])}",
            "aisoc_ai_app_itself": f"(({RUNS('proc.exepath')}) and ({has('proc.cmdline', APP_TEXTS)})) or {ends('proc.exepath', ['/' + n for n in APP_PROGRAMS])}"}
    return "".join(f"- macro: {n}\n  condition: >\n    ({c})\n" for n, c in text.items())
def suricata():
    """The whole file rules/suricata/ai-services.rules."""
    r = lambda proto, port, msg, body, sid, cls="policy-violation": f'alert {proto} [{",".join(SERVERS)}] any -> any {port} (msg:"AISOC AI use: {msg}"; flow:established,to_server; {body}threshold:type limit, track by_src, count 1, seconds 3600; classtype:{cls}; sid:{sid}; rev:1; metadata:confidence Medium;)\n'
    return ("# Written by tools/build_sigma.py from rules/ai-services.yaml. Do not change it by hand. Suricata 7/8. Local SID range as in ai-agents.rules.\n"
      "# ONLY FOR SERVERS THAT NEED NO AI SERVICE. Name them in the line \"servers\" of rules/ai-services.yaml and run tools/build_sigma.py again. The example 192.0.2.0/24 is no real network: with it these rules load, but they watch nobody.\n"
      "# One alert for each server and hour. 9100031 to 9100033 read plain HTTP on every port, so they also find a private model server that is reached by its IP address. They cannot read HTTPS.\n"
      + r("tls", "any", "server opens TLS to a public AI model service", f'tls.sni; pcre:"{regex()}"; ', 9100030)
      + r("http", "any", "server asks a language model over plain HTTP, OpenAI format", 'http.uri; content:"/chat/completions"; fast_pattern; pcre:"/\\/chat\\/completions(?:\\?|$)/"; ', 9100031)
      + r("http", "any", "server asks a language model over plain HTTP, Anthropic format", 'http.header_names; content:"|0d 0a|anthropic-version|0d 0a|"; nocase; ', 9100032)
      + r("http", "any", "server asks a language model over plain HTTP, Ollama or Responses format", 'http.method; content:"POST"; http.uri; pcre:"/\\/(?:api\\/(?:chat|generate)|v1\\/(?:responses|completions))(?:\\?|$)/"; http.request_body; content:"|22|model|22|"; pcre:"/\\x22model\\x22\\s*:\\s*\\x22/"; ', 9100033)
      + r("tcp", "11434", "server connects to port 11434, which belongs to the model server Ollama", "", 9100034))
def write():
    p = H + "/protect/falco-ai-agents.yaml"; t = open(p).read(); a, b = "# BEGIN ai-services", "# END ai-services\n"; i, j = t.index(a), t.index(b)
    open(p, "w").write(t[:t.index("\n", i) + 1] + falco() + t[j:]); open(H + "/rules/suricata/ai-services.rules", "w").write(suricata())
    if SERVERS == ["192.0.2.0/24"]: print("NOTE: rules/suricata/ai-services.rules watches no server yet. Name your servers in the line servers of rules/ai-services.yaml")
if __name__ == "__main__":
    if sys.argv[1:] == ["--domains"]: print("\n".join(HOSTS))
    elif sys.argv[1:] == ["--squid"]: print("\n".join(f"^{p}$" for p in PATTERNS))
    elif sys.argv[1:2] == ["--catalog"] and len(sys.argv) == 3:
        import json; from urllib.parse import urlsplit; c = json.load(open(sys.argv[2])); new = {}
        for k, v in c.items():
            h = urlsplit(v.get("api") or "").hostname or ""
            if h and "$" not in h and h not in ("127.0.0.1", "localhost") and not known(h): new.setdefault(h, v.get("name", k))
        print(f"{len(c)} services in the catalogue, {len(new)} addresses are not in rules/ai-services.yaml:"); print("\n".join(f"  {h}  ({n})" for h, n in sorted(new.items())))
    else: sys.exit(__doc__)
