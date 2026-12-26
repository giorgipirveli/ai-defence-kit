#!/usr/bin/env python3
"""Replace the public example decoy names by your own, in every rule and filter at once.

  python3 tools/set_decoys.py                                          shows the names in use and suggests new ones
  python3 tools/set_decoys.py --folder NAME --export NAME --account NAME    replaces them and builds all rules again (needs PyYAML)
                                                                       more names: --file --host --key (docs/decoys.md)
  python3 tools/set_decoys.py --records 48213,48377,48590               decoy record numbers of your application, any count, for example three (docs/decoys.md, part 3). --records none: you do not use them
                                                                       --records-at /orders,/invoices: they count only in addresses with one of these texts. --records-at all: everywhere
  python3 tools/set_decoys.py --check /etc /var/www                    only reads: do the live files have the new names? Can an ordinary account open the planted file?
                                                                       as root, on the server with these folders. Exit code 1 if something is wrong or a name is still a public example. --as NAME tests with this account, for example the one of your web administrator
  python3 tools/set_decoys.py --write NEW-FOLDER                       writes ready texts with your names, to copy to your servers
  python3 tools/set_decoys.py --write NEW-FOLDER --texts MY-FOLDER     the same with your own sentences (docs/decoys.md, part 1)

This script changes only the files of this kit. The live copies on your servers stay as they are, without any error message: do the steps of the list "Next".
Change only the names. The folder must stay at the top level of the website, and the export name stays below /api/v0/. The rules look for exactly that.
Choose names that fit your organisation. Do not put them into tickets, e-mails or public repositories.
The rules hold your names afterwards. So close the folder of this kit: chmod 700 FOLDER-OF-THE-KIT, owner root or the administrator."""
import argparse, glob, importlib.util, json, os, pwd, re, secrets, subprocess, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); STATE = H + "/rules/decoy-names.txt"
EXAMPLE = {"folder": "internal-backup-7f3a", "export": "admin-export", "account": "svc-backup-7f3a", "file": "db-settings-7f3a", "host": "nas-archive-7f3a", "key": "apk-7f3a2b9c4d1e8f60a5b3c7d2"}; EXTRA = ("file", "host", "key")  # EXTRA: decoys that not every server has
NUMBERS = ["907300415822", "907300618240", "907300950377"]  # the public examples of the record numbers. They are too long for a real one, so they do no harm and catch nobody
NGINX = H + "/protect/nginx-ai-agents.conf"
saved = [l.split("=", 1) for l in open(STATE).read().split()] if os.access(STATE, os.R_OK) else []  # another user, for example the one of the silence alarm, loads this program but may not read the names. Lines "folder=NAME", and "was=NAME" for each earlier name
now = {**EXAMPLE, **{k: v for k, v in saved if k in EXAMPLE}}; records = next((v.split(",") if v != "none" else [] for k, v in saved if k == "records"), list(NUMBERS)); places = next((v.split(",") for k, v in saved if k == "records-at" and v != "all"), []); old = [v for v in dict.fromkeys([*EXAMPLE.values(), *(v for k, v in saved if k == "was")]) if v not in now.values()]
place = {k[3:]: v for k, v in saved if k.startswith("at-")}  # "at-page=NAME": the address in the text for this place
def public(): return [f"{k} {v}" for k, v in EXAMPLE.items() if now[k] == v] + ["records " + ",".join(records)] * bool(set(records) & set(NUMBERS))  # these names stand in the public kit
# Two lines of the nginx file are made from the key and from the numbers. A number must never be replaced in the whole kit like a name: 48213 can stand anywhere
def short_key(key):
    """The key as an agent program shortens it for the AI model: the first four signs or more, dots, stars or "...", the last four signs. Seen in Hermes Agent: the first six and the last four (arXiv 2611.12386)."""
    sign = "[0-9a-z-]{0,12}"; gap = r"(?:\.{2,}|[*]{2,}|(?:%2E){2,}|(?:%2A){2,}|\xE2\x80\xA6|%E2%80%A6)"; return rf"~*(?<![0-9a-z]){key[:4]}{sign}[\[<(]?{gap}[\])>]?{sign}{key[-4:]}(?![0-9a-z])"
def numbers(n): return r"~*(?s)^1 .*(?:[^0-9a-z]|%[0-9a-f]{2})(?:" + "|".join(x.replace(".", "[.]") for x in n) + r")(?![0-9a-z])"
SHORT = lambda x: bool(re.fullmatch("[0-9]{1,3}", x))  # such a small number stands everywhere. It counts only directly behind a place that ends with / or =, for example /basket/7
def short_numbers(n, at): return "~*(?s)^1 .*(?:" + "|".join(x.replace(".", "[.]") for x in at) + ")0*(?:" + "|".join(n) + ")(?![0-9a-z])"
def nginx_lines(key, n, at):
    """name of the map -> its line in protect/nginx-ai-agents.conf"""
    return {"$ai_records_here": 'map "$request_uri $uri" $ai_records_here { ' + (f'default 0; "~*(?:{"|".join(x.replace(".", "[.]") for x in at)})" 1; ' if at else "default 1; ") + "}",
            "$ai_decoy_object": 'map "$ai_records_here $request_uri $uri" $ai_decoy_object { default $ai_decoy_link; ' + "".join(f'"{how}" decoy-object; ' for how in [numbers(x) for x in [[v for v in n if not SHORT(v)]] if x] + [short_numbers(x, at) for x in [[v for v in n if SHORT(v)]] if x]) + "}",
            "$ai_decoy_short": 'map "$request_uri $http_authorization $http_x_api_key $http_api_key $http_apikey $http_x_auth_token" $ai_decoy_short { default $ai_decoy_object; ' + f'"{short_key(key)}" decoy-key-short; ' + "}"}
LINE = lambda name: rf"(?m)^[ \t]*map [^\n]*{re.escape(name)} \{{[^\n]*$"
def nginx_file(t, key, n, at):
    for name, new in nginx_lines(key, n, at).items():
        t, c = re.subn(LINE(name), lambda m: new, t)
        if c != 1: sys.exit(f"{NGINX}: the line that begins with map and holds {name} must stand there once, found {c}. Take the file from the kit again")
    return t
def bad_number(x, at):
    """Why this record number is not good, or nothing."""
    if SHORT(x): return None if at and all(p[-1] in "/=" for p in at) else "a number needs at least 4 digits, or a place that stands directly before it and ends with / or =, for example --records-at /basket/"
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{2,38}[0-9A-Za-z]", x) or len(re.findall("[0-9]", x)) < 4: return "use 4 to 40 letters, digits, dots, hyphens and underscores, with at least 4 digits"
    if x in NUMBERS: return "this is a public example"
    if re.fullmatch("(19|20)[0-9]{2}", x): return "this can be a year"
    if re.fullmatch("(19|20)[0-9]{2}[01][0-9][0-3][0-9]|[0-3][0-9][01][0-9](19|20)[0-9]{2}", x): return "this can be a date"
    if re.fullmatch("(1[4-9]|20)[0-9]{8}([0-9]{3})?", x): return "this can be a time in seconds or milliseconds"
def warn():
    if x := public(): print("WARNING: these decoy names are still the PUBLIC EXAMPLES: " + ", ".join(x) + ".\n  Every attacker can read them here. He avoids them, or he sends innocent visitors to them so that you get false alerts. Choose your own names before you use the rules")
NEXT = """This kit now holds your names: chmod 700 the folder of the kit, and never put it into a public repository.
Next, on every server that uses the decoys:
  1. nginx: copy protect/nginx-ai-agents.conf again (the key and the record numbers stand in it), with your own changes in the lines CHANGE-ME. Change the names in the location lines, then: nginx -t && nginx -s reload
  2. fail2ban: write the names into the line "_decoy" of /etc/fail2ban/filter.d/ai-agents.conf, as in protect/fail2ban/filter-ai-agents.conf. Then: systemctl restart fail2ban
  3. Suricata: copy rules/suricata/ai-agents.rules again, then restart Suricata or reload its rules
  4. Falco: copy protect/falco-ai-agents.yaml again (owner root, mode 600, it holds the account name), then restart Falco
  5. Wazuh or Splunk: load the rules again (docs/install-wazuh5.md, docs/install-splunk.md)
  6. robots.txt or the API description: name the new path
  7. the fake login: write the new account name into the file where an intruder will find it
  8. look for forgotten copies: python3 tools/set_decoys.py --check /etc /var/www
  9. request the new path with curl over https from a test address and wait for the alert. No alert means that a step is missing
 10. decoy file, server name and key: set_decoys.py --write NEW-FOLDER makes the texts, docs/decoys.md says where each one belongs. Copy the Falco rules again
 11. as root on the server with the decoy file: set_decoys.py --check FOLDER. An ordinary account must be able to open the file, otherwise it catches nobody
 12. record numbers: request a page of your application with one of them, for example https://YOUR-SITE/orders/NUMBER, and wait for the alert "Decoy record number asked for". Tell the people who test the application these numbers"""
# What to plant. These sentences are public like the rest of the kit, so an attacker could search for them. --write picks one of several texts for each place. Better: write your own
api = lambda short, answer: json.dumps({"/api/v0/{export}": {"get": {"summary": short, "deprecated": True, "responses": {"200": {"description": answer}}}}}, indent=1) + "\n"
TEXTS = {
 "1-page-comment.html": ["<!-- old copy, remove after the move: /{folder}/{page}/ -->\n", "<!-- /{folder}/{page}/ can go when the new pages are approved -->\n", "<!-- previous version: /{folder}/{page}/ -->\n", "<!-- still used by the branch offices: /{folder}/{page}/ -->\n", "<!-- the 2021 pages are in /{folder}/{page}/ until the audit is over -->\n"],
 "2-robots.txt": ["Disallow: /{folder}/\n"],
 "3-script-line.js": ["window.oldPaths = { archive: \"/{folder}/{script}/\" }; // no longer used\n", "window.legacyBase = \"/{folder}/{script}/\"; // before the new reports\n", "window.siteFallback = [\"/{folder}/{script}/\"];\n", "window.reportDir = window.reportDir || \"/{folder}/{script}/\"; // TODO: take out\n"],
 "4-api-description.json": [api("Old export of all accounts, replaced by the reports", "File"), api("Full list of users, only for the migration", "CSV file"), api("Complete export, kept for the old statistics program", "List"), api("All records in one file. Use the paged address instead", "Archive")],
 "5-{file}.env": ["# old report service, replaced in spring\nDB_HOST={host}.CHANGE-ME-YOUR-INTERNAL-DOMAIN\nDB_USER={account}\nDB_PASSWORD={password}\nREPORT_URL=/{folder}/{settings}/\nREPORT_API_KEY={key}\n",
  "# statistics import, switched off after the move\nSTATS_SERVER={host}.CHANGE-ME-YOUR-INTERNAL-DOMAIN\nSTATS_LOGIN={account}\nSTATS_PASS={password}\nSTATS_API_KEY={key}\nSTATS_PATH=/{folder}/{settings}/\n",
  "[database]\nserver = {host}.CHANGE-ME-YOUR-INTERNAL-DOMAIN\nuser = {account}\npassword = {password}\n\n[api]\npath = /{folder}/{settings}/\napi_key = {key}\n",
  "# copy of the settings before the update, do not load\nexport ARCHIVE_HOST={host}.CHANGE-ME-YOUR-INTERNAL-DOMAIN\nexport ARCHIVE_USER={account}\nexport ARCHIVE_PASSWORD={password}\nexport ARCHIVE_API_KEY={key}\nexport ARCHIVE_WEB=/{folder}/{settings}/\n"],
 "6-database-row.csv": ["{account},{account}@CHANGE-ME-YOUR-DOMAIN,Old report service,disabled\n", "{account},{account}@CHANGE-ME-YOUR-DOMAIN,Statistics import,inactive\n", "{account},{account}@CHANGE-ME-YOUR-DOMAIN,Technical account until the move,locked\n", "{account},{account}@CHANGE-ME-YOUR-DOMAIN,Interface to the archive,off\n"]}
MUST = {"1": ["folder", "page"], "2": ["folder"], "3": ["folder", "script"], "4": ["export"], "5": ["account", "host", "key", "folder", "settings"], "6": ["account"]}  # without these words a text raises no alert, or nobody knows where it was read
WORDS = "old v1 v2 stage tmp share site copy data q3 q4 legacy part2 final test2 misc 2019 2020 2021 2022 import docs-old web area".split()
def write(d, own=None):
    if pub := [k for k, v in EXAMPLE.items() if now[k] == v]: sys.exit(f"choose your own names first, these are public: {chr(44).join(pub)}. Run set_decoys.py without anything for a suggestion")
    if os.path.exists(d): sys.exit(f"{d} exists. Name a new folder")
    texts = {n: secrets.choice(t) for n, t in TEXTS.items()}
    if own:
        mine = sorted(f for f in os.listdir(own) if not f.startswith(".")) if os.path.isdir(own) else sys.exit(f"{own}: no such folder")
        for f in mine:
            n = next((n for n in TEXTS if n[:2] == f[:2]), None) or sys.exit(f"{f}: the name must begin with 1- to 6-, as in {', '.join(TEXTS)}"); t = open(os.path.join(own, f), encoding="utf-8").read()
            if miss := [w for w in MUST[n[0]] if "{" + w + "}" not in t]: sys.exit(f"{f}: these words are missing: " + " ".join("{" + w + "}" for w in miss))
            if re.search("https?://", t): sys.exit(f"{f}: no complete web address. Mail and chat programs would open it")
            if n[0] == "4":
                try: json.loads(t)
                except ValueError as e: sys.exit(f"{f}: not valid JSON: {e}")
            texts[n] = t
        if not mine: sys.exit(f"{own} is empty")
    global place
    if not place:  # chosen once and kept: the alert shows this address, and it says where the visitor has read it
        place = dict(zip(("page", "script", "settings"), secrets.SystemRandom().sample(WORDS, 3)))
        with open(STATE, "a") as f: f.write("".join(f"at-{k}={v}\n" for k, v in place.items()))
    os.makedirs(d, 0o700); word = {**now, **place, "password": secrets.token_urlsafe(secrets.choice(range(9, 16)))}
    fill = lambda t: re.sub(r"\{(" + "|".join(word) + r")\}", lambda m: word[m[1]], t)
    for n, t in texts.items():
        f = os.path.join(d, fill(n)); open(f, "w", encoding="utf-8").write(fill(t)); os.chmod(f, 0o644 if n[0] == "5" else 0o600)  # the settings file must stay readable for everybody after the copy. The new folder itself is closed
    print(f"{len(texts)} texts written to {d}. docs/decoys.md says where each one belongs. The password is random and belongs to nothing: never create the account")
    print("The address in the alert says where the visitor has read it:"); [print(f"  /{now['folder']}/{v}/   {w}") for v, w in ((place["page"], "comment in the page"), (place["script"], "line in the script"), (place["settings"], "settings file"))]
    print(f"Settings file: EVERY ACCOUNT THAT YOU WANT TO CATCH MUST BE ABLE TO READ IT. Copy it, then:\n  chown root:root FILE; chmod 644 FILE\n  python3 tools/set_decoys.py --check FOLDER-OF-THE-FILE      as root: opens it as an ordinary account. The alert \"Decoy file opened\" must come"); return 0
def readable(f, name):
    """Open the planted file as an ordinary account. A file that only root can read never catches a stolen account."""
    try: u = pwd.getpwnam(name)
    except KeyError: sys.exit(f"--as {name}: no such account")
    if os.geteuid() == 0: r = subprocess.run(["head", "-c", "1", f], user=u.pw_uid, group=u.pw_gid, extra_groups=os.getgrouplist(name, u.pw_gid), cwd="/", capture_output=True, text=True); return r.returncode == 0, r.stderr.strip()
    return None, "run it as root"
def every(dirs, closed):
    """Every file below these folders. Follows links, because web servers do it too. A folder that was read already is left out, so a circle of links ends. closed counts the folders that we may not open."""
    known = set()
    for d in dirs:
        if os.path.isfile(d): yield d; continue
        for r, ds, fs in os.walk(d, followlinks=True, onerror=closed.append):
            real = os.path.realpath(r)
            if real in known or re.match("/(proc|sys|dev)(/|$)", real): ds[:] = []; continue
            known.add(real); yield from (os.path.join(r, x) for x in fs)
def check(dirs, name="nobody"):
    """Changes nothing. Old names in live files, where the names in use were found, and whether an ordinary account can open the planted file."""
    bad, seen, closed, big, n, lines, fits = [], {k: [] for k in now}, [], [], 0, nginx_lines(now["key"], records, places), []
    if none := [d for d in dirs if not os.path.exists(d)]: sys.exit(f"{none[0]}: no such folder")
    for f in every(dirs, closed):
        if os.path.realpath(f).startswith(os.path.realpath(H) + "/"): continue  # this kit
        try:
            if not os.path.isfile(f): continue
            if os.path.getsize(f) > 20_000_000: big.append(f); continue
            t = open(f, encoding="utf-8", errors="replace").read(); n += 1
        except OSError: closed.append(f); continue
        bad += [f"  OLD NAME {o} in {f}, line {i}" for i, l in enumerate(t.split("\n"), 1) for o in old if o in l] + [f"  OLD NAME {o} in the file name {f}" for o in old if o in os.path.basename(f)]
        for part, line in lines.items():  # a live copy of the nginx file with another key or with other numbers gives no error either
            for m in re.finditer(LINE(part), t): (fits if m[0].strip() == line else bad).append(f"  OLD {'SHORT KEY' if 'short' in part else 'NUMBERS' if 'object' in part else 'PLACES FOR THE NUMBERS'} in {f}, line {t.count(chr(10), 0, m.start()) + 1}")
        for k, v in now.items():
            if v in t and not (k == "account" and re.search(r"falco[^/]*[.]ya?ml$|[.]rules$", f)) or k == "file" and v in os.path.basename(f): seen[k].append(f)  # the account must lie in a planted file. Our own Falco and Suricata files name it too
    print(f"{n} files read in {', '.join(dirs)}", f"| {len(closed)} could not be read: run it as root" if closed else "")
    if big: print(f"  NOT READ, over 20 MB: {len(big)} file(s): " + ", ".join(big[:8]) + (" ..." if len(big) > 8 else "") + ". Look into them by hand: grep -l NAME FILE")
    print("\n".join(bad[:40]) or "  no old name found")
    if len(bad) > 40: print(f"  and {len(bad) - 40} more")
    for k, v in now.items(): print(f"  {k} {v}: " + (", ".join(seen[k][:8]) if seen[k] else "not found. Only a problem if you planted it" if k in EXTRA else "NOT FOUND. Is it on another server?"))
    print("  record numbers " + (",".join(records) or "none") + ": " + (", ".join(sorted({x.split(" in ", 1)[1].rsplit(", line", 1)[0] for x in fits if "NUMBERS" in x})[:8]) or "not found. Only a problem if this server has the nginx log of the kit"))
    for f in [f for f in seen["file"] if now["file"] in os.path.basename(f)]:
        ok, why = readable(f, name); closed_file = ok is False; bad += [f] * closed_file
        print(f"  the account {name} can open {f}. The alert \"Decoy file opened\" must come now: look for it" if ok else f"  THE DECOY FILE CATCHES NOBODY: the account {name} cannot open {f} ({why}). chown root:root and chmod 644 the file, and every folder above it needs chmod o+x" if closed_file else f"  NOT TESTED: can an ordinary account open {f}? {why}")
    warn(); return bool(bad) or bool(public()) or not all(v for k, v in seen.items() if k not in EXTRA)
def files(): return [f for d in ("rules", "protect", "tools", "tests", "lab/pipeline") for f in glob.glob(f"{H}/{d}/**/*", recursive=True) if os.path.isfile(f) and "__pycache__" not in f and not f.endswith(("set_decoys.py", "decoy-names.txt"))]
def main():
    if os.path.exists(STATE) and not os.access(STATE, os.R_OK): sys.exit(f"cannot read {STATE}: start this as the owner of the kit")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); [p.add_argument("--" + k) for k in EXAMPLE]; p.add_argument("--records", metavar="N,N,N"); p.add_argument("--records-at", metavar="TEXT,TEXT"); p.add_argument("--check", nargs="+", metavar="DIR"); p.add_argument("--as", metavar="ACCOUNT"); p.add_argument("--write", metavar="NEW-FOLDER"); p.add_argument("--texts", metavar="MY-FOLDER"); a = {k: v for k, v in vars(p.parse_args()).items() if v}; dirs = a.pop("check", None); target = a.pop("write", None); own = a.pop("texts", None); name = a.pop("as", None)
    if own and not target or name and not dirs: p.error("--texts belongs to --write, --as belongs to --check")
    if target: return p.error("use --write alone") if a or dirs else write(target, own)
    if dirs: return p.error("use --check alone") if a else check(dirs, name or "nobody")
    if not a:
        x = lambda: secrets.choice([secrets.token_hex(2), secrets.token_hex(3), f"{secrets.choice(range(2016, 2025))}-{secrets.token_hex(1)}", secrets.choice("abcdefghkmnpqrstuvwxyz") + str(secrets.choice(range(100, 10000)))]); print("in use:", now, "| record numbers:", ",".join(records) or "none", "| they count at:", ",".join(places) or "all addresses"); warn(); print(f"suggestion: --folder {secrets.choice(['archive', 'finance', 'migration', 'hr-export', 'reports', 'intranet', 'handover', 'yearend'])}-{x()} --export {secrets.choice(['users-dump', 'config-export', 'full-report'])}-{x()} --account {secrets.choice(['svc-sync', 'svc-report', 'adm-legacy', 'batch-user', 'ops-import', 'sys-archive'])}-{x()} --file {secrets.choice(['db-settings', 'vpn-accounts', 'old-logins', 'report-config', 'import-setup'])}-{x()} --host {secrets.choice(['nas-archive', 'db-old', 'files-legacy', 'srv-reports', 'backup-store'])}-{x()} --key {secrets.choice(['apk', 'rep', 'exp', 'key', 'svc'])}-{secrets.token_hex(secrets.choice(range(12, 18)))}"); print("record numbers: they must come from your own application, see docs/decoys.md, part 3. Then: --records N,N,N"); return 0
    r = a.pop("records", None); nums = records if r is None else [] if r == "none" else r.split(",")
    at = a.pop("records_at", None); at = places if at is None else [] if at == "all" else at.split(",")
    if nums != NUMBERS:
        for x in nums:
            if why := bad_number(x, at): p.error(f"--records {x}: {why}")
    if r and nums:
        if len({x.lower() for x in nums}) < len(nums): p.error("--records: the same number twice")
        if len(r) > 3000: p.error("--records: nginx takes no line of this length. Use fewer numbers, up to 3,000 signs together")
    if wrong := [x for x in at if not re.fullmatch("[0-9A-Za-z/._=&-]{3,60}", x)]: p.error(f"--records-at {wrong[0]}: use 3 to 60 letters, digits and the signs / . _ - = & for each text, for example /orders")
    if nums and nums != NUMBERS and not at: print("NOTE: these numbers count in every address of the website. Does another list use the same numbers, for example order 48213 and article 48213? Then the alert comes for honest visitors. Say where they count: --records-at /orders")
    new = {**now, **a}
    for k, v in new.items():
        if not re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)+", v) or not 8 <= len(v) <= 40: p.error(f"--{k}: use 8 to 40 small letters, digits and hyphens, with at least one hyphen")
    if len(set(new.values())) < len(new) or any(x != y and x in y for x in new.values() for y in new.values()): p.error("the names must be different, and none may be part of another")
    text = {f: open(f, encoding="utf-8").read() for f in files()}; clash = [f"{v} in {os.path.relpath(f, H)}" for f, t in text.items() for k, v in a.items() if v != now[k] and v in t]
    if clash: p.error("this name is already used: " + clash[0])
    if not importlib.util.find_spec("yaml"): sys.exit("PyYAML is missing: apt install python3-yaml (Red Hat: dnf install python3-pyyaml). Nothing was changed")
    n = 0
    for f, t in text.items():
        u = t
        for k in EXAMPLE: u = u.replace(now[k], f"\0{k}\0")
        for k in EXAMPLE: u = u.replace(f"\0{k}\0", new[k])
        if f == NGINX: u = nginx_file(u, new["key"], nums, at)
        if u != t: open(f, "w", encoding="utf-8").write(u); n += 1
    was = [v for v in dict.fromkeys([*old, *now.values()]) if v not in new.values()]
    open(STATE, "w").write("".join(f"{k}={v}\n" for k, v in new.items()) + f"records={','.join(nums) or 'none'}\n" * (nums != NUMBERS) + f"records-at={','.join(at)}\n" * bool(at) + "".join(f"was={v}\n" for v in was if v not in EXAMPLE.values()) + "".join(f"at-{k}={v}\n" for k, v in place.items())); os.chmod(STATE, 0o600)
    for b in ("build_sigma.py", "build_splunk.py", "build_wazuh5.py"): subprocess.run([sys.executable, f"{H}/tools/{b}"], check=True)
    left = [os.path.relpath(f, H) for f in files() for k in a if now[k] != new[k] and now[k] in open(f, encoding="utf-8").read()]
    print(f"{n} files changed.", "OLD NAMES LEFT IN: " + ", ".join(left) if left else "No old name is left."); now.update(new); records[:], places[:] = nums, at; warn(); print(NEXT); return bool(left)
if __name__ == "__main__": sys.exit(main())
