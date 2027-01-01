#!/usr/bin/env python3
"""Did somebody change the files of your website or shop?

  python3 tools/check_site_files.py /var/www/shop                              look for signs of stolen cards, web shells and programs hidden in pictures
  python3 tools/check_site_files.py /var/www/shop --save  shop.sums            remember every file: do this right after an update, and keep the file on ANOTHER computer
  python3 tools/check_site_files.py /var/www/shop --compare shop.sums          what is new, changed or gone since then

It only reads. It needs no server and no installation, and it sends nothing anywhere. It works on Linux, Windows and macOS.
--compare looks at the content and not at the time of a file: attackers set the old time again, and then "changed today" finds nothing.
--syslog writes one line for each result into the log of the system, so that Wazuh or Splunk can raise an alert (docs/check-site-files.md).

Exit code: 0 nothing found, 1 look at something, 2 signs of an attack, 4 it could not read everything, 5 it could not start."""
import argparse, hashlib, json, os, re, stat, sys, time
sys.dont_write_bytecode = True
SCRIPT, PAGE, PICTURE = (".js", ".mjs", ".cjs"), (".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".pht", ".inc", ".php8", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py", ".sh"), (".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".bmp", ".svg", ".avif")
OTHER = (".html", ".htm", ".tpl", ".twig", ".vue", ".json", ".xml"); NAMES = (".htaccess", ".user.ini", "web.config")  # these two can make every picture a program
UPLOADS = re.compile(r"(?i)/(?:wp-content/uploads|uploads|userfiles|avatars|media/(?:catalog|wysiwyg|customer|tmp|downloadable)|pub/media|sites/[^/]{1,60}/files)/"); MOST, HUGE, FILES = 1 << 25, 200 << 20, 2_000_000  # a file is searched in parts of 32 MB, and nothing above 200 MB is read: an attacker can make a file of 10 TB that needs no space
DAILY = (*PICTURE, ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".odt", ".ods", ".csv", ".txt", ".mp4", ".webm", ".mov", ".mp3", ".zip")  # customers and editors bring these every day
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]"); show = lambda x, n=150: (lambda t: t if len(t) <= n else t[:n - 40] + "..." + t[-37:])(CONTROL.sub("?", str(x)))  # an attacker chooses names and content
ATTACK, LOOK = 2, 1
# (level, kinds of files, pattern, text). Every pattern reads a line once: no "*" inside of another one. Measured on clean files, see docs/check-site-files.md
J, P, I = "script", "page", "picture"
SIGNS = [
    (ATTACK, (J, P), rb"new\s{0,3}Function\s{0,3}\(\s{0,3}(?:window\.)?atob\s{0,3}\(", "Code that hides itself: new Function(atob(...)). Card thieves of 2026 begin like this"),
    (ATTACK, (J,), rb"\beval\s{0,3}\(\s{0,3}(?:window\.)?atob\s{0,3}\(", "Code that hides itself: eval(atob(...))"),
    (ATTACK, (P,), rb"(?i)\b(?:eval|assert)\s{0,3}\(\s{0,3}@?(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|strrev)\s{0,3}\(", "Hidden PHP code: it is unpacked and then run"),
    (ATTACK, (P,), rb"(?i)\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open|exec)\s{0,3}\(\s{0,3}@?(?:base64_decode\s{0,3}\(\s{0,3})?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b", "A web shell: it runs what a visitor sends"),
    (ATTACK, (P,), rb"\$_(?:GET|POST|REQUEST|COOKIE)\s{0,3}\[[^\]\r\n]{1,60}\]\s{0,3}\(\s{0,3}\$_(?:GET|POST|REQUEST|COOKIE)\b", "A web shell: the visitor chooses the function and its content"),
    (ATTACK, (P,), rb"(?:[^=!<>]=|<\?=|\becho|\bprint|\breturn)\s{0,3}`[^`\r\n]{0,80}\$_(?:GET|POST|REQUEST|COOKIE)\s{0,3}[\[{]", "A web shell: it runs what a visitor sends"),
    (ATTACK, (I,), rb"<\?(?:php\s|=\s{0,3}[`$@(])|<%@\s{0,3}(?:Page|WebHandler)\b", "A program hidden in a picture"),
    (ATTACK, (J, P), rb"(?i)static-js\.com|js-static\.com|netlfjs\.com|jsnetlify\.com|netlifyjs\.com|newssjs\.com|b8t\.shop|x1opay\.co/|traffic-analyzer\.net|medbooksource\.com", "An address of the card thieves whom Gambit Security described in September 2026")]
RULES = [(l, k, re.compile(p), t) for l, k, p, t in SIGNS]
CARD = re.compile(rb"(?i)cc[-_]?(?:number|num)|card[-_]?number|cvv|cvc2?\b|cc[-_]?cid"); SEND = re.compile(rb"\bnew\s{1,3}WebSocket\s{0,3}\(|navigator\.sendBeacon\s{0,3}\(|\bnew\s{1,3}Image\s{0,3}\(\s{0,3}\)\s{0,3}\.src|\.src\s{0,3}=\s{0,3}['\"]https?://"); HIDE = re.compile(rb"\batob\s{0,3}\(|String\.fromCharCode\s{0,3}\(|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}")
def kind(name):
    n = name.lower()
    if n in NAMES: return "settings"
    e = os.path.splitext(n)[1]; return J if e in SCRIPT else P if e in PAGE or re.search(r"\.(?:php\d?|phtml|phar)\.", n) else I if e in PICTURE else "other" if e in OTHER else None
EMPTY = re.compile(rb"(?:<\?php(?:\s+|\Z))?(?:(?://[^\r\n<>?]{0,60}|/\*[^*<>?]{0,80}\*/)\s*)?(?:\?>)?")  # index.php with "Silence is golden": it only hides the list of files
def signs(path, k, data):
    """[(level, text)] for the content of one file"""
    ks = {k, I} if path.lower().endswith(PICTURE) else {k}  # shell.php.jpg is both
    out = list(dict.fromkeys((l, t) for l, kinds, r, t in RULES if ks & set(kinds) and r.search(data)))
    if k == J and CARD.search(data) and SEND.search(data) and HIDE.search(data): out.append((LOOK, "It reads card numbers, hides text and sends something out. A payment program can do this too"))
    if k == P and UPLOADS.search(path.replace(os.sep, "/")) and not (len(data) < 400 and EMPTY.fullmatch(data.strip())): out.append((LOOK, "A program in a folder for uploads. The web server must never run anything there: docs/no-shell.md"))
    if k in (None, "other") and UPLOADS.search(path.replace(os.sep, "/")) and re.search(rb"<\?(?:php\s|=\s{0,3}[`$@(])|<%@\s{0,3}(?:Page|WebHandler)\b", data): out.append((LOOK, "PHP or ASP code in a file of another kind, in a folder for uploads"))
    if k == "settings" and re.search(rb"(?im)^[ \t]*(?:AddType|AddHandler|SetHandler)[^\r\n]{0,200}php|^[ \t]*(?:php_value[ \t]+)?auto_(?:prepend|append)_file", data): out.append((LOOK, "This setting can make other files programs, or start one before every page"))
    return out
def walk(root, skip, bad):
    """(name below the root, full path, is it a link). Links are not followed: they could lead around in a circle. No recursion: 2,000 folders inside of each other would stop it"""
    stack = [root]
    while stack:
        d = stack.pop()
        try: E = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError as e: bad.append(f"{show(os.path.relpath(d, root))}: {e.strerror}"); continue
        for e in E:
            n = os.path.relpath(e.path, root).replace(os.sep, "/")
            if n in skip: continue
            if e.is_symlink(): yield n, e.path, True
            elif e.is_dir(follow_symlinks=False): stack.append(e.path)
            elif e.is_file(follow_symlinks=False): yield n, e.path, False
def read(p, name, k):
    """(SHA-256 of the whole file, size, signs, time)"""
    with open(os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)), "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode): raise OSError(0, "it became something else while we looked")  # a pipe would wait forever
        h, out, size, tail = hashlib.sha256(), [], 0, b""
        while (b := f.read(MOST)) and size <= HUGE: h.update(b); size += len(b); out += signs(name, k, tail + b); tail = b[-4096:]  # the parts overlap, so that no sign is cut
        if not size: out = signs(name, k, b"")
    return h.hexdigest(), size, list(dict.fromkeys(out)), int(s.st_mtime)
def look(root, skip, minutes=30):
    seen, found, bad, out = {}, [], [], []; end = time.monotonic() + minutes * 60; real = os.path.realpath(root) + os.sep
    for n, p, link in walk(root, skip, bad):
        if len(seen) >= FILES or time.monotonic() > end: bad.insert(0, f"STOPPED after {len(seen):,} files, because of the {'number of files' if len(seen) >= FILES else 'time'}: the rest was not read. More time: --minutes"); break
        try:
            if link:
                to = os.readlink(p); seen[n] = ["link " + hashlib.sha256(os.fsencode(to)).hexdigest(), 0, 0]
                if not (os.path.realpath(p) + os.sep).startswith(real): out.append((n, to))
                continue
            size = os.lstat(p).st_size
            if size > HUGE: seen[n] = ["big", size, 0]; found.append((LOOK, n, f"Too big to read: {size:,} bytes")); continue
            h, size, s, t = read(p, "/" + n, kind(os.path.basename(n)))
        except OSError as e: bad.append(f"{show(n)}: {e.strerror}"); continue
        seen[n] = [h, size, t]; found += [(l, n, text) for l, text in s]
    if len(out) > 3: found.append((LOOK, out[0][0], f"{len(out)} links lead to places outside of the website. Their content was not read. The first one: {out[0][1]}"))
    else: found += [(LOOK, n, f"A link to a place outside of the website. Its content was not read: {to}") for n, to in out]
    return seen, found, bad
def compare(old, new):
    """[(level, name, text)]. New pictures and documents in a folder for uploads are ordinary work: their content was searched, and that is enough"""
    out = []; daily = lambda n, v: UPLOADS.search("/" + n) and n.lower().endswith(DAILY) and kind(os.path.basename(n)) not in (P, J, "settings") and not v[0].startswith(("link", "big"))
    for n in sorted(n for n in new.keys() - old.keys() if not daily(n, new[n])): out.append((LOOK, n, "New link" if new[n][0].startswith("link") else "New file"))
    for n in sorted(old.keys() & new.keys()):
        (h0, s0, t0), (h1, s1, t1) = old[n], new[n]
        if h0 != h1 and "link" in (h0[:4], h1[:4]): out.append((ATTACK, n, "The file became a link, or the link leads to another place"))
        elif h0 != h1: out.append((ATTACK, n, f"Changed, but it has its old time again: somebody hides the change ({s0:,} to {s1:,} bytes)") if t0 == t1 else (LOOK, n, f"Changed ({s0:,} to {s1:,} bytes)"))
    return out + [(LOOK, n, "Gone") for n in sorted(n for n in old.keys() - new.keys() if not daily(n, old[n]))]
def load(path):
    try: o = json.load(open(path, encoding="utf-8")); files = o["files"]; assert o["program"] == "check_site_files" and all(len(v) == 3 for v in files.values()); return o
    except (OSError, ValueError, LookupError, TypeError, AssertionError, AttributeError) as e: raise SystemError(f"cannot read {path}: {e.__class__.__name__}. It must be a file that --save made") from None
def syslog(found, bad=()):
    """The same form as protect/watchdog: the rules of this kit read these lines"""
    try: import syslog as s
    except ImportError: print("--syslog works only on Linux and macOS.", file=sys.stderr); return
    s.openlog("ai-watchdog", s.LOG_PID, s.LOG_DAEMON); top = [f for f in found if f[0] == ATTACK] or found
    if top: s.syslog(s.LOG_WARNING, f"ai-watchdog-{'attack' if top[0][0] == ATTACK else 'changed'} item=site-files {len(found)} results, the first: {show(top[0][1], 90)}: {show(top[0][2], 80)}")
    if bad: s.syslog(s.LOG_WARNING, f"ai-watchdog-warning item=site-files {len(bad)} files or folders were not read, the first: {show(bad[0], 120)}")
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); p.add_argument("folder", help="the folder of the website"); g = p.add_mutually_exclusive_group()
    g.add_argument("--save", metavar="FILE", help="remember every file"); g.add_argument("--compare", metavar="FILE", help="compare with a file that --save made")
    p.add_argument("--skip", action="append", default=[], metavar="NAME", help="a file or folder below the website that changes all the time, for example var/cache. Can be given several times"); p.add_argument("--minutes", type=float, default=30, help="stop after this time and say so (default 30)"); p.add_argument("--json", action="store_true"); p.add_argument("--syslog", action="store_true", help="write the result into the log of the system too"); a = p.parse_args()
    root = os.path.abspath(a.folder)
    if not os.path.isdir(root): raise SystemError(f"{root} is no folder")
    old = load(a.compare) if a.compare else None; skip = {x.strip("/").replace(os.sep, "/") for x in a.skip} | set((old or {}).get("skip", [])); seen, found, bad = look(root, skip, a.minutes)
    if old:
        change = compare(old["files"], seen); known = {(n, t) for n, t in map(tuple, old.get("signs", [])) if n in seen and old["files"].get(n, [None])[0] == seen[n][0]}; found = [f for f in found if (f[1], f[2]) not in known] + change  # a sign that was there when you saved, in a file that did not change, was your decision
    found.sort(key=lambda f: (-f[0], f[1]))
    if a.save:
        with open(a.save, "w", encoding="utf-8") as f: json.dump({"program": "check_site_files", "time": int(time.time()), "folder": root, "skip": sorted(skip), "signs": [[n, t] for _, n, t in found], "files": seen}, f)
    if a.syslog: syslog(found, bad)  # first the alert, then the report: a closed terminal must not stop it
    if a.json: print(json.dumps({"files": len(seen), "found": [{"level": "attack" if l == ATTACK else "look", "file": n, "says": t} for l, n, t in found], "not_read": bad}, ensure_ascii=True, indent=1))
    else:
        print(f"Read {len(seen):,} files below {show(root)}." + (f" Compared with {time.strftime('%Y-%m-%d %H:%M', time.gmtime(old['time']))} UTC." if old else ""))
        for l, n, t in found[:200]: print(f"  {'ATTACK' if l == ATTACK else 'LOOK  '}  {show(n)}\n          {show(t, 200)}")
        if len(found) > 200: print(f"  ... and {len(found) - 200:,} more: --json shows all")
        if not found: print("NOTHING FOUND." + ("" if old else " This is no proof: a good thief uses new words. Save the files now (--save), and compare them every day (--compare)."))
        if a.save: print(f"Saved: {show(a.save)}. Keep it on another computer: whoever changes your shop can change this file too." + (" There are signs above. Look at them first: this file calls them known from now on." if found else ""))
        for b in bad[:10]: print("  NOT READ:", b)
    return 2 if any(f[0] == ATTACK for f in found) else 4 if bad else 1 if found else 0
if __name__ == "__main__":
    try: sys.exit(main())
    except KeyboardInterrupt: sys.exit(5)
    except Exception as e:  # never end in silence: an attacker could stop the check with one strange file
        if "--syslog" in sys.argv: syslog([], [f"the check stopped: {e}"])
        print(f"The check stopped: {show(e, 300)}. Nothing is proven.", file=sys.stderr); sys.exit(5)
