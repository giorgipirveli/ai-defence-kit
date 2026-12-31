#!/usr/bin/env python3
"""Build the package dist/ai-defence-kit.tar.gz and its checksum. Builds all rules again first (needs PyYAML).

  python3 tools/make_release.py              the PUBLIC package. Everybody can read it, attackers too
  python3 tools/make_release.py --internal   only for your own organisation: it holds your own decoy names. A missing licence and open texts are only named

It takes only the folders and file types that stand below. Notes from a lab (docs/live-test-*.md) and the lab itself stay out.
It stops, and leaves no package in dist/, if it finds
  - a private address, path, name, password or key, or a word of YOUR list lab/private-words.txt: one search pattern (Python) in each line, # for a remark.
    The list says what must never get out: addresses, computer names and passwords of your lab, names of customers. It never goes into the package itself
  - a document that points to a file which is not in the package
  - a file of an unknown type, a missing LICENSE, NOTICE or SECURITY.md, an open text such as <<NAME>>, or your own decoy names (public package)
Give out ONLY the package. Never the project folder and never its git history: they hold the lab.
The same files give the same package, byte by byte, with the same version of Python. So somebody else can build it again and compare."""
import fnmatch, getpass, glob, gzip, hashlib, os, pwd, re, socket, subprocess, sys, tarfile
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); OUT = H + "/dist/ai-defence-kit.tar.gz"; NAMES = "rules/decoy-names.txt"; WORDS = "lab/private-words.txt"
TOP = ("README.md", "CHANGES.md", "SECURITY.md", "LICENSE", "NOTICE", ".gitignore", ".github/workflows/check.yml", ".github/workflows/sources.yml", "lab/splunk_real_logs.py"); FOLDERS = ("docs", "protect", "rules", "tools", "tests", "lab/pipeline")
KNOWN = (".md", ".py", ".yml", ".yaml", ".json", ".conf", ".cil", ".nft", ".rules", ".yar", ".sh", ".xml", ".ps1", ".service"); NO_ENDING = ("protect/waf/logrotate-ai-waf", "protect/watchdog/cron-ai-alive", "tests/known-values.txt", "rules/sources-seen.txt")
DIARY = "docs/live-test-*.md"; STAMP = 1767225600  # the time of every file in the package: January 1, 2026. So the same files always give the same package
# ---------- private text
ORDINARY = "root user admin administrator ubuntu debian fedora test tester build builder runner person people alice bob deploy web server node nginx worker visitor nobody service kali".split()  # as an account name on this computer they prove nothing
EXAMPLE_HOMES = "alice|b|bob|dave|deploy|erin|person|u"  # invented accounts in the tests
def patterns():
    u = getpass.getuser(); who = {u} | set(re.findall(r"[^\W\d_]{4,}", pwd.getpwuid(os.getuid()).pw_gecos)); who = sorted(x for x in who if len(x) > 2 and x.lower() not in ORDINARY); host = re.escape(socket.gethostname().split(".")[0])
    out = [("private text", re.compile(r"/(?:home|Users)/(?!(?:" + EXAMPLE_HOMES + r")\b)[a-z][\w.-]*(?=/[.\w])|/tmp/[\w-]+-\d{3,}/\S*|[\w.+-]+@(?:gmail|outlook|hotmail|yahoo|proton|protonmail|icloud)\.\w+|BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY", 0)),
           ("a filled-in password or key", re.compile(r"""^\s*(?:export\s+)?[A-Z_]*(?:PASSWORD|SECRET|TOKEN|API_KEY)\s*=\s*["']?(?!your|example|CHANGE-ME)[A-Za-z0-9+/_@#!%-]{8,}["']?\s*$""", re.M)),  # as in an .env file
           ("the name of this computer", re.compile(rf"@{host}\b(?![.-])|\b{host} (?:kernel|sshd|sudo|systemd)\b", re.I))]
    return out + ([("your own name", re.compile(r"(?<![^\W_])(?:" + "|".join(map(re.escape, who)) + r")(?![^\W_])", re.I))] if who else [])
def lab_words():
    """-> (patterns, problem). A folder with a lab needs the list: nobody else can know the names in it."""
    lab = [d for d in glob.glob(H + "/lab/*") if os.path.relpath(d, H) not in (*TOP, *FOLDERS, WORDS) and "__pycache__" not in d]; out = []
    if os.path.exists(f"{H}/{WORDS}"):
        for i, l in enumerate(open(f"{H}/{WORDS}", encoding="utf-8"), 1):
            if (l := l.strip()) and l[0] != "#":
                try: out.append((f"line {i} of {WORDS}", re.compile(l, re.I)))
                except re.error as e: return [], f"{WORDS}, line {i}: no valid pattern: {e}"
    if lab and not out: return [], f"{os.path.relpath(lab[0], H)} is a lab, but {WORDS} is missing or empty. Write the addresses, names and passwords of the lab into it"
    if not out: print(f"NOTE: there is no {WORDS}. Only general patterns are searched: private paths, your name, keys and passwords")
    return out, ""
# ---------- links
START = r"(?:docs|protect|rules|tools|tests|lab)"; TOKEN = re.compile(rf"(?<![\w./:@-]){START}/[\w.*/-]*[\w*/]|(?<![\w./:*%-])[\w-]+(?:/[\w-]+)*\.md\b"); URL = re.compile(r"\w+://[^\s)>\"'`]+")
ELSEWHERE = {NAMES, WORDS, "CLAUDE.md", "AGENTS.md", "GEMINI.md", "docs/ref/modules/ruleset-management/configuration.md", "docs/llm-providers/overview.mdx"}  # made by a tool, files that AI programs read, documents of Wazuh and of Strix
def links(name, text, have):
    """Tokens that look like a file of this kit, and are not in the package. have: the names in the package."""
    text = URL.sub(" ", text); folders = {os.path.dirname(x) for x in have}; folders |= {"/".join(x.split("/")[:i]) for x in folders for i in range(1, 9)}; out = []
    for m in TOKEN.finditer(text):
        t = m[0].rstrip("/"); line = text.count("\n", 0, m.start()) + 1
        if re.match(r":\d", text[m.end():]) or t in ELSEWHERE or os.path.basename(t) in ELSEWHERE: continue  # FILE:LINE is always a place in the source code of somebody else
        if not name.endswith(".md") and not re.match(r"docs/[\w*-]+\.md$", t): continue  # in programs and settings only the documents, because their other paths are often examples
        if not any(x in have or x in folders or "*" in x and any(fnmatch.fnmatch(y, x) for y in have) for x in (t, os.path.normpath(os.path.join(os.path.dirname(name), t)), "docs/" + t, "protect/" + t)): out.append(f"{name}, line {line}: points to {t}, which is not in the package")
    return out
# ---------- all together
def select():
    """-> (files for the package, files of an unknown type). Names below the folder of the kit."""
    found = [f for f in TOP if os.path.isfile(f"{H}/{f}")] + [os.path.relpath(f, H) for d in FOLDERS for f in sorted(glob.glob(f"{H}/{d}/**/*", recursive=True, include_hidden=True)) if os.path.isfile(f) and "/__pycache__/" not in f]
    found = [f for f in found if f != NAMES and not fnmatch.fnmatch(f, DIARY)]; good = [f for f in found if f in TOP or f in NO_ENDING or f.endswith(KNOWN)]
    return good, [f for f in found if f not in good]
def problems(internal=False):
    """-> (files, problems that stop the build, only to be named)."""
    files, unknown = select(); words, bad = lab_words(); stop = [bad] if bad else []; soft = []; look = patterns() + words
    for f in files:
        if os.path.islink(f"{H}/{f}"): stop.append(f"{f}: a link, not a file"); continue
        try: t = open(f"{H}/{f}", encoding="utf-8").read()
        except UnicodeDecodeError: stop.append(f"{f}: no text file"); continue
        for what, p in look: stop += [f"{f}, line {t.count(chr(10), 0, m.start()) + 1}: {what}: {m[0].strip()[:40]!r}" for m in p.finditer(t)][:5]
        if not os.path.basename(f).startswith("make_release") and not f.endswith("test_make_release.py"): stop += links(f, t, set(files))
        if m := re.search(r"^(?:<{7}|>{7}|[|]{7}) \S", t, re.M): stop.append(f"{f}, line {t.count(chr(10), 0, m.start()) + 1}: mark of an unfinished merge")
        if f.endswith(".md") or f in TOP[:5]: soft += [f"{f}: text not filled in: {m}" for m in re.findall(r"<<[A-Z ]+>>|(?<!`)\[[A-Z]{5,}\](?!\()", t)]
    soft += [f"{f} is missing" for f in TOP[:5] if f not in files] + [f"{f}: unknown file type. Take it away, or add its type to KNOWN in tools/make_release.py" for f in unknown]
    own = os.path.exists(f"{H}/{NAMES}")
    if own and internal: files.append(NAMES)
    if own and not internal: stop.append("This copy holds YOUR decoy names. Build the public package from a fresh copy, or use --internal for your own organisation")
    return files, stop + ([] if internal else soft), soft if internal else []
def pack(files):
    os.makedirs(H + "/dist", exist_ok=True)
    def plain(i): i.uname = i.gname = "root"; i.uid = i.gid = 0; i.mtime = STAMP; i.mode = 0o600 if i.name.endswith(NAMES) else 0o755 if i.mode & 0o100 else 0o644; return i
    with open(OUT, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=STAMP) as g, tarfile.open(fileobj=g, mode="w", format=tarfile.PAX_FORMAT) as z:
        for f in files: z.add(f"{H}/{f}", "ai-defence-kit/" + f, filter=plain)
    with tarfile.open(OUT) as z: assert sorted(z.getnames()) == sorted("ai-defence-kit/" + f for f in files)
    s = hashlib.sha256(open(OUT, "rb").read()).hexdigest(); open(OUT + ".sha256", "w").write(f"{s}  {os.path.basename(OUT)}\n"); return s
def main():
    if set(sys.argv[1:]) - {"--internal"}: sys.exit(__doc__)
    internal = "--internal" in sys.argv; [os.remove(f) for f in (OUT, OUT + ".sha256", OUT + ".sig") if os.path.exists(f)]  # an older package must not look like the result of this run
    for b in ("build_sigma.py", "build_splunk.py", "build_wazuh5.py", "build_wazuh4.py"): subprocess.run([sys.executable, f"{H}/tools/{b}"], check=True)  # so that no product is one build behind the Sigma rules
    files, stop, soft = problems(internal)
    if soft: print("TO DO:\n  " + "\n  ".join(soft))
    if stop: sys.exit(f"NOT BUILT. {len(stop)} problem(s):\n  " + "\n  ".join(stop[:40]) + (f"\n  and {len(stop) - 40} more" if len(stop) > 40 else ""))
    s = pack(files); print(len(files), "files,", os.path.getsize(OUT) // 1024, "KB:", OUT); print("SHA-256", s)
    if internal: print("INTERNAL package. Do not give it to others" + (": it holds YOUR decoy names" if os.path.exists(f"{H}/{NAMES}") else ""))
    else: print(f"Now sign it, and give out all three files (README.md, \"Is this package unchanged?\"):\n  ssh-keygen -Y sign -n file -f YOUR-SIGNING-KEY {OUT}")
if __name__ == "__main__": main()
