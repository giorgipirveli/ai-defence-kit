#!/usr/bin/env python3
"""tools/make_release.py must build a clean package, and must stop at everything that may not get out. Each stop is proved with a planted example.
Works in a temporary copy of the kit, with an invented lab. No server, no container. About a minute (needs PyYAML)."""
import gzip, hashlib, importlib.util, io, os, re, shutil, subprocess, sys, tarfile, tempfile, contextlib
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = tempfile.mkdtemp(prefix="aisoc-release-", dir=os.environ.get("AISOC_TMP")); K = T + "/kit"; bad = 0; sys.dont_write_bytecode = True
HOST, NET, WHEN = "blue-" + "heron", "10.99." + "88", "03:" + "14 in the night"  # an invented lab. In pieces, because this file goes into the package too, and the builder must not find them here
def check(ok, text, more=""): global bad; bad += not ok; print("ok  " if ok else "FAIL", text, "" if ok else f"| {str(more)[-700:]}")
def put(name, text, mode="w"): os.makedirs(os.path.dirname(f"{K}/{name}"), exist_ok=True); open(f"{K}/{name}", mode, encoding=None if "b" in mode else "utf-8").write(text)
def get(name): return open(f"{K}/{name}", encoding="utf-8").read()
# ---------- a clean copy. What only the publisher can decide is filled with examples, so this test also runs before that
skip = shutil.ignore_patterns("__pycache__", "live-test-*", "decoy-names.txt"); os.mkdir(K)
for d in ("docs", "protect", "rules", "tools", "tests", "lab/pipeline"): shutil.copytree(f"{H}/{d}", f"{K}/{d}", ignore=skip)
for f in ("README.md", "CHANGES.md", "SECURITY.md", "LICENSE", "NOTICE", ".gitignore", "lab/splunk_real_logs.py"): shutil.copy(f"{H}/{f}", f"{K}/{f}")
for f in ("README.md", "SECURITY.md"): put(f, re.sub(r"<<[A-Z ]+>>", "filled in", get(f)))
LAB = "lab/oldlab/start.sh"; LIST = "lab/private-words.txt"; put(LAB, "echo our lab\n"); put(LIST, "# invented lab\n\\b" + re.escape(NET) + "\\.\n" + HOST + "\n0[0-9]:[0-5]\\d in the night\n")
put("docs/live-test-2026-02-03.md", f"Diary of the lab, computer {HOST}, {NET}.7\n")
spec = importlib.util.spec_from_file_location("release_copy", K + "/tools/make_release.py"); R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
def ask(internal=False):
    out = io.StringIO()
    with contextlib.redirect_stdout(out): f, stop, soft = R.problems(internal)
    return f, stop, soft, out.getvalue()
def run(*a): r = subprocess.run([sys.executable, "-B", K + "/tools/make_release.py", *a], capture_output=True, text=True); return r.returncode, r.stdout + r.stderr
def planted(what, name, text, word, internal=False, add=True, mode="w"):
    """Plants one example, asks, and takes it away again."""
    old = open(f"{K}/{name}", "rb").read() if os.path.exists(f"{K}/{name}") else None
    if mode == "wb": put(name, text, mode)
    else: put(name, (get(name) if add and old is not None else "") + text)
    stop = ask(internal)[1]; os.remove(f"{K}/{name}") if old is None else put(name, old, "wb"); check(len(stop) == 1 and word in stop[0], f"stops: {what}", stop)
def without(what, name, word):
    os.rename(f"{K}/{name}", T + "/away"); stop = ask()[1]; os.rename(T + "/away", f"{K}/{name}"); check(any(word in s for s in stop), f"stops: {what}", stop)
try:
    # ---------- the clean package
    code, out = run(); P = K + "/dist/ai-defence-kit.tar.gz"; check(code == 0 and os.path.exists(P), "the clean copy is built", out)
    if not code:
        z = tarfile.open(P); n = [x.removeprefix("ai-defence-kit/") for x in z.getnames()]; m = z.getmembers(); raw = open(P, "rb").read(); s = hashlib.sha256(raw).hexdigest()
        check(not [x for x in n if x.startswith("docs/live-test") or x.startswith("lab/") and x not in ("lab/splunk_real_logs.py",) and not x.startswith("lab/pipeline/")], "the diary, the lab and the list of private words are not in it", n)
        check({"LICENSE", "NOTICE", "SECURITY.md", "README.md", ".gitignore", "protect/waf/logrotate-ai-waf", "protect/ssh-ai-agents/aisoc-session-guard.service"} <= set(n), "files that the guides need are in it, also those without a usual ending", n)
        check(not [x for x in n if HOST.encode() in z.extractfile("ai-defence-kit/" + x).read()], "no word of the lab in any file")
        check({(x.uname, x.uid, x.mtime) for x in m} == {("root", 0, R.STAMP)}, "no account name and no real time of the lab in the package"); check(open(P + ".sha256").read() == f"{s}  ai-defence-kit.tar.gz\n" and subprocess.run(["sha256sum", "-c", "--quiet", "ai-defence-kit.tar.gz.sha256"], cwd=K + "/dist").returncode == 0, "the checksum file fits, and sha256sum reads it")
        os.utime(K + "/README.md", (1, 1)); code, out = run(); check(code == 0 and open(P, "rb").read() == raw, "built again: the same package, byte by byte", out)
    check(ask()[1] == [], "no problem in the clean copy", ask()[1])
    # ---------- traces of the lab and of the person who builds
    planted("a private address of the lab, in a document", "docs/decoys.md", f"\nSeen on {NET}.7 yesterday.\n", NET)
    planted("a computer name of the lab, in capital letters, in a test", "tests/test_visitor.py", "\n# as on " + HOST.upper() + "\n", "private-words.txt")
    planted("an exact time of the lab, in a rule", "rules/suricata/ai-agents.rules", "\n# seen at " + WHEN + "\n", "03:14")
    planted("a word of the lab in the package builder itself", "tools/make_release.py", "\n# " + HOST + "\n", "tools/make_release.py")
    planted("a home folder", "docs/decoys.md", "\ncd /ho" + "me/somebody/kit\n", "private text"); planted("a private mail address", "protect/playbook.md", "\nWrite to somebody@gm" + "ail.com\n", "private text")
    planted("a private key", "protect/no-shell/node-service.conf", "\n# -----BEGIN OPENSSH PRIV" + "ATE KEY-----\n", "private text"); planted("a filled-in password", "docs/install-wazuh5.md", "\nWAZUH_PASS" + "WORD=Wq7rT2pLm9xZ\n", "password or key")
    planted("a filled-in password, also in an internal package", "docs/install-wazuh5.md", "\nWAZUH_PASS" + "WORD=Wq7rT2pLm9xZ\n", "password or key", internal=True)
    user, R.getpass.getuser = R.getpass.getuser, lambda: "quen" + "tin"; planted("the account name of the person who builds", "CHANGES.md", "\nBuilt by Quen" + "tin.\n", "your own name"); R.getpass.getuser = user
    without("a lab without its list of private words", LIST, "private-words.txt is missing"); planted("an empty list of private words", LIST, "# nothing yet\n", "missing or empty", add=False); planted("a wrong pattern in the list", LIST, "\n(\n", "no valid pattern")
    # ---------- links
    planted("a link to the diary", "README.md", "\nAll rounds: `docs/live-test-2026-02-03.md`.\n", "docs/live-test-2026-02-03.md, which is not in the package")
    planted("a link to a file of the lab", "docs/results.md", "\nSee `lab/oldlab/start.sh`.\n", "lab/oldlab/start.sh, which"); planted("a link to a document that does not exist, without its folder", "docs/results.md", "\nRead [this](no-such-page.md).\n", "no-such-page.md, which")
    planted("a wrong folder", "README.md", "\nLook into `protect/no-such-folder/`.\n", "protect/no-such-folder, which"); planted("a program that names a missing document", "tools/visitor.py", "\n# see docs/no-such-page.md\n", "docs/no-such-page.md, which")
    put("docs/decoys.md", (old := get("docs/decoys.md")) + "\nFine: `defence-plan.md`, `tools/artex.md`, `rules/yara/*.yar`, `protect/waf/`, `rules/decoy-names.txt`, https://example.org/docs/other.md, `tools/other.py:12`, `/srv/docs/x.md`\n"); check(ask()[1] == [], "good links, web addresses and places in the source code of others do not stop it", ask()[1]); put("docs/decoys.md", old)
    # ---------- files and open texts
    planted("a file of an unknown type", "docs/recording.pcap", b"\xd4\xc3\xb2\xa1", "unknown file type", mode="wb"); planted("a program in the wrong clothes", "docs/x.conf", b"\x7fELF\xff\xfe", "no text file", mode="wb")
    planted("marks of an unfinished merge", "docs/decoys.md", "\n" + "<" * 7 + " mine\n", "unfinished merge"); planted("an open place in capital letters", "docs/decoys.md", "\nResult: [CAMP" + "AIGN]\n", "text not filled in")
    planted("an open text", "SECURITY.md", "\n<<SECURITY " + "CONTACT>>\n", "text not filled in"); without("no licence", "LICENSE", "LICENSE is missing"); without("no page for reports", "SECURITY.md", "SECURITY.md is missing")
    os.symlink("/etc/hostname", K + "/docs/x.md"); stop = ask()[1]; os.remove(K + "/docs/x.md"); check(len(stop) == 1 and "a link, not a file" in stop[0], "stops: a symbolic link", stop)
    # ---------- your own names, and the end of a failed run
    put("rules/decoy-names.txt", "folder=own-name-1\n"); check(any("YOUR decoy names" in s for s in ask()[1]), "stops: your own decoy names in a public package"); f, stop, soft, _ = ask(True); check(not stop and "rules/decoy-names.txt" in f, "--internal takes them, with the list of the names", stop); os.remove(K + "/rules/decoy-names.txt")
    os.rename(K + "/LICENSE", T + "/away"); f, stop, soft, _ = ask(True); check(not stop and soft == ["LICENSE is missing"], "--internal only names a missing licence", (stop, soft)); os.rename(T + "/away", K + "/LICENSE")
    put("README.md", get("README.md") + f"\n{HOST}\n"); code, out = run(); check(code == 1 and "NOT BUILT" in out and not os.path.exists(P) and not os.path.exists(P + ".sha256"), "a stop leaves no package in dist/, also not the older one", out)
    shutil.rmtree(K + "/lab/oldlab"); os.remove(f"{K}/{LIST}"); _, stop, _, text = ask(); check(not stop and "only general patterns" in text.lower(), "a copy without a lab, as you have it from the package: it builds, and says that no list was used", (stop, text))
finally: shutil.rmtree(T, ignore_errors=True)
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
