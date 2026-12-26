#!/usr/bin/env python3
"""Is a value lost from the long lists of the rules, or written wrong? The names of programs, domains and paths stand a second time in tests/known-values.txt.
  python3 tests/test_lists.py             compares. A value that is missing in the rules is a fault, a new one is only named
  python3 tests/test_lists.py --accept    after your own change of a list: writes the file again"""
import glob, os, sys, yaml
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); FILE = H + "/tests/known-values.txt"; sys.path.insert(0, H + "/tools"); sys.dont_write_bytecode = True; import set_decoys as sd
def values(x):
    if isinstance(x, dict): return [v for k, y in x.items() for v in values(y)]
    return [v for y in x for v in values(y)] if isinstance(x, list) else [str(x)]
def rules():
    out = set()
    for p in sorted(glob.glob(H + "/rules/sigma/*/*.yml")):
        d = yaml.safe_load(open(p, encoding="utf-8"))["detection"]; name = os.path.relpath(p, H + "/rules/sigma")[:-4]
        for v in values({k: x for k, x in d.items() if k != "condition"}):
            for k, own in sd.now.items(): v = v.replace(own, f"<your {k}>")  # everybody chooses other decoy names
            out.add(name + "\t" + v.replace("\\", "\\\\").replace("\n", "\\n"))
    return out
have = rules()
if "--accept" in sys.argv: open(FILE, "w", encoding="utf-8").write("\n".join(sorted(have)) + "\n"); sys.exit(print(f"{len(have)} values written to tests/known-values.txt"))
known = set(open(FILE, encoding="utf-8").read().splitlines()); lost, new = sorted(known - have), sorted(have - known)
for x in new[:20]: print("new value: ", x.replace("\t", ": "))
for x in lost[:20]: print("FAIL lost: ", x.replace("\t", ": "))
if lost: print("Did you take it out yourself? Then: python3 tests/test_lists.py --accept")
print("RESULT", "FAIL" if lost else "PASS", f"{len(known) - len(lost)} of {len(known)} values" + (f", {len(new)} new ones" if new else "")); sys.exit(bool(lost))
