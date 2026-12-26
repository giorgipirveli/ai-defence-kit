#!/usr/bin/env python3
"""Tests protect/nginx-write-list.conf and tools/suggest_write_list.py.   python3 tests/test_write_list.py [--nginx]
Without --nginx: the suggestions, with a log that we write here. With --nginx: the real file in a real nginx, in a container without a network (image nginx:alpine)."""
import json, pathlib, re, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parent.parent
bad = []; done = 0


def check(name, ok, more=""):
    global done; done += 1
    if not ok: bad.append(name); print("FAIL", name, str(more)[:300])


def line(method, uri, status=200, ip="198.51.100.1", browser=True, **more):
    return json.dumps({"method": method, "uri": uri, "status": status, "src_ip": ip, "sec_fetch_mode": "cors" if browser else "", **more})


def suggest(lines, *extra):
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "log"; f.write_text("\n".join(lines) + "\n")
        r = subprocess.run([sys.executable, "-B", ROOT / "tools/suggest_write_list.py", f, *extra], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


people = [f"198.51.100.{i}" for i in range(1, 6)]
out = suggest([line("DELETE", f"/api/BasketItems/{n}", ip=ip) for n, ip in enumerate(people, 7)] + [line("POST", "/rest/user/login", ip=ip) for ip in people]
              + [line("GET", "/a", ip=ip) for ip in people] + [line("POST", "/wrong", 401, ip) for ip in people] + [line("POST", "/moved", 301, ip) for ip in people])
check("numbers become one line", '\n  "~*^DELETE /api/BasketItems/[0-9]+/*$"  customer;' in out and out.count("BasketItems") == 2, out)
check("login is suggested", '\n  "~*^POST /rest/user/login/*$"  customer;' in out, out)
check("reading, refused and moved requests are not in the list", not re.search(r"GET|wrong|moved", out), out)
check("the owner question names the line with a number", "#   DELETE /api/BasketItems/[0-9]+" in out and "#   POST /rest" not in out, out)
out = suggest([line("DELETE", "/api/Feedbacks/2", ip=people[0], browser=False)] + [line("POST", "/api/v1.2/x", ip=ip, browser=False) for ip in people])
check("one address and a program: only with #", re.search(r'\n  # "~\*\^DELETE /api/Feedbacks/\[0-9\]\+/\*\$".*LOOK FIRST: only 1 address and no browser', out), out)
check("only programs: only with #", re.search(r'\n  # "~\*\^POST /api/v1\\\.2/x', out), out)
evil = ['/x"  customer; } } include /etc/passwd; #', "/x$request_body", "/x;y", "/x\ny", "/x{1}", "/a/../b", "/%22", "/x y", "/(a|b)", "/é", "/" + "a" * 80]
out = suggest([line("POST", u, ip=ip) for u in evil for ip in people] + ["not json", "[]", "{}"])
check("text of strangers never gets into a line", "customer;" not in out and f"# {len(evil) * 5} successful" in out, out)
check("broken lines are counted", "# 3 lines are not from" in out, out)
out = suggest([line("PUT", f"/coupon/CODE{chr(65 + n)}X", ip=people[n % 5]) for n in range(25)])
check("many names at one place become one line", '"~*^PUT /coupon/[^/]+/*$"' in out and "CODE" not in out, out)
check("an empty log is said clearly", "nothing found" in suggest([line("GET", "/")]))

text = (ROOT / "protect/nginx-write-list.conf").read_text()
check("starts in watch mode", re.search(r"map \$server_name \$ai_write_on \{\n  default 0;\n  # ", text))

if "--nginx" in sys.argv:
    LIST = ['"~*^POST /login/*$"  customer;', '"~*^(?:PUT|DELETE) /api/basket/[0-9]+/*$"  customer;']
    conf = text.replace("  # CHANGE-ME: these four are examples\n", "".join(f"  {x}\n" for x in LIST)).replace("  # www.example.org  1;", "  on.lab  1;\n  friend.lab  1;")
    server = """  server {{ listen 127.0.0.1:{port}; server_name {name}; access_log /tmp/w.log ai_write if=$ai_write_log; {extra}
    if ($ai_write_block) {{ return 403; }}  location / {{ proxy_pass http://127.0.0.1:9000; }} }}\n"""
    main = ("events { }\nhttp {\n  include /w/list.conf; access_log off;\n" + server.format(port=9001, name="on.lab", extra="") + server.format(port=9002, name="watch.lab", extra="")
            + "  server { listen 127.0.0.1:9000; location / { return 200 ok; } location /no { return 404; } }\n}\n")
    #        port, method, path, header, answer
    ASK = [(9001, "GET", "/api/Feedbacks/2", "", 200), (9001, "HEAD", "/", "", 200), (9001, "OPTIONS", "/x", "", 200), (9001, "POST", "/login", "", 200), (9001, "POST", "/LOGIN/", "", 200),
           (9001, "POST", "/login?next=/x", "", 200), (9001, "DELETE", "/api/basket/7", "", 200), (9001, "PUT", "/api/basket/7/", "", 200),
           (9001, "DELETE", "/api/Feedbacks/2", "", 403), (9001, "POST", "/api/Feedbacks", "", 403), (9001, "PATCH", "/api/basket/7", "", 403), (9001, "PROPFIND", "/", "", 403),
           (9001, "DELETE", "/api/basket/7/../../Feedbacks/2", "", 403), (9001, "DELETE", "/api/basket/7%2f..%2f..%2fFeedbacks/2", "", 403), (9001, "DELETE", "/api/basket/x", "", 403),
           (9001, "DELETE", "/api/Feedbacks/2?/api/basket/7", "", 403), (9001, "DELETE", "//api//Feedbacks/2", "", 403), (9001, "POST", "/login/x", "", 403), (9001, "POST", "/x/login", "", 403),
           (9001, "POST", "/login", "X-HTTP-Method-Override: DELETE", 403), (9001, "GET", "/", "X-Method-Override: PUT", 403), (9001, "GET", "/", "X-HTTP-Method: PUT", 403),
           (9002, "DELETE", "/api/Feedbacks/2", "", 200), (9002, "DELETE", "/no", "", 404), (9002, "POST", "/login", "", 200)]
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d); d.chmod(0o755); (d / "list.conf").write_text(conf); (d / "nginx.conf").write_text(main)
        run = "nginx -c /w/nginx.conf -g 'error_log stderr;' || exit 9; sleep 1\n" + "".join(
            f"curl -s -o /dev/null -m 5 --path-as-is {'-I' if m == 'HEAD' else '-X ' + m} {'-H ' + chr(39) + h + chr(39) if h else ''} -w '%{{http_code}}\\n' 'http://127.0.0.1:{p}{u}'\n" for p, m, u, h, _ in ASK) + "echo LOG; cat /tmp/w.log\n"
        (d / "run.sh").write_text(run)
        for f in d.iterdir(): f.chmod(0o644)
        r = subprocess.run(["docker", "run", "--rm", "--name", "aixtest-write-list", "--network", "none", "--memory", "200m", "-v", f"{d}:/w:ro", "--entrypoint", "sh", "nginx:alpine", "/w/run.sh"],
                           capture_output=True, text=True, timeout=120)
    answers, _, log = r.stdout.partition("LOG\n"); answers = answers.split(); log = [json.loads(x) for x in log.splitlines()]
    check("nginx takes the file", r.returncode == 0 and len(answers) == len(ASK), r.stderr[-300:])
    for (p, m, u, h, want), got in zip(ASK, answers): check(f"{p} {m} {u} {h} must be {want}", str(want) == got, got)
    check("every refusal is in the log", sum(x["refused"] for x in log) == sum(w == 403 for *_, w in ASK), log)
    watch = [x for x in log if not x["refused"]]
    check("watch mode writes only what succeeded", [(x["site"], x["method"], x["uri"], x["group"]) for x in watch] == [("watch.lab", "DELETE", "/api/Feedbacks/2", "not-listed")], watch)
    check("the reason is in the log", {x["group"] for x in log} == {"not-listed", "method-override"}, log)
print(f"RESULT {'FAIL' if bad else 'PASS'} {done - len(bad)} of {done}" + ("" if "--nginx" in sys.argv else ". The real nginx did NOT run (--nginx)")); sys.exit(bool(bad))
