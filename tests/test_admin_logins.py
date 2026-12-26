#!/usr/bin/env python3
"""The nginx example of docs/close-admin-access.md, step 4: "nginx -t" with the text of the page itself, then real requests from an inside and an outside address.
Needs docker and the image nginx:alpine. The container has no network and is removed at the end."""
import os; H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import re, subprocess, sys, tempfile
page = open(H + "/docs/close-admin-access.md").read(); blocks = re.findall(r"```nginx\n(.*?)```", page, re.S); assert len(blocks) == 2, "the page must have two nginx blocks"
LINE, MAPS = blocks; assert "if ($admin_path)" in LINE and "geo $from_admins" in MAPS
CONF = "events {}\nhttp {\naccess_log off;\n" + MAPS + "server { listen 8081; location / { return 200 ok; } location ~ \\.php$ { return 200 php; }\n" + LINE + "}\n}\n"
IN, OUT = "127.0.0.1", "127.0.0.2"  # 127.0.0.1 is in the example's list of inside addresses, 127.0.0.2 is not
CASES = [(IN, "/admin/", 200), (IN, "/wp-login.php", 200), (OUT, "/", 200), (OUT, "/news/administration-reform", 200), (OUT, "/administrators-guide.html", 200), (OUT, "/wp-admin/admin-ajax.php", 200), (OUT, "/blog/", 200), (OUT, "/blog/wp-admin/admin-ajax.php", 200), (OUT, "/user/login", 200), (OUT, "/console-games", 200),
         (IN, "/api/Users", 200), (IN, "/rest/user/authentication-details", 200), (OUT, "POST /api/Users", 200), (OUT, "/api/users-guide", 200),  # a new customer registers
         *[(OUT, p, 403) for p in ("/wp-admin/users.php/wp-admin/admin-ajax.php", "/wp-admin/admin-ajax.php/x", "/api/Users", "/api/users/", "//api/Users/7", "DELETE /api/Users/7", "/rest/user/authentication-details", "/admin", "/admin/", "/admin/users?id=1", "/ADMIN/", "//admin/", "/%61dmin/", "/x/../admin/", "/console", "/manager/html", "/wp-admin/", "/blog/wp-admin/users.php", "/wp-login.php", "/blog/wp-login.php")]]
SH = "nginx -t -c /t/nginx.conf || exit 9\nnginx -c /t/nginx.conf\nsleep 1\n" + "".join(f"curl -s -o /dev/null -w '%{{http_code}}\\n' --path-as-is --interface {ip} -X {p.split()[0] if ' ' in p else 'GET'} 'http://127.0.0.1:8081{p.split()[-1]}'\n" for ip, p, _ in CASES)
D = tempfile.mkdtemp(prefix="aisoc-admin-", dir=os.environ.get("AISOC_TMP")); os.chmod(D, 0o755); open(D + "/nginx.conf", "w").write(CONF); open(D + "/check.sh", "w").write(SH)
RUN = ["docker", "run", "--rm", "--name", "aisoc-admin-logins", "--network", "none", "--memory", "128m", "-v", D + ":/t:ro", "nginx:alpine"]
r = subprocess.run(RUN + ["sh", "/t/check.sh"], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL); print(r.stderr.strip()[-300:])
got = [int(x) for x in r.stdout.split()]
if r.returncode == 9 or len(got) != len(CASES): sys.exit("FAILED: nginx refused the example, or it did not start")
bad = 0
for (ip, p, want), g in zip(CASES, got): bad += g != want; print("ok  " if g == want else "FAIL", "inside " if ip == IN else "outside", p, g)
print(f"{len(CASES) - bad}/{len(CASES)} requests answered as expected"); sys.exit(bad > 0)
