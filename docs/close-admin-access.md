# Administrator access only from the administrators' network

An administrator password that is stolen or left at its default looks exactly like the real administrator, so no filter can tell the two apart. The same is true for a stolen administrator key.

**The repair is not a cleverer filter. It is a place:** administrator pages, administrator logins and administrator keys work only from the network of your administrators. Then a stolen password or key is worth nothing on the internet.

Do these first, they matter more than this page: no default passwords, and a second factor for every administrator.

## What we did, and what is only an example

Three layers on our test server, a public training shop (OWASP Juice Shop):

| Layer | Refuses | Works for other applications? |
|---|---|---|
| 1. nginx map | Reading, changing and deleting users | The method: yes. **The addresses are those of the shop** |
| 2. ModSecurity rule 10001 | Every request with an administrator key | Only if your application uses readable JWT keys that contain the role. **The three text pieces belong to `"role":"admin"`** |
| 3. ModSecurity rule 10002 | Logins of the administrator account | The method: yes. **The names of the accounts and of the field belong to the shop** |

**In the lab these layers refuse everybody**, because the target has no administrators' network. The exceptions for your network are in step 4.

Better than all three, if your application can do it: an own name or port for the administrator pages that is only reachable by VPN.

## Step 1: find your administrator functions

You need three lists. Ask the maker of the application, and look yourself:

- **Addresses:** everything that administrators open. Log in as administrator, click through all pages, and read the addresses in the nginx log. Typical: `/admin`, `/wp-admin`, `/manager`, and API addresses that list users.
- **Accounts** with administrator rights, also old ones and those of the supplier.
- **Who uses them, and from where?** Also other programs: backup, monitoring, interfaces to partners.

Look also for addresses that both sides use. In the shop, new customers register with `POST /api/Users`, but `GET /api/Users` shows all users. Only the second one may be closed. The start page of the shop also reads `/rest/admin/application-configuration`, so this address had to stay open.

## Step 2: close the addresses (nginx)

In the `http` part. This is the tested version of the shop:

```
map "$request_method $uri" $admin_path {
  default 0;
  "~*^(GET|HEAD|PUT|PATCH|DELETE) /api/users(/|$)" 1;
  "~*^[A-Z]+ /rest/user/authentication-details(/|$)" 1;
}
```

In the `server` part, before the `location` blocks:

```nginx
if ($admin_path) { return 403; }
```

`~*` ignores capital letters, and `$uri` is already cleaned by nginx. So `/api/users/` and `//api/Users` are refused too.

## Step 3: refuse the key and the login (ModSecurity)

After the lines that load the OWASP rules. Tested with ModSecurity 3 and nginx, with the administrator accounts of the shop in place of the three examples:

```
SecRule REQUEST_HEADERS:Authorization|REQUEST_COOKIES:token "@rx (?#admin-key)(?:InJvbGUiOiJhZG1pbi|Jyb2xlIjoiYWRtaW4i|icm9sZSI6ImFkbWluI)" "id:10001,phase:1,t:none,log,deny,status:403,msg:'Administrator key used from outside'"
SecRule ARGS:/^(?:json\.)?email/ "@rx (?#admin-login)(?i)^\s*(?:(?:admin|support|second-admin)@example\.org)" "id:10002,phase:2,t:none,log,deny,status:403,msg:'Administrator login from outside'"
```

**Change for your application:**

- **Do not change the marks** `(?#admin-key)` and `(?#admin-login)`. They must stand directly after `@rx `. For the firewall they are only a comment. The alert "Administrator key or administrator login used from outside" looks for them, and for nothing else.
- **The numbers.** 10000 to 10002 are only examples. Use free numbers below 100000: the range 900000 to 999999 belongs to the OWASP rules.
- **The cookie** `token` and the login field `email`. The second rule needs `SecRequestBodyAccess On` and a rule that switches on the JSON reader (`ctl:requestBodyProcessor=JSON`).
- **The account.** Write all administrator accounts, separated by `|`. **Take the list from the user table, not from memory.** An account missing from this list is not refused at login. The rule for administrator keys still keeps any such login out of everything else.
- **The three text pieces.** A JWT key is base64, and the same words look different at three positions. This makes the pieces for your own text:

```
python3 - '"role":"admin"' <<'EOF'
import base64, sys
t = sys.argv[1].encode()
for off in range(3):
    b = base64.urlsafe_b64encode(b"\0" * off + t + b"\0" * (-(off + len(t)) % 3)).decode()
    print(b[-(-off * 8 // 6):(off + len(t)) * 8 // 6])
EOF
```

  Look into a real key of your application first: the words, quotes and spaces must be exactly the same. We tested the output for `"role":"admin"` and `"roles":["admin"]` with 30 made-up keys each: all administrator keys were found, no customer key.

### With the bundled WAF

Put these optional rules in the site's mounted `exclusions-before.conf`, after its administrator-network exception from step 4. Use `status:418` in both deny actions. This status is reserved for administrator-policy refusals generated at the WAF. A backend response with the same status is not classified as an administrator refusal. The JSON access log includes the request ID and `waf=blocked-admin`. The dedicated detection reads this field without the ModSecurity error log or its matched credential text. The refusal log omits the path, arguments, referer, user name and user agent for that event. The response is HTTP 418 in blocking mode. In watch mode there is no refusal event. Keep the existing status 403 when using the standalone nginx error-log method.

## Step 4: let your administrators in

`10.20.30.0/24` is an example. Both parts are tested in a container: nginx with `tests/test_admin_logins.py`, ModSecurity with `tests/test_admin_alert.py`.

**nginx.** Use this in place of the `map` of step 2. The line in the `server` part stays the same. The first character of the text now says whether the visitor comes from your network. The first line that fits counts:

```nginx
# CHANGE-ME: only the network of your administrators or your VPN. Not every private address
geo $from_admins {
  default        0;
  10.20.30.0/24  1;
  127.0.0.1      1;
}
# CHANGE-ME: your administrator pages
map "$from_admins $request_method $uri" $admin_path {
  default 0;
  "~*^0 [A-Z]+ (?:/[^/.]+)*/wp-admin/admin-ajax\.php$"                                0;  # WordPress: visitors need this one
  "~*^0 [A-Z]+ /(?:admin|administrator|administration|manager|console)(?:[/;]|$)"     1;
  "~*^0 [A-Z]+ .*/(?:wp-admin|wp-login\.php)(?:[/;]|$)"                               1;
  "~*^0 (?:GET|HEAD|PUT|PATCH|DELETE) /api/users(?:/|$)"                              1;
  "~*^0 [A-Z]+ /rest/user/authentication-details(?:/|$)"                              1;
}
```

- **Administrator pages below another folder, such as `/shop/admin/`, need their own line.** `/phpmyadmin/` too.
- `protect/nginx-closed-paths.conf` has the group `staff` for the same purpose. Use one of the two.

**ModSecurity.** This line must stand **before** the two rules:

```
SecRule REMOTE_ADDR "@ipMatch 10.20.30.0/24" "id:10000,phase:1,t:none,pass,nolog,ctl:ruleRemoveById=10001,ctl:ruleRemoveById=10002"
```

If you gave the two rules other numbers, change them here too.

**Behind a proxy or load balancer** nginx sees only the address of the proxy. Then set up `real_ip` first. Trust only your own proxy there, because every visitor can write an `X-Forwarded-For` header.

## Step 5: test

Load the new settings only if `nginx -t` reports no error. Then check from the internet side, not from your office:

| Test | Must be |
|---|---|
| Start page, search, a customer login, an order | As before |
| A new customer registers | As before |
| User list, also with small letters, a slash at the end and two slashes | 403 |
| Administrator login, as JSON and as a form | 403 |
| Your own administrator key on an ordinary page | 403 |
| With your own nginx: `grep -cF -e '(?#admin-key)' -e '(?#admin-login)' /var/log/nginx/error.log` | Higher than before the last two tests. 0 means: the marks are missing, and the alert stays silent |
| The same from the administrators' network | Works |

Never leave out the last line, and keep a console open.

## What we measured

- **14 of 14 checks** on the target: 5 ordinary requests were not refused, 9 administrator requests were. The keys in these checks were made up, with the right structure.
- **A request that reuses an administrator key from outside:** 9 of 9 requests refused, 3 by nginx and 6 by the first ModSecurity rule. After that fail2ban blocked the address.
- These checks do not hold the registration of a customer and an order: do both in step 5.
- The likely false alarm is a forgotten interface that uses an administrator account. Watch the 403 answers for the first days.

## What it does not do

- A key that is encrypted, or only a random number, does not show the role. Then only the addresses and the application itself can refuse it.
- Other roles with many rights, such as accounting: the login is closed in the example, but the rule for keys knows only the role `admin`.
- **It protects only this way in.** Close the port of the application behind nginx too (`install-waf.md`), otherwise a request can go around it. Someone who is already in the administrators' network is not stopped.
- A stolen key stays valid. After an incident: change the signing key of the application, end all sessions, change the passwords.
- **Alerts:** a request that the ModSecurity rules of this page refuse raises the high alert "Administrator key or administrator login used from outside". The alert looks for the marks at the beginning of the two patterns, not for the numbers. There only the program writes. A visitor can write a rule number, a message or a whole false log line into his request, but not in front of the pattern. So he cannot raise this alert with a false log line, and he cannot hide it. **But he can invent a key:** the firewall reads the role in the key and does not check the signature. The alert says "somebody tried", not "the key is real". With the bundled WAF the high alert uses the structured event described in step 3. A standalone nginx installation can use the existing error-log markers.
- What nginx refuses (step 2) gives no alert of its own. If a list of users is answered all the same, the alert "Program read a list of users" comes, for programs only.
