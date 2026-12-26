# Refuse records that belong to another customer

A customer logs in with a valid password and opens the own basket: `/rest/basket/6`. Then a program changes the number: `/rest/basket/1`. If the application does not ask "who owns this record?", it gives the basket of another customer away. The request looks normal, so no firewall and no block sees it. This fault has a name: IDOR, or broken object level authorization.

**The owner check closes this gap, without a change of the application.** Administrator logins, attack texts and record changes are refused by other parts of the kit; this check adds the layer for records that belong to one customer.

| Measured in our lab, two customers of a training shop (OWASP Juice Shop 19) | Without the check | With the check |
|---|---|---|
| Open the own basket | 200 | 200 |
| Open the basket of another customer | **200** | **403** |
| Change an entry in the basket of another customer | **200** | **403** |
| Delete this entry | **200** | **403** |
| Change and delete own entries, search, start page, login, new customer | works | works |

**The best repair is in the application itself.** It knows every record and every rule. Use this check until it is repaired, and keep it as a second wall.

## How it works

1. nginx gets a request for a path that you named, for example `GET /rest/basket/1`. It asks a small service on the same server first (`auth_request`).
2. The service asks **the application** for this record, with the login of the visitor. So the application itself checks the login. A false login fails there. Only the answer 200 counts.
3. The service reads the owner in the answer (`data.UserId`) and the account of the visitor (`data.id` in his token). Are they the same? Then nginx passes the request on. If not, the visitor gets 403.
4. `PUT`, `PATCH`, `DELETE` and `POST` go the same way: first the service reads the record, then it decides. The service itself sends only `GET`.

All other paths go on at once. nginx does not ask the service for them.

| File in `protect/owner-check/` | Goes to |
|---|---|
| `ai-owner-check.py` | `/usr/local/lib/ai-owner-check/` |
| `owner-check.conf`, your paths | `/etc/ai-owner-check/` |
| `ai-owner-check.service` | `/etc/systemd/system/` |
| `nginx-owner-check.conf`, the switch | `/etc/nginx/`, included in `http { }` |
| `nginx-owner-check-server.conf` | `/etc/nginx/`, included in every `server { }` of the website |

It needs Linux with systemd, Python 3.10 or newer, and nginx with the module `auth_request` (the packages of Debian and Ubuntu have it). The records must come as JSON.

## Step 1: find the paths

You need the addresses that hold a record number and that belong to **one** customer: baskets, orders, invoices, messages, profiles. After some days with the log of this kit, this command lists the addresses with numbers, the busiest first:

```
grep -oE '"uri":"[^"]*"' /var/log/nginx/ai.json.log | sed -E 's#/[0-9]+#/{id}#g' | grep '{id}' | sort | uniq -c | sort -rn | head -40
```

Numbers with letters (UUID) are not in this list. Ask the makers of the application for a full list too: attackers also try addresses that no page uses.

**Do not name** public things such as articles, and no addresses where everybody may read the records of others.

## Step 2: find the two fields

Log in with a test account. Open the developer tools of the browser (F12), "Network", and click on such a request.

- **The owner:** look into the answer. `{"data": {"id": 6, "UserId": 23}}` means `data.UserId`.
- **The account of the visitor:** where does your login stand?

| Your login | Write | Example |
|---|---|---|
| Header `Authorization: Bearer eyJ...` (a JWT) | `bearer:FIELD` | `bearer:data.id` |
| A JWT in a cookie | `cookie:NAME:FIELD` | `cookie:token:sub` |
| A session cookie without readable content | `ask:ADDRESS:FIELD`, an address of your application that says who is logged in | `ask:/api/me:user.id` |

The middle part of a JWT is readable text. Show it with `echo 'eyJ...' | cut -d. -f2 | tr '_-' '/+' | base64 -d`. A message "invalid input" at the end does not matter.

**Take a field that customers cannot change themselves,** so a number and not a name or an e-mail address. Both fields must hold the same kind of value. `5` and `"5"` count as the same.

## Step 3: write the lines

In `/etc/ai-owner-check/owner-check.conf`. `app` is the address in your `proxy_pass` line, so the application itself, not the website.

```
app      http://127.0.0.1:3000
path     /rest/basket/{id}        data.UserId                                  bearer:data.id
path     /api/BasketItems/{id}    data.BasketId>/rest/basket/{}>data.UserId    bearer:data.id
path     /api/orders              data[].customerId                            bearer:data.id
path     /api/teams/{id}          data.members[any].id                         bearer:data.id    staff=data.role:admin,support
open     /rest/basket/{id}/prices
```

- **Everything below a path is checked too:** the first line also covers `/rest/basket/7/checkout`. Then the service asks for `/rest/basket/7`. **A second number below it needs its own line:** for `/api/customers/7/orders/99` write `/api/customers/{id}/orders/{id}` with the owner of the order. Without this line only customer 7 is checked, and order 99 can belong to anybody. A path without `{id}` covers only itself.
- **The owner stands in another record** (second line): an entry names its basket, and the basket names the customer.
- **A list** (third line): every record in it must belong to the visitor. `[any]` means: one of several owners is enough.
- **Employees** who may see all records: `staff=FIELD:VALUE`. The value comes from the token or the answer of `ask`, never from the visitor alone.
- **`open`:** no check for this path.

## Step 4: install

```
useradd --system --no-create-home --shell /usr/sbin/nologin ai-owner-check
install -d /usr/local/lib/ai-owner-check /etc/ai-owner-check
install -m 644 protect/owner-check/ai-owner-check.py /usr/local/lib/ai-owner-check/
install -m 644 protect/owner-check/owner-check.conf /etc/ai-owner-check/            # then write your lines into it
install -m 644 protect/owner-check/ai-owner-check.service /etc/systemd/system/
install -m 644 protect/owner-check/nginx-owner-check.conf protect/owner-check/nginx-owner-check-server.conf /etc/nginx/
CHECK="python3 -I -B /usr/local/lib/ai-owner-check/ai-owner-check.py"
$CHECK check
$CHECK nginx > /etc/nginx/ai-owner-paths.conf
systemctl daemon-reload && systemctl enable --now ai-owner-check
```

The log format of this kit, `nginx-ai-agents.conf`, must be loaded already (`behaviour-block.md`, part 1, step 1). **Do you have it? Then do not copy it again:** your own values stand in it. It must be the version of this package. Load it only once, or `nginx -t` says `duplicate "log_format"`.

Then two lines in nginx. In `http { }`, after `nginx-ai-agents.conf`: `include /etc/nginx/nginx-owner-check.conf;`. In every `server { }` of the website: `include /etc/nginx/nginx-owner-check-server.conf;`. Then `nginx -t && systemctl reload nginx`.

Four things to look at:

- **You show your own page for 401 or 403** (`error_page 403 /403.html;`)? The `location` of this page needs the line `auth_request off;`. Without it visitors see the plain page of nginx.
- **The group of nginx.** The service file says `www-data`, the name on Debian and Ubuntu. On Red Hat it is `nginx`: change the line `Group=`.
- **The application has another address than 127.0.0.1,** for example in a container or on another server? Add this address in the service file, line `IPAddressAllow=`.
- **You use `protect/waf/app-port.nft`?** It closes the port of the application for all programs of the server. Add the number of the service to `APP_USERS`: `id -u ai-owner-check`.

**After every change of a path do three things:** `$CHECK nginx > /etc/nginx/ai-owner-paths.conf`, reload nginx, `systemctl reload ai-owner-check`. If you forget one, the service writes a warning.

## Step 5: watch

At first **nothing is refused.** The service writes what it would refuse:

```
journalctl -u ai-owner-check -o cat | grep would-refuse
{"ai_owner_check": "would-refuse", "reason": "owner", "method": "GET", "path": "/rest/basket/1", "line": "/rest/basket/{id}", "site": "shop.example", "ip": "203.0.113.7", "acct": "94776f2c8d5718a6e831cd77", "ms": 2}
```

Click through the whole website with a test account: basket, order, invoice, profile, logout. Look at the lines for one or two weeks. Honest customers must not stand there.

| Reason | Meaning | What to do |
|---|---|---|
| `owner` | The record belongs to another account | Is it an attack, or may this person see it? Employees: `staff=`. Several owners: `[any]` |
| `no-owner-field`, `no-json` | The answer has no such field, or it is no JSON | The line is wrong for this path, or this path is a page: name another address |
| `no-account`, `token` | The login has no such field, is no JWT, or has no signature | Correct the third part of the line |
| `not-logged-in`, `application-401`, `application-302` | No login or an old one | Nothing. The visitor gets 401 and logs in again |
| `application-404` | There is no such record | Nothing. In blocking mode the visitor gets 403, so nobody can count which numbers exist |
| `spelling` | A named path in an unusual spelling: `//`, `%2F`, `..`, `;x`, letters written with `%`, or a script name in front: `/index.php/orders/5` | Browsers do not do that. Look who it is |
| `two-logins` | Two different tokens in one request | Look who it is |
| `timeout`, `application-down`, `application-500`, `busy`, `too-big` | The application gave no usable answer in time | More `timeout`, or repair the application |

The normal log shows it too: field `deny` with the value `owner`. The rules "Account asked for a record of somebody else" (low) and "Account tried to change or delete a record of somebody else" (medium) read it. **An answer 200 with `"deny":"owner"` means: the record was given out, because the check only watches.** The field `acct` holds a keyed hash of the account, so you see one attacker with many addresses. The alarm "One account asked for 3+ different records of somebody else in 24 hours" uses it (`accounts.md`, part 3).

## Step 6: test with two accounts, then refuse

Make two test customers, A and B. Give both a record. `$A` is the login token of customer A: log in as A, press F12, open "Network", click on a request, and copy the text after `Bearer ` in the header `Authorization`. Then type `read -rs A` and paste it. **Is your login a cookie?** Then write `-H "Cookie: NAME=$A"` in place of the header `Authorization`, and with a session cookie without readable content leave out the last line. Then switch on: write the first name of the line `server_name` of your website into the first map of `nginx-owner-check.conf`, `www.example.org  block;`, and reload nginx.

```
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $A" https://www.example.org/rest/basket/NUMBER-OF-A               # must be 200
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $A" https://www.example.org/rest/basket/NUMBER-OF-B               # must be 403
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $A" -X DELETE https://www.example.org/rest/basket/NUMBER-OF-B     # must be 403
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer ${A%??????}AAAAAA" https://www.example.org/rest/basket/NUMBER-OF-A  # must be 401
```

**The last line is the most important one.** It sends a token with a wrong signature. If the answer is 200, your application does not check its tokens. Then this check cannot help either: repair the application first.

Without nginx, only the decision: `printf 'GET /rest/basket/1\nAuthorization: Bearer %s\n' "$A" | $CHECK try`

**If the behaviour block is on** (`behaviour-block.md`): five refusals in 10 minutes also cut off the address of a program. So look for honest programs in step 5.

## With the web firewall of this kit

The nginx of `protect/waf` runs in a container. The service still runs on the server, and both share one folder. Differences to step 4:

1. In the service file: `Group=101`, the group of nginx in this container. And `IPAddressAllow=` with the address of your application.
2. The list goes to another place: `$CHECK nginx > /etc/ai-owner-check/ai-owner-paths.conf`
3. The switch stays in `protect/owner-check/nginx-owner-check.conf`.
4. Start both files together, now and after every change of a path: `docker compose -f protect/waf/compose.yaml -f protect/owner-check/waf-compose.yaml up -d --force-recreate`

## If the check itself fails

In blocking mode an error means **refuse**, but only for the paths that you named. The rest of the website works on, also when the service does not run. The second map in `nginx-owner-check.conf` can change that to `allow`. Then the records stay reachable, but everybody who can slow your application down can get around the check. systemd starts the service again after one second.

**Way back:** take the name of the website out of the first map and reload nginx. Then it only watches. To remove it: take the two `include` lines out, `systemctl disable --now ai-owner-check`.

## Cost

Each request for a named path costs **one more request to your application**: the same record, one time more. A chain (`>`) or a path with parameters costs one more for each step. An answer is kept for 3 seconds, for the same login and the same address only, and never for changes.

| Measured on one computer, nginx 1.26 and Python 3.13, median | Without the check | With the check |
|---|---|---|
| Page that is not in the list | 1.0 ms | 1.0 ms |
| Record of a very small test application, first request | 1.1 ms | 2.6 ms |
| The same record again within 3 seconds | 1.1 ms | 1.7 ms |
| Basket of the training shop, first request | 12 ms | 25 ms |

So the service itself needs one to two milliseconds. The rest is the time of your application: the shop needs about 12 milliseconds for one basket. With 40 requests at the same time, one service answered about 2,000 questions in one second.

## Design limits

- **Only the paths that you name.** Another address that gives out the same record needs its own line. Compare your list with the list of all addresses of the application.
- **Only record numbers in the path.** A number in a parameter (`?id=5`) or in the body is not checked, and so is GraphQL. With a parameter the service asks two times, with it and without it. Both answers must belong to the visitor.
- **New records are not checked:** `POST /api/orders` with the number of another customer in the body needs a check in the application.
- **It believes your application.** If the application takes false tokens, the check does too. Tokens without a signature are always refused. `jwt_alg RS256` allows only the kinds of signature that you name.
- **An answer to `GET` with the owner in it is needed.** If a path only knows `DELETE`, it is refused: name the record through another path.
- **Not for a login that changes with every answer** (one-time session numbers): the question of the service uses the number up, and the customer is logged out, also in watch mode. Do not name paths of such an application.
- **PHP-FPM and other applications without HTTP:** the service speaks only HTTP. Make a second `server { listen 127.0.0.1:8081; ... }` with the same application and without the check, and write this address into `app`.
- **A `location` with its own `auth_request` does not get this check, and `satisfy any` can switch it off.** Look: `nginx -T | grep -nE 'auth_request|satisfy'`
- **Only as fast as your application.** 64 questions run at the same time, one login gets at most 16 of them. The usual request limits still belong in front (`protect/nginx-ai-agents.conf`, part 3).

## What the service may do on your server

It runs as its own user without rights, writes only into `/run/ai-owner-check` and `/var/lib/ai-owner-check`, talks only to the addresses in its service file, and only the group of nginx can reach it. It never writes a token, a cookie or a parameter into a log. The key of the account hashes is made at the first start and stays on the server. The hash is still personal data: ask your data protection officer how long you may keep the log.

## What is tested

`tests/test_owner_check.py`, with Debian 13, nginx 1.26, systemd 257 and Python 3.13, in containers:

- **60 spellings of one address** (letters written with `%`, double slashes, `..`, `;x`, capital letters, `01`, `1.0`, `1e0`, `+1`, foreign digits). Without the check 58 of them opened the record of the other customer in our forgiving test application. With it: none. The same for 252 requests with `PUT`, `PATCH`, `DELETE`, `POST` and headers that change the method: no record of the other customer was changed.
- **False logins:** wrong signature, no signature, two tokens in one request, a session of somebody else.
- **Honest customers:** own records with every method, lists, search, login, pages with foreign letters. 3,000 requests of 40 customers at the same time: every answer was right.
- **Faults:** slow, broken, very long and missing answers, application down, service down, service killed, wrong settings.
- **The training shop OWASP Juice Shop 19.0.0** with two customers: the table at the top of this page.
- **Together with** the closed folders, the write list and the web firewall of this kit (nginx 1.30).
