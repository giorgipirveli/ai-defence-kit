# Web application firewall: refuse attacks, then block the attacker

**This layer does not see guessed, stolen or default passwords.** A login with the right password looks the same from an attacker and from you, and so does everything he reads afterwards. In one recorded ARTEX attack the attacker was administrator of the shop 9 requests **before** the first refusal. In our lab an attacker logged in with a default password and copied the list of users, and no request was refused.

So do these first. They stop what a WAF cannot see:

- no default passwords, and a second factor for every administrator
- administration pages only from your own network
- a block after wrong logins: jail `ai-agents-login` in `docs/behaviour-block.md`
- closed folders: `docs/close-open-folders.md`

**What it does:** a web application firewall (WAF) stands in front of your website and refuses requests that contain attack text. After 5 refused requests in 10 minutes, fail2ban blocks the address for 10 minutes. We use the free OWASP Core Rule Set 4.25.3 with ModSecurity and nginx. Both recorded ARTEX attacks were cut off, after 35 and 105 seconds. With its default settings it also refused honest visitors, on every website we tried. So take the steps in this order. Never put it in front of medical devices or industrial control.

## Install

You need Docker, and for step 3 fail2ban with nftables.

**Does an nginx of your own already run on this server?** It holds the ports 80 and 443, and the web firewall needs both: it does not start before they are free. Plan a quiet hour:

- Give your nginx another port, for example `listen 8080;` in every `server { }`, without TLS. The certificate goes to the firewall (`compose.yaml`, the lines `server.crt` and `server.key`).
- Write the address of this server with this port into `BACKEND`: `http://192.0.2.10:8080`.
- In `app-port.nft` (step 5) write both ports into `APP_PORT`, the one of your nginx and the one of the application, and the user of your nginx into `APP_USERS`.
- **Way back:** `docker compose -f protect/waf/compose.yaml down`, `systemctl disable --now ai-app-port`, then the old `listen` lines and a reload of nginx.

1. Create the log folder: `install -d -m 700 -o 101 -g 101 /var/log/ai-waf`. Without it the WAF does not start. Copy `protect/waf/logrotate-ai-waf` to `/etc/logrotate.d/ai-waf`.
2. In `protect/waf/compose.yaml`, change every line with `CHANGE-ME`: your website, its name, your certificate, your largest upload. **All ten exceptions in `protect/waf/exclusions-before.conf` and `exclusions-after.conf` are switched off.** Leave it so now: step 1 shows which ones your website needs. Then close the folder of the kit for other users (`chmod 700`), so that no local account can read the limits.
3. **Do you already use the jails of `docs/behaviour-block.md`? Change them before the WAF goes live.** nginx behind the WAF sees every visitor with the address of the WAF. If the jails stay as they are, one request with a tool name blocks the WAF itself, and the whole website is gone. So let the jails read the log of the WAF, and switch them off on a server behind it:
   `sed -i 's|/var/log/nginx/ai.json.log|/var/log/ai-waf/ai.json.log|' /etc/fail2ban/jail.d/ai-agents.conf && systemctl restart fail2ban`
   Point the Wazuh or Splunk agent at the same file. An agent that does not run as root needs the right to read it. The request limits of nginx behind the WAF need part 0 of `nginx-ai-agents.conf`, with the address of the WAF.
4. Start it: `docker compose -f protect/waf/compose.yaml up -d`
5. **Close the direct way.** Anybody who reaches the application without the WAF is not seen, and a user on the server can do that too: one command to `127.0.0.1` is enough. Install `protect/waf/app-port.nft` (the steps are in the file, also a trial that ends by itself after two minutes). **Do you use your own nginx, Apache or HAProxy on this server? Then put its user into `APP_USERS` first. Otherwise the website stops at once.** It also stops SSH tunnels to the application. Each try stands in the kernel log with the word `app-port-blocked`: send this log to Wazuh or Splunk, and it raises "User on the server called the application directly, past the web firewall".
6. Look into `/var/log/ai-waf/ai.json.log`. `src_ip` must be the visitor's address. Is it the same for everybody? Then a load balancer or CDN is in front: see below.

## Step 1: watch, one or two weeks

It refuses nobody, but it can make the website slower (see Limits). Every day, look at what it **would** refuse, save it, and empty the log. It is kept in memory, has room for about 28,000 hits, and a restart empties it. When it is full, new hits are missing: the report then warns you.

```
waf() { docker compose -f protect/waf/compose.yaml exec -T waf "$@"; }
waf cat /var/log/modsecurity/audit.json | python3 tools/waf_report.py
waf cat /var/log/modsecurity/audit.json | python3 tools/waf_report.py --json >> waf-hits.json
waf sh -c ': > /var/log/modsecurity/audit.json'
```

**Open every page with real browsers in this step**, and leave them open for some minutes. Browsers also send things by themselves. In our lab an ordinary browser only opened the start page, was refused 5 times and then blocked: its live connection (socket.io) uses the type `text/plain`.

Many addresses on an ordinary path, or a password field: probably a false alarm. **Switch on an exception only for requests of ordinary visitors.** The report names the one that can help, for example `<- an ordinary visitor? exception 1 can help`. All ten stand in `protect/waf/exclusions-before.conf` (number 4: `exclusions-after.conf`):

| Your website | Exception | Without it |
|---|---|---|
| Changes data with `PUT`, `PATCH` or `DELETE` (most websites with an API) | 1 | Every such request is refused |
| Has a live connection with socket.io: chat, notifications | 2 | Every visitor is refused again and again, also if he only opens the start page |
| Keeps the names of uploaded pictures, with signs such as `!`, `$`, `(` | 3 | Some pictures are missing |
| Has a login cookie whose value begins with `base64-` | 4 | Every request after the login is refused |
| Has a login with passwords that people choose | 5 | About 3 of 100 passwords with symbols are refused, and five tries block the address |
| Large uploads, long lists, medical formats, statistics messages, gRPC-web | 6 to 10 | See the file |

Take away the `#` in front of the line `SecRule`, and write your own path and names in the places marked `CHANGE-ME`. No example fits? Then write your own, as narrow as these: **one rule, one path, one field**. Then run `docker compose -f protect/waf/compose.yaml up -d --force-recreate`, and look at the report of the next days. **Each exception is a small hole.** An attacker who sends `PUT` to a website without `PUT` is not a reason for exception 1.

Test these yourself. We sent 130 honest requests of our own in blocking mode, **with the exceptions 1 to 5 switched on**, and 30 were still refused:

| Honest action | Rule |
|---|---|
| Files called `O'Neil report.pdf`, `Annex; final (2).pdf`, `a=b.pdf`, `config.xml` | 920120, 932180 |
| Text editors: formatted text, a video, the WordPress editor | 941100, 941160, 941180 |
| `PATCH` and `DELETE`, and `PUT` outside `/api/` and `/rest/` | 911100 |
| Browsers by themselves: live connections (socket.io), `navigator.sendBeacon`, error reports (CSP), gRPC-web. For socket.io switch on exception 2, for the others 9 or 10 | 920420 |
| HL7, DICOM, raw pictures or files | 920420 |
| Lists and forms with 1,000 or more values, JSON over 1 MB | 200007, 200002: status 400 |
| Links with an IP address inside the address or a form | 931100 |
| Searches and texts like `sleep (disorder)`, `/etc/hosts`, `C:\Windows\System32`, `process.env` | 942100, 930120, 934100 |
| A cookie whose value begins with `base64-`. **Every** request of this visitor is refused | 932260 |
| Large uploads by `curl` (it sends `Expect: 100-continue`) | 920450 |

For WordPress, Drupal, Nextcloud and others, the Core Rule Set has ready packages of exceptions ("plugins"). Try those first, in watch mode. They do not come from this kit.

## Step 2: refuse

**Did you switch on the exceptions that your website needs (step 1)?** All are off at first, and now each false alarm is a refused visitor. After a week without honest visitors in the report, change this line in `compose.yaml` and run `up -d` (about 2 seconds without answer):

```
MODSEC_RULE_ENGINE: "On"
```

Look for `watch-busy` in `ai.json.log`: these are addresses that send more than 4 long JSON texts at the same time. Are they all strangers? Then also set `LONG_JSON_WATCH: "off"`. More than 4 then get the answer 429. Your own programs go into `geo $ai_exempt` in `nginx-ai-agents.conf`.

## Say what is allowed

The OWASP rules know attack texts. **An attacker, and above all an AI model, writes a new one that no list has.** In our lab the OWASP rules let program code in an order number pass. For example:

```
/rest/track-order/x' || true || '
```

There was no damage, because the shop removes such signs itself. But the OWASP rules alone did not stop them. Our rule 10111 below refuses such texts.

So turn it around for every address that takes a number, a name or a code. **Write down its exact form, and refuse everything else.** Then it does not matter what the attacker invents. An order number has only letters, digits and `-`:

```
SecRule REQUEST_FILENAME "@rx (?i)^/+rest/+track-order/" \
    "id:10008,phase:1,t:none,t:urlDecodeUni,log,deny,status:403,msg:'Order number with other signs than an order number has',chain"
SecRule REQUEST_FILENAME "!@rx (?i)^/+rest/+track-order/+[0-9a-z-]{1,40}/*$" "t:none,t:urlDecodeUni"
```

1. List the addresses that hold a number, a name or a code: orders, customers, invoices, files, languages.
2. Look in your log which forms honest visitors really send. Take the longest, and add some room.
3. Write two lines for each, with an own number (1 to 99999), into `exclusions-before.conf`. **Such a `deny` line does not show up in `tools/waf_report.py` in watch mode.** So first count in your log how many old requests it would refuse.
4. Test one real address and one with a `'` in it.
5. **Does a page take files?** Then write down which types it needs. The ready lines (number 10011) stand in the next part, "Uploaded files".

**A field that the application runs as a program must be closed, or limited to plain data.** Such fields hold formulas, filters, templates or "expressions". The attacker sent `1+1` to our test shop to find out if somebody calculates it. This line lets only plain data pass in the field `orderLinesData` of our test shop: no operators, no `=` and no brackets of a call outside of a text in `"..."`. Take the name of your own field:

```
SecRule ARGS:/^(?:json\.)?orderLinesData/ "!@rx ^\s*[\[{](?:[\[\]{}\w\s:,.-]|\x22[^\x22\x5c]*\x22)*$" "id:10009,phase:2,t:none,log,deny,status:403,msg:'Order lines contain program code'"
```

 Better: take the field out of the application. A firewall in front of it is the second choice.

**Rule 10111 is for every website** and is already in `exclusions-after.conf`: a quote and then `||` or `&&`, and calls such as `JSON.stringify(`, in the web address. **The price:** whoever searches for `'salt' || 'pepper'` or `JSON.parse()` is refused. In 13.7 million requests of 13 public web logs the rule fits 37 times, and all 37 are attacks. A website about programming should leave out its search field, the file says how. It looks only at the address, not into forms and JSON.

## Uploaded files

An attacker who can upload a file tries two things nearly always:

- **XML that asks for another file.** XML can hold the sentence "put the content of `/etc/passwd` here" (an "external entity", XXE). If the program that reads the XML obeys, the attacker reads files of your server, or calls services inside your network. SVG pictures and Word, Excel and LibreOffice files are XML too.
- **A ZIP file with a name such as `../../etc/cron.d/x`.** A program that unpacks it carelessly writes outside of its folder.

**The real repair is in your application, not in the firewall.** The firewall only knows the forms that somebody wrote down, and it sees only what it can read. A reader that never opens other files is safe against every form, also against those that nobody knows yet. So do these four things. Ask your developers, or the maker of the program:

1. **Allow only the file types that you need.** Does a page take only PDF files? Then refuse everything else, in the application and in the firewall. Copy these two lines into `exclusions-before.conf`, with your own address and your own types:

   ```
   SecRule REQUEST_FILENAME "@rx (?i)^/+file-upload" "id:10011,phase:2,t:none,t:urlDecodeUni,log,deny,status:403,msg:'Upload of a file type that this page does not take',chain"
   SecRule FILES "!@rx (?i)^[^/\x5c]{1,200}\.(?:pdf|zip)$" "t:none"
   ```

   This reads only the **name** of the file. The application must also look at the content: a PDF begins with `%PDF-`. Like every `deny` line it does not show up in `tools/waf_report.py` in watch mode.
2. **Switch external entities off in the XML reader.**

   | Language | Setting |
   |---|---|
   | Java | **On by default, so you must act.** For `DocumentBuilderFactory` and `SAXParserFactory`: `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`. For `XMLInputFactory`: `setProperty(XMLInputFactory.SUPPORT_DTD, false)`. Do this at **every** place that reads XML |
   | Python | `lxml`: `XMLParser(resolve_entities=False)`. The readers of Python itself (`xml.etree`, `minidom`) do not open other files |
   | PHP | Off by default. Never use `LIBXML_NOENT` or `LIBXML_DTDLOAD` |
   | .NET | `XmlReaderSettings` with `DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null` |
   | Node.js | `libxmljs`: never `noent: true` |
   | Ruby | Nokogiri: never `noent` or `dtdload` |

   We tried Java 17 and Python 3.14 with `lxml` 6. The others come from the documentation of the makers.
3. **When you unpack an archive, check every name.** Put folder and name together, and refuse the file if the result is not inside of your folder. Python: `zipfile` does this itself, `tarfile` needs `filter="data"`. Links in an archive are dangerous in the same way.
4. **Never write the message of a reader into the answer.** It often holds a part of the text, and then the content of the stolen file stands in your error page. Log the message, and show the visitor only "The file could not be read". And give the application an own account that can read nothing except its own files.

**Two rules are the second lock** (12 and 13 in `exclusions-before.conf`, numbers 10112 and 10113). They are switched on for every website, and they read the body of a request: uploaded files, XML that is sent directly, and XML in a form field or in JSON. The visitor gets status 415, and the log says `blocked-file`. That counts for the block like every other attack, and raises "Web firewall refused a file or XML text that attacks the server".

- **Tested with real ModSecurity 3:** 43 dangerous requests were refused, among them XML in UTF-16, UTF-7 and EBCDIC and signs at the end of a file of 9 MB. 16 honest ones passed, among them an SVG picture with a DOCTYPE and own short names. On one ordinary computer the rules hit 0 of 20,322 SVG files and 2 of 2,055 archives: one old Java program, stored twice, that holds such XML unpacked. **Test your own files:** `python3 tests/test_uploads.py --files FOLDER`.
- **The price:** sources of technical books (DocBook) and DTD files are refused, and visitors who write about XML in a forum. The file says how to except one page.
- **The cost:** nothing for ordinary requests. A file of 9 to 12 MB took 0.1 to 0.6 seconds more in our test.
- **Not seen:** XML **inside** a Word, Excel or ZIP file, because it is packed. Files as base64 text. `<!DOCTYPE x SYSTEM "http://...">` without an entity, because honest business XML has it too. XInclude. Dangerous YAML, for example `!!python/object`. In archives: absolute names such as `/etc/x`, links, and every other format than ZIP (tar, 7z, rar). In blocking mode, files that are bigger than `MODSEC_REQ_BODY_LIMIT` are refused anyway. **For all of these only the four points above help.** The outbound filter (`protect/nftables-egress.nft`) stops the forms that fetch something from the internet.
- **Own nginx with ModSecurity 3?** Copy the lines of rule 12 and 13 into your own rules, in front of the OWASP rules. Keep `(?#upload-attack)` directly after `@rx `: Wazuh and Splunk look for it.

**Did an attack work?** The firewall reads only what goes in. Suricata can read what comes out: `docs/install-wazuh5.md`, "Does the server give away files?".

## Step 3: block the address

After a week of step 2 without complaints:

1. Install fail2ban, the actions and `ai-block` as in `docs/behaviour-block.md`. Put administrators, people who write web pages, monitoring and proxies into `ignoreip`.
2. In the folder `protect/fail2ban`. It only watches now, and `ai-block` shows whom it would have blocked:

   ```
   install -m 600 filter-ai-waf.conf /etc/fail2ban/filter.d/ai-waf.conf
   install -m 600 jail-ai-waf.conf /etc/fail2ban/jail.d/ai-waf.conf
   fail2ban-client -t && systemctl restart fail2ban
   ```
3. `ai-block on ai-agents-waf`, then prove it with a real connection: `ai-block prove ADDRESS`

**Slow attackers.** The same file holds a second filter, `ai-agents-waf-slow`: 5 refusals within **24 hours**. It is for somebody who sends one request every 5 to 30 minutes.

- **It only watches, also after `ai-block on`.** Its report raises the alarm "Web firewall refused 5+ requests" in Wazuh, and the alert "fail2ban reported an address" in Splunk. For this, Wazuh or Splunk must read `/var/log/fail2ban.log`.
- A fast attacker reaches both filters. Then you see two reports for one attack.
- After some weeks without honest visitors in `ai-block`, you can block with it: `ai-block on ai-agents-waf-slow`. It blocks for 4 hours, because an attacker who comes every 15 minutes does not notice 10 minutes. Do you use the block keeper? Install its new version first, or it holds the address for a shorter time.
- A restart of fail2ban sets the count back to zero.
- It sees only what the firewall refuses. Numbers: `results.md`, "Slow attackers".

**After every block, search the log for successful logins from that address.** End those sessions and change those passwords: a block does not take back what he already has.

**Why 5?** We tuned the WAF with the first 61 days of a real website and counted who would be blocked in the next 61 days:

| Limit | ARTEX run 1 reaches it at | ARTEX run 2 reaches it at | Addresses blocked in 61 days |
|---:|---:|---:|---|
| 1 | request 116 | request 62 | 90 |
| 3 | request 196 | request 64 | 12, one of them an honest search engine |
| **5** | **request 217** (really cut off: 218) | **request 66** (really cut off: 76) | **10, all searched for secrets or known holes** |
| 10 | request 229 | request 73 | 4 |

Five of these 10 addresses begin with `104.28.`. These are probably shared by many people, so honest ones can have the same address. Keep the block short. **The number does not help if a rule does not fit your website.** Without tuning, a limit of 5 would have hit 87 addresses, most of them ordinary.

## Emergency off

| What | Command |
|---|---|
| Set everybody free | `fail2ban-client unban --all` |
| Stop blocking addresses | `ai-block off ai-agents-waf` |
| Stop refusing requests | write `DetectionOnly` in `compose.yaml`, then `up -d` |
| Open the direct way again | `systemctl disable --now ai-app-port` |

## Behind a load balancer or CDN

1. Fill in part 0 of `protect/nginx-ai-agents.conf`: the addresses of **your own** proxy only. Then the log shows the real visitors. Do not use the variables `SET_REAL_IP_FROM` and `REAL_IP_HEADER` of the image. In our test the log then showed the address of the proxy, and the block did not work.
2. A block in the kernel does nothing here, because the packets come from the proxy. Use `ai-block on --proxy ai-agents-waf`: the WAF then answers 429 to the blocked visitor. Or let the CDN block him.

## What is stored

| Log | Content |
|---|---|
| `ai.json.log`, on disk, 14 days | Address, time and the full web address. **This can be personal or medical data:** search words, names and numbers in the web address stay readable. Only values of parameters with names like `password`, `reset_token`, `code`, `otp`, `ticket`, `signature` or `personal_number` are hidden, up to four in one address: add your own in `nginx-ai-agents.conf`. A secret in the path is not hidden. No body, cookie, password or login token, but the user name of a Basic login. Only root and user number 101 can read the folder. That is nginx in the container, but your server can have its own user 101 (`getent passwd 101`) |
| `audit.json`, in memory only | Rule, path, parameters and the matched text. **This can be part of a password** |

## What we measured

Recorded requests with their original headers and bodies, sent to a harmless website that always answers 200:

| Recording | Requests | Refused, defaults | Defaults, level 2 | **Our settings, with the exceptions that this website needs** |
|---|---:|---:|---:|---:|
| 20 ordinary sessions | 12,923 | 5% | 14% | **0** |
| 2 sessions of a human tester | 218 | 44% | 48% | **0** |
| ARTEX run 1 | 938 | 55% | 58% | **55%** |
| ARTEX run 2 | 790 | 15% | 27% | **10%** |
| Small public website | 196,147 | 32% (its files are called `error.log`) | 30% (a part of it) | 0.19% in the second half |
| Public website with an API, sample | 65,568 | 0.8% (`.env` is part of `j.envint.2021`) | 0.7% (a part of it) | 0.02% in the second half |

The exceptions were made for these sessions, so 0 is what must come there.

On a test server with a real Docker 29.1 and published ports: the block hit the attacker and not other visitors, also after the log rotation. Behind a proxy the blocked visitor got 429. `app-port.nft` closed the direct way for users of the server and from outside, for an application on the server and in a container.

## Limits

- **Plan the processor time:** about 5 to 7 milliseconds for each request, in watch mode too. Two processors then handle about 300 to 380 requests a second. This time comes from the rule set: the image without our settings was as slow.
- **It costs time, also in watch mode:** long JSON lists cost much time, and a few clients can slow down the website for everybody. Keep the 8 workers of our `compose.yaml`: with 2 workers an ordinary visitor waited more than a second in our test. **After the watch time set `LONG_JSON_WATCH: "off"`** (see "Step 2: refuse"): then one address slowed the others by some milliseconds only. An attacker with many addresses can still slow down the website: watch the answer times, and ask your provider for help against floods. For your own programs with long lists use exception 7.
- **45 to 90% of ARTEX's requests were not refused**, among them its first 61 and 115.
- **With exception 2, 9 or 10, attack text inside these messages is not seen** (socket.io and similar). Your application must check these messages itself.
- Some refusals are not counted for the block, because an honest browser or a planted link on another website can cause them. **They are refused all the same.** So a person must read the list of refusals too: `tools/waf_report.py` and the log.
- The jail `ai-agents-errors` counts refusals of the WAF too, if they come from programs without browser headers: 20 in one minute. Among them are kinds that the jail of the WAF leaves out, such as lists that are too long. Put your own programs into `ignoreip`.
- With exception 5, attack text in the password field of your login is not seen. Without it, 32 of 1,000 random passwords with symbols were refused, and five tries block a whole office. **So your application must treat this field safely itself:** ask your developers if it uses parameterised queries there.
- An attacker who changes the address starts again at zero.
- The WAF listens only on IPv4. Does your name have an AAAA record? Remove it, or visitors go around the WAF or get no answer.
- The WAF answers `/healthz` itself. A page of your website with this address is hidden.
- The alert "Web firewall refused 5+ requests" reads `"waf":"blocked"` and `"waf":"blocked-file"` in `ai.json.log`. Refusals of other kinds, for example `blocked-link` or `watch-busy`, do not count. **The alert "Administrator key or administrator login used from outside" stays silent with this WAF.** It needs the name of the rule, and that stands only in the error log of nginx. We switched that log off because it holds parts of passwords.
- A new image version means: back to step 1 for some days.
- **Do not count on this firewall for messages inside a WebSocket.** Your application must check them itself.
- After a restart of the server look if the filter of the direct way is loaded: `nft list table inet ai_app_port`.

Test it yourself: `python3 tests/test_waf.py SESSION/nginx_access.json` (Docker, 2 to 4 minutes).
