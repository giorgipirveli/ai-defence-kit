# Block attackers by what they do, with nginx and fail2ban

Decoys and tool names are not enough: the two recorded ARTEX attacks touched neither. These jails look at what a client **does**. They need nginx with our log format and fail2ban, nothing else.

| Jail | Cuts off an address after | Block |
|---|---|---|
| `ai-agents` | 1 request whose user agent names an attack tool | 10 minutes |
| `ai-agents-decoy` | 1 decoy **and** 10 other refused requests or attack texts within about 10 minutes | 10 minutes |
| `ai-agents-errors` | 20 refused requests (400, 401, 403, 404, 405, 422) in one minute | 10 minutes |
| `ai-agents-payload` | 3 requests with an attack text in the web address in 10 minutes | 10 minutes |
| `ai-agents-closed` | 5 answers 403 (a closed door, for example from `protect/nginx-closed-paths.conf`) in 10 minutes. Decoys and refusals of the web application firewall are not counted here | 10 minutes |
| `ai-agents-login` | 5 refused logins in one minute. There is no false alarm number for ordinary websites, so it stays in watch mode until you name it | 10 minutes |
| `ai-agents-again` | 3 incidents within one day: the address was really blocked by the jails above | 4 hours |

**Several jails at the same moment are one incident.** One attack often reaches several limits in the same second, and so does one mistake of an honest program. If a jail blocks an address that another jail already blocks, `ai-agents-again` does not count it. When the block ends and the address does it again, that is the next incident. (Before, each jail counted. Three jails in one second gave 4 hours at once.)

`decoy-mark` is a helper. It blocks nobody, although fail2ban calls its addresses "banned".

A request counts only if it came over HTTPS **without** the three headers that browsers send. People with a browser are never counted. (A tool name always counts. `fetch()` of Node counts too: it sends `Accept-Language: *`, which no browser does by itself. And a browser without a window counts, if its name says "Headless": a program steers it.)

**Everything starts in watch mode.** fail2ban writes "Ban", but blocks nobody. So the alert "fail2ban reported an address" in Wazuh or Splunk means at first only: it would have been blocked.

## 1. Install

1. **nginx writes the log.** `install -m 600 protect/nginx-ai-agents.conf /etc/nginx/nginx-ai-agents.conf`. Write `include /etc/nginx/nginx-ai-agents.conf;` into `http { }` of `/etc/nginx/nginx.conf`, before the line that includes your websites, and only once. Then add to every `server { }`: `access_log /var/log/nginx/ai.json.log ai_json;`. **Repeat your old `access_log` line next to it, or that log stops.** Then `nginx -t && systemctl reload nginx`. Now `tail -1 /var/log/nginx/ai.json.log` must show a request of **each** website. The file must exist first: without it fail2ban does not start at all, and your SSH protection is gone too.
2. **Copy the files**, as root, in the folder `protect/fail2ban`. Only root can read them: an attacker with a small account should not learn your limits.

   ```
   install -m 600 filter-ai-agents.conf /etc/fail2ban/filter.d/ai-agents.conf
   for a in nftables nginx mark; do install -m 600 action-ai-agents-$a.conf /etc/fail2ban/action.d/ai-agents-$a.conf; done
   install -m 600 jail-ai-agents.conf /etc/fail2ban/jail.d/ai-agents.conf
   install -m 755 ai-block.py /usr/local/sbin/ai-block
   ```

3. **Fill in every `CHANGE-ME`**: decoy names and login address in the filter. **Has your SSH another port than 22?** Then write it into `keep_open` in `/etc/fail2ban/action.d/ai-agents-nftables.conf`. Otherwise a blocked address also loses SSH, and that can be you. Before `ai-block on` keep a console open that does not need SSH.
4. **Allow list.** One line in `/etc/fail2ban/jail.local`, section `[DEFAULT]`: `ignoreip = 127.0.0.1/8 ::1 YOUR ADDRESSES`. Administrators, offices, VPN exit, **mail gateway**, web proxy, partners with an API, phone apps, monitoring, scanners, backup, every Wazuh manager node. Do not write `ignoreip` into a jail: there it replaces your list.
5. **The log file of fail2ban** must be `/var/log/fail2ban.log`, also after a reload. Wazuh, Splunk and the block keeper read this file. If it was set only on the command line (`--logtarget`), then `fail2ban-client reload` goes back to the value in the settings, and nobody sees the blocks. Write it into `/etc/fail2ban/fail2ban.d/ai-agents.conf`:

   ```
   [Definition]
   logtarget = /var/log/fail2ban.log
   ```

   `ai-block` shows the file and warns if it is another one, now or after the next reload.
6. `fail2ban-client -t && fail2ban-client reload`. If `-t` finds an error, remove the jail file again: otherwise fail2ban does not start after the next restart. Then `fail2ban-client status` must show all your jails.
7. **Red Hat, Rocky, AlmaLinux, Fedora:** if `getenforce` answers `Enforcing`, run `semodule -i ai-agents.cil` as root, in the same folder. Without it the direct blocks work, but the decoy points, the 4 hours for repeat offenders and the folder `/run/ai-blocked` for nginx behind a proxy stay silent, and fail2ban shows no clear error. Remove it with `semodule -r ai-agents`.
8. **You use firewalld?** The blocks stay after a reload or a restart of firewalld. But `systemctl stop firewalld` also stops fail2ban, and starting firewalld again does not bring it back: run `systemctl start fail2ban` afterwards.

## 2. Watch, one or two weeks

`ai-block` shows who would have been blocked, also from the older, packed log files. Put honest programs on the allow list.

**If programs do not get in at the first try** look closely. The first refusal of a login with Basic, Digest, NTLM, Kerberos, git, WebDAV or a container registry is not counted. Other refusals are.

## 3. Switch to blocking

| Your nginx | Command |
|---|---|
| on the server itself | `ai-block on` |
| in a container with a published port, fail2ban on the server | `ai-block on` |
| behind a proxy or load balancer | `ai-block on --proxy`, see below |
| behind the web application firewall of this kit | the jails read the log of the **firewall**, see the top of the jail file and `docs/install-waf.md`. Then `ai-block on` |

The command stops if your allow list is empty, if nothing was logged over HTTPS, or if one address sends most of the requests (probably your proxy). Then it blocks harmless test addresses in every jail and looks **into the kernel**. If one is missing there, it goes back to watch mode.

Do not switch with `fail2ban-client reload`: fail2ban 1.1 then writes "Ban" and blocks nobody. **The log looks right, but in our test all 790 requests of a recorded attack came through.** Use `ai-block on`: it looks into the kernel and goes back to watch mode if a block is missing there.

**Then prove it with a real connection.** You need a test computer outside your network, for example a laptop on a mobile phone:

```
ai-block prove ADDRESS
```

It tells you what to start on the test computer. It waits until the address is counted, looks into the kernel, checks for 10 seconds that no request comes through, and sets the address free. Only `PROVED` is a proof. In watch mode the same command shows that the counting works. If the block keeper of this kit runs, the command also tells you to run `ai-block-keeper release ADDRESS`. The third proof of one day blocks the test computer for 4 hours: `fail2ban-client unban ADDRESS`.

**Back to watch mode:** `ai-block off`. **Set one address free:** `fail2ban-client unban ADDRESS`. If the block keeper of this kit runs on the server, set the address free there too: `ai-block-keeper release ADDRESS`.

### Behind a proxy or load balancer

There the packets come from the proxy. A block in the kernel does nothing, or hits everybody. So nginx itself refuses the visitor with the answer 429.

1. Part 0 of `nginx-ai-agents.conf`: name your own proxies, so that the log shows the real visitor.
2. The proxy must set `X-Forwarded-Proto: https` and overwrite what the visitor sent. Otherwise nothing is counted.
3. Add to each `server { }`: `if (-d /run/ai-blocked/$remote_addr) { return 429; }`
4. nginx in a container: mount the folder with `-v /run/ai-blocked:/run/ai-blocked:ro`.
5. `ai-block on --proxy`, then `ai-block prove ADDRESS`.

**Alerts during the switch.** `ai-block on` writes about ten lines "Ban 203.0.113.x" and "Ban 2001:db8::x" into fail2ban.log. These are its harmless test addresses. Wazuh or Splunk may report them. `ai-block off`, `fail2ban-client unban --all` and a restart of fail2ban raise the alert "Block system was emptied, stopped or has a fault". **With the block keeper also the high alert "Somebody lifts the blocks of attackers":** `ai-block on` starts the filter again and so empties its list for a moment, also when it was on before. The keeper goes on holding the blocks. This alert is right, because an attacker can do the same. Tell your colleagues before.

## 4. Look every week

`ai-block` again. A line `NOT BLOCKED` means: more addresses than the fuse `max` allows, a large attack or a fault of your own website. Such an address is **free**. It is tried again after its next requests.

## What it stopped

We sent the recorded requests again, at the original speed, over HTTPS to real nginx and real fail2ban 1.1 (Debian 13). Two runs of each ARTEX recording were cut off at the same request.

| Recording | Limit reached | Cut off | Never reached the server |
|---|---|---|---:|
| ARTEX run 1, 938 requests in 176 s | request 217, second 103 | request 218, second 105 | 77% |
| ARTEX run 2, 790 requests in 310 s | request 60, second 33 | request 76, second 35 | 91% |
| Nuclei, 10,182 requests in 143 s | request 43, second 4 | request 104 and 174, second 4 (two runs) | 98 to 99% |

**Switch `ai-agents-login` on too.** Then run 2 was cut off at request 49, second 34, **before both logins** of this recording (measured on Debian 12). Without it these logins, at requests 53 and 62, come some seconds before the block.

**It limits an attack. It does not prevent the first hit.** The first requests always reach the server before any limit is reached, so strong passwords, a repaired application and login limits are still needed.

Calculated only: the recorded Nikto session (307 requests) and the two human testers never reach a limit.

**A block of 10 minutes delays an attacker; the four-hour block for repeat offenders delays much longer.** Calculated: with 10-minute blocks a recorded run is stretched to about 85 minutes and 8 blocks; with 4 hours from the third block on, to about 24 hours.

Also tested with real connections: IPv6, a server that passes port 443 on to an nginx container, a load balancer in front, a full fuse, fail2ban killed in the middle of a block, other jails with the usual fail2ban action. Also with a port that a real Docker 29 publishes (once, by hand).

### Many addresses at once

Harmless requests that look like an attack, from 300 addresses at the same time, 5 requests a second from each, 45 seconds long (`python3 tests/test_systems.py --many 300`):

| What the addresses sent | Fuse `max` | Cut off | Last one after its first request |
|---|---|---|---|
| Attack texts, on Debian 13, Ubuntu 24.04 and Rocky Linux 9 | 1000 | 300 of 300 on each | 9.6 to 10.6 seconds |
| Refused requests, on Debian 13 | 1000 | 300 of 300 | 13.2 seconds |
| Refused requests, on Debian 13 | **20, as delivered** | **20 of 300** | 5.2 seconds |

20 ordinary visitors sent 1,800 requests in each run, and none failed. Attackers, visitors and server shared one computer.

**The fuse `max` protects your visitors from a mistake, but it also limits the help against many addresses.** After the watch time set it to about five times the highest number that you saw. A line `NOT BLOCKED` means that the fuse is full.

## Who else would be blocked

Two ordinary websites, calculated from their logs for `ai-agents-errors`. These logs have no browser headers, so here "browser" means: the name looks like a browser. A script with a false browser name is missing in this table. If we count every request, also those of real browsers, we get 0.5 and 28 addresses a day. The truth is in between.

| Website | Blocked | Who |
|---|---|---|
| Small website, 122 days | 8 addresses, 0.07 a day | 6 searched for weak spots. 2 were download scripts of honest users |
| Website with a public API, 2.7 days, 5.1 million requests | 21 addresses, 8.7 a day | 17 searched for weak spots or a login. 2 were a crawler that this site refuses anyway. 1 program never got an answer. **1 was a working API client: blocked twice for 10 minutes** |

- **Attack texts** (`ai-agents-payload`): 1 address in 122 days, and it was an attacker. None on the API site.
- **Closed doors** (`ai-agents-closed`), programs with 5 answers 403 in 10 minutes:
  - Small website: 1 address in 122 days. It looked for `/.git/config` and `/.env`.
  - API site: 9 addresses in 2.7 days, 4.5 a day. 3 were crawlers (Turnitin twice, DotBot), which this site refuses on purpose. 1 looked for settings files. 2 changed their name with every request. 3 asked only for the start page, 21 times, and were refused 20 times: we do not know who they are. **No program that works normally was among them**, so we kept the 5. A limit of 8 catches 7 of these 9.
  - 17 more addresses with browser names reached the limit. All 17 searched for WordPress or `phpinfo.php`.
  - **Does your application itself answer 403 to programs without permission?** These two websites do not show such a case, so look closely in watch mode.
- **Decoy plus 10 refused requests** (`ai-agents-decoy`): only 0.2% of all addresses ever reach 10 refused requests in 10 minutes, on both sites. Only these could be cut off by a decoy link that somebody else planted.
- **Refused logins** (`ai-agents-login`): the two logs show no such login, so there is no number.
- **Programs with `fetch()` of Node** are counted too. The two logs do not hold the header `Accept-Language`, so we could only look for the name `node`: 3 addresses had errors, none reached a limit.
- 20 ordinary browser sessions: none reaches a limit, even if we count every request.

## Choices and reasons

- **One decoy is not enough for a block.** Anybody can send your decoy link by e-mail. The mail gateway opens it, and then your whole office would be cut off. The alert in Wazuh or Splunk still comes at the first decoy.
- **One minute, not ten.** Ten minutes stops ARTEX at the same request, give or take one, but on the API site it blocks 34 addresses instead of 21. Among them are large API clients with 99% correct requests.
- **20 errors, not 10.** With 10, run 2 is cut off at request 49, before both logins. But on the API site 37 addresses are blocked instead of 21, and on the small site 80 instead of 8, mostly one search crawler. If your website has no API for others, try `maxretry = 10` in watch mode.
- **5 closed doors.** 403 is rare for honest programs, so a small number is enough. "Not found" (404) is common and needs the 20. A slow program that keeps trying closed doors stays under the 20-error limit; this jail still catches it, and on a recorded slow attack it comes five minutes sooner.
- **No 5xx.** When your server has a fault, every honest program gets such errors: on the API site about 37 addresses at once.
- **A small fuse for errors, a large one for attack texts.** A broken update makes many errors, but no attack texts.

## Limits

- **A real browser, or a program that looks exactly like one, is not counted.** The counting alarms in Wazuh and Splunk still come. The web firewall and the closed folders refuse it like everybody else: do not leave them out.
- **Your own services with such a browser** are counted now: programs that make PDF files or pictures of your pages, and automatic tests. Put their addresses into `ignoreip`. In two public logs (122 and 499 days) no such browser got a refusal other than "not found", and never more than 2 of these in one minute. The limit is 20.
- **Slow attackers stay under the limits.** This is true for every limit that counts in a short time. What helps: closed doors, limits for each account in your application, decoys, and the filter `ai-agents-waf-slow` of the web firewall, which counts for 24 hours (`install-waf.md`, "Slow attackers").
- **The limits in this kit are public.** After your watch weeks, choose your own numbers in `/etc/fail2ban/jail.d/ai-agents.conf`: lower where your honest programs allow it. Only root may read this file.
- **One decoy helps against slow attackers**, but only if the attacker opens it. Neither recorded attack did.
- IPv6: these jails block only the one address. An attacker who changes the address inside his network (/64) starts again at zero. The block keeper can hold the whole network for a limited time: `block-keeper.md`, "One attacker with many addresses".
- Many addresses at once: each address is counted alone, and the fuse limits how many are blocked at the same time. Look for `NOT BLOCKED` (section 4). If the addresses lie in one network, the same option of the block keeper helps. Against an attack from very many networks you need your provider or a service in front of your website.
- Attack texts in the body of a request are not in the log and not counted. The web firewall reads the body: `install-waf.md`.
- The block list is only on this server. Whoever becomes root there can empty it.
- **Somebody can use your mail gateway against you:** an e-mail with 3 attack links or 5 links to closed folders, and the gateway opens them all. The mail gateway must be on the allow list.
- **Phone apps look like scripts.** A hospital with many phones behind one address can reach 20 errors a minute, for example when all logins expire. An office with 4 programs behind one address was cut off in our test. Use the allow list.
- Whoever already has an account on your server can call the application directly, past nginx. These jails do not see that. `protect/nftables-local.nft` closes this way.

## Where it runs

- Behind a load balancer: tested with a second nginx. With AWS, Azure or Cloudflare prove one block first.
- More than one web server: each has its own fail2ban and does not tell the others.
- Made for nginx. Tested as whole systems: Debian 13 (fail2ban 1.1.0), Debian 12 (1.0.2), Ubuntu 24.04 (1.0.2), Ubuntu 22.04 (0.11.2), Rocky Linux 9 (1.1.0, also with SELinux enforcing in a virtual machine). On Red Hat itself, AlmaLinux and Fedora prove one block first. On Ubuntu 22.04 nginx needs the package `nginx-core`, not `nginx-light`.

## Test it yourself

`python3 tests/test_long_block.py` needs docker, the test image of our lab, 370 MB and about 2 minutes. **This image is not in the package:** the first lines of the test say what must be in it. It tests the repeat offenders: three jails at the same moment are one incident, three incidents give 4 hours, and `ai-block` and the block keeper agree with it.

`python3 tests/test_behaviour_block.py SESSION/nginx_access.json` needs docker, 6 GB of free memory and about 7 minutes. It uses only its own containers and removes them. It fails if a block is only on paper: a recorded attack must be cut off at most 10 seconds after the limit, and 8 kinds of honest clients must stay connected. It also fails when a field of our log format changes, because the filters read the fields in their order.
