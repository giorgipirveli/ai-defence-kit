# Close open folders

A file left in an open folder can be fetched with **one ordinary request**: `GET /ftp/acquisitions.md`, answer 200, when the folder is open and shows its list of files. A web firewall, a behaviour block and a decoy do not stop such a request, because nothing in it looks wrong. A closed folder does: once the folder is closed, every later request for it through the web server is refused. So find the open folders and close them.

A page that gives out secrets is different: the application builds it, so there is no file to move. `tools/check_open_answers.py` asks your website like a visitor without a login and names the pages it finds that return password hashes, keys or e-mail addresses. Repair the application, and until then close the address (step 2, group `own`).

## Step 1: find out what you publish (do this first. Parts a and b change nothing)

Nobody knows the whole list. Get it from three places, as root on the web server:

**a) What did strangers already get?** All folders and file types with a successful answer, from the ordinary nginx log:

```
zcat -f /var/log/nginx/access.log* | awk '$9 ~ /^20[06]$/ { sub(/\?.*/, "", $7); n = split($7, p, "/"); f = p[n]; e = match(f, /\.[A-Za-z0-9]+$/) ? tolower(substr(f, RSTART)) : "(page)"; k = (n > 2 ? "/" p[2] "/" : "/") "  " e; c[k]++; x[k] = $7 } END { for (k in c) printf "%7d  %-40s for example %s\n", c[k], k, x[k] }' | sort -rn
```

Read it to the end. The rare lines at the bottom are the interesting ones.

**b) What lies in the web folders?** First the folders and the open listings, then the files that rarely belong there. Replace `/var/www` by every `root` and `alias` that you see:

```
nginx -T 2>/dev/null | grep -nE '^\s*(server_name|root|alias|proxy_pass|autoindex)\s'
find -L /var/www -regextype posix-extended -type f \( -path '*/.*' -o -iregex '.*(~|\.(sql|sqlite3?|db|mdb|bak|old|orig|save|swp|zip|t?gz|tar|7z|rar|key|pem|pfx|kdbx|env|log|ini|conf|csv|xlsx?|docx?))' \) -printf '%TY-%Tm-%Td %10s %p\n' | sort
```

**c) What does the application publish by itself?** This part changes nginx: it loads one file in watch mode, which refuses nothing. Repeat your old `access_log` lines next to the new one, or they stop. API descriptions and metrics are not files. Load `protect/nginx-closed-paths.conf` in watch mode (its first lines say how). Scanners ask every public website for these names. The file writes down each one that **got an answer**.

For every folder in these lists: who is the owner, and must a stranger see it? No owner: close it.

## Step 2: close

1. **Move the files out of the web folder.** This is the best repair. Was something confidential open? Treat it as stolen: tell your data protection officer, change the passwords and keys in it.
2. **Switch off listings:** delete `autoindex on;` (nginx), write `Options -Indexes` (Apache. This kit itself is tested with nginx). Applications can make their own lists: look at the folder in a browser. Without a list, a file can still be opened by anybody who knows or guesses its name.
3. **Write your own folders into the group `own`** of `protect/nginx-closed-paths.conf`. The other groups know only common names. In our lab they would have closed `/api-docs`, but **not** `/ftp/acquisitions.md`.

## Step 3: watch, then refuse

Watch for one or two weeks. This shows what would be refused, with the number of requests:

```
awk -F'"' '{ print $8, $22, $26 }' /var/log/nginx/ai-closed.log | sort | uniq -c | sort -rn | head -50
```

Public on purpose: add an exception. Monitoring reads `/metrics`: add its address. Then write the website into the `ai_closed_on` map and reload nginx.

**If the behaviour block is on, a closed folder also blocks addresses:** 5 refusals in 10 minutes block the address of a program for 10 minutes, and everybody behind the same address with it. Your watch weeks could not show this, because nothing was refused then. So look in `ai-closed.log` for programs that come again and again: monitoring, partners, search engines, the mail gateway. Give them an exception here, or put them on the allow list of fail2ban (`behaviour-block.md`).

 **Test it:** this must print 403. Look at the list again when somebody reports a missing page.

```
curl -s -o /dev/null -w '%{http_code}\n' https://www.example.org/.git/config
```

If your website answers **every** address with its start page (many modern applications do), the list also contains names that do not exist. Their `bytes` are all the same.

### Together with the web firewall of this kit

The firewall is an nginx in a container, so the file must be there. Add this line to `volumes` in `protect/waf/compose.yaml`:

```
      - ../nginx-closed-paths.conf:/etc/nginx/conf.d/ai-3-closed.conf:ro
```

And these lines to `protect/waf/waf-location.conf`. The first one is needed because an `access_log` here switches off the others:

```
access_log /var/log/ai-waf/ai.json.log ai_json_waf;
access_log /var/log/ai-waf/ai-closed.log ai_closed if=$ai_closed_log;
if ($ai_closed_block) { return 404; }
```

Use **404** here, not 403. With 403 the log marks each closed folder as a refusal of the firewall, and an ordinary browser is blocked after 5 of them. The test above then prints 404.

## What it costs

Calculated from three public logs. For the first two a real nginx gave the same result for all 13,451 paths that we sent to it. "Answered" means 200, 206 or 304.

| Ordinary website | Answered requests | Would be refused | What they are |
|---|---:|---:|---|
| Small public website, 122 days | 142,371 | **0** | |
| Public website with an API, 2.7 days | 1,822,323 | **16** | Article numbers (DOI) in the address of the API that end like a file, such as `.db`. One exception for that API solves it |
| Small technical website, a sample | 9,615 | **25** | `.conf` files and folders called `backup` that were public on purpose |

`.zip`, `.csv`, `.md`, `.xml` and all `.log` files stay open. They are options in the file, because many sites publish them on purpose. **Look before you switch one on:** the small website publishes log files. With the option `log` it would lose 84% of its answers.

## What it does not do

- It does not stop an attacker. It only takes away what is published and found first. Measured on two recorded ARTEX runs, it would refuse 33 of 1,130 answered requests, and 26 more with `/ftp` in the group `own`.
- It works only for visitors who come through this nginx. A file can still be reached on the application's own port, so close that port: `protect/waf/app-port.nft`.
- It does not check who may see a record inside the application. For administrator pages: `close-admin-access.md`.
- For Apache and IIS there is no such file in this kit. The questions of step 1 are the same, the commands are not.
