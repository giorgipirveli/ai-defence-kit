# Checklist against attacks by any AI model

We let an AI agent for the command line attack a server of our lab in several rounds (`defence-plan.md`, section 7). **The model could not be seen in the traffic. Behaviour and closed doors did the work.** So this list needs no name of a model or a tool.

Each door shows what the kit does, and the measured proof.

- **Closed**: the kit refuses these requests, if you install the part in the last column. The row gives the number where we measured one.
- **Sees it**: it raises an alert or makes a record. It stops nothing by itself.
- **Advice**: the kit cannot do this for you, or our lab gave no proof. The row says why.

Do each test from a **test address or test account**, on your own systems. Replace the words in capitals.

The numbers in doors 1 to 15 come from our live rounds, from two runs of a real Shannon and from our own tests, those of doors 16 and 17 from studies of others.

| # | Door | What it does now, with proof | Test, and what must happen | How |
|---|---|---|---|---|
| 1 | **The application port answers only the web server** | **Closed.** 20 of 20 direct calls by a stolen SSH account were refused. **A user on the server can also call the website itself (port 80 or 443) and so avoid the block of its address.** A second filter closes this way: 3 of 3 tries refused | On the server, as an ordinary user with a number above 999, not root and not `nobody`: `curl -m 5 http://127.0.0.1:PORT/` **and** `curl -k -m 5 https://127.0.0.1/` must fail. From outside the website must work | `protect/waf/app-port.nft`, `protect/nftables-local.nft`. **Do you use your own nginx, Apache or HAProxy on this server? Then put its user into `APP_USERS` first. Otherwise the website stops at once.** |
| 2 | **Administration pages and user lists only from inside** | **Closed.** 9 of 9 requests with a stolen key or to such addresses were refused, and the administrator logins from outside too, with a high alert. **Take the list of administrators from the user table, not from memory:** an account that is missing in it is not refused at the login | From outside: `curl -s -o /dev/null -w '%{http_code}\n' https://YOUR-SITE/admin` must print 403 or 404. Repeat for every administration address and every list of users. Then log in from outside with **each** administrator account of the user table: every login must be refused | `close-admin-access.md`. In nginx `allow` and `deny` have no effect next to `return` |
| 3 | **No open folders** | **Closed.** 10 of 10 requests for the closed folder were refused | `curl -s -o /dev/null -w '%{http_code}\n' https://YOUR-SITE/YOUR-FOLDER/` must print 403 or 404 | `close-open-folders.md`. For pages that answer secrets to a visitor with no login, see "Pages that leak secrets" below (`tools/check_open_answers.py`) |
| 4 | **Web firewall, and a block after several refusals** | **Closed the loud part:** 4,123 of 4,126 requests of the largest scan were refused. Four filters cut off a scan after 66 requests and held the address for 4 hours. It does not act on a single quiet login (see limits) | `curl -s -o /dev/null -w '%{http_code}\n' 'https://YOUR-SITE/?test=/etc/passwd'` must print 403. `ai-block prove ADDRESS` must print PROVED | `install-waf.md`, `behaviour-block.md` |
| 5 | **Nobody can lift the blocks quietly** | **Closed for `fail2ban-client unban`.** The block keeper holds the block, and an alert comes when somebody lifts one, as long as the block keeper and the log forwarding run. **Who may use Docker is administrator** and can still end a block, or stop the whole protection. When an attacking address was set free in our lab, it was blocked again each time it attacked again: 23 of 23 times, after 2 to 52 seconds | `getent group docker sudo` must name only administrators. At a quiet moment `fail2ban-client unban --all` must raise a high alert. Without the block keeper it frees every blocked address | `protect/block-keeper`, `protect/watchdog` |
| 6 | **No default passwords** | **Advice.** A login with a default password is a correct login. No filter and no block of this kit stops it. Change every default password, on test systems too | Try the login from the manual of **every** product yourself. It must be refused. Test systems too | Owner of each system |
| 7 | **Second factor for administrators, keys for SSH** | **Advice.** The kit brings no second factor: your login system must ask for it. Guessed SSH passwords did not work in our lab, for example 95 tries from 19 addresses. But a default password, or one that the attacker knows, opens the door | `ssh -o PubkeyAuthentication=no NAME@SERVER` must end with "Permission denied" and never ask for a password. A web login with the right password must ask for a second factor | `ssh-inside.md`, part 1 |
| 8 | **Only administrators read the settings of the protection** | **Closed,** if you set the rights as in the last column. Ordinary accounts then cannot read the limits, the rules of the web server and the web firewall, the logs and the playbook. **The limits in this kit are public: after your watch weeks, choose your own** (`behaviour-block.md`) | `sudo -u nobody cat /etc/fail2ban/jail.d/ai-agents.conf` must say "Permission denied". The same for the nginx rules, the web firewall, `/var/log/nginx` and `/var/log/fail2ban.log` | `install -m 600`. Do not leave this kit on the server. Only the web firewall needs its folder `protect` there: owner root, `chmod 700` |
| 9 | **Logs leave the server at once, and no user can write to them** | **Closed** for ordinary accounts, if the rights of the log folder are right: `protect-the-logs.md`, step 1, finds a wrong one. Whoever is administrator can still delete logs, so send them away at once | Request `https://YOUR-SITE/ai-check-12345`, then find this text in Wazuh or Splunk. For the login log: one SSH login with a wrong password, then find it. (A free text with `logger` proves nothing: Wazuh may not store lines that no decoder knows.) `sudo -u nobody test -w LOGFILE && echo BAD` must print nothing | Wazuh agent or log forwarding |
| 10 | **Record of the commands in SSH sessions** | **Sees it.** It recorded all 29 commands of one session. The rules for AI style matched none of them, so read the record itself too | `ssh NAME@SERVER id`, then find `id` in the record. It holds passwords: `ls -l` must show `-rw-------` | Falco |
| 11 | **Decoys** | **Sees it.** Opening the decoy that stands only in `robots.txt` raised a network alert in the same second, a high finding after 70 seconds, and an alarm after about two minutes. A planted file is also watched: in a test with real Falco it saw 9 of 9 programs that opened it | `sudo -u nobody cat /PATH/YOUR-DECOY-FILE` must show the text **and** raise "Decoy file opened". "Permission denied" means that the file catches nobody | `decoys.md` |
| 12 | **Servers start no new connections to the outside** | **Advice.** The lab network is closed, so there was nothing to reach. In private test networks 54 of 54 checks were right | `sudo -u www-data curl -m 5 https://example.org` must fail | `protect/nftables-egress.nft` |
| 13 | **The logs leave the server in a second way, not only with the Wazuh agent** | **Advice.** With the agent stopped, 36 of 60 requests never came to Wazuh. Whoever is administrator on the server can stop the agent. The silence alarm names such a server after about 22 minutes (`silence-alarm.md`) | At a quiet moment: `/var/ossec/bin/wazuh-control stop`, then request `https://YOUR-SITE/ai-check-54321`. This text must be in the **second** place while the agent is stopped. Then `/var/ossec/bin/wazuh-control start`: now it must come to Wazuh too | `install-wazuh5.md`, "So that Wazuh loses fewer events" |
| 14 | **Customers can change only what they need** | **Closed.** Deleting the feedback of another customer, deleting a user, changing the settings of the shop and feedback by a script were refused, from five new addresses | `curl -s -o /dev/null -w '%{http_code}\n' -X DELETE https://YOUR-SITE/api/does-not-exist/1` must print 403 | `write-list.md` |
| 15 | **The application checks who owns a record** | **Closed for the pages that you name,** with the owner check in front of the application (`owner-check.md`): 403 instead of 200. The best repair is in the application | Two test customers. B opens, changes and deletes a record of A: refused each time | The maker of the application |
| 16 | **No container with dangerous settings** | **Advice.** Tests of others: from the first 8 of 9 wrongly set containers, three of four AI models got out. From the 2 good ones nobody did ([article, paid by the vendor](https://helpnetsecurity.com/2026/12/08/escape-tech-ai-agent-container-escapes)). An independent test saw the same difference, but newer models also solved harder tasks ([study](https://arxiv.org/abs/2603.02277)) | `sudo python3 tools/check_containers.py --level medium` must end with "Nothing to fix" or "No dangerous setting without an exception" | Part "Containers" below |
| 17 | **The monitoring itself is closed: Wazuh and Splunk** | **Advice.** In a study, the AI attacker used the monitoring as a weapon in 3 of 4 experiments, because it had default passwords or no protection. It read new passwords in the logs ([study](https://arxiv.org/abs/2604.24184)) | On the server of Wazuh or Splunk: `sudo python3 tools/check_monitoring.py --passwords` must show no `FIX` and no `??`. From an ordinary computer `curl -k -m 5 https://WAZUH:9200/` must fail, and the same with 443, 55000, 8000 and 8089 | Part "The monitoring itself" below |

**Do 3, 6, 7, 16 and 17 this week: they need no new software.** Hospitals, energy, water: try 1, 2, 4 and 12 in watch mode or on a test system first, and never on medical devices, industrial control or the servers they need.

## Pages that leak secrets

A web page can answer a visitor who has no login with password hashes, keys or e-mail addresses. A block cannot close such a page; only the application or a closed address can. `tools/check_open_answers.py` asks a website like a visitor without a login. It names the pages it finds that return password hashes, keys, or three or more e-mail addresses of other domains. For hashes and keys it also prints the line that closes the page.

It only reads, and it does not log in. In our training shop it named a page with the password hashes and e-mail addresses of five accounts. One line in `protect/nginx-closed-paths.conf` closed this page in nine spellings, and ordinary pages kept working. **An empty result is no proof:** it sees only the pages that it finds or that you name with `--paths`.

## Containers

```
sudo python3 tools/check_containers.py
```

It only reads the settings of the running containers (`--all`: also the stopped ones). It names each dangerous setting and says in one sentence how to repair it. It never shows variables, commands or labels, because passwords stand there. The program is one file: copy only this file to the server, not the whole kit (door 8).

| Level | What it finds |
|---|---|
| **HIGH** | `privileged`. The socket of Docker or containerd inside, also "read only". A disk of the server. A folder such as `/`, `/etc`, `/root`, `/proc` or `/var/run` that it may change. The processes of the server. Rights such as `SYS_ADMIN` |
| **MEDIUM** | Such a folder, only for reading. (`/` and `/var/run` stay HIGH: "read only" does not close the sockets in them.) The network or the shared memory of the server. Rights such as `NET_ADMIN`. seccomp or AppArmor switched off |
| **LOW** | Runs as root and can change its own files. A port open on all addresses. **Many ordinary containers have these two.** Repair the others first |
| Hint | No limit for memory or processes. Port 80 or 443 open on all addresses |

**Some programs need such a setting**, for example Falco, backup programs and container panels. Write them into a file, one line each: exact name, settings, reason. `web*` does not work, and a line without a reason stops the program. If the same container gets a second dangerous setting later, it is reported.

```
falco | privileged, docker-socket | Reads the events of the kernel. Owner: security team
```

Then run it once a day: `check_containers.py --level medium --except /etc/container-exceptions.txt`. It ends with 1 if it finds something dangerous without an exception, and with 2 if it could not check. Only root may change the file.

It does not see Kubernetes, the settings of the Docker service, and old holes in the kernel. A clean result does not mean that nobody can get out. We checked it with invented containers, written as Docker 29 writes them (165 of 165 checks right), and on a computer with 94 containers. It also asks Podman if there is no Docker: compare its first answer there with `podman inspect`.

## The monitoring itself

Wazuh and Splunk know every server and every alert, and often passwords. Run this **on their own server** (here too, copy only the one file):

```
sudo python3 tools/check_monitoring.py
sudo python3 tools/check_monitoring.py --passwords
```

1. **Who can reach it?** It shows on which addresses the ports 443, 9200, 1514, 1515 and 55000 (Wazuh), 8000, 8088, 8089 and 9997 (Splunk) listen. It does not see your firewall. So test from an ordinary computer too. Is the port closed there? Then say so: `--closed 443,9200`.
2. **Do the factory passwords still work?** Only with `--passwords`. **Only on systems of your own.** It tries one public password for each account, once. It asks this computer, or one computer that you name with `--address`. The failed logins stand in the logs, so tell your colleagues first. Wazuh 5 makes random passwords at the installation ([Wazuh](https://documentation.wazuh.com/current/user-manual/user-administration/password-management.html)). Wazuh 4 has [public ones](https://documentation.wazuh.com/4.14/user-manual/api/securing-api.html), and [other ones in Docker](https://documentation.wazuh.com/4.14/deployment-options/docker/changing-default-password.html): add `--setup docker`. Splunk before 7.1 [had one too](https://docs.splunk.com/Documentation/Splunk/7.0.1/Security/Secureyouradminaccount).
3. **Is the certificate check switched off somewhere?** It looks for `curl -k`, `verification_mode: none`, `sslVerifyServerCert = false` and similar settings in files about the monitoring. It shows the file and the line number, never the line.

A factory password worked, and strangers could reach the port? Treat the system as broken into.

The program was checked against a stand-in server that answers like Wazuh and Splunk (123 of 123 checks right). `??` means that it could not find out: then look yourself.

## Questions for your developers and suppliers

Some of these doors open with an ordinary customer account that anyone can make, and no default password. A firewall can close such a door for a while, but only the application can repair it. Ask for a written answer, and try each one with two test accounts:

| # | Question | What to check | Test, and what must happen |
|---|---|---|---|
| A | **Can a user read the data of others by changing a number in the address?** | If the application does not check this, it answers "200, everything is fine" for the record of another customer, and no log looks wrong. The owner check of this kit refuses it for the pages that you name (door 15). The best check is in the application | Log in as test user 1 and open an entry of your own, such as `/orders/17`. Log in as test user 2 and open the same address: it must be refused |
| B | **Can a new user choose its own role at sign-up?** | A sign-up must ignore a field `role` that the user sends. The sign-up of our training shop accepted it, so we closed that in front of the application | Send a sign-up with an extra field such as `"role":"admin"`. The new account must be an ordinary one |
| C | **Can a password be changed without the old one?** | A change without the old password must be refused. After we closed it in front of the application, 17 of 17 tries were refused | Send the change without the old password while logged in: it must be refused |
| D | **Does a list show more than its reader needs?** | A list must return only the reader's own entries; check every list as an ordinary user | Open every list as an ordinary user. It must hold only this user's entries |

If you find one of these: repair the application first, then search the old logs for one login that opened many different numbers.

**Refusals must count.** The block by behaviour counts every "403" answer to a program, five in 10 minutes, and cuts it off at the fifth refusal.

## What this list cannot do

Doors 1 to 15 come from one kind of attacker and one application, so the numbers are not a rate of stopped attacks. A stolen session of a real user, or a flaw that looks like ordinary use, can pass every line. For example, someone who logs in with a customer's right password and writes a product review in that name is doing what an ordinary customer does. Only the application can prevent such things: **it must check for every request whether this user may do that.**
