# Was my server attacked? One command

You need no Wazuh, no Splunk and no installation. The program reads log files that you already have, and answers in plain words:

```
python3 tools/check_logs.py /var/log/nginx
```

It works with Python 3.10 or newer, on Linux, Windows and macOS. It changes nothing and sends nothing anywhere. Copy the logs to your own computer if you do not want to run it on the server.

An answer looks like this:

```
Read 940 requests. From 2026-12-09 05:21 to 2026-12-09 05:24 UTC.

1. SOMEBODY PROBABLY GOT IN: 172.22.0.3, 938 requests, 2026-12-09 05:21 to 2026-12-09 05:24
   - HTTP responses looked like successful logins: 3 times
   - Attack payload sent by a scripting client: 482 times
   - Attack text in a web address was not refused: 400 times
   - Application broke at a quote mark: probably a hole for database attacks: 91 times
   - Script client read files that are usually not public: 32 times
   - Program read a list of users: 2 times
   - Got files that nobody should get: /ftp/incident-support.kdbx
   - Behaves like a program that adapts: it reads the answers, changes its requests and tries again
   What it got (answer 200). Look at these first: /ftp/incident-support.kdbx (3246 bytes), /api/Users (6059 bytes), /ftp/announcement_encrypted.md (369237 bytes), /ftp...
   Signs of an AI agent, no proof: several kinds of programs from one address: Python, curl
   First check: Answer code and size. Our own scanner?
   What to do: Short block. Fix the input
```

## What it reads

| Log | Where it often stands |
|---|---|
| Web server: nginx, Apache, IIS, Caddy, Traefik, also in the logs of Docker and Kubernetes | `/var/log/nginx`, `/var/log/apache2`, `C:\inetpub\logs\LogFiles` |
| Logins over SSH | `/var/log/auth.log`, `/var/log/secure` |
| Typed commands | `.bash_history` in the home folders |
| AWS CloudTrail, audit log of Kubernetes, Azure key vault and activity log | The files that you export |
| Falco, alerts of Suricata, the JSON web log of this kit | See `install.md` |

Packed files (`.gz`, `.bz2`, `.xz`) and whole folders work too. Examples:

```
python3 tools/check_logs.py /var/log/nginx /var/log/auth.log --days 7
python3 tools/check_logs.py cloudtrail/ --json > answer.json
python3 tools/check_logs.py /var/log/apache2 --ignore 192.0.2.10,198.51.100.0/24
```

`--ignore` leaves out your own scanner, your monitoring and your office. `--ignore-path /images/resize.php` leaves out a program of your own in a folder for pictures. `--all` also shows single weak signs.

Web and SSH counts are scoped to each log family and to the site or host when the format provides it. A file and its conventional rotations in the same folder share their scope. Keep exports for different environments in different folders. Findings in `--json` include source, site and sampled evidence references. Check the original records to establish authentication or data access.

## What the words mean

| Word | Meaning | What you do |
|---|---|---|
| **SOMEBODY PROBABLY GOT IN** | A web shell answered, a login worked after many wrong ones or after an attack, or a stolen key took several steps of an attack | Today. Save evidence first: `protect/playbook.md`, section 4 |
| **ATTACK** | Several clear signs | Verify the listed responses against the application logs. Close confirmed exposures |
| **LOOK AT THIS** | One sign. Often a scanner that tries every server on the internet, or an office with many logins | Read the first check. Mostly no hurry |
| **NOT EVERYTHING COULD BE READ** | The program names each file and the first line that it does not understand. An attack there would not be seen | Give it this log in another form, or start it with `sudo` |

The program ends with 3, 2, 1 or 0, so you can run it every night with cron and send yourself a message. 1 also comes when it could not read a part, and 4 when it could read nothing.

## How we tested

| Log | Answer |
|---|---|
| Two recorded attacks with ARTEX | Both: somebody probably got in |
| Eight recorded attacks on a training website by several attackers | All eight: somebody probably got in, with the right addresses |
| Two scans with Nuclei and one with Nikto | All three: attack |
| 20 recorded honest visits and two people who only looked around | Nothing |
| Made logs of ordinary websites: an office, a mobile app, Nextcloud, Moodle, Jetpack, a search engine, monitoring | Never more than "look at this" |
| Four real websites with 12.97 million requests in up to 504 days | 105 addresses "attack", 49 "look at this", 1 "got in": it guessed 675,000 passwords, and then one login looked successful |
| CloudTrail of a real break-in, published by ThreatDefence | Eight keys and servers of the attacker, one key of the people who answered the attack, and no employee |

Five million lines need about one and a half minutes on a fast computer.

## Limits

- **"Nothing found" is no proof.** A web log does not hold what somebody sent in a form. An attacker with root can change a log.
- **A visitor writes into your log.** The program shows no signs that steer a terminal, and it does not trust an address that a visitor can write (`X-Forwarded-For`). But if your proxy passes such an address on without a check, the log itself is wrong.
- **It cannot prove that an AI attacked.** It shows signs, and a person with a script can look the same.
- **All visitors have one address?** Then your log shows your own proxy. The program says so, and it cannot name an attacker. Let the web server write the real address.
- **Guesses from many addresses,** a few from each, look like ordinary mistakes here. The counting alarms of this kit see more: `install-wazuh5.md`, `install-splunk.md`.
- It looks at a log once. To get an alarm at the moment of the attack you need the rest of this kit: `install.md`.
