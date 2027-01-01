# Did somebody change my website?

Attackers of 2026 stay for weeks in online shops. One line in a JavaScript file sends every card number to them. In one public report the thieves gave the changed files their **old time** back, so "changed today" found nothing, and a cron job wrote the code back every two minutes.

`tools/check_site_files.py` looks at the **content** of the files. It only reads, needs no installation, and sends nothing anywhere.

## Look now

```
python3 tools/check_site_files.py /var/www/shop
```

It finds code that hides itself, web shells, programs in pictures, programs in folders for uploads, and settings that make pictures programs.

- **ATTACK:** look at once. In 45,894 clean files (WordPress, WooCommerce, three more plugins, JavaScript programs): no such alarm.
- **LOOK:** read it. In the same files: 11, nearly all of them big scripts of plugins and tools that handle cards and hidden texts.
- **Nothing found is no proof.** A good thief uses new words. So do the next step too.

## Watch every day

**1. Right after an update of the website,** when you trust the files, save them:

```
python3 tools/check_site_files.py /var/www/shop --skip var/cache --save shop.sums
```

`--skip` leaves out a folder that changes all the time. **Keep the file `shop.sums` on another computer,** or at least where the web server cannot write: whoever changes your shop can change this file too.

**2. Compare every day.** As root, in `/etc/cron.d/ai-site-files` (no dot in the name):

```
17 4 * * * root /usr/bin/python3 /opt/ai-defence-kit/tools/check_site_files.py /var/www/shop --compare /root/shop.sums --syslog >/dev/null
```

It reports new, changed and gone files, and links. A changed file with its old time is an ATTACK. New pictures and documents in a folder for uploads are ordinary work: they are searched for hidden programs, but not reported as new.

**3. The alert.** `--syslog` writes one line into the log of the system. The rules of this kit for Wazuh 4, Wazuh 5 and Splunk read it: "Website files: a hidden change, a web shell or code that steals cards" (high) and "Website files are new, changed or gone" (medium). If it could not read everything, or if it stopped, the alert is "Watchdog: a block system on a server needs a person" with the words `site-files`: then look at once, because an attacker can cause this.

**Test it once:** add an empty line to one script, run the job by hand, and look for the alert. Then save the files again.

## After an alert

`protect/playbook.md` has a row for both alerts. First: **close the payment page and keep a copy of the files.** Look for a cron job that writes the code back (alert "Start entry added or changed").

## Limits

- It sees files, not the database. Some shops keep scripts in the database (Magento: the settings for header and footer). Look there by hand.
- A script that your page loads from another company is not on your server. Write down which ones you use, and allow only these with a Content-Security-Policy.
- An attacker with root can change this program too. So run it from another computer over a read-only copy, if you can.
- It takes about a minute for 25,000 files. It stops after 30 minutes and says so (`--minutes`). Files above 200 MB are named, but not read.

Test: `python3 tests/test_check_site_files.py`, 48 checks. Source of the thieves' methods: [Gambit Security, September 2026](https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company).
