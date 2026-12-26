# The server of test.sh, in a container
[ -e /.dockerenv ] || [ -e /run/.containerenv ] || { echo 'STOPPED: only for a test container. On a real server this script overwrites programs and settings' >&2; exit 1; }
mkdir -p /logs; : > /logs/t.log; : > /logs/again.log; : > /logs/watch.log; : > /logs/fuse.log; cp /f/action-ai-agents-nftables.conf /etc/fail2ban/action.d/ai-agents-nftables.conf; : > /logs/fail2ban.log; rm -f /etc/fail2ban/jail.d/*
printf '[Definition]\nfailregex = ^bad <HOST>$\ndatepattern = {NONE}\n' > /etc/fail2ban/filter.d/ai-t.conf
printf '[DEFAULT]\nbackend = polling\n[ai-test]\nenabled = true\nfilter = ai-t\nlogpath = /logs/t.log\nmaxretry = 1\nfindtime = 10m\nbantime = 10m\nbanaction = nftables[type=allports]\n[ai-watch]\nenabled = true\nfilter = ai-t\nlogpath = /logs/watch.log\nmaxretry = 1\naction =\n[ai-fuse]\nenabled = true\nfilter = ai-t\nlogpath = /logs/fuse.log\nmaxretry = 1\nbantime = 10m\naction = ai-agents-nftables[max=20]\n[ai-agents-again]\nenabled = true\nfilter = ai-t\nlogpath = /logs/again.log\nmaxretry = 1\nfindtime = 10m\nbantime = 4h\nbanaction = nftables[type=allports]\n' > /etc/fail2ban/jail.d/t.conf
python3 -m http.server 8080 -d /srv >/dev/null 2>&1 &
python3 -m http.server 22 -d /srv >/dev/null 2>&1 &
python3 /k/ai-block-keeper.py run --log /logs/fail2ban.log --out /logs/keeper.log --state /var/lib/k &
exec fail2ban-server -xf --logtarget /logs/fail2ban.log start
