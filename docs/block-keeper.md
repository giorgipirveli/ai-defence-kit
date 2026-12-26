# Block keeper: a block that holds

A block only helps if it stays. `fail2ban-client unban --all` can empty the whole block list of fail2ban in one command. The block keeper holds every block anyway, in a table of its own.

The block keeper is a small program next to fail2ban:

- It reads the log of fail2ban. Every address that fail2ban **really blocks with nftables** also goes into its own table.
- It also looks into the kernel once a second. So a block is held even if fail2ban suddenly writes its log to another file.
- In watch mode it blocks nobody. fail2ban writes "Ban" there too, so the keeper looks into the kernel before it holds an address.
- `fail2ban-client unban` does not touch this table. The block lasts its full time.
- Somebody lifts a block, changes the table or stops fail2ban: it writes a line for your alerts.
- A blocked address goes on all the same: it writes a line too, at most one an hour for each address.

## Read this first

| It does not | What to do |
|---|---|
| **Stop an attacker with administrator rights (root).** Root can stop the program and delete the table | Block on **another machine** too: firewall, router or load balancer. Send its log away at once |
| **Work behind a proxy, load balancer or CDN.** All visitors have the same address there, so one block shuts out everybody | Do not install it there |
| **Stop an attacker who has an SSH password and calls the website from the server itself**, also through an SSH tunnel. Such requests have the address of the server, and that is never blocked | Load `protect/nftables-local.nft`. Ordinary accounts then cannot call the website from inside. Change the password |
| Protect a container from someone who may use Docker on the host | Only administrators may use Docker |
| Stop an attacker who changes the address, with the defaults. With IPv6 this is easy: each address is held alone, not the whole network | The web firewall and the closed folders must refuse the attack too. The option `--networks` holds a whole network for a limited time: "One attacker with many addresses" below |

A held address can reach nothing on this server **except SSH (port 22)**, and open connections stop. SSH stays open so that a wrong block does not lock out your administrators. If SSH has another port, set `--open-ports`. Put the addresses of your administrators into `--never` as well.

## Install (Debian, Ubuntu, Red Hat family)

You need fail2ban with its own log file, nftables and Python 3. As root:

1. Check the log file. The answer must be `/var/log/fail2ban.log`, otherwise use `--log`. The file must belong to root.

```
fail2ban-client get logtarget
ls -l /var/log/fail2ban.log
```

2. Copy the program:

```
install -m 755 protect/block-keeper/ai-block-keeper.py /usr/local/sbin/ai-block-keeper
```

3. Write `/etc/systemd/system/ai-block-keeper.service`. **Change the last address after `--never`** to the network of your administrators. Leave the first two: `ai-block on` tests with them, and without them each test raises a false high alert:

```
[Unit]
Description=Hold the blocks of fail2ban in an own nftables table
After=nftables.service fail2ban.service

[Service]
ExecStart=/usr/bin/python3 -I /usr/local/sbin/ai-block-keeper run --never 203.0.113.0/24,2001:db8::/32,192.0.2.10/32
Restart=always
RestartSec=2
StateDirectory=ai-block-keeper
StateDirectoryMode=0700
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

4. Start it and look:

```
systemctl daemon-reload && systemctl enable --now ai-block-keeper
systemctl status ai-block-keeper
cat /var/log/ai-block-keeper.log
nft list table inet ai_block_keeper
```

The log must show `started`, and the table must have two `drop` lines.

**Tested:** this service file with real systemd, nftables and fail2ban on Debian 13, Ubuntu 24.04 and Rocky Linux 9, and on Rocky Linux 9.8 with SELinux in a virtual machine (`python3 tests/test_systems.py --system ubuntu`). Try it on a test server first.

5. The log grows slowly. Rotate it like your other logs, for example in `/etc/logrotate.d/ai-block-keeper`. No restart is needed, because the program opens the file again for every line.

```
/var/log/ai-block-keeper.log {
  weekly
  rotate 12
  missingok
  notifempty
}
```

## Options of `run`

| Option | Default | Meaning |
|---|---|---|
| `--bantime` | 600 | Seconds that a first block is held. Use the `bantime` of your filters |
| `--longest` | 3600 | The doubling for repeated blocks stops here |
| `--jail-time` | `ai-agents-again=14400,ai-agents-waf-slow=14400` | Filters with another block time, as `NAME=SECONDS,NAME=SECONDS`. They keep their own time, also above `--longest` |
| `--still-trying` | 3000 | From this number of packets in 10 minutes on, the log says that a held address goes on. `0`: never |
| `--guard-allow-list` | off | Take an entry that nobody approved out of the allow list of fail2ban again. See "Guard the allow list" |
| `--allowed` | empty | Addresses and networks that may stand in the allow list, besides those that you approved, with commas between them |
| `--open-ports` | `22` | Ports that stay open for a held address, with commas between them. `--open-ports ""` closes everything |
| `--never` | the two test networks of `ai-block` | Networks that are never held, with commas between them. Write the network address: `10.20.0.0/16`, not `10.20.0.7/16`, or the program does not start. Your own list replaces the default: name the two test networks `203.0.113.0/24,2001:db8::/32` again |
| `--networks` | `off` | `watch` or `hold`: "One attacker with many addresses" below. Its other options stand there too |
| `--log` | `/var/log/fail2ban.log` | The log of fail2ban |
| `--out` | `/var/log/ai-block-keeper.log` | Its own log |
| `--state` | `/var/lib/ai-block-keeper` | Its memory, so that a restart keeps the blocks. Only root can read it: an attacker with an account must not see who is blocked, and for how long. With another folder, `list` and `release` need the same option |

**A second block within a day lasts twice as long**, a third one four times as long, up to `--longest`. With the defaults: 10, 20, 40, 60 minutes.

**Two filters block the same address?** The block that ends later counts. The held time never gets shorter. The address stays in the kernel the whole time, also while the keeper writes the new end.

**Give it the block time of every filter that is different.** The keeper cannot read it from the log. `ai-agents-again` and `ai-agents-waf-slow` of this kit (four hours) are already set. If you write your own `--jail-time`, name these two again. For your own filters use `--jail-time`. Otherwise the keeper holds only its own 10 to 60 minutes, and lifting the block after that is not reported.

It holds the blocks of **every** filter that blocks with nftables (set `addr-set-FILTER`), also `sshd`. It does **not** hold blocks made with iptables or inside nginx, and it takes over only single addresses: no networks and no names of users. Only fail2ban holds those. At its start it reads the last 4 MB of the log and takes over blocks that are still running. A block that a person released stays free.

## One attacker with many addresses

An attacker who was blocked comes back from new addresses and sends a few requests from each. Every limit counts for one address, so each new address starts at zero. Often the addresses lie in one network. With `--networks` the keeper counts **different addresses of one network** (/24 for IPv4, /64 for IPv6) that were blocked, or that sent one sign of an attack. When there are four in 30 minutes, it holds the whole network for one hour.

**Read this before you switch it on: honest neighbours are shut out too.** A /24 has 256 addresses, and other people can use them:

| Who shares the network | What happens |
|---|---|
| Customers of a mobile or home internet provider | Everybody in this network gets no answer for an hour |
| A big office, a hospital or a university with several addresses | One bad program on four computers, or one attacker inside, shuts out the whole house |
| Servers of a cloud provider: monitoring, partners with an API, search engines, mail scanners that open links | They get no answer either. Somebody can also cause this on purpose: he sends links to a decoy by e-mail, and the mail scanner opens them |

That is why it is off by default, starts with a watch mode, and ends by itself. The time does not double.

**1. Install the marks.** Most of these new addresses are never blocked, because they send too little. The small jail `network-mark` writes one line for each address with **one** sign of an attack by a program: a refusal with 403, an attack text, a decoy, or a refused login. It blocks nobody by itself. It needs the filter of `behaviour-block.md`.

```
install -m 600 protect/fail2ban/jail-network-mark.conf /etc/fail2ban/jail.d/network-mark.conf
fail2ban-client -t && fail2ban-client reload
```

With the web firewall of this kit, change the log file first: the top of the jail file says how. Programs that write a web or e-mail address into their name (crawlers) are not marked for a 403 or a decoy.

**2. Watch, two weeks or longer.** Add `--networks watch` to the line `ExecStart`, then `systemctl daemon-reload && systemctl restart ai-block-keeper`. Nothing is blocked. The log says what would happen:

```
grep network-watch /var/log/ai-block-keeper.log
```

Look at each network: who owns it (`whois`), and who else visited you from there that day? Put every network that you need into `--network-never`: offices, partners, monitoring, your mail scanner, and the search engines that must read your site.

**3. Hold.** Change `watch` to `hold`. Each line `network-held` raises an alert of the level medium. Look at it on the same day.

| Option | Default | Meaning |
|---|---|---|
| `--networks` | `off` | `watch`: only write it down. `hold`: hold the network |
| `--network-addresses` | 4 | So many different addresses, 2 to 200 |
| `--network-window` | 1800 | In so many seconds |
| `--network-time` | 3600 | The network is held for so many seconds. At most one day |
| `--network-max` | 20 | Not more networks at the same time, for IPv4 and IPv6 each. Above it: one line `failed`, and no new network is held. Then it is a very large attack, or a fault of your own website |
| `--network-never` | the private networks | Never hold these as a whole. **Your own list replaces the default.** Name the private networks again if visitors come from there: `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7` |
| `--network-marks` | `network-mark` | Filters of fail2ban that only mark, with commas between them |

**Never held as a whole**, without any setting: a network with an address of `--never`, a network in which this server itself has an address (its gateway and its database stand there), the special networks (loopback, link-local, multicast), and `64:ff9b::/96`, `64:ff9b:1::/48` and `2001::/32`. In the last three stand visitors with IPv4 behind a translator, and all of them can lie in one /64. **Does your provider translate IPv4 to IPv6 with a network of its own? Put it into `--network-never`.**

- The ports of `--open-ports` stay open for a held network too, so SSH works. Connections that your server opens itself go on, also into a held network.
- `ai-block-keeper list` shows held networks. **The way back:** `ai-block-keeper release 198.51.100.0/24`. An address in it that was blocked alone stays blocked until you release it too.
- Release one address, and its network is still held: the command tells you so.
- A restart of the program keeps the held networks and their end. With `--networks watch` or `off` it sets all of them free at its start.
- Do not use it behind a proxy, load balancer or CDN.

**Design limits.** It counts networks, nothing else. An attacker with addresses in many networks, or in more than one /64, is not found here. For him there is the alarm "One attacker with several addresses" (`install-wazuh5.md`), which also groups by program and by account, and the web firewall and the closed folders, which refuse every address.

## Set an address free

A colleague was blocked by mistake. Both commands are needed, as root and in this order:

```
ai-block-keeper list
ai-block-keeper release 203.0.113.7
fail2ban-client unban 203.0.113.7
```

If you only use the second one, the address stays blocked and an alert comes. If it happens again, put the address into `ignoreip` of fail2ban **and** into `--never`, run `ai-block-keeper approve 203.0.113.7`, and then load fail2ban again. In this order.

## Guard the allow list

One line is enough to switch every block off: an attacker's address in the allow list of fail2ban. Anyone with root rights in the container could write a whole network into `ignoreip`, reload fail2ban and free those addresses; while that stands, no filter counts them, and only the request limits and the web firewall still refuse them. The block keeper guards the allow list against exactly this.

The block keeper now knows which entries and which filters are right. It looks once a minute, and within 5 seconds after a reload.

1. **Look at the first line.** At its first start the keeper accepts the allow list as it is, and names all entries in the line `approved`, 20 in each line. Is an address there that you do not know? Then somebody was faster than you.
2. **Your own change of the allow list:** first run `ai-block-keeper approve ENTRY` with the new address, network or name, then load fail2ban again. With `--guard-allow-list` you need this order: after the reload the entry is taken out within seconds, and a later `approve` does not see it any more. **Your own change of a filter:** load fail2ban again, then run `ai-block-keeper approve`. Without `approve` a high alert comes. That is wanted.
3. **`--guard-allow-list`** goes one step further: the keeper takes an entry that nobody approved out of the running fail2ban again. The file stays as it is, so the entry comes back with the next reload, and is taken out again. We recommend this option. It is off by default, because it also undoes a change of a colleague who forgot step 2.
4. **The keeper cannot ask fail2ban**, for example because it runs in another container? Then give it your own exceptions with `--allowed 192.0.2.10,10.20.0.0/16`. It reads the log of fail2ban and reports every other address that a filter finds and lets go.

**Two ways that this check does not see:** `ignorecommand` of a filter, and `idle on`. For the second one there is the alert "Protection switched off on a Linux server".

**The limit:** root can also run `approve` and `release`, or stop the keeper. Each of these three writes a line with an alert. So send this log to Wazuh or Splunk at once, and put the most important blocks on another machine.

## The log

One line for each event. The word after `ai-block-keeper` says what happened.

| Word | Meaning | Alert? |
|---|---|---|
| `lifted-early` | Somebody ended one block before its time. It is still held | **High** |
| `lifted-all` | The block list of fail2ban was emptied while fail2ban goes on running: `unban --all`. The blocks are still held | **High** |
| `stopped` | fail2ban was stopped, by a person or because the server restarts. fail2ban empties its lists by itself then: this is **no** `lifted-all`. Old blocks hold, new ones do not come | Medium |
| `repaired` | The table was changed or deleted, and is back | **High** |
| `failed` | The table is missing and could not be repaired, or the log cannot be read. Or fail2ban writes its log to another file. Or something unexpected happened, for example a full disk or no free memory: the program goes on and tries again. One line a day for each reason | Medium. Look at once |
| `still-trying` | A held address sends on: 3,000 packets or more in 10 minutes, all of them dropped. A program is still running there | Medium |
| `held` | A new block is held | No |
| `longer` | Another filter blocks the same address, and its block ends later. The address is held until then (`until=`, in UTC). It is no new block: `block_number` stays the same | No |
| `not-held` | fail2ban wrote "Ban" but blocks nobody: watch mode, a helper filter or a full limit | No |
| `network-held` | Several addresses of one network were blocked or marked: the whole network is held (`--networks hold`) | Medium. Look at it on the same day |
| `network-watch` | The same with `--networks watch`: it would be held, nothing was blocked | No |
| `released` | A person set an address or a network free, or the program was started with networks off with `release` | Medium |
| `allow-list` | An entry stands in the allow list of fail2ban (`ignoreip`) that nobody approved, or an address that is allowed this way matches a filter. `taken out again` or `STILL IN THE LIST` | **High**. Look at once |
| `filter-gone` | A filter that was approved has not run for a minute or longer. Or no filter runs any more, for about 3 minutes: fail2ban was stopped or killed | **High** |
| `approved` | The first start, or a person ran `approve`: all entries that count as right from now on | Medium. Read the entries |
| `started` | The program started | No |

`lifted-early`, `lifted-all`, `repaired`, `stopped` and `not-held` are written at most once a minute. `times=12` means 12 events since the last line.

**`still-trying` means: the block works, and a program does not notice it.** A person gives up. Such a program often has more than one address, so look for the same browser name, paths and accounts from other addresses.

- **Why 3,000?** A browser that was blocked by mistake must stay below it. In our test six connections at the same time, all the time, made 1,542 packets in 10 minutes. Many people behind one address can reach 3,000.
- An attacker can fake the address of the sender. So there is at most one line an hour for each address, and lines for at most 20 addresses an hour.
- It needs nftables 0.9.5 and kernel 5.7 or newer. On an older system everything else works, and the line `started` says that this word will not come.
- The line does not say what the program wanted, because its packets are dropped before anybody reads them.

**Set the log file of fail2ban in a file, not on the command line.** `fail2ban-client reload` goes back to the value in `/etc/fail2ban/fail2ban.conf`. Otherwise a reload can move the log to another file, and then the blocks no longer show in Wazuh. Write it into `/etc/fail2ban/fail2ban.d/log.conf`:

```
[Definition]
logtarget = /var/log/fail2ban.log
```

**Your own work causes alerts too:** a stop or restart of fail2ban (both rules, because fail2ban empties its list then), `systemctl reload nftables` (it deletes all tables), or an address set free the old way. Tell your analysts before.

## Alerts in Wazuh and Splunk

There are six rules:

- **"Somebody lifts the blocks of attackers"**, high: `lifted-early`, `lifted-all`, `repaired`. It needs the block keeper.
- **"Attacker allowed: somebody changed the allow list or switched off a filter"**, high: `allow-list`, `filter-gone`. It needs the block keeper.
- **"Whole network shut out: look for honest neighbours"**, medium: `network-held`. It needs the block keeper with `--networks hold`.
- **"Blocked address set free, or allow list approved, by hand"**, medium: `released`, `approved`. It needs the block keeper.
- **"Block system was emptied, stopped or has a fault"**, medium: `stopped`, `failed`, and `Flush ticket(s)` in the log of fail2ban. The last one works without the block keeper, but it shows only `unban --all`. Every ordinary stop of fail2ban writes it too, once for each filter. That is why it is only medium.
- **"Blocked address goes on: an automatic program is still running"**, medium: `still-trying`. It needs the block keeper.

| File | What the rule finds |
|---|---|
| `/var/log/ai-block-keeper.log` | The words with an alert in the table above |
| `/var/log/fail2ban.log` | `Flush ticket(s)` in a filter whose name begins with `ai-` |

**Wazuh**, on the agent of this server, in `/var/ossec/etc/ossec.conf`:

```
<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/var/log/ai-block-keeper.log</location></localfile>
<localfile><only-future-events>no</only-future-events><log_format>syslog</log_format><location>/var/log/fail2ban.log</location></localfile>
```

**Splunk**, on the forwarder. The names of index and sourcetype are examples:

```
[monitor:///var/log/ai-block-keeper.log]
index = security
sourcetype = ai_block_keeper

[monitor:///var/log/fail2ban.log]
index = security
sourcetype = fail2ban
```

Then copy the macro `ai_keeper` into `local/macros.conf` and write your index and sourcetypes in front of the search. Switch on the six searches with these names.

**What to do when one of the first two alerts comes:** ask your colleagues. If it was none of you, the attacker has administrator rights on this server. Block the address on another machine and isolate the server. Setting the block again is not enough.

## What we tested

`protect/block-keeper/test.sh` starts a server with real fail2ban and nftables, and a second computer as the visitor. It needs Docker and the test image of our lab, which is not in the package. All 35 checks passed:

- Watch mode: fail2ban writes "Ban", and the visitor is **not** blocked.
- A filter with a limit of 20 addresses: 25 attackers, not more than 20 held.
- fail2ban writes its log to another file: the block is held all the same, and the word `failed` comes.
- A block that the keeper found late ends in the ordinary way: no false alarm `lifted-early`.
- SSH stays open, and closes only with `--open-ports ""`.
- A block made while the program was off is taken over. A filter with four hours keeps its four hours.
- One filter blocks for 10 minutes, then another one blocks the same address for four hours: held for four hours, also after `unban --all` and a restart of the program.

- After `unban --all`, one time and then five more times, the visitor stays blocked. The log is not flooded.
- Table deleted, or address taken out of the table: blocked again within 2 seconds.
- The program is stopped: the block stays. After its restart it still knows the address.
- `release` sets the address free. The next block lasts 20 minutes.

`tests/test_network_hold.py --live` tests `--networks` with real nginx, fail2ban and nftables, and with the filter and the jail of this kit. An attacker has addresses in one network, a neighbour stands in the next one. All 23 checks passed:

- Three addresses with one sign each: nothing happens. The fourth one: the network is held after about one second, and four more addresses that did nothing yet get no answer. The same with IPv6.
- The neighbour network gets its pages the whole time. Port 22 stays open. The server itself can still call a computer in the held network.
- Table deleted: back within 5 seconds. Program stopped: the network stays held. After its restart it still knows it.
- `release` sets the network free, and an address that was blocked alone stays blocked. Without `release` the network is free again when its time is over.
- Watch mode writes one line and shuts out nobody. Without the option there is no table for networks.

Two more tests need no Docker and no root. They use the real nftables in an own namespace (Linux with `unshare`):

- `tests/test_keeper_survives.py`: names, networks, cut and very long lines, 24,000 random lines, sets with networks, ranges, pairs and ports, a full disk, no free memory, a damaged memory file. The program goes on, keeps its blocks and takes new ones. 68 of 68 checks.
- `tests/test_still_trying.py`: a flood of 676,124 packets while the new version takes over the table of the old one: 0 got through, and one line in the log. 21 of 21 checks.

In our lab it took over a real block during a live attack. In Wazuh 5.0.0 the alert came 34 seconds after we lifted a block of a test address.

**300 addresses at once:** all 300 were held. The program used about 6 seconds of processor time in 45 seconds, and at most 18 MB. Whole IPv6 connections and the work together with `ai-watchdog` are tested too: after `systemctl reload nftables` the keeper closed again within 1.1 to 1.7 seconds. **Do you expect many thousand addresses at the same time?** Then watch the processor time of this program first.

## Remove

```
systemctl disable --now ai-block-keeper
nft delete table inet ai_block_keeper
nft delete table inet ai_network_keeper   # only with --networks hold
rm -r /etc/systemd/system/ai-block-keeper.service /usr/local/sbin/ai-block-keeper /var/lib/ai-block-keeper
systemctl daemon-reload
```

Without the second and third line, the addresses and networks stay blocked until their time is over. If you installed the marks: remove `/etc/fail2ban/jail.d/network-mark.conf` too, then `fail2ban-client reload`.
