#!/usr/bin/bash
# Real test: fail2ban, nftables and a second computer as the visitor. Closed network, no internet.
docker image inspect aisoc-target:1 >/dev/null 2>&1 || { echo "NOT TESTED: the image aisoc-target:1 is not here. It is not in the package, see docs/tested-with.md, Can you repeat our tests?"; exit 2; }
cd "$(/usr/bin/dirname "$0")"; P=aixtest-keep; N=$P-net; bad=0; clean() { docker rm -f $P-s $P-c $P-l >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; }; trap clean EXIT; clean
docker network create --internal --subnet 10.231.91.0/24 $N >/dev/null; docker run -d --name $P-s --network $N --ip 10.231.91.10 --cap-add NET_ADMIN --memory 200m -v "$PWD:/k:ro" -v "${F2B:-$PWD/../fail2ban}:/f:ro" aisoc-target:1 bash /k/server.sh >/dev/null; docker run -d --name $P-c --network $N --ip 10.231.91.20 --memory 64m aisoc-target:1 sleep 600 >/dev/null
s() { docker exec $P-s "$@"; }; open_() { docker exec $P-c curl -s -m 2 -o /dev/null http://10.231.91.10:8080/ && echo open || echo blocked; }
is() { [ "$2" = "$3" ] && echo "PASS  $1" || { echo "FAIL  $1: expected $3, got $2"; bad=1; }; }; log() { s grep -c "ai-block-keeper $1 " /logs/keeper.log; }
late() { l() { docker exec $P-l "$@"; }; docker run -d --name $P-l --network none --cap-add NET_ADMIN --memory 200m -v "$PWD:/k:ro" -v "${F2B:-$PWD/../fail2ban}:/f:ro" aisoc-target:1 bash /k/server.sh >/dev/null  # a block that the keeper finds late, and that ends in the ordinary way
  for i in {1..40}; do l fail2ban-client status ai-test >/dev/null 2>&1 && break; sleep 0.5; done; l pkill -f 'ai-block-keeper.py run'; l fail2ban-client set ai-test bantime 30 >/dev/null; l fail2ban-client set logtarget /tmp/other.log >/dev/null
  l sh -c 'echo "bad 192.0.2.79" >> /logs/t.log'; sleep 19; docker exec -d $P-l python3 /k/ai-block-keeper.py run --log /logs/fail2ban.log --out /logs/keeper.log --state /var/lib/k --jail-time ai-test=30; sleep 4; l fail2ban-client set logtarget /logs/fail2ban.log >/dev/null; sleep 12
  is "block found late: held" "$(l grep -c ' held address=192.0.2.79 ' /logs/keeper.log)" 1; is "fail2ban has ended it in the ordinary way" "$(l grep -c '\[ai-test\] Unban 192.0.2.79' /logs/fail2ban.log)" 1; is "ordinary end of a late block: no alarm lifted-early" "$(l grep -c lifted-early /logs/keeper.log)" 0; }
OUT=$(mktemp); late > "$OUT" 2>&1 & LATE=$!
for i in {1..40}; do s fail2ban-client status ai-test >/dev/null 2>&1 && [ "$(open_)" = open ] && break; sleep 0.5; done
is "before the attack the visitor gets in" "$(open_)" open
s sh -c 'echo "bad 10.231.91.20" >> /logs/watch.log'; sleep 5; is "watch mode: fail2ban writes Ban" "$(s grep -c '\[ai-watch\] Ban 10.231.91.20' /logs/fail2ban.log)" 1; is "WATCH MODE: the visitor is NOT blocked" "$(open_)" open; is "the log says so" "$(log not-held)" 1
s sh -c 'echo "bad 10.231.91.20" >> /logs/t.log'; sleep 4; is "blocked after the attack" "$(open_)" blocked; is "the keeper holds it" "$(log held)" 1
s fail2ban-client unban --all >/dev/null; sleep 2; is "fail2ban itself has forgotten the block" "$(s fail2ban-client status ai-test | grep -c 'Banned IP list:.*10.231')" 0
is "UNBAN --ALL: still blocked" "$(open_)" blocked; is "the keeper leaves SSH (port 22) open" "$(docker exec $P-c curl -s -m 2 -o /dev/null http://10.231.91.10:22/ && echo open || echo blocked)" open; is "alarm line lifted-all" "$(log lifted-all)" 1; is "alarm line lifted-early" "$(log lifted-early)" 1
for i in 1 2 3 4 5; do s fail2ban-client unban --all >/dev/null; sleep 1; done; is "five more times: still blocked" "$(open_)" blocked; is "but no flood of lines" "$(log lifted-all)" 1
s nft delete table inet ai_block_keeper; sleep 2; is "table deleted: blocked again" "$(open_)" blocked; is "alarm line repaired" "$(log repaired)" 1
s nft flush set inet ai_block_keeper v4; sleep 2; is "address taken out: blocked again" "$(open_)" blocked
s pkill -f 'ai-block-keeper.py run'; sleep 1; is "keeper stopped: the block stays in the kernel" "$(open_)" blocked
docker exec -d $P-s python3 /k/ai-block-keeper.py run --log /logs/fail2ban.log --out /logs/keeper.log --state /var/lib/k; sleep 2; is "after its restart it still knows the address" "$(s python3 /k/ai-block-keeper.py list --state /var/lib/k | grep -c '10.231.91.20')" 1
s python3 /k/ai-block-keeper.py release 10.231.91.20 --state /var/lib/k >/dev/null; sleep 2; is "a person releases it: open" "$(open_)" open; is "the release is in the log" "$(log released)" 1
s sh -c 'echo "bad 10.231.91.20" >> /logs/t.log'; sleep 4; is "second attack: held for 20 minutes" "$(s grep -c 'seconds=1200 block_number=2' /logs/keeper.log)" 1
s sh -c 'echo "bad 192.0.2.50" >> /logs/again.log'; sleep 3; is "jail with 4 hours keeps its 4 hours" "$(s grep -c 'address=192.0.2.50 jail=ai-agents-again seconds=14400' /logs/keeper.log)" 1
s sh -c 'echo "bad 192.0.2.51" >> /logs/t.log'; sleep 3; s sh -c 'echo "bad 192.0.2.51" >> /logs/again.log'; sleep 3; is "blocked for 10 minutes, then for 4 hours by another jail: the keeper takes the 4 hours" "$(s grep -c ' longer address=192.0.2.51 jail=ai-agents-again seconds=14400 block_number=1 until=' /logs/keeper.log)" 1
s pkill -f 'ai-block-keeper.py run'; s sh -c 'echo "bad 192.0.2.60" >> /logs/t.log'; sleep 3; docker exec -d $P-s python3 /k/ai-block-keeper.py run --log /logs/fail2ban.log --out /logs/keeper.log --state /var/lib/k; sleep 2
is "block made while the keeper was off: taken over" "$(s python3 /k/ai-block-keeper.py list --state /var/lib/k | grep -c 192.0.2.60)" 1; is "the released address is not held twice" "$(s grep -c ' held address=10.231.91.20 jail=ai-test' /logs/keeper.log)" 2
s pkill -f 'ai-block-keeper.py run'; docker exec -d $P-s python3 /k/ai-block-keeper.py run --log /logs/fail2ban.log --out /logs/keeper.log --state /var/lib/k --open-ports ""; sleep 2; s fail2ban-client unban --all >/dev/null; sleep 1
is "--open-ports \"\": the keeper closes port 22 too" "$(docker exec $P-c curl -s -m 2 -o /dev/null http://10.231.91.10:22/ && echo open || echo blocked)" blocked
is "two restarts and unban --all later: 4 hours in the kernel" "$(s nft list set inet ai_block_keeper v4 | tr ',' '\n' | grep -c '192.0.2.51 .*expires 3h5')" 1; is "it was one block, and one change" "$(s grep -cE ' (held|longer) address=192.0.2.51 ' /logs/keeper.log)" 2
s fail2ban-client set logtarget /tmp/other.log >/dev/null; s sh -c 'echo "bad 192.0.2.77" >> /logs/t.log'; sleep 6; is "log sent to another file: the block is held all the same" "$(s grep -c ' held address=192.0.2.77 ' /logs/keeper.log)" 1; is "and an alarm says so" "$(s grep -c ' failed .*192.0.2.77.*another file' /logs/keeper.log)" 1
s sh -c 'echo "bad 192.0.2.78" >> /logs/watch.log'; sleep 4; is "watch mode without a log: nobody is held" "$(s grep -c '192.0.2.78' /logs/keeper.log)" 0; s fail2ban-client set logtarget /logs/fail2ban.log >/dev/null
s sh -c 'for i in $(seq 25); do echo "bad 198.51.100.$i"; done >> /logs/fuse.log'; sleep 7; n=$(s grep -c 'jail=ai-fuse seconds' /logs/keeper.log); is "fuse of 20 addresses: not more than 20 held" "$([ $n -ge 15 ] && [ $n -le 20 ] && echo yes || echo "$n")" yes
wait $LATE; cat "$OUT"; grep -q FAIL "$OUT" && bad=1; [ "$(grep -c PASS "$OUT")" = 3 ] || bad=1; rm -f "$OUT"
s grep -v "198.51.100" /logs/keeper.log; [ $bad = 0 ] && echo "ALL PASS" || { echo "NOT PASSED"; exit 1; }
