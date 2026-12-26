# The server of test.sh, in a container
[ -e /.dockerenv ] || [ -e /run/.containerenv ] || { echo 'STOPPED: only for a test container. On a real server this script overwrites programs and settings' >&2; exit 1; }
useradd -u 1500 -m person; useradd -u 1001 -m deploy; useradd -u 900 -M service 2>/dev/null; mkdir -p /srv/w /run/sshd; echo ok > /srv/w/index.html
for p in 80 443 3000 8088; do python3 -c "
import http.server,socket,functools
class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6
S(('::',$p),functools.partial(http.server.SimpleHTTPRequestHandler,directory='/srv/w')).serve_forever()" >/dev/null 2>&1 & done
ssh-keygen -q -t ed25519 -N '' -f /root/k; mkdir -p /home/person/.ssh; cp /root/k.pub /home/person/.ssh/authorized_keys; chown -R person /home/person/.ssh; chmod 700 /home/person/.ssh; ssh-keygen -A >/dev/null; usermod -p '*' person
/usr/sbin/sshd -f /dev/null -o Port=2222 -o AllowTcpForwarding=yes -o PubkeyAuthentication=yes; sleep 1.5
IP=$(hostname -I | awk '{print $1}')
as() { runuser -u $1 -- curl -gs -m 2 -o /dev/null -w '%{http_code}' "$2"; }
is() { [ "$2" = "$3" ] && echo "PASS  $1" || { echo "FAIL  $1: expected $3, got $2"; }; }
tun() { ssh -q -o StrictHostKeyChecking=no -i /root/k -p 2222 -f -N -L $1:$2 person@127.0.0.1; sleep .5; curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:$1/; }
is "before: an ordinary account gets in" "$(as person http://127.0.0.1:443/)" 200; is "before: through an SSH tunnel too" "$(tun 9001 127.0.0.1:443)" 200
nft -c -f /k/nftables-local.nft && nft -f /k/nftables-local.nft && nft -f /k/nftables-local.nft && echo "PASS  loads, also twice" || echo "FAIL load"
for u in http://127.0.0.1:443/ http://127.0.0.1:80/ http://127.0.0.1:3000/ http://$IP:443/ http://127.9.9.9:443/ "http://[::1]:443/" "http://[::ffff:127.0.0.1]:443/"; do is "refused for an ordinary account: $u" "$(as person "$u")" 000; done
is "refused through a new SSH tunnel" "$(tun 9002 127.0.0.1:443)" 000; is "refused through a tunnel to the own address" "$(tun 9003 $IP:443)" 000
is "another port still works for the account" "$(as person http://127.0.0.1:8088/)" 200; is "root works" "$(as root http://127.0.0.1:443/)" 200; is "a system service works" "$(as service http://127.0.0.1:443/)" 200; is "nobody (nginx) works" "$(as nobody http://127.0.0.1:3000/)" 200
is "a normal account like deploy is refused" "$(as deploy http://127.0.0.1:443/)" 000; nft add element inet local_guard allowed '{ 1001 }'; is "deploy works after it is in allowed" "$(as deploy http://127.0.0.1:443/)" 200; is "person is still refused" "$(as person http://127.0.0.1:443/)" 000
nft list chain inet local_guard refuse | grep counter; touch /tmp/ready; sleep 6; nft delete table inet local_guard; is "after removing: open again" "$(as person http://127.0.0.1:443/)" 200; echo END
