#!/bin/bash
# Test of protect/nftables-local.nft in a container: accounts, own addresses, IPv6, SSH tunnels, access from outside. About 15 seconds.
# Needs Docker and an image with the name aisoc-target:1. It is not in the package: see docs/tested-with.md, "Can you repeat our tests?"
docker image inspect aisoc-target:1 >/dev/null 2>&1 || { echo "NOT TESTED: the image aisoc-target:1 is not here. It is not in the package, see docs/tested-with.md, Can you repeat our tests?"; exit 2; }
cd "$(dirname "$0")" || exit 1; N=aixtest-local; docker rm -f $N >/dev/null 2>&1; T=$(mktemp -d); cp inside.sh ../../protect/nftables-local.nft "$T"; trap 'docker rm -f $N >/dev/null 2>&1; rm -r "$T"' EXIT
docker run -d --name $N --memory 300m --cap-add NET_ADMIN --entrypoint bash -v "$T:/k:ro" aisoc-target:1 /k/inside.sh >/dev/null || exit 1
for _ in $(seq 60); do docker exec $N test -e /tmp/ready 2>/dev/null && break; sleep .5; done
A=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $N); C=$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://$A:443/"); [ "$C" = 200 ] && O="PASS  from outside the website works" || O="FAIL  from outside: $C"
for _ in $(seq 30); do docker logs $N 2>&1 | grep -q END && break; sleep .5; done
R=$( { docker logs $N 2>&1; echo "$O"; } | grep -E "^(PASS|FAIL)"); echo "$R"; n=$(grep -c ^PASS <<<"$R"); [ "$n" = 21 ] && ! grep -q ^FAIL <<<"$R" && echo "ALL PASS ($n)" || { echo "NOT PASSED ($n of 21)"; exit 1; }
