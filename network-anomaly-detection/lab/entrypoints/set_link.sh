#!/usr/bin/env bash  
# Make the lab's links behave like real ones. Run this after every "docker compose up".  
#   1. Turn off segmentation offload everywhere. Otherwise virtual interfaces merge packets,  
#      and captures show "packets" of 50 KB that would never appear on a real network.  
#   2. Give the core transit links (r1-r2 and r1-r3) a realistic delay and speed.  
#   3. Shape lan_a the same way: its traffic to the servers is routed at r1 and never crosses
#      the core, so unshaped it ran at ~700 Mbit/s and floods from "attacker" overran tcpdump.
#      One shaped hop each way, like lan_b/c: r1's lan_a interface (servers -> lan_a) and each
#      lan_a host's own interface (lan_a -> servers).
# Usage: lab/set_link.sh [delay] [rate]     Default: 250us each way, 100mbit  
set -euo pipefail  
cd "$(dirname "$0")"  
delay="${1:-250us}"  
rate="${2:-100mbit}"  
  
for service in server-a server-b server-c attacker attacker-b attacker-c client-a1 client-a2 client-a3 client-b1 client-b2 client-c1 client-c2 capture r2-tools r3-tools; do  
  docker compose exec -T "$service" sh -c '  
    for iface in $(ip -o link show | awk -F": " "\$2 != \"lo\" {print \$2}" | cut -d@ -f1); do  
      ethtool -K "$iface" tso off gso off gro off 2>/dev/null || true  
    done'  
done  
  
# Shape the core-facing interface of each router. capture shares r1's netns (10.10.2.2),  
# r2-tools shares r2's (10.10.2.3), r3-tools shares r3's (10.10.2.4).  
for pair in capture:10.10.2.2 r2-tools:10.10.2.3 r3-tools:10.10.2.4; do  
  service="${pair%%:*}"  
  address="${pair##*:}"  
  iface=$(docker compose exec -T "$service" sh -c "ip -o -4 addr show | grep ' ${address}/' | awk '{print \$2}' | cut -d@ -f1")  
  [ -n "$iface" ] || { echo "ERROR: no iface with $address on $service"; exit 1; }  
  docker compose exec -T "$service" tc qdisc replace dev "$iface" root netem delay "$delay" rate "$rate"  
  docker compose exec -T "$service" tc qdisc show dev "$iface"  
done

# lan_a: r1's lan_a-facing interface (10.10.1.2, via capture) and each lan_a host's eth0.
iface=$(docker compose exec -T capture sh -c "ip -o -4 addr show | grep ' 10.10.1.2/' | awk '{print \$2}' | cut -d@ -f1")
[ -n "$iface" ] || { echo "ERROR: no iface with 10.10.1.2 on capture"; exit 1; }
docker compose exec -T capture tc qdisc replace dev "$iface" root netem delay "$delay" rate "$rate"
docker compose exec -T capture tc qdisc show dev "$iface"
for service in attacker client-a1 client-a2 client-a3; do
  docker compose exec -T "$service" tc qdisc replace dev eth0 root netem delay "$delay" rate "$rate"
done
docker compose exec -T attacker tc qdisc show dev eth0
