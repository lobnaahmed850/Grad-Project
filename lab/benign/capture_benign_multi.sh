#!/usr/bin/env bash
# Generate normal traffic from clients on all three LANs toward the server farm  
# (10.10.10.0/24) and capture it on r1's servers-facing interface. lan_b and lan_c  
# flows cross the core link; lan_a flows are routed at r1. More sources and workers  
# than capture_benign.sh, for a large, diverse normal set.
# Usage: lab/capture_benign_multi.sh <name> [activities per worker] [workers per source]
# Writes lab/captures/<name>.pcap
set -euo pipefail
cd "$(dirname "$0")"
name="$1"
activities="${2:-300}"
workers="${3:-2}"
compose="docker compose"
# Keep only traffic between the lab subnets (drops core and host-bridge multicast).
# filter='(tcp or udp) and (src net 10.10.1.0/24 or src net 10.10.10.0/24 or src net 10.10.4.0/24) and (dst net 10.10.1.0/24 or dst net 10.10.10.0/24 or dst net 10.10.4.0/24)'
filter='(tcp or udp) and (net 10.10.10.0/24)'  

iface=$($compose exec -T capture sh -c "ip -o -4 addr show | awk '/10\.10\.10\.2/ {print \$2}'")
$compose exec -d -T capture tcpdump -i "$iface" -U -s 128 -w "/captures/$name.pcap" "$filter"
sleep 1

# Sources on each subnet reach servers on the other two, so flows cross the monitored link.
for _ in $(seq "$workers"); do  
  # lan_a clients → all three servers  
  for src in client-a1 client-a2; do  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.10 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.11 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.12 "$activities" &  
  done  
  # lan_b client → all three servers (crosses r2 → r1)  
  for src in client-b1; do  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.10 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.11 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.12 "$activities" &  
  done  
  # lan_c client → all three servers (crosses r3 → r1)  
  for src in client-c1; do  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.10 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.11 "$activities" &  
    $compose exec -T "$src" benign_traffic.sh 10.10.10.12 "$activities" &  
  done  
done  
wait  
  
sleep 1  
$compose exec -T capture pkill -INT tcpdump  
sleep 1  
$compose exec -T capture chown "$(id -u):$(id -g)" "/captures/$name.pcap"  
ls -la "captures/$name.pcap"  