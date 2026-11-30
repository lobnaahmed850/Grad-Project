#!/usr/bin/env bash  
# Generate normal traffic from lab clients toward the server farm and capture it on r1's  
# servers-facing interface — the same vantage point the other capture scripts use.  
# The filter keeps only traffic to/from the servers segment, which excludes multicast  
# and other noise on the interface.  
# Usage: lab/capture_benign.sh <name> [activities per worker] [workers per client]  
# Writes lab/captures/<name>.pcap  
set -euo pipefail  
cd "$(dirname "$0")"  
name="$1"  
activities="${2:-20}"  
workers="${3:-2}"  
compose="docker compose"  
  
iface=$($compose exec -T capture sh -c "ip -o -4 addr show | awk '/10\.10\.10\.2/ {print \$2}'")  
$compose exec -d -T capture tcpdump -i "$iface" -U -s 128 -w "/captures/$name.pcap" \  
  '(tcp or udp) and net 10.10.10.0/24'  
sleep 1  
  
for _ in $(seq "$workers"); do  
  $compose exec -T client-a1 benign_traffic.sh 10.10.10.10 "$activities" &  
  $compose exec -T client-b1 benign_traffic.sh 10.10.10.11 "$activities" &  
done  
wait  
  
sleep 1  
$compose exec -T capture pkill -INT tcpdump  
sleep 1  
$compose exec -T capture chown "$(id -u):$(id -g)" "/captures/$name.pcap"  
ls -la "captures/$name.pcap"  