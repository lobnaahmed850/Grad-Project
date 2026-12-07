#!/usr/bin/env bash  
set -euo pipefail  
cd "$(dirname "$0")/.."  
name="$1"  
activities="${2:-20}"  
workers="${3:-2}"  
compose="docker compose"  
  
BR=$(ip -o -4 addr show | awk '/inet 10\.10\.10\.1\// {print $2}')  
[ -n "$BR" ] || { echo "ERROR: servers bridge not found"; exit 1; }  
  
sudo -v  
sudo tcpdump -Z root -i "$BR" -nn -U -s0 -w "captures/$name.pcap" '(tcp or udp) and net 10.10.10.0/24' &  
TCPDUMP_PID=$!  
sleep 2  
  
for _ in $(seq "$workers"); do  
  $compose exec -T client-a1 benign_traffic.sh web.corp.lab "$activities" &  
  $compose exec -T client-b1 benign_traffic.sh files.corp.lab "$activities" &  
done  
wait  
  
sleep 1  
sudo kill -INT "$TCPDUMP_PID" 2>/dev/null || true  
sleep 1  
sudo chown "$(id -u):$(id -g)" "captures/$name.pcap" 2>/dev/null || true  
ls -la "captures/$name.pcap"  