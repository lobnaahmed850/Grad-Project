#!/usr/bin/env bash  
# Benign capture: each worker picks a random client (any LAN, Alpine or Debian) and a random  
# server, recorded at the same point and with the same settings as the attack captures  
# (capture sidecar on r1's servers-facing interface, full packets), so recording method,  
# source LAN and OS can't separate benign from attack.  
# Usage: benign/capture_benign.sh <name> [activities per worker] [workers]  
#   -> writes lab/captures/<name>.pcap  
set -euo pipefail  
source "$(dirname "$0")/../attacks/lib_capture.sh"  
name="$1"  
activities="${2:-20}"  
workers="${3:-4}"  
BACKGROUND=0  
init_capture
param label BENIGN
  
start_capture "$name"  
pool=("${benign_clients[@]}")  
for _ in $(seq "$workers"); do  
  [ ${#pool[@]} -gt 0 ] || break  
  idx=$((RANDOM % ${#pool[@]}))  
  src="${pool[$idx]}"  
  pool=("${pool[@]:0:$idx}" "${pool[@]:$((idx+1))}")  
  peer="${benign_peers[RANDOM % ${#benign_peers[@]}]}"  
  register_actor "captures/${name}.actors.txt" "$src" BENIGN  
  echo "  $src -> $peer"  
  $compose exec -T "$src" benign_traffic.sh "$peer" "$activities" &   # not -d: `wait` below must wait for it
done   
wait  
sleep 1  
stop_capture "$name"  