#!/usr/bin/env bash  
# Large benign capture: every client (Alpine and Debian, on all three LANs) runs normal  
# traffic toward all three servers, recorded through attacks/lib_capture.sh exactly like the  
# attacks (capture sidecar on r1's servers-facing interface, full packets, offload checked).  
# lan_b and lan_c flows cross the shaped core links; lan_a flows are routed at r1.  
# Usage: benign/capture_benign_multi.sh <name> [activities per worker] [workers per pair]  
#   -> writes lab/captures/<name>.pcap  
set -euo pipefail  
source "$(dirname "$0")/../attacks/lib_capture.sh"  
name="$1"  
activities="${2:-300}"  
workers="${3:-2}"  
BACKGROUND=0   # this whole capture is benign; no extra background generator  
init_capture
param label BENIGN
  
start_capture "$name"  
for _ in $(seq "$workers"); do  
  for src in "${benign_clients[@]}"; do  
    for peer in "${benign_peers[@]}"; do  
      register_actor "captures/$name.actors.txt" "$src" BENIGN "$peer"  
      $compose exec -T "$src" benign_traffic.sh "$peer" "$activities" &  
    done  
  done  
done  
wait  
sleep 1  
stop_capture "$name"  