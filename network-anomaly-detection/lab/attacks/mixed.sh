#!/usr/bin/env bash  
# Mixed session: benign traffic from random clients + one attack, same capture.  
# Usage: mixed.sh <prefix> <attack_script> [attack args...]  
set -euo pipefail  
source "$(dirname "$0")/lib_capture.sh"  
prefix="$1"; attack_script="$2"; shift 2  
init_capture  
pick_attacker  
  
# start 3 benign workers for the whole window  
bgs=()  
for i in 1 2 3; do  
  c="${benign_clients[RANDOM % ${#benign_clients[@]}]}"  
  p="${benign_peers[RANDOM % ${#benign_peers[@]}]}"  
  $compose exec -d -T "$c" benign_traffic.sh "$p" 100000  
  bgs+=("$c")  
  echo "  benign actor: $c -> $p"  
done  
  
# run the attack body inline (not via the attack script, which would start its own capture)  
start_capture "${prefix}_mixed"  
"$attack_script" --body-only "$@" 2>/dev/null || true   # see note below  
stop_capture "${prefix}_mixed"  
  
printf 'benign_actors=%s\nattacker=%s\n' "${bgs[*]}" "$attacker" > "captures/${prefix}_mixed.actors.txt"  