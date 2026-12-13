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

start_capture "$name"
for _ in $(seq "$workers"); do
  src="${benign_clients[RANDOM % ${#benign_clients[@]}]}"
  peer="${benign_peers[RANDOM % ${#benign_peers[@]}]}"
  echo "  $src -> $peer"
  $compose exec -T "$src" benign_traffic.sh "$peer" "$activities" &
done
wait
sleep 1
stop_capture "$name"
