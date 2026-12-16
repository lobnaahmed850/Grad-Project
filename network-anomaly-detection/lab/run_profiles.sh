#!/usr/bin/env bash
# Run any capture script once per link profile, so benign AND attack traffic are recorded
# under the same network conditions (otherwise link timing becomes a shortcut).
# Each run's prefix gets the profile name: <prefix>_lan, <prefix>_wan, <prefix>_slow.
# Usage: ./run_profiles.sh <script> <prefix> [script args...]
#   e.g. ./run_profiles.sh attacks/port_scan.sh run1
#        ./run_profiles.sh benign/capture_benign.sh benign 50 4
set -euo pipefail
cd "$(dirname "$0")"
script="$1"; prefix="$2"; shift 2
profiles=("lan 250us 100mbit" "wan 2ms 50mbit" "slow 10ms 10mbit")
for p in "${profiles[@]}"; do
  read -r label delay rate <<< "$p"
  echo "===== profile $label: $delay, $rate ====="
  entrypoints/set_link.sh "$delay" "$rate" > /dev/null
  "./$script" "${prefix}_${label}" "$@"
done
entrypoints/set_link.sh 250us 100mbit > /dev/null
