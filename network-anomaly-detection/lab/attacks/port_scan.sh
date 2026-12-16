#!/usr/bin/env bash
# Port scan with randomized technique, so the model learns "scanning" rather than one nmap run.
# Per run it picks: tool (nmap or masscan), scan type (SYN, connect, ACK, FIN, NULL, Xmas, UDP,
# version), speed (nmap -T2 slow to -T5 fast, or masscan 100-10,000 packets/s), port set, and
# target (one server, or a sweep across the server segment). Fix any choice with the env vars
# below, e.g. SCANNER=nmap STYPE=-sS TIMING=2 attacks/port_scan.sh run1.
# Source: a random attacker container (lan_a/b/c). Captured on r1's servers-facing interface.
# Isolated lab only: lab servers as targets, every scan bounded by --host-timeout or timeout.
# Usage: attacks/port_scan.sh <prefix> -> captures/<prefix>_scan.pcap (+ .params)
set -euo pipefail
source "$(dirname "$0")/lib_capture.sh"
prefix="$1"
name="${prefix}_scan"
init_capture
pick_attacker
param label PORT_SCAN

pick scanner nmap nmap nmap masscan; scanner="${SCANNER:-$scanner}"
pick target_mode single single sweep; target_mode="${TARGET_MODE:-$target_mode}"
pick victim "${servers[@]}"
if [ "$target_mode" = sweep ]; then targets="10.10.10.1-60"; else targets="$victim"; fi

if [ "$scanner" = nmap ]; then
  pick stype -sS -sS -sT -sA -sF -sN -sX -sU -sV; stype="${STYPE:-$stype}"
  pick timing 2 3 4 4 5; timing="${TIMING:-$timing}"
  case "$stype" in
    -sU) pick ports "--top-ports 20" "--top-ports 50" "--top-ports 100" ;;
    -sV) pick ports "--top-ports 20" "--top-ports 50" ;;
    *)   if [ "$timing" -le 2 ]; then pick ports "--top-ports 50" "--top-ports 100"
         else pick ports "--top-ports 100" "--top-ports 1000" "-p1-10000" "-p-"; fi ;;
  esac
  param tool nmap; param scan_type "$stype"; param timing "T$timing"; param ports "$ports"
  param target_mode "$target_mode"; param targets "$targets"
  cmd="timeout 300 nmap $stype -T$timing $ports --max-retries 1 --host-timeout 240s $targets"
else
  pick rate 100 500 2000 10000; rate="${RATE:-$rate}"
  pick ports 1-1000 1-10000 0-65535
  param tool masscan; param rate "$rate"; param ports "$ports"
  param target_mode "$target_mode"; param targets "$targets"
  cmd="timeout 240 masscan -p$ports --rate $rate --wait 3 --router-ip \$GATEWAY $targets"
fi

echo "== PortScan: $cmd =="
start_capture "$name"
$compose exec -T "$attacker" sh -c "$cmd" || true
stop_capture "$name"
echo "done: captures/$name.pcap"
