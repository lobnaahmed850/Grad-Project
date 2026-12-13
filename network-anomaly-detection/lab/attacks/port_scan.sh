# PortScan: nmap SYN scan over 10,000 ports against server-b (files.corp.lab, 10.10.10.11),
# from the attacker container, captured on r1's servers-facing interface.
# Isolated lab only: internal networks, the lab's own container as the target, bounded scan
# (fixed port range, --host-timeout caps the worst case).
# Usage: lab/attacks/port_scan.sh <prefix> -> writes lab/captures/<prefix>_scan.pcap
set -euo pipefail
source "$(dirname "$0")/lib_capture.sh"
prefix="$1"
victim=10.10.10.11
init_capture
pick_attacker

echo "== PortScan: nmap SYN scan over 10,000 ports =="
start_capture "${prefix}_scan"
$compose exec -T "$attacker" nmap -sS -p1-10000 --host-timeout 120s -T4 "$victim" || true
stop_capture "${prefix}_scan"

echo "done: lab/captures/${prefix}_scan.pcap"  