#!/usr/bin/env bash
# Heartbleed: nmap's built-in ssl-heartbleed NSE script against victim-tls (CVE-2014-0160,
# 10.10.10.30) -- a dedicated purpose-built vulnerable-TLS service, since the real server-a
# nginx runs a current, patched OpenSSL and isn't actually vulnerable. From the attacker
# container, captured on r1's servers-facing interface.
# Isolated lab only: internal networks, the lab's own container as the target. This is a
# detection probe, not an exploit -- it reports vulnerable/not, it doesn't extract memory.
# Usage: lab/attacks/heartbleed.sh <prefix> -> writes lab/captures/<prefix>_heartbleed.pcap
set -euo pipefail
source "$(dirname "$0")/lib_capture.sh"
prefix="$1"
victim=10.10.10.30
init_capture

echo "== Heartbleed: nmap --script ssl-heartbleed against victim-tls:443 =="
start_capture "${prefix}_heartbleed"
$compose exec -T attacker nmap -p443 --script ssl-heartbleed "$victim" || true
stop_capture "${prefix}_heartbleed"

echo "done: lab/captures/${prefix}_heartbleed.pcap"