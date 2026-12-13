#!/usr/bin/env bash
# Shared capture plumbing for lab/attacks/*.sh. Source this first — it moves the shell into
# lab/ (where docker-compose.yml lives) so every `docker compose` call below just works,
# regardless of what directory you ran the script from.
cd "$(dirname "${BASH_SOURCE[0]}")/.."

compose="docker compose"
filter='(tcp or udp) and net 10.10.10.0/24'

init_capture() {
  iface=$($compose exec -T capture sh -c "ip -o -4 addr show | awk '/10\.10\.10\.2/ {print \$2}'")
  [ -n "$iface" ] || { echo "ERROR: r1 servers-facing interface (10.10.10.2) not found" >&2; exit 1; }
  # Offload merges packets into fake >1500-byte frames; refuse to capture until set_link.sh has run.
  if $compose exec -T capture ethtool -k "$iface" \
       | grep -qE '^(tcp-segmentation|generic-segmentation|generic-receive)-offload: on'; then
    echo "ERROR: offload is on for $iface; run entrypoints/set_link.sh first" >&2
    exit 1
  fi
}
start_capture() {
  # -s0: save whole packets. A truncated snapshot makes the flow decoder drop every packet
  # larger than the snapshot, leaving only header-only packets in the features.
  $compose exec -d -T capture tcpdump -i "$iface" -U -s0 -w "/captures/$1.pcap" "$filter"
  sleep 2
  start_background
}
# Pick the attacking container for this run: one per LAN, chosen at random so attacks cross
# the shaped core links as often as benign traffic does. ATTACKER=<service> fixes it.
attackers=(attacker attacker-b attacker-c)
pick_attacker() {
  attacker="${ATTACKER:-${attackers[RANDOM % ${#attackers[@]}]}}"
  echo "  attacker for this run: $attacker"
}

# Optional benign traffic during an attack (BACKGROUND=1), so attack captures aren't
# unnaturally quiet. Off by default: background flows share the pcap, so labels must then
# come from the attacker's IP, not the file name.
benign_clients=(client-a1 client-a2 client-a3 client-b1 client-b2 client-c1 client-c2)
benign_peers=(web.corp.lab files.corp.lab db.corp.lab)
start_background() {
  [ "${BACKGROUND:-0}" = 1 ] || return 0
  local i c p
  for i in 1 2 3; do
    c="${benign_clients[RANDOM % ${#benign_clients[@]}]}"
    p="${benign_peers[RANDOM % ${#benign_peers[@]}]}"
    $compose exec -d -T "$c" benign_traffic.sh "$p" 100000
    echo "  background benign: $c -> $p"
  done
}
stop_background() {
  [ "${BACKGROUND:-0}" = 1 ] || return 0
  local c
  for c in "${benign_clients[@]}"; do
    $compose exec -T "$c" pkill -f benign_traffic.sh >/dev/null 2>&1 || true
  done
}

stop_capture() {
  stop_background
  $compose exec -T capture pkill -INT tcpdump || true
  sleep 1
  $compose exec -T capture chown "$(id -u):$(id -g)" "/captures/$1.pcap"
  ls -la "captures/$1.pcap"
}