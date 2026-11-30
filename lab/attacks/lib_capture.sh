#!/usr/bin/env bash
# Shared capture plumbing for lab/attacks/*.sh. Source this first — it moves the shell into
# lab/ (where docker-compose.yml lives) so every `docker compose` call below just works,
# regardless of what directory you ran the script from.
cd "$(dirname "${BASH_SOURCE[0]}")/.."

compose="docker compose"
filter='(tcp or udp) and net 10.10.10.0/24'

init_capture() {
  iface=$($compose exec -T capture sh -c "ip -o -4 addr show | awk '/10\.10\.10\.2/ {print \$2}'")
}
start_capture() {
  $compose exec -d -T capture tcpdump -i "$iface" -U -s 128 -w "/captures/$1.pcap" "$filter"
  sleep 2
}
stop_capture() {
  $compose exec -T capture pkill -INT tcpdump || true
  sleep 1
  $compose exec -T capture chown "$(id -u):$(id -g)" "/captures/$1.pcap"
  ls -la "captures/$1.pcap"
}