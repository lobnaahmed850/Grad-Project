#!/usr/bin/env bash
# Shared capture plumbing for lab/attacks/*.sh and lab/benign/capture_*.sh. Source this first:
# it moves the shell into lab/ (where docker-compose.yml lives) so every `docker compose` call
# works regardless of the directory you ran the script from.
#
# Every capture <name> produces, in captures/:
#   <name>.pcap         full packets from r1's servers-facing interface
#   <name>.actors.txt   ground truth, one line per container: "<container> <ip> <ATTACK|BENIGN>"
#   <name>.link.txt     the netem settings active on each core link during the capture
#   <name>.params       label, seed and every randomized setting, so a run can be repeated
cd "$(dirname "${BASH_SOURCE[0]}")/.."

compose="docker compose"
filter='(tcp or udp) and net 10.10.10.0/24'

# ---- Randomized settings (step 5) -------------------------------------------------------
# Each run draws its settings from SEED, which is printed and saved, so SEED=<n> repeats a run.
# The helpers set a variable by name rather than echoing, because a $(subshell) reseeds RANDOM.
SEED="${SEED:-$(( $(date +%s%N) % 32768 ))}"
RANDOM=$SEED
pick() { local _v=$1; shift; printf -v "$_v" '%s' "${@:RANDOM % $# + 1:1}"; }   # pick var a b c
rint() { printf -v "$1" '%d' $(( $2 + RANDOM % ($3 - $2 + 1) )); }              # rint var lo hi
servers=(10.10.10.10 10.10.10.11 10.10.10.12)

run_params=()
param() { run_params+=("$1=$2"); echo "  $1=$2"; }   # record one setting for <name>.params
save_params() {
  { echo "capture=$1"; echo "seed=$SEED"; echo "background=${BACKGROUND:-0}"
    echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; printf '%s\n' "${run_params[@]}"; } > "captures/$1.params"
}

# ---- Capture ----------------------------------------------------------------------------
init_capture() {
  iface=$($compose exec -T capture sh -c "ip -o -4 addr show | grep ' 10\.10\.10\.2/' | awk '{print \$2}' | cut -d@ -f1")
  [ -n "$iface" ] || { echo "ERROR: r1 servers-facing interface (10.10.10.2) not found" >&2; exit 1; }
  # Offload merges packets into fake >1500-byte frames; refuse to capture until set_link.sh has run.
  if $compose exec -T capture ethtool -k "$iface" | grep -qE '^(tcp-segmentation|generic-segmentation|generic-receive)-offload: on'; then
    echo "ERROR: offload is on for $iface; run entrypoints/set_link.sh first" >&2
    exit 1
  fi
}

start_capture() {
  # -B 262144: 256 MB kernel ring and buffered writes (no -U), so floods of ~50k packets/s are
  # not dropped before tcpdump can write them.
  # -s0: save whole packets. A truncated snapshot makes the flow decoder drop every packet
  # larger than the snapshot, leaving only header-only packets in the features.
  : > "captures/$1.actors.txt"
  # tcpdump's stderr goes to <name>.tcpdump.log: on exit it prints how many packets the kernel
  # dropped, which stop_capture saves into <name>.params as capture_dropped_packets.
  $compose exec -d -T capture sh -c "exec tcpdump -i '$iface' -B 262144 -s0 -w '/captures/$1.pcap' '$filter' 2> '/captures/$1.tcpdump.log'"
  if [ -n "${attacker:-}" ]; then
    register_actor "captures/$1.actors.txt" "$attacker" ATTACK
  fi
  record_link_profile "$1"
  sleep 2
  start_background "$1"
}

stop_capture() {
  stop_background
  $compose exec -T capture pkill -INT tcpdump || true
  sleep 2   # tcpdump writes its packet statistics to stderr as it exits
  $compose exec -T capture chown "$(id -u):$(id -g)" "/captures/$1.pcap" "/captures/$1.tcpdump.log" || true
  local log="captures/$1.tcpdump.log" dropped dropped_if
  # "|| true": a missing line must not abort the attack scripts, which run under set -e/pipefail.
  dropped=$(grep -oE '^[0-9]+ packets dropped by kernel' "$log" 2>/dev/null | awk '{print $1}' || true)
  dropped_if=$(grep -oE '^[0-9]+ packets dropped by interface' "$log" 2>/dev/null | awk '{print $1}' || true)
  # "unknown" (no statistics line) must never be read as 0: the manifest builder rejects it.
  param capture_dropped_packets "${dropped:-unknown}"
  param capture_dropped_by_interface "${dropped_if:-0}"
  save_params "$1"
  ls -la "captures/$1.pcap"
}

# ---- Actors -----------------------------------------------------------------------------
# One attacker per LAN, chosen at random so attacks cross the shaped core links as often as
# benign traffic does. ATTACKER=<service> fixes it.
attackers=(attacker attacker-b attacker-c)
pick_attacker() {
  attacker="${ATTACKER:-${attackers[RANDOM % ${#attackers[@]}]}}"
  echo "  attacker for this run: $attacker"
}

# Optional benign traffic during an attack (BACKGROUND=1), so attack captures aren't unnaturally
# quiet. Each background client is registered as BENIGN, so labels come from IPs, not file names.
benign_clients=(client-a1 client-a2 client-a3 client-b1 client-b2 client-c1 client-c2)
benign_peers=(web.corp.lab files.corp.lab db.corp.lab)
start_background() {
  [ "${BACKGROUND:-0}" = 1 ] || return 0
  local i c p idx
  local pool=("${benign_clients[@]}")   # copy; remove picks so no client repeats
  for i in 1 2 3; do
    [ ${#pool[@]} -gt 0 ] || break
    idx=$((RANDOM % ${#pool[@]}))
    c="${pool[$idx]}"
    pool=("${pool[@]:0:$idx}" "${pool[@]:$((idx+1))}")
    p="${benign_peers[RANDOM % ${#benign_peers[@]}]}"
    $compose exec -d -T "$c" benign_traffic.sh "$p" 100000
    register_actor "captures/$1.actors.txt" "$c" BENIGN
    echo "  background benign: $c -> $p"
  done
}

stop_background() {
  [ "${BACKGROUND:-0}" = 1 ] || return 0
  local c
  # Kill the generator and the transfers it started (a running download would otherwise leak
  # unlabelled traffic into the next capture). Clients run nothing else, so this is safe.
  for c in "${benign_clients[@]}"; do
    # Two execs: a shell whose own command line contains "benign_traffic.sh" would be killed by pkill -f.
    $compose exec -T "$c" pkill -f benign_traffic.sh >/dev/null 2>&1 || true
    $compose exec -T "$c" sh -c 'for p in curl ssh ssh-keyscan smbclient psql dig nslookup; do pkill -x "$p"; done' >/dev/null 2>&1 || true
  done
  sleep 2   # let the killed connections' FIN/RST land in this capture, not the next
}

# Append a ground-truth line to the session's actors file.
# Usage: register_actor <actors_file> <container> <ROLE>   (ROLE = ATTACK or BENIGN)
register_actor() {
  local file="$1" c="$2" role="$3" ip
  ip=$($compose exec -T "$c" hostname -i 2>/dev/null | awk '{print $1}' | tr -d ' \r')
  echo "$c $ip $role" >> "$file"
}

# Record the netem profile on each core link. The shaped interface is found by its IP, because
# Docker does not number interfaces in compose order (it is not always eth0).
record_link_profile() {
  local f="captures/$1.link.txt" pair s a i
  : > "$f"
  for pair in capture:10.10.2.2 r2-tools:10.10.2.3 r3-tools:10.10.2.4; do
    s="${pair%%:*}"; a="${pair##*:}"
    i=$($compose exec -T "$s" sh -c "ip -o -4 addr show | grep ' ${a}/' | awk '{print \$2}' | cut -d@ -f1")
    [ -n "$i" ] && { $compose exec -T "$s" tc qdisc show dev "$i" 2>/dev/null | grep -m1 netem >> "$f" || true; }
  done
}
