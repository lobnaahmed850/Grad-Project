#!/usr/bin/env bash
# Collect a balanced set of capture sessions. Each session gets:
#   - the next link profile in rotation (lan / wan / slow), for benign and attack alike;
#   - background benign traffic on every other attack session (per-actor labels make it safe);
#   - its own random settings from the script it runs (seed saved in <name>.params).
# Sessions whose pcap already exists are skipped, so an interrupted run can be resumed.
# Afterwards run sessions/build_manifest.sh to write sessions/manifest.csv.
# Usage: ./collect_sessions.sh
set -euo pipefail
cd "$(dirname "$0")"

profiles=("250us 100mbit" "2ms 50mbit" "10ms 10mbit")
n=0
run_session() {
  local sid="sess_$1"; shift
  local profile="${profiles[$((n % 3))]}" bg=$(( (n / 3) % 2 ))
  n=$((n + 1))
  if compgen -G "captures/${sid}*.pcap" > /dev/null; then echo "skip $sid (exists)"; return; fi
  echo "=== $sid: $* (link=$profile background=$bg) ==="
  entrypoints/set_link.sh $profile > /dev/null
  BACKGROUND="$bg" "./$1" "$sid" "${@:2}"
}

# Benign: both capture styles, every link profile.
for i in 01 02 03 04 05 06; do run_session "b$i" benign/capture_benign.sh 60 4; done
for i in 07 08 09; do run_session "b$i" benign/capture_benign_multi.sh 40 1; done

# Attacks: every family, several runs each, settings randomized inside each script.
for i in 01 02 03 04 05 06; do run_session "scan$i" attacks/port_scan.sh; done
for s in ssh ftp postgres smb; do for i in 1 2; do run_session "bf_${s}$i" attacks/brute_force.sh "$s"; done; done
for t in curl-new curl-keepalive wrk ab siege h2load; do run_session "http_$t" attacks/http_flood.sh "$t"; done
export SOURCES=3   # DDoS: the same flood from all three attackers (one per LAN)
for i in 1 2 3; do run_session "ddos$i" attacks/http_flood.sh; done
unset SOURCES
for m in H B R X; do for i in 1 2; do run_session "slow_${m}$i" attacks/slow_dos.sh "$m"; done; done
for t in syn udp; do for i in 1 2; do run_session "l4_${t}$i" attacks/l4_flood.sh "$t"; done; done
for i in 1 2 3 4; do run_session "hb$i" attacks/heartbleed.sh; done

entrypoints/set_link.sh 250us 100mbit > /dev/null
sessions/build_manifest.sh
