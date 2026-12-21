#!/usr/bin/env bash
# Collect the capture sessions listed in sessions/plan.csv, in file order.
#
# The plan fixes, for every session, the one thing that varies for its attack family (tool,
# mode or scan technique), the link profile, background traffic and the dataset role. The role
# (train / calibration / test) and split_group (test-seen / test-unseen / unseen-class) are
# decided here, before any data exists, so results can never influence the split. Settings that
# the plan leaves open are randomized inside each script, with the seed saved in <name>.params.
#
# Sessions whose pcap already exists are skipped, so an interrupted run can be resumed.
# A session that fails is logged in captures/collect_status.csv and the run continues.
# Afterwards sessions/build_manifest.sh writes sessions/manifest.csv.
#
# Usage: ./collect_sessions.sh [plan.csv] [session_id ...]
#   With session ids, only those rows run (e.g. ./collect_sessions.sh sessions/plan.csv sess_bf01).
set -uo pipefail
set -f   # no filename globbing: plan values such as URL_PATH=/index.html?q=RAND contain "?"
cd "$(dirname "$0")"

plan="${1:-sessions/plan.csv}"
shift || true
only=" $* "
status="captures/collect_status.csv"
pause_s="${PAUSE_S:-10}"   # lets lingering connections close before the next capture starts

link_args() {
  case "$1" in
    lan)  echo "250us 100mbit" ;;
    wan)  echo "2ms 50mbit" ;;
    slow) echo "10ms 10mbit" ;;
    *)    echo "unknown link profile '$1'" >&2; return 1 ;;
  esac
}

[ -f "$plan" ] || { echo "ERROR: plan $plan not found" >&2; exit 1; }
mkdir -p captures
[ -f "$status" ] || echo "session_id,family,status,started,finished" > "$status"

ran=0 failed=0 skipped=0
while IFS=, read -r -u 3 sid family script args envs link bg role group tool variant protocol; do
  [ "$sid" = session_id ] && continue        # header
  [ -n "$sid" ] || continue
  if [ "$only" != "  " ] && [[ "$only" != *" $sid "* ]]; then continue; fi
  if compgen -G "captures/${sid}.pcap" > /dev/null || compgen -G "captures/${sid}_*.pcap" > /dev/null; then
    echo "skip $sid (pcap exists)"; skipped=$((skipped + 1)); continue
  fi

  echo
  echo "=== $sid  $family  $variant  link=$link background=$bg role=$role/$group ==="
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # shellcheck disable=SC2046  # link args and plan env/args are deliberately word-split
  if entrypoints/set_link.sh $(link_args "$link") > /dev/null < /dev/null \
     && env BACKGROUND="$bg" $envs "./$script" "$sid" $args < /dev/null; then
    result=ok; ran=$((ran + 1))
  else
    result=failed; failed=$((failed + 1))
    echo "!!! $sid FAILED; continuing with the next session" >&2
  fi
  echo "$sid,$family,$result,$started,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$status"
  sleep "$pause_s"
done 3< "$plan"   # fd 3, so docker compose exec in the scripts cannot read the plan from stdin

entrypoints/set_link.sh 250us 100mbit > /dev/null
sessions/build_manifest.sh
echo
echo "finished: $ran ok, $failed failed, $skipped skipped (see $status)"
