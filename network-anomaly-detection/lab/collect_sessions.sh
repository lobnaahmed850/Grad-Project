#!/usr/bin/env bash  
set -euo pipefail  
cd "$(dirname "$0")"  
mkdir -p sessions  
  
run_session() {  
  local sid="$1" label="$2" attacker="$3" bg="$4" link="$5"; shift 5  
  echo "=== $sid: $label (attacker=$attacker bg=$bg link=$link) ==="  
  ./entrypoints/set_link.sh ${link%:*} ${link#*:}   # e.g. "250us:100mbit"  
  ATTACKER="$attacker" BACKGROUND="$bg" "$@" "sessions/$sid"  
  # manifest  
  cat > "sessions/${sid}.json" <<EOF  
{"session_id":"$sid","label":"$label","attacker":"$attacker",  
 "background_benign":$([ "$bg" = 1 ] && echo true || echo false),  
 "link_profile":"$link","captured_at":"$(date -Iseconds)",  
 "command":"$*"}  
EOF  
}  
  
# examples of matrix rows:  
run_session s001 BENIGN     ""         0 250us:100mbit ./benign/capture_benign.sh  
run_session s002 BENIGN     ""         0 2ms:50mbit    ./benign/capture_benign_multi.sh  
run_session s010 PORT_SCAN  attacker-b 1 250us:100mbit ./attacks/port_scan.sh  
run_session s011 PORT_SCAN  attacker-c 0 10ms:10mbit   ./attacks/port_scan.sh  
run_session s020 HULK       attacker   1 250us:100mbit ./attacks/hulk.sh  
run_session s030 HEARTBLEED attacker-b 0 250us:100mbit ./attacks/heartbleed.sh  
# ... fill in the rest of the matrix  