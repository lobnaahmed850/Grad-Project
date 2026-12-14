#!/usr/bin/env bash  
# Build sessions/manifest.csv from captures/sess_*.pcap + *.actors.txt + *.link.txt  
cd "$(dirname "$0")/.."  
  
out="sessions/manifest.csv"  
echo "session_id,label,attacker,attacker_ip,benign_actors,timestamp,link_profile" > "$out"  
  
for pcap in captures/sess_*.pcap; do  
  base="${pcap%.pcap}"  
  sid="$(basename "$base")"  
  actors_file="${base}.actors.txt"  
  link_file="${base}.link.txt"  
  
  # label from filename suffix  
  label=$(echo "$sid" | sed -E 's/^sess_[a-z]+[0-9]*[ab]?_?//; s/^sess_[a-z0-9]+$/BENIGN/' | tr 'a-z' 'A-Z')  
  [ -z "$label" ] && label="BENIGN"  
  
  attacker="" attacker_ip="" benign=""  
  
  if [ -f "$actors_file" ]; then  
    # column 3 is the role: ATTACK or BENIGN  
    attacker=$(awk '$3=="ATTACK"{print $1}' "$actors_file" | sort -u | paste -sd';')  
    attacker_ip=$(awk '$3=="ATTACK"{print $2}' "$actors_file" | sort -u | paste -sd';')  
    benign=$(awk '$3=="BENIGN"{print $2}' "$actors_file" | sort -u | paste -sd';')  
  else  
    # pure-benign session: no actors file — extract client IPs from the pcap  
    benign=$(sudo tcpdump -nn -r "$pcap" 2>/dev/null | awk '{print $3}' | cut -d. -f1-4 | grep -E '^10\.10\.(1|3|4)\.' | sort -u | paste -sd';')  
  fi  
  
  # link profile recorded at capture time by record_link_profile()  
  profile=""  
  if [ -f "$link_file" ]; then  
    profile=$(grep -m1 -oE 'delay [0-9a-z]+ rate [0-9a-zA-Z]+' "$link_file" | tr ' ' '_')  
  fi  
  
  ts=$(date -r "$pcap" -Iseconds)  
  echo "$sid,$label,$attacker,$attacker_ip,$benign,$ts,$profile" >> "$out"  
done  
  
echo "wrote $out ($(($(wc -l < "$out") - 1)) sessions)"  