#!/bin/sh  
# Normal traffic to a lab server, by name: HTTPS browsing, downloads, API calls,  
# DNS lookups and SSH. Usage: benign_traffic.sh <peer name> <activities>  
# Peers are names like web.corp.lab — resolution goes through the lab DNS  
# (10.10.10.53 via /etc/resolv.conf).  
peer="$1"  
activities="$2"  
base="https://$peer"  
sizes="300 800 1500 3000 6000 12000 25000 50000 100000 200000 500000 1000000 2000000 5000000 10000000 20000000"  
  
random_int() {  
    echo $(( $(od -An -N4 -tu4 /dev/urandom) % $1 ))  
}  
  
pause() {  
    case "$(random_int 10)" in  
        0) sleep "$((1 + $(random_int 4)))" ;;  
        *) sleep "0.$((1 + $(random_int 9)))" ;;  
    esac  
}  
  
browse() {  
    set -- -sk -o /dev/null "$base/index.html"  
    count=$((3 + $(random_int 6)))  
    while [ "$count" -gt 0 ]; do  
        set -- "$@" -o /dev/null "$base/assets/asset_$((1 + $(random_int 12))).bin"  
        count=$((count - 1))  
    done  
    curl "$@"  
}  
  
download() {  
    index=$(random_int 16)  
    [ "$index" -ge 13 ] && [ "$(random_int 4)" -ne 0 ] && index=$(random_int 13)  
    size=$(echo "$sizes" | awk -v i="$((index + 1))" '{ print $i }')  
    curl -sk -o /dev/null "$base/file_$size.bin"  
}  
  
api_calls() {  
    count=$((1 + $(random_int 4)))  
    while [ "$count" -gt 0 ]; do  
        set -- -sk -o /dev/null -X POST -H 'Content-Type: application/json'  
        set -- "$@" --data "{\"id\":$(random_int 1000)}" "$base/api/items"  
        curl "$@"  
        pause  
        count=$((count - 1))  
    done  
}  
  
dns_lookups() {  
    # Use the system resolver (the lab DNS), not the peer — that's what real clients do.  
    for name in web.corp.lab files.corp.lab db.corp.lab; do  
        if command -v dig >/dev/null 2>&1; then  
            dig +short +time=1 +tries=1 "$name" > /dev/null  
        else  
            getent hosts "$name" > /dev/null 2>&1 || true  
        fi  
    done  
}  
  
ssh_session() {  
    ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes "root@$peer" 'uname -a; ls -la /srv/files; cat /srv/files/file_3000.bin' > /dev/null 2>&1 || true  
}  
  
i=0  
while [ "$i" -lt "$activities" ]; do  
    case "$(random_int 10)" in  
        0|1|2) browse ;;  
        3|4|5) download ;;  
        6|7) api_calls ;;  
        8) dns_lookups ;;  
        9) ssh_session ;;  
    esac  
    pause  
    i=$((i + 1))  
done  