#!/bin/sh  
# Normal traffic to a lab server, by name: HTTPS browsing, downloads, API calls,  
# DNS lookups and SSH. Usage: benign_traffic.sh <peer name> <activities>  
# Peers are names like web.corp.lab — resolution goes through the lab DNS  
# (10.10.10.53 via /etc/resolv.conf).  
peer="$1"  
activities="$2"  
sizes="300 800 1500 3000 6000 12000 25000 50000 100000 200000 500000 1000000 2000000 5000000 10000000 20000000"

random_int() {
    echo $(( $(od -An -N4 -tu4 /dev/urandom) % $1 ))
}

# Each session uses plain HTTP or HTTPS; real intranets have both.
if [ "$(random_int 3)" -eq 0 ]; then base="http://$peer"; else base="https://$peer"; fi

# Think time is heavy-tailed, like real users: mostly short, sometimes long, occasionally very long.
pause() {
    r=$(random_int 100)
    if [ "$r" -lt 60 ]; then sleep "0.$((1 + $(random_int 9)))"
    elif [ "$r" -lt 90 ]; then sleep "$((1 + $(random_int 4)))"
    else sleep "$((5 + $(random_int 11)))"; fi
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
  
# FTP, SMB and Postgres are also attacked, so benign traffic must use them too; otherwise any
# flow to these services is an attack by construction. These services live on fixed hosts.
# A real user sometimes mistypes a password once before getting it right: a benign
# failed login, so a single failure is not by itself a brute-force signal.
ftp_session() {
    if [ "$(random_int 5)" -eq 0 ]; then
        curl -s --max-time 10 -o /dev/null "ftp://labuser:Pass12@files.corp.lab/" || true
        pause
    fi
    curl -s --max-time 20 -o /dev/null "ftp://labuser:Pass123@files.corp.lab/" || true
}

smb_session() {
    command -v smbclient >/dev/null 2>&1 || return 0
    smbclient //files.corp.lab/files -N -c "ls; get file_$(echo 3000 12000 50000 | awk -v i="$(( $(random_int 3) + 1 ))" '{ print $i }').bin /dev/null" > /dev/null 2>&1 || true
}

db_session() {
    command -v psql >/dev/null 2>&1 || return 0
    if [ "$(random_int 5)" -eq 0 ]; then
        PGCONNECT_TIMEOUT=5 PGPASSWORD=labpas psql -h db.corp.lab -U postgres -d appdb -c 'select 1;' > /dev/null 2>&1 || true
        pause
    fi
    PGCONNECT_TIMEOUT=5 PGPASSWORD=labpass psql -h db.corp.lab -U postgres -d appdb \
        -c 'select now(), count(*) from pg_stat_activity;' > /dev/null 2>&1 || true
}

# Hard negatives: legitimate activity that resembles an attack, so the model learns the
# difference instead of flagging anything busy, slow or failed.
# Burst: a script or CI job firing many quick API requests over a few kept-alive connections.
burst() {
    n=$((20 + $(random_int 80)))
    j=0
    while [ "$j" -lt 4 ]; do
        set -- -sk
        k=0
        while [ "$k" -lt $((n / 4)) ]; do set -- "$@" -o /dev/null "$base/api/items?id=$k"; k=$((k + 1)); done
        curl "$@" &
        j=$((j + 1))
    done
    wait
}

# Monitoring: a health check touching several services on one server (a little like a scan).
monitor() {
    curl -sk -o /dev/null --max-time 3 "https://$peer/" || true
    curl -s -o /dev/null --max-time 3 "http://$peer/" || true
    ssh-keyscan -T 3 "$peer" > /dev/null 2>&1 || true
    curl -s -o /dev/null --max-time 3 "ftp://files.corp.lab/" || true
    if command -v smbclient >/dev/null 2>&1; then smbclient -L "//files.corp.lab" -N > /dev/null 2>&1 || true; fi
}

# Slow client: a large download over a throttled connection (a little like slow read).
slow_download() {
    curl -sk -o /dev/null --max-time 90 --limit-rate "$((5 + $(random_int 45)))k" "$base/file_2000000.bin" || true
}

# Long-lived session: SSH that stays open with occasional small output (a little like slowloris).
long_ssh() {
    n=$((3 + $(random_int 10)))
    ssh -o ConnectTimeout=3 -o BatchMode=yes "root@$peer" "i=0; while [ \$i -lt $n ]; do uptime; sleep 5; i=\$((i+1)); done" > /dev/null 2>&1 || true
}

i=0
while [ "$i" -lt "$activities" ]; do
    case "$(random_int 17)" in
        13) burst ;;
        14) monitor ;;
        15) slow_download ;;
        16) long_ssh ;;
        0|1|2) browse ;;
        3|4|5) download ;;
        6|7) api_calls ;;
        8) dns_lookups ;;
        9) ssh_session ;;
        10) ftp_session ;;
        11) smb_session ;;
        12) db_session ;;
    esac
    pause  
    i=$((i + 1))  
done  