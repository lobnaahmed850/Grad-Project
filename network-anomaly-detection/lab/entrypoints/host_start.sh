#!/bin/sh  
# Route lab traffic through the local router, then start ordinary services.  
# Runs on the server image only (server-a/b/c on the servers segment, 10.10.10.0/24).  
# Name resolution is centralised on the dns container (10.10.10.53) — no per-server dnsmasq.  
set -e  
echo "nameserver 10.10.10.53" > /etc/resolv.conf  
ip route replace 10.10.0.0/16 via "$GATEWAY"  
/usr/sbin/sshd  
if [ "${ROLE:-}" = "files" ]; then  
    smbd --daemon  
    /usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &
fi  
if [ "$ROLE" = "db" ]; then  
    mkdir -p /run/postgresql /var/lib/postgresql/data  
    chown -R postgres:postgres /run/postgresql /var/lib/postgresql  
    su postgres -c "initdb -D /var/lib/postgresql/data" >/dev/null 2>&1 || true  
    su postgres -c "pg_ctl -D /var/lib/postgresql/data -l /tmp/pg.log start"  
    su postgres -c "psql -c \"ALTER USER postgres PASSWORD 'labpass'\""  
    su postgres -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='appdb'\"" | grep -q 1 || su postgres -c "psql -c \"CREATE DATABASE appdb\""      # listen on all interfaces, allow lab clients  
    su postgres -c "psql -c \"ALTER SYSTEM SET listen_addresses = '*'\""  
    echo "host all all 10.10.0.0/16 md5" >> /var/lib/postgresql/data/pg_hba.conf  
    su postgres -c "pg_ctl -D /var/lib/postgresql/data restart -l /tmp/pg.log"  
fi    
exec nginx -g 'daemon off;'  