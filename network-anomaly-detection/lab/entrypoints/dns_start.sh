#!/bin/sh  
set -e  
ip route replace 10.10.0.0/16 via "$GATEWAY"  
rm -f /var/run/chrony/chronyd.pid /run/chrony/chronyd.pid   # stale pid from previous run  
chronyd -x -f /etc/chrony/chrony.conf  
exec dnsmasq -k -C /etc/dnsmasq.conf  