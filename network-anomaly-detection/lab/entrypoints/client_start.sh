#!/bin/sh  
set -e  
echo "nameserver 10.10.10.53" > /etc/resolv.conf  
ip route replace 10.10.0.0/16 via "$GATEWAY"  
echo "server 10.10.10.53 iburst" > /etc/chrony/chrony.conf  
echo "driftfile /var/lib/chrony/drift" >> /etc/chrony/chrony.conf  
chronyd -x &  
exec sleep infinity  