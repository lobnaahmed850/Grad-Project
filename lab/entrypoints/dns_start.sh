#!/bin/sh  
set -e  
ip route replace 10.10.0.0/16 via "$GATEWAY"  
chronyd -x -f /etc/chrony/chrony.conf   # -x: don't step the clock, just serve  
exec dnsmasq -k -f /etc/dnsmasq.conf  