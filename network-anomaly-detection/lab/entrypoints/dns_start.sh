#!/bin/sh
set -e
ip route replace 10.10.0.0/16 via "$GATEWAY"
chronyd -x -f /etc/chrony/chrony.conf
exec dnsmasq --no-daemon --conf-file=/etc/dnsmasq.conf