#!/bin/bash
# NetGuard lab — host-side setup after VM reboot or `docker compose up`.
# Run from the lab directory:  sudo ./setup_host.sh   (override the NIC with HOST_NIC=eth1)
set -e
cd "$(dirname "$0")"

echo "=== 0. Lab certificates and SSH key (generated locally, never committed) ==="
certs/generate.sh

echo "=== 1. Starting containers ==="
docker compose up -d

echo "=== 1b. Allow routing between lab subnets ==="
# Docker drops traffic on an internal network whose destination is outside that network's own
# subnet. The lab routes between its subnets through r1-r3, so without this only same-subnet
# traffic works (lan_b/lan_c never reach the servers; OSPF hellos to 224.0.0.5 are dropped).
# Scoped to lab addresses only; nothing gains a route out of the lab.
for dst in 10.10.0.0/16 224.0.0.0/24; do
  iptables -C DOCKER-USER -s 10.10.0.0/16 -d "$dst" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s 10.10.0.0/16 -d "$dst" -j ACCEPT
done

echo "=== 2. Host networking for Windows segment (10.10.50.0/24) ==="
HOST_NIC=${HOST_NIC:-ens160}   # host-only adapter toward the Windows VM — verify with: ip link show

# lan_a bridge name changes when networks are recreated — detect it dynamically
LAN_A_BR=$(ip -o -4 addr show | awk '/inet 10\.10\.1\.1\// {print $2}')
if [ -z "$LAN_A_BR" ]; then
  echo "ERROR: lan_a bridge (10.10.1.1) not found — is the lab up?"
  exit 1
fi
echo "lan_a bridge: $LAN_A_BR"

ip addr show dev "$HOST_NIC" | grep -q "10.10.50.1/24" || ip addr add 10.10.50.1/24 dev "$HOST_NIC"
ip link set "$HOST_NIC" up
sysctl -w net.ipv4.ip_forward=1

# Allow forwarding between the host-only NIC and the lan_a bridge
# (lan_a is internal:true, so DOCKER-BRIDGE drops this traffic by default)
iptables -C DOCKER-USER -i "$HOST_NIC" -o "$LAN_A_BR" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -i "$HOST_NIC" -o "$LAN_A_BR" -j ACCEPT
iptables -C DOCKER-USER -i "$LAN_A_BR" -o "$HOST_NIC" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -i "$LAN_A_BR" -o "$HOST_NIC" -j ACCEPT

# Route servers subnet through r1 instead of the local bridge,
# so host-forwarded Windows traffic transits the router like real client traffic
ip route replace 10.10.10.0/24 via 10.10.1.2

echo "=== 3. Health checks ==="
sleep 5   # give dns/server-c entrypoints a moment

docker compose ps --format "table {{.Name}}\t{{.Status}}"

echo "--- dns ---"
docker compose exec dns ss -lnu 2>/dev/null | grep -q ':53 ' && echo "dnsmasq: listening on :53" || echo "WARNING: dnsmasq not listening — check: docker compose logs dns"

echo "--- postgres ---"
docker compose exec server-c ss -lnt 2>/dev/null | grep -q ':5432 ' && echo "postgres: listening on 5432" || echo "WARNING: postgres not listening — check: docker compose logs server-c"

echo "--- OSPF neighbors ---"
docker compose exec r1 vtysh -c "show ip ospf neighbor" 2>/dev/null | grep -E "Full|10\.10\.2\." || echo "WARNING: no OSPF neighbors — check interface mapping vs frr.conf passive lines"

echo "--- r1 interface map ---"
docker compose exec r1 ip -o -4 addr show | grep 10.10

echo
echo "Done. From Windows (10.10.50.10) verify: ping 10.10.10.10 && nslookup web.corp.lab 10.10.10.53"