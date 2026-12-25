// The NetGuard lab as defined in network-anomaly-detection/lab/docker-compose.yml
// (team repository, branch Net-Guard, commit 7296671) plus the Windows 11 client win-a1, which was added locally.
// The backend has no topology endpoint, so the map and device names come from here.
// Change this file when the lab changes.

export const SEGMENTS = [
  { id: 'lan_a', name: 'LAN A', subnet: '10.10.1.0/24', role: 'clients and attacker' },
  { id: 'servers', name: 'Server farm', subnet: '10.10.10.0/24', role: 'servers and DNS' },
  { id: 'core', name: 'Core', subnet: '10.10.2.0/24', role: 'router links (static routes)' },
  { id: 'lan_b', name: 'LAN B', subnet: '10.10.3.0/24', role: 'clients and attacker' },
  { id: 'lan_c', name: 'LAN C', subnet: '10.10.4.0/24', role: 'clients and attacker' },
]

// Where the lab captures traffic: tcpdump in the capture container, which shares r1's network, on r1's
// server-farm interface (10.10.10.2), started by attacks/lib_capture.sh for every attack and benign capture.
// Filter "(tcp or udp) and net 10.10.10.0/24". Traffic that never touches the server farm, such as LAN B to LAN C, is not captured.
export const CAPTURE = {
  segment: 'servers',
  subnet: '10.10.10.0/24',
  where: 'server-farm interface of r1 (10.10.10.2)',
  filter: '(tcp or udp) and net 10.10.10.0/24',
}

export const DEVICES = [
  { id: 'r1', name: 'r1', type: 'router', segment: 'core', ip: '10.10.1.2', interfaces: { lan_a: '10.10.1.2', core: '10.10.2.2', servers: '10.10.10.2' }, note: 'Routes LAN A, the core and the server farm' },
  { id: 'r2', name: 'r2', type: 'router', segment: 'core', ip: '10.10.2.3', interfaces: { core: '10.10.2.3', lan_b: '10.10.3.2' } },
  { id: 'r3', name: 'r3', type: 'router', segment: 'core', ip: '10.10.2.4', interfaces: { core: '10.10.2.4', lan_c: '10.10.4.2' } },
  { id: 'attacker', name: 'attacker', type: 'attacker', segment: 'lan_a', ip: '10.10.1.11', note: 'One of three attackers; each attack script picks one' },
  { id: 'client-a1', name: 'client-a1', type: 'client', segment: 'lan_a', ip: '10.10.1.20' },
  { id: 'client-a2', name: 'client-a2', type: 'client', segment: 'lan_a', ip: '10.10.1.21' },
  { id: 'client-a3', name: 'client-a3', type: 'client', segment: 'lan_a', ip: '10.10.1.22', note: 'Debian client' },
  { id: 'win-a1', name: 'win-a1', type: 'windows', segment: 'lan_a', ip: '10.10.1.30', note: 'Windows 11 VM (dockur), added locally; not in the team repository' },
  { id: 'server-a', name: 'server-a', type: 'server', segment: 'servers', ip: '10.10.10.10', note: 'web.corp.lab, HTTPS' },
  { id: 'server-b', name: 'server-b', type: 'server', segment: 'servers', ip: '10.10.10.11', note: 'files.corp.lab, SMB and FTP' },
  { id: 'server-c', name: 'server-c', type: 'server', segment: 'servers', ip: '10.10.10.12', note: 'db.corp.lab, PostgreSQL' },
  { id: 'victim-tls', name: 'victim-tls', type: 'server', segment: 'servers', ip: '10.10.10.30', note: 'Vulnerable TLS server (Heartbleed demo)' },
  { id: 'dns', name: 'dns', type: 'dns', segment: 'servers', ip: '10.10.10.53', note: 'Lab DNS for corp.lab' },
  { id: 'attacker-b', name: 'attacker-b', type: 'attacker', segment: 'lan_b', ip: '10.10.3.11', note: 'One of three attackers; each attack script picks one' },
  { id: 'client-b1', name: 'client-b1', type: 'client', segment: 'lan_b', ip: '10.10.3.20' },
  { id: 'client-b2', name: 'client-b2', type: 'client', segment: 'lan_b', ip: '10.10.3.21', note: 'Debian client' },
  { id: 'attacker-c', name: 'attacker-c', type: 'attacker', segment: 'lan_c', ip: '10.10.4.11', note: 'One of three attackers; each attack script picks one' },
  { id: 'client-c1', name: 'client-c1', type: 'client', segment: 'lan_c', ip: '10.10.4.20' },
  { id: 'client-c2', name: 'client-c2', type: 'client', segment: 'lan_c', ip: '10.10.4.21', note: 'Debian client' },
]

export const DEVICE_TYPE_TEXT = {
  router: 'Router', attacker: 'Attacker', client: 'Linux client', windows: 'Windows client',
  server: 'Server', dns: 'DNS server', unknown: 'Unknown device',
}
