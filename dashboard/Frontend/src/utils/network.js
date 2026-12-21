// Protocol numbers and well-known service ports.

const PROTOCOLS = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }

export function protocolName(value) {
  if (value == null) return null
  if (typeof value === 'string') return value.toUpperCase()
  return PROTOCOLS[value] ?? `IP/${value}`
}

const SERVICES = {
  20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 123: 'NTP',
  137: 'NetBIOS', 139: 'NetBIOS', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 514: 'Syslog',
  3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 8006: 'Web console', 8080: 'HTTP alt',
}

export function serviceName(port) {
  if (port == null || port === '*') return port === '*' ? 'many ports' : null
  return SERVICES[port] ?? null
}

export function portLabel(port) {
  if (port == null) return '–'
  if (port === '*') return '*'
  const service = SERVICES[port]
  return service ? `${port} ${service}` : String(port)
}

export function ipInSubnet(ip, subnet) {
  if (!ip || !subnet) return false
  const [base, bitsText] = subnet.split('/')
  const bits = Number(bitsText)
  const toInt = (text) => text.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0
  return (toInt(ip) & mask) === (toInt(base) & mask)
}
