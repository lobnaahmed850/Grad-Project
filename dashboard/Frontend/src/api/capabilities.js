// What the NetGuard service (netguard/service.py) offers today, and what it does not.
// Missing pieces are reported in words; the dashboard does not assume endpoints that do not exist.

export const BACKEND = {
  service: 'netguard/service.py',
  schema: 'netguard-alert-v1',
}

export const EXISTING_ENDPOINTS = [
  { method: 'GET', path: '/health', purpose: 'Service and storage health (no token needed)' },
  { method: 'GET', path: '/api/summary', purpose: 'Record counts by source and decision, service counters, sensor health' },
  { method: 'GET', path: '/api/events', purpose: 'netguard-alert-v1 records, newest first, up to 1000 a call. Query: limit, after, before, source (ml | flow | syslog), run_id' },
  { method: 'GET', path: '/api/captures', purpose: 'Capture files in the folder given with --captures-dir (added for the dashboard)' },
  { method: 'GET', path: '/api/captures/<name>', purpose: 'One capture file, read by the PCAP page (added for the dashboard)' },
  { method: 'GET / POST', path: '/api/alert-status', purpose: 'Analyst status of an alert: open, acknowledged or closed (added for the dashboard)' },
]

// What the backend still does not provide. Shown where a page would need it.
export const GAPS = {
  bytes: {
    title: 'No byte counts in sensor records',
    text: 'Records from the sensor (event_source ml) carry packet counts only. Flows sent with netguard.flow_import and CICFlowMeter CSVs include bytes.',
  },
  severity: {
    title: 'Severity only on classified records',
    text: 'Only records the sensor classified, and syslog events, carry a severity. Unclassified flows and CSV flows show "–".',
  },
  captures: {
    title: 'Captures folder',
    text: 'The PCAP page lists server captures only when the service runs with --captures-dir. Otherwise open PCAP files from your computer.',
  },
  sensor: {
    title: 'Sensor coverage',
    text: 'The sensor in integration/compose.yml watches its own test network (10.77.0.0/24) and only flows to one --server-ip. It is not attached to the main lab yet.',
  },
  topology: {
    title: 'No topology endpoint',
    text: 'The map is drawn from the lab docker-compose file (src/config/labTopology.js), not from the backend.',
  },
  push: {
    title: 'No push channel',
    text: 'The service has no WebSocket or server-sent events, so the dashboard polls GET /api/events?after=<last sequence>.',
  },
}
