import { DEVICES, SEGMENTS, DEVICE_TYPE_TEXT } from '../config/labTopology'
import { ipInSubnet } from './network'

const BY_IP = new Map()
for (const device of DEVICES) {
  BY_IP.set(device.ip, device)
  for (const ip of Object.values(device.interfaces ?? {})) BY_IP.set(ip, device)
}

export function segmentOfIp(ip) {
  return SEGMENTS.find((segment) => ipInSubnet(ip, segment.subnet)) ?? null
}

// A device from the lab file, or an "unknown device" record for an IP seen in the data.
export function deviceInfo(ip) {
  const known = BY_IP.get(ip)
  if (known) return { ...known, known: true, typeText: DEVICE_TYPE_TEXT[known.type] }
  const segment = segmentOfIp(ip)
  return { id: ip, name: ip, type: 'unknown', segment: segment?.id ?? null, ip, known: false, typeText: DEVICE_TYPE_TEXT.unknown }
}

export function deviceName(ip) {
  return BY_IP.get(ip)?.name ?? ip ?? '–'
}

export function segmentName(id) {
  return SEGMENTS.find((segment) => segment.id === id)?.name ?? 'Outside the lab'
}
