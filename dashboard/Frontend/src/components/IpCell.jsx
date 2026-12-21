import { Link } from 'react-router-dom'
import { deviceName } from '../utils/devices'

// Device name with its IP (and port) underneath. The name links to the device page.
export default function IpCell({ ip, port, link = true }) {
  if (!ip) return <span className="faint">–</span>
  const name = deviceName(ip)
  return (
    <span className="ip-cell">
      {link ? (
        <Link to={`/devices/${ip}`} onClick={(event) => event.stopPropagation()} style={{ color: 'var(--text)' }}>{name}</Link>
      ) : <span>{name}</span>}
      <span className="ip">{ip}{port != null ? `:${port}` : ''}</span>
    </span>
  )
}
