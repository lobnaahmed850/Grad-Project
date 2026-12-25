// Custom React Flow nodes: network segments, devices, the core link.
import { Handle, Position } from '@xyflow/react'
import Icon from '../components/Icon'

function Handles() {
  return (
    <>
      <Handle id="l" type="source" position={Position.Left} className="hidden-handle" isConnectable={false} />
      <Handle id="r" type="source" position={Position.Right} className="hidden-handle" isConnectable={false} />
      <Handle id="t" type="source" position={Position.Top} className="hidden-handle" isConnectable={false} />
      <Handle id="b" type="source" position={Position.Bottom} className="hidden-handle" isConnectable={false} />
    </>
  )
}

export function SegmentNode({ data }) {
  return (
    <div className={`segment-node ${data.monitored ? 'monitored' : ''}`} title={`${data.name}: ${data.role}${data.monitored ? '. Traffic to and from this network is captured.' : ''}`}>
      <Handles />
      <div className="seg-name">{data.name}{data.monitored && <span className="seg-tap">captured</span>}</div>
      <div className="seg-sub">{data.subnet}</div>
    </div>
  )
}

const ICONS = { router: 'router', server: 'server', dns: 'dns', client: 'client', windows: 'windows', attacker: 'attacker', unknown: 'unknown' }

export function DeviceNode({ data }) {
  const classes = ['device-node', data.type === 'router' ? 'router' : '', data.unseen ? 'unseen' : '', data.severity ? `sev-${data.severity}` : '', data.activeAttack ? 'active-attack' : '']
  return (
    <div className={classes.join(' ')} title={data.note ?? ''}>
      <Handles />
      <div className="device-icon" style={data.severity === 'high' || data.severity === 'critical' ? { color: 'var(--high)' } : data.severity ? { color: 'var(--medium)' } : undefined}>
        <Icon name={ICONS[data.type] ?? 'unknown'} />
      </div>
      <div className="device-text">
        <div className="device-name">{data.name}</div>
        <div className="device-ip">{data.ipText}</div>
        <div className="device-meta">{data.status}</div>
      </div>
    </div>
  )
}

export function CoreNode({ data }) {
  return (
    <div className="core-node">
      <Handles />
      {data.text}
    </div>
  )
}

