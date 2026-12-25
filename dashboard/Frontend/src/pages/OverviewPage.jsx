// Overview: what the sensor saw on the network, at a glance. Every number is a count or sum over the
// flows loaded (after the global filters). Labels and severities are the pipeline's, as written.
import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import { motion, AnimatePresence } from 'framer-motion'
import Panel from '../components/Panel'
import KpiCard, { KpiSkeleton } from '../components/KpiCard'
import BarList from '../components/BarList'
import CaptureStatus from '../components/CaptureStatus'
import { AlertStatusBadge, LabelBadge, LabelDot } from '../components/Badges'
import { EmptyState, SkeletonBlock } from '../components/States'
import { TrafficOverTimeChart, FlowsByLabelChart, Legend } from '../charts/Charts'
import { useFilteredData } from '../hooks/useFilters'
import { countBy, labelsIn, labelSeries, timeBuckets, topEntries, uniqueCount, sumBy } from '../utils/stats'
import { labelText } from '../utils/labels'
import { deviceName } from '../utils/devices'
import { portLabel } from '../utils/network'
import { formatBytes, formatPercent, formatTime, formatAgo } from '../utils/format'

// Protocols as a table with a share bar, as in the design: one accent series, no pie.
function ProtocolTable({ flows, protocols }) {
  const bytesByProto = new Map()
  let anyBytes = false
  for (const flow of flows) {
    if (flow.bytes == null) continue
    anyBytes = true
    bytesByProto.set(flow.proto, (bytesByProto.get(flow.proto) ?? 0) + flow.bytes)
  }
  const total = flows.length || 1
  return (
    <table className="table proto-table">
      <thead><tr><th scope="col">Protocol</th><th scope="col" style={{ width: '46%' }}>Share</th><th scope="col" className="right">Flows</th>{anyBytes && <th scope="col" className="right">Bytes</th>}</tr></thead>
      <tbody>
        {protocols.map(([name, count], index) => (
          <tr key={name}>
            <td className="mono" style={{ color: 'var(--text)' }}>{name}</td>
            <td>
              <span className="share">
                <span className="share-track"><span className="share-fill" style={{ width: `${(count / total) * 100}%`, background: index < 3 ? 'var(--accent)' : 'var(--border-strong)' }} /></span>
                <span className="mono share-pct">{formatPercent(count / total, 1)}</span>
              </span>
            </td>
            <td className="right num">{count.toLocaleString()}</td>
            {anyBytes && <td className="right num">{bytesByProto.has(name) ? formatBytes(bytesByProto.get(name)) : '–'}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export default function OverviewPage() {
  const { flows, alerts, status, loadedOnce, newestMs, mode, streaming } = useFilteredData()
  const navigate = useNavigate()

  const stats = useMemo(() => {
    const malicious = flows.filter((flow) => flow.malicious)
    const unclassified = flows.filter((flow) => flow.status === 'unclassified').length
    const series = labelSeries(labelsIn(flows))
    const lastSeenByIp = new Map()
    for (const flow of flows) {
      for (const ip of [flow.srcIp, flow.dstIp]) {
        if (ip && flow.tsMs != null) lastSeenByIp.set(ip, Math.max(lastSeenByIp.get(ip) ?? 0, flow.tsMs))
      }
    }
    return {
      malicious,
      unclassified,
      series,
      buckets: timeBuckets(flows, series).rows,
      packets: sumBy(flows, (flow) => flow.packets),
      bytes: sumBy(flows, (flow) => flow.bytes),
      withBytes: flows.filter((flow) => flow.bytes != null).length,
      maliciousShare: flows.length ? malicious.length / flows.length : null,
      openAlerts: alerts.filter((alert) => alert.status !== 'closed').length,
      sources: uniqueCount(flows, (flow) => flow.srcIp),
      targets: uniqueCount(flows, (flow) => flow.dstIp),
      topSources: topEntries(countBy(flows, (flow) => flow.srcIp), 6),
      topTargets: topEntries(countBy(flows, (flow) => flow.dstIp), 6),
      topPorts: topEntries(countBy(flows.filter((flow) => flow.dstPort != null), (flow) => flow.dstPort), 6),
      protocols: topEntries(countBy(flows, (flow) => flow.proto ?? 'Other'), 6),
      latestAlerts: [...alerts].sort((a, b) => (b.lastSeenMs ?? 0) - (a.lastSeenMs ?? 0)).slice(0, 6),
      latestSuspicious: malicious.slice(-8).reverse(),
      activeDevices: [...lastSeenByIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8),
    }
  }, [flows, alerts])

  if (!loadedOnce) {
    return (
      <div className="page">
        <div className="page-head"><div><h1>Overview</h1><p>Loading flows…</p></div></div>
        <div className="kpis">{Array.from({ length: 8 }, (_, i) => <KpiSkeleton key={i} />)}</div>
        {status === 'loading' ? (
          <div className="overview-charts"><SkeletonBlock height={280} /><SkeletonBlock height={280} /></div>
        ) : (
          <Panel><EmptyState title="No flows loaded yet">See the message at the top of the page for what is missing.</EmptyState></Panel>
        )}
      </div>
    )
  }

  const summary = flows.length
    ? `${flows.length.toLocaleString()} flows between ${stats.sources.toLocaleString()} source and ${stats.targets.toLocaleString()} destination addresses, ${mode === 'files' ? 'from the opened files' : mode === 'offline' ? 'from the offline-analysis backend' : 'from the NetGuard service'}${newestMs ? `; newest at ${formatTime(newestMs)}` : ''}.`
    : 'No flows match the current filters.'

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Overview</h1>
          <p>{summary}</p>
        </div>
      </div>

      <div className="kpis">
        <KpiCard label="Flows" value={flows.length} />
        <KpiCard label="Packets" value={stats.packets} sub="forward and backward" />
        <KpiCard label="Bytes" value={stats.bytes} format={(v) => formatBytes(v)}
          sub={stats.bytes == null ? 'not in these records' : stats.withBytes < flows.length ? `from ${stats.withBytes.toLocaleString()} of ${flows.length.toLocaleString()} flows` : 'forward and backward'} />
        <KpiCard label="Source addresses" value={stats.sources} />
        <KpiCard label="Destination addresses" value={stats.targets} />
        <KpiCard label="Malicious flows" value={stats.malicious.length} danger={stats.malicious.length > 0} sub={stats.maliciousShare != null ? `${formatPercent(stats.maliciousShare, 1)} of flows` : undefined} />
        <KpiCard label="Unclassified" value={stats.unclassified} tone={stats.unclassified ? 'muted' : undefined} sub="no label from the pipeline" />
        <KpiCard label="Open alerts" value={stats.openAlerts} danger={stats.openAlerts > 0} sub={`${alerts.length.toLocaleString()} in the filters`} />
      </div>

      {flows.length === 0 ? (
        <div className="overview-charts">
          <Panel><EmptyState title="No flows in the current filters">Choose another session or time window, or clear the global filters.</EmptyState></Panel>
          <CaptureStatus />
        </div>
      ) : (
        <>
          <div className="overview-charts">
            <Panel title="Traffic over time" note="Flows per interval; malicious flows in red"
              actions={<Legend items={[{ key: 't', color: '#4db8f5', text: 'All flows' }, { key: 'm', color: '#ff3b3b', text: 'Malicious' }]} />}>
              <TrafficOverTimeChart rows={stats.buckets} />
            </Panel>
            <CaptureStatus />
          </div>

          <div className="overview-charts">
            <Panel title="Flows by label" note="Labels as written by the pipeline"
              actions={<Legend items={stats.series.map((item) => ({ key: item.key, color: item.color, text: item.name }))} />}>
              <FlowsByLabelChart rows={stats.buckets} series={stats.series} />
            </Panel>
            <Panel title="Protocols" note="Share of flows">
              <ProtocolTable flows={flows} protocols={stats.protocols} />
            </Panel>
          </div>

          <div className="overview-row">
            <Panel title="Most active sources" note="Flows started">
              <BarList rows={stats.topSources.map(([ip, value]) => ({ key: ip, name: deviceName(ip), sub: ip, value, color: '#4db8f5' }))}
                onSelect={(row) => navigate(`/devices/${row.key}`)} />
            </Panel>
            <Panel title="Most active destinations" note="Flows received">
              <BarList rows={stats.topTargets.map(([ip, value]) => ({ key: ip, name: deviceName(ip), sub: ip, value, color: '#4db8f5' }))}
                onSelect={(row) => navigate(`/devices/${row.key}`)} />
            </Panel>
            <Panel title="Top destination ports" note="Flows per port">
              <BarList rows={stats.topPorts.map(([port, value]) => ({ key: String(port), name: portLabel(port), value, color: '#4db8f5' }))} />
            </Panel>
          </div>
        </>
      )}

      <div className="activity">
        <Panel title="Latest alerts" actions={<button className="btn small" onClick={() => navigate('/alerts')}>All alerts</button>}>
          {stats.latestAlerts.length === 0 ? <p className="muted">No alerts in the current filters.</p> : (
            <div className="timeline">
              <AnimatePresence initial={false}>
                {stats.latestAlerts.map((alert) => (
                  <motion.div key={`${alert.id}-${alert.flows.length}`} layout className="timeline-item" style={{ cursor: 'pointer', gridTemplateColumns: '64px 1fr auto' }}
                    initial={streaming ? { opacity: 0, backgroundColor: 'rgba(255, 59, 59,0.22)' } : false} animate={{ opacity: 1, backgroundColor: 'rgba(255, 59, 59,0)' }} transition={{ duration: 1.2 }}
                    onClick={() => navigate(`/alerts?alert=${alert.id}`)}>
                    <span className="timeline-time">{formatTime(alert.lastSeenMs)}</span>
                    <span style={{ minWidth: 0 }}>
                      <LabelBadge label={alert.label} />{' '}
                      <span className="muted">{deviceName(alert.srcIp)} to {deviceName(alert.dstIp)}</span>
                    </span>
                    <AlertStatusBadge status={alert.status} />
                  </motion.div>
                ))}
              </AnimatePresence>
            </div>
          )}
        </Panel>
        <Panel title="Latest malicious flows" actions={<button className="btn small" onClick={() => navigate('/hunt')}>Open hunt</button>}>
          {stats.latestSuspicious.length === 0 ? <p className="muted">No malicious flows in the current filters.</p> : (
            <div className="timeline">
              {stats.latestSuspicious.map((flow) => (
                <div key={flow.id} className="timeline-item" style={{ cursor: 'pointer', gridTemplateColumns: '64px 14px 1fr' }} onClick={() => navigate(`/hunt?flow=${encodeURIComponent(flow.id)}`)}>
                  <span className="timeline-time">{formatTime(flow.tsMs)}</span>
                  <LabelDot label={flow.label} />
                  <span className="mono" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {flow.srcIp} → {flow.dstIp}:{flow.dstPort ?? '–'} <span className="muted">{labelText(flow.label)}</span>
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>
        <Panel title="Recently active devices">
          <div className="timeline">
            {stats.activeDevices.map(([ip, ms]) => (
              <div key={ip} className="timeline-item" style={{ cursor: 'pointer', gridTemplateColumns: '1fr auto' }} onClick={() => navigate(`/devices/${ip}`)}>
                <span>{deviceName(ip)} <span className="mono muted">{ip}</span></span>
                <span className="muted num">{formatAgo(ms, newestMs)}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  )
}
