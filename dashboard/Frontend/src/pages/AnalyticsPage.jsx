// Analytics: traffic statistics over the loaded flows, broken down by the pipeline's labels.
// Only counts, sums and time buckets; the capture session and time range in the top bar apply.
import { useMemo, useState } from 'react'
import ComparePeriods from '../analytics/ComparePeriods'
import { useNavigate } from 'react-router-dom'
import Panel from '../components/Panel'
import KpiCard from '../components/KpiCard'
import BarList from '../components/BarList'
import DataTable from '../components/DataTable'
import { LabelBadge } from '../components/Badges'
import { EmptyState } from '../components/States'
import { CategoryBarChart, DonutChart, LabelLinesChart, Legend, StackedSeriesChart } from '../charts/Charts'
import { useFilteredData, useFilters } from '../hooks/useFilters'
import { countBy, histogram, labelsIn, labelSeries, sumBy, sumByKey, timeBuckets, topEntries, uniqueCount } from '../utils/stats'
import { labelText } from '../utils/labels'
import { deviceName } from '../utils/devices'
import { portLabel } from '../utils/network'
import { formatBytes, formatDateTime, formatPercent } from '../utils/format'

// Flow duration bands, in milliseconds.
const DURATION_EDGES = [0, 1, 10, 100, 1000, 10000, 60000, Infinity]
const DURATION_NAMES = ['<1 ms', '<10 ms', '<100 ms', '<1 s', '<10 s', '<60 s', '≥60 s']

export default function AnalyticsPage() {
  const { flows, loadedOnce } = useFilteredData()
  const { filters, setFilter } = useFilters()
  const navigate = useNavigate()
  const [volume, setVolume] = useState('packets')

  const a = useMemo(() => {
    const malicious = flows.filter((flow) => flow.malicious)
    const attackSeries = labelSeries(labelsIn(malicious))
    const byLabel = countBy(malicious, (flow) => labelText(flow.label))
    const buckets = timeBuckets(flows, attackSeries).rows

    const protocols = new Map()
    for (const flow of flows) {
      const key = flow.proto ?? 'Other'
      const row = protocols.get(key) ?? { proto: key, flows: 0, packets: 0, bytes: null, malicious: 0 }
      row.flows += 1
      row.packets += flow.packets ?? 0
      if (flow.bytes != null) row.bytes = (row.bytes ?? 0) + flow.bytes
      if (flow.malicious) row.malicious += 1
      protocols.set(key, row)
    }

    const labels = new Map()
    for (const flow of flows) {
      const key = labelText(flow.label)
      const row = labels.get(key) ?? { key, label: flow.label, status: flow.status, flows: 0, packets: 0, bytes: null, sources: new Set(), targets: new Set(), first: null, last: null }
      row.flows += 1
      row.packets += flow.packets ?? 0
      if (flow.bytes != null) row.bytes = (row.bytes ?? 0) + flow.bytes
      row.sources.add(flow.srcIp)
      row.targets.add(flow.dstIp)
      if (flow.tsMs != null) {
        row.first = row.first == null ? flow.tsMs : Math.min(row.first, flow.tsMs)
        row.last = row.last == null ? flow.tsMs : Math.max(row.last, flow.tsMs)
      }
      labels.set(key, row)
    }

    const durations = histogram(flows.map((flow) => flow.durationMs), DURATION_EDGES)
    return {
      malicious,
      attackSeries,
      buckets,
      distribution: attackSeries.map((item) => ({ key: item.key, name: item.name, value: byLabel.get(item.name) ?? 0, color: item.color })),
      packets: sumBy(flows, (flow) => flow.packets),
      bytes: sumBy(flows, (flow) => flow.bytes),
      withBytes: flows.filter((flow) => flow.bytes != null).length,
      labelCount: labels.size,
      topAttackers: topEntries(countBy(malicious, (flow) => flow.srcIp), 6),
      talkersBytes: topEntries(sumByKey(flows, (flow) => flow.srcIp, (flow) => flow.bytes), 6),
      talkersPackets: topEntries(sumByKey(flows, (flow) => flow.srcIp, (flow) => flow.packets), 6),
      destinations: topEntries(countBy(flows, (flow) => flow.dstIp), 6),
      ports: topEntries(countBy(flows.filter((flow) => flow.dstPort != null), (flow) => flow.dstPort), 6),
      targetPorts: topEntries(countBy(malicious, (flow) => flow.dstPort), 6),
      durations: durations.map((row, i) => ({ name: DURATION_NAMES[i], value: row.count })),
      hasDurations: flows.some((flow) => flow.durationMs != null),
      protocols: [...protocols.values()],
      labels: [...labels.values()].map((row) => ({ ...row, sources: row.sources.size, targets: row.targets.size })),
      sourcesCount: uniqueCount(flows, (flow) => flow.srcIp),
    }
  }, [flows])

  if (!loadedOnce) return <div className="page"><div className="page-head"><h1>Analytics</h1></div><Panel><EmptyState title="No flows loaded" /></Panel></div>

  const hasBytes = a.bytes != null

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Analytics</h1>
          <p>Session: <span className="mono">{filters.session === 'all' ? 'all sessions' : filters.session}</span>. Choose the session and the time range with Filters at the top.</p>
        </div>
      </div>

      <div className="kpis">
        <KpiCard label="Flows" value={flows.length} sub={`${a.sourcesCount.toLocaleString()} source addresses`} />
        <KpiCard label="Packets" value={a.packets} />
        <KpiCard label="Bytes" value={a.bytes} format={(v) => formatBytes(v)}
          sub={!hasBytes ? 'not in these records' : a.withBytes < flows.length ? `from ${a.withBytes.toLocaleString()} of ${flows.length.toLocaleString()} flows` : 'forward and backward'} />
        <KpiCard label="Malicious flows" value={a.malicious.length} danger={a.malicious.length > 0} sub={formatPercent(flows.length ? a.malicious.length / flows.length : null, 1)} />
        <KpiCard label="Labels in the data" value={a.labelCount} sub="as written by the pipeline" />
      </div>

      {!flows.length ? <Panel><EmptyState title="No flows in the current filters" /></Panel> : (
        <>
          <div className="overview-charts">
            <Panel title="Malicious flows over time, by label"
              actions={<Legend items={a.attackSeries.map((item) => ({ key: item.key, color: item.color, text: item.name }))} />}>
              {a.attackSeries.length ? <LabelLinesChart rows={a.buckets} series={a.attackSeries} /> : <p className="muted">No malicious flows in the current filters.</p>}
            </Panel>
            <Panel title="Label distribution" note="Malicious flows">
              <DonutChart centerLabel="malicious flows" rows={a.distribution.filter((row) => row.value)} />
              <div style={{ marginTop: 10 }}>
                <Legend items={a.distribution.map((row) => ({ key: row.key, color: row.color, text: `${row.name} ${formatPercent(row.value / a.malicious.length, 1)}` }))} />
              </div>
            </Panel>
          </div>

          <div className="grid grid-2">
            <Panel title="Benign vs malicious over time" note="Flows per interval"
              actions={<Legend items={[{ key: 'b', color: '#8d9aa8', text: 'Benign' }, { key: 'm', color: '#ff3b3b', text: 'Malicious' }, { key: 'u', color: '#5a6169', text: 'Unclassified' }]} />}>
              <StackedSeriesChart rows={a.buckets} series={[
                { key: 'benign', name: 'Benign', color: '#8d9aa8' },
                { key: 'malicious', name: 'Malicious', color: '#ff3b3b' },
                { key: 'unclassified', name: 'Unclassified', color: '#5a6169' },
              ]} />
            </Panel>
            <Panel title="Packet and byte trend" note="Per interval, summed from the flow records"
              actions={(
                <div className="segmented" role="group" aria-label="Volume measure">
                  <button aria-pressed={volume === 'packets'} onClick={() => setVolume('packets')}>Packets</button>
                  <button aria-pressed={volume === 'bytes'} onClick={() => setVolume('bytes')} disabled={!hasBytes} title={hasBytes ? undefined : 'These records have no byte counts'}>Bytes</button>
                </div>
              )}>
              <StackedSeriesChart rows={a.buckets} series={[volume === 'bytes' && hasBytes ? { key: 'bytes', name: 'Bytes', color: '#4db8f5' } : { key: 'packets', name: 'Packets', color: '#3a8fc4' }]} />
            </Panel>
          </div>

          <div className="overview-row">
            <Panel title="Top talkers" note={hasBytes ? 'Bytes sent, summed over flows' : 'Packets sent, summed over flows'}>
              <BarList rows={(hasBytes ? a.talkersBytes : a.talkersPackets).map(([ip, value]) => ({ key: ip, name: deviceName(ip), sub: hasBytes ? formatBytes(value) : ip, value, color: '#4db8f5' }))}
                onSelect={(row) => navigate(`/devices/${row.key}`)} />
            </Panel>
            <Panel title="Most active destinations" note="Flows received">
              <BarList rows={a.destinations.map(([ip, value]) => ({ key: ip, name: deviceName(ip), sub: ip, value, color: '#3a8fc4' }))} onSelect={(row) => navigate(`/devices/${row.key}`)} />
            </Panel>
            <Panel title="Most active destination ports" note="All flows">
              <BarList rows={a.ports.map(([port, value]) => ({ key: String(port), name: portLabel(port), value, color: '#4db8f5' }))} />
            </Panel>
          </div>

          <div className="overview-row">
            <Panel title="Top attacking IPs" note="Malicious flows sent">
              <BarList rows={a.topAttackers.map(([ip, value]) => ({ key: ip, name: deviceName(ip), sub: ip, value, color: '#ff3b3b' }))} onSelect={(row) => navigate(`/devices/${row.key}`)} emptyText="No malicious flows" />
            </Panel>
            <Panel title="Most targeted ports" note="Destination port of malicious flows">
              <BarList rows={a.targetPorts.map(([port, value]) => ({ key: String(port), name: portLabel(port), value, color: '#f69c51' }))} emptyText="No malicious flows" />
            </Panel>
            <Panel title="Flow duration" note="All flows in the filters">
              {a.hasDurations ? <CategoryBarChart rows={a.durations} height={180} /> : <p className="muted">This source has no flow durations.</p>}
            </Panel>
          </div>

          <ComparePeriods />

          <Panel title="Labels" note="Every label in the data, exactly as written. Click one to see its flows.">
            <DataTable
              columns={[
                { key: 'key', header: 'Label', render: (r) => <LabelBadge label={r.label} /> },
                { key: 'status', header: 'Counted as', render: (r) => <span className="muted">{r.status === 'unclassified' ? 'Unclassified' : r.status === 'malicious' ? 'Malicious' : 'Benign'}</span> },
                { key: 'flows', header: 'Flows', align: 'right', render: (r) => r.flows.toLocaleString() },
                { key: 'share', header: 'Share', align: 'right', sortValue: (r) => r.flows, render: (r) => formatPercent(r.flows / flows.length, 1) },
                { key: 'packets', header: 'Packets', align: 'right', render: (r) => r.packets.toLocaleString() },
                ...(hasBytes ? [{ key: 'bytes', header: 'Bytes', align: 'right', render: (r) => formatBytes(r.bytes) }] : []),
                { key: 'sources', header: 'Sources', align: 'right' },
                { key: 'targets', header: 'Destinations', align: 'right' },
                { key: 'first', header: 'First seen', render: (r) => <span className="mono">{formatDateTime(r.first)}</span> },
                { key: 'last', header: 'Last seen', render: (r) => <span className="mono">{formatDateTime(r.last)}</span> },
              ]}
              rows={a.labels}
              rowKey={(r) => r.key}
              onRowClick={(r) => { setFilter('label', r.key); navigate('/hunt') }}
              initialSort={{ key: 'flows', dir: 'desc' }}
            />
          </Panel>

          <Panel title="Protocol statistics">
            <DataTable
              columns={[
                { key: 'proto', header: 'Protocol', render: (p) => <span className="mono">{p.proto}</span> },
                { key: 'flows', header: 'Flows', align: 'right', render: (p) => p.flows.toLocaleString() },
                { key: 'share', header: 'Share', align: 'right', sortValue: (p) => p.flows, render: (p) => formatPercent(p.flows / flows.length, 1) },
                { key: 'packets', header: 'Packets', align: 'right', render: (p) => p.packets.toLocaleString() },
                ...(hasBytes ? [{ key: 'bytes', header: 'Bytes', align: 'right', render: (p) => formatBytes(p.bytes) }] : []),
                { key: 'malicious', header: 'Malicious flows', align: 'right', render: (p) => <span style={p.malicious ? { color: 'var(--high)' } : undefined}>{p.malicious.toLocaleString()}</span> },
              ]}
              rows={a.protocols}
              rowKey={(p) => p.proto}
              initialSort={{ key: 'flows', dir: 'desc' }}
            />
          </Panel>
        </>
      )}
    </div>
  )
}

