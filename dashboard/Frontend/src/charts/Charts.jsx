// The chart set. All take already-computed rows; colours come from utils/labels.
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { useReducedMotion } from 'framer-motion'
import ChartTooltip from './ChartTooltip'
import { compactNumber, timeTickFormatter } from '../utils/format'

const AXIS = { stroke: '#8f969d', fontSize: 11, tickLine: false }
const GRID = <CartesianGrid strokeDasharray="3 3" stroke="#30353a" vertical={false} />

function timeAxis(rows) {
  return <XAxis dataKey="t" type="number" scale="time" domain={['dataMin', 'dataMax']} tickFormatter={timeTickFormatter(rows)} {...AXIS} minTickGap={36} />
}

function useAnimate() {
  return !useReducedMotion()
}

export function Legend({ items }) {
  return (
    <div className="legend">
      {items.map((item) => (
        <span key={item.key}><span className="label-dot" style={{ background: item.color }} />{item.text}</span>
      ))}
    </div>
  )
}

// Flows over time: all flows and the ones the pipeline marked malicious.
export function TrafficOverTimeChart({ rows, height = 230 }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={rows} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
        {GRID}
        {timeAxis(rows)}
        <YAxis {...AXIS} allowDecimals={false} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip />} />
        <Area type="monotone" dataKey="total" name="All flows" stroke="#4db8f5" fill="#4db8f5" fillOpacity={0.14} strokeWidth={1.6} isAnimationActive={animate} animationDuration={400} />
        <Area type="monotone" dataKey="malicious" name="Malicious flows" stroke="#ff3b3b" fill="#ff3b3b" fillOpacity={0.18} strokeWidth={1.6} isAnimationActive={animate} animationDuration={400} />
      </AreaChart>
    </ResponsiveContainer>
  )
}

// Stacked bars: flows over time by label. series from utils/stats labelSeries().
export function FlowsByLabelChart({ rows, series, height = 230 }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={rows} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
        {GRID}
        {timeAxis(rows)}
        <YAxis {...AXIS} allowDecimals={false} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        {series.map((item) => (
          <Bar key={item.key} dataKey={item.key} name={item.name} stackId="labels" fill={item.color}
            isAnimationActive={animate} animationDuration={400} maxBarSize={22} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

// One line per label over time.
export function LabelLinesChart({ rows, series, height = 230 }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={rows} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
        {GRID}
        {timeAxis(rows)}
        <YAxis {...AXIS} allowDecimals={false} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip />} />
        {series.map((item) => (
          <Line key={item.key} type="monotone" dataKey={item.key} name={item.name} stroke={item.color}
            dot={false} strokeWidth={1.8} isAnimationActive={animate} animationDuration={400} />
        ))}
      </LineChart>
    </ResponsiveContainer>
  )
}

// Donut with the total in the middle. rows: [{ key, name, value, color }].
export function DonutChart({ rows, height = 200, centerLabel }) {
  const animate = useAnimate()
  const total = rows.reduce((sum, row) => sum + row.value, 0)
  if (!total) return <p className="muted" style={{ padding: '30px 0', textAlign: 'center' }}>No data in the current filters</p>
  return (
    <div style={{ position: 'relative' }}>
      <ResponsiveContainer width="100%" height={height}>
        <PieChart>
          <Tooltip content={<ChartTooltip timeAxis={false} />} />
          <Pie data={rows} dataKey="value" nameKey="name" innerRadius="62%" outerRadius="88%" paddingAngle={1.5} stroke="none"
            isAnimationActive={animate} animationDuration={500}>
            {rows.map((row) => <Cell key={row.key} fill={row.color} />)}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
      <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', pointerEvents: 'none' }}>
        <div style={{ textAlign: 'center' }}>
          <div className="num" style={{ fontSize: 20, fontWeight: 600 }}>{total.toLocaleString()}</div>
          <div className="muted" style={{ fontSize: 11 }}>{centerLabel}</div>
        </div>
      </div>
    </div>
  )
}

// Horizontal-axis category bars. rows: [{ name, value, color? }].
export function CategoryBarChart({ rows, height = 220, color = '#4db8f5', unit = '', valueName = 'Flows' }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={rows} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
        {GRID}
        <XAxis dataKey="name" {...AXIS} interval={0} />
        <YAxis {...AXIS} allowDecimals={false} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip timeAxis={false} unit={unit} />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        <Bar dataKey="value" name={valueName} isAnimationActive={animate} animationDuration={400} maxBarSize={36} radius={[3, 3, 0, 0]}>
          {rows.map((row) => <Cell key={row.name} fill={row.color ?? color} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

// Small bars for one alert's or device's timeline.
export function MiniTimelineChart({ rows, color, height = 90 }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={rows} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
        {timeAxis(rows)}
        <YAxis {...AXIS} allowDecimals={false} width={40} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        <Bar dataKey="total" name="Flows" fill={color} isAnimationActive={animate} animationDuration={300} maxBarSize={16} />
      </BarChart>
    </ResponsiveContainer>
  )
}

// Stacked bars over time for any set of numeric series. series: [{ key, name, color }].
export function StackedSeriesChart({ rows, series, height = 220 }) {
  const animate = useAnimate()
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={rows} margin={{ top: 6, right: 8, left: -14, bottom: 0 }}>
        {GRID}
        {timeAxis(rows)}
        <YAxis {...AXIS} allowDecimals={false} tickFormatter={compactNumber} />
        <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
        {series.map((item) => (
          <Bar key={item.key} dataKey={item.key} name={item.name} stackId="s" fill={item.color} isAnimationActive={animate} animationDuration={400} maxBarSize={22} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}
