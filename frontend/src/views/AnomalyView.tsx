import { motion } from 'framer-motion'
import {
  ScatterChart,
  Scatter,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  ResponsiveContainer,
} from 'recharts'
import type { TooltipProps } from 'recharts'
import { AlertOctagon, Clock, Users } from 'lucide-react'

/* ─────────────────────────────────────────
   Mock Data  (swap for live API later)
───────────────────────────────────────── */
const NORMAL_POINTS = Array.from({ length: 180 }, () => ({
  x: Math.round(Math.random() * 59),
  y: parseFloat((Math.random() * 0.52).toFixed(3)),
  type: 'normal',
  entity: `host-${Math.floor(Math.random() * 30 + 1).toString().padStart(2, '0')}`,
}))

const ANOMALOUS_POINTS = [
  { x: 8,  y: 0.91, type: 'anomaly', entity: 'source.ip::203.0.113.99' },
  { x: 11, y: 0.88, type: 'anomaly', entity: 'user.name::root' },
  { x: 14, y: 0.83, type: 'anomaly', entity: 'source.ip::185.220.101.47' },
  { x: 22, y: 0.95, type: 'anomaly', entity: 'host::ws-prod-07' },
  { x: 31, y: 0.79, type: 'anomaly', entity: 'user.name::deploy' },
  { x: 38, y: 0.87, type: 'anomaly', entity: 'source.ip::10.0.0.99' },
  { x: 44, y: 0.72, type: 'anomaly', entity: 'user.name::oracle' },
  { x: 52, y: 0.93, type: 'anomaly', entity: 'host::prod-server' },
]

interface ClusterData {
  id: string
  label: string
  timeWindow: string
  entities: string[]
  coherence: number
  temporal: number
  overlap: number
  severity: 'critical' | 'high' | 'medium'
}

const CLUSTERS: ClusterData[] = [
  {
    id: 'INC-001',
    label: 'Brute-Force + Credential Dump',
    timeWindow: '09:41 – 09:43 UTC',
    entities: ['source.ip::203.0.113.99', 'user.name::root', 'host::prod-server', 'host::ws-prod-07'],
    coherence: 0.94,
    temporal: 0.88,
    overlap: 0.91,
    severity: 'critical',
  },
  {
    id: 'INC-002',
    label: 'Lateral Scan + Firewall Probe',
    timeWindow: '09:42 – 09:44 UTC',
    entities: ['source.ip::10.0.0.99', 'source.ip::185.220.101.47', 'user.name::oracle'],
    coherence: 0.76,
    temporal: 0.81,
    overlap: 0.69,
    severity: 'high',
  },
  {
    id: 'INC-003',
    label: 'Privileged Execution Chain',
    timeWindow: '09:42 – 09:43 UTC',
    entities: ['user.name::deploy', 'user.name::root', 'host::prod-server'],
    coherence: 0.68,
    temporal: 0.72,
    overlap: 0.74,
    severity: 'medium',
  },
]

/* ─────────────────────────────────────────
   Sub-components
───────────────────────────────────────── */
const SEVERITY_COLOR: Record<ClusterData['severity'], string> = {
  critical: '#df7588',
  high: '#f5b86b',
  medium: '#72edc7',
}

function ScoreBar({ value, color, isRevisiting }: { value: number; color: string; isRevisiting: boolean }) {
  return (
    <div className="anomaly-score-bar-wrap">
      <div className="anomaly-score-bar-track">
        <motion.div
          className="anomaly-score-bar-fill"
          style={{ background: color }}
          initial={isRevisiting ? false : { width: 0 }}
          animate={{ width: `${value * 100}%` }}
          transition={{ duration: 0.8, ease: [0.4, 0, 0.2, 1] as [number,number,number,number] }}
        />
      </div>
      <span className="anomaly-score-val" style={{ color }}>{(value * 100).toFixed(0)}%</span>
    </div>
  )
}

function ClusterCard({ cluster, index, isRevisiting }: { cluster: ClusterData; index: number; isRevisiting: boolean }) {
  const color = SEVERITY_COLOR[cluster.severity]
  return (
    <motion.div
      className="cluster-card"
      style={{ borderLeftColor: color }}
      initial={isRevisiting ? false : { opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: isRevisiting ? 0 : index * 0.1 }}
    >
      <div className="cluster-card-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <AlertOctagon size={14} style={{ color, flexShrink: 0 }} />
          <div>
            <div className="cluster-id" style={{ color }}>{cluster.id}</div>
            <div className="cluster-label">{cluster.label}</div>
          </div>
        </div>
        <span className="cluster-severity-badge" style={{ background: `${color}18`, color, borderColor: `${color}40` }}>
          {cluster.severity.toUpperCase()}
        </span>
      </div>

      <div className="cluster-meta-row">
        <Clock size={11} style={{ color: 'var(--muted)', flexShrink: 0 }} />
        <span className="cluster-time">{cluster.timeWindow}</span>
        <Users size={11} style={{ color: 'var(--muted)', flexShrink: 0, marginLeft: 10 }} />
        <span className="cluster-time">{cluster.entities.length} entities</span>
      </div>

      <div className="cluster-entities">
        {cluster.entities.map((e) => (
          <span key={e} className="entity-tag">{e}</span>
        ))}
      </div>

      <div className="cluster-scores">
        {[
          { label: 'Coherence',      val: cluster.coherence },
          { label: 'Temporal',       val: cluster.temporal },
          { label: 'Entity Overlap', val: cluster.overlap },
        ].map((s) => (
          <div key={s.label} className="cluster-score-row">
            <span className="cluster-score-label">{s.label}</span>
            <ScoreBar value={s.val} color={color} isRevisiting={isRevisiting} />
          </div>
        ))}
      </div>
    </motion.div>
  )
}

interface ChartPoint { x: number; y: number; entity?: string; type: string }

type RechartsTooltipProps = TooltipProps<number, string> & {
  payload?: Array<{ payload: ChartPoint }>
}

function CustomTooltip({ active, payload }: RechartsTooltipProps) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="scatter-tooltip">
      <div className="scatter-tooltip-entity">{d.entity ?? 'normal'}</div>
      <div className="scatter-tooltip-row"><span>Score</span><span style={{ color: '#72edc7' }}>{d.y.toFixed(3)}</span></div>
      <div className="scatter-tooltip-row"><span>T+{d.x}m</span></div>
    </div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function AnomalyView({ isRevisiting }: { isRevisiting: boolean }) {
  return (
    <div className="anomaly-view">
      {/* ── Scatter Chart ── */}
      <motion.div
        className="anomaly-chart-section"
        initial={isRevisiting ? false : { opacity: 0, y: -12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45 }}
      >
        <div className="anomaly-chart-header">
          <div>
            <div className="anomaly-section-eyebrow">Isolation Forest Output</div>
            <div className="anomaly-section-title">Entity Anomaly Scores</div>
          </div>
          <div className="anomaly-legend">
            <span className="legend-dot" style={{ background: '#4a5568' }} />
            <span className="legend-label">Normal</span>
            <span className="legend-dot" style={{ background: '#df7588' }} />
            <span className="legend-label">Anomalous</span>
            <span className="legend-dash" />
            <span className="legend-label">Threshold 0.65</span>
          </div>
        </div>

        <ResponsiveContainer width="100%" height={220}>
          <ScatterChart margin={{ top: 8, right: 24, bottom: 8, left: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e3040" vertical={false} />
            <XAxis
              dataKey="x"
              type="number"
              domain={[0, 59]}
              tickCount={7}
              tick={{ fill: '#6b8a9a', fontSize: 10, fontFamily: 'var(--font-mono)' }}
              tickLine={false}
              axisLine={{ stroke: '#1e3040' }}
              label={{ value: 'Time (minutes)', position: 'insideBottomRight', offset: -4, fill: '#4a6070', fontSize: 10 }}
            />
            <YAxis
              dataKey="y"
              type="number"
              domain={[0, 1]}
              tickCount={5}
              tick={{ fill: '#6b8a9a', fontSize: 10, fontFamily: 'var(--font-mono)' }}
              tickLine={false}
              axisLine={false}
              tickFormatter={(v: number) => v.toFixed(1)}
            />
            <Tooltip content={<CustomTooltip />} cursor={false} />
            <ReferenceLine
              y={0.65}
              stroke="#f5b86b"
              strokeDasharray="5 4"
              strokeWidth={1.5}
              label={{ value: 'threshold', position: 'right', fill: '#f5b86b', fontSize: 9, fontFamily: 'var(--font-mono)' }}
            />
            <Scatter data={NORMAL_POINTS} fill="#2d4a5c" opacity={0.65} r={3} />
            <Scatter data={ANOMALOUS_POINTS} fill="#df7588" opacity={0.92} r={5} />
          </ScatterChart>
        </ResponsiveContainer>
      </motion.div>

      {/* ── Cluster Cards ── */}
      <div className="anomaly-clusters-section">
        <div className="anomaly-section-eyebrow" style={{ marginBottom: 12 }}>
          Correlation Engine — Incident Clusters
        </div>
        <div className="cluster-grid">
          {CLUSTERS.map((c, i) => (
            <ClusterCard key={c.id} cluster={c} index={i} isRevisiting={isRevisiting} />
          ))}
        </div>
      </div>
    </div>
  )
}
