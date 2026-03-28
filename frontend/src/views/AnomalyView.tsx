import { useMemo } from 'react'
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
import { AlertOctagon, Clock, Users, Loader } from 'lucide-react'
import type { FeatureDoc, AnomalyEntity, ClusterDoc, EcsRecord } from './ThreatConsole'

/* ─────────────────────────────────────────
   Props
───────────────────────────────────────── */
interface AnomalyViewProps {
  isRevisiting: boolean
  featureDocs: FeatureDoc[]
  anomalies: AnomalyEntity[]
  clusters: ClusterDoc[]
  ecsRecords: EcsRecord[]
  isLoading: boolean
}

/* ─────────────────────────────────────────
   Build scatter data from real backend data
───────────────────────────────────────── */
interface ChartPoint {
  x: number
  y: number
  entity: string
  percentile: string
  type: 'normal' | 'anomaly'
}

function buildScatterData(
  featureDocs: FeatureDoc[],
  anomalies: AnomalyEntity[],
  ecsRecords: EcsRecord[],
): { normal: ChartPoint[]; anomalous: ChartPoint[] } {
  // Build a time lookup: entity value -> earliest timestamp minute offset
  const entityTimeMap = new Map<string, number>()

  // Find the earliest timestamp across all records to use as base
  let baseTime = Infinity
  for (const rec of ecsRecords) {
    const ts = rec['@timestamp'] as string | undefined
    if (ts) {
      const t = new Date(ts).getTime()
      if (t < baseTime) baseTime = t
    }
  }
  if (!isFinite(baseTime)) baseTime = Date.now()

  // Map entity values to time offsets in minutes from base
  for (const rec of ecsRecords) {
    const ts = rec['@timestamp'] as string | undefined
    if (!ts) continue
    const minuteOffset = Math.round((new Date(ts).getTime() - baseTime) / 60000)

    // Check common entity fields
    const entityFields = ['source.ip', 'user.name', 'host.hostname', 'host.name', 'destination.ip', 'process.name']
    for (const field of entityFields) {
      // Handle nested and flat ECS records
      let val: string | undefined
      if (typeof rec[field] === 'string') {
        val = rec[field] as string
      } else {
        // Try nested: e.g. rec.source?.ip
        const parts = field.split('.')
        let obj: unknown = rec
        for (const p of parts) {
          if (obj && typeof obj === 'object') {
            obj = (obj as Record<string, unknown>)[p]
          } else {
            obj = undefined
            break
          }
        }
        if (typeof obj === 'string') val = obj
      }

      if (val) {
        const key = `${field}::${val}`
        const existing = entityTimeMap.get(key)
        if (existing === undefined || minuteOffset < existing) {
          entityTimeMap.set(key, minuteOffset)
        }
      }
    }
  }

  const anomalySet = new Set(anomalies.map((a) => a.entity))

  // Map anomalies to chart points — use confidence_percentile for Y-axis
  const anomalous: ChartPoint[] = anomalies.map((a, idx) => {
    // Parse percentile like "92.3%" → 0.923
    const pctStr = a.confidence_percentile ?? ''
    const pctVal = pctStr ? parseFloat(pctStr.replace('%', '')) / 100 : Math.min(a.anomaly_score, 1)
    return {
      x: entityTimeMap.get(a.entity) ?? idx,
      y: pctVal,
      entity: a.entity,
      percentile: a.confidence_percentile ?? `${(a.anomaly_score * 100).toFixed(1)}%`,
      type: 'anomaly' as const,
    }
  })

  // Map non-anomalous feature docs to chart points (score 0)
  const normal: ChartPoint[] = featureDocs
    .filter((f) => !anomalySet.has(f.entity))
    .map((f, idx) => {
      // Try exact entity key first, then fallback to type::value
      const timeX =
        entityTimeMap.get(f.entity) ??
        entityTimeMap.get(`${f.entity_type}::${f.entity_value}`) ??
        idx
      return {
        x: timeX,
        y: 0,
        entity: f.entity,
        percentile: '0%',
        type: 'normal' as const,
      }
    })

  return { normal, anomalous }
}

/* ─────────────────────────────────────────
   Cluster card types
───────────────────────────────────────── */
interface ClusterCardData {
  id: string
  label: string
  timeWindow: string
  entities: string[]
  coherence: number
  temporal: number
  overlap: number
  severity: 'critical' | 'high' | 'medium'
  confidencePercentile: string
}

function clusterToCardData(c: ClusterDoc): ClusterCardData {
  // Use percentile if available, otherwise fallback to raw score
  const pctStr = c.confidence_percentile ?? ''
  const pctVal = pctStr ? parseFloat(pctStr.replace('%', '')) / 100 : c.anomaly_score
  const severity: ClusterCardData['severity'] =
    pctVal >= 0.8 ? 'critical' : pctVal >= 0.6 ? 'high' : 'medium'

  // Format time window
  let timeWindow = ''
  if (c.time_from && c.time_to) {
    const from = new Date(c.time_from)
    const to = new Date(c.time_to)
    const fmt = (d: Date) =>
      d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
    timeWindow = `${fmt(from)} – ${fmt(to)} UTC`
  }

  return {
    id: c.cluster_id.slice(0, 12),
    label: c.detected_tactics.length > 0
      ? c.detected_tactics.join(' + ')
      : `Cluster ${c.cluster_id.slice(0, 8)}`,
    timeWindow,
    entities: c.entity_ids,
    coherence: c.coherence_score,
    temporal: c.temporal_score,
    overlap: c.entity_overlap_score,
    severity,
    confidencePercentile: c.confidence_percentile ?? `${(c.anomaly_score * 100).toFixed(0)}%`,
  }
}

/* ─────────────────────────────────────────
   Sub-components
───────────────────────────────────────── */
const SEVERITY_COLOR: Record<ClusterCardData['severity'], string> = {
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

function ClusterCard({ cluster, index, isRevisiting }: { cluster: ClusterCardData; index: number; isRevisiting: boolean }) {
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
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <span className="cluster-confidence-badge" style={{ color }}>
            {cluster.confidencePercentile}
          </span>
          <span className="cluster-severity-badge" style={{ background: `${color}18`, color, borderColor: `${color}40` }}>
            {cluster.severity.toUpperCase()}
          </span>
        </div>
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

type RechartsTooltipProps = TooltipProps<number, string> & {
  payload?: Array<{ payload: ChartPoint }>
}

function CustomTooltip({ active, payload }: RechartsTooltipProps) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="scatter-tooltip">
      <div className="scatter-tooltip-entity">{d.entity}</div>
      <div className="scatter-tooltip-row"><span>Confidence</span><span style={{ color: '#72edc7' }}>{d.percentile}</span></div>
      <div className="scatter-tooltip-row"><span>T+{d.x}m</span></div>
    </div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function AnomalyView({
  isRevisiting,
  featureDocs,
  anomalies,
  clusters,
  ecsRecords,
  isLoading,
}: AnomalyViewProps) {
  const { normal, anomalous } = useMemo(
    () => buildScatterData(featureDocs, anomalies, ecsRecords),
    [featureDocs, anomalies, ecsRecords],
  )

  const clusterCards = useMemo(
    () => clusters.map(clusterToCardData),
    [clusters],
  )

  const hasData = normal.length > 0 || anomalous.length > 0

  // Compute x-axis domain
  const allX = [...normal, ...anomalous].map((p) => p.x)
  const maxX = allX.length > 0 ? Math.max(...allX, 1) : 59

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
            <div className="anomaly-section-title">Entity Confidence Percentile</div>
          </div>
          <div className="anomaly-legend">
            <span className="legend-dot" style={{ background: '#4a5568' }} />
            <span className="legend-label">Normal</span>
            <span className="legend-dot" style={{ background: '#df7588' }} />
            <span className="legend-label">Anomalous</span>
            <span className="legend-dash" />
            <span className="legend-label">Threshold 65th pctl</span>
          </div>
        </div>

        {isLoading && !hasData ? (
          <div style={{ height: 220, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <div style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 12 }}>
              <Loader size={20} style={{ animation: 'spin 1s linear infinite', margin: '0 auto 8px', display: 'block' }} />
              Running feature extraction & anomaly detection...
            </div>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={220}>
            <ScatterChart margin={{ top: 8, right: 24, bottom: 8, left: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e3040" vertical={false} />
              <XAxis
                dataKey="x"
                type="number"
                domain={[0, maxX]}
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
                tickFormatter={(v: number) => `${(v * 100).toFixed(0)}%`}
              />
              <Tooltip content={<CustomTooltip />} cursor={false} />
              <ReferenceLine
                y={0.65}
                stroke="#f5b86b"
                strokeDasharray="5 4"
                strokeWidth={1.5}
                label={{ value: 'threshold', position: 'right', fill: '#f5b86b', fontSize: 9, fontFamily: 'var(--font-mono)' }}
              />
              {normal.length > 0 && (
                <Scatter data={normal} fill="#2d4a5c" opacity={0.65} r={3} />
              )}
              {anomalous.length > 0 && (
                <Scatter data={anomalous} fill="#df7588" opacity={0.92} r={5} />
              )}
            </ScatterChart>
          </ResponsiveContainer>
        )}
      </motion.div>

      {/* ── Cluster Cards ── */}
      <div className="anomaly-clusters-section">
        <div className="anomaly-section-eyebrow" style={{ marginBottom: 12 }}>
          Correlation Engine — Incident Clusters
        </div>
        {isLoading && clusterCards.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 12, padding: 20 }}>
            <Loader size={16} style={{ animation: 'spin 1s linear infinite', margin: '0 auto 8px', display: 'block' }} />
            Clustering anomalies...
          </div>
        ) : clusterCards.length === 0 ? (
          <div style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 12, padding: 20 }}>
            No clusters detected.
          </div>
        ) : (
          <div className="cluster-grid">
            {clusterCards.map((c, i) => (
              <ClusterCard key={c.id} cluster={c} index={i} isRevisiting={isRevisiting} />
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
