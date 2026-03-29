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
import { AlertOctagon, Clock, Users, Loader, ShieldCheck } from 'lucide-react'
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
  type: 'normal' | 'anomaly'
}

function buildScatterData(
  featureDocs: FeatureDoc[],
  anomalies: AnomalyEntity[],
  _ecsRecords: EcsRecord[],
): { normal: ChartPoint[]; anomalous: ChartPoint[] } {
  const anomalySet = new Set(anomalies.map((a) => a.entity))

  // Normal entities get sequential indices starting at 0
  const normalDocs = featureDocs.filter((f) => !anomalySet.has(f.entity))
  const normal: ChartPoint[] = normalDocs.map((f, idx) => ({
    x: idx,
    y: 0,
    entity: f.entity,
    type: 'normal' as const,
  }))

  // Anomalous entities continue the index sequence
  const offset = normalDocs.length
  const anomalous: ChartPoint[] = anomalies.map((a, idx) => ({
    x: offset + idx,
    y: (a.confidence_score != null ? Math.min(a.confidence_score, 1) : Math.min(a.anomaly_score, 1)) * 100,
    entity: a.entity,
    type: 'anomaly' as const,
  }))

  return { normal, anomalous }
}

/* ─────────────────────────────────────────
   Cluster card types
───────────────────────────────────────── */
interface ClusterAnomalyInfo {
  entity: string
  anomalyScore: number
  confidenceScore: string
}

interface ClusterCardData {
  id: string
  label: string
  timeWindow: string
  entities: string[]
  anomalyCount: number
  anomalyDetails: ClusterAnomalyInfo[]
  coherence: number
  temporal: number
  overlap: number
  severity: 'critical' | 'high' | 'medium'
  confidencePercentile: string
}

function clusterToCardData(c: ClusterDoc, anomalies: AnomalyEntity[]): ClusterCardData {
  const score = c.confidence_score ?? c.anomaly_score
  const severity: ClusterCardData['severity'] =
    score >= 0.8 ? 'critical' : score >= 0.6 ? 'high' : 'medium'

  // Format time window
  let timeWindow = ''
  if (c.time_from && c.time_to) {
    const from = new Date(c.time_from)
    const to = new Date(c.time_to)
    const fmt = (d: Date) =>
      d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
    timeWindow = `${fmt(from)} – ${fmt(to)} UTC`
  }

  // Match anomalies to this cluster by entity_ids, deduplicated
  const entitySet = new Set(c.entity_ids)
  const seen = new Set<string>()
  const anomalyDetails: ClusterAnomalyInfo[] = anomalies
    .filter((a) => {
      if (!entitySet.has(a.entity) || seen.has(a.entity)) return false
      seen.add(a.entity)
      return true
    })
    .map((a) => ({
      entity: a.entity,
      anomalyScore: a.anomaly_score,
      confidenceScore: a.confidence_percentile
        ?? (a.confidence_score != null
          ? `${(a.confidence_score * 100).toFixed(1)}%`
          : `${(a.anomaly_score * 100).toFixed(1)}%`),
    }))

  return {
    id: c.cluster_id.slice(0, 12),
    label: c.detected_tactics.length > 0
      ? c.detected_tactics.join(' + ')
      : `Cluster ${c.cluster_id.slice(0, 8)}`,
    timeWindow,
    entities: c.entity_ids,
    anomalyCount: c.anomaly_ids.length,
    anomalyDetails,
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
        <span className="cluster-severity-badge" style={{ background: `${color}18`, color, borderColor: `${color}40` }}>
          {cluster.severity.toUpperCase()}
        </span>
      </div>

      <div className="cluster-meta-row">
        <Clock size={11} style={{ color: 'var(--muted)', flexShrink: 0 }} />
        <span className="cluster-time">{cluster.timeWindow}</span>
        <Users size={11} style={{ color: 'var(--muted)', flexShrink: 0, marginLeft: 10 }} />
        <span className="cluster-time">{cluster.entities.length} entities</span>
        <AlertOctagon size={11} style={{ color: 'var(--muted)', flexShrink: 0, marginLeft: 10 }} />
        <span className="cluster-time">{cluster.anomalyCount} anomalies</span>
      </div>

      {/* ── Anomalies in this cluster ── */}
      {cluster.anomalyDetails.length > 0 && (
        <div className="cluster-anomaly-list">
          <span className="cluster-anomaly-list-label">Anomalies</span>
          {cluster.anomalyDetails.map((a) => (
            <div key={a.entity} className="cluster-anomaly-row">
              <span className="cluster-anomaly-entity">{a.entity}</span>
              <span className="cluster-anomaly-score">{a.confidenceScore}</span>
            </div>
          ))}
        </div>
      )}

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
      <div className="scatter-tooltip-row"><span>Percentile</span><span style={{ color: '#72edc7' }}>{d.y.toFixed(1)}</span></div>
    </div>
  )
}

/* ─────────────────────────────────────────
   No Threats Detected Component
───────────────────────────────────────── */
function NoThreatsDetected({ isRevisiting, entityCount }: { isRevisiting: boolean; entityCount: number }) {
  return (
    <motion.div
      className="no-threats-container"
      initial={isRevisiting ? false : { opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.5, ease: [0.4, 0, 0.2, 1] as [number, number, number, number] }}
    >
      <motion.div
        className="no-threats-icon-wrap"
        initial={isRevisiting ? false : { scale: 0 }}
        animate={{ scale: 1 }}
        transition={{ duration: 0.4, delay: isRevisiting ? 0 : 0.2, type: 'spring', stiffness: 200 }}
      >
        <ShieldCheck size={64} strokeWidth={1.5} />
      </motion.div>
      <motion.h2
        className="no-threats-title"
        initial={isRevisiting ? false : { opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: isRevisiting ? 0 : 0.3 }}
      >
        No Threats Detected
      </motion.h2>
      <motion.p
        className="no-threats-subtitle"
        initial={isRevisiting ? false : { opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: isRevisiting ? 0 : 0.4 }}
      >
        All {entityCount} entities analyzed are within normal behavioral parameters.
        No anomalous activity was identified in the dataset.
      </motion.p>
      <motion.div
        className="no-threats-stats"
        initial={isRevisiting ? false : { opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: isRevisiting ? 0 : 0.5 }}
      >
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">{entityCount}</span>
          <span className="no-threats-stat-label">Entities Analyzed</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Anomalies Found</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Clusters Formed</span>
        </div>
      </motion.div>
    </motion.div>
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
    () => clusters.map((c) => clusterToCardData(c, anomalies)),
    [clusters, anomalies],
  )

  const hasData = normal.length > 0 || anomalous.length > 0
  const hasNoThreats = !isLoading && hasData && anomalies.length === 0 && clusters.length === 0

  // Compute x-axis domain
  const allX = [...normal, ...anomalous].map((p) => p.x)
  const maxX = allX.length > 0 ? Math.max(...allX, 1) : 59

  // Compute y-axis max
  const allY = [...normal, ...anomalous].map((p) => p.y)
  const maxY = allY.length > 0 ? Math.min(Math.max(...allY) + 10, 100) : 100

  // Show "No Threats Detected" UI when analysis is complete but no anomalies found
  if (hasNoThreats) {
    return (
      <div className="anomaly-view">
        <NoThreatsDetected isRevisiting={isRevisiting} entityCount={featureDocs.length} />
      </div>
    )
  }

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
                label={{ value: 'Entities', position: 'insideBottomRight', offset: -4, fill: '#4a6070', fontSize: 10 }}
              />
              <YAxis
                dataKey="y"
                type="number"
                domain={[0, maxY]}
                tickCount={5}
                tick={{ fill: '#6b8a9a', fontSize: 10, fontFamily: 'var(--font-mono)' }}
                tickLine={false}
                axisLine={false}
                tickFormatter={(v: number) => v.toFixed(0)}
              />
              <Tooltip content={<CustomTooltip />} cursor={false} isAnimationActive={false} />
              <ReferenceLine
                y={65}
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
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 12, marginBottom: 12 }}>
          <div className="anomaly-section-eyebrow" style={{ marginBottom: 0 }}>
            Correlation Engine — Incident Clusters
          </div>
          {clusterCards.length > 0 && (
            <span style={{ fontSize: 11, color: 'var(--muted)', fontFamily: 'var(--font-mono)' }}>
              {anomalies.length} anomalies detected · {clusterCards.reduce((sum, c) => sum + c.anomalyCount, 0)} clustered across {clusterCards.length} clusters
            </span>
          )}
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
