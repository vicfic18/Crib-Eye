import React, { useEffect, useRef, useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Terminal, Braces, CheckCircle, AlertTriangle, Zap, Loader } from 'lucide-react'
import type { IngestSSEEvent, EcsRecord } from './ThreatConsole'

/* ─────────────────────────────────────────
   Props
───────────────────────────────────────── */
interface NormalizationViewProps {
  isRevisiting: boolean
  sseEvents: IngestSSEEvent[]
  ingestResult: IngestSSEEvent['result'] | null
  ecsRecords: EcsRecord[]
  ecsTotal: number
  isLoading: boolean
}

/* ─────────────────────────────────────────
   Pipeline step labels for SSE stream
───────────────────────────────────────── */
const STEP_LABELS: Record<string, string> = {
  upload: 'Upload',
  extract_data: 'Extract Data',
  generate_signature: 'Generate Signature',
  llm_schema_mapper: 'LLM Schema Mapper',
  transform_to_ecs: 'Transform to ECS',
  es_insert: 'Elasticsearch Insert',
}

const STATUS_COLORS: Record<string, string> = {
  started: '#f5b86b',
  done: '#72edc7',
  error: '#df7588',
  skipped: '#a1b6af',
}

/* ─────────────────────────────────────────
   JSON syntax highlighter (trusted backend data only)
───────────────────────────────────────── */
function highlightJson(obj: EcsRecord): React.JSX.Element[] {
  const lines: React.JSX.Element[] = []
  const entries = Object.entries(obj)

  lines.push(<span key="open" style={{ color: '#5a7a8a' }}>{'{'}</span>)
  entries.forEach(([key, value], i) => {
    const valStr = JSON.stringify(value)
    let valColor = '#b8e5d4'
    if (typeof value === 'boolean') valColor = '#f5b86b'
    else if (value === null) valColor = '#df7588'
    else if (typeof value === 'number') valColor = '#a5d6f5'

    lines.push(
      <div key={key} style={{ paddingLeft: 16 }}>
        <span style={{ color: '#72edc7' }}>"{key}"</span>
        <span style={{ color: '#5a7a8a' }}>: </span>
        <span style={{ color: valColor }}>{valStr}</span>
        {i < entries.length - 1 && <span style={{ color: '#5a7a8a' }}>,</span>}
      </div>
    )
  })
  lines.push(<span key="close" style={{ color: '#5a7a8a' }}>{'}'}</span>)

  return lines
}

function formatEventDetail(evt: IngestSSEEvent): string {
  const parts: string[] = []
  if (evt.records != null) parts.push(`${evt.records} records`)
  if (evt.format) parts.push(`format: ${evt.format}`)
  if (evt.ecs_count != null) parts.push(`${evt.ecs_count} ECS docs`)
  if (evt.inserted != null) parts.push(`${evt.inserted} inserted`)
  if (evt.failed != null && evt.failed > 0) parts.push(`${evt.failed} failed`)
  if (evt.cache_hit != null) parts.push(evt.cache_hit ? 'cache hit' : 'cache miss')
  if (evt.elapsed_ms != null) parts.push(`${evt.elapsed_ms}ms`)
  if (evt.error) parts.push(`error: ${evt.error}`)
  return parts.join(' · ')
}

/* ─────────────────────────────────────────
   Sub-components
───────────────────────────────────────── */
function SSEStream({ events, isRevisiting }: { events: IngestSSEEvent[]; isRevisiting: boolean }) {
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight
    }
  }, [events])

  return (
    <div className="norm-panel">
      <div className="norm-panel-header">
        <Terminal size={13} style={{ color: '#72edc7' }} />
        <span className="norm-panel-title">Pipeline Stream</span>
        {events.length > 0 && events[events.length - 1].status !== 'complete' && (
          <span className="norm-live-badge">● LIVE</span>
        )}
        {events.length > 0 && events[events.length - 1].status === 'complete' && (
          <span style={{ fontSize: 10, color: '#72edc7', fontFamily: 'var(--font-mono)' }}>
            COMPLETE
          </span>
        )}
      </div>
      <div className="norm-log-body" ref={containerRef}>
        {events.length === 0 && (
          <div style={{ padding: 20, textAlign: 'center', color: 'var(--muted)', fontSize: 12 }}>
            <Loader size={16} style={{ animation: 'spin 1s linear infinite', margin: '0 auto 8px', display: 'block' }} />
            Waiting for pipeline events...
          </div>
        )}
        <AnimatePresence initial={false}>
          {events.map((evt, i) => {
            const stepLabel = evt.step ? (STEP_LABELS[evt.step] ?? evt.step) : 'Pipeline'
            const statusColor = STATUS_COLORS[evt.status ?? ''] ?? 'var(--muted)'
            const detail = formatEventDetail(evt)

            return (
              <motion.div
                key={i}
                initial={isRevisiting ? false : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25 }}
                className="norm-log-line"
              >
                <span className="norm-log-ts" style={{ color: statusColor, minWidth: 70 }}>
                  [{(evt.status ?? 'info').toUpperCase()}]
                </span>
                <span style={{ color: '#72edc7', marginRight: 8, fontWeight: 600 }}>
                  {stepLabel}
                </span>
                {detail && (
                  <span className="norm-log-rest" style={{ color: 'var(--muted)' }}>
                    {detail}
                  </span>
                )}
              </motion.div>
            )
          })}
        </AnimatePresence>
      </div>
    </div>
  )
}

function EcsViewer({
  isRevisiting,
  ecsRecords,
}: {
  isRevisiting: boolean
  ecsRecords: EcsRecord[]
}) {
  const [activeIdx, setActiveIdx] = useState(0)

  useEffect(() => {
    if (isRevisiting || ecsRecords.length === 0) return
    const id = setInterval(() => {
      setActiveIdx((i) => (i + 1) % ecsRecords.length)
    }, 2800)
    return () => clearInterval(id)
  }, [isRevisiting, ecsRecords.length])

  const safeIdx = ecsRecords.length > 0 ? activeIdx % ecsRecords.length : 0

  if (ecsRecords.length === 0) {
    return (
      <div className="norm-panel">
        <div className="norm-panel-header">
          <Braces size={13} style={{ color: '#72edc7' }} />
          <span className="norm-panel-title">ECS Output</span>
          <span className="norm-ecs-badge">Elastic Common Schema</span>
        </div>
        <div className="norm-ecs-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <div style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 12 }}>
            <Loader size={16} style={{ animation: 'spin 1s linear infinite', margin: '0 auto 8px', display: 'block' }} />
            ECS records will appear after ingestion...
          </div>
        </div>
      </div>
    )
  }

  const record = ecsRecords[safeIdx]

  return (
    <div className="norm-panel">
      <div className="norm-panel-header">
        <Braces size={13} style={{ color: '#72edc7' }} />
        <span className="norm-panel-title">ECS Output</span>
        <span className="norm-ecs-badge">Elastic Common Schema</span>
      </div>
      <div className="norm-ecs-body">
        <AnimatePresence mode="wait">
          <motion.pre
            key={safeIdx}
            className="norm-ecs-pre"
            initial={isRevisiting ? false : { opacity: 0, x: 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={isRevisiting ? {} : { opacity: 0, x: -10 }}
            transition={{ duration: 0.3 }}
            style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
          >
            {highlightJson(record)}
          </motion.pre>
        </AnimatePresence>
      </div>
      <div className="norm-ecs-footer">
        {ecsRecords.slice(0, 10).map((_, i) => (
          <button
            key={i}
            className={`norm-ecs-dot${i === safeIdx ? ' active' : ''}`}
            onClick={() => setActiveIdx(i)}
          />
        ))}
        {ecsRecords.length > 10 && (
          <span style={{ fontSize: 9, color: 'var(--muted)', marginLeft: 4 }}>
            +{ecsRecords.length - 10} more
          </span>
        )}
      </div>
    </div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function NormalizationView({
  isRevisiting,
  sseEvents,
  ingestResult,
  ecsRecords,
  ecsTotal,
  isLoading,
}: NormalizationViewProps) {
  const logsProcessed = ingestResult?.records_processed ?? (isLoading ? 0 : (ecsTotal || ecsRecords.length))
  const insertFailed = ingestResult?.failed ?? 0
  const elapsedMs = ingestResult?.elapsed_ms

  const metrics = [
    {
      label: 'Logs Processed',
      value: logsProcessed > 0 ? logsProcessed.toLocaleString() : isLoading ? '...' : '0',
      icon: CheckCircle,
      color: '#72edc7',
    },
    {
      label: 'Insert Failures',
      value: insertFailed > 0 ? insertFailed.toLocaleString() : isLoading ? '...' : '0',
      icon: AlertTriangle,
      color: insertFailed > 0 ? '#df7588' : '#53ddb0',
    },
    {
      label: 'Pipeline Time',
      value: elapsedMs != null ? `${(elapsedMs / 1000).toFixed(1)}s` : isLoading ? '...' : '--',
      icon: Zap,
      color: '#72edc7',
    },
  ]

  return (
    <div className="norm-view">
      {/* Metric Bar */}
      <div className="norm-metric-bar">
        {metrics.map((m, i) => (
          <motion.div
            key={m.label}
            className="norm-metric-card"
            initial={isRevisiting ? false : { opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: isRevisiting ? 0 : i * 0.08 }}
          >
            <m.icon size={14} style={{ color: m.color, flexShrink: 0 }} />
            <div>
              <div className="norm-metric-value" style={{ color: m.color }}>{m.value}</div>
              <div className="norm-metric-label">{m.label}</div>
            </div>
          </motion.div>
        ))}
      </div>

      {/* Split panels */}
      <div className="norm-split">
        <motion.div
          style={{ flex: 1, minWidth: 0, display: 'flex' }}
          initial={isRevisiting ? false : { opacity: 0, x: -20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.15 }}
        >
          <SSEStream events={sseEvents} isRevisiting={isRevisiting} />
        </motion.div>
        <motion.div
          style={{ flex: 1, minWidth: 0, display: 'flex' }}
          initial={isRevisiting ? false : { opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.25 }}
        >
          <EcsViewer isRevisiting={isRevisiting} ecsRecords={ecsRecords} />
        </motion.div>
      </div>
    </div>
  )
}
