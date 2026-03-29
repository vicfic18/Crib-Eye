import { motion } from 'framer-motion'
import { AlertCircle, FileSearch, Loader, Clock, Users, Database, ShieldCheck } from 'lucide-react'
import type { Observation, CandidateCase } from './ThreatConsole'

interface ObservationViewProps {
  isRevisiting: boolean
  observations: Observation[]
  candidateCases: CandidateCase[]
  coverage: number
  usedLlmFallback: boolean
  totalRecords: number
  isLoading: boolean
}

const SEVERITY_COLORS = {
  critical: '#df7588',
  high: '#f5b86b',
  medium: '#fde047',
  low: '#72edc7',
  info: '#a0aec0',
}

function StrategyBanner({
  records,
  coverage,
  usedLlmFallback,
}: {
  records: number
  coverage: number
  usedLlmFallback: boolean
}) {
  return (
    <div className="strategy-banner">
      <div className="strategy-icon-wrap">
        <FileSearch size={18} style={{ color: '#72edc7' }} />
      </div>
      <div className="strategy-text">
        <div className="strategy-title">Agentic Analysis Mode</div>
        <div className="strategy-subtitle">
          {records} records detected (below statistical threshold). Pipeline routed to deterministic extractors + LLM synthesis.
        </div>
      </div>
      <div className="strategy-stats">
        <div className="stat-pill">
          <Database size={12} />
          {records} events
        </div>
        <div className="stat-pill">
          <AlertCircle size={12} />
          {(coverage * 100).toFixed(0)}% coverage
        </div>
        {usedLlmFallback && (
          <div className="stat-pill fallback-pill">LLM Fallback Active</div>
        )}
      </div>
    </div>
  )
}

/* ─────────────────────────────────────────
   No Threats Detected Component
───────────────────────────────────────── */
function NoThreatsDetected({ isRevisiting, totalRecords }: { isRevisiting: boolean; totalRecords: number }) {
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
        All {totalRecords} events have been analyzed using deterministic extractors and LLM synthesis.
        No suspicious patterns or anomalous activity was identified in the dataset.
      </motion.p>
      <motion.div
        className="no-threats-stats"
        initial={isRevisiting ? false : { opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: isRevisiting ? 0 : 0.5 }}
      >
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">{totalRecords}</span>
          <span className="no-threats-stat-label">Events Analyzed</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Observations Found</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Cases Identified</span>
        </div>
      </motion.div>
    </motion.div>
  )
}

function ObservationCard({
  obs,
  index,
  isRevisiting,
}: {
  obs: Observation
  index: number
  isRevisiting: boolean
}) {
  const color = SEVERITY_COLORS[obs.severity] || SEVERITY_COLORS.info

  return (
    <motion.div
      className="obs-card"
      style={{ borderLeftColor: color }}
      initial={isRevisiting ? false : { opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: isRevisiting ? 0 : index * 0.1 }}
    >
      <div className="obs-card-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <AlertCircle size={14} style={{ color, flexShrink: 0 }} />
          <div>
            <div className="obs-type" style={{ color }}>
              {obs.type}
            </div>
            <div className="obs-summary">{obs.summary}</div>
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {obs.mitre_hint && (
            <span className="obs-mitre-hint">{obs.mitre_hint}</span>
          )}
          <span
            className="obs-severity-badge"
            style={{
              background: `${color}18`,
              color,
              borderColor: `${color}40`,
            }}
          >
            {obs.severity.toUpperCase()}
          </span>
        </div>
      </div>

      <div className="obs-meta-row">
        <Clock size={11} style={{ color: 'var(--muted)', flexShrink: 0 }} />
        <span className="obs-time">
          {new Date(obs.time_from.replace('Z', '+00:00')).toLocaleTimeString('en-GB')}
        </span>
        <Users
          size={11}
          style={{ color: 'var(--muted)', flexShrink: 0, marginLeft: 10 }}
        />
        <span className="obs-time">{obs.entities.length} entities</span>
      </div>

      <div className="obs-entities">
        {obs.entities.map((e) => (
          <span key={e} className="entity-tag">
            {e}
          </span>
        ))}
      </div>

      <div className="obs-events">
        {obs.event_ids.map((id) => (
          <span key={id} className="event-pill">
            {id}
          </span>
        ))}
      </div>
    </motion.div>
  )
}

function CaseSection({
  cCase,
  index,
  isRevisiting,
}: {
  cCase: CandidateCase
  index: number
  isRevisiting: boolean
}) {
  const color = SEVERITY_COLORS[cCase.severity] || SEVERITY_COLORS.info

  return (
    <motion.div
      className="case-section"
      initial={isRevisiting ? false : { opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, delay: isRevisiting ? 0 : index * 0.2 }}
    >
      <div className="case-header">
        <h3 className="case-title" style={{ color }}>
          Case {cCase.case_id.split('-').pop()}
        </h3>
        <span
          className="case-severity-badge"
          style={{
            background: `${color}18`,
            color,
            borderColor: `${color}40`,
          }}
        >
          {cCase.severity.toUpperCase()}
        </span>
      </div>
      <div className="case-timeline">
        {cCase.time_from && cCase.time_to && (
          <span className="case-time-range">
            {new Date(cCase.time_from.replace('Z', '+00:00')).toLocaleTimeString('en-GB')} -{' '}
            {new Date(cCase.time_to.replace('Z', '+00:00')).toLocaleTimeString('en-GB')}
          </span>
        )}
        <span className="case-meta-dot">•</span>
        <span>{cCase.event_ids.length} events</span>
        <span className="case-meta-dot">•</span>
        <span>{cCase.entity_ids.length} entities</span>
      </div>

      <div className="obs-grid">
        {cCase.observations.map((obs, i) => (
          <ObservationCard
            key={obs.observation_id}
            obs={obs}
            index={i}
            isRevisiting={isRevisiting}
          />
        ))}
      </div>
    </motion.div>
  )
}

export default function ObservationView({
  isRevisiting,
  candidateCases,
  coverage,
  usedLlmFallback,
  totalRecords,
  isLoading,
}: ObservationViewProps) {
  if (isLoading && candidateCases.length === 0) {
    return (
      <div
        className="anomaly-view"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          minHeight: 300,
        }}
      >
        <div style={{ textAlign: 'center', color: 'var(--muted)', fontSize: 13 }}>
          <Loader
            size={24}
            style={{
              animation: 'spin 1s linear infinite',
              margin: '0 auto 12px',
              display: 'block',
              color: '#72edc7',
            }}
          />
          Extracting deterministic observations...
        </div>
      </div>
    )
  }

  // Check if no threats were detected (no cases and no observations)
  const hasNoThreats = !isLoading && candidateCases.length === 0

  if (hasNoThreats) {
    return (
      <div className="anomaly-view">
        <NoThreatsDetected isRevisiting={isRevisiting} totalRecords={totalRecords} />
      </div>
    )
  }

  return (
    <div className="anomaly-view">
      <StrategyBanner
        records={totalRecords}
        coverage={coverage}
        usedLlmFallback={usedLlmFallback}
      />

      <div className="anomaly-section-eyebrow" style={{ marginTop: 24, marginBottom: 12 }}>
        Correlated Identity & Threat Cases
      </div>

      <div className="cases-list">
        {candidateCases.map((c, i) => (
          <CaseSection key={c.case_id} cCase={c} index={i} isRevisiting={isRevisiting} />
        ))}
      </div>
    </div>
  )
}
