import { motion } from 'framer-motion'
import { Download, RotateCcw, AlertTriangle, Loader, CheckCircle2, Circle, AlertCircle, ShieldCheck } from 'lucide-react'
import type { PlaybookData } from './ThreatConsole'

/* ─────────────────────────────────────────
   Pipeline stage definitions
───────────────────────────────────────── */
const PLAYBOOK_STAGES: { key: string; label: string; sublabel: string }[] = [
  { key: 'gather_context',        label: 'Gather Context',   sublabel: 'Fetching clusters & MITRE data' },
  { key: 'synthesize',            label: 'Synthesise',       sublabel: 'Building incident narrative' },
  { key: 'plan_response',         label: 'Plan Response',    sublabel: 'Creating remediation steps' },
  { key: 'ground_and_verify',     label: 'Ground & Verify',  sublabel: 'Checking evidence citations' },
  { key: 'correct_with_grounding',label: 'Correct',          sublabel: 'Correcting hallucinated IDs' },
  { key: 'assemble',              label: 'Assemble',         sublabel: 'Finalising playbook report' },
]

/* ─────────────────────────────────────────
   Props
───────────────────────────────────────── */
interface PlaybookViewProps {
  playbookData: PlaybookData | null
  isLoading: boolean
  playbookPhase?: string | null
  onReset?: () => void
}

/* ─────────────────────────────────────────
   Severity badge color
───────────────────────────────────────── */
function severityColor(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL': return 'var(--red, #ef4444)'
    case 'HIGH':     return 'var(--orange, #f97316)'
    case 'MEDIUM':   return 'var(--yellow, #eab308)'
    case 'INFO':     return '#72edc7'
    default:         return 'var(--muted, #888)'
  }
}

/* ─────────────────────────────────────────
   Severity icon component
───────────────────────────────────────── */
function SeverityIcon({ severity }: { severity: string }) {
  if (severity.toUpperCase() === 'INFO') {
    return <ShieldCheck size={11} />
  }
  return <AlertTriangle size={11} />
}

/* ─────────────────────────────────────────
   Format citation text — replaces [log: X] and [cluster: Y] with styled spans
───────────────────────────────────────── */
function formatCitations(text: string) {
  const parts = text.split(/(\[(?:log|cluster):\s*[^\]]+\])/g)
  return parts.map((part, i) => {
    if (/^\[(?:log|cluster):/.test(part)) {
      return (
        <code key={i} className="pb-inline-code" style={{ fontSize: '0.82em' }}>
          {part}
        </code>
      )
    }
    return part
  })
}

/* ─────────────────────────────────────────
   Step-wise Progress Bar
───────────────────────────────────────── */
function PlaybookProgressBar({ currentPhase }: { currentPhase: string | null | undefined }) {
  const activeIndex = PLAYBOOK_STAGES.findIndex(s => s.key === currentPhase)

  return (
    <motion.div
      className="pb-progress-wrap"
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: [0.4, 0, 0.2, 1] }}
    >
      {/* Header */}
      <div className="pb-progress-header">
        <div className="pb-progress-header-dot" />
        <span className="pb-progress-header-title">Generating Incident Playbook</span>
      </div>
      <p className="pb-progress-subtext">
        AI pipeline running — grounding agent will verify all evidence citations
      </p>

      {/* Stage list */}
      <div className="pb-progress-stages">
        {PLAYBOOK_STAGES.map((stage, idx) => {
          const isDone    = activeIndex >= 0 && idx < activeIndex
          const isActive  = idx === activeIndex
          const isPending = activeIndex < 0 ? true : idx > activeIndex

          return (
            <div key={stage.key} className="pb-progress-row">
              {/* Connector line (above, except first) */}
              {idx > 0 && (
                <div className={`pb-progress-connector ${isDone ? 'done' : isActive ? 'active' : ''}`} />
              )}

              <div className={`pb-progress-stage ${isActive ? 'active' : isDone ? 'done' : 'pending'}`}>
                {/* Icon */}
                <div className={`pb-progress-icon ${isActive ? 'active' : isDone ? 'done' : 'pending'}`}>
                  {isDone    && <CheckCircle2 size={14} />}
                  {isActive  && <Loader size={14} className="pb-spin" />}
                  {isPending && <Circle size={14} />}
                </div>

                {/* Labels */}
                <div className="pb-progress-labels">
                  <span className={`pb-progress-label ${isActive ? 'active' : isDone ? 'done' : ''}`}>
                    {stage.label}
                  </span>
                  <span className={`pb-progress-sublabel ${isActive ? 'active' : ''}`}>
                    {isDone   ? 'Complete'    : stage.sublabel}
                  </span>
                </div>

                {/* Status badge */}
                {isActive && (
                  <motion.span
                    className="pb-progress-badge"
                    initial={{ opacity: 0, scale: 0.85 }}
                    animate={{ opacity: 1, scale: 1 }}
                  >
                    RUNNING
                  </motion.span>
                )}
                {isDone && (
                  <span className="pb-progress-badge done">DONE</span>
                )}
              </div>
            </div>
          )
        })}
      </div>

      {/* Grounding callout */}
      <div className="pb-progress-callout">
        <AlertCircle size={13} style={{ flexShrink: 0, color: '#f5b86b', marginTop: 1 }} />
        <span>
          <strong>Grounding Agent</strong> — after synthesis, every evidence citation is verified
          against real Elasticsearch log IDs. Hallucinated references are automatically corrected.
        </span>
      </div>
    </motion.div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function PlaybookView({ playbookData, isLoading, playbookPhase, onReset }: PlaybookViewProps) {
  /* ── Loading state ── */
  if (isLoading || !playbookData) {
    return (
      <div className="pb-outer" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        {isLoading
          ? <PlaybookProgressBar currentPhase={playbookPhase} />
          : (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16, color: 'var(--muted)' }}
            >
              <Loader size={28} style={{ animation: 'pb-spin-anim 1.2s linear infinite', color: '#72edc7' }} />
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--muted)' }}>
                No playbook data available
              </span>
            </motion.div>
          )
        }
      </div>
    )
  }

  /* ── Error state ── */
  if (playbookData.error || !playbookData.executiveSummary) {
    return (
      <div className="pb-outer" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          style={{
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: 16,
            color: 'var(--muted)',
            maxWidth: 500,
            textAlign: 'center',
          }}
        >
          <AlertTriangle size={28} style={{ color: '#f5b86b' }} />
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: '#f5b86b' }}>
            Playbook generation encountered an issue
          </span>
          <span style={{ fontSize: 11, color: '#999', lineHeight: 1.6 }}>
            {playbookData.error || 'The LLM did not return a complete playbook. Try re-running the analysis.'}
          </span>
          {onReset && (
            <button
              className="pb-toolbar-btn"
              onClick={onReset}
              style={{ marginTop: 8 }}
            >
              <RotateCcw size={13} />
              Start New Analysis
            </button>
          )}
        </motion.div>
      </div>
    )
  }

  const report = playbookData

  const generatedAtFormatted = (() => {
    try {
      return new Date(report.generatedAt).toLocaleString('en-GB', {
        day: '2-digit', month: 'long', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
        hour12: false,
      })
    } catch {
      return report.generatedAt
    }
  })()

  return (
    <div className="pb-outer">
      {/* ── Toolbar ── */}
      <div className="pb-toolbar no-print">
        <div className="pb-toolbar-left">
          {onReset && (
            <button className="pb-toolbar-btn" onClick={onReset}>
              <RotateCcw size={13} />
              Start New Analysis
            </button>
          )}
        </div>
        <div className="pb-toolbar-right">
          <button
            className="pb-toolbar-btn pb-toolbar-btn-primary"
            onClick={() => window.print()}
          >
            <Download size={13} />
            Download as PDF
          </button>
        </div>
      </div>

      {/* ── The Document ── */}
      <motion.div
        className="pb-document"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, ease: [0.4, 0, 0.2, 1] }}
      >
        {/* Cover / Header */}
        <div className="pb-cover">
          <div className="pb-cover-classification">
            {report.classification || 'CONFIDENTIAL — INTERNAL USE ONLY'}
          </div>
          <h1 className="pb-cover-title">Automated Incident Response Playbook</h1>
          <div className="pb-cover-subtitle">CRIB Eyes Threat Analysis Console</div>

          <div className="pb-cover-meta">
            <table className="pb-meta-table">
              <tbody>
                <tr>
                  <td className="pb-meta-key">Case Reference</td>
                  <td className="pb-meta-val">{report.caseId}</td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Generated</td>
                  <td className="pb-meta-val">{generatedAtFormatted}</td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Severity</td>
                  <td className="pb-meta-val">
                    <span className="pb-severity-inline" style={{ color: severityColor(report.severity) }}>
                      <SeverityIcon severity={report.severity} />
                      {report.severity}
                    </span>
                  </td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Source System</td>
                  <td className="pb-meta-val">CRIB Eyes — Automated Pipeline v1.0</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="pb-cover-rule" />
        </div>

        {/* ── 1. Executive Summary ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">1. Executive Summary</h2>
          <p className="pb-body-text">{formatCitations(report.executiveSummary)}</p>
        </div>

        {/* ── 2. Attack Chain ── */}
        {report.mitreChain.length > 0 && (
          <div className="pb-section">
            <h2 className="pb-section-heading">2. MITRE ATT&CK Kill Chain</h2>
            <p className="pb-body-text pb-body-text-sm">
              The following MITRE ATT&CK techniques were identified in chronological order of execution:
            </p>
            <table className="pb-data-table">
              <thead>
                <tr>
                  <th>Technique ID</th>
                  <th>Tactic</th>
                  <th>Technique Name</th>
                </tr>
              </thead>
              <tbody>
                {report.mitreChain.map((t) => (
                  <tr key={t.id}>
                    <td className="pb-mono">{t.id}</td>
                    <td>{t.tactic}</td>
                    <td>{t.name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* ── 3. Affected Entities ── */}
        {report.affectedEntities.length > 0 && (
          <div className="pb-section">
            <h2 className="pb-section-heading">3. Affected Entities</h2>
            <p className="pb-body-text pb-body-text-sm">
              The following entities were identified as compromised or directly involved in the attack chain:
            </p>
            <ul className="pb-entity-list">
              {report.affectedEntities.map((e) => (
                <li key={e} className="pb-entity-item">
                  <code className="pb-inline-code">{e}</code>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* ── 4. Indicators of Compromise ── */}
        {report.iocs.length > 0 && (
          <div className="pb-section">
            <h2 className="pb-section-heading">4. Indicators of Compromise (IOCs)</h2>
            <table className="pb-data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {report.iocs.map((ioc) => (
                  <tr key={ioc.value}>
                    <td className="pb-mono">{ioc.type}</td>
                    <td className="pb-mono">{ioc.value}</td>
                    <td>{ioc.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* ── 5. Remediation Steps ── */}
        {report.remediationSteps.length > 0 && (
          <div className="pb-section">
            <h2 className="pb-section-heading">5. Remediation Steps</h2>
            <p className="pb-body-text pb-body-text-sm">
              The following actions should be executed in the order listed. Steps marked with commands
              should be performed by a qualified systems administrator.
            </p>

            {report.remediationSteps.map((step) => (
              <div key={step.id} className="pb-step">
                <h3 className="pb-step-heading">
                  {step.id}.{'\u00A0'}{step.title}
                </h3>
                <p className="pb-body-text">{step.description}</p>
                {step.commands.length > 0 && (
                  <pre className="pb-code-block">
                    {step.commands.map((cmd) => (
                      <div key={cmd} className="pb-code-line">
                        <span className="pb-code-prompt">$</span> {cmd}
                      </div>
                    ))}
                  </pre>
                )}
                {step.evidence && step.evidence.length > 0 && (
                  <div style={{ marginTop: 6, fontSize: 11, color: 'var(--muted)', fontFamily: 'var(--font-mono)' }}>
                    Evidence: {step.evidence.join(', ')}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* ── Footer ── */}
        <div className="pb-doc-footer">
          <span>Auto-generated by CRIB Eyes · Case {report.caseId}</span>
          <span>{report.classification || 'CONFIDENTIAL — INTERNAL USE ONLY'}</span>
        </div>
      </motion.div>
    </div>
  )
}
