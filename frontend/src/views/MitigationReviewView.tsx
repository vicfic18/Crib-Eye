import { useState } from 'react'
import { motion } from 'framer-motion'
import { CheckSquare, Square, ShieldCheck, ChevronDown, ChevronRight, Terminal, CheckCircle2, Circle, Loader2 } from 'lucide-react'
import type { PlaybookData, PlaybookStep } from './ThreatConsole'

/* ── LangGraph stage definitions (mirrors PlaybookView) ── */
const PLAYBOOK_STAGES: { key: string; label: string; sublabel: string }[] = [
  { key: 'gather_context',         label: 'Gather Context',  sublabel: 'Fetching clusters & MITRE data' },
  { key: 'synthesize',             label: 'Synthesise',      sublabel: 'Building incident narrative' },
  { key: 'plan_response',          label: 'Plan Response',   sublabel: 'Creating remediation steps' },
  { key: 'ground_and_verify',      label: 'Ground & Verify', sublabel: 'Checking evidence citations' },
  { key: 'correct_with_grounding', label: 'Correct',         sublabel: 'Correcting hallucinated IDs' },
  { key: 'assemble',               label: 'Assemble',        sublabel: 'Finalising playbook report' },
]

interface MitigationReviewViewProps {
  playbookData: PlaybookData | null
  isLoading?: boolean
  playbookPhase?: string | null
  approvedStepIds: Set<number>
  onToggleStep: (id: number) => void
  onSelectAll: () => void
  onDeselectAll: () => void
  onProceed: () => void
}

/* ─────────────────────────────────────────
   No Threats Detected Component
───────────────────────────────────────── */
function NoThreatsDetectedReview({ onProceed }: { onProceed: () => void }) {
  return (
    <motion.div
      className="no-threats-container"
      initial={{ opacity: 0, scale: 0.95 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.5, ease: [0.4, 0, 0.2, 1] as [number, number, number, number] }}
    >
      <motion.div
        className="no-threats-icon-wrap"
        initial={{ scale: 0 }}
        animate={{ scale: 1 }}
        transition={{ duration: 0.4, delay: 0.2, type: 'spring', stiffness: 200 }}
      >
        <ShieldCheck size={64} strokeWidth={1.5} />
      </motion.div>
      <motion.h2
        className="no-threats-title"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: 0.3 }}
      >
        No Threats Detected
      </motion.h2>
      <motion.p
        className="no-threats-subtitle"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: 0.4 }}
      >
        The analysis is complete. No security threats or suspicious activities were identified 
        in the provided logs. No remediation steps are required.
      </motion.p>
      <motion.div
        className="no-threats-stats"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: 0.5 }}
      >
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Threats Found</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value">0</span>
          <span className="no-threats-stat-label">Mitigations Needed</span>
        </div>
        <div className="no-threats-stat">
          <span className="no-threats-stat-value no-threats-stat-value-safe">SAFE</span>
          <span className="no-threats-stat-label">Status</span>
        </div>
      </motion.div>
      <motion.button
        className="no-threats-proceed-btn"
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: 0.6 }}
        onClick={onProceed}
      >
        View Summary Report
      </motion.button>
    </motion.div>
  )
}

/* ─────────────────────────────────────────
   Live Stage Progress (shown while loading)
───────────────────────────────────────── */
function MitigationProgressBar({ currentPhase }: { currentPhase: string | null | undefined }) {
  const activeIndex = PLAYBOOK_STAGES.findIndex((s) => s.key === currentPhase)

  return (
    <motion.div
      className="mrl-wrap"
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: [0.4, 0, 0.2, 1] }}
    >
      {/* Header */}
      <div className="mrl-header">
        <Loader2 size={13} className="mrl-header-spinner" />
        <span className="mrl-header-title">Generating Incident Playbook</span>
      </div>
      <p className="mrl-subtext">
        Analysing clusters · building attack narrative · planning remediation steps
      </p>

      {/* Stage list */}
      <div className="mrl-stages">
        {PLAYBOOK_STAGES.map((stage, idx) => {
          const isDone    = activeIndex >= 0 && idx < activeIndex
          const isActive  = idx === activeIndex
          const isPending = !isDone && !isActive

          return (
            <div key={stage.key} className="mrl-row">
              {idx > 0 && (
                <div className={`mrl-connector ${isDone ? 'done' : isActive ? 'active' : ''}`} />
              )}
              <div className={`mrl-stage ${isActive ? 'active' : isDone ? 'done' : 'pending'}`}>
                <div className={`mrl-icon ${isActive ? 'active' : isDone ? 'done' : 'pending'}`}>
                  {isDone    && <CheckCircle2 size={13} />}
                  {isActive  && <Loader2 size={13} className="mrl-spin" />}
                  {isPending && <Circle size={13} />}
                </div>
                <div className="mrl-labels">
                  <span className={`mrl-label ${isActive ? 'active' : isDone ? 'done' : ''}`}>
                    {stage.label}
                  </span>
                  <span className={`mrl-sublabel ${isActive ? 'active' : ''}`}>
                    {isDone ? 'Complete' : stage.sublabel}
                  </span>
                </div>
                {isActive && (
                  <motion.span
                    className="mrl-badge running"
                    initial={{ opacity: 0, scale: 0.85 }}
                    animate={{ opacity: 1, scale: 1 }}
                  >
                    RUNNING
                  </motion.span>
                )}
                {isDone && <span className="mrl-badge done">DONE</span>}
              </div>
            </div>
          )
        })}
      </div>

      {/* Token / activity hint */}
      <div className="mrl-callout">
        <span className="mrl-callout-dot" />
        <span>
          <strong>Evidence Grounding</strong> — all citation IDs are verified against
          Elasticsearch after synthesis. Hallucinated references are auto-corrected.
        </span>
      </div>
    </motion.div>
  )
}

function StepCard({
  step,
  approved,
  onToggle,
  index,
}: {
  step: PlaybookStep
  approved: boolean
  onToggle: () => void
  index: number
}) {
  const [expanded, setExpanded] = useState(false)

  return (
    <motion.div
      className={`mr-card ${approved ? 'mr-card-approved' : ''}`}
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay: index * 0.05 }}
    >
      {/* Card Header — always visible */}
      <div className="mr-card-header">
        {/* Checkbox toggle */}
        <button
          className={`mr-checkbox ${approved ? 'mr-checkbox-checked' : ''}`}
          onClick={onToggle}
          title={approved ? 'Deselect mitigation' : 'Approve mitigation'}
        >
          {approved
            ? <CheckSquare size={18} style={{ color: '#72edc7' }} />
            : <Square size={18} style={{ color: 'var(--muted)' }} />
          }
        </button>

        {/* Step number */}
        <span className="mr-step-num">{String(step.id).padStart(2, '0')}</span>

        {/* Title */}
        <span className="mr-step-title">{step.title}</span>

        {/* Expand toggle */}
        {(step.description || step.commands.length > 0) && (
          <button
            className="mr-expand-btn"
            onClick={() => setExpanded((v) => !v)}
            title={expanded ? 'Collapse' : 'Expand'}
          >
            {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          </button>
        )}
      </div>

      {/* Expanded body */}
      {expanded && (
        <motion.div
          className="mr-card-body"
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: 'auto' }}
          exit={{ opacity: 0, height: 0 }}
          transition={{ duration: 0.22 }}
        >
          {step.description && (
            <p className="mr-step-description">{step.description}</p>
          )}
          {step.commands.length > 0 && (
            <div className="mr-commands">
              <div className="mr-commands-label">
                <Terminal size={10} />
                Commands
              </div>
              <pre className="mr-code-block">
                {step.commands.map((cmd) => (
                  <div key={cmd} className="mr-code-line">
                    <span className="mr-code-prompt">$</span> {cmd}
                  </div>
                ))}
              </pre>
            </div>
          )}
          {step.evidence && step.evidence.length > 0 && (
            <div className="mr-evidence">
              Evidence: {step.evidence.join(', ')}
            </div>
          )}
        </motion.div>
      )}
    </motion.div>
  )
}

export default function MitigationReviewView({
  playbookData,
  isLoading = false,
  playbookPhase,
  approvedStepIds,
  onToggleStep,
  onSelectAll,
  onDeselectAll,
  onProceed,
}: MitigationReviewViewProps) {
  const steps = playbookData?.remediationSteps ?? []
  const approvedCount = steps.filter((s) => approvedStepIds.has(s.id)).length
  const canProceed = approvedCount > 0

  const allSelected = steps.length > 0 && approvedCount === steps.length

  const toggleAll = () => {
    if (allSelected) onDeselectAll()
    else onSelectAll()
  }

  // Show rich progress bar while playbook is being generated
  if (isLoading) {
    return (
      <div className="mr-view" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <MitigationProgressBar currentPhase={playbookPhase} />
      </div>
    )
  }

  // Show "No Threats Detected" UI when there are no remediation steps
  if (steps.length === 0) {
    return (
      <div className="mr-view" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <NoThreatsDetectedReview onProceed={onProceed} />
      </div>
    )
  }

  return (
    <div className="mr-view">
      {/* ── Header ── */}
      <motion.div
        className="mr-header"
        initial={{ opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
      >
        <div className="mr-header-left">
          <span className="placeholder-eyebrow">Stage 05 — Human Review</span>
          <h2 className="mr-title">Approve Mitigations</h2>
          <p className="mr-subtitle">
            Review each proposed remediation step and approve the ones to include in the final playbook.
            Deselect any steps that are not applicable to your environment.
          </p>
        </div>

        <div className="mr-header-right">
          <div className="mr-summary-badge">
            <ShieldCheck size={14} style={{ color: '#72edc7' }} />
            <span>
              <strong style={{ color: '#72edc7' }}>{approvedCount}</strong>
              <span style={{ color: 'var(--muted)' }}> / {steps.length} approved</span>
            </span>
          </div>
        </div>
      </motion.div>

      {/* ── Toolbar ── */}
      <div className="mr-toolbar">
        <button className="mr-toolbar-btn" onClick={toggleAll}>
          {allSelected ? <CheckSquare size={12} /> : <Square size={12} />}
          {allSelected ? 'Deselect all' : 'Select all'}
        </button>
      </div>

      {/* ── Step Cards ── */}
      <div className="mr-list">
        {steps.map((step, i) => (
          <StepCard
            key={step.id}
            step={step}
            approved={approvedStepIds.has(step.id)}
            onToggle={() => onToggleStep(step.id)}
            index={i}
          />
        ))}
      </div>

      {/* ── Approval Footer ── */}
      <motion.div
        className="mr-footer"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, delay: 0.15 }}
      >
        <span className="mr-footer-hint">
          {canProceed
            ? `${approvedCount} mitigation${approvedCount !== 1 ? 's' : ''} selected for the playbook`
            : 'Select at least one mitigation to proceed'}
        </span>
        <button
          className={`mr-proceed-btn ${canProceed ? 'mr-proceed-btn-active' : ''}`}
          disabled={!canProceed}
          onClick={onProceed}
        >
          Generate Final Playbook →
        </button>
      </motion.div>
    </div>
  )
}
