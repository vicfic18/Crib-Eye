import { useState } from 'react'
import { motion } from 'framer-motion'
import { CheckSquare, Square, ShieldCheck, ChevronDown, ChevronRight, Terminal, Loader } from 'lucide-react'
import type { PlaybookData, PlaybookStep } from './ThreatConsole'

interface MitigationReviewViewProps {
  playbookData: PlaybookData | null
  isLoading?: boolean
  approvedStepIds: Set<number>
  onToggleStep: (id: number) => void
  onSelectAll: () => void
  onDeselectAll: () => void
  onProceed: () => void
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

  // Show loader while playbook is being generated
  if (isLoading) {
    return (
      <div className="mr-view" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16, color: 'var(--muted)' }}
        >
          <Loader size={28} style={{ animation: 'pb-spin-anim 1.2s linear infinite', color: '#72edc7' }} />
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--muted)' }}>
            Generating remediation steps…
          </span>
        </motion.div>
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
        {steps.length === 0 && (
          <div className="mr-empty">
            No remediation steps were generated. Proceed to view the playbook summary.
          </div>
        )}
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
