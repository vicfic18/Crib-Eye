import { useMemo } from 'react'
import { motion } from 'framer-motion'
import { Shield, ChevronRight, Loader, Tag } from 'lucide-react'
import type { ClassifyResult, ClusterDoc } from './ThreatConsole'

/* ─────────────────────────────────────────
   Props
───────────────────────────────────────── */
interface MitreViewProps {
  isRevisiting: boolean
  classifyResult: ClassifyResult | null
  clusters: ClusterDoc[]
  isLoading: boolean
}

/* ─────────────────────────────────────────
   Kill Chain Stage structure
───────────────────────────────────────── */
interface KillChainStage {
  id: string
  tactic: string
  techniques: { id: string; name: string; confidence: number }[]
  entities: string[]
  matchedKeywords: string[]
  active: boolean
}

// All standard MITRE ATT&CK tactics in kill chain order
const TACTIC_ORDER = [
  { id: 'recon',             tactic: 'Reconnaissance' },
  { id: 'resource-dev',      tactic: 'Resource Development' },
  { id: 'initial-access',    tactic: 'Initial Access' },
  { id: 'execution',         tactic: 'Execution' },
  { id: 'persistence',       tactic: 'Persistence' },
  { id: 'privilege-esc',     tactic: 'Privilege Escalation' },
  { id: 'defense-evasion',   tactic: 'Defense Evasion' },
  { id: 'credential-access', tactic: 'Credential Access' },
  { id: 'discovery',         tactic: 'Discovery' },
  { id: 'lateral',           tactic: 'Lateral Movement' },
  { id: 'collection',        tactic: 'Collection' },
  { id: 'c2',                tactic: 'Command and Control' },
  { id: 'exfil',             tactic: 'Exfiltration' },
  { id: 'impact',            tactic: 'Impact' },
]

// Normalize tactic strings from the backend to match our tactic order
function normalizeTactic(tactic: string): string {
  if (!tactic) return 'Unknown'
  const lower = tactic.toLowerCase().replace(/[_-]/g, ' ').trim()
  // Map common variations
  const map: Record<string, string> = {
    'reconnaissance': 'Reconnaissance',
    'resource development': 'Resource Development',
    'initial access': 'Initial Access',
    'execution': 'Execution',
    'persistence': 'Persistence',
    'privilege escalation': 'Privilege Escalation',
    'defense evasion': 'Defense Evasion',
    'credential access': 'Credential Access',
    'discovery': 'Discovery',
    'lateral movement': 'Lateral Movement',
    'collection': 'Collection',
    'command and control': 'Command and Control',
    'exfiltration': 'Exfiltration',
    'impact': 'Impact',
  }
  return map[lower] ?? tactic
}

function buildKillChain(
  classifyResult: ClassifyResult | null,
  clusters: ClusterDoc[],
): KillChainStage[] {
  // Collect all techniques grouped by tactic
  const tacticMap = new Map<string, {
    techniques: { id: string; name: string; confidence: number }[];
    entities: Set<string>;
    keywords: Set<string>;
  }>()

  if (classifyResult) {
    for (const cr of classifyResult.results) {
      if (!cr.success) continue

      // Find associated cluster entities
      const cluster = clusters.find((c) => c.cluster_id === cr.cluster_id)
      const clusterEntities = cluster?.entity_ids ?? []
      const keywords = cr.matched_keywords ?? []

      // Primary technique
      if (cr.primary_technique) {
        const tactic = normalizeTactic(cr.primary_technique.tactic)
        if (!tacticMap.has(tactic)) {
          tacticMap.set(tactic, { techniques: [], entities: new Set(), keywords: new Set() })
        }
        const entry = tacticMap.get(tactic)!
        // Deduplicate techniques by ID
        if (!entry.techniques.some(t => t.id === cr.primary_technique!.technique_id)) {
          entry.techniques.push({
            id: cr.primary_technique.technique_id,
            name: cr.primary_technique.name,
            confidence: cr.primary_technique.confidence,
          })
        }
        clusterEntities.forEach((e) => entry.entities.add(e))
        keywords.forEach((kw) => entry.keywords.add(kw))
      }

      // Secondary techniques
      for (const st of cr.secondary_techniques ?? []) {
        const tactic = normalizeTactic(st.tactic)
        if (!tacticMap.has(tactic)) {
          tacticMap.set(tactic, { techniques: [], entities: new Set(), keywords: new Set() })
        }
        const entry = tacticMap.get(tactic)!
        if (!entry.techniques.some(t => t.id === st.technique_id)) {
          entry.techniques.push({
            id: st.technique_id,
            name: st.name,
            confidence: st.confidence,
          })
        }
        clusterEntities.forEach((e) => entry.entities.add(e))
        keywords.forEach((kw) => entry.keywords.add(kw))
      }
    }
  }

  // Build the kill chain
  return TACTIC_ORDER.map((t) => {
    const data = tacticMap.get(t.tactic)
    return {
      id: t.id,
      tactic: t.tactic,
      techniques: data?.techniques ?? [],
      entities: data ? Array.from(data.entities) : [],
      matchedKeywords: data ? Array.from(data.keywords) : [],
      active: !!data,
    }
  })
}

const ACTIVE_COLOR = '#72edc7'
const DIM_COLOR = '#2a3f4f'

/* ─────────────────────────────────────────
   Sub-components
───────────────────────────────────────── */
function StageNode({ stage, index, isRevisiting }: { stage: KillChainStage; index: number; isRevisiting: boolean }) {
  return (
    <motion.div
      className={`mitre-node${stage.active ? ' mitre-node-active' : ''}`}
      initial={isRevisiting ? false : { opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: isRevisiting ? 0 : index * 0.06 }}
    >
      {stage.active && (
        <motion.div
          className="mitre-pulse-ring"
          animate={isRevisiting ? {} : { scale: [1, 1.55], opacity: [0.35, 0] }}
          transition={{ duration: 1.8, repeat: Infinity, ease: 'easeOut' }}
        />
      )}

      <div className="mitre-node-header">
        <Shield size={12} style={{ color: stage.active ? ACTIVE_COLOR : DIM_COLOR, flexShrink: 0 }} />
        <span className="mitre-node-tactic" style={{ color: stage.active ? ACTIVE_COLOR : '#3d5a6a' }}>
          {stage.tactic}
        </span>
      </div>

      {stage.active && stage.techniques.length > 0 && (
        <>
          {stage.techniques.map((tech) => (
            <motion.div
              key={tech.id}
              className="mitre-technique-pill"
              initial={isRevisiting ? false : { opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: isRevisiting ? 0 : index * 0.06 + 0.3 }}
            >
              <span className="mitre-technique-id">{tech.id}</span>
              <span className="mitre-technique-name">{tech.name}</span>
              {tech.confidence > 0 && (
                <span style={{ fontSize: 9, color: 'var(--muted)', marginLeft: 4 }}>
                  {(tech.confidence * 100).toFixed(0)}%
                </span>
              )}
            </motion.div>
          ))}
        </>
      )}

      {stage.active && stage.entities.length > 0 && (
        <div className="mitre-entities">
          {stage.entities.map((e) => (
            <span key={e} className="mitre-entity-tag">{e}</span>
          ))}
        </div>
      )}
    </motion.div>
  )
}

function Connector({ active }: { active: boolean }) {
  return (
    <div className="mitre-connector">
      <div className="mitre-connector-line" style={{ background: active ? ACTIVE_COLOR : DIM_COLOR, opacity: active ? 0.6 : 1 }} />
      <ChevronRight size={10} style={{ color: active ? ACTIVE_COLOR : DIM_COLOR, flexShrink: 0, opacity: active ? 0.8 : 0.35 }} />
    </div>
  )
}

/* ─────────────────────────────────────────
   Classification Summary Table
───────────────────────────────────────── */
function ClassificationSummaryTable({ classifyResult, clusters }: { classifyResult: ClassifyResult; clusters: ClusterDoc[] }) {
  if (classifyResult.results.length === 0) return null

  return (
    <div className="mitre-summary-table-wrap">
      <div className="anomaly-section-eyebrow" style={{ marginBottom: 10 }}>Classification Details</div>
      <div className="mitre-summary-table">
        {classifyResult.results.map((cr) => {
          const cluster = clusters.find((c) => c.cluster_id === cr.cluster_id)
          const pctLabel = cluster?.confidence_percentile ?? ''

          return (
            <motion.div
              key={cr.cluster_id}
              className="mitre-result-card"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.35 }}
            >
              <div className="mitre-result-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="mitre-result-cluster-id">{cr.cluster_id.slice(0, 12)}</span>
                  {cr.method && <span className="mitre-result-method">{cr.method.toUpperCase()}</span>}
                  {!cr.success && <span className="mitre-result-fail">FAILED</span>}
                </div>
                {pctLabel && (
                  <span className="mitre-result-pct">{pctLabel}</span>
                )}
              </div>

              {cr.success && cr.primary_technique && (
                <div className="mitre-result-primary">
                  <span className="mitre-technique-id">{cr.primary_technique.technique_id}</span>
                  <span className="mitre-technique-name" style={{ marginLeft: 8 }}>{cr.primary_technique.name}</span>
                  <span style={{ marginLeft: 'auto', fontFamily: 'var(--font-mono)', fontSize: 11, color: '#53ddb0', fontWeight: 700 }}>
                    {(cr.primary_technique.confidence * 100).toFixed(0)}%
                  </span>
                </div>
              )}

              {cr.success && cr.secondary_techniques && cr.secondary_techniques.length > 0 && (
                <div className="mitre-result-secondary">
                  {cr.secondary_techniques.map((t) => (
                    <div key={t.technique_id} className="mitre-result-sec-row">
                      <span className="mitre-technique-id" style={{ fontSize: 8 }}>{t.technique_id}</span>
                      <span style={{ fontSize: 10, color: 'var(--text)', flex: 1 }}>{t.name}</span>
                      <span style={{ fontSize: 9, color: 'var(--muted)', textTransform: 'uppercase' }}>{t.tactic}</span>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--muted)', width: 32, textAlign: 'right' }}>
                        {(t.confidence * 100).toFixed(0)}%
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {cr.success && cr.matched_keywords && cr.matched_keywords.length > 0 && (
                <div className="mitre-result-keywords">
                  <Tag size={10} style={{ color: 'var(--muted)', flexShrink: 0, marginTop: 1 }} />
                  <div className="mitre-keyword-chips">
                    {cr.matched_keywords.slice(0, 12).map((kw) => (
                      <span key={kw} className="mitre-keyword-chip">{kw}</span>
                    ))}
                    {cr.matched_keywords.length > 12 && (
                      <span style={{ fontSize: 9, color: 'var(--muted)' }}>+{cr.matched_keywords.length - 12} more</span>
                    )}
                  </div>
                </div>
              )}

              {cr.error && <p className="mitre-result-error">{cr.error}</p>}
              {cr.message && !cr.error && <p style={{ fontSize: 11, color: 'var(--muted)', margin: '4px 0 0' }}>{cr.message}</p>}
            </motion.div>
          )
        })}
      </div>
    </div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function MitreView({
  isRevisiting,
  classifyResult,
  clusters,
  isLoading,
}: MitreViewProps) {
  const killChain = useMemo(
    () => buildKillChain(classifyResult, clusters),
    [classifyResult, clusters],
  )

  const activeStages = killChain.filter((s) => s.active)
  const totalTechniques = activeStages.reduce((sum, s) => sum + s.techniques.length, 0)

  return (
    <div className="mitre-view">
      <motion.div
        className="mitre-header"
        initial={isRevisiting ? false : { opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4 }}
      >
        <div>
          <span className="placeholder-eyebrow">Stage 04 — Kill Chain Mapping</span>
          <h2 className="mitre-title">MITRE ATT&CK</h2>
        </div>
        <div className="mitre-summary-badges">
          {isLoading ? (
            <span className="mitre-badge mitre-badge-amber" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Loader size={11} style={{ animation: 'spin 1s linear infinite' }} />
              Classifying...
            </span>
          ) : classifyResult === null ? (
            <span className="mitre-badge mitre-badge-amber" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <Loader size={11} style={{ animation: 'spin 1s linear infinite' }} />
              Waiting for pipeline...
            </span>
          ) : (
            <>
              <span className="mitre-badge mitre-badge-red">
                {totalTechniques} Technique{totalTechniques !== 1 ? 's' : ''} Detected
              </span>
              {activeStages.length > 0 && (
                <span className="mitre-badge mitre-badge-amber">
                  {activeStages.length} Tactic{activeStages.length !== 1 ? 's' : ''} Active
                </span>
              )}
            </>
          )}
        </div>
      </motion.div>

      <div className="mitre-pipeline-wrap">
        <div className="mitre-pipeline">
          {killChain.map((stage, i) => (
            <div key={stage.id} style={{ display: 'flex', alignItems: 'flex-start' }}>
              <StageNode stage={stage} index={i} isRevisiting={isRevisiting} />
              {i < killChain.length - 1 && (
                <Connector active={stage.active || killChain[i + 1].active} />
              )}
            </div>
          ))}
        </div>
      </div>

      {activeStages.length > 0 && (
        <motion.div
          className="mitre-path-summary"
          initial={isRevisiting ? false : { opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.6 }}
        >
          <span className="mitre-path-label">Reconstructed Attack Path</span>
          <div className="mitre-path-chain">
            {activeStages.map((s, i, arr) => (
              <span key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span className="mitre-path-step">{s.tactic}</span>
                {i < arr.length - 1 && (
                  <ChevronRight size={11} style={{ color: ACTIVE_COLOR, opacity: 0.5 }} />
                )}
              </span>
            ))}
          </div>
        </motion.div>
      )}

      {/* Classification Details Table */}
      {classifyResult && classifyResult.results.length > 0 && (
        <motion.div
          initial={isRevisiting ? false : { opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.8 }}
        >
          <ClassificationSummaryTable classifyResult={classifyResult} clusters={clusters} />
        </motion.div>
      )}
    </div>
  )
}
