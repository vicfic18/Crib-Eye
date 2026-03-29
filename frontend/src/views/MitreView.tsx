import { useMemo } from 'react'
import { motion } from 'framer-motion'
import { Shield, ChevronRight, Loader } from 'lucide-react'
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
interface ClusterInStage {
  cluster_id: string
  anomaly_count: number
  confidence: number
  techniques: { id: string; name: string; confidence: number }[]
  entities: string[]
}

interface KillChainStage {
  id: string
  tactic: string
  clusters: ClusterInStage[]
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
  // Group clusters by tactic (a cluster can appear in multiple tactics)
  const tacticMap = new Map<string, Map<string, ClusterInStage>>()

  if (classifyResult) {
    for (const cr of classifyResult.results) {
      if (!cr.success) continue

      const cluster = clusters.find((c) => c.cluster_id === cr.cluster_id)
      const clusterEntities = cluster?.entity_ids ?? []
      const anomalyCount = cluster?.anomaly_ids?.length ?? 0

      // Collect all techniques for this result, grouped by tactic
      const techsByTactic = new Map<string, { id: string; name: string; confidence: number }[]>()

      if (cr.primary_technique) {
        const tactic = normalizeTactic(cr.primary_technique.tactic)
        if (!techsByTactic.has(tactic)) techsByTactic.set(tactic, [])
        techsByTactic.get(tactic)!.push({
          id: cr.primary_technique.technique_id,
          name: cr.primary_technique.name,
          confidence: cr.primary_technique.confidence,
        })
      }

      for (const st of cr.secondary_techniques ?? []) {
        const tactic = normalizeTactic(st.tactic)
        if (!techsByTactic.has(tactic)) techsByTactic.set(tactic, [])
        techsByTactic.get(tactic)!.push({
          id: st.technique_id,
          name: st.name,
          confidence: st.confidence,
        })
      }

      // Place this cluster into each tactic it touches
      for (const [tactic, techs] of techsByTactic) {
        if (!tacticMap.has(tactic)) tacticMap.set(tactic, new Map())
        const clusterMap = tacticMap.get(tactic)!

        if (clusterMap.has(cr.cluster_id)) {
          // Merge techniques into existing entry
          const existing = clusterMap.get(cr.cluster_id)!
          existing.techniques.push(...techs)
        } else {
          const maxConf = Math.max(...techs.map((t) => t.confidence), 0)
          clusterMap.set(cr.cluster_id, {
            cluster_id: cr.cluster_id,
            anomaly_count: anomalyCount,
            confidence: maxConf,
            techniques: techs,
            entities: clusterEntities,
          })
        }
      }
    }
  }

  return TACTIC_ORDER.map((t) => {
    const clusterMap = tacticMap.get(t.tactic)
    return {
      id: t.id,
      tactic: t.tactic,
      clusters: clusterMap ? Array.from(clusterMap.values()) : [],
      active: !!clusterMap && clusterMap.size > 0,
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

      {stage.active && stage.clusters.length > 0 && (
        <>
          {stage.clusters.map((cl) => (
            <motion.div
              key={cl.cluster_id}
              className="mitre-technique-pill"
              initial={isRevisiting ? false : { opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: isRevisiting ? 0 : index * 0.06 + 0.3 }}
            >
              <span className="mitre-technique-id" title={cl.cluster_id}>{cl.cluster_id}</span>
              <span className="mitre-technique-name">
                {cl.anomaly_count} anomal{cl.anomaly_count === 1 ? 'y' : 'ies'} · {cl.techniques.length} technique{cl.techniques.length !== 1 ? 's' : ''}
              </span>
              {cl.confidence > 0 && (
                <span style={{ fontSize: 9, color: 'var(--muted)', marginLeft: 4 }}>
                  {(cl.confidence * 100).toFixed(0)}%
                </span>
              )}
            </motion.div>
          ))}
        </>
      )}

      {stage.active && (
        <div className="mitre-entities">
          {Array.from(new Set(stage.clusters.flatMap((cl) => cl.entities))).map((e) => (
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
  const totalClusters = new Set(killChain.flatMap((s) => s.clusters.map((c) => c.cluster_id))).size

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
          ) : (
            <>
              <span className="mitre-badge mitre-badge-red">
                {totalClusters} Cluster{totalClusters !== 1 ? 's' : ''} Detected
              </span>
              {clusters.length > 0 && (
                <span className="mitre-badge mitre-badge-amber">
                  {clusters.map((c) => c.cluster_id.slice(0, 8)).join(' · ')}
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
    </div>
  )
}
