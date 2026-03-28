import { motion } from 'framer-motion'
import { Shield, ChevronRight } from 'lucide-react'

/* ─────────────────────────────────────────
   Mock Data  (swap for live API later)
───────────────────────────────────────── */
interface KillChainStage {
  id: string
  tactic: string
  techniqueId: string
  techniqueName: string
  entities: string[]
  active: boolean
}

const KILL_CHAIN: KillChainStage[] = [
  { id: 'recon',           tactic: 'Reconnaissance',    techniqueId: '',     techniqueName: '',                    entities: [], active: false },
  { id: 'initial-access',  tactic: 'Initial Access',    techniqueId: 'T1110', techniqueName: 'Brute Force',        entities: ['source.ip::203.0.113.99', 'source.ip::185.220.101.47', 'user.name::root'], active: true },
  { id: 'execution',       tactic: 'Execution',         techniqueId: '',     techniqueName: '',                    entities: [], active: false },
  { id: 'privilege-esc',   tactic: 'Privilege Escalation', techniqueId: '', techniqueName: '',                    entities: [], active: false },
  { id: 'defense-evasion', tactic: 'Defense Evasion',   techniqueId: '',     techniqueName: '',                    entities: [], active: false },
  { id: 'credential-access', tactic: 'Credential Access', techniqueId: 'T1003', techniqueName: 'OS Credential Dumping', entities: ['host::ws-prod-07', 'user.name::NT AUTHORITY\\SYSTEM', 'process::powershell.exe'], active: true },
  { id: 'lateral',         tactic: 'Lateral Movement',  techniqueId: '',     techniqueName: '',                    entities: [], active: false },
  { id: 'exfil',           tactic: 'Exfiltration',      techniqueId: 'T1041', techniqueName: 'Exfil Over C2 Channel', entities: ['source.ip::192.168.1.5', 'host::prod-server', 'user.name::deploy'], active: true },
  { id: 'impact',          tactic: 'Impact',            techniqueId: '',     techniqueName: '',                    entities: [], active: false },
]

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

      {stage.active && stage.techniqueId && (
        <motion.div
          className="mitre-technique-pill"
          initial={isRevisiting ? false : { opacity: 0, scale: 0.9 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ delay: isRevisiting ? 0 : index * 0.06 + 0.3 }}
        >
          <span className="mitre-technique-id">{stage.techniqueId}</span>
          <span className="mitre-technique-name">{stage.techniqueName}</span>
        </motion.div>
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
   Main View
───────────────────────────────────────── */
export default function MitreView({ isRevisiting }: { isRevisiting: boolean }) {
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
          <span className="mitre-badge mitre-badge-red">3 Techniques Detected</span>
          <span className="mitre-badge mitre-badge-amber">INC-001 · INC-002 · INC-003</span>
        </div>
      </motion.div>

      <div className="mitre-pipeline-wrap">
        <div className="mitre-pipeline">
          {KILL_CHAIN.map((stage, i) => (
            <div key={stage.id} style={{ display: 'flex', alignItems: 'flex-start' }}>
              <StageNode stage={stage} index={i} isRevisiting={isRevisiting} />
              {i < KILL_CHAIN.length - 1 && (
                <Connector active={stage.active || KILL_CHAIN[i + 1].active} />
              )}
            </div>
          ))}
        </div>
      </div>

      <motion.div
        className="mitre-path-summary"
        initial={isRevisiting ? false : { opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.6 }}
      >
        <span className="mitre-path-label">Reconstructed Attack Path</span>
        <div className="mitre-path-chain">
          {KILL_CHAIN.filter((s) => s.active).map((s, i, arr) => (
            <span key={s.id} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <span className="mitre-path-step">{s.tactic}</span>
              {i < arr.length - 1 && (
                <ChevronRight size={11} style={{ color: ACTIVE_COLOR, opacity: 0.5 }} />
              )}
            </span>
          ))}
        </div>
      </motion.div>
    </div>
  )
}
