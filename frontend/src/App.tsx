import { useMemo, useRef, useState, useCallback } from 'react'
import { Button } from '@/components/ui/button'
import {
  ChainOfThought,
  ChainOfThoughtContent,
  ChainOfThoughtItem,
  ChainOfThoughtStep,
  ChainOfThoughtTrigger,
} from '@/components/ui/chain-of-thought'
import './App.css'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.trim() || 'http://localhost:8000'

/* ═══════════════════════════════════════
   Phase Definitions
   ═══════════════════════════════════════ */

type PhaseKey = 'normalization' | 'feature_extraction' | 'anomaly_detection' | 'classification'
type PhaseStatus = 'idle' | 'running' | 'done' | 'error'

const PHASES: { key: PhaseKey; label: string; description: string }[] = [
  { key: 'normalization', label: 'Normalization', description: 'Ingest & transform to ECS' },
  { key: 'feature_extraction', label: 'Feature Extraction', description: 'Extract behavioral features' },
  { key: 'anomaly_detection', label: 'Anomaly Detection', description: 'Isolate anomalous entities' },
  { key: 'classification', label: 'MITRE ATT&CK', description: 'Classify threat techniques' },
]

/* ═══════════════════════════════════════
   Normalization Sub-Steps
   ═══════════════════════════════════════ */

const PIPELINE_STEPS = [
  'upload',
  'extract_data',
  'generate_signature',
  'llm_schema_mapper',
  'transform_to_ecs',
  'es_insert',
] as const

type StepKey = (typeof PIPELINE_STEPS)[number]

const STEP_LABELS: Record<StepKey, string> = {
  upload: 'Upload File',
  extract_data: 'Extract Data',
  generate_signature: 'Generate Signature',
  llm_schema_mapper: 'LLM Schema Mapper',
  transform_to_ecs: 'Transform to ECS',
  es_insert: 'Insert to Elasticsearch',
}

type StepStatus = 'idle' | 'started' | 'done' | 'error' | 'skipped'

type StreamPayload = {
  step?: string
  status?: string
  error?: string
  result?: {
    records_processed?: number
    inserted?: number
    failed?: number
    elapsed_ms?: number
  }
  [key: string]: unknown
}

type StepState = {
  status: StepStatus
  events: StreamPayload[]
}

/* ═══════════════════════════════════════
   Result Types
   ═══════════════════════════════════════ */

type FeatureResult = {
  success: boolean
  logs_fetched?: number
  entity_windows?: number
  features_per_entity?: number
  features_stored?: number
  message?: string
}

type AnomalyEntity = {
  entity: string
  anomaly_score: number
  confidence_score?: number
  confidence_percentile?: string
  features?: Record<string, number>
}

type ClusterDoc = {
  cluster_id: string
  entity_ids: string[]
  anomaly_score: number
  confidence_score?: number
  confidence_percentile?: string
  coherence_score: number
  temporal_score: number
  entity_overlap_score: number
  detected_tactics: string[]
  anomaly_ids: string[]
  features: Record<string, unknown>
}

type AnomalyResult = {
  success: boolean
  total_entity_windows?: number
  anomalies_detected?: number
  anomalies?: AnomalyEntity[]
  incident_clusters?: ClusterDoc[]
  message?: string
}

type TechniqueHit = {
  technique_id: string
  name: string
  tactic: string
  confidence: number
}

type ClassifyOneResult = {
  success: boolean
  cluster_id: string
  method?: string
  primary_technique?: TechniqueHit
  secondary_techniques?: TechniqueHit[]
  matched_keywords?: string[]
  events_enriched?: number
  error?: string
}

type ClassifyResult = {
  total: number
  successful: number
  results: ClassifyOneResult[]
}

/* ═══════════════════════════════════════
   Helpers
   ═══════════════════════════════════════ */

function createInitialStepState(): Record<StepKey, StepState> {
  return PIPELINE_STEPS.reduce(
    (acc, step) => {
      acc[step] = { status: 'idle', events: [] }
      return acc
    },
    {} as Record<StepKey, StepState>
  )
}

function isStepKey(value: string): value is StepKey {
  return (PIPELINE_STEPS as readonly string[]).includes(value)
}

function toStepStatus(status?: string): StepStatus {
  if (status === 'started') return 'started'
  if (status === 'done') return 'done'
  if (status === 'error') return 'error'
  if (status === 'skipped') return 'skipped'
  return 'idle'
}

function parseSSEChunk(chunk: string): StreamPayload | null {
  const dataLines = chunk
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.replace(/^data:\s?/, ''))

  if (!dataLines.length) return null

  try {
    return JSON.parse(dataLines.join('\n')) as StreamPayload
  } catch {
    return null
  }
}

function toEventText(payload: StreamPayload): string {
  const cleanPayload = { ...payload }
  delete cleanPayload.step
  if (Object.keys(cleanPayload).length === 0) return 'No details'
  return JSON.stringify(cleanPayload)
}

function StatusIcon({ status }: { status: StepStatus }) {
  return <span className={`status-dot status-${status}`} />
}

function PhaseIcon({ status }: { status: PhaseStatus }) {
  if (status === 'idle') return <span className="phase-num phase-idle" />
  if (status === 'running') return <span className="phase-num phase-running" />
  if (status === 'done') return <span className="phase-num phase-done" />
  return <span className="phase-num phase-error" />
}

/* ═══════════════════════════════════════
   App
   ═══════════════════════════════════════ */

function App() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isRunning, setIsRunning] = useState(false)

  // Phase statuses
  const [phaseStatus, setPhaseStatus] = useState<Record<PhaseKey, PhaseStatus>>({
    normalization: 'idle',
    feature_extraction: 'idle',
    anomaly_detection: 'idle',
    classification: 'idle',
  })

  // Phase errors
  const [phaseErrors, setPhaseErrors] = useState<Record<PhaseKey, string | null>>({
    normalization: null,
    feature_extraction: null,
    anomaly_detection: null,
    classification: null,
  })

  // Normalization sub-step state
  const [stepState, setStepState] = useState<Record<StepKey, StepState>>(createInitialStepState)

  // Phase results
  const [featureResult, setFeatureResult] = useState<FeatureResult | null>(null)
  const [anomalyResult, setAnomalyResult] = useState<AnomalyResult | null>(null)
  const [classifyResult, setClassifyResult] = useState<ClassifyResult | null>(null)

  const abortRef = useRef<AbortController | null>(null)

  const completedNormSteps = useMemo(
    () =>
      PIPELINE_STEPS.filter((step) => {
        const s = stepState[step].status
        return s === 'done' || s === 'skipped'
      }).length,
    [stepState]
  )

  const activeNormSteps = useMemo(
    () => PIPELINE_STEPS.filter((step) => stepState[step].status !== 'idle'),
    [stepState]
  )

  const currentPhaseIndex = useMemo(() => {
    for (let i = PHASES.length - 1; i >= 0; i--) {
      if (phaseStatus[PHASES[i].key] !== 'idle') return i
    }
    return -1
  }, [phaseStatus])

  const totalPhasesDone = useMemo(
    () => PHASES.filter((p) => phaseStatus[p.key] === 'done').length,
    [phaseStatus]
  )

  const overallProgress = (totalPhasesDone / PHASES.length) * 100

  const setPhase = useCallback((key: PhaseKey, status: PhaseStatus) => {
    setPhaseStatus((prev) => ({ ...prev, [key]: status }))
  }, [])

  const setError = useCallback((key: PhaseKey, error: string) => {
    setPhaseErrors((prev) => ({ ...prev, [key]: error }))
  }, [])

  /* ── Phase 1: Normalization (SSE) ── */
  const runNormalization = useCallback(async (file: File, signal: AbortSignal): Promise<boolean> => {
    setPhase('normalization', 'running')
    const formData = new FormData()
    formData.append('file', file)

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null
    let success = false

    try {
      const response = await fetch(`${API_BASE_URL}/ingest`, {
        method: 'POST',
        body: formData,
        signal,
      })

      if (!response.ok) throw new Error(`Request failed (${response.status})`)
      if (!response.body) throw new Error('No response body')

      reader = response.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      const consume = (payload: StreamPayload) => {
        const { step, status } = payload

        if (step && isStepKey(step)) {
          setStepState((prev) => {
            const next = { ...prev }
            if (step === 'extract_data' && prev.upload.status === 'started') {
              next.upload = { ...prev.upload, status: 'done' }
            }
            next[step] = {
              status: toStepStatus(status),
              events: [...prev[step].events, payload],
            }
            return next
          })
        }

        if (status === 'complete') success = true
        if (status === 'error') {
          throw new Error(typeof payload.error === 'string' ? payload.error : 'Unknown error')
        }
      }

      while (true) {
        const { value, done } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        const chunks = buffer.split('\n\n')
        buffer = chunks.pop() ?? ''
        for (const chunk of chunks) {
          const payload = parseSSEChunk(chunk)
          if (payload) consume(payload)
        }
      }

      if (buffer.trim().length > 0) {
        const finalPayload = parseSSEChunk(buffer)
        if (finalPayload) consume(finalPayload)
      }

      if (!success) success = true // stream ended without error
      setPhase('normalization', 'done')
      return true
    } catch (error) {
      if (signal.aborted) return false
      const msg = error instanceof Error ? error.message : 'Unknown error'
      setError('normalization', msg)
      setPhase('normalization', 'error')
      return false
    } finally {
      reader?.cancel().catch(() => {})
    }
  }, [setPhase, setError])

  /* ── Phase 2: Feature Extraction ── */
  const runFeatureExtraction = useCallback(async (signal: AbortSignal): Promise<boolean> => {
    setPhase('feature_extraction', 'running')
    try {
      const resp = await fetch(`${API_BASE_URL}/features/extract`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
        signal,
      })
      if (!resp.ok) throw new Error(`Feature extraction failed (${resp.status})`)
      const data: FeatureResult = await resp.json()
      setFeatureResult(data)
      if (!data.success) throw new Error(data.message || 'Feature extraction returned failure')
      setPhase('feature_extraction', 'done')
      return true
    } catch (error) {
      if (signal.aborted) return false
      const msg = error instanceof Error ? error.message : 'Unknown error'
      setError('feature_extraction', msg)
      setPhase('feature_extraction', 'error')
      return false
    }
  }, [setPhase, setError])

  /* ── Phase 3: Anomaly Detection ── */
  const runAnomalyDetection = useCallback(async (signal: AbortSignal): Promise<string[]> => {
    setPhase('anomaly_detection', 'running')
    try {
      const resp = await fetch(`${API_BASE_URL}/features/detect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contamination: 0.1 }),
        signal,
      })
      if (!resp.ok) throw new Error(`Anomaly detection failed (${resp.status})`)
      const data: AnomalyResult = await resp.json()
      setAnomalyResult(data)
      if (!data.success) throw new Error(data.message || 'Anomaly detection returned failure')
      setPhase('anomaly_detection', 'done')
      const clusterIds = (data.incident_clusters ?? []).map((c) => c.cluster_id)
      return clusterIds
    } catch (error) {
      if (signal.aborted) return []
      const msg = error instanceof Error ? error.message : 'Unknown error'
      setError('anomaly_detection', msg)
      setPhase('anomaly_detection', 'error')
      return []
    }
  }, [setPhase, setError])

  /* ── Phase 4: Classification ── */
  const runClassification = useCallback(async (clusterIds: string[], signal: AbortSignal): Promise<boolean> => {
    setPhase('classification', 'running')
    if (clusterIds.length === 0) {
      setClassifyResult({ total: 0, successful: 0, results: [] })
      setPhase('classification', 'done')
      return true
    }
    try {
      const resp = await fetch(`${API_BASE_URL}/classify/batch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cluster_ids: clusterIds }),
        signal,
      })
      if (!resp.ok) throw new Error(`Classification failed (${resp.status})`)
      const data: ClassifyResult = await resp.json()
      setClassifyResult(data)
      setPhase('classification', 'done')
      return true
    } catch (error) {
      if (signal.aborted) return false
      const msg = error instanceof Error ? error.message : 'Unknown error'
      setError('classification', msg)
      setPhase('classification', 'error')
      return false
    }
  }, [setPhase, setError])

  /* ── Orchestrator ── */
  const handleIngest = async () => {
    if (!selectedFile || isRunning) return

    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller

    // Reset everything
    setIsRunning(true)
    setPhaseStatus({ normalization: 'idle', feature_extraction: 'idle', anomaly_detection: 'idle', classification: 'idle' })
    setPhaseErrors({ normalization: null, feature_extraction: null, anomaly_detection: null, classification: null })
    setStepState(createInitialStepState())
    setFeatureResult(null)
    setAnomalyResult(null)
    setClassifyResult(null)

    try {
      // Phase 1
      const normOk = await runNormalization(selectedFile, controller.signal)
      if (!normOk || controller.signal.aborted) return

      // Phase 2
      const featOk = await runFeatureExtraction(controller.signal)
      if (!featOk || controller.signal.aborted) return

      // Phase 3
      const clusterIds = await runAnomalyDetection(controller.signal)
      if (controller.signal.aborted) return

      // Phase 4 — even if 0 clusters, we show it as done
      await runClassification(clusterIds, controller.signal)
    } finally {
      setIsRunning(false)
      if (abortRef.current === controller) abortRef.current = null
    }
  }

  const overallStatus: 'idle' | 'running' | 'done' | 'error' = isRunning
    ? 'running'
    : PHASES.some((p) => phaseStatus[p.key] === 'error')
      ? 'error'
      : totalPhasesDone === PHASES.length
        ? 'done'
        : 'idle'

  return (
    <div className="dash">
      {/* ── Top Bar ── */}
      <nav className="topbar">
        <div className="topbar-left">
          <span className="topbar-logo">CRIB Eyes</span>
          <span className="topbar-sep" />
          <span className="topbar-label">Threat Analysis Console</span>
        </div>
        <div className="topbar-right">
          <div className="topbar-tag">
            <span className="tag-value">Cyber Incident Response in Banking</span>
            <span className="tag-label">Problem Statement</span>
          </div>
          <span className="topbar-sep" />
          <div className="topbar-tag right">
            <span className="tag-value">HACK-O-HIRE 2026</span>
            <span className="tag-label">Barclays</span>
          </div>
        </div>
      </nav>

      {/* ── Phase Tracker ── */}
      <div className="phase-bar">
        {PHASES.map((phase, idx) => (
          <div key={phase.key} className={`phase-step ${phaseStatus[phase.key] !== 'idle' ? 'phase-active' : ''}`}>
            <div className="phase-indicator">
              <PhaseIcon status={phaseStatus[phase.key]} />
              <span className="phase-label">{phase.label}</span>
              {phaseStatus[phase.key] !== 'idle' && (
                <span className={`phase-tag pt-${phaseStatus[phase.key]}`}>
                  {phaseStatus[phase.key].toUpperCase()}
                </span>
              )}
            </div>
            {idx < PHASES.length - 1 && <div className={`phase-connector ${idx < currentPhaseIndex ? 'pc-done' : ''}`} />}
          </div>
        ))}
      </div>

      {/* ── Main Content ── */}
      <main className="dash-body">
        {/* ── Left Column ── */}
        <div className="col-left">
          <div className="card">
            <div className="card-header">
              <h2 className="card-title">File Upload</h2>
              <span className="card-subtitle">JSON, CSV, XML, or KVP</span>
            </div>
            <div className="card-body">
              <label className="file-zone">
                <div className="file-zone-inner">
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                    <polyline points="17 8 12 3 7 8" />
                    <line x1="12" y1="3" x2="12" y2="15" />
                  </svg>
                  <span className="file-zone-text">
                    {selectedFile ? selectedFile.name : 'Choose file or drag here'}
                  </span>
                  {selectedFile && (
                    <span className="file-zone-meta">{Math.ceil(selectedFile.size / 1024)} KB</span>
                  )}
                </div>
                <input
                  type="file"
                  className="sr-only"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                />
              </label>

              <Button onClick={handleIngest} disabled={!selectedFile || isRunning} className="action-btn">
                {isRunning ? 'Running Pipeline...' : 'Ingest & Analyze'}
              </Button>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Session</h2>
              <span className={`session-indicator si-${overallStatus}`}>
                {overallStatus.toUpperCase()}
              </span>
            </div>
            <div className="card-body stat-grid">
              <div className="stat">
                <span className="stat-label">Phases</span>
                <span className="stat-value">{totalPhasesDone} / {PHASES.length}</span>
              </div>
              {(isRunning || overallStatus !== 'idle') && (
                <div className="stat full">
                  <span className="stat-label">Overall</span>
                  <div className="progress-bar">
                    <div className="progress-bar-fill" style={{ width: `${overallProgress}%` }} />
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Phase-level errors */}
          {PHASES.map((phase) =>
            phaseErrors[phase.key] ? (
              <div className="card card-error" key={phase.key}>
                <div className="card-body">
                  <span className="error-label">{phase.label} Error</span>
                  <p className="error-text">{phaseErrors[phase.key]}</p>
                </div>
              </div>
            ) : null
          )}

          {/* ── Feature Extraction Result ── */}
          {featureResult && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Feature Extraction</h2>
                <span className="card-subtitle">Phase 2 Result</span>
              </div>
              <div className="card-body stat-grid">
                <div className="stat">
                  <span className="stat-label">Logs Fetched</span>
                  <span className="stat-value mono">{featureResult.logs_fetched ?? '—'}</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Entity Windows</span>
                  <span className="stat-value mono">{featureResult.entity_windows ?? '—'}</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Features Stored</span>
                  <span className="stat-value mono">{featureResult.features_stored ?? '—'}</span>
                </div>
              </div>
            </div>
          )}

          {/* ── Anomaly Detection Result ── */}
          {anomalyResult && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Anomaly Detection</h2>
                <span className="card-subtitle">Phase 3 Result</span>
              </div>
              <div className="card-body stat-grid">
                <div className="stat">
                  <span className="stat-label">Entity Windows</span>
                  <span className="stat-value mono">{anomalyResult.total_entity_windows ?? '—'}</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Anomalies</span>
                  <span className="stat-value mono accent">{anomalyResult.anomalies_detected ?? 0}</span>
                </div>
                <div className="stat">
                  <span className="stat-label">Clusters</span>
                  <span className="stat-value mono">{anomalyResult.incident_clusters?.length ?? 0}</span>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* ── Right Column ── */}
        <div className="col-right">
          {/* ── Normalization Trace ── */}
          <div className="card card-pipeline">
            <div className="card-header">
              <h2 className="card-title">1 &middot; Normalization Trace</h2>
              {activeNormSteps.length > 0 && (
                <span className="card-subtitle mono">
                  {completedNormSteps}/{PIPELINE_STEPS.length} stages
                </span>
              )}
            </div>
            <div className="card-body">
              {activeNormSteps.length === 0 ? (
                <div className="empty-state">
                  <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeLinejoin="round" opacity="0.3">
                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
                  </svg>
                  <p>Pipeline stages will appear here as they execute.</p>
                </div>
              ) : (
                <ChainOfThought>
                  {activeNormSteps.map((step) => {
                    const current = stepState[step]
                    return (
                      <ChainOfThoughtStep key={step} defaultOpen={current.events.length > 0}>
                        <ChainOfThoughtTrigger leftIcon={<StatusIcon status={current.status} />} swapIconOnHover={false}>
                          <span className="step-name">{STEP_LABELS[step]}</span>
                          <span className={`step-tag tag-${current.status}`}>
                            {current.status === 'skipped' ? 'CACHED' : current.status.toUpperCase()}
                          </span>
                        </ChainOfThoughtTrigger>
                        <ChainOfThoughtContent>
                          {current.events.map((payload, index) => (
                            <ChainOfThoughtItem className="evt" key={`${step}-${index}`}>
                              {toEventText(payload)}
                            </ChainOfThoughtItem>
                          ))}
                        </ChainOfThoughtContent>
                      </ChainOfThoughtStep>
                    )
                  })}
                </ChainOfThought>
              )}
            </div>
          </div>

          {/* ── Anomaly Entities ── */}
          {anomalyResult && (anomalyResult.anomalies?.length ?? 0) > 0 && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">3 &middot; Anomalous Entities</h2>
                <span className="card-subtitle">{anomalyResult.anomalies!.length} detected</span>
              </div>
              <div className="card-body anomaly-list">
                {anomalyResult.anomalies!.map((a, i) => (
                  <div className="anomaly-row" key={i}>
                    <span className="anomaly-entity">{a.entity}</span>
                    <span className="anomaly-score">{a.confidence_percentile ?? `${(a.anomaly_score * 100).toFixed(1)}%`}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── Incident Clusters ── */}
          {anomalyResult && (anomalyResult.incident_clusters?.length ?? 0) > 0 && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">3 &middot; Incident Clusters</h2>
                <span className="card-subtitle">{anomalyResult.incident_clusters!.length} clusters</span>
              </div>
              <div className="card-body cluster-list">
                {anomalyResult.incident_clusters!.map((c) => (
                  <div className="cluster-card" key={c.cluster_id}>
                    <div className="cluster-header">
                      <span className="cluster-id">{c.cluster_id.slice(0, 12)}</span>
                      <span className="cluster-score">{c.confidence_percentile ?? `${(c.anomaly_score * 100).toFixed(0)}%`}</span>
                    </div>
                    <div className="cluster-meta">
                      <span>{c.entity_ids.length} entities</span>
                      <span>{c.anomaly_ids.length} anomalies</span>
                    </div>
                    <div className="cluster-scores">
                      <div className="cscore">
                        <span className="cscore-label">Coherence</span>
                        <div className="cscore-bar"><div className="cscore-fill" style={{ width: `${c.coherence_score * 100}%` }} /></div>
                      </div>
                      <div className="cscore">
                        <span className="cscore-label">Temporal</span>
                        <div className="cscore-bar"><div className="cscore-fill" style={{ width: `${c.temporal_score * 100}%` }} /></div>
                      </div>
                      <div className="cscore">
                        <span className="cscore-label">Entity Overlap</span>
                        <div className="cscore-bar"><div className="cscore-fill" style={{ width: `${c.entity_overlap_score * 100}%` }} /></div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── MITRE ATT&CK Classification Results ── */}
          {classifyResult && (
            <div className="card card-mitre">
              <div className="card-header">
                <h2 className="card-title">4 &middot; MITRE ATT&CK Classification</h2>
                <span className="card-subtitle">
                  {classifyResult.successful}/{classifyResult.total} classified
                </span>
              </div>
              <div className="card-body mitre-results">
                {classifyResult.results.length === 0 ? (
                  <div className="empty-state">
                    <p>No clusters to classify.</p>
                  </div>
                ) : (
                  classifyResult.results.map((cr) => (
                    <div className="mitre-cluster" key={cr.cluster_id}>
                      <div className="mitre-cluster-header">
                        <span className="mitre-cluster-id">{cr.cluster_id.slice(0, 12)}</span>
                        {cr.method && <span className="mitre-method">{cr.method.toUpperCase()}</span>}
                        {!cr.success && <span className="mitre-fail">FAILED</span>}
                      </div>

                      {cr.success && cr.primary_technique && (
                        <div className="mitre-primary">
                          <div className="technique-badge">
                            <span className="technique-id">{cr.primary_technique.technique_id}</span>
                            <span className="technique-name">{cr.primary_technique.name}</span>
                          </div>
                          <div className="technique-meta">
                            <span className="technique-tactic">{cr.primary_technique.tactic}</span>
                            <span className="technique-conf">{(cr.primary_technique.confidence * 100).toFixed(0)}%</span>
                          </div>
                        </div>
                      )}

                      {cr.success && cr.secondary_techniques && cr.secondary_techniques.length > 0 && (
                        <div className="mitre-secondary">
                          {cr.secondary_techniques.map((t) => (
                            <div className="technique-row" key={t.technique_id}>
                              <span className="technique-id-sm">{t.technique_id}</span>
                              <span className="technique-name-sm">{t.name}</span>
                              <span className="technique-tactic-sm">{t.tactic}</span>
                              <span className="technique-conf-sm">{(t.confidence * 100).toFixed(0)}%</span>
                            </div>
                          ))}
                        </div>
                      )}

                      {cr.success && cr.matched_keywords && cr.matched_keywords.length > 0 && (
                        <div className="mitre-keywords">
                          {cr.matched_keywords.map((kw) => (
                            <span className="keyword-chip" key={kw}>{kw}</span>
                          ))}
                        </div>
                      )}

                      {cr.error && <p className="mitre-error">{cr.error}</p>}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  )
}

export default App
