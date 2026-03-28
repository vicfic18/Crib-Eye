import { useState, useRef, useEffect, useCallback } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import Stepper from './Stepper'
import UploadView from './UploadView'
import NormalizationView from './NormalizationView'
import AnomalyView from './AnomalyView'
import MitreView from './MitreView'
import PlaybookView from './PlaybookView'
import './views.css'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.trim() || 'http://localhost:8000'

const STEPS = [
  { id: 0, label: 'Home' },
  { id: 1, label: 'Normalization' },
  { id: 2, label: 'Anomaly Detection' },
  { id: 3, label: 'MITRE ATT&CK' },
  { id: 4, label: 'Playbook' },
]

export interface LockerFile {
  name: string
  size: string
  preview: string
}

/* ── SSE payload types ── */
export type IngestSSEEvent = {
  step?: string
  status?: string
  error?: string
  records?: number
  format?: string
  elapsed_ms?: number
  ecs_count?: number
  inserted?: number
  failed?: number
  signature?: string
  cache_hit?: boolean
  result?: {
    records_processed?: number
    inserted?: number
    failed?: number
    elapsed_ms?: number
  }
}

/* ── Backend response types ── */
export type EcsRecord = Record<string, unknown>

export type FeatureDoc = {
  entity: string
  entity_type: string
  entity_value: string
  feature_count: number
  extracted_at: string
  features: Record<string, number>
}

export type AnomalyEntity = {
  entity: string
  anomaly_score: number
  confidence_score?: number
  confidence_percentile?: string
  label: number
  features: Record<string, number>
}

export type ClusterDoc = {
  cluster_id: string
  created_at: string
  time_from: string
  time_to: string
  entity_ids: string[]
  anomaly_ids: string[]
  anomaly_score: number
  confidence_score?: number
  confidence_percentile?: string
  coherence_score: number
  temporal_score: number
  entity_overlap_score: number
  detected_tactics: string[]
  features: Record<string, unknown>
}

export type TechniqueHit = {
  technique_id: string
  name: string
  tactic: string
  confidence: number
}

export type ClassifyOneResult = {
  success: boolean
  cluster_id: string
  method?: string
  primary_technique?: TechniqueHit
  secondary_techniques?: TechniqueHit[]
  matched_keywords?: string[]
  events_enriched?: number
  error?: string
  message?: string
}

export type ClassifyResult = {
  total: number
  successful: number
  results: ClassifyOneResult[]
}

const EASE: [number, number, number, number] = [0.4, 0, 0.2, 1]

/** Minimum time (ms) to stay on a view before auto-advancing */
const MIN_DWELL_MS = 3000

/** Returns a promise that resolves after `ms` milliseconds, respecting abort signals */
function dwell(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms)
    signal.addEventListener('abort', () => { clearTimeout(timer); resolve() }, { once: true })
  })
}

const pageVariants = {
  initial: (dir: number) => ({
    opacity: 0,
    x: dir > 0 ? 56 : -56,
  }),
  animate: {
    opacity: 1,
    x: 0,
    transition: { duration: 0.38, ease: EASE },
  },
  exit: (dir: number) => ({
    opacity: 0,
    x: dir > 0 ? -56 : 56,
    transition: { duration: 0.28, ease: EASE },
  }),
}

/* ── SSE helpers ── */
function parseSSEChunk(chunk: string): IngestSSEEvent | null {
  const dataLines = chunk
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.startsWith('data:'))
    .map((l) => l.replace(/^data:\s?/, ''))
  if (!dataLines.length) return null
  try {
    return JSON.parse(dataLines.join('\n')) as IngestSSEEvent
  } catch {
    return null
  }
}

export default function ThreatConsole() {
  const [currentStep, setCurrentStep] = useState(0)
  const [direction, setDirection] = useState(1)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)

  // Upload history (in-memory)
  const [uploadHistory, setUploadHistory] = useState<LockerFile[]>([])

  // Track visited steps for animation control
  const [visitedSteps, setVisitedSteps] = useState<Set<number>>(new Set([0]))
  const [isCurrentStepRevisit, setIsCurrentStepRevisit] = useState(false)

  // Pipeline state
  const [isRunning, setIsRunning] = useState(false)
  const [pipelineError, setPipelineError] = useState<string | null>(null)
  const abortRef = useRef<AbortController | null>(null)

  // Ingest SSE events
  const [sseEvents, setSseEvents] = useState<IngestSSEEvent[]>([])
  const [ingestResult, setIngestResult] = useState<IngestSSEEvent['result'] | null>(null)

  // ECS records fetched after ingest
  const [ecsRecords, setEcsRecords] = useState<EcsRecord[]>([])
  const [ecsTotal, setEcsTotal] = useState(0)

  // Feature / anomaly data
  const [featureDocs, setFeatureDocs] = useState<FeatureDoc[]>([])
  const [anomalies, setAnomalies] = useState<AnomalyEntity[]>([])
  const [clusters, setClusters] = useState<ClusterDoc[]>([])

  // Classification data
  const [classifyResult, setClassifyResult] = useState<ClassifyResult | null>(null)

  // Which pipeline phase is currently active (for showing loading states in views)
  const [activePhase, setActivePhase] = useState<string | null>(null)

  const goToStep = useCallback(
    (next: number) => {
      setIsCurrentStepRevisit(visitedSteps.has(next))
      setDirection(next > currentStep ? 1 : -1)
      setCurrentStep(next)
      setVisitedSteps((prev) => new Set([...prev, next]))
    },
    [currentStep, visitedSteps],
  )

  const handleStepClick = (step: number) => {
    if (step <= Math.max(...visitedSteps)) {
      if (abortRef.current && isRunning) {
        // Don't cancel pipeline on navigation — allow background work
      }
      goToStep(step)
    }
  }

  const handleNewUpload = useCallback((file: LockerFile) => {
    setUploadHistory((prev) => {
      if (prev.some((f) => f.name === file.name)) return prev
      return [file, ...prev]
    })
  }, [])

  const handleViewAnalysis = useCallback(() => {
    goToStep(4)
  }, [goToStep])

  /* ── Pipeline Orchestrator ── */
  const runPipeline = useCallback(
    async (file: File) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      const signal = controller.signal

      setIsRunning(true)
      setPipelineError(null)
      setSseEvents([])
      setIngestResult(null)
      setEcsRecords([])
      setEcsTotal(0)
      setFeatureDocs([])
      setAnomalies([])
      setClusters([])
      setClassifyResult(null)

      try {
        // ── Phase 1: Ingest (SSE) ──
        setActivePhase('ingest')
        goToStep(1)
        const phaseStart1 = Date.now()

        const formData = new FormData()
        formData.append('file', file)

        const resp = await fetch(`${API_BASE_URL}/ingest`, {
          method: 'POST',
          body: formData,
          signal,
        })
        if (!resp.ok) throw new Error(`Ingest failed (${resp.status})`)
        if (!resp.body) throw new Error('No response body')

        const reader = resp.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ''
        let ingestOk = false

        let ingestError: string | null = null

        const consumeEvent = (evt: IngestSSEEvent): boolean => {
          setSseEvents((prev) => [...prev, evt])
          if (evt.status === 'complete') {
            ingestOk = true
            setIngestResult(evt.result ?? null)
          }
          if (evt.status === 'error') {
            ingestError = evt.error || 'Ingest error'
            return true
          }
          return false
        }

        outerLoop:
        while (true) {
          const { value, done } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const chunks = buffer.split('\n\n')
          buffer = chunks.pop() ?? ''
          for (const chunk of chunks) {
            const payload = parseSSEChunk(chunk)
            if (payload && consumeEvent(payload)) break outerLoop
          }
        }
        if (!ingestError && buffer.trim()) {
          const payload = parseSSEChunk(buffer)
          if (payload) consumeEvent(payload)
        }

        if (ingestError) throw new Error(ingestError)

        if (!ingestOk) throw new Error('Ingest stream ended without completion')

        // Fetch ECS records after ingest
        try {
          const ecsResp = await fetch(`${API_BASE_URL}/ingest/records?size=50`, { signal })
          if (ecsResp.ok) {
            const ecsData = await ecsResp.json()
            setEcsRecords(ecsData.records ?? [])
            setEcsTotal(ecsData.total ?? 0)
          } else {
            console.warn(`Failed to fetch ECS records: ${ecsResp.status}`)
          }
        } catch (e) {
          if (!signal.aborted) console.warn('ECS records fetch failed:', e)
        }

        if (signal.aborted) return

        // Dwell on Normalization view for at least MIN_DWELL_MS
        const elapsed1 = Date.now() - phaseStart1
        if (elapsed1 < MIN_DWELL_MS) await dwell(MIN_DWELL_MS - elapsed1, signal)
        if (signal.aborted) return

        // ── Phase 2: Feature Extraction + Anomaly Detection ──
        setActivePhase('features')
        goToStep(2)
        const phaseStart2 = Date.now()

        const featResp = await fetch(`${API_BASE_URL}/features/extract`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
          signal,
        })
        if (!featResp.ok) throw new Error(`Feature extraction failed (${featResp.status})`)
        const featData = await featResp.json()
        if (featData.success === false) throw new Error(featData.message || 'Feature extraction failed')

        // Fetch all feature docs for scatter chart
        const latestResp = await fetch(`${API_BASE_URL}/features/latest?size=100`, { signal })
        if (latestResp.ok) {
          const latestData = await latestResp.json()
          setFeatureDocs(latestData.features ?? [])
        }

        if (signal.aborted) return

        // ── Phase 3: Anomaly Detection ──
        setActivePhase('detect')

        const detectResp = await fetch(`${API_BASE_URL}/features/detect`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ contamination: 0.1 }),
          signal,
        })
        if (!detectResp.ok) throw new Error(`Anomaly detection failed (${detectResp.status})`)
        const detectData = await detectResp.json()
        setAnomalies(detectData.anomalies ?? [])
        setClusters(detectData.incident_clusters ?? [])

        if (signal.aborted) return

        // Dwell on Anomaly view for at least MIN_DWELL_MS
        const elapsed2 = Date.now() - phaseStart2
        if (elapsed2 < MIN_DWELL_MS) await dwell(MIN_DWELL_MS - elapsed2, signal)
        if (signal.aborted) return

        // ── Phase 4: Classification ──
        setActivePhase('classify')
        goToStep(3)
        const clusterIds = (detectData.incident_clusters ?? []).map(
          (c: ClusterDoc) => c.cluster_id,
        )

        if (clusterIds.length > 0) {
          const classResp = await fetch(`${API_BASE_URL}/classify/batch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ cluster_ids: clusterIds }),
            signal,
          })
          if (!classResp.ok) throw new Error(`Classification failed (${classResp.status})`)
          const classData: ClassifyResult = await classResp.json()
          setClassifyResult(classData)
        } else {
          setClassifyResult({ total: 0, successful: 0, results: [] })
        }

        setActivePhase(null)
      } catch (err) {
        if (signal.aborted) return
        const msg = err instanceof Error ? err.message : 'Unknown error'
        setPipelineError(msg)
        setActivePhase(null)
      } finally {
        setIsRunning(false)
        if (abortRef.current === controller) abortRef.current = null
      }
    },
    [goToStep],
  )

  const startAnalysis = useCallback(() => {
    if (!selectedFile) return
    runPipeline(selectedFile)
  }, [selectedFile, runPipeline])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const views = [
    <UploadView
      key="upload"
      onStartAnalysis={startAnalysis}
      selectedFile={selectedFile}
      onFileSelected={setSelectedFile}
      uploadHistory={uploadHistory}
      onNewUpload={handleNewUpload}
      onViewAnalysis={handleViewAnalysis}
      isRunning={isRunning}
    />,
    <NormalizationView
      key="norm"
      isRevisiting={isCurrentStepRevisit}
      sseEvents={sseEvents}
      ingestResult={ingestResult}
      ecsRecords={ecsRecords}
      ecsTotal={ecsTotal}
      isLoading={activePhase === 'ingest'}
    />,
    <AnomalyView
      key="anomaly"
      isRevisiting={isCurrentStepRevisit}
      featureDocs={featureDocs}
      anomalies={anomalies}
      clusters={clusters}
      ecsRecords={ecsRecords}
      isLoading={activePhase === 'features' || activePhase === 'detect'}
    />,
    <MitreView
      key="mitre"
      isRevisiting={isCurrentStepRevisit}
      classifyResult={classifyResult}
      clusters={clusters}
      isLoading={activePhase === 'classify'}
    />,
    <PlaybookView key="playbook" onReset={() => goToStep(0)} />,
  ]

  return (
    <div className="dash" style={{ height: '100vh', overflow: 'hidden' }}>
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

      {/* ── Stepper ── */}
      <Stepper steps={STEPS} currentStep={currentStep} onStepClick={handleStepClick} highestVisited={Math.max(...visitedSteps)} />

      {/* ── Pipeline Error Banner ── */}
      {pipelineError && (
        <div
          style={{
            background: '#2a1520',
            borderBottom: '1px solid #df758840',
            padding: '8px 20px',
            fontSize: 12,
            color: '#df7588',
            fontFamily: 'var(--font-mono)',
          }}
        >
          Pipeline Error: {pipelineError}
        </div>
      )}

      {/* ── Animated View Area ── */}
      <div
        style={{
          flex: 1,
          overflow: 'hidden',
          position: 'relative',
          display: 'flex',
          flexDirection: 'column',
        }}
      >
        <AnimatePresence mode="wait" custom={direction}>
          <motion.div
            key={currentStep}
            custom={direction}
            variants={pageVariants}
            initial="initial"
            animate="animate"
            exit="exit"
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            {views[currentStep]}
          </motion.div>
        </AnimatePresence>
      </div>
    </div>
  )
}
