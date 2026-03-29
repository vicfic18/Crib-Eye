import { useState, useRef, useEffect, useCallback } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { CheckCircle2, ChevronRight } from 'lucide-react'
import Stepper from './Stepper'
import UploadView from './UploadView'
import NormalizationView from './NormalizationView'
import AnomalyView from './AnomalyView'
import MitreView from './MitreView'
import MitigationReviewView from './MitigationReviewView'
import PlaybookView from './PlaybookView'
import ObservationView from './ObservationView'
import './views.css'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.trim() || 'http://localhost:8000'

const STEPS_STATISTICAL = [
  { id: 0, label: 'Home' },
  { id: 1, label: 'Normalization' },
  { id: 2, label: 'Anomaly Detection' },
  { id: 3, label: 'MITRE ATT&CK' },
  { id: 4, label: 'Review' },
  { id: 5, label: 'Playbook' },
]

const STEPS_SMALL_CORPUS = [
  { id: 0, label: 'Home' },
  { id: 1, label: 'Normalization' },
  { id: 2, label: 'Observation Analysis' },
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

export type Observation = {
  observation_id: string
  type: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  confidence: number
  summary: string
  event_ids: string[]
  entities: string[]
  time_from: string
  time_to: string
  mitre_hint: string | null
  detector: string
}

export type CandidateCase = {
  case_id: string
  title_hint: string
  observation_ids: string[]
  event_ids: string[]
  entity_ids: string[]
  time_from: string
  time_to: string
  observations: Observation[]
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
}

export type SmallCorpusResult = {
  strategy: 'small_corpus'
  total_records: number
  total_observations: number
  observation_coverage: number
  used_llm_fallback: boolean
  cases: CandidateCase[]
  classifications: ClassifyOneResult[]
  playbook: PlaybookData
}

export type PlaybookIOC = {
  type: string
  value: string
  note: string
  evidence?: string[]
}

export type PlaybookStep = {
  id: number
  title: string
  description: string
  commands: string[]
  evidence?: string[]
}

export type PlaybookMitreEntry = {
  id: string
  tactic: string
  name: string
}

export type PlaybookData = {
  generatedAt: string
  severity: string
  caseId: string
  classification?: string
  executiveSummary: string
  mitreChain: PlaybookMitreEntry[]
  affectedEntities: string[]
  iocs: PlaybookIOC[]
  remediationSteps: PlaybookStep[]
  error?: string
}

/* ── Approval gate label map ── */
const APPROVAL_LABELS: Record<string, string> = {
  normalization: 'Normalization complete — approve to begin Anomaly Detection',
  features: 'Anomaly Detection complete — approve to begin MITRE Classification',
  classify: 'MITRE Classification complete — approve to generate Playbook',
}

const EASE: [number, number, number, number] = [0.4, 0, 0.2, 1]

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

/* ─────────────────────────────────────────
   Approval Gate Banner
───────────────────────────────────────── */
function ApprovalGate({
  label,
  onApprove,
}: {
  label: string
  onApprove: () => void
}) {
  return (
    <motion.div
      className="approval-gate"
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: 20 }}
      transition={{ duration: 0.35, ease: EASE }}
    >
      <div className="approval-gate-inner">
        <div className="approval-gate-left">
          <CheckCircle2 size={16} className="approval-gate-icon" />
          <span className="approval-gate-label">{label}</span>
        </div>
        <button className="approval-gate-btn" onClick={onApprove}>
          Approve &amp; Proceed
          <ChevronRight size={14} />
        </button>
      </div>
    </motion.div>
  )
}

/* ─────────────────────────────────────────
   Main Component
───────────────────────────────────────── */
export default function ThreatConsole() {
  const [currentStep, setCurrentStep] = useState(0)
  const [direction, setDirection] = useState(1)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)

  // Upload history (in-memory)
  const [uploadHistory, setUploadHistory] = useState<LockerFile[]>([])

  // Track the highest step the pipeline has reached (for stepper clickability)
  const [maxReachedStep, setMaxReachedStep] = useState(0)
  // Track which steps have been shown (for skipping entry animations on revisit)
  const [shownSteps, setShownSteps] = useState<Set<number>>(new Set([0]))
  const [isCurrentStepRevisit, setIsCurrentStepRevisit] = useState(false)
  // Whether the user is manually browsing a previous step (pipeline shouldn't yank them)
  const userBrowsingRef = useRef(false)

  // Pipeline state
  const [isRunning, setIsRunning] = useState(false)
  const [pipelineError, setPipelineError] = useState<string | null>(null)
  const abortRef = useRef<AbortController | null>(null)

  // ── Approval Gate state ──
  // Which phase is currently pending human approval
  const [pendingApproval, setPendingApproval] = useState<string | null>(null)
  // Ref that holds the resolve fn of the current approval promise
  const approvalResolveRef = useRef<(() => void) | null>(null)

  const waitForApproval = useCallback((phaseKey: string): Promise<void> => {
    setPendingApproval(phaseKey)
    return new Promise<void>((resolve) => {
      approvalResolveRef.current = resolve
    })
  }, [])

  const approvePhase = useCallback(() => {
    approvalResolveRef.current?.()
    approvalResolveRef.current = null
    setPendingApproval(null)
  }, [])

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

  // Playbook data — raw (all steps from LLM)
  const [rawPlaybookData, setRawPlaybookData] = useState<PlaybookData | null>(null)
  // Playbook data — final (only approved steps)
  const [playbookData, setPlaybookData] = useState<PlaybookData | null>(null)

  // Current stage within the playbook pipeline (for the progress bar)
  const [playbookPhase, setPlaybookPhase] = useState<string | null>(null)

  // Which pipeline phase is currently active (for showing loading states in views)
  const [activePhase, setActivePhase] = useState<string | null>(null)

  // ─── Strategy state ───
  const [analysisStrategy, setAnalysisStrategy] = useState<'statistical' | 'small_corpus' | null>(null)

  // ─── Small-corpus state ───
  const [observations, setObservations] = useState<Observation[]>([])
  const [candidateCases, setCandidateCases] = useState<CandidateCase[]>([])
  const [smallCorpusCoverage, setSmallCorpusCoverage] = useState<number>(0)
  const [usedLlmFallback, setUsedLlmFallback] = useState(false)

  // Select dynamic steps
  const steps = analysisStrategy === 'small_corpus' ? STEPS_SMALL_CORPUS : STEPS_STATISTICAL

  // ── Mitigation Review ──
  const [approvedStepIds, setApprovedStepIds] = useState<Set<number>>(new Set())

  // Navigate the user's view to a step
  const navigateTo = useCallback(
    (next: number) => {
      setIsCurrentStepRevisit(shownSteps.has(next))
      setDirection(next > currentStep ? 1 : -1)
      setCurrentStep(next)
      setShownSteps((prev) => new Set([...prev, next]))
    },
    [currentStep, shownSteps],
  )

  // Called by pipeline to advance the view — only moves the user if they're following along
  const pipelineGoToStep = useCallback(
    (next: number) => {
      setMaxReachedStep((prev) => Math.max(prev, next))
      if (!userBrowsingRef.current) {
        navigateTo(next)
      }
    },
    [navigateTo],
  )

  // Called when user clicks a step in the stepper
  const handleStepClick = useCallback(
    (step: number) => {
      if (step > maxReachedStep) return
      // Mark as user-browsing if going to a step behind the pipeline's current front
      userBrowsingRef.current = step < maxReachedStep
      navigateTo(step)
    },
    [maxReachedStep, navigateTo],
  )

  const handleNewUpload = useCallback((file: LockerFile) => {
    setUploadHistory((prev) => {
      if (prev.some((f) => f.name === file.name)) return prev
      return [file, ...prev]
    })
  }, [])

  const handleViewAnalysis = useCallback(() => {
    userBrowsingRef.current = false
    navigateTo(5)
  }, [navigateTo])

  // Toggle a single step approval in the review view
  const handleToggleStep = useCallback((id: number) => {
    setApprovedStepIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const handleSelectAll = useCallback(() => {
    if (!rawPlaybookData) return
    setApprovedStepIds(new Set(rawPlaybookData.remediationSteps.map((s) => s.id)))
  }, [rawPlaybookData])

  const handleDeselectAll = useCallback(() => {
    setApprovedStepIds(new Set())
  }, [])

  // Called when user clicks "Generate Final Playbook" in the review view
  const handleMitigationProceed = useCallback(() => {
    // For the "no threats" case, allow proceeding even without playbook data
    if (!rawPlaybookData) {
      // Create a minimal "no threats" playbook
      const emptyPlaybook: PlaybookData = {
        generatedAt: new Date().toISOString(),
        severity: 'info',
        caseId: 'no-threats',
        classification: 'No Threats Detected',
        executiveSummary: 'Analysis complete. No security threats or suspicious activities were identified in the provided logs. All events appear to be normal business operations.',
        mitreChain: [],
        affectedEntities: [],
        iocs: [],
        remediationSteps: [],
      }
      setPlaybookData(emptyPlaybook)
      userBrowsingRef.current = false
      setMaxReachedStep((prev) => Math.max(prev, 5))
      navigateTo(5)
      return
    }
    // Filter to only approved steps
    const filteredSteps = rawPlaybookData.remediationSteps.filter((s) =>
      approvedStepIds.has(s.id),
    )
    const filtered: PlaybookData = { ...rawPlaybookData, remediationSteps: filteredSteps }
    setPlaybookData(filtered)
    // Navigate to the playbook view
    userBrowsingRef.current = false
    setMaxReachedStep((prev) => Math.max(prev, 5))
    navigateTo(5)
  }, [rawPlaybookData, approvedStepIds, navigateTo])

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
      setRawPlaybookData(null)
      setPlaybookData(null)
      setApprovedStepIds(new Set())
      setMaxReachedStep(0)
      setShownSteps(new Set([0]))
      setAnalysisStrategy(null)
      setObservations([])
      setCandidateCases([])
      setSmallCorpusCoverage(0)
      setUsedLlmFallback(false)
      setPendingApproval(null)
      userBrowsingRef.current = false

      try {
        // ── Phase 1: Ingest (SSE) ──
        setActivePhase('ingest')
        pipelineGoToStep(1)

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
        let finalResult: IngestSSEEvent['result'] | null = null

        const consumeEvent = (evt: IngestSSEEvent): boolean => {
          setSseEvents((prev) => [...prev, evt])
          if (evt.status === 'complete') {
            ingestOk = true
            finalResult = evt.result ?? null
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
          }
        } catch (e) {
          if (!signal.aborted) console.warn('ECS records fetch failed:', e)
        }

        if (signal.aborted) return

        // ── Approval Gate 1: After Normalization ──
        setActivePhase(null)
        await waitForApproval('normalization')
        if (signal.aborted) return

        // Route decision: check record count from ingest result
        const recordCount = (finalResult as any)?.records_processed ?? 0
        const isSmallCorpus = recordCount > 0 && recordCount < 50

        if (isSmallCorpus) {
          // ═══════════════════════════════════════════════
          // SMALL CORPUS PATH
          // ═══════════════════════════════════════════════
          setAnalysisStrategy('small_corpus')
          setActivePhase('analyze')
          pipelineGoToStep(2)

          const analyzeResp = await fetch(`${API_BASE_URL}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
            signal,
          })
          
          if (!analyzeResp.ok) throw new Error(`Analysis failed (${analyzeResp.status})`)
          
          // It's streamed via SSE, but for simplicity of this implementation, we read it
          // Wait, the backend streams SSE. We need to read the SSE stream as we did with ingest!
          const reader2 = analyzeResp.body?.getReader()
          if (!reader2) throw new Error('No response body for analyze')
          const decoder2 = new TextDecoder()
          let buffer2 = ''
          let analyzeOk = false
          let analyzeError: string | null = null
          let finalAnalyzeResult: SmallCorpusResult | null = null

          outerLoop2:
          while (true) {
            const { value, done } = await reader2.read()
            if (done) break
            buffer2 += decoder2.decode(value, { stream: true })
            const chunks = buffer2.split('\n\n')
            buffer2 = chunks.pop() ?? ''
            for (const chunk of chunks) {
              const parsed = parseSSEChunk(chunk)
              if (!parsed) continue
              try {
                if (parsed.status === 'complete') {
                  analyzeOk = true
                  finalAnalyzeResult = (parsed as any).result
                  break outerLoop2
                }
                if (parsed.status === 'error') {
                  analyzeError = parsed.error || 'Analyze error'
                  break outerLoop2
                }
              } catch { }
            }
          }
          // Handle remaining buffer
          if (!analyzeOk && !analyzeError && buffer2.trim()) {
            const parsed = parseSSEChunk(buffer2)
            if (parsed) {
              if (parsed.status === 'complete') {
                analyzeOk = true
                finalAnalyzeResult = (parsed as any).result
              }
              if (parsed.status === 'error') {
                analyzeError = parsed.error || 'Analyze error'
              }
            }
          }
          if (analyzeError) throw new Error(analyzeError)
          if (!analyzeOk || !finalAnalyzeResult) throw new Error('Analyze stream ended without completion')

          const analyzeData = finalAnalyzeResult

          const allObs = analyzeData.cases.flatMap(c => c.observations)
          setObservations(allObs)
          setCandidateCases(analyzeData.cases)
          setSmallCorpusCoverage(analyzeData.observation_coverage)
          setUsedLlmFallback(analyzeData.used_llm_fallback)

          if (signal.aborted) return
          setActivePhase('classify')
          pipelineGoToStep(3)

          const classData: ClassifyResult = {
            total: analyzeData.classifications.length,
            successful: analyzeData.classifications.filter((c: any) => c.success).length,
            results: analyzeData.classifications as ClassifyOneResult[],
          }
          setClassifyResult(classData)

          const syntheticClusters: ClusterDoc[] = analyzeData.cases.map(c => ({
            cluster_id: c.case_id,
            created_at: c.time_from,
            time_from: c.time_from,
            time_to: c.time_to,
            entity_ids: c.entity_ids,
            anomaly_ids: c.observation_ids,
            anomaly_score: 0.9,
            confidence_score: 0.9,
            confidence_percentile: '90%',
            coherence_score: 1.0,
            temporal_score: 1.0,
            entity_overlap_score: 1.0,
            detected_tactics: [],
            features: {},
          }))
          setClusters(syntheticClusters)

          if (signal.aborted) return
          setActivePhase('playbook')
          pipelineGoToStep(4)
          setPlaybookData(analyzeData.playbook as PlaybookData)

          setActivePhase(null)
          return
        }

        // ═══════════════════════════════════════════════
        // STATISTICAL PATH
        // ═══════════════════════════════════════════════
        setAnalysisStrategy('statistical')

        // ── Phase 2: Feature Extraction ──
        setActivePhase('features')
        pipelineGoToStep(2)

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

        // ── Approval Gate 2: After Anomaly Detection ──
        setActivePhase(null)
        await waitForApproval('features')
        if (signal.aborted) return

        // ── Phase 4: Classification ──
        setActivePhase('classify')
        const clusterIds = (detectData.incident_clusters ?? []).map(
          (c: ClusterDoc) => c.cluster_id,
        )

        if (clusterIds.length > 0) {
          pipelineGoToStep(3)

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
          pipelineGoToStep(3)
          setClassifyResult({ total: 0, successful: 0, results: [] })
        }

        if (signal.aborted) return

        // ── Approval Gate 3: After Classification ──
        setActivePhase(null)
        await waitForApproval('classify')
        if (signal.aborted) return

        // ── Phase 5: Playbook Generation (SSE) ──
        if (clusterIds.length > 0) {
          setActivePhase('playbook')
          setPlaybookPhase(null)
          // Navigate to Review step (will hold until generation is done)
          pipelineGoToStep(4)

          const pbResp = await fetch(`${API_BASE_URL}/playbook/generate/batch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ cluster_ids: clusterIds }),
            signal,
          })
          if (!pbResp.ok) throw new Error(`Playbook generation failed (${pbResp.status})`)
          if (!pbResp.body) throw new Error('No playbook response body')

          const pbReader = pbResp.body.getReader()
          const pbDecoder = new TextDecoder()
          let pbBuffer = ''
          let finalPlaybook: PlaybookData | null = null

          pbOuterLoop:
          while (true) {
            const { value, done } = await pbReader.read()
            if (done) break
            pbBuffer += pbDecoder.decode(value, { stream: true })
            const pbChunks = pbBuffer.split('\n\n')
            pbBuffer = pbChunks.pop() ?? ''
            for (const chunk of pbChunks) {
              const payload = parseSSEChunk(chunk)
              if (!payload) continue
              const evt = payload as Record<string, unknown>
              if (evt.step && evt.status === 'running') {
                setPlaybookPhase(evt.step as string)
              } else if (evt.status === 'complete') {
                finalPlaybook = (evt.playbook as PlaybookData) ?? null
                setPlaybookPhase(null)
                break pbOuterLoop
              } else if (evt.status === 'error') {
                throw new Error(`Playbook error at stage "${evt.step}": ${evt.detail}`)
              }
            }
          }

          if (finalPlaybook) {
            setRawPlaybookData(finalPlaybook)
            // Pre-approve ALL steps so the user can deselect rather than select
            const allIds = new Set(finalPlaybook.remediationSteps.map((s) => s.id))
            setApprovedStepIds(allIds)
          }
        } else {
          pipelineGoToStep(4)
        }

        setActivePhase(null)
        setPlaybookPhase(null)
      } catch (err) {
        if (signal.aborted) return
        const msg = err instanceof Error ? err.message : 'Unknown error'
        setPipelineError(msg)
        setActivePhase(null)
        setPlaybookPhase(null)
        setPendingApproval(null)
      } finally {
        setIsRunning(false)
        if (abortRef.current === controller) abortRef.current = null
      }
    },
    [pipelineGoToStep, waitForApproval],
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
    analysisStrategy === 'small_corpus' ? (
      <ObservationView
        key="observation"
        isRevisiting={isCurrentStepRevisit}
        observations={observations}
        candidateCases={candidateCases}
        coverage={smallCorpusCoverage}
        usedLlmFallback={usedLlmFallback}
        totalRecords={(ingestResult as any)?.records_processed ?? 0}
        isLoading={activePhase === 'analyze'}
      />
    ) : (
      <AnomalyView
        key="anomaly"
        isRevisiting={isCurrentStepRevisit}
        featureDocs={featureDocs}
        anomalies={anomalies}
        clusters={clusters}
        ecsRecords={ecsRecords}
        isLoading={activePhase === 'features' || activePhase === 'detect'}
      />
    ),
    <MitreView
      key="mitre"
      isRevisiting={isCurrentStepRevisit}
      classifyResult={classifyResult}
      clusters={clusters}
      isLoading={activePhase === 'classify'}
    />,
    <MitigationReviewView
      key="review"
      playbookData={rawPlaybookData}
      isLoading={activePhase === 'playbook'}
      playbookPhase={playbookPhase}
      approvedStepIds={approvedStepIds}
      onToggleStep={handleToggleStep}
      onSelectAll={handleSelectAll}
      onDeselectAll={handleDeselectAll}
      onProceed={handleMitigationProceed}
    />,
    <PlaybookView
      key="playbook"
      playbookData={playbookData}
      isLoading={activePhase === 'playbook'}
      playbookPhase={playbookPhase}
      onReset={() => { userBrowsingRef.current = false; navigateTo(0) }}
    />,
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
      </nav>

      {/* ── Stepper ── */}
      <Stepper steps={steps} currentStep={currentStep} maxReachedStep={maxReachedStep} onStepClick={handleStepClick} />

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
        className="animated-view-area"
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
            className="animated-view-motion"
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

        {/* ── Approval Gate Overlay ── */}
        <AnimatePresence>
          {pendingApproval && APPROVAL_LABELS[pendingApproval] && (
            <ApprovalGate
              key={pendingApproval}
              label={APPROVAL_LABELS[pendingApproval]}
              onApprove={approvePhase}
            />
          )}
        </AnimatePresence>
      </div>
    </div>
  )
}
