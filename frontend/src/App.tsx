import { useMemo, useRef, useState } from 'react'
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

type SessionStatus = 'idle' | 'streaming' | 'complete' | 'error'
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

  if (!dataLines.length) {
    return null
  }

  try {
    return JSON.parse(dataLines.join('\n')) as StreamPayload
  } catch {
    return null
  }
}

function toEventText(payload: StreamPayload): string {
  const cleanPayload = { ...payload }
  delete cleanPayload.step

  if (Object.keys(cleanPayload).length === 0) {
    return 'No details'
  }

  return JSON.stringify(cleanPayload)
}

function StatusIcon({ status }: { status: StepStatus }) {
  return <span className={`status-dot status-${status}`} />
}

function App() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isStreaming, setIsStreaming] = useState(false)
  const [sessionStatus, setSessionStatus] = useState<SessionStatus>('idle')
  const [sessionError, setSessionError] = useState<string | null>(null)
  const [summary, setSummary] = useState<string | null>(null)
  const [stepState, setStepState] = useState<Record<StepKey, StepState>>(
    createInitialStepState
  )

  const completedSteps = useMemo(
    () =>
      PIPELINE_STEPS.filter((step) => {
        const status = stepState[step].status
        return status === 'done' || status === 'skipped'
      }).length,
    [stepState]
  )

  const activeSteps = useMemo(
    () => PIPELINE_STEPS.filter((step) => stepState[step].status !== 'idle'),
    [stepState]
  )

  const progressPercent = (completedSteps / PIPELINE_STEPS.length) * 100

  const consumePayload = (payload: StreamPayload) => {
    const { step, status } = payload

    if (step && isStepKey(step)) {
      setStepState((prev) => {
        const next = { ...prev }

        // The backend never sends upload "done" — infer it when the next step starts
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

    if (status === 'complete') {
      setSessionStatus('complete')
      if (payload.result) {
        setSummary(JSON.stringify(payload.result, null, 2))
      }
    }

    if (status === 'error') {
      setSessionStatus('error')
      setSessionError(
        typeof payload.error === 'string' ? payload.error : 'Unknown error'
      )
    }
  }

  const abortRef = useRef<AbortController | null>(null)

  const handleNormalize = async () => {
    if (!selectedFile || isStreaming) {
      return
    }

    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller

    setIsStreaming(true)
    setSessionStatus('streaming')
    setSessionError(null)
    setSummary(null)
    setStepState(createInitialStepState())

    const formData = new FormData()
    formData.append('file', selectedFile)

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null

    try {
      const response = await fetch(`${API_BASE_URL}/ingest`, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      })

      if (!response.ok) {
        throw new Error(`Request failed (${response.status})`)
      }

      if (!response.body) {
        throw new Error('No response body available for streaming')
      }

      reader = response.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { value, done } = await reader.read()

        if (done) {
          break
        }

        buffer += decoder.decode(value, { stream: true })
        const chunks = buffer.split('\n\n')
        buffer = chunks.pop() ?? ''

        for (const chunk of chunks) {
          const payload = parseSSEChunk(chunk)
          if (payload) {
            consumePayload(payload)
          }
        }
      }

      if (buffer.trim().length > 0) {
        const finalPayload = parseSSEChunk(buffer)
        if (finalPayload) {
          consumePayload(finalPayload)
        }
      }

      setSessionStatus((prev) => (prev === 'streaming' ? 'complete' : prev))
    } catch (error) {
      if (controller.signal.aborted) {
        return
      }
      setSessionStatus('error')
      setSessionError(
        error instanceof Error ? error.message : 'Unexpected stream error'
      )
    } finally {
      reader?.cancel().catch(() => {})
      setIsStreaming(false)
      if (abortRef.current === controller) {
        abortRef.current = null
      }
    }
  }

  return (
    <div className="dash">
      {/* ── Top Bar ── */}
      <nav className="topbar">
        <div className="topbar-left">
          <span className="topbar-logo">CRIB Eyes</span>
          <span className="topbar-sep" />
          <span className="topbar-label">Normalization Console</span>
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
                    {selectedFile
                      ? selectedFile.name
                      : 'Choose file or drag here'}
                  </span>
                  {selectedFile && (
                    <span className="file-zone-meta">
                      {Math.ceil(selectedFile.size / 1024)} KB
                    </span>
                  )}
                </div>
                <input
                  type="file"
                  className="sr-only"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                />
              </label>

              <Button
                onClick={handleNormalize}
                disabled={!selectedFile || isStreaming}
                className="action-btn"
              >
                {isStreaming ? 'Processing...' : 'Start Normalization'}
              </Button>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Session</h2>
              <span className={`session-indicator si-${sessionStatus}`}>
                {sessionStatus.toUpperCase()}
              </span>
            </div>
            <div className="card-body stat-grid">
              <div className="stat">
                <span className="stat-label">Endpoint</span>
                <span className="stat-value mono">{`${API_BASE_URL}/ingest`}</span>
              </div>
              <div className="stat">
                <span className="stat-label">Progress</span>
                <span className="stat-value">{`${completedSteps} / ${PIPELINE_STEPS.length}`}</span>
              </div>
              {(isStreaming || sessionStatus !== 'idle') && (
                <div className="stat full">
                  <span className="stat-label">Pipeline</span>
                  <div className="progress-bar">
                    <div className="progress-bar-fill" style={{ width: `${progressPercent}%` }} />
                  </div>
                </div>
              )}
            </div>
          </div>

          {sessionError && (
            <div className="card card-error">
              <div className="card-body">
                <span className="error-label">Error</span>
                <p className="error-text">{sessionError}</p>
              </div>
            </div>
          )}

          {summary && (
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Result</h2>
              </div>
              <div className="card-body">
                <pre className="result-pre">{summary}</pre>
              </div>
            </div>
          )}
        </div>

        {/* ── Right Column ── */}
        <div className="col-right">
          <div className="card card-pipeline">
            <div className="card-header">
              <h2 className="card-title">Pipeline Trace</h2>
              {activeSteps.length > 0 && (
                <span className="card-subtitle mono">
                  {completedSteps}/{PIPELINE_STEPS.length} stages
                </span>
              )}
            </div>

            <div className="card-body">
              {activeSteps.length === 0 ? (
                <div className="empty-state">
                  <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeLinejoin="round" opacity="0.3">
                    <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
                  </svg>
                  <p>Pipeline stages will appear here as they execute.</p>
                </div>
              ) : (
                <ChainOfThought>
                  {activeSteps.map((step) => {
                    const current = stepState[step]

                    return (
                      <ChainOfThoughtStep
                        key={step}
                        defaultOpen={current.events.length > 0}
                      >
                        <ChainOfThoughtTrigger
                          leftIcon={<StatusIcon status={current.status} />}
                          swapIconOnHover={false}
                        >
                          <span className="step-name">{STEP_LABELS[step]}</span>
                          <span className={`step-tag tag-${current.status}`}>
                            {current.status === 'skipped' ? 'CACHED' : current.status.toUpperCase()}
                          </span>
                        </ChainOfThoughtTrigger>

                        <ChainOfThoughtContent>
                          {current.events.map((payload, index) => (
                            <ChainOfThoughtItem
                              className="evt"
                              key={`${step}-${index}`}
                            >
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
        </div>
      </main>
    </div>
  )
}

export default App
