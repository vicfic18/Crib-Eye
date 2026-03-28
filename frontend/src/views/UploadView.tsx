import { useState, useRef, useCallback } from 'react'
import { Upload, File, ChevronDown, Download, FolderOpen, Inbox, BarChart2 } from 'lucide-react'
import type { LockerFile } from './ThreatConsole'

interface UploadViewProps {
  onStartAnalysis: () => void
  selectedFile: File | null
  onFileSelected: (file: File | null) => void
  uploadHistory: LockerFile[]
  onNewUpload: (file: LockerFile) => void
  onViewAnalysis: () => void
}

type UploadState = 'idle' | 'uploading' | 'ready'

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export default function UploadView({
  onStartAnalysis,
  selectedFile,
  onFileSelected,
  uploadHistory,
  onNewUpload,
  onViewAnalysis,
}: UploadViewProps) {
  const [expandedFile, setExpandedFile] = useState<number | null>(null)
  const [uploadState, setUploadState] = useState<UploadState>('idle')
  const [uploadProgress, setUploadProgress] = useState(0)
  const [isDragOver, setIsDragOver] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const progressIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const simulateUpload = useCallback(
    (file: File) => {
      onFileSelected(file)
      setUploadState('uploading')
      setUploadProgress(0)

      let progress = 0
      if (progressIntervalRef.current) clearInterval(progressIntervalRef.current)
      progressIntervalRef.current = setInterval(() => {
        progress += Math.random() * 10 + 5
        if (progress >= 100) {
          progress = 100
          clearInterval(progressIntervalRef.current!)
          progressIntervalRef.current = null
          setUploadProgress(100)
          setTimeout(() => {
            setUploadState('ready')
            // Read file content and hoist to parent history
            const reader = new FileReader()
            reader.onload = (e) => {
              const text = (e.target?.result as string) ?? ''
              onNewUpload({
                name: file.name,
                size: formatBytes(file.size),
                preview: text.slice(0, 300),
              })
            }
            reader.readAsText(file)
          }, 350)
        } else {
          setUploadProgress(progress)
        }
      }, 80)
    },
    [onFileSelected, onNewUpload],
  )

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) simulateUpload(file)
  }

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault()
    setIsDragOver(false)
    const file = e.dataTransfer.files?.[0]
    if (file) simulateUpload(file)
  }

  const handleReset = () => {
    if (progressIntervalRef.current) clearInterval(progressIntervalRef.current)
    setUploadState('idle')
    setUploadProgress(0)
    onFileSelected(null)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  return (
    <div className="upload-view">
      {/* ── Evidence Locker ── */}
      <div className="evidence-locker">
        <div className="locker-header">
          <div className="locker-title">Evidence Locker</div>
          <div className="locker-subtitle">Recent uploads</div>
        </div>
        <div className="locker-list">
          {uploadHistory.length === 0 ? (
            <div className="locker-empty">
              <Inbox size={22} className="locker-empty-icon" />
              <span className="locker-empty-text">No files uploaded yet</span>
            </div>
          ) : (
            uploadHistory.map((f, i) => (
              <div className="locker-item" key={f.name}>
                <div
                  className="locker-item-header"
                  onClick={() => setExpandedFile(expandedFile === i ? null : i)}
                >
                  <File
                    size={14}
                    className={`locker-item-icon${expandedFile === i ? ' active' : ''}`}
                  />
                  <span className="locker-item-name">{f.name}</span>
                  <span className="locker-item-size">{f.size}</span>
                  <ChevronDown
                    size={13}
                    className={`locker-item-chevron${expandedFile === i ? ' open' : ''}`}
                  />
                </div>
                {expandedFile === i && (
                  <div className="locker-item-preview">
                    <pre className="locker-preview-pre">{f.preview}</pre>
                    <div className="locker-preview-actions">
                      <button className="locker-download-btn">
                        <Download size={11} />
                        Download
                      </button>
                      <button
                        className="locker-view-analysis-btn"
                        onClick={onViewAnalysis}
                      >
                        <BarChart2 size={11} />
                        View Analysis
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {/* ── Dropzone Panel ── */}
      <div className="dropzone-area">
        <div className="dropzone-inner">
          {/* State 1: Idle */}
          {uploadState === 'idle' && (
            <label
              className={`dropzone-zone${isDragOver ? ' drag-over' : ''}`}
              onDrop={handleDrop}
              onDragOver={(e) => { e.preventDefault(); setIsDragOver(true) }}
              onDragLeave={() => setIsDragOver(false)}
              onDragEnter={(e) => { e.preventDefault(); setIsDragOver(true) }}
            >
              <FolderOpen size={52} className="dropzone-icon" />
              <div>
                <div className="dropzone-text">Choose file or drag here</div>
                <div className="dropzone-subtext">Drop your threat log to begin analysis</div>
              </div>
              <div className="dropzone-formats">
                {['JSON', 'CSV', 'XML', 'KVP', 'LOG'].map((fmt) => (
                  <span className="format-chip" key={fmt}>{fmt}</span>
                ))}
              </div>
              <input
                ref={fileInputRef}
                type="file"
                className="sr-only"
                onChange={handleFileChange}
                accept=".json,.csv,.xml,.kvp,.txt,.log"
              />
            </label>
          )}

          {/* State 2: Uploading */}
          {uploadState === 'uploading' && (
            <div className="upload-progress-wrap">
              <div style={{ textAlign: 'center', marginBottom: 28 }}>
                <Upload
                  size={36}
                  style={{ color: '#72edc7', margin: '0 auto 14px', display: 'block' }}
                />
                <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--text)' }}>
                  Transferring to evidence locker…
                </div>
              </div>
              <div className="upload-progress-header">
                <span className="upload-progress-filename">{selectedFile?.name}</span>
                <span className="upload-progress-pct">{Math.round(uploadProgress)}%</span>
              </div>
              <div className="upload-progress-bar">
                <div
                  className="upload-progress-fill"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
              <div className="upload-progress-label">Verifying integrity…</div>
            </div>
          )}

          {/* State 3: Ready */}
          {uploadState === 'ready' && (
            <div className="analyze-btn-wrap">
              <div style={{ textAlign: 'center', marginBottom: 12 }}>
                <div className="analyze-ready-label">File ready for analysis</div>
                <div
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 11,
                    color: 'var(--muted)',
                    marginTop: 6,
                  }}
                >
                  {selectedFile?.name}
                </div>
              </div>
              <button className="analyze-btn" onClick={onStartAnalysis}>
                Launch Analysis
              </button>
              <button className="analyze-reset-btn" onClick={handleReset}>
                Choose a different file
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
