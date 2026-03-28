import { useState, useRef, useEffect, useCallback } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import Stepper from './Stepper'
import UploadView from './UploadView'
import NormalizationView from './NormalizationView'
import AnomalyView from './AnomalyView'
import MitreView from './MitreView'
import PlaybookView from './PlaybookView'
import './views.css'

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

export default function ThreatConsole() {
  const [currentStep, setCurrentStep] = useState(0)
  const [direction, setDirection] = useState(1)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)

  // Global upload history — persists across page navigations
  const [uploadHistory, setUploadHistory] = useState<LockerFile[]>([])

  // Track which steps have been visited so child views know not to re-animate
  const [visitedSteps, setVisitedSteps] = useState<Set<number>>(new Set([0]))
  // Captured synchronously before state batch — true when navigating back to an already-seen step
  const [isCurrentStepRevisit, setIsCurrentStepRevisit] = useState(false)

  const tourIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const goToStep = useCallback(
    (next: number) => {
      // Read visited BEFORE the batch update so we know if this is a revisit
      setIsCurrentStepRevisit(visitedSteps.has(next))
      setDirection(next > currentStep ? 1 : -1)
      setCurrentStep(next)
      setVisitedSteps((prev) => new Set([...prev, next]))
    },
    [currentStep, visitedSteps],
  )

  const startAnalysis = useCallback(() => {
    if (tourIntervalRef.current) clearInterval(tourIntervalRef.current)

    setIsCurrentStepRevisit(visitedSteps.has(1))
    setDirection(1)
    setCurrentStep(1)
    setVisitedSteps((prev) => new Set([...prev, 1]))

    let step = 1
    tourIntervalRef.current = setInterval(() => {
      step += 1
      if (step > 4) {
        clearInterval(tourIntervalRef.current!)
        tourIntervalRef.current = null
        return
      }
      setIsCurrentStepRevisit(visitedSteps.has(step))
      setDirection(1)
      setCurrentStep(step)
      setVisitedSteps((prev) => new Set([...prev, step]))
    }, 5000)
  }, [visitedSteps])

  const handleStepClick = (step: number) => {
    if (step <= currentStep) {
      if (tourIntervalRef.current) {
        clearInterval(tourIntervalRef.current)
        tourIntervalRef.current = null
      }
      goToStep(step)
    }
  }

  // Called by UploadView once a file is fully read
  const handleNewUpload = useCallback((file: LockerFile) => {
    setUploadHistory((prev) => {
      // Avoid duplicate entries (same filename)
      if (prev.some((f) => f.name === file.name)) return prev
      return [file, ...prev]
    })
  }, [])

  // Jump straight to Playbook from the Evidence Locker "View Analysis" button
  const handleViewAnalysis = useCallback(() => {
    if (tourIntervalRef.current) {
      clearInterval(tourIntervalRef.current)
      tourIntervalRef.current = null
    }
    goToStep(4)
  }, [goToStep])

  useEffect(() => {
    return () => {
      if (tourIntervalRef.current) clearInterval(tourIntervalRef.current)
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
    />,
    <NormalizationView key="norm" isRevisiting={isCurrentStepRevisit} />,
    <AnomalyView key="anomaly" isRevisiting={isCurrentStepRevisit} />,
    <MitreView key="mitre" isRevisiting={isCurrentStepRevisit} />,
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
      <Stepper steps={STEPS} currentStep={currentStep} onStepClick={handleStepClick} />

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
