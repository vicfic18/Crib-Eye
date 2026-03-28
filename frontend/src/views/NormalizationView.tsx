import { useEffect, useRef, useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { Terminal, Braces, CheckCircle, AlertTriangle, Zap } from 'lucide-react'

/* ─────────────────────────────────────────
   Mock Data  (swap for live API later)
───────────────────────────────────────── */
const RAW_LOG_LINES = [
  'Mar 15 09:41:58 prod-server sshd[4821]: Failed password for invalid user admin from 203.0.113.99 port 52341 ssh2',
  'Mar 15 09:42:01 prod-server sshd[4822]: Failed password for root from 203.0.113.99 port 52342 ssh2',
  'Mar 15 09:42:04 prod-server sshd[4823]: Failed password for root from 203.0.113.99 port 52343 ssh2',
  'Mar 15 09:42:11 prod-server sshd[4831]: Failed password for invalid user admin from 192.168.1.45 port 34201 ssh2',
  'Mar 15 09:42:15 k8s-api kube-apiserver: I0315 09:42:15 handler.go:143] kube-apiserver: GET /api/v1/namespaces/kube-system/pods 200',
  'Mar 15 09:42:17 prod-server sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash',
  'Mar 15 09:42:20 prod-server kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.99 DST=10.0.0.1 LEN=60 PROTO=TCP SPT=52411 DPT=22',
  'Mar 15 09:42:22 ws-prod-07 powershell[1024]: Invoke-Mimikatz -DumpCreds executed by NT AUTHORITY\\SYSTEM',
  'Mar 15 09:42:25 prod-server sshd[4901]: Accepted publickey for deploy from 10.0.1.5 port 44821 ssh2',
  'Mar 15 09:42:28 prod-server auditd: type=SYSCALL msg=audit(1710495748.112:445): arch=c000003e syscall=59 success=yes exe="/bin/bash"',
  'Mar 15 09:42:31 prod-server cron[812]: (root) CMD (/usr/lib/update-notifier/apt-check --human-readable)',
  'Mar 15 09:42:33 prod-server sshd[4965]: Failed password for invalid user oracle from 185.220.101.47 port 41122 ssh2',
]

const ECS_RECORDS = [
  {
    '@timestamp': '2024-03-15T09:41:58.000Z',
    'event.action': 'authentication_failure',
    'event.category': 'authentication',
    'event.outcome': 'failure',
    'user.name': 'admin',
    'source.ip': '203.0.113.99',
    'source.port': 52341,
    'process.name': 'sshd',
    'process.pid': 4821,
    'host.hostname': 'prod-server',
    'network.transport': 'tcp',
  },
  {
    '@timestamp': '2024-03-15T09:42:22.000Z',
    'event.action': 'credential_dumping',
    'event.category': 'process',
    'event.outcome': 'success',
    'user.name': 'NT AUTHORITY\\SYSTEM',
    'process.name': 'powershell.exe',
    'process.pid': 1024,
    'host.hostname': 'ws-prod-07',
    'process.args': ['Invoke-Mimikatz', '-DumpCreds'],
    'threat.technique.id': 'T1003',
  },
  {
    '@timestamp': '2024-03-15T09:42:28.000Z',
    'event.action': 'executed',
    'event.category': 'process',
    'event.outcome': 'success',
    'user.name': 'root',
    'process.name': 'bash',
    'process.executable': '/bin/bash',
    'host.hostname': 'prod-server',
    'audit.syscall': 'execve',
    'audit.key': 'root_cmd',
  },
]

const METRICS = [
  { label: 'Logs Processed', value: '10,422', icon: CheckCircle, color: '#72edc7' },
  { label: 'Parsing Errors', value: '0', icon: AlertTriangle, color: '#53ddb0' },
  { label: 'Throughput', value: '1.2k/sec', icon: Zap, color: '#72edc7' },
]

/* ─────────────────────────────────────────
   JSON syntax highlighter
───────────────────────────────────────── */
function highlight(json: string): string {
  return json
    .replace(
      /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
      (match) => {
        if (/^"/.test(match)) {
          if (/:$/.test(match)) return `<span style="color:#72edc7">${match}</span>`
          return `<span style="color:#b8e5d4">${match}</span>`
        }
        if (/true|false/.test(match)) return `<span style="color:#f5b86b">${match}</span>`
        if (/null/.test(match)) return `<span style="color:#df7588">${match}</span>`
        return `<span style="color:#a5d6f5">${match}</span>`
      },
    )
    .replace(/[{}[\],]/g, (m) => `<span style="color:#5a7a8a">${m}</span>`)
}

/* ─────────────────────────────────────────
   Sub-components
───────────────────────────────────────── */
function RawLogStream({ isRevisiting }: { isRevisiting: boolean }) {
  const [visibleLines, setVisibleLines] = useState<string[]>(
    isRevisiting ? RAW_LOG_LINES : [],
  )
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    // If revisiting, all lines are already pre-filled — skip streaming
    if (isRevisiting) return

    let i = 0
    const tick = () => {
      if (i < RAW_LOG_LINES.length) {
        setVisibleLines((prev) => [...prev, RAW_LOG_LINES[i]])
        i++
      } else {
        i = 0
        setVisibleLines([])
      }
    }
    tick()
    const id = setInterval(tick, 620)
    return () => clearInterval(id)
  }, [isRevisiting])

  useEffect(() => {
    if (containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight
    }
  }, [visibleLines])

  return (
    <div className="norm-panel">
      <div className="norm-panel-header">
        <Terminal size={13} style={{ color: '#72edc7' }} />
        <span className="norm-panel-title">Raw Ingest</span>
        <span className="norm-live-badge">● LIVE</span>
      </div>
      <div className="norm-log-body" ref={containerRef}>
        <AnimatePresence initial={false}>
          {visibleLines.map((line, i) => (
            <motion.div
              key={`${i}-${line.slice(0, 20)}`}
              initial={isRevisiting ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25 }}
              className="norm-log-line"
            >
              <span className="norm-log-ts">{line.slice(0, 15)}</span>
              <span className="norm-log-rest">{line.slice(15)}</span>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  )
}

function EcsViewer({ isRevisiting }: { isRevisiting: boolean }) {
  const [activeIdx, setActiveIdx] = useState(0)

  useEffect(() => {
    if (isRevisiting) return
    const id = setInterval(() => {
      setActiveIdx((i) => (i + 1) % ECS_RECORDS.length)
    }, 2800)
    return () => clearInterval(id)
  }, [isRevisiting])

  const record = ECS_RECORDS[activeIdx]
  const json = JSON.stringify(record, null, 2)

  return (
    <div className="norm-panel">
      <div className="norm-panel-header">
        <Braces size={13} style={{ color: '#72edc7' }} />
        <span className="norm-panel-title">ECS Output</span>
        <span className="norm-ecs-badge">Elastic Common Schema</span>
      </div>
      <div className="norm-ecs-body">
        <AnimatePresence mode="wait">
          <motion.pre
            key={activeIdx}
            className="norm-ecs-pre"
            initial={isRevisiting ? false : { opacity: 0, x: 10 }}
            animate={{ opacity: 1, x: 0 }}
            exit={isRevisiting ? {} : { opacity: 0, x: -10 }}
            transition={{ duration: 0.3 }}
            dangerouslySetInnerHTML={{ __html: highlight(json) }}
          />
        </AnimatePresence>
      </div>
      <div className="norm-ecs-footer">
        {ECS_RECORDS.map((_, i) => (
          <button
            key={i}
            className={`norm-ecs-dot${i === activeIdx ? ' active' : ''}`}
            onClick={() => setActiveIdx(i)}
          />
        ))}
      </div>
    </div>
  )
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
export default function NormalizationView({ isRevisiting }: { isRevisiting: boolean }) {
  return (
    <div className="norm-view">
      {/* Metric Bar */}
      <div className="norm-metric-bar">
        {METRICS.map((m, i) => (
          <motion.div
            key={m.label}
            className="norm-metric-card"
            initial={isRevisiting ? false : { opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: isRevisiting ? 0 : i * 0.08 }}
          >
            <m.icon size={14} style={{ color: m.color, flexShrink: 0 }} />
            <div>
              <div className="norm-metric-value" style={{ color: m.color }}>{m.value}</div>
              <div className="norm-metric-label">{m.label}</div>
            </div>
          </motion.div>
        ))}
      </div>

      {/* Split panels */}
      <div className="norm-split">
        <motion.div
          style={{ flex: 1, minWidth: 0, display: 'flex' }}
          initial={isRevisiting ? false : { opacity: 0, x: -20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.15 }}
        >
          <RawLogStream isRevisiting={isRevisiting} />
        </motion.div>
        <motion.div
          style={{ flex: 1, minWidth: 0, display: 'flex' }}
          initial={isRevisiting ? false : { opacity: 0, x: 20 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.45, delay: isRevisiting ? 0 : 0.25 }}
        >
          <EcsViewer isRevisiting={isRevisiting} />
        </motion.div>
      </div>
    </div>
  )
}
