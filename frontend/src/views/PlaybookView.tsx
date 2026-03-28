import { motion } from 'framer-motion'
import { Download, RotateCcw, AlertTriangle } from 'lucide-react'

/* ─────────────────────────────────────────
   Mock Data  (swap with live API data later)
───────────────────────────────────────── */
const REPORT = {
  title: 'Automated Incident Response Playbook',
  subtitle: 'CRIB Eyes Threat Analysis Console · Barclays HACK-O-HIRE 2026',
  generatedAt: new Date().toLocaleString('en-GB', {
    day: '2-digit', month: 'long', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: false,
  }),
  severity: 'CRITICAL' as const,
  caseId: 'INC-2024-0315-001',
  classification: 'CONFIDENTIAL — INTERNAL USE ONLY',

  executiveSummary:
    'Analysis of ingested telemetry indicates a coordinated brute-force attack originating from two external IP addresses (203.0.113.99 and 185.220.101.47) that resulted in successful Initial Access via SSH on prod-server. The threat actor subsequently performed credential dumping via Invoke-Mimikatz on ws-prod-07, leveraged the obtained credentials for Lateral Movement across the internal subnet, and exfiltrated data over a suspected DNS-tunneling channel. The full attack chain maps to three MITRE ATT\&CK techniques (T1110, T1003, T1041) across four compromised assets.',

  mitreChain: [
    { id: 'T1110', tactic: 'Initial Access',    name: 'Brute Force' },
    { id: 'T1003', tactic: 'Credential Access', name: 'OS Credential Dumping' },
    { id: 'T1570', tactic: 'Lateral Movement',  name: 'Lateral Tool Transfer' },
    { id: 'T1041', tactic: 'Exfiltration',      name: 'Exfil Over C2 Channel' },
  ],

  affectedEntities: [
    'user.name::root',
    'user.name::deploy',
    'source.ip::203.0.113.99',
    'source.ip::185.220.101.47',
    'host::ws-prod-07',
    'host::prod-server',
    'process::powershell.exe',
  ],

  iocs: [
    { type: 'IP',      value: '203.0.113.99',            note: 'Primary attacker IP — brute force source' },
    { type: 'IP',      value: '185.220.101.47',           note: 'Secondary attacker IP — Tor exit node' },
    { type: 'HASH',    value: 'a3f1b9d2c8e4f6a7',         note: 'Mimikatz variant — ws-prod-07' },
    { type: 'DOMAIN',  value: 'c2-relay.darkhosting.io',  note: 'Suspected DNS tunnel endpoint' },
    { type: 'PROCESS', value: 'powershell.exe (PID 1024)', note: 'Credential dumping process' },
  ],

  remediationSteps: [
    {
      id: 1,
      title: 'Isolate the compromised hosts immediately',
      description: 'Drop all inbound traffic from the known attacker IPs at the network perimeter to prevent further access or command-and-control activity.',
      commands: [
        'iptables -A INPUT -s 203.0.113.99 -j DROP',
        'iptables -A INPUT -s 185.220.101.47 -j DROP',
      ],
    },
    {
      id: 2,
      title: 'Revoke and rotate all compromised credentials',
      description: 'Immediately lock the affected local accounts and force a password reset for all privileged users who may have been exposed.',
      commands: [
        'usermod -L root',
        'usermod -L deploy',
        'passwd -e root',
      ],
    },
    {
      id: 3,
      title: 'Terminate the active PowerShell session on ws-prod-07',
      description: 'Kill the Mimikatz process, remove the executable, and quarantine the host from the domain controller to prevent further credential exposure.',
      commands: [
        'Stop-Process -Id 1024 -Force',
        'netsh advfirewall set allprofiles state on',
      ],
    },
    {
      id: 4,
      title: 'Block known C2 domains and DNS exfiltration channels',
      description: 'Apply firewall egress rules to restrict outbound DNS traffic to trusted internal resolvers only, disrupting any active DNS-tunneling channel.',
      commands: [
        'iptables -A OUTPUT -p udp --dport 53 -d 0.0.0.0/0 ! -d 10.0.0.53 -j DROP',
      ],
    },
    {
      id: 5,
      title: 'Preserve forensic artefacts prior to remediation',
      description: 'Capture memory dumps and full disk images from all compromised hosts before any cleanup activities begin. Retain all relevant logs in the SIEM for a minimum of 90 days.',
      commands: [
        'avml /mnt/evidence/ws-prod-07-mem.lime',
        'dd if=/dev/sda of=/mnt/evidence/ws-prod-07-disk.img bs=64K',
      ],
    },
    {
      id: 6,
      title: 'Conduct post-incident review and harden attack surface',
      description: 'Schedule a war-room debrief within 24 hours. Update IDS/IPS signatures based on IOCs identified in this report. Disable password-based SSH authentication on all externally reachable hosts and enforce key-based access exclusively.',
      commands: [],
    },
  ],
}

/* ─────────────────────────────────────────
   Main View
───────────────────────────────────────── */
interface PlaybookViewProps {
  onReset?: () => void
}

export default function PlaybookView({ onReset }: PlaybookViewProps) {
  return (
    <div className="pb-outer">
      {/* ── Toolbar — sits above the document, stays in app chrome ── */}
      <div className="pb-toolbar no-print">
        <div className="pb-toolbar-left">
          {onReset && (
            <button className="pb-toolbar-btn" onClick={onReset}>
              <RotateCcw size={13} />
              Start New Analysis
            </button>
          )}
        </div>
        <div className="pb-toolbar-right">
          <button
            className="pb-toolbar-btn pb-toolbar-btn-primary"
            onClick={() => window.print()}
          >
            <Download size={13} />
            Download as PDF
          </button>
        </div>
      </div>

      {/* ── The Document ── */}
      <motion.div
        className="pb-document"
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, ease: [0.4, 0, 0.2, 1] }}
      >
        {/* Cover / Header */}
        <div className="pb-cover">
          <div className="pb-cover-classification">{REPORT.classification}</div>
          <h1 className="pb-cover-title">{REPORT.title}</h1>
          <div className="pb-cover-subtitle">{REPORT.subtitle}</div>

          <div className="pb-cover-meta">
            <table className="pb-meta-table">
              <tbody>
                <tr>
                  <td className="pb-meta-key">Case Reference</td>
                  <td className="pb-meta-val">{REPORT.caseId}</td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Generated</td>
                  <td className="pb-meta-val">{REPORT.generatedAt}</td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Severity</td>
                  <td className="pb-meta-val">
                    <span className="pb-severity-inline">
                      <AlertTriangle size={11} />
                      {REPORT.severity}
                    </span>
                  </td>
                </tr>
                <tr>
                  <td className="pb-meta-key">Source System</td>
                  <td className="pb-meta-val">CRIB Eyes — Automated Pipeline v1.0</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="pb-cover-rule" />
        </div>

        {/* ── 1. Executive Summary ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">1. Executive Summary</h2>
          <p className="pb-body-text">{REPORT.executiveSummary}</p>
        </div>

        {/* ── 2. Attack Chain ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">2. MITRE ATT&CK Kill Chain</h2>
          <p className="pb-body-text pb-body-text-sm">
            The following MITRE ATT&CK techniques were identified in chronological order of execution:
          </p>
          <table className="pb-data-table">
            <thead>
              <tr>
                <th>Technique ID</th>
                <th>Tactic</th>
                <th>Technique Name</th>
              </tr>
            </thead>
            <tbody>
              {REPORT.mitreChain.map((t) => (
                <tr key={t.id}>
                  <td className="pb-mono">{t.id}</td>
                  <td>{t.tactic}</td>
                  <td>{t.name}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* ── 3. Affected Entities ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">3. Affected Entities</h2>
          <p className="pb-body-text pb-body-text-sm">
            The following entities were identified as compromised or directly involved in the attack chain:
          </p>
          <ul className="pb-entity-list">
            {REPORT.affectedEntities.map((e) => (
              <li key={e} className="pb-entity-item">
                <code className="pb-inline-code">{e}</code>
              </li>
            ))}
          </ul>
        </div>

        {/* ── 4. Indicators of Compromise ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">4. Indicators of Compromise (IOCs)</h2>
          <table className="pb-data-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {REPORT.iocs.map((ioc) => (
                <tr key={ioc.value}>
                  <td className="pb-mono">{ioc.type}</td>
                  <td className="pb-mono">{ioc.value}</td>
                  <td>{ioc.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* ── 5. Remediation Steps ── */}
        <div className="pb-section">
          <h2 className="pb-section-heading">5. Remediation Steps</h2>
          <p className="pb-body-text pb-body-text-sm">
            The following actions should be executed in the order listed. Steps marked with commands
            should be performed by a qualified systems administrator.
          </p>

          {REPORT.remediationSteps.map((step) => (
            <div key={step.id} className="pb-step">
              <h3 className="pb-step-heading">
                {step.id}.{'\u00A0'}{step.title}
              </h3>
              <p className="pb-body-text">{step.description}</p>
              {step.commands.length > 0 && (
                <pre className="pb-code-block">
                  {step.commands.map((cmd) => (
                    <div key={cmd} className="pb-code-line">
                      <span className="pb-code-prompt">$</span> {cmd}
                    </div>
                  ))}
                </pre>
              )}
            </div>
          ))}
        </div>

        {/* ── Footer ── */}
        <div className="pb-doc-footer">
          <span>Auto-generated by CRIB Eyes · Case {REPORT.caseId}</span>
          <span>{REPORT.classification}</span>
        </div>
      </motion.div>
    </div>
  )
}
