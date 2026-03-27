# Barclays Hackathon Corpus

This folder contains the dataset directories referenced in:

- `prototype_dataset_subset_report.md`

which is a tiny but diverse subset of Splunk's Attack Dataset

How it is organized:

- `structured/`: JSON and CSV-oriented dataset directories for the structured ingestion lane
- `unstructured/`: `.log`-heavy dataset directories for the raw-text / parser lane
- `optional_artifacts/`: referenced mixed/raw/archive examples from the prototype report
- `reference_examples/`: README dataset examples that are useful for replay and schema reference
- `docs/`: copied repo docs that explain the dataset format, environments, and replay workflow

Important behavior:

- each entry is copied as its full source dataset directory, not as a single file
- this preserves sibling `.yml`, `.json`, `.csv`, README-like files, and related log payloads that describe or accompany the referenced logs
- the original relative source path is preserved under each group so it is easy to trace back to the upstream repo layout

Use `MANIFEST.tsv` for the exact source-directory inventory.

## Corpus Summary (After Second Review Additions)

### Structured Lane (9 files)
- 8 JSON files (AWS CloudTrail, O365, Cisco Duo, Kubernetes, OCSF, Security Hub, Cisco AI Defense)
- 1 CSV file (M365 Copilot prompt logs)

### Unstructured Lane (20 files)

| Category | Files | Key Sources |
|---|---|---|
| Network/Perimeter | 7 | Cisco Firewall, ASA, NVM, Nmap, Palo Alto traffic, DNS (Sysmon + Cobalt Strike) |
| Identity/SaaS | 2 | Okta risk events, O365 MFA failures |
| Alerts | 5 | Defender ATP, Defender incidents, Cisco Secure App, CrowdStrike medium alerts, CrowdStrike high risk score |
| Web Server | 1 | Exchange 2016 IIS |
| Endpoint | 3 | Linux post-exploitation, Linux PAM/SSH auth, React2Shell |
| AI Agent | 3 | Local LLMs, MCP server, Ollama |

### Key Additions from Second Review

Added to fill gaps identified during problem statement alignment:

1. **DNS Coverage**: `long_dns_query/dns-sysmon.log` (T1071.004) — Sysmon DNS events for tunneling/C2 detection
2. **Cobalt Strike**: `cobalt_strike/` (T1572) — DNS beacon and C2 traffic from real adversary tooling
3. **Linux Auth**: `password_in_username/linux_secure.log` (T1552.001) — Actual PAM/SSH auth log with credential stuffing
4. **EDR Alerts**: `crowdstrike_stream/medium_alert` and `crowdstrike_stream/high_risk_score` — CrowdStrike Falcon alerts with severity levels for fidelity ranking
5. **Network Traffic**: `unusual_data_download/unusual_volume_data_download.log` — 531 KB Palo Alto firewall with DNS, HTTPS, Swift network traffic

These additions address:
- Missing DNS log coverage for cross-system correlation
- Missing Linux authentication logs (previously only had Sysmon-style endpoint logs)
- Limited EDR alert variety for the "ingests security alerts (SIEM logs, EDR events)" requirement
- Network traffic correlation data for banking-specific flows (Swift, eCommerce)
