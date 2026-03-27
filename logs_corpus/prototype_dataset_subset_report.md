# Quick Prototype Dataset Subset Report

## Goal

Pick a small, diverse, Barclays-relevant subset from this repo so you can build the ingestion layer first, then move on to normalization into ECS.

The selection below is optimized for:

- enterprise and security telemetry over generic malware-only samples
- diversity across cloud, identity, SaaS, endpoint, network, and AI systems
- moderate file sizes for fast local iteration
- logs that are realistic inputs for a banking SOC workflow

## Repo Reality Check

From this checkout, the dataset inventory is roughly:

- `163` native `json` files
- `1` native `csv` file
- `1895` `log` files
- `1` `raw` file

Important constraint:

- this repo is strongly `JSON-first`, not `CSV-first`
- there is only **one native CSV log** in the current repo snapshot: `datasets/m365_copilot/copilot_prompt_logs.csv`
- if you strictly need 5 CSV files from this repo alone, that is not possible without deriving/splitting/exporting data yourselves

I kept the structured lane strict to your requested split:

- structured: native `json` and `csv`
- unstructured: `.log` files and raw text-style dumps

Note:

- many `.log` files here are still semi-structured internally, for example JSON lines, XML event logs, or key/value logs
- I still place them in the unstructured lane because your proposed architecture treats non-`json`/`csv` inputs as the raw-text normalization path

## Git LFS Note

Most of the good candidates in this repo are Git LFS-backed.

Recommended setup:

```bash
git clone https://github.com/splunk/attack_data.git
cd attack_data
git lfs install --local
```

Then fetch individual files as needed:

```bash
git lfs pull --include='<repo-relative-path>'
```

For rows below:

- `LFS: yes` means use `git lfs pull --include='<path>'`
- `LFS: no` means the file is already present after a normal clone

## Additional File Types Found

These are the non-obvious file types in the repo beyond the main `json` and `log` corpus:

| File Type | Count | Example | What It Really Is | Recommendation |
| --- | --- | --- | --- | --- |
| `csv` | 1 | `datasets/m365_copilot/copilot_prompt_logs.csv` | Wide enterprise CSV export related to Microsoft 365 Copilot. | Keep it. It is the only native CSV and should anchor the CSV lane. |
| `raw` | 1 | `datasets/attack_techniques/T1552.004/certutil_exe_certificate_extraction/certutil_exe_certificate_extraction.raw` | Mixed raw event dump. It contains Sysmon XML and PowerShell-style text in one file. | Good later-stage ingestion test because it is messy and mixed-format, but I would not start with it before the basic raw-text pipeline is stable. |
| `tar.gz` | 3 | `datasets/attack_techniques/T1027/atomic_red_team/attack_data.tar.gz` | Each archive contains `attack_data.txt`, which is line-delimited JSON-style telemetry. | Useful later if you want archive ingestion, but not necessary for v1. |
| `zip` | 4 | `datasets/attack_techniques/T1003.001/atomic_red_team/procdump_t1003.001_capattack.zip` | CAPAttack-style forensic bundles. They contain `metadata.json`, `process_list.csv`, `process_list.json`, `systeminfo.txt`, `keystrokes.log`, `pcapng`, `mp4`, and many `evtx` files. | Valuable for future artifact ingestion, but too broad for the first ingestion sprint. |
| `[no_ext]` | 1 | `datasets/attack_techniques/T1110.003/purplesharp_disabled_users_kerberos_xml/purplesharp_disabled_users_kerberos_xml` | A metadata text file with no extension, not a real log payload. | Ignore for ingestion. Treat it as malformed metadata, not telemetry. |
| `yml` | 1185 | example dataset descriptors across the repo | Metadata files describing paths, sourcetypes, sources, and descriptions. | Very useful for building a catalog, but not log inputs themselves. |

### Notable Oddball Inputs

- `datasets/attack_techniques/T1552.004/certutil_exe_certificate_extraction/certutil_exe_certificate_extraction.raw`
  - size: `112 KiB`
  - why it matters: this is the closest thing in the repo to a genuinely mixed raw dump
  - content shape: one part XML Sysmon event, one part PowerShell operational text with `LogName=`, `SourceName=`, `EventCode=` fields
  - recommendation: add it after your baseline raw parser works, because it is a good stress test for format inference

- archive families:
  - `*.tar.gz` here are lightweight wrappers around `attack_data.txt`
  - `*.zip` here are much richer incident bundles and expose future file types you may eventually want to support:
    - `evtx`
    - `pcapng`
    - `txt`
    - `csv`
    - `json`
    - `mp4`
    - `keystrokes.log`

## Recommended Structured Subset

### Summary

Recommended structured subset for the first sprint:

- `8` JSON files
- `1` CSV file
- only `2` AI/GenAI-related structured files, to keep the overall AI slice within your requested limit

### Structured Picks

| Path | Format | Size | LFS | What It Is | Why I Selected It |
| --- | --- | --- | --- | --- | --- |
| `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json` | JSON | 88 KiB, 75 lines | yes | AWS CloudTrail records for an IAM user creating access keys for another user. | Excellent starter for cloud control-plane parsing. Small, clean, and highly relevant to banking because credential abuse and privilege escalation are core SOC workflows. |
| `datasets/attack_techniques/T1114/o365_export_pst_file/o365_export_pst_file.json` | JSON | 2.8 MiB, 2541 lines | yes | Office 365 management activity records for PST export activity. | High-value SaaS/email telemetry. Good for ECS mapping of user, IP, mailbox, admin action, and exfil-style activity. Strong Barclays fit because mailbox abuse is operationally important. |
| `datasets/attack_techniques/T1556/cisco_duo_bypass_2FA/cisco_duo_activity.json` | JSON | 2.8 KiB, 2 lines | yes | Cisco Duo administrator activity showing a change that allows a user to bypass 2FA. | Tiny but high-signal identity/MFA governance event. Useful for proving the structured pipeline on admin-policy actions without large payload overhead. |
| `datasets/attack_techniques/T1526/kubernetes_kube_hunter/kubernetes_kube_hunter.json` | JSON | 1.2 KiB, 1 line | yes | Kubernetes event data produced by kube-hunter scanning activity. | Gives you a cloud-native/container schema early. Very small, easy to test with, and useful because many banks run modern workloads alongside traditional infrastructure. |
| `datasets/attack_techniques/T1562.008/aws_delete_security_services/aws_cloudtrail_events.json` | JSON | 8.6 KiB, 7 lines | yes | AWS CloudTrail events for deleting or disabling security-relevant services such as CloudWatch, GuardDuty, or WAF-related controls. | Good “defense evasion in cloud” sample. It complements the access-key dataset and helps validate ECS mapping for destructive admin actions. |
| `datasets/attack_techniques/T1537/aws_snapshot_exfil/asl_ocsf_cloudtrail.json` | JSON | 5.1 KiB, 2 lines | yes | AWS Security Lake / OCSF-style CloudTrail representation of snapshot exfiltration behavior. | Important because it is structurally different from plain CloudTrail and lets you test whether your structured normalizer can handle both vendor-native JSON and OCSF-like JSON. |
| `datasets/suspicious_behaviour/security_hub_ec2_spike/security_hub_ec2_spike.json` | JSON | 8.8 MiB, 2306 lines | yes | AWS Security Hub / GuardDuty-style finding stream with EC2 brute force and related cloud security findings. | This is the most “alert-like” structured source in the shortlist. It adds a finding schema rather than just audit logs, which matters for downstream incident correlation. |
| `datasets/suspicious_behaviour/cisco_ai_defense_alerts/cisco_ai_defense_alerts.json` | JSON | 2.1 KiB, 1 line | yes | Cisco AI Defense alert data tied to enterprise AI application activity. | I included one structured GenAI security source on purpose. It keeps the project current without letting AI telemetry dominate the prototype set. |
| `datasets/m365_copilot/copilot_prompt_logs.csv` | CSV | 254 KiB, 178 lines | no | Microsoft 365 Copilot prompt/export-style records with many enterprise discovery and governance fields. | This is the only native CSV in the repo, so it is mandatory if you want a CSV lane at all. It is also highly useful because it represents real collaboration/GenAI governance telemetry. |

### Structured Download Guide

Use these exact paths with Git LFS when `LFS: yes`:

- `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json`
- `datasets/attack_techniques/T1114/o365_export_pst_file/o365_export_pst_file.json`
- `datasets/attack_techniques/T1556/cisco_duo_bypass_2FA/cisco_duo_activity.json`
- `datasets/attack_techniques/T1526/kubernetes_kube_hunter/kubernetes_kube_hunter.json`
- `datasets/attack_techniques/T1562.008/aws_delete_security_services/aws_cloudtrail_events.json`
- `datasets/attack_techniques/T1537/aws_snapshot_exfil/asl_ocsf_cloudtrail.json`
- `datasets/suspicious_behaviour/security_hub_ec2_spike/security_hub_ec2_spike.json`
- `datasets/suspicious_behaviour/cisco_ai_defense_alerts/cisco_ai_defense_alerts.json`

Example:

```bash
git lfs pull --include='datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json'
```

For the CSV:

- `datasets/m365_copilot/copilot_prompt_logs.csv`
- no LFS step required in this repo snapshot

## Recommended Unstructured Subset

### Summary

Recommended unstructured subset for the first sprint:

- `15` files total
- covers network/perimeter, identity, SaaS auth, Windows endpoint, Linux post-exploitation, web exploitation, and AI-agent/local-LLM telemetry
- only `3` AI/GenAI-related unstructured files, so total AI-related picks across the whole report stay at `5`

### Unstructured Picks

| Path | Approx Size | LFS | What It Is | Why I Selected It |
| --- | --- | --- | --- | --- |
| `datasets/cisco_secure_firewall_threat_defense/intrusion_event/intrusion_events.log` | 1.3 MiB, 487 lines | yes | Cisco Secure Firewall Threat Defense intrusion events. | Strong perimeter/IDS telemetry. Good for generic raw-text ingestion because it looks like operational security appliance output, not lab-only toy data. |
| `datasets/cisco_secure_firewall_threat_defense/connection_event/connection_events.log` | 1.1 MiB, 1154 lines | yes | Cisco Secure Firewall connection events. | Complements intrusion events with connection/session context. Useful for ECS mapping of source, destination, ports, action, and transport metadata. |
| `datasets/cisco_asa/generic/cisco_asa_generic_logs.log` | 6.7 KiB, 48 lines | yes | Generic Cisco ASA administrative and device logs. | Very small and very practical. Good first raw syslog parser target for device telemetry and CLI/config change events. |
| `datasets/cisco_network_visibility_module/cisco_nvm_flowdata/nvm_flowdata.log` | 234 KiB, 203 lines | yes | Cisco NVM endpoint/network flow records in key/value syslog form. | Gives you network-flow style records without being too large. Useful bridge between device logs and endpoint-derived traffic telemetry. |
| `datasets/suspicious_behaviour/exchange_2016_iis/exchange_2016_iis.log` | 16 MiB, 55701 lines | yes | Microsoft Exchange 2016 IIS web logs associated with HAFNIUM-era exploitation patterns. | One of the most realistic “messy but important” enterprise web/server logs in the repo. Large enough to stress ingestion, but still manageable for a prototype. |
| `datasets/suspicious_behaviour/okta_account_takeover_risk_events/okta_risk.log` | 595 KiB, 285 lines | yes | Okta account takeover risk-event stream. | Excellent identity-focused raw dataset. Relevant to banking because suspicious access, geo anomalies, and takeover risk are high-priority triage items. |
| `datasets/attack_techniques/T1621/o365_multiple_failed_mfa_requests/o365_multiple_failed_mfa_requests.log` | 691 KiB, 445 lines | yes | Office 365 failed MFA request activity. | Adds SaaS authentication and MFA fatigue behavior in raw log form. Strong match for real-world user-targeted attack detection. |
| `datasets/suspicious_behaviour/alerts/defender_atp_alerts.log` | 102 KiB, 20 lines | yes | Microsoft Defender ATP alert objects. | Useful “alert object” log family to complement raw device/cloud records. Small and high-signal, ideal for rapid parser iteration. |
| `datasets/suspicious_behaviour/linux_post_exploitation/linpeasdataset.log` | 167 KiB, 114 lines | yes | Linux Sysmon-style events tied to LinPEAS post-exploitation activity. | Gives you Linux endpoint coverage without bringing in a huge file. Important because the prototype should not be Windows-only. |
| `datasets/attack_techniques/T1046/nmap/horizontal.log` | 27 KiB, 255 lines | yes | AWS/VPC-flow-style scanning activity showing horizontal probing behavior. | Great reconnaissance dataset. Small, repetitive enough for parser testing, and useful later for behavioral analytics. |
| `datasets/emerging_threats/react2shell/react2shell_windows.log` | 23 KiB, 11 lines | yes | Windows Sysmon events tied to React2Shell exploitation. | Small exploit/endpoint crossover dataset. It gives you an application-exploitation-to-process-execution trail in a compact file. |
| `datasets/suspicious_behaviour/local_llms/4688_local_llms.log` | 6.8 MiB, 5076 lines | yes | Windows Security 4688 process-creation events related to local LLM framework execution. | This is the most useful AI-endpoint raw dataset in the repo. It exercises your raw parser on real Windows XML event payloads while staying relevant to your hackathon theme. |
| `datasets/mcp/mcp.log` | 623 KiB, 1068 lines | yes | MCP JSON-RPC server logs showing requests, responses, methods, and lifecycle events for AI assistants/agents. | High-value modern telemetry. Good for proving that the ingestion layer can handle agent/tool traffic alongside classic security logs. |
| `datasets/ollama/server.log` | 181 KiB, 2035 lines | yes | Ollama server runtime logs with config, HTTP, model, and service events. | Included as the second AI infrastructure log. Small, operationally useful, and realistic for a local-LLM deployment. |
| `datasets/honeypots/pwsh/windows-powershell.log` | 15 MiB, 492968 lines | yes | Very large Windows PowerShell operational log set from a honeypot-like collection. | This is the “stress test” raw file in the shortlist. It is noisy, large, and authentic enough to expose weaknesses in line-based ingestion, batching, and backpressure handling. |

### Unstructured Download Guide

Fetch any of these with:

```bash
git lfs pull --include='<repo-relative-path>'
```

Exact paths:

- `datasets/cisco_secure_firewall_threat_defense/intrusion_event/intrusion_events.log`
- `datasets/cisco_secure_firewall_threat_defense/connection_event/connection_events.log`
- `datasets/cisco_asa/generic/cisco_asa_generic_logs.log`
- `datasets/cisco_network_visibility_module/cisco_nvm_flowdata/nvm_flowdata.log`
- `datasets/suspicious_behaviour/exchange_2016_iis/exchange_2016_iis.log`
- `datasets/suspicious_behaviour/okta_account_takeover_risk_events/okta_risk.log`
- `datasets/attack_techniques/T1621/o365_multiple_failed_mfa_requests/o365_multiple_failed_mfa_requests.log`
- `datasets/suspicious_behaviour/alerts/defender_atp_alerts.log`
- `datasets/suspicious_behaviour/linux_post_exploitation/linpeasdataset.log`
- `datasets/attack_techniques/T1046/nmap/horizontal.log`
- `datasets/emerging_threats/react2shell/react2shell_windows.log`
- `datasets/suspicious_behaviour/local_llms/4688_local_llms.log`
- `datasets/mcp/mcp.log`
- `datasets/ollama/server.log`
- `datasets/honeypots/pwsh/windows-powershell.log`

## Observed Log Styles

This repo has more variety than the file extensions suggest. During inspection, the main raw log styles I found were:

| Style | Example | Notes |
| --- | --- | --- |
| JSON lines | `datasets/cisco_secure_firewall_threat_defense/connection_event/connection_events.log` | One JSON object per line. |
| XML event logs | `datasets/suspicious_behaviour/local_llms/4688_local_llms.log` | Windows XML event records stored as plain text. |
| W3C / IIS access logs | `datasets/suspicious_behaviour/exchange_2016_iis/exchange_2016_iis.log` | Standard web/server access log shape. |
| Syslog narrative | `datasets/cisco_asa/generic/cisco_asa_generic_logs.log` | Human-readable network device syslog messages. |
| KVP syslog | `datasets/cisco_network_visibility_module/cisco_nvm_flowdata/nvm_flowdata.log` | Syslog prefix followed by many quoted key/value fields. |
| Simple `key=value` app logs | `datasets/ollama/server.log` | Space-delimited `key=value` entries such as `time=`, `level=`, `source=`, `msg=`. |
| Comma-separated KVP / risk-event output | `datasets/suspicious_behaviour/okta_account_takeover_risk_events/okta_risk.log` | Search/risk output with repeated `field="value"` pairs. |
| CSV-like firewall records in `.log` | `datasets/suspicious_behaviour/unusual_data_download/unusual_volume_data_download.log` | Looks like Palo Alto traffic export embedded in syslog framing. |
| Access log format | `datasets/cisco_sd_wan/service_proxy_access/serviceproxy_access.log` | Proxy/access log style, compact and HTTP-oriented. |

## Extra KVP-Style Log Picks

You asked specifically for simple key-value style logs. These are the cleanest examples I found:

| Path | Approx Size | LFS | KVP Shape | Why It Is Useful |
| --- | --- | --- | --- | --- |
| `datasets/cisco_network_visibility_module/cisco_nvm_flowdata/nvm_flowdata.log` | 234 KiB, 203 lines | yes | Syslog prefix, then quoted fields like `sa=`, `sp=`, `da=`, `dp=`, `pn=`, `ppath=`. | Best pure security-telemetry KVP file in the repo. Very good for building a deterministic key-value parser. |
| `datasets/ollama/server.log` | 181 KiB, 2035 lines | yes | Space-delimited `key=value` fields like `time=`, `level=`, `source=`, `msg=`. | Clean application-log KVP format. Also useful because it is AI infrastructure telemetry. |
| `datasets/suspicious_behaviour/okta_account_takeover_risk_events/okta_risk.log` | 595 KiB, 285 lines | yes | Comma-separated repeated key/value pairs such as `search_name=`, `risk_score=`, `risk_object=`, `src=`. | Useful because it is not the same as syslog KVP. It exercises a second KVP family with quoted values and repeated fields. |

If you want two KVP logs for the ingestion prototype specifically, I would start with:

- `datasets/cisco_network_visibility_module/cisco_nvm_flowdata/nvm_flowdata.log`
- `datasets/ollama/server.log`

If you want a third one that is slightly messier but more security-analytics oriented, add:

- `datasets/suspicious_behaviour/okta_account_takeover_risk_events/okta_risk.log`

## Why This Subset Works For Your Architecture

This subset is a good fit for your proposed pipeline because it exercises the hard parts early:

- `structured lane`: vendor-native JSON, OCSF-like JSON, alert JSON, and one CSV with a very wide schema
- `unstructured lane`: syslog, IIS access logs, XML event logs, key/value flow logs, PowerShell operational logs, and AI-server/agent logs
- `domain coverage`: cloud, identity, email/SaaS, web, network, endpoint, and AI systems
- `scale coverage`: tiny files for parser debugging and larger files for ingestion stress testing

## Smallest Useful v1 Starter Set

If you want the fastest possible ingestion milestone before broadening out, start with these first:

- structured:
  - `datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json`
  - `datasets/attack_techniques/T1114/o365_export_pst_file/o365_export_pst_file.json`
  - `datasets/attack_techniques/T1556/cisco_duo_bypass_2FA/cisco_duo_activity.json`
  - `datasets/m365_copilot/copilot_prompt_logs.csv`
- unstructured:
  - `datasets/cisco_asa/generic/cisco_asa_generic_logs.log`
  - `datasets/suspicious_behaviour/alerts/defender_atp_alerts.log`
  - `datasets/suspicious_behaviour/linux_post_exploitation/linpeasdataset.log`
  - `datasets/attack_techniques/T1046/nmap/horizontal.log`
  - `datasets/mcp/mcp.log`
  - `datasets/ollama/server.log`

This smaller set gives you:

- cloud audit JSON
- SaaS/activity JSON
- MFA/admin JSON
- CSV ingestion
- syslog-style raw parsing
- XML/raw endpoint parsing
- recon/network raw parsing
- AI-agent/app raw parsing

## Final Recommendation

For the hackathon, I would treat this as the working prototype corpus:

- structured: the 8 JSON files plus the single CSV above
- unstructured: the 15 logs above

I would not start with the huge generic ATT&CK Windows datasets first. They are useful later, but for the ingestion sprint they are usually less valuable than this mixed enterprise subset because they are more repetitive and less representative of the full telemetry mix you actually want to normalize into ECS.
