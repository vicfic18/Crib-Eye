"""
Playbook Generation Engine (Evidence-Based + Grounding)
=======================================================
Orchestrates a LangGraph workflow to generate evidence-based security
playbooks grounded in official MITRE ATT&CK data, with a self-critique
grounding pass that detects and corrects hallucinated log/cluster IDs.

Pipeline:
  gather_context → synthesize → plan_response
    → ground_and_verify → correct_with_grounding → assemble
"""

import json
import os
import uuid
from datetime import datetime, timezone
from typing import TypedDict, List, AsyncGenerator

from langgraph.graph import StateGraph, START, END
import litellm

from services.ecs_pipeline import get_es_client, _extract_json_from_text
from services.threat_classifier import (
    fetch_cluster,
    fetch_cluster_events,
    ES_CLASSIFY_INDEX,
)
from services.attack_kb import (
    get_technique_full,
    get_technique_url,
)
from llm_config import LLM_MODEL, LLM_BASE_URL, LLM_MAX_RETRIES


# ── State Definition ─────────────────────────────────────────────────────────

class PlaybookState(TypedDict):
    cluster_ids: List[str]
    events: List[dict]
    classifications: List[dict]
    mitre_context: List[dict]
    severity: str
    executive_summary: str
    case_id: str
    mitre_chain: List[dict]
    affected_entities: List[str]
    iocs: List[dict]
    remediation_steps: List[dict]
    grounding_report: dict          # ← NEW: grounding agent output
    error: str
    final_playbook: dict
    current_invalid_json: str
    current_json_error: str
    json_retry_count: int
    target_node: str


# ── Reference Example ────────────────────────────────────────────────────────

EXAMPLE_OUTPUT = {
    "generatedAt": "28 March 2026, 17:30:00",
    "severity": "CRITICAL",
    "caseId": "CRIB-A7F2E1",
    "classification": "CONFIDENTIAL // CRIBEYES-INTERNAL",
    "executiveSummary": (
        "Analysis of ingested telemetry indicates a coordinated brute-force attack [cluster: CRIB-A7F2E1] "
        "originating from two external IP addresses (203.0.113.99 and 185.220.101.47) "
        "that resulted in successful Initial Access via SSH on prod-server [log: 8a7b6c5d]. The threat actor "
        "subsequently performed credential dumping via Invoke-Mimikatz on ws-prod-07, "
        "leveraged the obtained credentials for Lateral Movement across the internal subnet, "
        "and exfiltrated data over a suspected DNS-tunneling channel [log: 1f2e3d4c]. The full attack chain "
        "maps to three MITRE ATT&CK techniques (T1110, T1003, T1041) across four compromised assets."
    ),
    "mitreChain": [
        {"id": "T1110", "tactic": "Initial Access", "name": "Brute Force"},
        {"id": "T1003", "tactic": "Credential Access", "name": "OS Credential Dumping"},
        {"id": "T1570", "tactic": "Lateral Movement", "name": "Lateral Tool Transfer"},
        {"id": "T1041", "tactic": "Exfiltration", "name": "Exfil Over C2 Channel"},
    ],
    "affectedEntities": [
        "user.name::root",
        "user.name::deploy",
        "source.ip::203.0.113.99",
        "source.ip::185.220.101.47",
        "host::ws-prod-07",
        "host::prod-server",
        "process::powershell.exe",
    ],
    "iocs": [
        {"type": "IP", "value": "203.0.113.99", "note": "Primary attacker IP — brute force source", "evidence": ["8a7b6c5d"]},
        {"type": "IP", "value": "185.220.101.47", "note": "Secondary attacker IP — Tor exit node", "evidence": ["8a7b6c5d"]},
        {"type": "HASH", "value": "a3f1b9d2c8e4f6a7", "note": "Mimikatz variant — ws-prod-07", "evidence": ["9b8c7d6e"]},
        {"type": "DOMAIN", "value": "c2-relay.darkhosting.io", "note": "Suspected DNS tunnel endpoint", "evidence": ["1f2e3d4c"]},
        {"type": "PROCESS", "value": "powershell.exe (PID 1024)", "note": "Credential dumping process", "evidence": ["9b8c7d6e"]},
    ],
    "remediationSteps": [
        {
            "id": 1,
            "title": "Isolate the compromised hosts immediately",
            "description": (
                "Drop all inbound traffic from the known attacker IPs at the network "
                "perimeter to prevent further access or command-and-control activity."
            ),
            "commands": [
                "iptables -A INPUT -s 203.0.113.99 -j DROP",
                "iptables -A INPUT -s 185.220.101.47 -j DROP",
            ],
            "evidence": ["CRIB-A7F2E1", "8a7b6c5d"]
        },
        {
            "id": 2,
            "title": "Revoke and rotate all compromised credentials",
            "description": (
                "Immediately lock the affected local accounts and force a password reset "
                "for all privileged users who may have been exposed."
            ),
            "commands": [
                "usermod -L root",
                "usermod -L deploy",
                "passwd -e root",
            ],
            "evidence": ["CRIB-A7F2E1"]
        },
        {
            "id": 3,
            "title": "Terminate the active PowerShell session on ws-prod-07",
            "description": (
                "Kill the Mimikatz process, remove the executable, and quarantine the host "
                "from the domain controller to prevent further credential exposure."
            ),
            "commands": [
                "Stop-Process -Id 1024 -Force",
                "netsh advfirewall set allprofiles state on",
            ],
            "evidence": ["9b8c7d6e"]
        },
        {
            "id": 4,
            "title": "Block known C2 domains and DNS exfiltration channels",
            "description": (
                "Apply firewall egress rules to restrict outbound DNS traffic to trusted "
                "internal resolvers only, disrupting any active DNS-tunneling channel."
            ),
            "commands": [
                "iptables -A OUTPUT -p udp --dport 53 -d 0.0.0.0/0 ! -d 10.0.0.53 -j DROP",
            ],
            "evidence": ["1f2e3d4c"]
        },
        {
            "id": 5,
            "title": "Preserve forensic artefacts prior to remediation",
            "description": (
                "Capture memory dumps and full disk images from all compromised hosts before any "
                "cleanup activities begin. Retain all relevant logs in the SIEM for a minimum of 90 days."
            ),
            "commands": [
                "avml /mnt/evidence/ws-prod-07-mem.lime",
                "dd if=/dev/sda of=/mnt/evidence/ws-prod-07-disk.img bs=64K",
            ],
            "evidence": ["CRIB-A7F2E1"]
        },
        {
            "id": 6,
            "title": "Conduct post-incident review and harden attack surface",
            "description": (
                "Schedule a war-room debrief within 24 hours. Update IDS/IPS signatures based "
                "on IOCs identified in this report. Disable password-based SSH authentication on "
                "all externally reachable hosts and enforce key-based access exclusively."
            ),
            "commands": [],
            "evidence": ["CRIB-A7F2E1"]
        },
    ],
}


# ── Node 1: Gather Context ──────────────────────────────────────────────────

def gather_context(state: PlaybookState) -> dict:
    """
    Fetch clusters, events, and MITRE data for all classified techniques.

    Resilience strategy (in order):
    1. fetch_cluster_events() tries: buffered timestamp → entity-only → match_all
    2. If still empty (e.g., entity_ids are 'unknown::unknown'), fetch ALL ECS 
       logs directly as a final hard fallback.
    3. Classifications are optional — derive severity from cluster anomaly_score
       if classification results haven't been stored yet.
    """
    es = get_es_client()
    all_events = []
    classifications = []
    cluster_docs = []

    for cid in state["cluster_ids"]:
        cluster = fetch_cluster(es, cid)
        if not cluster:
            print(f"  [gather_context] Cluster {cid} not found in ecs-clusters — skipping")
            continue
        cluster_docs.append(cluster)

        events = fetch_cluster_events(
            es,
            cluster.get("entity_ids", []),
            cluster.get("time_from", ""),
            cluster.get("time_to", "")
        )
        all_events.extend(events)

        # Try to get stored classification result
        try:
            from services.threat_classifier import ES_CLASSIFY_INDEX
            c_resp = es.get(index=ES_CLASSIFY_INDEX, id=cid)
            classifications.append(c_resp["_source"])
        except Exception:
            pass

    # ── Hard fallback: fetch ALL ECS logs if we still have nothing ──
    # This handles the case where entity_ids = ["unknown::unknown"] or similar
    # degenerate values that produce no useful ES queries.
    if not all_events and cluster_docs:
        print("  [gather_context] Events still empty — pulling all ECS logs as hard fallback")
        try:
            from services.feature_extraction import ES_SOURCE_INDEX
            resp = es.search(
                index=ES_SOURCE_INDEX,
                query={"match_all": {}},
                size=1000,
                sort=[{"@timestamp": "asc"}],
            )
            for hit in resp["hits"]["hits"]:
                doc = hit["_source"]
                doc["_id"] = hit["_id"]
                all_events.append(doc)
            print(f"  [gather_context] Hard fallback fetched {len(all_events)} events")
        except Exception as e:
            print(f"  [gather_context] Hard fallback failed: {e}")

    if not all_events and not cluster_docs:
        return {"error": f"No data found for clusters {state['cluster_ids']}"}

    # Derive MITRE technique IDs from classifications first, then raw cluster docs
    seen_techniques = set()
    for c in classifications:
        for t in c.get("all_techniques", []):
            if isinstance(t, dict):
                tid = t.get("technique_id", "")
                if tid:
                    seen_techniques.add(tid)
        pt = c.get("primary_technique", {})
        if isinstance(pt, dict) and pt.get("technique_id"):
            seen_techniques.add(pt["technique_id"])

    if not seen_techniques:
        for cluster in cluster_docs:
            for t in cluster.get("all_techniques", []):
                tid = t.get("technique_id") if isinstance(t, dict) else str(t)
                if tid and tid != "None":
                    seen_techniques.add(tid)
            pt = cluster.get("primary_technique", {})
            if isinstance(pt, dict) and pt.get("technique_id"):
                seen_techniques.add(pt["technique_id"])

    mitre_context = []
    for tid in seen_techniques:
        details = get_technique_full(tid)
        if details:
            mitre_context.append(details)

    severity = "MEDIUM"
    if classifications:
        max_s = max(c.get("primary_score", 0) for c in classifications)
        if max_s > 0.8: severity = "CRITICAL"
        elif max_s > 0.5: severity = "HIGH"
    elif cluster_docs:
        max_s = max(c.get("anomaly_score", 0) for c in cluster_docs)
        if max_s > 0.8: severity = "CRITICAL"
        elif max_s > 0.5: severity = "HIGH"

    print(f"  [gather_context] events={len(all_events)}, classifications={len(classifications)}, techniques={len(seen_techniques)}")
    return {
        "events": all_events,
        "classifications": classifications,
        "mitre_context": mitre_context,
        "severity": severity
    }


# ── Node 2: Synthesize ──────────────────────────────────────────────────────

SYNTHESIS_PROMPT = """You are a Senior Incident Responder writing an executive briefing for the CribEyes SIEM console.

You have been given:
1. Anomaly cluster classifications with MITRE ATT&CK technique mappings
2. Full MITRE ATT&CK technique details (descriptions, tactics, mitigations)
3. Sample log events from the incident

Your task: Synthesize this into a cohesive incident narrative.

CRITICAL FORMAT RULES:
- executiveSummary: A detailed, professional narrative that reads like a real incident report. Reference specific MITRE technique IDs inline (e.g., "...brute-force attack (T1110)...").
  **EVIDENCE CITATION**: You MUST embed exact references to the log entries and clusters that prove your assertions. Use the inline citation formats `[log: <_id>]` or `[cluster: <cluster_id>]` directly in the text whenever a claim is backed by the sample_logs or clusters.
- mitreChain: An ordered array of the techniques observed, each with {id, tactic, name}. Use the MITRE technique IDs from the data provided.
- affectedEntities: Use the format "field.name::value" (e.g., "user.name::root", "source.ip::1.2.3.4", "host::server-01", "process::sshd").
- iocs: Each IOC must have type (IP, HASH, DOMAIN, FILE, PROCESS, USER), value, a note explaining its role, and an `evidence` array containing ONLY exact `_id` strings from the sample_logs provided, or cluster_id strings. Do NOT invent IDs not present in the data.
- case_id_suffix: A 6-character uppercase alphanumeric string.

EXAMPLE OUTPUT (use this as a formatting reference):
""" + json.dumps({
    "case_id_suffix": "A7F2E1",
    "executiveSummary": EXAMPLE_OUTPUT["executiveSummary"],
    "mitreChain": EXAMPLE_OUTPUT["mitreChain"],
    "affectedEntities": EXAMPLE_OUTPUT["affectedEntities"],
    "iocs": EXAMPLE_OUTPUT["iocs"],
}, indent=2) + """

Output ONLY valid JSON matching the structure above. No markdown, no code fences, no commentary.
"""


def synthesize(state: PlaybookState) -> dict:
    if "error" in state and state["error"]:
        return state

    if state.get("current_invalid_json"):
        raw_text = state["current_invalid_json"]
    else:
        mitre_summary = []
        for tech in state["mitre_context"]:
            desc = tech.get("description", "No description available.")
            mitre_summary.append({
                "id": tech.get("technique_id", "unknown"),
                "name": tech.get("name", "Unknown Technique"),
                "description": (desc[:500] + "...") if len(desc) > 500 else desc
            })
            
        sampled_events = state["events"][:25]
        
        prompt_data = {
            "cluster_ids": state["cluster_ids"],
            "classifications": state["classifications"],
            "mitre_techniques": mitre_summary,
            "sample_logs": sampled_events,
        }

        try:
            response = litellm.completion(
                model=LLM_MODEL,
                base_url=LLM_BASE_URL,
                messages=[
                    {"role": "system", "content": SYNTHESIS_PROMPT},
                    {"role": "user", "content": json.dumps(prompt_data, default=str)},
                ],
                temperature=0,
            )
            raw_text = response.choices[0].message.content
        except Exception as e:
            return {"error": f"Synthesis node failed: {str(e)}"}

    try:
        result = _extract_json_from_text(raw_text)
        
        return {
            "case_id": f"CRIB-{result.get('case_id_suffix', uuid.uuid4().hex[:6].upper())}",
            "executive_summary": result.get("executiveSummary", result.get("executive_summary", "")),
            "mitre_chain": result.get("mitreChain", result.get("mitre_chain", [])),
            "affected_entities": result.get("affectedEntities", result.get("affected_entities", [])),
            "iocs": result.get("iocs", []),
            "current_invalid_json": "",
            "current_json_error": "",
            "json_retry_count": 0,
            "target_node": ""
        }
    except ValueError as ve:
        return {
            "current_invalid_json": raw_text,
            "current_json_error": str(ve),
            "target_node": "synthesize"
        }
    except Exception as e:
        return {"error": f"Synthesis node failed: {str(e)}"}


# ── Node 3: Plan Response ───────────────────────────────────────────────────

RESPONSE_PLANNING_PROMPT = """You are a Security Architect creating an actionable incident remediation plan for the CribEyes SIEM console.

You have been given:
1. An overarching executive summary of the incident
2. Official MITRE ATT&CK mitigations for each identified technique
3. Specific IOCs and affected entities mapped to this incident
4. Associated cluster IDs and the full list of real log IDs available as evidence

Your task: Create a numbered sequence of remediation steps that an incident responder can execute immediately.

CRITICAL RULES:
- Each step must be a CONCRETE, ACTIONABLE operation (not an abstract category like "Containment" or "Eradication").
- Step titles should read like commands: "Isolate the compromised hosts immediately", "Revoke and rotate all compromised credentials".
- Steps should be ordered by urgency: contain first, then eradicate, then recover, then harden.
- Reference the specific entities and IOCs from the incident in commands (actual IPs, usernames, hostnames, PIDs).
- Commands should be real, executable shell/PowerShell commands. If no command applies, use an empty array.
- EVIDENCE CITATION: Every step must include an `evidence` array containing ONLY IDs that appear in `available_log_ids` or `cluster_ids` provided to you. Do NOT invent or guess IDs.
- Base your remediation on the provided MITRE mitigations but translate them into concrete actions for THIS specific incident.
- Typically produce 4-8 remediation steps.

EXAMPLE OUTPUT (use this as a formatting reference):
""" + json.dumps({"remediationSteps": EXAMPLE_OUTPUT["remediationSteps"]}, indent=2) + """

Output ONLY valid JSON with a "remediationSteps" array. No markdown, no code fences, no commentary.
"""


def plan_response(state: PlaybookState) -> dict:
    if "error" in state and state["error"]:
        return state

    if state.get("current_invalid_json"):
        raw_text = state["current_invalid_json"]
    else:
        all_mitigations = []
        for tech in (state.get("mitre_context") or []):
            tid = tech.get("technique_id", "unknown")
            mitigations = tech.get("mitigations", [])
            detections = tech.get("detections", [])
            
            all_mitigations.append({
                "technique_id": tid,
                "name": tech["name"],
                "official_mitigations": mitigations,
                "official_detections": detections,
                "url": get_technique_url(tid)
            })

        # Pass real log IDs to constrain the model's evidence citations
        real_log_ids = [e.get("_id", "") for e in state["events"] if e.get("_id")]
            
        prompt_data = {
            "cluster_ids": state.get("cluster_ids", []),
            "available_log_ids": real_log_ids[:50],   # cap to keep prompt size reasonable
            "executive_summary": state.get("executive_summary", ""),
            "affected_entities": state.get("affected_entities", []),
            "iocs": state.get("iocs", []),
            "mitigations": all_mitigations
        }

        try:
            response = litellm.completion(
                model=LLM_MODEL,
                base_url=LLM_BASE_URL,
                messages=[
                    {"role": "system", "content": RESPONSE_PLANNING_PROMPT},
                    {"role": "user", "content": json.dumps(prompt_data, indent=2)},
                ],
                temperature=0,
            )
            raw_text = response.choices[0].message.content
        except Exception as e:
            return {"error": f"Planning node failed: {str(e)}"}

    try:
        result = _extract_json_from_text(raw_text)
        
        return {
            "remediation_steps": result.get("remediation_steps", result.get("remediationSteps", [])),
            "current_invalid_json": "",
            "current_json_error": "",
            "json_retry_count": 0,
            "target_node": ""
        }
    except ValueError as ve:
        return {
            "current_invalid_json": raw_text,
            "current_json_error": str(ve),
            "target_node": "plan_response"
        }
    except Exception as e:
        return {"error": f"Planning node failed: {str(e)}"}


# ── Node 4: Ground and Verify ───────────────────────────────────────────────

def ground_and_verify(state: PlaybookState) -> dict:
    """
    Grounding agent: deterministically checks every evidence citation in the
    generated playbook against the real log IDs and cluster IDs fetched from
    Elasticsearch. Flags any ID that doesn't exist as a hallucination.
    """
    if "error" in state and state["error"]:
        return state

    # Build ground-truth sets
    real_log_ids: set = {
        e.get("_id", "")
        for e in state.get("events", [])
        if e.get("_id")
    }
    real_cluster_ids: set = set(state.get("cluster_ids", []))
    valid_ids = real_log_ids | real_cluster_ids

    hallucinations = []

    def _check_evidence(evidence_list: list, context: str):
        for cited_id in (evidence_list or []):
            cited_id = str(cited_id).strip()
            if cited_id and cited_id not in valid_ids:
                hallucinations.append({
                    "cited_id": cited_id,
                    "context": context,
                    "reason": "ID does not exist in fetched log events or known cluster IDs"
                })

    # Check IOCs
    for ioc in state.get("iocs", []):
        _check_evidence(
            ioc.get("evidence", []),
            f"IOC [{ioc.get('type', '?')}:{ioc.get('value', '?')}]"
        )

    # Check remediation steps
    for step in state.get("remediation_steps", []):
        _check_evidence(
            step.get("evidence", []),
            f"RemediationStep #{step.get('id', '?')}: {step.get('title', '')[:50]}"
        )

    note = (
        f"Grounding check complete. Found {len(hallucinations)} hallucinated ID(s) "
        f"out of {len(real_log_ids)} real log IDs and {len(real_cluster_ids)} cluster ID(s)."
    )
    print(f"\n[GROUNDING] {note}")
    if hallucinations:
        for h in hallucinations:
            print(f"  ⚠  {h['cited_id']} — {h['context']}")

    grounding_report = {
        "hallucinations": hallucinations,
        "valid_log_ids": list(real_log_ids),
        "valid_cluster_ids": list(real_cluster_ids),
        "note": note,
    }

    return {"grounding_report": grounding_report}


# ── Node 5: Correct with Grounding ─────────────────────────────────────────

CORRECTION_PROMPT = """You are a Security Analyst correcting a previously generated incident playbook.

A grounding agent found that the following evidence IDs cited in the playbook DO NOT EXIST in the actual log data. These are **hallucinated IDs** that must be corrected:

{hallucinations}

The REAL log IDs and cluster IDs that ARE valid and available for citation are:
{valid_ids}

Your task:
1. Re-generate the `iocs` array and `remediationSteps` array from the original playbook below.
2. For every evidence citation that used a hallucinated ID, replace it with the most contextually appropriate REAL ID from the valid list, or remove it if no plausible match exists. 
3. Do NOT invent any new IDs. Only use IDs from the valid list provided.
4. Keep all other content (title, description, commands, IOC values/notes) exactly the same.

ORIGINAL PLAYBOOK DATA:
{original_data}

Output ONLY valid JSON with two keys: "iocs" and "remediationSteps". No markdown, no code fences, no commentary.
"""


def correct_with_grounding(state: PlaybookState) -> dict:
    """
    If the grounding agent found hallucinations, call the LLM to correct
    the evidence citations. Otherwise this is a cheap pass-through.
    """
    if "error" in state and state["error"]:
        return state

    grounding_report = state.get("grounding_report", {})
    hallucinations = grounding_report.get("hallucinations", [])

    # ── Fast path: nothing to fix ──
    if not hallucinations:
        print("[GROUNDING] No hallucinations found — skipping correction pass.")
        return {}

    if state.get("current_invalid_json"):
        raw_text = state["current_invalid_json"]
    else:
        print(f"[GROUNDING] Correcting {len(hallucinations)} hallucinated ID(s) via LLM...")

        valid_ids = (
            grounding_report.get("valid_log_ids", []) +
            grounding_report.get("valid_cluster_ids", [])
        )

        original_data = json.dumps({
            "iocs": state.get("iocs", []),
            "remediationSteps": state.get("remediation_steps", []),
        }, indent=2)

        filled_prompt = CORRECTION_PROMPT.format(
            hallucinations=json.dumps(hallucinations, indent=2),
            valid_ids=json.dumps(valid_ids[:60], indent=2),
            original_data=original_data,
        )

        try:
            response = litellm.completion(
                model=LLM_MODEL,
                base_url=LLM_BASE_URL,
                messages=[
                    {"role": "system", "content": filled_prompt},
                    {"role": "user", "content": "Please provide the corrected JSON now."},
                ],
                temperature=0,
            )
            raw_text = response.choices[0].message.content
        except Exception as e:
            print(f"[GROUNDING] Correction node failed: {e} — using original (uncorrected) output.")
            return {}   # Graceful degradation: keep existing state

    try:
        result = _extract_json_from_text(raw_text)

        corrected_iocs = result.get("iocs", state.get("iocs", []))
        corrected_steps = result.get("remediationSteps", result.get("remediation_steps", state.get("remediation_steps", [])))

        print(f"[GROUNDING] Correction complete. IOCs: {len(corrected_iocs)}, Steps: {len(corrected_steps)}")

        return {
            "iocs": corrected_iocs,
            "remediation_steps": corrected_steps,
            "current_invalid_json": "",
            "current_json_error": "",
            "json_retry_count": 0,
            "target_node": ""
        }
    except ValueError as ve:
        return {
            "current_invalid_json": raw_text,
            "current_json_error": str(ve),
            "target_node": "correct_with_grounding"
        }
    except Exception as e:
        print(f"[GROUNDING] Correction node failed: {e} — using original (uncorrected) output.")
        return {}   # Graceful degradation: keep existing state


# ── Node X: Fix JSON Format ──────────────────────────────────────────────────

FIX_JSON_PROMPT = """You are a JSON repair assistant. 
A previous LLM generation produced malformed JSON that failed to parse.
Your task is to fix the formatting errors and output ONLY valid JSON.

Error encountered:
{error}

Malformed JSON/Text:
{raw_text}

Output ONLY valid JSON. Do not include markdown fences, code blocks, or explanatory text.
"""

def fix_json_format(state: PlaybookState) -> dict:
    retry_count = state.get("json_retry_count", 0)
    if retry_count >= 3:
        return {"error": f"Failed to fix JSON after 3 attempts. Last error: {state.get('current_json_error')}"}
        
    raw_text = state.get("current_invalid_json", "")
    err = state.get("current_json_error", "")
    
    print(f"  [fix_json_format] Fixing JSON for {state.get('target_node')} (Attempt {retry_count + 1})")
    prompt = FIX_JSON_PROMPT.format(error=err, raw_text=raw_text)
    
    try:
        response = litellm.completion(
            model=LLM_MODEL,
            base_url=LLM_BASE_URL,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
        )
        new_raw = response.choices[0].message.content
        return {
            "current_invalid_json": new_raw,
            "json_retry_count": retry_count + 1
        }
    except Exception as e:
        return {"error": f"JSON fix node failed: {str(e)}"}


# ── Node 6: Assemble ────────────────────────────────────────────────────────

def assemble(state: PlaybookState) -> dict:
    if "error" in state and state["error"]:
        return state

    grounding_report = state.get("grounding_report", {})
    final = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "severity": state["severity"],
        "caseId": state["case_id"],
        "classification": "CONFIDENTIAL // CRIBEYES-INTERNAL",
        "executiveSummary": state["executive_summary"],
        "mitreChain": state["mitre_chain"],
        "affectedEntities": state["affected_entities"],
        "iocs": state["iocs"],
        "remediationSteps": state["remediation_steps"],
        "groundingReport": {
            "hallucinations_found": len(grounding_report.get("hallucinations", [])),
            "corrections_applied": len(grounding_report.get("hallucinations", [])) > 0,
            "note": grounding_report.get("note", ""),
        }
    }
    
    return {"final_playbook": final}


# ── Graph Construction ───────────────────────────────────────────────────────

def check_json_node(state: PlaybookState) -> str:
    if state.get("error"):
        return "ok"
    if state.get("current_json_error"): 
        return "fix"
    return "ok"

def check_fix(state: PlaybookState) -> str:
    return state.get("target_node", "assemble")

def build_playbook_graph():
    workflow = StateGraph(PlaybookState)
    workflow.add_node("gather_context", gather_context)
    workflow.add_node("synthesize", synthesize)
    workflow.add_node("plan_response", plan_response)
    workflow.add_node("ground_and_verify", ground_and_verify)
    workflow.add_node("correct_with_grounding", correct_with_grounding)
    workflow.add_node("fix_json_format", fix_json_format)
    workflow.add_node("assemble", assemble)

    workflow.add_edge(START, "gather_context")
    workflow.add_edge("gather_context", "synthesize")
    
    workflow.add_conditional_edges("synthesize", check_json_node, {"fix": "fix_json_format", "ok": "plan_response"})
    workflow.add_conditional_edges("plan_response", check_json_node, {"fix": "fix_json_format", "ok": "ground_and_verify"})
    
    workflow.add_edge("ground_and_verify", "correct_with_grounding")
    
    workflow.add_conditional_edges("correct_with_grounding", check_json_node, {"fix": "fix_json_format", "ok": "assemble"})
    
    workflow.add_conditional_edges("fix_json_format", check_fix, {
        "synthesize": "synthesize",
        "plan_response": "plan_response",
        "correct_with_grounding": "correct_with_grounding",
        "assemble": "assemble"
    })

    workflow.add_edge("assemble", END)

    return workflow.compile()


_graph = None


# ── Synchronous entry point (for non-streaming callers) ─────────────────────

def generate_playbook(cluster_ids: List[str]) -> dict:
    print(f"\n[DEBUG] generate_playbook entry | cluster_ids: {cluster_ids}")
    global _graph
    if _graph is None:
        print("[DEBUG] Building and compiling Playbook graph...")
        _graph = build_playbook_graph()
    initial_state = _build_initial_state(cluster_ids)
    try:
        print("[DEBUG] Invoking graph...")
        result = _graph.invoke(initial_state)
        print("[DEBUG] Graph invocation complete.")
        return result["final_playbook"]
    except Exception as e:
        print(f"[DEBUG] Critical error during graph invocation: {e}")
        import traceback
        traceback.print_exc()
        return {"error": f"Graph execution failed: {str(e)}"}


# ── Async streaming entry point ──────────────────────────────────────────────

PIPELINE_STAGES = [
    "gather_context",
    "synthesize",
    "plan_response",
    "ground_and_verify",
    "correct_with_grounding",
    "assemble",
]


async def generate_playbook_stream(cluster_ids: List[str]) -> AsyncGenerator[dict, None]:
    """
    Async generator that runs each pipeline node sequentially and yields
    SSE-compatible progress dicts after each stage completes.

    Yields dicts of the form:
        {"step": <node_name>, "status": "running"|"done"|"error", "detail": "..."}

    The final event has status="complete" and includes the full playbook:
        {"step": "complete", "status": "complete", "playbook": {...}}
    """
    global _graph
    if _graph is None:
        _graph = build_playbook_graph()

    state = _build_initial_state(cluster_ids)

    # Map node name → function for manual stepwise execution
    node_fns = {
        "gather_context":        gather_context,
        "synthesize":            synthesize,
        "plan_response":         plan_response,
        "ground_and_verify":     ground_and_verify,
        "correct_with_grounding": correct_with_grounding,
        "assemble":              assemble,
    }

    for stage in PIPELINE_STAGES:
        yield {"step": stage, "status": "running", "detail": ""}

        try:
            fn = node_fns[stage]
            
            # Loop for JSON fixing during streaming
            while True:
                updates = fn(state)   # each node returns a partial state dict
                if updates:
                    state = {**state, **updates}

                # Check for errors set by nodes
                if state.get("error"):
                    yield {
                        "step": stage,
                        "status": "error",
                        "detail": state["error"]
                    }
                    return

                # Check if JSON fix is needed
                if state.get("current_json_error"):
                    yield {"step": "fix_json_format", "status": "running", "detail": "Fixing LLM JSON output format..."}
                    updates = fix_json_format(state)
                    if updates:
                        state = {**state, **updates}
                    if state.get("error"):
                        yield {"step": stage, "status": "error", "detail": state["error"]}
                        return
                    # Loop back to `fn(state)` with corrected payload
                else:
                    break # Success, proceed to next stage

            # For ground_and_verify, surface hallucination count in the detail
            if stage == "ground_and_verify":
                report = state.get("grounding_report", {})
                n = len(report.get("hallucinations", []))
                detail = f"{n} hallucination(s) detected" if n else "All citations verified ✓"
            elif stage == "correct_with_grounding":
                report = state.get("grounding_report", {})
                n = len(report.get("hallucinations", []))
                detail = f"{n} correction(s) applied" if n else "No corrections needed"
            else:
                detail = "done"

            yield {"step": stage, "status": "done", "detail": detail}

        except Exception as e:
            import traceback
            traceback.print_exc()
            yield {"step": stage, "status": "error", "detail": str(e)}
            return

    playbook = state.get("final_playbook", {})
    yield {"step": "complete", "status": "complete", "playbook": playbook}


# ── Helpers ──────────────────────────────────────────────────────────────────

def _build_initial_state(cluster_ids: List[str]) -> PlaybookState:
    return {
        "cluster_ids": cluster_ids,
        "events": [],
        "classifications": [],
        "mitre_context": [],
        "severity": "MEDIUM",
        "executive_summary": "",
        "case_id": "",
        "mitre_chain": [],
        "affected_entities": [],
        "iocs": [],
        "remediation_steps": [],
        "grounding_report": {},
        "error": "",
        "final_playbook": {},
        "current_invalid_json": "",
        "current_json_error": "",
        "json_retry_count": 0,
        "target_node": ""
    }


def gather_context_direct(state: PlaybookState) -> dict:
    """
    Alternative context-gathering for small-corpus path.
    Receives events + classifications directly in state instead of fetching from ES.
    Enriches mitre_context with full technique details from attack_kb.
    """
    severity = "MEDIUM"
    classifications = state.get("classifications") or []

    if classifications:
        primary_scores = [c.get("primary_score", 0) for c in classifications if isinstance(c, dict) and "primary_score" in c]
        confidence_scores = [c.get("confidence_score", 0) for c in classifications if isinstance(c, dict) and "confidence_score" in c]

        for c in classifications:
            if isinstance(c, dict):
                pt = c.get("primary_technique")
                if isinstance(pt, dict) and "confidence" in pt:
                    primary_scores.append(pt["confidence"])

        max_s = max(primary_scores) if primary_scores else 0
        max_c = max(confidence_scores) if confidence_scores else 0

        best = max(max_s, max_c)
        if best > 0.8:
            severity = "CRITICAL"
        elif best > 0.5:
            severity = "HIGH"

    # ── Enrich mitre_context with full technique details from attack_kb ──
    # The caller passes lightweight dicts {technique_id, name, tactic, confidence}.
    # The synthesize and plan_response nodes expect full details with description,
    # mitigations, detections, etc.
    raw_context = state.get("mitre_context") or []
    seen_tids = set()
    enriched_context = []

    for item in raw_context:
        tid = item.get("technique_id", "")
        if tid and tid not in seen_tids:
            seen_tids.add(tid)
            full = get_technique_full(tid)
            if full:
                enriched_context.append(full)
            else:
                # Fallback: use what we have + safe defaults
                enriched_context.append({
                    "technique_id": tid,
                    "name": item.get("name", "Unknown"),
                    "description": f"Technique {tid} matched by classification.",
                    "tactics": [item.get("tactic", "Unknown")] if item.get("tactic") else [],
                    "mitigations": [],
                    "detections": [],
                })

    # Also pull technique IDs from classifications.primary_technique/secondary_techniques
    for c in classifications:
        if not isinstance(c, dict):
            continue
        for tkey in ["primary_technique"]:
            pt = c.get(tkey)
            if isinstance(pt, dict):
                tid = pt.get("technique_id", "")
                if tid and tid not in seen_tids:
                    seen_tids.add(tid)
                    full = get_technique_full(tid)
                    if full:
                        enriched_context.append(full)
        for st in c.get("secondary_techniques", []):
            if isinstance(st, dict):
                tid = st.get("technique_id", "")
                if tid and tid not in seen_tids:
                    seen_tids.add(tid)
                    full = get_technique_full(tid)
                    if full:
                        enriched_context.append(full)

    return {
        "severity": severity,
        "mitre_context": enriched_context,
    }


def generate_playbook_direct(events: list[dict], classifications: list[dict], mitre_context: list[dict]) -> dict:
    """Generate a playbook from direct inputs (no ES)."""
    workflow = StateGraph(PlaybookState)
    workflow.add_node("gather_context", gather_context_direct)
    workflow.add_node("synthesize", synthesize)
    workflow.add_node("plan_response", plan_response)
    workflow.add_node("fix_json_format", fix_json_format)
    workflow.add_node("assemble", assemble)

    workflow.add_edge(START, "gather_context")
    workflow.add_edge("gather_context", "synthesize")
    
    workflow.add_conditional_edges("synthesize", check_json_node, {"fix": "fix_json_format", "ok": "plan_response"})
    workflow.add_conditional_edges("plan_response", check_json_node, {"fix": "fix_json_format", "ok": "assemble"})
    
    workflow.add_conditional_edges("fix_json_format", check_fix, {
        "synthesize": "synthesize",
        "plan_response": "plan_response",
        "correct_with_grounding": "assemble", # fallback just in case
        "assemble": "assemble"
    })

    workflow.add_edge("assemble", END)

    app = workflow.compile()
    
    initial_state = {
        "cluster_ids": ["direct"],
        "events": events,
        "classifications": classifications,
        "mitre_context": mitre_context,
        "severity": "UNKNOWN",
        "executive_summary": "",
        "case_id": "",
        "mitre_chain": [],
        "affected_entities": [],
        "iocs": [],
        "remediation_steps": [],
        "grounding_report": {},
        "error": "",
        "final_playbook": {},
        "current_invalid_json": "",
        "current_json_error": "",
        "json_retry_count": 0,
        "target_node": ""
    }


def generate_all_clusters_playbook() -> dict:
    print("\n[DEBUG] generate_all_clusters_playbook entry")
    from services.threat_classifier import ES_CLUSTER_INDEX
    es = get_es_client()
    if not es.indices.exists(index=ES_CLUSTER_INDEX):
        return {"error": "No clusters found."}
    resp = es.search(index=ES_CLUSTER_INDEX, query={"match_all": {}}, size=100)
    cluster_ids = [hit["_id"] for hit in resp["hits"]["hits"]]
    return generate_playbook(cluster_ids) if cluster_ids else {"error": "No clusters found."}
