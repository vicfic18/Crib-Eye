"""
Playbook Generation Engine (Evidence-Based)
============================================
Orchestrates a LangGraph workflow to generate evidence-based security
playbooks grounded in official MITRE ATT&CK data. Every mitigation and
detection recommendation is cited with MITRE URLs.

Key design: MITRE data is fetched deterministically via tool calls (not
hallucinated), then the LLM synthesizes and prioritizes it.
"""

import json
import os
import uuid
from datetime import datetime, timezone
from typing import TypedDict, List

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
    error: str
    final_playbook: dict


# ── Reference Example ────────────────────────────────────────────────────────
# Full example of the desired output for few-shot prompting.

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
# Pure data-gathering node — NO LLM calls. Fetches clusters, events, and
# calls MITRE tools for each classified technique.

def gather_context(state: PlaybookState) -> dict:
    """Fetch clusters, events, and MITRE data for all classified techniques."""
    es = get_es_client()
    all_events = []
    classifications = []
    
    for cid in state["cluster_ids"]:
        cluster = fetch_cluster(es, cid)
        if not cluster:
            continue
            
        events = fetch_cluster_events(
            es, 
            cluster.get("entity_ids", []),
            cluster.get("time_from", ""),
            cluster.get("time_to", "")
        )
        all_events.extend(events)
        
        try:
            from services.threat_classifier import ES_CLASSIFY_INDEX
            c_resp = es.get(index=ES_CLASSIFY_INDEX, id=cid)
            classifications.append(c_resp["_source"])
        except Exception:
            pass
            
    if not classifications and not all_events:
        return {"error": f"No data found for clusters {state['cluster_ids']}"}
        
    seen_techniques = set()
    for c in classifications:
        for t in c.get("all_techniques", []):
            seen_techniques.add(t["technique_id"])
            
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
- iocs: Each IOC must have type (IP, HASH, DOMAIN, FILE, PROCESS, USER), value, a note explaining its role, and an `evidence` array containing exact strings representing the `_id` of the log or the `cluster_id` from the context confirming this IOC.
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
    
    print("\n\n[DEBUG] Synthesize Prompt:")
    print([
        {"role": "system", "content": SYNTHESIS_PROMPT},
        {"role": "user", "content": json.dumps(prompt_data, default=str)},
    ])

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
        result = _extract_json_from_text(raw_text)
        
        return {
            "case_id": f"CRIB-{result.get('case_id_suffix', uuid.uuid4().hex[:6].upper())}",
            "executive_summary": result.get("executiveSummary", result.get("executive_summary", "")),
            "mitre_chain": result.get("mitreChain", result.get("mitre_chain", [])),
            "affected_entities": result.get("affectedEntities", result.get("affected_entities", [])),
            "iocs": result.get("iocs", []),
        }
    except Exception as e:
        return {"error": f"Synthesis node failed: {str(e)}"}


# ── Node 3: Plan Response ───────────────────────────────────────────────────
# LLM creates actionable remediation steps grounded in MITRE mitigations.

RESPONSE_PLANNING_PROMPT = """You are a Security Architect creating an actionable incident remediation plan for the CribEyes SIEM console.

You have been given:
1. An overarching executive summary of the incident
2. Official MITRE ATT&CK mitigations for each identified technique
3. Specific IOCs and affected entities mapped to this incident
4. Associated cluster IDs

Your task: Create a numbered sequence of remediation steps that an incident responder can execute immediately.

CRITICAL RULES:
- Each step must be a CONCRETE, ACTIONABLE operation (not an abstract category like "Containment" or "Eradication").
- Step titles should read like commands: "Isolate the compromised hosts immediately", "Revoke and rotate all compromised credentials".
- Steps should be ordered by urgency: contain first, then eradicate, then recover, then harden.
- Reference the specific entities and IOCs from the incident in commands (actual IPs, usernames, hostnames, PIDs).
- Commands should be real, executable shell/PowerShell commands. If no command applies, use an empty array.
- EVIDENCE CITATION: Every step must include an `evidence` array containing the specific `cluster_ids` or log IDs from the IOCs/summary that necessitate this action. Do not suggest actions without citing evidence.
- Base your remediation on the provided MITRE mitigations but translate them into concrete actions for THIS specific incident.
- Typically produce 4-8 remediation steps.

EXAMPLE OUTPUT (use this as a formatting reference):
""" + json.dumps({"remediationSteps": EXAMPLE_OUTPUT["remediationSteps"]}, indent=2) + """

Output ONLY valid JSON with a "remediationSteps" array. No markdown, no code fences, no commentary.
"""


def plan_response(state: PlaybookState) -> dict:
    if "error" in state and state["error"]:
        return state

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
        
    prompt_data = {
        "cluster_ids": state.get("cluster_ids", []),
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
        result = _extract_json_from_text(raw_text)
        
        return {
            "remediation_steps": result.get("remediation_steps", result.get("remediationSteps", []))
        }
    except Exception as e:
        return {"error": f"Planning node failed: {str(e)}"}


# ── Node 4: Assemble ────────────────────────────────────────────────────────

def assemble(state: PlaybookState) -> dict:
    if "error" in state and state["error"]:
        return state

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
    }
    
    return {"final_playbook": final}


# ── Graph Construction ───────────────────────────────────────────────────────

def build_playbook_graph():
    workflow = StateGraph(PlaybookState)
    workflow.add_node("gather_context", gather_context)
    workflow.add_node("synthesize", synthesize)
    workflow.add_node("plan_response", plan_response)
    workflow.add_node("assemble", assemble)

    workflow.add_edge(START, "gather_context")
    workflow.add_edge("gather_context", "synthesize")
    workflow.add_edge("synthesize", "plan_response")
    workflow.add_edge("plan_response", "assemble")
    workflow.add_edge("assemble", END)

    return workflow.compile()


_graph = None


def generate_playbook(cluster_ids: List[str]) -> dict:
    print(f"\n[DEBUG] generate_playbook entry | cluster_ids: {cluster_ids}")
    global _graph
    if _graph is None:
        print("[DEBUG] Building and compiling Playbook graph...")
        _graph = build_playbook_graph()
    initial_state = {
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
        "error": "",
        "final_playbook": {},
    }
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
    workflow.add_node("assemble", assemble)

    workflow.add_edge(START, "gather_context")
    workflow.add_edge("gather_context", "synthesize")
    workflow.add_edge("synthesize", "plan_response")
    workflow.add_edge("plan_response", "assemble")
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
        "error": "",
        "final_playbook": {},
    }

    try:
        final_state = app.invoke(initial_state)
        # Check if the pipeline hit an error
        if final_state.get("error"):
            return {"error": final_state["error"]}
        playbook = final_state.get("final_playbook")
        if playbook and isinstance(playbook, dict) and playbook.get("executiveSummary"):
            return playbook
        return {"error": "Pipeline completed but did not produce a valid playbook"}
    except Exception as e:
        print(f"  [playbook_engine] Direct playbook generation failed: {e}")
        return {"error": str(e)}


def generate_all_clusters_playbook() -> dict:
    print("\n[DEBUG] generate_all_clusters_playbook entry")
    from services.threat_classifier import ES_CLUSTER_INDEX
    es = get_es_client()
    if not es.indices.exists(index=ES_CLUSTER_INDEX):
        return {"error": "No clusters found."}
    resp = es.search(index=ES_CLUSTER_INDEX, query={"match_all": {}}, size=100)
    cluster_ids = [hit["_id"] for hit in resp["hits"]["hits"]]
    return generate_playbook(cluster_ids) if cluster_ids else {"error": "No clusters found."}
