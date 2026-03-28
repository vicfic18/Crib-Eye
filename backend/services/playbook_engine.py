"""
Playbook Generation Engine
==========================
Orchestrates a multi-agent LangGraph workflow to generate structured
security playbooks from anomaly clusters and ECS logs.
"""

import json
import os
import uuid
from datetime import datetime, timezone
from typing import TypedDict, List, Annotated

from langgraph.graph import StateGraph, START, END
import litellm

from services.ecs_pipeline import get_es_client, _extract_json_from_text
from services.threat_classifier import (
    fetch_cluster,
    fetch_cluster_events,
    ES_CLASSIFY_INDEX,
)
from services.attack_kb import get_d3fend_mappings
from llm_config import LLM_MODEL, LLM_BASE_URL, LLM_MAX_RETRIES


# ── State Definition ─────────────────────────────────────────────────────────

class PlaybookState(TypedDict):
    cluster_id: str
    metadata: dict
    events: List[dict]
    classification: dict
    executive_summary: str
    affected_entities: List[str]
    iocs: List[dict]
    remediation_steps: List[dict]
    severity: str
    case_id: str
    critique: str
    error: str
    final_playbook: dict


# ── Node 1: Synthesis Agent ──────────────────────────────────────────────────

SYNTHESIS_PROMPT = """You are a Cybersecurity Incident Responder.
Analyze the provided security event cluster and its constituent logs.
Your goal is to:
1. Identify the 'affectedEntities' (hostnames, IP addresses, usernames, accounts).
2. Extract 'iocs' (indicator of compromise: IPs, hashes, domains, file paths) found in the logs.
3. Write a concise 'executiveSummary' of the attack chain.

Output ONLY valid JSON:
{
  "affected_entities": ["str"],
  "iocs": [{"type": "ip|hash|domain|file", "value": "str", "description": "str"}],
  "executive_summary": "str"
}
"""

def synthesis_agent(state: PlaybookState) -> dict:
    cluster_id = state["cluster_id"]
    es = get_es_client()
    
    # Fetch Data
    cluster = fetch_cluster(es, cluster_id)
    if not cluster:
        return {"error": f"Cluster {cluster_id} not found."}
    
    events = fetch_cluster_events(
        es, 
        cluster.get("entity_ids", []),
        cluster.get("time_from", ""),
        cluster.get("time_to", "")
    )
    
    # Fetch Classification
    classification = {}
    try:
        resp = es.get(index=ES_CLASSIFY_INDEX, id=cluster_id)
        classification = resp["_source"]
    except Exception:
        pass
    
    # Sample events for LLM (to avoid context overflow)
    sampled_events = []
    for e in events[:20]:
        trimmed = {k: v for k, v in e.items() if k in ("event", "process", "user", "source", "destination", "network", "file", "dns")}
        sampled_events.append(trimmed)

    prompt = f"Cluster Metadata: {json.dumps(cluster)}\nClassification: {json.dumps(classification)}\nSample Events: {json.dumps(sampled_events)}"
    
    response = litellm.completion(
        model=LLM_MODEL,
        base_url=LLM_BASE_URL,
        messages=[
            {"role": "system", "content": SYNTHESIS_PROMPT},
            {"role": "user", "content": prompt}
        ],
        temperature=0
    )
    
    raw_content = response.choices[0].message.content
    result = _extract_json_from_text(raw_content)
    
    # Calculate severity from anomaly score (0-1)
    score = cluster.get("anomaly_score", 0.5)
    severity = "CRITICAL" if score > 0.8 else ("HIGH" if score > 0.5 else "MEDIUM")

    return {
        "metadata": cluster,
        "events": events,
        "classification": classification,
        "affected_entities": result.get("affected_entities", []),
        "iocs": result.get("iocs", []),
        "executive_summary": result.get("executive_summary", ""),
        "severity": severity,
        "case_id": f"CRIB-{uuid.uuid4().hex[:8].upper()}"
    }


# ── Node 2: Response Generation Agent ────────────────────────────────────────

RESPONSE_PROMPT = """You are a Security Architect. 
Given the synthesis of an incident and the MITRE ATT&CK techniques identified,
generate actionable 'remediationSteps'.
Each step should map to a D3FEND defensive technique if possible.
Include concrete 'commands' (CLI, PowerShell, API calls) where appropriate.

Output ONLY valid JSON:
{
  "remediation_steps": [
    {
      "tactic": "str",
      "description": "str",
      "commands": ["str"]
    }
  ]
}
"""

def response_generation_agent(state: PlaybookState) -> dict:
    classification = state.get("classification", {})
    techniques = classification.get("all_techniques", [])
    
    d3fend_context = []
    for tech in techniques:
        mappings = get_d3fend_mappings(tech.get("technique_id"))
        if mappings:
            d3fend_context.append({
                "attack_technique": tech.get("name"),
                "d3fend_options": mappings
            })
            
    prompt = f"Incident Summary: {state['executive_summary']}\nAffected Entities: {state['affected_entities']}\nIOCs: {state['iocs']}\nD3FEND Knowledge Base Context: {json.dumps(d3fend_context)}"
    
    response = litellm.completion(
        model=LLM_MODEL,
        base_url=LLM_BASE_URL,
        messages=[
            {"role": "system", "content": RESPONSE_PROMPT},
            {"role": "user", "content": prompt}
        ],
        temperature=0
    )
    
    raw_content = response.choices[0].message.content
    result = _extract_json_from_text(raw_content)
    return {"remediation_steps": result.get("remediation_steps", [])}


# ── Node 3: Grounding Critiquing Agent ───────────────────────────────────────

CRITIQUE_PROMPT = """You are a Security Auditor.
Review the drafted playbook against the original event logs.
Ensure that:
1. No 'iocs' are hallucinated (they must appear in the logs).
2. 'affectedEntities' actually appear in the logs.
3. 'commands' target the correct assets.

If you find errors, list them. If correct, say 'PASSED'.
Output ONLY valid JSON:
{
  "status": "PASSED" | "FAILED",
  "errors": ["str"]
}
"""

def critiquing_agent(state: PlaybookState) -> dict:
    logs_summary = []
    for e in state["events"][:30]:
        logs_summary.append(json.dumps(e, default=str))
        
    draft = {
        "affected_entities": state["affected_entities"],
        "iocs": state["iocs"],
        "executive_summary": state["executive_summary"]
    }
    
    prompt = f"Draft Playbook: {json.dumps(draft)}\nActual Logs: {' '.join(logs_summary)}"
    
    response = litellm.completion(
        model=LLM_MODEL,
        base_url=LLM_BASE_URL,
        messages=[
            {"role": "system", "content": CRITIQUE_PROMPT},
            {"role": "user", "content": prompt}
        ],
        temperature=0
    )
    
    raw_content = response.choices[0].message.content
    result = _extract_json_from_text(raw_content)
    return {"critique": result.get("status"), "error": " | ".join(result.get("errors", [])) if result.get("status") == "FAILED" else ""}


# ── Final Compilation ────────────────────────────────────────────────────────

def assembly_playbook(state: PlaybookState) -> dict:
    """Final formatting of the JSON object."""
    classification = state.get("classification", {})
    mitre_chain = []
    for t in classification.get("all_techniques", []):
        mitre_chain.append({
            "technique_id": t.get("technique_id"),
            "name": t.get("name"),
            "tactic": t.get("tactic"),
            "confidence": t.get("score")
        })

    playbook = {
        "title": "CribEyes Tactical Playbook",
        "subtitle": f"Automated Response for Incident {state['cluster_id']}",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "severity": state["severity"],
        "caseId": state["case_id"],
        "classification": "CONFIDENTIAL // CRIBEYES-INTERNAL",
        "executiveSummary": state["executive_summary"],
        "mitreChain": mitre_chain,
        "affectedEntities": state["affected_entities"],
        "iocs": state["iocs"],
        "remediationSteps": state["remediation_steps"]
    }
    
    return {"final_playbook": playbook}


def build_playbook_graph():
    workflow = StateGraph(PlaybookState)
    
    workflow.add_node("synthesis", synthesis_agent)
    workflow.add_node("response", response_generation_agent)
    workflow.add_node("critique", critiquing_agent)
    workflow.add_node("assembly", assembly_playbook)
    
    workflow.add_edge(START, "synthesis")
    workflow.add_edge("synthesis", "response")
    workflow.add_edge("response", "critique")
    
    # Conditional edge: if critique failed, we could loop back, 
    # but for this MVP we'll just proceed to assembly and mark the error if any.
    workflow.add_edge("critique", "assembly")
    workflow.add_edge("assembly", END)
    
    return workflow.compile()


# ── Singleton Runner ─────────────────────────────────────────────────────────

_graph = None

def generate_playbook(cluster_id: str) -> dict:
    """Execute the LangGraph workflow for a given cluster."""
    global _graph
    if _graph is None:
        _graph = build_playbook_graph()
        
    initial_state = {
        "cluster_id": cluster_id,
        "metadata": {},
        "events": [],
        "classification": {},
        "executive_summary": "",
        "affected_entities": [],
        "iocs": [],
        "remediation_steps": [],
        "severity": "MEDIUM",
        "case_id": "",
        "critique": "",
        "error": "",
        "final_playbook": {}
    }
    
    final_state = _graph.invoke(initial_state)
    return final_state["final_playbook"]
