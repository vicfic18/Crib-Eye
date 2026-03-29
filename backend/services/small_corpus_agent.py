import json
import os
import re
from typing import Any
from datetime import datetime, timezone
import litellm
from langchain_ollama import ChatOllama
from langgraph.prebuilt import create_react_agent

from services.small_corpus_models import CaseDraft, CandidateCase, Observation
from services.attack_kb import get_technique
from services.agent_classifier import (
    search_techniques_by_keyword,
    get_technique_details,
    browse_techniques_by_tactic,
    inspect_subtechniques,
    _model_name,
    OLLAMA_BASE_URL,
    MAX_AGENT_STEPS
)
from llm_config import LLM_MODEL, LLM_MAX_RETRIES

SYNTHESIS_SYSTEM_PROMPT = """You are a Senior SOC Analyst synthesizing a pre-analyzed incident case.

You receive:
1. A timeline of security observations (already extracted by automated detectors)
2. The raw normalized events that support each observation
3. Entity and IOC inventory

Your job is SYNTHESIS, not DISCOVERY. The detectors have already identified what's suspicious.
Do NOT invent new observations or claim events are suspicious unless they appear in the observations.

Output ONLY valid JSON:
{
  "narrative": "...",
  "key_findings": ["...", "..."],
  "incident_label": "Business Email Compromise",
  "candidate_techniques": [
    {
      "technique_id": "T1078",
      "name": "Valid Accounts",
      "tactic": "Initial Access",
      "confidence": 0.92,
      "evidence": ["LOG003"],
      "explanation": "..."
    }
  ],
  "affected_entities": ["user.name::finance_mgr"],
  "iocs": [
    {"type": "IP", "value": "193.168.0.50", "note": "...", "evidence": ["LOG003"]}
  ],
  "confidence": 0.88,
  "timeline": [
    {"timestamp": "...", "log_id": "LOG001", "action": "Normal sign-in from Pune", "risk": "benign", "reasoning": "Internal IP, known location"}
  ]
}

Rules:
- Reference ONLY event IDs that appear in the provided events
- Use ONLY technique IDs from the MITRE ATT&CK knowledge base (use your tools if needed)
- Every IOC must cite at least one event ID as evidence
- The narrative must reference specific observations and log IDs
- confidence is your overall confidence in the incident classification (0.0-1.0)
"""

def _build_synthesis_agent():
    llm = ChatOllama(
        model=_model_name,
        base_url=OLLAMA_BASE_URL,
        temperature=0,
    )
    tools = [
        search_techniques_by_keyword,
        get_technique_details,
        browse_techniques_by_tactic,
        inspect_subtechniques,
    ]
    agent = create_react_agent(
        model=llm,
        tools=tools,
        prompt=SYNTHESIS_SYSTEM_PROMPT,
    )
    return agent

_agent = None
def _get_synthesis_agent():
    global _agent
    if _agent is None:
        _agent = _build_synthesis_agent()
    return _agent

def _extract_json_from_text(text: str) -> dict:
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        return json.loads(match.group(1))
    
    match = re.search(r"\{.*\"narrative\".*\}", text, re.DOTALL)
    if match:
        return json.loads(match.group(0))
    
    return json.loads(text)

def _parse_draft_from_messages(messages: list) -> str:
    for msg in reversed(messages):
        content = msg.content if hasattr(msg, "content") else ""
        if not content:
            continue
        if "narrative" in content and "candidate_techniques" in content:
            return content
    return ""

def synthesize_case(case: CandidateCase, all_events: list[dict]) -> CaseDraft:
    agent = _get_synthesis_agent()
    
    # Build event lookup using the same extraction helper as observation_extractors
    from services.observation_extractors import extract_event_id
    events_by_id = {}
    for ev in all_events:
        eid = extract_event_id(ev)
        if eid:
            events_by_id[eid] = ev

    case_events_details = []
    for eid in case.event_ids:
        if eid in events_by_id:
            case_events_details.append(events_by_id[eid])
    
    # If no case events matched by ID, just use all events (safety fallback)
    if not case_events_details:
        case_events_details = all_events

    observations_txt = "\n".join([f"- [{o.time_from}] {o.type} (severity: {o.severity}): {o.summary} (Logs: {o.event_ids})" for o in case.observations])
    events_txt = json.dumps(case_events_details, indent=2, default=str)[:8000]

    user_prompt = f"""=== OBSERVATIONS ===
{observations_txt}

=== RAW EVENTS (JSON) ===
{events_txt}
"""

    print(f"  [small_corpus_agent] Running synthesis agent for case {case.case_id}")
    try:
        result = agent.invoke(
            {"messages": [{"role": "user", "content": user_prompt}]},
            config={"recursion_limit": MAX_AGENT_STEPS},
        )
        raw_text = _parse_draft_from_messages(result["messages"])
        if not raw_text:
            raise ValueError("No valid JSON output found from agent.")
            
        parsed = _extract_json_from_text(raw_text)
        draft = CaseDraft(case_id=case.case_id, **parsed)
        return draft
    except Exception as exc:
        print(f"  [small_corpus_agent] Agent synthesis failed: {exc}")
        # Return fallback draft
        return CaseDraft(
            case_id=case.case_id,
            narrative=f"Suspicious activity detected across {len(case.observation_ids)} observations.",
            key_findings=[o.summary for o in case.observations],
            incident_label="Suspicious Activity",
            candidate_techniques=[],
            affected_entities=case.entity_ids,
            iocs=[],
            confidence=0.5,
            timeline=[]
        )

def validate_draft(draft: CaseDraft, valid_event_ids: set[str]) -> CaseDraft:
    # 1. Strip any cited event_id not in valid_event_ids
    for ioc in draft.iocs:
        if "evidence" in ioc:
            ioc["evidence"] = [e for e in ioc["evidence"] if e in valid_event_ids]
    
    for tech in draft.candidate_techniques:
        if "evidence" in tech:
            tech["evidence"] = [e for e in tech["evidence"] if e in valid_event_ids]
            
    # 2. Validate MITRE technique IDs
    validated_techniques = []
    for tech in draft.candidate_techniques:
        tid = tech.get("technique_id", "").strip()
        kb_tech = get_technique(tid)
        if kb_tech:
            tech["name"] = kb_tech["name"]
            tech["tactic"] = kb_tech["tactics"][0] if kb_tech["tactics"] else "Unknown"
            validated_techniques.append(tech)
            
    draft.candidate_techniques = validated_techniques
    return draft

def llm_extract_observations(events: list[dict], existing_observations: list[Observation]) -> list[Observation]:
    """Fallback: LLM analyzes remaining events to find missed patterns."""
    user_prompt = "Review the following events and extract ONLY genuinely suspicious observations.\n"
    user_prompt += json.dumps(events[:50], indent=2, default=str)[:6000]
    
    messages = [
        {"role": "system", "content": (
            "You are a conservative cyber security analyst. You are reviewing events that automated "
            "detectors did NOT flag. Your job is to find ONLY genuinely suspicious patterns that the "
            "detectors missed.\n\n"
            "CRITICAL RULES — READ CAREFULLY:\n"
            "- Most enterprise logs are BENIGN. It is perfectly normal for users to fail a login once "
            "and then succeed. Do NOT flag this as brute force or password spraying.\n"
            "- Do NOT classify single failed logons (EventID 4625) as brute force or credential attacks. "
            "Brute force requires 5+ failures from the same source.\n"
            "- Do NOT flag normal admin commands (Get-Process, systeminfo, whoami) as reconnaissance "
            "unless they are part of a clearly malicious chain.\n"
            "- Do NOT flag routine logins (EventID 4624) from internal IPs as suspicious.\n"
            "- Do NOT flag security tools (EDR agents, AV scanners) accessing system processes.\n"
            "- If NOTHING looks genuinely suspicious, return an EMPTY array: []\n"
            "- Only extract patterns that show CLEAR malicious intent: lateral movement to unusual hosts, "
            "credential dumping, data exfiltration, C2 communication, etc.\n\n"
            "Output format: JSON array of objects with these keys:\n"
            "  - type: string (e.g. \"lateral_movement\", \"credential_access\")\n"
            "  - summary: string describing the observation\n"
            "  - event_ids: array of strings (log IDs like \"LOG001\")\n"
            "  - mitre_hint: a SINGLE string of the MITRE ATT&CK technique ID (e.g. \"T1021\"). "
            "Must be a single string, NOT an array.\n\n"
            "Example: [{\"type\": \"lateral_movement\", \"summary\": \"NTLM logon to DC-01 from "
            "compromised workstation\", \"event_ids\": [\"LOG006\"], \"mitre_hint\": \"T1021.002\"}]\n"
            "If nothing is suspicious, return: []"
        )},
        {"role": "user", "content": user_prompt}
    ]

    try:
        response = litellm.completion(
            model=LLM_MODEL,
            messages=messages,
            stream=False,
            temperature=0.2,
            timeout=600,
        )
        raw_text = response.choices[0].message.content
        match = re.search(r"\[.*\]", raw_text, re.DOTALL)
        if match:
            parsed = json.loads(match.group(0))
            new_obs = []
            import uuid
            for item in parsed:
                new_obs.append(Observation(
                    observation_id=f"obs-{uuid.uuid4().hex[:8]}",
                    type=item.get("type", "unknown_pattern"),
                    severity="medium",
                    confidence=0.6,
                    summary=item.get("summary", "LLM-detected anomaly"),
                    event_ids=item.get("event_ids", []),
                    entities=[],
                    time_from=datetime.now(timezone.utc).isoformat(),
                    time_to=datetime.now(timezone.utc).isoformat(),
                    mitre_hint=item.get("mitre_hint"),
                    detector="llm_fallback"
                ))
            return new_obs
    except Exception as e:
        print(f"  [small_corpus_agent] LLM fallback extraction failed: {e}")
        
    return []
