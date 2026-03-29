import json
import os
import re
from typing import Any
from datetime import datetime, timezone
import litellm

from services.small_corpus_models import CaseDraft, CandidateCase, Observation
from llm_config import LLM_MODEL, LLM_MAX_RETRIES

CLUSTER_SYSTEM_PROMPT = """You are a Senior SOC Analyst. Your ONLY job is to organize and summarize a pre-analyzed incident case.

You receive:
1. A timeline of security observations (already extracted by automated detectors)
2. The raw normalized events that support each observation

Your job is GROUPING and NARRATION only. Do NOT perform threat classification or anomaly detection.

Output ONLY valid JSON:
{
  "narrative": "A concise narrative of what happened in chronological order, referencing specific log IDs",
  "incident_label": "Short label like 'Business Email Compromise' or 'Lateral Movement Chain'",
  "timeline": [
    {"timestamp": "...", "log_id": "LOG001", "action": "Description of what happened", "actor": "user or process", "target": "target system or resource"}
  ]
}

Rules:
- Reference ONLY event IDs that appear in the provided events
- The narrative must reference specific observations and log IDs
- The timeline must cover ALL observations, ordered chronologically
- Do NOT classify threats or assign MITRE techniques
- Do NOT assess severity or confidence — just describe what happened
"""

ANOMALY_SYSTEM_PROMPT = """You are a Senior SOC Analyst performing anomaly assessment on a pre-clustered incident case.

You receive:
1. A narrative and timeline (already produced by a prior analysis step)
2. The security observations extracted by automated detectors
3. The raw normalized events

Your job is to assess what is anomalous, identify IOCs, and determine affected entities.

Output ONLY valid JSON:
{
  "key_findings": ["Finding 1 referencing LOG IDs", "Finding 2..."],
  "affected_entities": ["user.name::finance_mgr", "host.name::DC-01"],
  "iocs": [
    {"type": "IP", "value": "193.168.0.50", "note": "Suspicious external IP used for login", "evidence": ["LOG003"]}
  ],
  "confidence": 0.88
}

Rules:
- Reference ONLY event IDs that appear in the provided events
- Every IOC must cite at least one event ID as evidence
- confidence is your overall confidence that this cluster represents a real incident (0.0-1.0)
- affected_entities should use the format "field::value" (e.g. "user.name::admin", "source.ip::10.0.0.1")
- Do NOT classify threats or assign MITRE techniques — that is handled separately
"""

def _extract_json_from_text(text: str) -> dict:
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        return json.loads(match.group(1))

    match = re.search(r"\{.*\"narrative\".*\}", text, re.DOTALL)
    if match:
        return json.loads(match.group(0))

    return json.loads(text)

def cluster_case(case: CandidateCase, all_events: list[dict]) -> dict:
    """
    LLM Step 1: Cluster/narrate a case. Returns dict with narrative, incident_label, timeline.
    """
    from services.observation_extractors import extract_event_id

    events_by_id = {}
    for ev in all_events:
        eid = extract_event_id(ev)
        if eid:
            events_by_id[eid] = ev

    case_events = [events_by_id[eid] for eid in case.event_ids if eid in events_by_id]
    if not case_events:
        case_events = all_events

    observations_txt = "\n".join(
        [f"- [{o.time_from}] {o.type} (severity: {o.severity}): {o.summary} (Logs: {o.event_ids})"
         for o in case.observations]
    )
    events_txt = json.dumps(case_events, indent=2, default=str)[:8000]

    user_prompt = f"""=== OBSERVATIONS ===
{observations_txt}

=== RAW EVENTS (JSON) ===
{events_txt}
"""

    print(f"  [small_corpus_agent] Running clustering LLM for case {case.case_id}")
    try:
        response = litellm.completion(
            model=LLM_MODEL,
            messages=[
                {"role": "system", "content": CLUSTER_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            stream=False,
            temperature=0.2,
            timeout=600,
        )
        raw_text = response.choices[0].message.content
        parsed = _extract_json_from_text(raw_text)
        print(f"  [small_corpus_agent] Clustering complete for case {case.case_id}")
        return {
            "narrative": parsed.get("narrative", ""),
            "incident_label": parsed.get("incident_label", "Suspicious Activity"),
            "timeline": parsed.get("timeline", []),
        }
    except Exception as exc:
        print(f"  [small_corpus_agent] Clustering LLM failed: {exc}")
        return {
            "narrative": f"Suspicious activity detected across {len(case.observation_ids)} observations.",
            "incident_label": "Suspicious Activity",
            "timeline": [],
        }

def detect_anomalies(case: CandidateCase, cluster_output: dict, all_events: list[dict]) -> dict:
    """
    LLM Step 2: Anomaly detection on a clustered case.
    Returns dict with key_findings, affected_entities, iocs, confidence.
    """
    from services.observation_extractors import extract_event_id

    events_by_id = {}
    for ev in all_events:
        eid = extract_event_id(ev)
        if eid:
            events_by_id[eid] = ev

    case_events = [events_by_id[eid] for eid in case.event_ids if eid in events_by_id]
    if not case_events:
        case_events = all_events

    observations_txt = "\n".join(
        [f"- [{o.time_from}] {o.type} (severity: {o.severity}): {o.summary} (Logs: {o.event_ids})"
         for o in case.observations]
    )
    events_txt = json.dumps(case_events, indent=2, default=str)[:6000]

    user_prompt = f"""=== CLUSTER NARRATIVE ===
{cluster_output['narrative']}

=== INCIDENT LABEL ===
{cluster_output['incident_label']}

=== TIMELINE ===
{json.dumps(cluster_output['timeline'], indent=2, default=str)[:2000]}

=== OBSERVATIONS ===
{observations_txt}

=== RAW EVENTS (JSON) ===
{events_txt}
"""

    print(f"  [small_corpus_agent] Running anomaly detection LLM for case {case.case_id}")
    try:
        response = litellm.completion(
            model=LLM_MODEL,
            messages=[
                {"role": "system", "content": ANOMALY_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            stream=False,
            temperature=0.2,
            timeout=600,
        )
        raw_text = response.choices[0].message.content
        parsed = _extract_json_from_text(raw_text)
        print(f"  [small_corpus_agent] Anomaly detection complete for case {case.case_id}")
        return {
            "key_findings": parsed.get("key_findings", []),
            "affected_entities": parsed.get("affected_entities", case.entity_ids),
            "iocs": parsed.get("iocs", []),
            "confidence": float(parsed.get("confidence", 0.5)),
        }
    except Exception as exc:
        print(f"  [small_corpus_agent] Anomaly detection LLM failed: {exc}")
        return {
            "key_findings": [o.summary for o in case.observations],
            "affected_entities": case.entity_ids,
            "iocs": [],
            "confidence": 0.5,
        }

def validate_draft(draft: CaseDraft, valid_event_ids: set[str]) -> CaseDraft:
    """Validate IOC evidence references against known event IDs."""
    for ioc in draft.iocs:
        if "evidence" in ioc:
            ioc["evidence"] = [e for e in ioc["evidence"] if e in valid_event_ids]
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
