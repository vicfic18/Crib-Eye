# Split Synthesis Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split the monolithic `synthesize_case` agent into three discrete steps: LLM clustering, LLM anomaly detection, and existing MITRE agent classification.

**Architecture:** The current `synthesize_case` in `small_corpus_agent.py` does everything in one agent call (narrative, techniques, IOCs, etc.). We split it into: (1) a clustering LLM that outputs only narrative + timeline + incident_label, (2) an anomaly detection LLM that outputs key_findings + IOCs + affected_entities + confidence, and (3) the existing `run_threat_classification` from `threat_classifier.py` for MITRE classification. The `CaseDraft` model drops `candidate_techniques`.

**Tech Stack:** Python, litellm, LangGraph (existing agent), Pydantic models

---

### File Map

| File | Action | Responsibility |
|------|--------|----------------|
| `backend/services/small_corpus_models.py` | Modify | Remove `candidate_techniques` from `CaseDraft` |
| `backend/services/small_corpus_agent.py` | Modify | Replace `synthesize_case` with `cluster_case` + `detect_anomalies`, remove `validate_draft` MITRE logic, remove synthesis agent |
| `backend/services/small_corpus_pipeline.py` | Modify | Update per-case flow to call 3 steps sequentially |

---

### Task 1: Update `CaseDraft` model

**Files:**
- Modify: `backend/services/small_corpus_models.py:36-45`

- [ ] **Step 1: Remove `candidate_techniques` from `CaseDraft`**

In `backend/services/small_corpus_models.py`, change the `CaseDraft` class:

```python
class CaseDraft(BaseModel):
    case_id: str
    narrative: str
    key_findings: list[str]
    incident_label: str
    affected_entities: list[str]
    iocs: list[dict[str, Any]]
    confidence: float
    timeline: list[dict[str, Any]]
```

The only change is removing the line `candidate_techniques: list[dict[str, Any]]`.

- [ ] **Step 2: Commit**

```bash
git add backend/services/small_corpus_models.py
git commit -m "refactor: remove candidate_techniques from CaseDraft model"
```

---

### Task 2: Replace `synthesize_case` with `cluster_case` + `detect_anomalies`

**Files:**
- Modify: `backend/services/small_corpus_agent.py`

- [ ] **Step 1: Replace the SYNTHESIS_SYSTEM_PROMPT and synthesis agent with a clustering LLM prompt**

Remove the entire `SYNTHESIS_SYSTEM_PROMPT` (lines 23-64), `_build_synthesis_agent` (lines 66-83), `_get_synthesis_agent` (lines 85-90), and `synthesize_case` (lines 112-168).

Replace with two new functions. First, the clustering LLM:

```python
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
```

- [ ] **Step 2: Write the `cluster_case` function**

This replaces the old `synthesize_case`. It uses a direct `litellm.completion` call (same pattern as `llm_extract_observations`) instead of a LangGraph agent, since clustering doesn't need tool access:

```python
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
```

- [ ] **Step 3: Write the `detect_anomalies` function**

```python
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
```

- [ ] **Step 4: Update `validate_draft` to remove MITRE technique validation**

The function currently validates `candidate_techniques` against the MITRE KB. Since we removed that field, simplify it to only validate IOC evidence references:

```python
def validate_draft(draft: CaseDraft, valid_event_ids: set[str]) -> CaseDraft:
    """Validate IOC evidence references against known event IDs."""
    for ioc in draft.iocs:
        if "evidence" in ioc:
            ioc["evidence"] = [e for e in ioc["evidence"] if e in valid_event_ids]
    return draft
```

- [ ] **Step 5: Clean up imports and remove unused code**

At the top of `small_corpus_agent.py`, the file currently imports LangGraph agent building blocks and MITRE tools for the synthesis agent. Remove:
- `from langchain_ollama import ChatOllama`
- `from langgraph.prebuilt import create_react_agent`
- `from services.attack_kb import get_technique`
- `from services.agent_classifier import (search_techniques_by_keyword, get_technique_details, browse_techniques_by_tactic, inspect_subtechniques, _model_name, OLLAMA_BASE_URL, MAX_AGENT_STEPS)`

Keep:
- `import json, os, re`
- `from typing import Any`
- `from datetime import datetime, timezone`
- `import litellm`
- `from services.small_corpus_models import CaseDraft, CandidateCase, Observation`
- `from llm_config import LLM_MODEL, LLM_MAX_RETRIES`

Also remove:
- `_build_synthesis_agent()` function
- `_get_synthesis_agent()` function and the `_agent` global
- `_parse_draft_from_messages()` function (was only used by the synthesis agent)

Keep:
- `_extract_json_from_text()` — used by both new functions
- `llm_extract_observations()` — unchanged, still used for LLM fallback

- [ ] **Step 6: Commit**

```bash
git add backend/services/small_corpus_agent.py
git commit -m "refactor: split synthesize_case into cluster_case + detect_anomalies, remove MITRE from LLM"
```

---

### Task 3: Update the pipeline orchestrator

**Files:**
- Modify: `backend/services/small_corpus_pipeline.py`

- [ ] **Step 1: Update imports**

Change line 16 from:
```python
from services.small_corpus_agent import synthesize_case, validate_draft, llm_extract_observations
```
to:
```python
from services.small_corpus_agent import cluster_case, detect_anomalies, validate_draft, llm_extract_observations
```

- [ ] **Step 2: Replace the per-case logic (lines 77-121)**

Replace the current per-case block (steps 4-6: Synthesize -> Validate -> Classify) with the new 3-step flow:

```python
    # ── 4–6. Per-case: Cluster → Detect Anomalies → Classify ───────────────
    for case in cases:
        print(f"  [small_corpus_pipeline] Processing case {case.case_id} ({len(case.observations)} obs, {len(case.event_ids)} events)")

        # Collect the actual events belonging to this case
        case_events = [event_by_id[eid] for eid in case.event_ids if eid in event_by_id]
        if not case_events:
            case_events = ecs_events

        # 4a. Cluster (LLM #1) — narrative, timeline, incident_label
        cluster_output = cluster_case(case, ecs_events)

        # 4b. Detect anomalies (LLM #2) — key_findings, IOCs, entities, confidence
        anomaly_output = detect_anomalies(case, cluster_output, ecs_events)

        # 4c. Assemble CaseDraft and validate
        draft = CaseDraft(
            case_id=case.case_id,
            narrative=cluster_output["narrative"],
            incident_label=cluster_output["incident_label"],
            timeline=cluster_output["timeline"],
            key_findings=anomaly_output["key_findings"],
            affected_entities=anomaly_output["affected_entities"],
            iocs=anomaly_output["iocs"],
            confidence=anomaly_output["confidence"],
        )
        valid_draft = validate_draft(draft, all_event_ids_set)

        # 5. Build synthetic cluster doc for MITRE agent
        cluster_doc = {
            "cluster_id": case.case_id,
            "created_at": case.time_from,
            "time_from": case.time_from,
            "time_to": case.time_to,
            "entity_ids": case.entity_ids,
            "anomaly_ids": case.observation_ids,
            "anomaly_score": valid_draft.confidence,
            "confidence_score": valid_draft.confidence,
            "confidence_percentile": f"{int(valid_draft.confidence * 100)}%",
            "coherence_score": 1.0,
            "temporal_score": 1.0,
            "entity_overlap_score": 1.0,
            "detected_tactics": [],
            "features": {},
            "source_strategy": "small_corpus",
        }
        synthetic_clusters_to_persist.append(cluster_doc)

        # 6. MITRE classification via existing agent
        try:
            class_result = run_threat_classification(
                cluster_id=case.case_id,
                cluster_doc=cluster_doc,
                events=case_events,
            )
            classifications.append(class_result)
            print(f"  [small_corpus_pipeline] Classification for {case.case_id}: success={class_result.get('success')}")
        except Exception as e:
            print(f"  [small_corpus_pipeline] Threat classification error for {case.case_id}: {e}")
```

- [ ] **Step 3: Add `CaseDraft` to imports**

Add `CaseDraft` to the imports from `small_corpus_models` at the top of the file. Change line 8:

```python
from services.small_corpus_models import HybridAnalysisResult, CaseDraft
```

- [ ] **Step 4: Commit**

```bash
git add backend/services/small_corpus_pipeline.py
git commit -m "refactor: wire 3-step pipeline (cluster -> anomaly -> MITRE agent)"
```

---

### Task 4: Smoke test

- [ ] **Step 1: Verify imports resolve**

```bash
cd /Users/vpranav/Desktop/Dev/Barclays\ final/Crib-Eye/backend && python -c "
from services.small_corpus_models import CaseDraft, CandidateCase, Observation, HybridAnalysisResult
from services.small_corpus_agent import cluster_case, detect_anomalies, validate_draft, llm_extract_observations
from services.small_corpus_pipeline import run_small_corpus_analysis
print('All imports OK')
print('CaseDraft fields:', list(CaseDraft.model_fields.keys()))
"
```

Expected output:
```
All imports OK
CaseDraft fields: ['case_id', 'narrative', 'key_findings', 'incident_label', 'affected_entities', 'iocs', 'confidence', 'timeline']
```

`candidate_techniques` should NOT appear in the fields list.

- [ ] **Step 2: Commit if any fixes were needed**

```bash
git add -u
git commit -m "fix: resolve import/syntax issues from pipeline split"
```
