"""
Small-Corpus Pipeline Orchestrator
====================================
End-to-end orchestration that chains:
  observation extraction → case segmentation → synthesis → classification → playbook
"""

from services.small_corpus_models import HybridAnalysisResult, CaseDraft
from services.observation_extractors import (
    run_all_detectors,
    compute_coverage,
    segment_cases,
    extract_event_id,
    identify_benign_events,
)
from services.small_corpus_agent import cluster_case, detect_anomalies, validate_draft, llm_extract_observations
from services.threat_classifier import ES_CLUSTER_INDEX, run_threat_classification
from services.playbook_engine import generate_playbook_direct
from services.ecs_pipeline import get_es_client


def run_small_corpus_analysis(ecs_events: list[dict]) -> HybridAnalysisResult:
    """
    End-to-end small-corpus analysis pipeline.
    """
    print(f"\n  [small_corpus_pipeline] Starting small-corpus analysis on {len(ecs_events)} events")

    # ── 0. Identify benign/routine events ────────────────────────────────
    benign_ids = identify_benign_events(ecs_events)
    if benign_ids:
        print(f"  [small_corpus_pipeline] Identified {len(benign_ids)} benign events: {benign_ids}")

    # ── 1. Deterministic observation extraction ──────────────────────────
    observations = run_all_detectors(ecs_events)
    coverage = compute_coverage(observations, ecs_events, benign_ids=benign_ids)
    used_llm_fallback = False
    print(f"  [small_corpus_pipeline] Extracted {len(observations)} observations, coverage={coverage:.2f}")

    # ── 2. LLM Fallback if coverage < 30% ───────────────────────────────
    # Only feed genuinely uncovered events to the LLM, not benign ones
    if coverage < 0.30 and ecs_events:
        print(f"  [small_corpus_pipeline] Coverage too low ({coverage:.2f}), running LLM fallback…")
        covered_ids = set()
        for obs in observations:
            covered_ids.update(obs.event_ids)
        uncovered_events = [
            e for e in ecs_events
            if extract_event_id(e) not in covered_ids
            and extract_event_id(e) not in benign_ids
        ]
        print(f"  [small_corpus_pipeline] Passing {len(uncovered_events)} uncovered non-benign events to LLM")
        if uncovered_events:
            llm_obs = llm_extract_observations(uncovered_events, observations)
            if llm_obs:
                observations.extend(llm_obs)
                coverage = compute_coverage(observations, ecs_events, benign_ids=benign_ids)
                used_llm_fallback = True
                print(f"  [small_corpus_pipeline] After LLM fallback: {len(observations)} obs, coverage={coverage:.2f}")
        else:
            print(f"  [small_corpus_pipeline] No uncovered non-benign events — skipping LLM fallback")

    # ── 3. Case Segmentation ────────────────────────────────────────────
    cases = segment_cases(observations, ecs_events)
    print(f"  [small_corpus_pipeline] Segmented into {len(cases)} case(s)")

    # Build a lookup of event-ID → event for fast access
    all_event_ids_set = set()
    event_by_id: dict[str, dict] = {}
    for ev in ecs_events:
        eid = extract_event_id(ev)
        all_event_ids_set.add(eid)
        event_by_id[eid] = ev

    classifications = []
    synthetic_clusters_to_persist = []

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

    # ── 7. Generate consolidated playbook ────────────────────────────────
    print("  [small_corpus_pipeline] Generating playbook…")
    playbook_data = generate_playbook_direct(
        events=ecs_events,
        classifications=classifications,
        mitre_context=[
            c.get("primary_technique", {}) for c in classifications
            if isinstance(c, dict) and c.get("primary_technique")
        ],
    )

    if playbook_data and "error" not in playbook_data:
        playbook_data["caseId"] = "SC-" + "-".join([c.case_id[-4:] for c in cases])
    else:
        print(f"  [small_corpus_pipeline] Playbook generation issue: {playbook_data}")

    # ── 8. Persist synthetic clusters to ES ──────────────────────────────
    try:
        es = get_es_client()
        for cdoc in synthetic_clusters_to_persist:
            es.index(index=ES_CLUSTER_INDEX, id=cdoc["cluster_id"], document=cdoc)
        if synthetic_clusters_to_persist:
            es.indices.refresh(index=ES_CLUSTER_INDEX)
        print(f"  [small_corpus_pipeline] Persisted {len(synthetic_clusters_to_persist)} synthetic cluster(s) to ES")
    except Exception as e:
        print(f"  [small_corpus_pipeline] Failed to persist synthetic clusters: {e}")

    result = HybridAnalysisResult(
        strategy="small_corpus",
        total_records=len(ecs_events),
        total_observations=len(observations),
        observation_coverage=coverage,
        used_llm_fallback=used_llm_fallback,
        cases=cases,
        classifications=classifications,
        playbook=playbook_data or {},
    )

    print(f"  [small_corpus_pipeline] Pipeline complete: {len(observations)} obs, {len(cases)} cases, {len(classifications)} classifications")
    return result
