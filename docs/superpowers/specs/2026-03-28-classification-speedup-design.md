# Classification Pipeline Speedup: Pre-Enrichment + Parallelization

**Date:** 2026-03-28
**Status:** Approved
**Scope:** Agent classification loop only (not ingest, feature extraction, or anomaly detection)

## Problem

The batch classification endpoint processes clusters serially. Each cluster runs a LangGraph ReAct agent that makes 6-10 synchronous LLM round-trips to an Ollama cloud endpoint. For N clusters, wall time is N x (30-60s) = minutes to hours. This doesn't scale to GB-scale log volumes that produce hundreds of anomaly clusters.

Secondary issue: the agent sometimes fails to produce valid JSON (observed with `cl_anomaly-3`), causing silent classification failures.

## Solution: Pre-Enrichment + Parallelization (Approach A)

Two complementary optimizations:

1. **Pre-enrichment:** Before the agent runs, pre-compute MITRE ATT&CK candidate techniques using the existing keyword-IDF scorer (`score_candidates_by_keywords`). Inject candidates with full descriptions into the agent prompt so it confirms/refines rather than discovers. Reduces agent rounds from 6-10 to 1-3.

2. **Parallelization:** Replace the serial batch loop with `asyncio.gather()` + semaphore. All clusters classify concurrently against Ollama cloud.

**Expected speedup:** 10-30x (concurrency x fewer rounds).

## Architecture

### Pre-Enrichment Layer

New function `pre_enrich_cluster()` in `threat_classifier.py`.

**Input:** cluster events (list of ECS docs)
**Output:** structured text block with top 5 candidate techniques

**Steps:**
1. Extract keywords from events — action names, provider names, label keys. Dedupe, lowercase, filter tokens >2 chars.
2. Call `score_candidates_by_keywords(keywords, limit=5)` — single SQLite query, ~1ms.
3. Fetch full technique details for top 5 via `get_technique()` — parallelized with `ThreadPoolExecutor(max_workers=5)`.
4. Compute `compute_datasource_bonus()` for each candidate against event field names.
5. Format as a `=== PRE-ANALYSIS: CANDIDATE TECHNIQUES ===` text block:
   - For each candidate: technique ID, name, tactics, IDF score, data source bonus, matched keywords, description (truncated to ~500 chars).

### Parallelization (3 levels)

#### Level 1: Across Clusters (Batch Endpoint)

In `classify.py`, replace the serial `for` loop:

```python
semaphore = asyncio.Semaphore(MAX_CONCURRENT_CLASSIFICATIONS)  # default 10

async def classify_one(cid):
    async with semaphore:
        return await asyncio.to_thread(run_threat_classification, cluster_id=cid)

results = await asyncio.gather(*[classify_one(cid) for cid in req.cluster_ids])
```

`asyncio.to_thread` is required because `run_threat_classification` is synchronous (ES + LangGraph). The semaphore caps concurrency to avoid overwhelming Ollama or ES.

#### Level 2: Within Pre-Enrichment

After `score_candidates_by_keywords()` returns top 5 candidates, fetch full details in parallel:

```python
with ThreadPoolExecutor(max_workers=5) as pool:
    details = list(pool.map(get_technique, [c["technique_id"] for c in candidates]))
```

#### Level 3: Within Orchestrator

In `run_threat_classification()`, the cluster doc fetch and event fetch are sequential (events depend on cluster's entity_ids and time bounds). Pre-enrichment runs immediately after events are fetched, before the agent. No additional parallelism at this level — the gains come from Level 1 (across clusters) and Level 2 (within pre-enrichment).

### Modified Agent Prompt

The system prompt in `agent_classifier.py` changes from "discover techniques" to "verify and refine pre-computed candidates."

**Updated workflow instructions:**
```
WORKFLOW:
1. Review the pre-analysis candidates — these were computed by keyword-IDF scoring
2. For each candidate, assess whether the event evidence actually supports it
3. If a candidate clearly doesn't fit, drop it. If it fits, assign confidence.
4. If you suspect a technique the pre-analysis MISSED, use tools to search for it
5. Check sub-techniques only if a parent technique matches and specificity matters
6. Return your final JSON classification
```

The event summary function `summarize_events_for_agent()` gains a new parameter `pre_analysis: str` that gets appended after the existing event/cluster sections.

**`MAX_AGENT_STEPS` reduced from 30 to 15** — the agent shouldn't need more than a few tool calls with pre-enrichment.

### JSON Retry Fallback

When the agent fails to produce valid JSON (the `cl_anomaly-3` failure case):

1. Agent runs normally (up to 15 steps)
2. If no valid JSON found in messages: make one single-shot LLM call with pre-analysis candidates + a strict "return JSON only, no tool calls" prompt
3. If that also fails: return an empty classification with an error logged (same as current behavior)

This adds at most 1 extra LLM call in failure cases, not in the happy path.

## Configuration

```python
# New
MAX_CONCURRENT_CLASSIFICATIONS = int(os.environ.get("MAX_CONCURRENT_CLASSIFICATIONS", "10"))
PRE_ENRICH_TOP_K = int(os.environ.get("PRE_ENRICH_TOP_K", "5"))

# Changed
MAX_AGENT_STEPS = 15  # was 30
```

## Files Changed

| File | Changes |
|------|---------|
| `backend/services/threat_classifier.py` | Add `pre_enrich_cluster()`. Modify `run_threat_classification()` to call pre-enrichment and parallelize event fetch + candidate prep. |
| `backend/services/agent_classifier.py` | Update `AGENT_SYSTEM_PROMPT`. Modify `summarize_events_for_agent()` to accept and include pre-analysis block. Add JSON retry fallback. Reduce `MAX_AGENT_STEPS` to 15. |
| `backend/api/classify.py` | Replace serial loop with `asyncio.gather()` + semaphore. Add `MAX_CONCURRENT_CLASSIFICATIONS` config. |
| `backend/services/attack_kb.py` | No changes. |

## What Is NOT Changing

- Ingest pipeline (`ecs_pipeline.py`)
- Feature extraction (`feature_extraction.py`)
- Anomaly detection (`anomaly_detection.py`)
- Correlation engine (`correlation.py`)
- Graph service (`graph_service.py`)
- ES index schemas — classification output format is identical
- Agent tools — all 4 tools remain available

## Testing

1. **Smoke test:** Run `/classify/batch` with the same 5 clusters from existing logs. Compare technique IDs and confidence scores against current output to verify quality is maintained.
2. **Speed test:** Time the batch endpoint before and after. Target: 10-30x wall-time reduction.
3. **Failure test:** Verify the JSON retry fallback works by checking the `cl_anomaly-3` case (or similar) no longer silently fails.
