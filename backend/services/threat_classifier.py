"""
Threat Classifier Service
=========================
Scores anomaly clusters against the local MITRE ATT&CK knowledge base
using generalized keyword-IDF overlap with generic priors (tactic order,
data-source compatibility).

No curated rules.  No hand-authored per-technique mappings.
Scoring is uniform across all 691 techniques.

The output enriches ECS events with threat.* fields and stores
classification results in Elasticsearch.
"""

import json
import math
import os
import re
from datetime import datetime, timezone
from typing import Any

import litellm
from elasticsearch import Elasticsearch

from llm_config import LLM_MODEL, LLM_BASE_URL, LLM_MAX_RETRIES
from services.ecs_pipeline import (
    get_es_client,
    _extract_json_from_text,
)
from llm_config import (
    LLM_MODEL as OLLAMA_MODEL,
    LLM_BASE_URL as OLLAMA_BASE_URL,
    LLM_MAX_RETRIES,
)
from services.attack_kb import (
    get_technique,
    score_candidates_by_keywords,
    get_sequences_for_technique,
    compute_datasource_bonus,
)


# ── Configuration ────────────────────────────────────────────────────────────

MIN_SCORE = float(os.environ.get("MIN_SCORE", "0.10"))
LLM_FALLBACK_THRESHOLD = float(os.environ.get("LLM_FALLBACK_THRESHOLD", "0.30"))
MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "30"))
MAX_RESULTS = int(os.environ.get("MAX_RESULTS", "5"))
ES_CLUSTER_INDEX = os.environ.get("ES_CLUSTER_INDEX", "ecs-clusters")
ES_CLASSIFY_INDEX = os.environ.get("ES_CLASSIFY_INDEX", "ecs-classifications")
ES_LOG_INDEX = os.environ.get("ES_LOG_INDEX", "ecs-logs")

# Generic prior weights
KILL_CHAIN_WEIGHT = float(os.environ.get("KILL_CHAIN_WEIGHT", "0.15"))
TEMPORAL_WEIGHT = float(os.environ.get("TEMPORAL_WEIGHT", "0.10"))
DATASOURCE_WEIGHT = float(os.environ.get("DATASOURCE_WEIGHT", "0.15"))


# ── 1. Extract keywords from events ─────────────────────────────────────────


def _safe_get(doc: dict, dotted_key: str, default=None):
    """Safely traverse nested dicts with a dotted key path."""
    parts = dotted_key.split(".")
    current = doc
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return default
        if current is None:
            return default
    return current


def extract_event_keywords(events: list[dict]) -> tuple[list[str], set[str]]:
    """
    Extract keyword tokens from events for IDF matching,
    and track which ECS field paths are present (for data-source priors).

    Returns (keywords, field_names).
    """
    keywords: set[str] = set()
    field_names: set[str] = set()

    for evt in events:
        # Process names — highly specific
        proc = _safe_get(evt, "process.name") or ""
        if proc:
            field_names.add("process.name")
            keywords.add(proc.lower().replace(".exe", ""))
            keywords.add(proc.lower())

        # Parent process
        parent = _safe_get(evt, "process.parent.name") or ""
        if parent:
            keywords.add(parent.lower().replace(".exe", ""))

        # Command line & arguments
        cmd = _safe_get(evt, "process.command_line") or ""
        if not cmd:
            args = _safe_get(evt, "process.args") or []
            if args and isinstance(args, list):
                cmd = " ".join(str(a) for a in args)
        if cmd:
            field_names.add("process.command_line")
            # Extract alphanumeric sequences length >= 3
            tokens = re.findall(r"[a-z0-9][a-z0-9_-]{2,}", cmd.lower())
            keywords.update(tokens)

        # Event action, reason, outcome
        for field in ["event.action", "event.outcome", "event.reason"]:
            val = _safe_get(evt, field) or ""
            if val:
                field_names.add(field)
                # camelCase split: "CreateAccessKey" → ["create", "access", "key"]
                parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)", str(val))
                keywords.update(p.lower() for p in parts if len(p) > 2)
                keywords.add(str(val).lower())

        # Raw message or original log text
        msg = _safe_get(evt, "message") or _safe_get(evt, "event.original") or ""
        if msg:
            tokens = re.findall(r"[a-z][a-z0-9_-]{2,}", str(msg).lower())
            keywords.update(tokens)

        # Network
        if _safe_get(evt, "source.ip"):
            field_names.add("source.ip")
        if _safe_get(evt, "destination.ip"):
            field_names.add("destination.ip")
        if _safe_get(evt, "destination.bytes"):
            field_names.add("destination.bytes")

        protocol = _safe_get(evt, "network.protocol") or ""
        if protocol:
            keywords.add(protocol.lower())
        transport = _safe_get(evt, "network.transport") or ""
        if transport:
            keywords.add(transport.lower())

        # DNS
        dns_name = _safe_get(evt, "dns.question.name") or ""
        if dns_name:
            field_names.add("dns.question.name")
            parts = dns_name.lower().split('.')
            keywords.update(p for p in parts if len(p) > 2)
            keywords.add("dns")

        # File
        fpath = _safe_get(evt, "file.path") or _safe_get(evt, "file.name") or ""
        if fpath:
            field_names.add("file.path")
            parts = re.findall(r"[a-z0-9][a-z0-9_-]{2,}", fpath.lower())
            keywords.update(parts)
            
        # Registry
        reg = _safe_get(evt, "registry.key") or _safe_get(evt, "registry.path") or ""
        if reg:
            field_names.add("registry.key")
            parts = re.findall(r"[a-z0-9][a-z0-9_-]{2,}", reg.lower())
            keywords.update(parts)

        # User
        user = _safe_get(evt, "user.name") or ""
        if user:
            field_names.add("user.name")
            if len(user) > 2:
                keywords.add(user.lower())

        # Cloud
        if _safe_get(evt, "cloud.region"):
            field_names.add("cloud.region")
            keywords.add("cloud")
        if _safe_get(evt, "cloud.account.id"):
            field_names.add("cloud.account.id")
            keywords.add("cloud")

        # Event provider
        provider = _safe_get(evt, "event.provider") or ""
        if provider:
            keywords.add(provider.lower())

    return list(keywords), field_names


# ── 2. Fetch cluster and events from Elasticsearch ──────────────────────────


def fetch_cluster(es: Elasticsearch, cluster_id: str) -> dict | None:
    """Fetch a cluster document from ecs-clusters by _id."""
    try:
        resp = es.get(index=ES_CLUSTER_INDEX, id=cluster_id)
        return resp["_source"]
    except Exception:
        return None


def fetch_cluster_events(
    es: Elasticsearch,
    entity_ids: list[str],
    time_from: str,
    time_to: str,
    max_docs: int = 5_000,
) -> list[dict]:
    """Fetch ECS events belonging to entities in the cluster."""
    should_clauses = []
    for eid in entity_ids:
        if "::" not in eid:
            continue
        field, value = eid.split("::", 1)
        should_clauses.append({"match_phrase": {field: value}})

    if not should_clauses:
        return []

    query = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": time_from, "lte": time_to}}},
            ],
            "should": should_clauses,
            "minimum_should_match": 1,
        }
    }

    docs: list[dict] = []
    try:
        resp = es.search(
            index=ES_LOG_INDEX,
            query=query,
            size=min(max_docs, 1000),
            sort=[{"@timestamp": "asc"}],
            scroll="2m",
        )
        scroll_id = resp.get("_scroll_id")
        hits = resp["hits"]["hits"]
        for hit in hits:
            doc = hit["_source"]
            doc["_id"] = hit["_id"]
            docs.append(doc)

        while hits and len(docs) < max_docs:
            resp = es.scroll(scroll_id=scroll_id, scroll="2m")
            hits = resp["hits"]["hits"]
            for hit in hits:
                doc = hit["_source"]
                doc["_id"] = hit["_id"]
                docs.append(doc)

        if scroll_id:
            try:
                es.clear_scroll(scroll_id=scroll_id)
            except Exception:
                pass
    except Exception as exc:
        print(f"  [threat_classifier] Event fetch error: {exc}")

    print(f"  [threat_classifier] Fetched {len(docs)} events for cluster")
    return docs


# ── 3. Scoring engine ───────────────────────────────────────────────────────


def score_all_candidates(
    event_keywords: list[str],
    event_fields: set[str],
    cluster: dict | None = None,
) -> list[dict]:
    """
    Score techniques using:
    1. Keyword-IDF overlap (primary signal)
    2. Data-source compatibility bonus (generic prior)
    3. Tactic sequence bonus (generic prior)
    4. Kill-chain coherence + temporal score (from cluster)

    Returns results sorted by raw_score descending.
    """
    # ── Step 1: Get candidates scored by keyword IDF ─────────────────────

    candidates = score_candidates_by_keywords(event_keywords, limit=MAX_CANDIDATES)

    if not candidates:
        return []

    print(f"  [threat_classifier] {len(candidates)} candidates from keyword IDF")

    # ── Step 2: Apply generic priors ─────────────────────────────────────

    cluster_tactics = cluster.get("detected_tactics", []) if cluster else []
    # Context bonus requires real evidence:
    # - Kill-chain bonus only applies when tactics have been detected (not all "unknown")
    # - Temporal bonus only applies for multi-anomaly clusters with real temporal scores
    anomaly_ids = cluster.get("anomaly_ids", []) if cluster else []
    is_singleton = len(anomaly_ids) <= 1
    has_real_tactics = bool(cluster_tactics)
    kill_chain = (
        (cluster.get("coherence_score", 0.0) if cluster else 0.0)
        if (not is_singleton and has_real_tactics)
        else 0.0
    )
    temporal = (
        (cluster.get("temporal_score", 0.0) if cluster else 0.0)
        if not is_singleton
        else 0.0
    )

    results = []
    for tech in candidates:
        keyword_score = tech["keyword_score"]

        # Data-source compatibility bonus
        ds_bonus = compute_datasource_bonus(tech, event_fields)

        # Tactic sequence bonus
        seq_bonus = 0.0
        if cluster_tactics:
            sequences = get_sequences_for_technique(tech["technique_id"])
            for seq in sequences:
                if seq["prior_tactic"] in cluster_tactics:
                    seq_bonus = seq["bonus"]
                    break

        # Cluster context bonuses
        context_bonus = kill_chain * KILL_CHAIN_WEIGHT + temporal * TEMPORAL_WEIGHT

        raw_score = keyword_score + ds_bonus + seq_bonus + context_bonus
        confidence = min(raw_score, 1.0)

        if confidence < MIN_SCORE:
            continue

        results.append(
            {
                "technique_id": tech["technique_id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
                "tactic_phases": tech["tactic_phases"],
                "score": round(confidence, 4),
                "raw_score": round(raw_score, 4),
                "keyword_score": round(keyword_score, 4),
                "ds_bonus": round(ds_bonus, 4),
                "seq_bonus": round(seq_bonus, 4),
                "context_bonus": round(context_bonus, 4),
                "matched_keywords": tech["matched_keywords"],
                "match_count": tech["match_count"],
                "is_subtechnique": tech.get("is_subtechnique", False),
                "method": "idf",
            }
        )

    # ── Step 3: Sort, deduplicate, and normalize ──────────────────────────

    # Sort by raw_score, prefer sub-techniques on ties
    results.sort(
        key=lambda x: (x["raw_score"], 1 if x["is_subtechnique"] else 0),
        reverse=True,
    )

    # Deduplicate: drop parent if sub-technique scored within 10%
    filtered: list[dict] = []
    accepted_subs: set[str] = set()

    for r in results:
        tid = r["technique_id"]
        if "." in tid:
            parent = tid.split(".")[0]
            accepted_subs.add(parent)
            filtered.append(r)
        else:
            if tid in accepted_subs:
                sub_scores = [
                    f["raw_score"]
                    for f in filtered
                    if f["technique_id"].startswith(tid + ".")
                ]
                if sub_scores and max(sub_scores) >= r["raw_score"] * 0.9:
                    continue
            filtered.append(r)

    # Compute meaningful absolute confidence using logistic scaling.
    # raw_score is the sum of IDF weights + bonuses (unbounded).
    # Map it to [0, 1] with a logistic curve centered at 1.0 (to avoid saturation)
    # Steepness 3.0 allows raw scores of 1.7 to map to ~90% and 2.5 to ~98%
    top = filtered[:MAX_RESULTS]
    for r in top:
        r["score"] = round(1.0 / (1.0 + math.exp(-3.0 * (r["raw_score"] - 1.0))), 4)

    return top


# ── 4. LLM fallback classifier ──────────────────────────────────────────────


CLASSIFY_SYSTEM_PROMPT = """You are a cybersecurity threat analyst.
Given a set of anomalous security events from a correlated incident cluster,
identify the most likely MITRE ATT&CK technique(s) being used.

You must output ONLY a valid JSON object with this structure:
{
  "techniques": [
    {
      "technique_id": "T1059.001",
      "name": "PowerShell",
      "tactic": "Execution",
      "confidence": 0.85,
      "explanation": "Why this technique matches the evidence"
    }
  ]
}

Rules:
- Output valid JSON only. No prose. No markdown. No code fences.
- Use real MITRE ATT&CK technique IDs.
- Confidence must be 0.0 to 1.0.
- Return at most 3 techniques.
- Base your analysis on the observable evidence, not speculation.
"""


def _build_llm_classify_prompt(
    cluster: dict,
    events: list[dict],
) -> str:
    """Build the user prompt for LLM classification."""
    cluster_summary = {
        "cluster_id": cluster.get("cluster_id", "unknown"),
        "anomaly_score": cluster.get("anomaly_score", 0),
        "coherence_score": cluster.get("coherence_score", 0),
        "entity_ids": cluster.get("entity_ids", []),
    }

    sampled_events = []
    for evt in events[:10]:
        trimmed = {}
        for key in (
            "@timestamp",
            "event",
            "process",
            "user",
            "source",
            "destination",
            "network",
            "file",
            "dns",
            "cloud",
        ):
            val = evt.get(key)
            if val:
                trimmed[key] = val
        sampled_events.append(trimmed)

    return json.dumps(
        {
            "cluster": cluster_summary,
            "sample_events": sampled_events,
        },
        indent=2,
        default=str,
    )


def llm_classify(
    cluster: dict,
    events: list[dict],
) -> list[dict]:
    """
    Call Ollama/litellm to classify when keyword scoring is too low.
    Returns a list of technique matches.
    """
    user_prompt = _build_llm_classify_prompt(cluster, events)

    for attempt in range(1, LLM_MAX_RETRIES + 1):
        try:
            response = litellm.completion(
                model=LLM_MODEL,
                api_base=LLM_BASE_URL,
                messages=[
                    {"role": "system", "content": CLASSIFY_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                stream=False,
                temperature=0,
            )
            raw_text = response.choices[0].message.content
            parsed = _extract_json_from_text(raw_text)

            results = []
            for tech in parsed.get("techniques", []):
                results.append(
                    {
                        "technique_id": tech.get("technique_id", ""),
                        "name": tech.get("name", ""),
                        "tactics": [tech.get("tactic", "")],
                        "tactic_phases": [],
                        "score": round(float(tech.get("confidence", 0.5)), 4),
                        "raw_score": round(float(tech.get("confidence", 0.5)), 4),
                        "keyword_score": 0.0,
                        "ds_bonus": 0.0,
                        "seq_bonus": 0.0,
                        "context_bonus": 0.0,
                        "matched_keywords": [],
                        "match_count": 0,
                        "is_subtechnique": "." in tech.get("technique_id", ""),
                        "method": "llm",
                        "explanation": tech.get("explanation", ""),
                    }
                )

            print(f"  [threat_classifier] LLM returned {len(results)} techniques")
            return results

        except (json.JSONDecodeError, ValueError) as exc:
            print(f"  [threat_classifier] LLM attempt {attempt} parse error: {exc}")
        except Exception as exc:
            print(f"  [threat_classifier] LLM call failed: {exc}")
            break

    print("  [threat_classifier] LLM fallback failed, returning empty results")
    return []


# ── 5. ECS enrichment ───────────────────────────────────────────────────────


def enrich_events(
    events: list[dict],
    classifications: list[dict],
    cluster_id: str,
) -> list[dict]:
    """Stamp threat.* ECS fields onto each event."""
    if not classifications:
        return events

    primary = classifications[0]

    threat_block = {
        "technique": {
            "id": [c["technique_id"] for c in classifications],
            "name": [c["name"] for c in classifications],
        },
        "tactic": {
            "name": primary["tactics"],
        },
        "classifier": {
            "confidence": primary["score"],
            "method": primary["method"],
            "cluster_id": cluster_id,
        },
    }

    for evt in events:
        evt["threat"] = threat_block

    return events


# ── 6. Store classification results ─────────────────────────────────────────


def _ensure_classify_index(es: Elasticsearch, index: str = ES_CLASSIFY_INDEX):
    """Create the classifications index if it doesn't exist."""
    if es.indices.exists(index=index):
        return

    es.indices.create(
        index=index,
        body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {
                "properties": {
                    "cluster_id": {"type": "keyword"},
                    "classified_at": {"type": "date"},
                    "method": {"type": "keyword"},
                    "primary_technique_id": {"type": "keyword"},
                    "primary_technique_name": {"type": "text"},
                    "primary_tactic": {"type": "keyword"},
                    "primary_score": {"type": "float"},
                    "all_techniques": {"type": "object", "enabled": True},
                    "matched_keywords": {"type": "keyword"},
                    "supporting_event_ids": {"type": "keyword"},
                    "explanation": {"type": "text"},
                    "enriched_event_count": {"type": "integer"},
                }
            },
        },
    )
    print(f"  [threat_classifier] Created index '{index}'")


def store_classification_es(
    es: Elasticsearch,
    cluster_id: str,
    classifications: list[dict],
    enriched_events: list[dict],
) -> bool:
    """Store the classification result in Elasticsearch."""
    _ensure_classify_index(es)

    if not classifications:
        return False

    primary = classifications[0]
    now_iso = datetime.now(timezone.utc).isoformat()

    event_ids = [
        evt.get("_id", evt.get("event", {}).get("id", ""))
        for evt in enriched_events
        if evt.get("_id") or evt.get("event", {}).get("id")
    ]

    doc = {
        "cluster_id": cluster_id,
        "classified_at": now_iso,
        "method": primary["method"],
        "primary_technique_id": primary["technique_id"],
        "primary_technique_name": primary["name"],
        "primary_tactic": primary["tactics"][0] if primary["tactics"] else "",
        "primary_score": primary["score"],
        "all_techniques": [
            {
                "technique_id": c["technique_id"],
                "name": c["name"],
                "tactic": c["tactics"][0] if c["tactics"] else "",
                "score": c["score"],
                "method": c["method"],
                "matched_keywords": c["matched_keywords"][:20],
            }
            for c in classifications
        ],
        "matched_keywords": primary["matched_keywords"][:30],
        "supporting_event_ids": event_ids[:50],
        "explanation": _generate_explanation(primary, classifications),
        "enriched_event_count": len(enriched_events),
    }

    es.index(index=ES_CLASSIFY_INDEX, id=cluster_id, document=doc)
    print(f"  [threat_classifier] Stored classification for cluster {cluster_id}")
    return True


def _generate_explanation(primary: dict, all_results: list[dict]) -> str:
    """Generate a human-readable explanation."""
    parts = [
        f"Primary technique: {primary['technique_id']} — {primary['name']} "
        f"({', '.join(primary['tactics'])}) with confidence {primary['score']:.2f}."
    ]

    if primary["matched_keywords"]:
        top_kw = primary["matched_keywords"][:10]
        parts.append(f"Matched keywords: {', '.join(top_kw)}.")

    if primary.get("explanation"):
        parts.append(primary["explanation"])

    if len(all_results) > 1:
        secondary = [f"{r['technique_id']} ({r['score']:.2f})" for r in all_results[1:]]
        parts.append(f"Secondary techniques: {', '.join(secondary)}.")

    return " ".join(parts)


# ── 7. Orchestrator ─────────────────────────────────────────────────────────


def run_threat_classification(
    cluster_id: str,
    cluster_doc: dict | None = None,
    events: list[dict] | None = None,
    es: Elasticsearch | None = None,
) -> dict[str, Any]:
    """
    End-to-end classification pipeline:
    1. Fetch cluster (or use provided)
    2. Fetch events (or use provided)
    3. Extract keywords from events
    4. Score by keyword-IDF overlap + generic priors
    5. LLM fallback if top score < threshold
    6. Enrich events with threat.* fields
    7. Store results

    Returns a summary dict suitable for API responses.
    """
    if es is None:
        es = get_es_client()

    # ── Step 1: Get cluster ──────────────────────────────────────────────

    cluster = cluster_doc
    if cluster is None:
        cluster = fetch_cluster(es, cluster_id)
    if cluster is None:
        return {
            "success": False,
            "error": f"Cluster '{cluster_id}' not found in {ES_CLUSTER_INDEX}",
        }

    cluster.setdefault("cluster_id", cluster_id)
    print(f"  [threat_classifier] Processing cluster '{cluster_id}'")

    # ── Step 2: Get events ───────────────────────────────────────────────

    cluster_events = events
    if cluster_events is None:
        entity_ids = cluster.get("entity_ids", [])
        time_from = cluster.get("time_from", "")
        time_to = cluster.get("time_to", "")
        if entity_ids and time_from and time_to:
            cluster_events = fetch_cluster_events(es, entity_ids, time_from, time_to)
        else:
            cluster_events = []

    if not cluster_events:
        return {
            "success": False,
            "error": "No events found for cluster entities/timerange",
            "cluster_id": cluster_id,
        }

    # ── Step 3: Extract keywords ─────────────────────────────────────────

    event_keywords, event_fields = extract_event_keywords(cluster_events)
    print(
        f"  [threat_classifier] Extracted {len(event_keywords)} keywords "
        f"from {len(cluster_events)} events"
    )

    # ── Step 4: Score candidates ─────────────────────────────────────────

    results = score_all_candidates(event_keywords, event_fields, cluster)
    method = "idf"

    # ── Step 5: LLM fallback ─────────────────────────────────────────────

    top_score = results[0]["raw_score"] if results else 0.0
    if top_score < LLM_FALLBACK_THRESHOLD:
        print(
            f"  [threat_classifier] Top IDF score {top_score:.2f} "
            f"< threshold {LLM_FALLBACK_THRESHOLD}, triggering LLM fallback"
        )
        llm_results = llm_classify(cluster, cluster_events)
        if llm_results:
            results = llm_results
            method = "llm"

    if not results:
        return {
            "success": True,
            "cluster_id": cluster_id,
            "message": "No ATT&CK techniques matched with sufficient confidence",
            "techniques_matched": 0,
        }

    # ── Step 6: Enrich events ────────────────────────────────────────────

    enriched_events = enrich_events(cluster_events, results, cluster_id)

    # ── Step 7: Store results ────────────────────────────────────────────

    stored_es = False
    try:
        stored_es = store_classification_es(es, cluster_id, results, enriched_events)
    except Exception as exc:
        print(f"  [threat_classifier] ES storage error: {exc}")

    primary = results[0]
    return {
        "success": True,
        "cluster_id": cluster_id,
        "method": method,
        "primary_technique": {
            "technique_id": primary["technique_id"],
            "name": primary["name"],
            "tactic": primary["tactics"][0] if primary["tactics"] else "",
            "confidence": primary["score"],
        },
        "secondary_techniques": [
            {
                "technique_id": r["technique_id"],
                "name": r["name"],
                "tactic": r["tactics"][0] if r["tactics"] else "",
                "confidence": r["score"],
            }
            for r in results[1:]
        ],
        "matched_keywords": primary["matched_keywords"][:15],
        "events_enriched": len(enriched_events),
        "stored_es": stored_es,
    }
