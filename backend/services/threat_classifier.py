"""
Threat Classifier Service
=========================
Classifies anomaly clusters against the MITRE ATT&CK knowledge base
using a LangGraph ReAct agent that actively queries the ATT&CK database
to ground its classification in real technique descriptions.

The output enriches ECS events with threat.* fields and stores
classification results in Elasticsearch.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any

from elasticsearch import Elasticsearch

from services.ecs_pipeline import get_es_client
from services.agent_classifier import agent_classify


# ── Configuration ───────────────────────────────────────────────���────────────

ES_CLUSTER_INDEX = os.environ.get("ES_CLUSTER_INDEX", "ecs-clusters")
ES_CLASSIFY_INDEX = os.environ.get("ES_CLASSIFY_INDEX", "ecs-classifications")
ES_LOG_INDEX = os.environ.get("ES_LOG_INDEX", "ecs-logs")


# ── 1. Fetch cluster and events from Elasticsearch ──────────────────────────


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


# ── 2. ECS enrichment ────────────────────────────────────────────────────────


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
    3. Run LangGraph agent to classify against MITRE ATT&CK
    4. Enrich events with threat.* fields
    5. Store results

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

    # ── Step 3: Agent classification ───────────────────────────────────────

    results = agent_classify(cluster, cluster_events)
    method = "agent"

    if not results:
        return {
            "success": True,
            "cluster_id": cluster_id,
            "message": "No ATT&CK techniques matched with sufficient confidence",
            "techniques_matched": 0,
        }

    # ── Step 4: Enrich events ────────────────────────────────────────────

    enriched_events = enrich_events(cluster_events, results, cluster_id)

    # ── Step 5: Store results ────────────────────────────────────────────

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
