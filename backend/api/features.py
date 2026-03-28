"""
Feature Extraction API
======================
FastAPI endpoints for triggering feature extraction and inspecting results.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from scipy.stats import percentileofscore

from services.feature_extraction import (
    run_feature_extraction,
    get_es_client,
    ES_FEATURE_INDEX,
)
from services.anomaly_detection import run_anomaly_detection
from services.threat_classifier import ES_CLUSTER_INDEX, ES_LOG_INDEX

# ### PIZZA INDEX INTEGRATION: Step 1 (Imports) ###
from services.correlation import CorrelationEngine, CandidateAnomaly
from datetime import datetime, timezone

router = APIRouter()


class ExtractRequest(BaseModel):
    time_from: str | None = None
    time_to: str | None = None


@router.post("/extract")
async def trigger_extraction(req: ExtractRequest | None = None):
    # ... [No changes here] ...
    time_from = req.time_from if req else None
    time_to = req.time_to if req else None

    try:
        result = run_feature_extraction(time_from=time_from, time_to=time_to)
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Feature extraction failed: {e}")

    return result


@router.get("/latest")
async def get_latest_features(size: int = 20):
    # ... [No changes here] ...
    try:
        es = get_es_client()
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))

    if not es.indices.exists(index=ES_FEATURE_INDEX):
        return {
            "features": [],
            "message": "Feature index does not exist yet. Run extraction first.",
        }

    resp = es.search(
        index=ES_FEATURE_INDEX,
        query={"match_all": {}},
        sort=[{"extracted_at": {"order": "desc"}}],
        size=min(size, 100),
    )

    features = []
    for hit in resp["hits"]["hits"]:
        doc = hit["_source"]
        features.append(
            {
                "entity": doc.get("entity"),
                "entity_type": doc.get("entity_type"),
                "entity_value": doc.get("entity_value"),
                "feature_count": doc.get("feature_count"),
                "extracted_at": doc.get("extracted_at"),
                "features": doc.get("features"),
            }
        )

    return {
        "total": resp["hits"]["total"]["value"],
        "returned": len(features),
        "features": features,
    }


class DetectRequest(BaseModel):
    contamination: float = 0.1


@router.post("/detect")
async def detect_anomalies(req: DetectRequest | None = None):
    """
    Train an Isolation Forest on stored feature vectors, return anomalous entities,
    and cluster them using the Correlation Engine.
    """
    contamination = req.contamination if req else 0.1

    if not (0.0 < contamination < 0.5):
        raise HTTPException(
            status_code=422,
            detail="contamination must be between 0 and 0.5 (exclusive)",
        )

    try:
        # 1. Teammate's Code runs first (Isolation Forest)
        result = run_anomaly_detection(contamination=contamination)

        # ### PIZZA INDEX INTEGRATION: Step 2 (Clustering) ###

        # Initialize your engine
        engine = CorrelationEngine(
            temporal_window_hours=4.0,
            similarity_threshold=0.65,
            w_coherence=0.4,
            w_temporal=0.3,
            w_entity=0.3,
        )

        # We start with an empty cluster list (in production, you'd pull active clusters from ES here)
        active_clusters = []

        # We need to map PyOD's output to your CandidateAnomaly contract
        # Assuming run_anomaly_detection returns a dict with an 'anomalies' list
        pyod_anomalies = result.get("anomalies", [])

        # Extract all anomaly scores for percentile calculation
        all_anomaly_scores = [a.get("anomaly_score", 0.0) for a in pyod_anomalies]

        # Look up actual event timestamps for anomalous entities from ecs-logs
        es = get_es_client()
        entity_timestamps: dict[str, tuple[datetime, datetime]] = {}
        for raw_anomaly in pyod_anomalies:
            entity_str = raw_anomaly.get("entity", "")
            if "::" in entity_str and entity_str not in entity_timestamps:
                field, value = entity_str.split("::", 1)
                try:
                    agg_resp = es.search(
                        index=ES_LOG_INDEX,
                        query={"match_phrase": {field: value}},
                        size=0,
                        aggs={
                            "min_ts": {"min": {"field": "@timestamp"}},
                            "max_ts": {"max": {"field": "@timestamp"}},
                        },
                    )
                    min_val = agg_resp["aggregations"]["min_ts"].get("value_as_string")
                    max_val = agg_resp["aggregations"]["max_ts"].get("value_as_string")
                    if min_val and max_val:
                        entity_timestamps[entity_str] = (
                            datetime.fromisoformat(min_val.replace("Z", "+00:00")),
                            datetime.fromisoformat(max_val.replace("Z", "+00:00")),
                        )
                except Exception:
                    pass

        for idx, raw_anomaly in enumerate(pyod_anomalies):
            entity_str = raw_anomaly.get("entity", "unknown::unknown")
            # Use actual event timestamp if available, fall back to now
            ts_range = entity_timestamps.get(entity_str)
            anomaly_ts = ts_range[0] if ts_range else datetime.now(timezone.utc)

            candidate = CandidateAnomaly(
                id=f"anomaly-{idx}",
                timestamp=anomaly_ts,
                entity=entity_str,
                related_entities=[],  # Fill this if PyOD extracts IPs/users
                kill_chain_phase="unknown",  # <--- Needs a real mapping strategy eventually
                anomaly_score=raw_anomaly.get("anomaly_score", 0.99),
            )

            # Run the candidate through your math!
            matched_cluster, active_clusters = engine.process_anomaly(
                candidate, active_clusters
            )
            matched_cluster.features.update(raw_anomaly.get("features", {}))

        # Extend each cluster's time range AFTER all clustering is done,
        # so the temporal window isn't blown out during candidate processing.
        for cl in active_clusters:
            for eid in cl.entity_ids:
                ts_range = entity_timestamps.get(eid)
                if ts_range:
                    min_ts = ts_range[0]
                    if min_ts < cl.time_from:
                        cl.time_from = min_ts
                    max_ts = ts_range[1]
                    if max_ts > cl.time_to:
                        cl.time_to = max_ts

        # Attach the final clusters to the API response matching the Schema Contract
        cluster_docs = []
        for c in active_clusters:
            cluster_anomaly_score = c.anomaly_score
            cluster_percentile = (
                percentileofscore(
                    all_anomaly_scores, cluster_anomaly_score, kind="rank"
                )
                / 100.0
            )
            cluster_confidence_percentile = f"{round(cluster_percentile * 100, 1)}%"

            cluster_docs.append(
                {
                    "cluster_id": c.cluster_id,
                    "created_at": c.created_at.isoformat().replace("+00:00", "Z"),
                    "time_from": c.time_from.isoformat().replace("+00:00", "Z"),
                    "time_to": c.time_to.isoformat().replace("+00:00", "Z"),
                    "entity_ids": list(c.entity_ids),
                    "anomaly_ids": c.anomaly_ids,
                    "anomaly_score": round(c.anomaly_score, 2),
                    "confidence_score": round(cluster_percentile, 4),
                    "confidence_percentile": cluster_confidence_percentile,
                    "coherence_score": round(c.coherence_score, 2),
                    "temporal_score": round(c.temporal_score, 2),
                    "entity_overlap_score": round(c.entity_overlap_score, 2),
                    "detected_tactics": list(c.detected_tactics),
                    "features": c.features,
                }
            )
        result["incident_clusters"] = cluster_docs

        # Persist clusters to ecs-clusters so /classify/{cluster_id} can find them
        try:
            es = get_es_client()
            for doc in cluster_docs:
                es.index(
                    index=ES_CLUSTER_INDEX,
                    id=doc["cluster_id"],
                    document=doc,
                )
            # Make clusters immediately searchable for classification phase
            if cluster_docs:
                es.indices.refresh(index=ES_CLUSTER_INDEX)
            result["clusters_stored"] = len(cluster_docs)
        except Exception as store_err:
            result["clusters_stored"] = 0
            result["cluster_store_error"] = str(store_err)

    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Anomaly detection failed: {e}")

    return result


@router.delete("/clear")
async def clear_features():
    # ... [No changes here] ...
    try:
        es = get_es_client()
        if es.indices.exists(index=ES_FEATURE_INDEX):
            es.indices.delete(index=ES_FEATURE_INDEX)
            return {"success": True, "message": f"Index '{ES_FEATURE_INDEX}' deleted."}
        else:
            return {
                "success": True,
                "message": f"Index '{ES_FEATURE_INDEX}' does not exist.",
            }
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to clear features: {e}")
