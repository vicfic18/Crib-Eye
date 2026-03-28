"""
Feature Extraction API
======================
FastAPI endpoints for triggering feature extraction and inspecting results.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from services.feature_extraction import (
    run_feature_extraction,
    get_es_client,
    ES_FEATURE_INDEX,
)
from services.anomaly_detection import run_anomaly_detection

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
        return {"features": [], "message": "Feature index does not exist yet. Run extraction first."}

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
            w_entity=0.3
        )
        
        # We start with an empty cluster list (in production, you'd pull active clusters from ES here)
        active_clusters = []
        
        # We need to map PyOD's output to your CandidateAnomaly contract
        # Assuming run_anomaly_detection returns a dict with an 'anomalies' list
        pyod_anomalies = result.get("anomalies", [])
        
        for idx, raw_anomaly in enumerate(pyod_anomalies):
            
            # THE GOTCHA: PyOD probably doesn't know the kill chain phase.
            # We are hardcoding "unknown" for now unless your teammate added it!
            candidate = CandidateAnomaly(
                id=f"anomaly-{idx}",
                timestamp=datetime.now(timezone.utc), # Use current time if PyOD doesn't provide one
                entity=raw_anomaly.get("entity", "unknown::unknown"),
                related_entities=[], # Fill this if PyOD extracts IPs/users
                kill_chain_phase="unknown", # <--- Needs a real mapping strategy eventually
                anomaly_score=raw_anomaly.get("anomaly_score", 0.99)
            )
            
            # Run the candidate through your math!
            matched_cluster, active_clusters = engine.process_anomaly(candidate, active_clusters)
            matched_cluster.features.update(raw_anomaly.get("features", {}))
            
        # Attach the final clusters to the API response matching the Schema Contract
        result["incident_clusters"] = [
            {
                "cluster_id": c.cluster_id,
                "created_at": c.created_at.isoformat().replace("+00:00", "Z"),
                "time_from": c.time_from.isoformat().replace("+00:00", "Z"),
                "time_to": c.time_to.isoformat().replace("+00:00", "Z"),
                "entity_ids": list(c.entity_ids),
                "anomaly_ids": c.anomaly_ids,
                "anomaly_score": round(c.anomaly_score, 2),
                "coherence_score": round(c.coherence_score, 2),
                "temporal_score": round(c.temporal_score, 2),
                "entity_overlap_score": round(c.entity_overlap_score, 2),
                "detected_tactics": list(c.detected_tactics),
                "features": c.features
            }
            for c in active_clusters
        ]
        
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
            return {"success": True, "message": f"Index '{ES_FEATURE_INDEX}' does not exist."}
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to clear features: {e}")