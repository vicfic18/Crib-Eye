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

router = APIRouter()


class ExtractRequest(BaseModel):
    time_from: str | None = None
    time_to: str | None = None


@router.post("/extract")
async def trigger_extraction(req: ExtractRequest | None = None):
    """
    Trigger feature extraction on ECS logs within a time range.

    Body (optional JSON):
      - time_from: ISO-8601 start (default: 1 hour ago)
      - time_to:   ISO-8601 end   (default: now)

    Returns a summary of extraction results.
    """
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
    """
    Return the most recently extracted feature vectors from the ecs-features index.
    Useful for inspection and debugging before PyOD consumption.
    """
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
    Train an Isolation Forest on stored feature vectors and return anomalous entities.

    Body (optional JSON):
      - contamination: expected fraction of anomalies, 0–0.5 (default: 0.1)

    Requires feature vectors to exist — run /features/extract first.
    """
    contamination = req.contamination if req else 0.1

    if not (0.0 < contamination < 0.5):
        raise HTTPException(
            status_code=422,
            detail="contamination must be between 0 and 0.5 (exclusive)",
        )

    try:
        result = run_anomaly_detection(contamination=contamination)
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Anomaly detection failed: {e}")

    return result


@router.delete("/clear")
async def clear_features():
    """
    Delete the ecs-features index to clear all extracted feature vectors.
    """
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

