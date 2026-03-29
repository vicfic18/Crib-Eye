"""
Threat Classification API
=========================
FastAPI endpoints for classifying anomaly clusters against MITRE ATT&CK.
"""

import asyncio
import os

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from services.threat_classifier import (
    run_threat_classification,
    ES_CLASSIFY_INDEX,
)
from services.ecs_pipeline import get_es_client

MAX_CONCURRENT_CLASSIFICATIONS = int(
    os.environ.get("MAX_CONCURRENT_CLASSIFICATIONS", "10")
)

router = APIRouter()


class BatchClassifyRequest(BaseModel):
    cluster_ids: list[str]


class DirectClassifyRequest(BaseModel):
    """Classify a cluster document directly without fetching from ES."""

    cluster: dict
    events: list[dict]


# ── Endpoints ────────────────────────────────────────────────────────────────

# NOTE: Literal paths must be registered before parameterized paths
# so FastAPI doesn't match "batch" or "direct" as a {cluster_id}.


@router.post("/batch")
async def classify_batch(req: BatchClassifyRequest):
    """
    Classify multiple clusters concurrently by their IDs.
    Uses asyncio.gather with a semaphore to limit concurrency.
    """
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_CLASSIFICATIONS)

    async def classify_one(cid: str) -> dict:
        async with semaphore:
            try:
                return await asyncio.to_thread(
                    run_threat_classification, cluster_id=cid
                )
            except ConnectionError as e:
                return {"cluster_id": cid, "success": False, "error": str(e)}
            except Exception as e:
                return {"cluster_id": cid, "success": False, "error": str(e)}

    results = await asyncio.gather(*[classify_one(cid) for cid in req.cluster_ids])

    return {
        "total": len(results),
        "successful": sum(1 for r in results if r.get("success")),
        "results": list(results),
    }


@router.post("/direct")
async def classify_direct(req: DirectClassifyRequest):
    """
    Classify a cluster directly from provided data, without requiring
    Elasticsearch.  Useful for testing with synthetic/mock data.

    Body:
      - cluster: the cluster document
      - events: list of ECS-normalized events
    """
    cluster_id = req.cluster.get("cluster_id", "direct")
    try:
        result = run_threat_classification(
            cluster_id=cluster_id,
            cluster_doc=req.cluster,
            events=req.events,
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Classification failed: {e}",
        )
    return result


@router.get("/results/{cluster_id}")
async def get_classification_result(cluster_id: str):
    """
    Fetch stored classification results for a cluster from Elasticsearch.
    """
    try:
        es = get_es_client()
        if not es.indices.exists(index=ES_CLASSIFY_INDEX):
            raise HTTPException(
                status_code=404,
                detail=f"Classification index '{ES_CLASSIFY_INDEX}' not found",
            )
        resp = es.get(index=ES_CLASSIFY_INDEX, id=cluster_id)
        return {"source": "elasticsearch", "result": resp["_source"]}
    except HTTPException:
        raise
    except ConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Elasticsearch not reachable",
        )
    except Exception:
        raise HTTPException(
            status_code=404,
            detail=f"No classification results found for cluster '{cluster_id}'",
        )


@router.delete("/clear")
async def clear_classifications():
    """Delete all classification results from Elasticsearch."""
    try:
        es = get_es_client()
        if es.indices.exists(index=ES_CLASSIFY_INDEX):
            es.indices.delete(index=ES_CLASSIFY_INDEX)
            cleared = True
        else:
            cleared = False
    except ConnectionError:
        raise HTTPException(status_code=503, detail="Elasticsearch not reachable")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"ES clear failed: {e}")

    return {
        "success": True,
        "elasticsearch_cleared": cleared,
    }


@router.post("/{cluster_id}")
async def classify_cluster(cluster_id: str):
    """
    Classify a single cluster by its ID from ecs-clusters.

    Pipeline:
    1. Fetch cluster doc from ecs-clusters
    2. Fetch member events from ecs-logs
    3. Extract ATT&CK-friendly indicators
    4. Score against MITRE ATT&CK knowledge base
    5. LLM fallback if confidence < threshold
    6. Enrich events with threat.* fields
    7. Store results
    """
    try:
        result = run_threat_classification(cluster_id=cluster_id)
    except ConnectionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Classification failed: {e}",
        )
    return result
