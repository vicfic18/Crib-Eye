"""
Playbook Generation API
=======================
FastAPI endpoints for generating tactical playbooks using the LangGraph engine.
Supports single-cluster and multi-cluster (consolidated) playbook generation.

The /generate/batch endpoint streams progress via Server-Sent Events (SSE),
emitting one event per pipeline stage so the frontend can display a live
step-wise progress bar.
"""

from typing import List
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
import json

from services.playbook_engine import (
    generate_playbook,
    generate_playbook_stream,
    generate_all_clusters_playbook,
    PIPELINE_STAGES,
)

router = APIRouter()


class PlaybookRequest(BaseModel):
    cluster_id: str


class BatchPlaybookRequest(BaseModel):
    cluster_ids: List[str]


# ── SSE helper ────────────────────────────────────────────────────────────────

async def _sse_generator(cluster_ids: List[str]):
    """Async generator that converts playbook stream events into SSE data frames."""
    async for event in generate_playbook_stream(cluster_ids):
        payload = json.dumps(event, default=str)
        yield f"data: {payload}\n\n"


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/generate/batch")
async def generate_batch_playbook(req: BatchPlaybookRequest):
    """
    Generate a SINGLE consolidated playbook for a specific list of related clusters.
    Streams progress as Server-Sent Events; final event has status="complete" and
    contains the full playbook under the "playbook" key.
    """
    if not req.cluster_ids:
        raise HTTPException(status_code=400, detail="No cluster_ids provided.")

    return StreamingResponse(
        _sse_generator(req.cluster_ids),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/generate/all")
async def generate_all_clusters_playbook_endpoint():
    """
    Automatically find ALL active clusters and generate a SINGLE consolidated
    playbook for the entire activity (non-streaming).
    """
    try:
        playbook = generate_all_clusters_playbook()
        if not playbook:
            raise HTTPException(status_code=500, detail="Consolidated playbook generation returned no data.")

        if "error" in playbook:
            if "No clusters found" in playbook["error"]:
                return playbook
            raise HTTPException(status_code=500, detail=playbook["error"])

        return playbook
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Consolidated playbook generation error: {str(e)}")


@router.post("/generate/{cluster_id}")
async def generate_playbook_endpoint(cluster_id: str):
    """
    Generate a tactical playbook for a specific anomaly cluster (non-streaming).
    """
    try:
        playbook = generate_playbook([cluster_id])
        if not playbook:
            raise HTTPException(status_code=500, detail="Playbook generation returned no data.")

        if "error" in playbook:
            raise HTTPException(status_code=500, detail=playbook["error"])

        return playbook
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Playbook generation error: {str(e)}")


@router.get("/stages")
async def get_pipeline_stages():
    """Return the ordered list of pipeline stage names (for frontend reference)."""
    return {"stages": PIPELINE_STAGES}
