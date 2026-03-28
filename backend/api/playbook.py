"""
Playbook Generation API
=======================
FastAPI endpoints for generating tactical playbooks using the LangGraph engine.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from services.playbook_engine import generate_playbook

router = APIRouter()

class PlaybookRequest(BaseModel):
    cluster_id: str

@router.post("/generate/{cluster_id}")
async def generate_playbook_endpoint(cluster_id: str):
    """
    Generate a tactical playbook for a specific anomaly cluster.
    """
    try:
        playbook = generate_playbook(cluster_id)
        if not playbook or "title" not in playbook:
            raise HTTPException(status_code=500, detail="Playbook generation failed to produce a valid response.")
        return playbook
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Playbook generation error: {str(e)}")

@router.post("/generate")
async def generate_playbook_batch(req: PlaybookRequest):
    """
    Generate a tactical playbook for a specific anomaly cluster (JSON body version).
    """
    try:
        return generate_playbook(req.cluster_id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Playbook generation error: {str(e)}")
