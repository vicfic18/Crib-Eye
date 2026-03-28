"""
Playbook Generation API
=======================
FastAPI endpoints for generating tactical playbooks using the LangGraph engine.
Supports single-cluster and multi-cluster (consolidated) playbook generation.
"""

from typing import List
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from services.playbook_engine import (
    generate_playbook, 
    generate_all_clusters_playbook
)

router = APIRouter()

class PlaybookRequest(BaseModel):
    cluster_id: str

class BatchPlaybookRequest(BaseModel):
    cluster_ids: List[str]

@router.post("/generate/all")
async def generate_all_clusters_playbook_endpoint():
    """
    Automatically find ALL active clusters and generate a SINGLE consolidated playbook for the entire activity.
    """
    try:
        playbook = generate_all_clusters_playbook()
        if not playbook:
            raise HTTPException(status_code=500, detail="Consolidated playbook generation returned no data.")
            
        if "error" in playbook:
            # If it's just "no clusters found", we can return a 404 or a successful empty response
            if "No clusters found" in playbook["error"]:
                return playbook
            raise HTTPException(status_code=500, detail=playbook["error"])
            
        return playbook
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Consolidated playbook generation error: {str(e)}")


@router.post("/generate/batch")
async def generate_batch_playbook(req: BatchPlaybookRequest):
    """
    Generate a SINGLE consolidated playbook for a specific list of related clusters.
    """
    try:
        if not req.cluster_ids:
            raise HTTPException(status_code=400, detail="No cluster_ids provided.")
        
        playbook = generate_playbook(req.cluster_ids)
        if "error" in playbook:
            raise HTTPException(status_code=500, detail=playbook["error"])
            
        return playbook
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Batch playbook generation error: {str(e)}")


@router.post("/generate/{cluster_id}")
async def generate_playbook_endpoint(cluster_id: str):
    """
    Generate a tactical playbook for a specific anomaly cluster.
    """
    try:
        # Pass as a list of one ID to the revamped engine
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
