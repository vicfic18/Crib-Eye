import os
from fastapi import APIRouter, Query, HTTPException
from fastapi.responses import StreamingResponse, HTMLResponse, FileResponse
from fastapi.concurrency import run_in_threadpool
from typing import Optional

from services.ecs_pipeline import get_es_client
from services.graph_service import (
    fetch_graph_logs,
    build_entity_graph,
    generate_graph_png,
    generate_graph_html,
)

router = APIRouter()

@router.get("/graph/visualize", tags=["entities"])
async def visualize_graph(
    time_range: int = Query(24, description="Lookback period in hours"),
    format: str = Query("png", description="Requested output format ('png' or 'html')"),
    entity_filter: Optional[str] = Query(None, description="Specific node ID to center the graph around"),
    live: bool = Query(False, description="Force a live generation instead of using cached files"),
):
    if format not in ["png", "html"]:
        raise HTTPException(status_code=400, detail="Invalid format. Must be 'png' or 'html'")

    try:
        # Serve the auto-generated background graphing files if available
        if not entity_filter and not live:
            if format == "png" and os.path.exists("static/graph.png"):
                return FileResponse("static/graph.png", media_type="image/png")
            elif format == "html" and os.path.exists("static/graph.html"):
                return FileResponse("static/graph.html", media_type="text/html")
                
        es = get_es_client()
        
        # IO-bound fetch (synchronous but fast via Elasticsearch scroll)
        logs = await run_in_threadpool(fetch_graph_logs, es, time_range_hours=time_range)
        
        # CPU-bound graph building
        graph = await run_in_threadpool(build_entity_graph, logs)
        
        if format == "png":
            # CPU-bound Matplotlib rendering
            buf = await run_in_threadpool(generate_graph_png, graph, entity_filter)
            return StreamingResponse(buf, media_type="image/png")
            
        elif format == "html":
            # CPU-bound PyVis rendering
            html_content = await run_in_threadpool(generate_graph_html, graph, entity_filter)
            return HTMLResponse(content=html_content)

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
