import asyncio
import time
import json
from typing import AsyncIterable

from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import StreamingResponse

from services.small_corpus_pipeline import run_small_corpus_analysis
from services.ecs_pipeline import get_es_client, ES_INDEX

router = APIRouter()

@router.post("")
async def analyze_small_corpus(request: Request) -> StreamingResponse:
    """
    Small-corpus analysis endpoint.
    Reads normalized events from ES (ecs-logs) and runs the small-corpus pipeline.
    Streams progress via SSE.
    """
    async def event_generator() -> AsyncIterable[str]:
        start_time = time.time()

        try:
            yield f"data: {json.dumps({'step': 'analyze', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            # Fetch all from ecs-logs
            es = get_es_client()
            resp = es.search(
                index=ES_INDEX,
                query={"match_all": {}},
                size=1000,
                sort=[{"@timestamp": {"order": "asc"}}]
            )
            events = [hit["_source"] for hit in resp["hits"]["hits"]]
            
            yield f"data: {json.dumps({'step': 'fetch_records', 'status': 'done', 'records': len(events)})}\n\n"
            await asyncio.sleep(0)
            
            # Run pipeline
            # Wait, running the pipeline might block the event loop for too long.
            # We'll run it in a thread.
            result = await asyncio.to_thread(run_small_corpus_analysis, events)
            
            elapsed = time.time() - start_time
            
            yield f"data: {json.dumps({'step': 'analyze', 'status': 'done'})}\n\n"
            await asyncio.sleep(0)
            
            # Combine the final complete result
            yield f"data: {json.dumps({'status': 'complete', 'result': result.model_dump()}, default=str)}\n\n"
            
        except asyncio.CancelledError:
            yield f"data: {json.dumps({'status': 'cancelled'})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'status': 'error', 'error': str(e)})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
