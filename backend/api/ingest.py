import os
import asyncio
import time
import json
import hashlib
from typing import AsyncIterable

from fastapi import APIRouter, UploadFile, File, Request, HTTPException
from fastapi.responses import StreamingResponse

from services import ecs_pipeline
from services.graph_service import trigger_graph_update

router = APIRouter()


@router.get("/records")
async def get_ecs_records(size: int = 50):
    """Return the most recent ECS records from ecs-logs."""
    try:
        es = ecs_pipeline.get_es_client()
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))

    if not es.indices.exists(index=ecs_pipeline.ES_INDEX):
        return {"total": 0, "records": []}

    resp = es.search(
        index=ecs_pipeline.ES_INDEX,
        query={"match_all": {}},
        sort=[{"@timestamp": {"order": "desc"}}],
        size=min(size, 200),
    )

    records = [hit["_source"] for hit in resp["hits"]["hits"]]
    return {
        "total": resp["hits"]["total"]["value"],
        "records": records,
    }

MAX_UPLOAD_SIZE = int(os.environ.get("MAX_UPLOAD_SIZE", str(100 * 1024 * 1024)))

mapping_cache = {}


@router.post("")
async def ingest_file(
    request: Request, file: UploadFile = File(...)
) -> StreamingResponse:
    contents = await file.read()
    if len(contents) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"File too large. Maximum size is {MAX_UPLOAD_SIZE} bytes.",
        )

    content = contents.decode("utf-8")
    runner = ecs_pipeline.PipelineRunner(mapping_cache=mapping_cache)

    async def event_generator() -> AsyncIterable[str]:
        start_time = time.time()
        step_times = {}

        try:
            yield f"data: {json.dumps({'step': 'upload', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            yield f"data: {json.dumps({'step': 'extract_data', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            lines = content.split("\n")[:50]
            detected_format = ecs_pipeline.sniff_log_format(lines)

            if detected_format in ("UNKNOWN", "UNSTRUCTURED"):
                yield f"data: {json.dumps({'step': 'extract_data', 'status': 'error', 'error': f'Unsupported format: {detected_format}'})}\n\n"
                yield f"data: {json.dumps({'status': 'error', 'error': f'Unsupported format: {detected_format}. Only JSON, CSV, XML, and KVP formats are supported.'})}\n\n"
                return

            try:
                records = ecs_pipeline.parse_content(content, detected_format)
            except Exception as e:
                yield f"data: {json.dumps({'step': 'extract_data', 'status': 'error', 'error': str(e)})}\n\n"
                yield f"data: {json.dumps({'status': 'error', 'error': f'Parse error: {str(e)}'})}\n\n"
                return

            step_times["extract_data"] = time.time() - start_time
            yield f"data: {json.dumps({'step': 'extract_data', 'status': 'done', 'records': len(records), 'format': detected_format, 'elapsed_ms': int(step_times['extract_data'] * 1000)})}\n\n"
            await asyncio.sleep(0)

            sig_start = time.time()
            yield f"data: {json.dumps({'step': 'generate_signature', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            if not records:
                yield f"data: {json.dumps({'step': 'generate_signature', 'status': 'error', 'error': 'No records found'})}\n\n"
                yield f"data: {json.dumps({'status': 'error', 'error': 'No records found in file'})}\n\n"
                return

            first_record = records[0]
            key_string = "|".join(sorted(first_record.keys()))
            signature = hashlib.sha256(key_string.encode()).hexdigest()

            step_times["generate_signature"] = time.time() - sig_start
            yield f"data: {json.dumps({'step': 'generate_signature', 'status': 'done', 'signature': signature[:16], 'elapsed_ms': int(step_times['generate_signature'] * 1000)})}\n\n"
            await asyncio.sleep(0)

            map_start = time.time()
            cache_hit = signature in mapping_cache

            if cache_hit:
                yield f"data: {json.dumps({'step': 'llm_schema_mapper', 'status': 'skipped', 'cache_hit': True})}\n\n"
                await asyncio.sleep(0)
                current_mapping = mapping_cache[signature]
            else:
                yield f"data: {json.dumps({'step': 'llm_schema_mapper', 'status': 'started'})}\n\n"
                await asyncio.sleep(0)

                try:
                    import litellm

                    user_prompt = ecs_pipeline.build_mapping_user_prompt(first_record)

                    response = litellm.completion(
                        model=ecs_pipeline.LLM_MODEL,
                        messages=[
                            {"role": "system", "content": ecs_pipeline.SYSTEM_PROMPT},
                            {"role": "user", "content": user_prompt},
                        ],
                        stream=False,
                        temperature=0,
                        timeout=600
                    )
                    raw_text = response.choices[0].message.content
                    current_mapping = ecs_pipeline._normalize_mapping(
                        first_record,
                        ecs_pipeline._extract_json_from_text(raw_text),
                    )
                    print("  [ingest.api] Normalized ECS mapping:")
                    print(json.dumps(current_mapping, indent=2, sort_keys=True))
                    mapping_cache[signature] = current_mapping

                except Exception as e:
                    yield f"data: {json.dumps({'step': 'llm_schema_mapper', 'status': 'error', 'error': str(e)})}\n\n"
                    yield f"data: {json.dumps({'status': 'error', 'error': f'LLM mapping failed: {str(e)}'})}\n\n"
                    return

                step_times["llm_schema_mapper"] = time.time() - map_start
                yield f"data: {json.dumps({'step': 'llm_schema_mapper', 'status': 'done', 'cache_hit': False, 'elapsed_ms': int(step_times['llm_schema_mapper'] * 1000)})}\n\n"
                await asyncio.sleep(0)

            trans_start = time.time()
            yield f"data: {json.dumps({'step': 'transform_to_ecs', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            transform_state = {
                "file_path": "upload",
                "content": content,
                "parsed_records": records,
                "schema_signature": signature,
                "mapping_cache": mapping_cache,
                "current_mapping": current_mapping,
                "ecs_records": [],
            }
            transform_result = ecs_pipeline.transform_to_ecs(transform_state)
            ecs_records = transform_result["ecs_records"]

            step_times["transform_to_ecs"] = time.time() - trans_start
            yield f"data: {json.dumps({'step': 'transform_to_ecs', 'status': 'done', 'ecs_count': len(ecs_records), 'elapsed_ms': int(step_times['transform_to_ecs'] * 1000)})}\n\n"
            await asyncio.sleep(0)

            es_start = time.time()
            yield f"data: {json.dumps({'step': 'es_insert', 'status': 'started'})}\n\n"
            await asyncio.sleep(0)

            try:
                es = runner.es_client
                success, failures = ecs_pipeline.bulk_insert(
                    es, ecs_pipeline.ES_INDEX, ecs_records
                )
            except Exception as e:
                yield f"data: {json.dumps({'step': 'es_insert', 'status': 'error', 'error': str(e)})}\n\n"
                yield f"data: {json.dumps({'status': 'error', 'error': f'Elasticsearch insert failed: {str(e)}'})}\n\n"
                return

            step_times["es_insert"] = time.time() - es_start
            total_elapsed = time.time() - start_time

            yield f"data: {json.dumps({'step': 'es_insert', 'status': 'done', 'inserted': success, 'failed': failures, 'elapsed_ms': int(step_times['es_insert'] * 1000)})}\n\n"
            await asyncio.sleep(0)
            
            # Fire and forget graph rebuild thread
            trigger_graph_update()

            yield f"data: {json.dumps({'status': 'complete', 'result': {'records_processed': len(ecs_records), 'inserted': success, 'failed': failures, 'elapsed_ms': int(total_elapsed * 1000)}})}\n\n"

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
