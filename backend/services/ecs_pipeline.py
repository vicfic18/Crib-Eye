"""
ECS Pipeline Services
=====================
Reusable pipeline components extracted from ecs_ingest.py
"""

import os
import json
import csv
import re
import hashlib
import xml.etree.ElementTree as ET
from typing import TypedDict, Any

import litellm
from elasticsearch import Elasticsearch, helpers
from langgraph.graph import StateGraph, START, END

# Configuration

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "ollama_chat/gpt-oss:20b-cloud")
LLM_MAX_RETRIES = int(os.environ.get("LLM_MAX_RETRIES", "3"))

ES_HOST = os.environ.get("ES_HOST", "http://localhost:9200")
ES_INDEX = os.environ.get("ES_INDEX", "ecs-logs")

MAX_UPLOAD_SIZE = int(
    os.environ.get("MAX_UPLOAD_SIZE", str(100 * 1024 * 1024))
)  # 100MB default


# Log format detection and extraction


def sniff_log_format(sample_lines):
    """Detect log format from sample lines."""
    lines = [line.strip() for line in sample_lines if line.strip()]
    if not lines:
        return "UNKNOWN"

    json_valid = sum(1 for line in lines if _is_valid_json(line))
    if json_valid / len(lines) >= 0.8:
        return "JSON"

    if any(
        line.startswith("<?xml") or "<Event" in line or "<syslog" in line
        for line in lines
    ):
        return "XML"

    try:
        sample_text = "\n".join(lines)
        if csv.Sniffer().sniff(sample_text).delimiter in [",", "\t", "|"]:
            return "CSV"
    except csv.Error:
        pass

    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    kvp_valid = sum(1 for line in lines if len(kvp_pattern.findall(line)) >= 3)
    if kvp_valid / len(lines) >= 0.8:
        return "KVP"

    return "UNSTRUCTURED"


def _is_valid_json(line):
    try:
        json.loads(line)
        return True
    except json.JSONDecodeError:
        return False


def parse_json_content(content: str) -> list[dict]:
    """Parse JSON/JSONL content into records."""
    records = []
    try:
        data = json.loads(content)
        records = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        for line in content.strip().split("\n"):
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return records


def parse_csv_content(content: str) -> list[dict]:
    """Parse CSV content into records."""
    records = []
    try:
        sample = content[:2048]
        dialect = csv.Sniffer().sniff(sample)
        reader = csv.DictReader(content.splitlines(), dialect=dialect)
        for row in reader:
            records.append(dict(row))
    except csv.Error:
        reader = csv.DictReader(content.splitlines())
        for row in reader:
            records.append(dict(row))
    return records


def parse_xml_content(content: str) -> list[dict]:
    """Parse XML content into records."""
    records = []
    wrapped_content = f"<root>{content}</root>"
    try:
        root = ET.fromstring(wrapped_content)
        for event in root:
            record = {}
            for elem in event.iter():
                if elem.text and elem.text.strip():
                    tag_name = elem.tag.split("}")[-1]
                    record[tag_name] = elem.text.strip()
            if record:
                records.append(record)
    except ET.ParseError as e:
        print(f"  [parse_xml] XML parse error: {e}")
    return records


def parse_kvp_content(content: str) -> list[dict]:
    """Parse KVP (key=value) content into records."""
    records = []
    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        matches = kvp_pattern.findall(line)
        if matches:
            record = {}
            for key, value in matches:
                if value.startswith(('"', "'")) and value.endswith(('"', "'")):
                    value = value[1:-1]
                record[key] = value
            records.append(record)
    return records


def parse_content(content: str, format_type: str) -> list[dict]:
    """Parse content based on detected format."""
    dispatch = {
        "JSON": parse_json_content,
        "CSV": parse_csv_content,
        "XML": parse_xml_content,
        "KVP": parse_kvp_content,
    }

    if format_type not in dispatch:
        raise ValueError(f"Unsupported format '{format_type}'")

    return dispatch[format_type](content)


# LangGraph state


class PipelineState(TypedDict):
    file_path: str
    content: str
    parsed_records: list[dict]
    schema_signature: str
    mapping_cache: dict
    current_mapping: dict
    ecs_records: list[dict]


# Node 1: extract_data


def extract_data(state: PipelineState) -> dict:
    content = state["content"]

    # Get sample lines for format detection
    lines = content.split("\n")[:50]
    detected_format = sniff_log_format(lines)

    records = parse_content(content, detected_format)

    return {"parsed_records": records, "detected_format": detected_format}


# Node 2: generate_signature


def generate_signature(state: PipelineState) -> dict:
    first_record = state["parsed_records"][0]
    key_string = "|".join(sorted(first_record.keys()))
    signature = hashlib.sha256(key_string.encode()).hexdigest()
    return {"schema_signature": signature}


# Node 3: llm_schema_mapper

_SYSTEM_PROMPT = (
    "You are an expert security data engineer. "
    "Your task is to map raw log fields to the Elastic Common Schema (ECS). "
    "You will receive a sample JSON object representing a log record. "
    "You must output a valid JSON dictionary where the keys are the original "
    "field names from the sample, and the values are the closest matching "
    "standard ECS field names (e.g., 'source.ip', 'event.action', 'user.name'). "
    "If a field does not have a logical ECS equivalent, map it to "
    "'labels.[original_key_name]'. "
    "Output ONLY the JSON mapping dictionary. "
    "Do not include markdown formatting, explanations, or backticks."
)


def _extract_json_from_text(text: str) -> dict:
    text = re.sub(r"```(?:json)?", "", text).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in LLM response.")
    return json.loads(text[start : end + 1])


def llm_schema_mapper(state: PipelineState) -> dict:
    sample_record = state["parsed_records"][0]
    sample_record_json = json.dumps(sample_record, indent=2)
    user_prompt = f"Map these keys to ECS: {sample_record_json}"

    mapping: dict | None = None
    last_error: Exception | None = None

    for attempt in range(1, LLM_MAX_RETRIES + 1):
        try:
            response = litellm.completion(
                model=OLLAMA_MODEL,
                api_base=OLLAMA_BASE_URL,
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                stream=False,
                temperature=0,
            )
            raw_text = response.choices[0].message.content
            mapping = _extract_json_from_text(raw_text)
            break
        except (json.JSONDecodeError, ValueError) as exc:
            last_error = exc
        except Exception as exc:
            raise RuntimeError(f"LLM call failed: {exc}") from exc

    if mapping is None:
        raise RuntimeError(
            f"LLM returned unparseable JSON after {LLM_MAX_RETRIES} attempts. "
            f"Last error: {last_error}"
        )

    sig = state["schema_signature"]
    updated_cache = {**state["mapping_cache"], sig: mapping}
    return {"mapping_cache": updated_cache, "current_mapping": mapping}


# Node 4: transform_to_ecs


def _safe_unflatten(flat_dict: dict) -> dict:
    """
    Unflattens dotted keys (e.g., 'a.b': 1 -> {'a': {'b': 1}})
    and automatically resolves scalar/object collisions.
    """
    unflattened = {}
    for key, value in flat_dict.items():
        parts = key.split(".")
        current = unflattened

        # Traverse all parts except the last one
        for part in parts[:-1]:
            if part not in current:
                current[part] = {}
            elif not isinstance(current[part], dict):
                # Collision: 'part' is currently a scalar string, but needs to be an object
                # Push the string into a 'value' key so it becomes an object
                current[part] = {"value": current[part]}
            current = current[part]

        # Set the final leaf node
        final_key = parts[-1]
        if final_key in current and isinstance(current[final_key], dict):
            # Collision: 'final_key' is already an object, but we are assigning a scalar
            current[final_key]["value"] = value
        else:
            current[final_key] = value

    return unflattened


# Update your existing transform_to_ecs node
def transform_to_ecs(state: PipelineState) -> dict:
    if not state.get("current_mapping"):
        sig = state["schema_signature"]
        mapping = state["mapping_cache"][sig]
        state = {**state, "current_mapping": mapping}

    mapping = state["current_mapping"]
    ecs_records: list[dict] = []

    for record in state["parsed_records"]:
        # 1. Map to flat dotted keys (your existing logic)
        flat_ecs_record = {}
        for k, v in record.items():
            mapped_key = mapping.get(k, f"labels.{k}")
            # ECS labels are strictly string-to-string. Stringify complex objects in labels.
            # Prefix with __JSON__: to prevent ES from auto-parsing JSON-like strings.
            if mapped_key.startswith("labels.") and isinstance(v, (dict, list)):
                v = "__JSON__:" + json.dumps(v)
            flat_ecs_record[mapped_key] = v

        # 2. Unflatten and resolve collisions safely
        safe_record = _safe_unflatten(flat_ecs_record)

        ecs_records.append(safe_record)

    return {"ecs_records": ecs_records}


# Routing


def route_after_signature(state: PipelineState) -> str:
    if state["schema_signature"] in state["mapping_cache"]:
        return "transform_to_ecs"
    return "llm_schema_mapper"


# Graph assembly


def build_graph():
    builder = StateGraph(PipelineState)
    builder.add_node("extract_data", extract_data)
    builder.add_node("generate_signature", generate_signature)
    builder.add_node("llm_schema_mapper", llm_schema_mapper)
    builder.add_node("transform_to_ecs", transform_to_ecs)

    builder.add_edge(START, "extract_data")
    builder.add_edge("extract_data", "generate_signature")
    builder.add_conditional_edges(
        "generate_signature",
        route_after_signature,
        {
            "llm_schema_mapper": "llm_schema_mapper",
            "transform_to_ecs": "transform_to_ecs",
        },
    )
    builder.add_edge("llm_schema_mapper", "transform_to_ecs")
    builder.add_edge("transform_to_ecs", END)
    return builder.compile()


# Elasticsearch helpers


def get_es_client() -> Elasticsearch:
    """Create and verify Elasticsearch client."""
    client = Elasticsearch(
        ES_HOST,
        verify_certs=False,
        ssl_show_warn=False,
    )
    try:
        client.info()
    except Exception as exc:
        raise ConnectionError(
            f"Cannot reach Elasticsearch at {ES_HOST}. "
            f"Cause: {type(exc).__name__}: {exc}"
        ) from exc
    return client


def bulk_insert(es: Elasticsearch, index: str, records: list[dict]) -> tuple[int, int]:
    def _actions():
        for record in records:
            yield {"_index": index, "_source": record}

    success, failed = helpers.bulk(
        es,
        _actions(),
        chunk_size=500,
        max_retries=3,
        raise_on_error=False,
    )

    # Catch and print the exact reason Elasticsearch rejected the logs
    if failed:
        print("\n[Elasticsearch Insert Errors] Sample of failures:")
        # Print the first two errors to avoid terminal spam
        for err in failed[:2]:
            print(json.dumps(err, indent=2))

    return success, len(failed) if isinstance(failed, list) else failed


# Pipeline runner with progress callbacks


class PipelineRunner:
    """Runs the ECS pipeline with progress callbacks."""

    def __init__(self, mapping_cache: dict | None = None):
        self.graph = build_graph()
        self.mapping_cache = mapping_cache or {}
        self._es_client = None

    @property
    def es_client(self) -> Elasticsearch:
        if self._es_client is None:
            self._es_client = get_es_client()
        return self._es_client

    def run(self, content: str, progress_callback=None):
        """Run pipeline with progress callbacks."""
        import time

        def cb(step, status, **kwargs):
            if progress_callback:
                progress_callback(step, status, **kwargs)

        # Stage 1: Extract
        cb("extract_data", "started")
        start_time = time.time()

        initial_state: PipelineState = {
            "file_path": "upload",
            "content": content,
            "parsed_records": [],
            "schema_signature": "",
            "mapping_cache": self.mapping_cache,
            "current_mapping": {},
            "ecs_records": [],
        }

        # Run extract_data
        result = self.graph.invoke(initial_state, {"recursion_limit": 50})
        records = result["parsed_records"]
        detected_format = result.get("detected_format", "UNKNOWN")

        if detected_format in ("UNKNOWN", "UNSTRUCTURED"):
            cb("extract_data", "error", error=f"Unsupported format: {detected_format}")
            return {
                "success": False,
                "error": f"Unsupported format: {detected_format}",
                "records_processed": 0,
            }

        cb("extract_data", "done", records=len(records), format=detected_format)

        # Stage 2: Signature
        cb("generate_signature", "started")
        result = self.graph.invoke(result, {"recursion_limit": 50})
        sig = result["schema_signature"]
        self.mapping_cache = result["mapping_cache"]
        cb("generate_signature", "done", signature=sig[:16])

        # Stage 3: LLM mapping (if cache miss)
        cache_hit = sig in self.mapping_cache and sig != result.get(
            "schema_signature", ""
        )

        if sig in self.mapping_cache and "current_mapping" in result:
            cb("llm_schema_mapper", "skipped", cache_hit=True)
        else:
            cb("llm_schema_mapper", "started")
            result = self.graph.invoke(result, {"recursion_limit": 50})
            self.mapping_cache = result["mapping_cache"]
            cb("llm_schema_mapper", "done", cache_hit=False)

        # Stage 4: Transform
        cb("transform_to_ecs", "started")
        result = self.graph.invoke(result, {"recursion_limit": 50})
        ecs_records = result["ecs_records"]
        cb("transform_to_ecs", "done", ecs_count=len(ecs_records))

        # Stage 5: ES Insert
        cb("es_insert", "started")
        success, failures = bulk_insert(self.es_client, ES_INDEX, ecs_records)
        cb("es_insert", "done", inserted=success, failed=failures)

        elapsed = time.time() - start_time
        cb(
            "complete",
            "done",
            total_records=len(ecs_records),
            elapsed_ms=int(elapsed * 1000),
        )

        return {
            "success": True,
            "records_processed": len(ecs_records),
            "inserted": success,
            "failed": failures,
            "elapsed_ms": int(elapsed * 1000),
        }
