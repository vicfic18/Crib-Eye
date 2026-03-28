"""
ECS Ingest Pipeline
====================
Barclays Hackathon - Security Telemetry → Elastic Common Schema → Elasticsearch

Reads a log file, normalises all fields to ECS via an LLM-assisted mapping,
and bulk-inserts the resulting records into Elasticsearch.

Usage
-----
    python ecs_ingest.py [file_path]

    If file_path is omitted the script will prompt for it interactively.
    You can process multiple files in one session; the schema mapping cache
    is shared across all files so the LLM is called at most once per unique
    schema shape.

Environment variables (all optional)
-------------------------------------
    OLLAMA_BASE_URL   default: http://localhost:11434
    OLLAMA_MODEL      default: ollama_chat/gpt-oss:120b-cloud
    ES_HOST           default: http://localhost:9200
    ES_INDEX          default: ecs-logs
"""

import os
import sys
import json
import csv
import re
import hashlib
import xml.etree.ElementTree as ET
from typing import TypedDict

import litellm
from elasticsearch import Elasticsearch, helpers
from langgraph.graph import StateGraph, START, END

# Configuration

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_config import LLM_MODEL, LLM_MAX_RETRIES

ES_HOST  = os.environ.get("ES_HOST",  "http://localhost:9200")
ES_INDEX = os.environ.get("ES_INDEX", "ecs-logs")

# Log format detection and extraction (unchanged from ecs_normaliser.py)

def sniff_log_format(sample_lines):
    lines = [line.strip() for line in sample_lines if line.strip()]
    if not lines:
        return 'UNKNOWN'

    sample_text = '\n'.join(lines)

    # 1. Try parsing full sample as JSON
    try:
        json.loads(sample_text)
        return 'JSON'
    except json.JSONDecodeError:
        pass

    # 2. Check for pseudo-JSON arrays (comma separated objects without [])
    try:
        json.loads("[" + sample_text.strip().rstrip(",") + "]")
        return 'JSON'
    except json.JSONDecodeError:
        pass
        
    # 3. Quick heuristic: starts with { or [
    first_char = next((c for c in sample_text if c.strip()), "")
    if first_char in ("{", "["):
        return 'JSON'

    # 4. JSONL fallback
    json_valid = sum(1 for line in lines if _is_valid_json(line))
    if len(lines) > 0 and json_valid / len(lines) >= 0.8:
        return 'JSON'

    if any(line.startswith('<?xml') or '<Event' in line or '<syslog' in line for line in lines):
        return 'XML'

    try:
        if csv.Sniffer().sniff(sample_text).delimiter in [',', '\t', '|']:
            return 'CSV'
    except csv.Error:
        pass

    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    kvp_valid = sum(1 for line in lines if len(kvp_pattern.findall(line)) >= 3)
    if len(lines) > 0 and kvp_valid / len(lines) >= 0.8:
        return 'KVP'

    return 'UNSTRUCTURED'


def _is_valid_json(line):
    try:
        json.loads(line)
        return True
    except json.JSONDecodeError:
        return False


def parse_json(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # 1. Standard JSON Array or Object
    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        pass

    # 2. Pseudo-JSON Array (comma separated objects without [])
    pseudo_content = "[" + content.strip().rstrip(",") + "]"
    try:
        data = json.loads(pseudo_content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        pass

    # 3. JSONL Breakout
    records = []
    for line in content.strip().split("\n"):
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def parse_csv(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        try:
            sample = f.read(2048)
            f.seek(0)
            dialect = csv.Sniffer().sniff(sample)
            reader = csv.DictReader(f, dialect=dialect)
            for row in reader:
                records.append(dict(row))
        except csv.Error:
            f.seek(0)
            reader = csv.DictReader(f)
            for row in reader:
                records.append(dict(row))
    return records


def parse_xml(file_path):
    records = []
    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()
    wrapped_content = f"<root>{content}</root>"
    try:
        root = ET.fromstring(wrapped_content)
        for event in root:
            record = {}
            for elem in event.iter():
                if elem.text and elem.text.strip():
                    tag_name = elem.tag.split('}')[-1]
                    record[tag_name] = elem.text.strip()
            if record:
                records.append(record)
    except ET.ParseError as e:
        print(f"  [parse_xml] XML parse error: {e}")
    return records


def parse_kvp(file_path):
    records = []
    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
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


# LangGraph state

class PipelineState(TypedDict):
    file_path:        str
    parsed_records:   list[dict]
    schema_signature: str
    mapping_cache:    dict
    current_mapping:  dict
    ecs_records:      list[dict]


# Node 1: extract_data

def extract_data(state: PipelineState) -> dict:
    file_path = state["file_path"]

    sample_lines: list[str] = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for _ in range(50):
            line = f.readline()
            if not line:
                break
            sample_lines.append(line)

    detected_format = sniff_log_format(sample_lines)
    print(f"  [extract_data] Detected format : {detected_format}")

    dispatch = {
        'JSON': parse_json,
        'CSV':  parse_csv,
        'XML':  parse_xml,
        'KVP':  parse_kvp,
    }

    if detected_format not in dispatch:
        raise ValueError(
            f"Unsupported format '{detected_format}'. "
            "Unstructured and Unknown formats are not handled in this version."
        )

    records = dispatch[detected_format](file_path)
    print(f"  [extract_data] Extracted {len(records)} records.")
    return {"parsed_records": records}


# Node 2: generate_signature

def generate_signature(state: PipelineState) -> dict:
    first_record = state["parsed_records"][0]
    key_string   = "|".join(sorted(first_record.keys()))
    signature    = hashlib.sha256(key_string.encode()).hexdigest()
    print(f"  [generate_signature] Schema signature : {signature[:16]}...")
    return {"schema_signature": signature}


# Node 3: llm_schema_mapper

# This is just in this script file, not in the pipeline service file
_SYSTEM_PROMPT = (
    "You are an expert security data engineer. "
    "Your task is to map raw log fields to the Elastic Common Schema (ECS). "
    "You will receive a sample JSON object representing a log record. "
    "You must output a valid JSON dictionary where the keys are the original "
    "field names from the sample, and the values are either the closest matching "
    "standard ECS field name or a list of field names for 1-to-many mappings "
    "(e.g., 'source.ip', ['source.address', 'client.address']). "
    "If a field does not have a logical ECS equivalent, map it to "
    "'labels.[original_key_name]'. "
    "Output ONLY the JSON mapping dictionary. "
    "Do not include markdown formatting, explanations, or backticks."
)


def _extract_json_from_text(text: str) -> dict:
    text  = re.sub(r"```(?:json)?", "", text).strip()
    start = text.find('{')
    end   = text.rfind('}')
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in LLM response.")
    return json.loads(text[start:end + 1])


def llm_schema_mapper(state: PipelineState) -> dict:
    sample_record      = state["parsed_records"][0]
    sample_record_json = json.dumps(sample_record, indent=2)
    user_prompt        = f"Map these keys to ECS: {sample_record_json}"

    mapping:    dict | None      = None
    last_error: Exception | None = None

    for attempt in range(1, LLM_MAX_RETRIES + 1):
        print(f"  [llm_schema_mapper] LLM call attempt {attempt}/{LLM_MAX_RETRIES}...")
        try:
            response = litellm.completion(
                model       = LLM_MODEL,
                messages    = [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user",   "content": user_prompt},
                ],
                stream      = False,
                temperature = 0,
                timeout     = 600,
            )
            raw_text = response.choices[0].message.content
            mapping  = _extract_json_from_text(raw_text)
            print(f"  [llm_schema_mapper] Mapping generated ({len(mapping)} keys).")
            break
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"  [llm_schema_mapper] Parse failed on attempt {attempt}: {exc}")
            last_error = exc
        except Exception as exc:
            raise RuntimeError(f"LLM call failed: {exc}") from exc

    if mapping is None:
        raise RuntimeError(
            f"LLM returned unparseable JSON after {LLM_MAX_RETRIES} attempts. "
            f"Last error: {last_error}"
        )

    sig           = state["schema_signature"]
    updated_cache = {**state["mapping_cache"], sig: mapping}
    return {"mapping_cache": updated_cache, "current_mapping": mapping}


# Node 4: transform_to_ecs

def transform_to_ecs(state: PipelineState) -> dict:
    if not state.get("current_mapping"):
        sig     = state["schema_signature"]
        mapping = state["mapping_cache"][sig]
        state   = {**state, "current_mapping": mapping}

    mapping     = state["current_mapping"]
    ecs_records: list[dict] = []

    for record in state["parsed_records"]:
        ecs_record = {}
        for k, v in record.items():
            ecs_targets = mapping.get(k, f"labels.{k}")
            if isinstance(ecs_targets, list):
                for ecs_key in ecs_targets:
                    ecs_record[ecs_key] = v
            else:
                ecs_record[ecs_targets] = v
        ecs_records.append(ecs_record)

    print(f"  [transform_to_ecs] Transformed {len(ecs_records)} records.")
    return {"ecs_records": ecs_records}


# Routing

def route_after_signature(state: PipelineState) -> str:
    if state["schema_signature"] in state["mapping_cache"]:
        print("  [router] Cache HIT — skipping LLM call.")
        return "transform_to_ecs"
    print("  [router] Cache MISS — invoking LLM schema mapper.")
    return "llm_schema_mapper"


# Graph assembly

def build_graph() -> StateGraph:
    builder = StateGraph(PipelineState)
    builder.add_node("extract_data",       extract_data)
    builder.add_node("generate_signature", generate_signature)
    builder.add_node("llm_schema_mapper",  llm_schema_mapper)
    builder.add_node("transform_to_ecs",   transform_to_ecs)

    builder.add_edge(START,                "extract_data")
    builder.add_edge("extract_data",       "generate_signature")
    builder.add_conditional_edges(
        "generate_signature",
        route_after_signature,
        {
            "llm_schema_mapper": "llm_schema_mapper",
            "transform_to_ecs":  "transform_to_ecs",
        },
    )
    builder.add_edge("llm_schema_mapper",  "transform_to_ecs")
    builder.add_edge("transform_to_ecs",   END)
    return builder.compile()


# Elasticsearch helpers

def get_es_client() -> Elasticsearch:
    # verify_certs=False / ssl_show_warn=False: required for Elasticsearch 8.x
    # over plain HTTP when xpack.security.enabled=false.
    # We use client.info() instead of client.ping() because ping() in the 8.x
    # client swallows the real exception and surfaces it as Ellipsis.
    client = Elasticsearch(
        ES_HOST,
        verify_certs=False,
        ssl_show_warn=False,
    )
    try:
        client.info()
    except Exception as exc:
        raise ConnectionError(
            f"Cannot reach Elasticsearch at {ES_HOST}.\n"
            f"  Cause: {type(exc).__name__}: {exc}\n"
            f"  Make sure the Docker container is running and the port is correct."
        ) from exc
    return client


def bulk_insert(es: Elasticsearch, index: str, records: list[dict]) -> tuple[int, int]:
    """
    Insert records into Elasticsearch using the bulk helper.
    Returns (success_count, failure_count).
    """
    def _actions():
        for record in records:
            yield {"_index": index, "_source": record}

    success, failed = helpers.bulk(
        es,
        _actions(),
        chunk_size  = 500,
        max_retries = 3,
        raise_on_error = False,
    )
    return success, len(failed) if isinstance(failed, list) else failed


# Main

def main():
    mapping_cache: dict = {}
    graph = build_graph()

    # Connect to Elasticsearch once up front
    print("=" * 60)
    print("  ECS Ingest Pipeline  (LangGraph + Ollama + Elasticsearch)")
    print("=" * 60)
    print(f"\n  Connecting to Elasticsearch at {ES_HOST}...")
    try:
        es = get_es_client()
        print(f"  Connected. Target index: '{ES_INDEX}'")
    except ConnectionError as exc:
        print(f"\n  Error: {exc}")
        sys.exit(1)

    # Accept file path as a CLI argument or prompt interactively
    if len(sys.argv) > 1:
        file_paths = sys.argv[1:]
    else:
        file_paths = None   # enter interactive loop

    def process(file_path: str):
        nonlocal mapping_cache

        # Normalise path
        if file_path.startswith(('"', "'")) and file_path.endswith(('"', "'")):
            file_path = file_path[1:-1]

        if not os.path.isfile(file_path):
            print(f"  Error: '{file_path}' not found or is not a file.")
            return

        print(f"\n  Processing: {file_path}")
        print("-" * 60)

        try:
            initial_state: PipelineState = {
                "file_path":        file_path,
                "parsed_records":   [],
                "schema_signature": "",
                "mapping_cache":    mapping_cache,
                "current_mapping":  {},
                "ecs_records":      [],
            }

            result        = graph.invoke(initial_state)
            mapping_cache = result["mapping_cache"]
            ecs_records   = result["ecs_records"]

            # --- Screen output ---
            print("-" * 60)
            print(f"  Total ECS records produced : {len(ecs_records)}")
            print("\n  Sample output (first 2 ECS records):")
            print(json.dumps(ecs_records[:2], indent=2))

            # --- Elasticsearch insert ---
            print(f"\n  Inserting into Elasticsearch index '{ES_INDEX}'...")
            success, failures = bulk_insert(es, ES_INDEX, ecs_records)
            print(f"  [elasticsearch] Inserted : {success} documents")
            if failures:
                print(f"  [elasticsearch] Failures : {failures} documents")

        except Exception as exc:
            print(f"\n  Pipeline error: {exc}")

    if file_paths:
        for fp in file_paths:
            process(fp)
    else:
        while True:
            fp = input("\nEnter path to log file (or 'q' to quit): ").strip()
            if fp.lower() in ('q', 'quit', 'exit'):
                print("Goodbye.")
                break
            process(fp)


if __name__ == "__main__":
    main()