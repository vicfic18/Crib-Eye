"""
Schema-Once Normalisation Pipeline
====================================
Barclays Hackathon - Security Telemetry → Elastic Common Schema (ECS)

Stack : LangGraph · LiteLLM → Ollama (gpt-oss:20b-cloud)
Cache : In-memory only (resets each run)
On bad LLM JSON : Retry up to 3 times, then raise RuntimeError

Setup
-----
    pip install langgraph litellm
    ollama pull gpt-oss:120b-cloud   # run once
    # Make sure `ollama serve` is running (default: http://localhost:11434)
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
from langgraph.graph import StateGraph, START, END

# ─────────────────────────────────────────────────────────────────────────────
# LiteLLM / Ollama configuration
# ─────────────────────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_config import LLM_MODEL, LLM_MAX_RETRIES

# ─────────────────────────────────────────────────────────────────────────────
# ①  EXISTING EXTRACTION LOGIC (verbatim from project spec)
# ─────────────────────────────────────────────────────────────────────────────

def sniff_log_format(sample_lines):
    """
    Analyzes a list of sample log lines to determine their format.
    Returns: 'JSON', 'XML', 'CSV', 'KVP', 'UNSTRUCTURED', or 'UNKNOWN'
    """
    lines = [line.strip() for line in sample_lines if line.strip()]
    if not lines:
        return 'UNKNOWN'

    # 1. JSON / JSONL Check
    json_valid = sum(1 for line in lines if _is_valid_json(line))
    if len(lines) > 0 and json_valid / len(lines) >= 0.8:
        return 'JSON'

    # 1.1 Pseudo-JSON and Heuristic Check
    sample_text = '\n'.join(lines)
    first_char = next((c for c in sample_text if c.strip()), "")
    if first_char in ("{", "["):
        return 'JSON'

    # 2. XML Check
    if any(line.startswith('<?xml') or '<Event' in line or '<syslog' in line for line in lines):
        return 'XML'

    # 3. CSV Check
    try:
        sample_text = '\n'.join(lines)
        if csv.Sniffer().sniff(sample_text).delimiter in [',', '\t', '|']:
            return 'CSV'
    except csv.Error:
        pass

    # 4. KVP Check
    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    kvp_valid = 0
    for line in lines:
        if len(kvp_pattern.findall(line)) >= 3:
            kvp_valid += 1

    if kvp_valid / len(lines) >= 0.8:
        return 'KVP'

    # 5. Fallback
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
        try:
            data = json.load(f)
            if isinstance(data, list):
                records = data
            else:
                records.append(data)
        except json.JSONDecodeError:
            f.seek(0)
            content = f.read()
            pseudo_content = "[" + content.strip().rstrip(",") + "]"
            try:
                data = json.loads(pseudo_content)
                records = data if isinstance(data, list) else [data]
                return records
            except json.JSONDecodeError:
                try:
                    fixed_content = pseudo_content.replace('\\"', '\\\\"')
                    data = json.loads(fixed_content)
                    records = data if isinstance(data, list) else [data]
                    return records
                except json.JSONDecodeError:
                    pass

            # Fallback to JSONL
            f.seek(0)
            for line in f:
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
            print(f"XML Parsing Error: {e}")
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


# LANGGRAPH STATE

class PipelineState(TypedDict):
    file_path:        str
    parsed_records:   list[dict]
    schema_signature: str
    mapping_cache:    dict          # { sha256_hex: { raw_key: ecs_key, ... } }
    current_mapping:  dict
    ecs_records:      list[dict]


# NODE IMPLEMENTATIONS

# Node 1: extract_data

def extract_data(state: PipelineState) -> dict:
    """Sniff format and parse all records from the log file."""
    file_path = state["file_path"]

    sample_lines: list[str] = []
    with open(file_path, 'r', encoding='utf-8') as f:
        for _ in range(50):
            line = f.readline()
            if not line:
                break
            sample_lines.append(line)

    detected_format = sniff_log_format(sample_lines)
    print(f"  [extract_data] Detected format: {detected_format}")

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
    """
    Hash the sorted key-set of the first record to create a schema fingerprint.
    Uses SHA-256 for collision resistance.
    """
    first_record = state["parsed_records"][0]
    key_string   = "|".join(sorted(first_record.keys()))
    signature    = hashlib.sha256(key_string.encode()).hexdigest()
    print(f"  [generate_signature] Schema signature: {signature[:16]}…")
    return {"schema_signature": signature}


# Node 3: llm_schema_mapper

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
    """
    Robustly pull a JSON object out of the LLM's response.
    Handles stray markdown fences, leading/trailing prose, and reasoning traces.
    """
    # Strip ```json … ``` fences if present
    text = re.sub(r"```(?:json)?", "", text).strip()

    # Find the first '{' … last '}' block
    start = text.find('{')
    end   = text.rfind('}')
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in LLM response.")
    return json.loads(text[start:end + 1])


def llm_schema_mapper(state: PipelineState) -> dict:
    """
    Call the LLM (via LiteLLM → Ollama) to generate an ECS field mapping.
    Retries up to LLM_MAX_RETRIES times on JSON parse failure.
    Updates mapping_cache and current_mapping in state.
    """
    sample_record     = state["parsed_records"][0]
    sample_record_json = json.dumps(sample_record, indent=2)
    user_prompt       = f"Map these keys to ECS: {sample_record_json}"

    mapping: dict | None = None
    last_error: Exception | None = None

    for attempt in range(1, LLM_MAX_RETRIES + 1):
        print(f"  [llm_schema_mapper] LLM call attempt {attempt}/{LLM_MAX_RETRIES}…")
        try:
            response = litellm.completion(
                model    = LLM_MODEL,
                messages = [
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user",   "content": user_prompt},
                ],
                stream   = False,   # avoid the known gpt-oss streaming parse bug
                temperature = 0,    # deterministic mapping
                timeout     = 600,
            )
            raw_text = response.choices[0].message.content
            mapping  = _extract_json_from_text(raw_text)
            print(f"  [llm_schema_mapper] Mapping generated with {len(mapping)} keys.")
            break

        except (json.JSONDecodeError, ValueError) as exc:
            print(f"  [llm_schema_mapper] Parse failed on attempt {attempt}: {exc}")
            last_error = exc

        except Exception as exc:
            # Network / model errors are not retried
            raise RuntimeError(f"LLM call failed: {exc}") from exc

    if mapping is None:
        raise RuntimeError(
            f"LLM returned unparseable JSON after {LLM_MAX_RETRIES} attempts. "
            f"Last error: {last_error}"
        )

    # Persist to cache and expose as current_mapping
    sig = state["schema_signature"]
    updated_cache = {**state["mapping_cache"], sig: mapping}
    return {
        "mapping_cache":   updated_cache,
        "current_mapping": mapping,
    }


# Node 4: transform_to_ecs

def transform_to_ecs(state: PipelineState) -> dict:
    """
    Apply current_mapping to every parsed record, renaming raw keys → ECS keys.
    If the signature was cached, first hydrate current_mapping from the cache.
    """
    # Hydrate from cache when we skipped the LLM node
    if not state.get("current_mapping"):
        sig     = state["schema_signature"]
        mapping = state["mapping_cache"][sig]
        state   = {**state, "current_mapping": mapping}

    mapping    = state["current_mapping"]
    ecs_records: list[dict] = []

    for record in state["parsed_records"]:
        ecs_record = {}
        for raw_key, value in record.items():
            ecs_targets = mapping.get(raw_key, f"labels.{raw_key}")
            if isinstance(ecs_targets, list):
                for ecs_key in ecs_targets:
                    ecs_record[ecs_key] = value
            else:
                ecs_record[ecs_targets] = value
        ecs_records.append(ecs_record)

    print(f"  [transform_to_ecs] Transformed {len(ecs_records)} records.")
    return {"ecs_records": ecs_records}


# ROUTING LOGIC

def route_after_signature(state: PipelineState) -> str:
    """Conditional edge: cache hit → skip LLM, go straight to transform."""
    if state["schema_signature"] in state["mapping_cache"]:
        print("  [router] Cache HIT — skipping LLM call.")
        return "transform_to_ecs"
    print("  [router] Cache MISS — invoking LLM schema mapper.")
    return "llm_schema_mapper"


# GRAPH ASSEMBLY

def build_graph() -> StateGraph:
    builder = StateGraph(PipelineState)

    builder.add_node("extract_data",      extract_data)
    builder.add_node("generate_signature", generate_signature)
    builder.add_node("llm_schema_mapper", llm_schema_mapper)
    builder.add_node("transform_to_ecs",  transform_to_ecs)

    builder.add_edge(START,               "extract_data")
    builder.add_edge("extract_data",      "generate_signature")

    builder.add_conditional_edges(
        "generate_signature",
        route_after_signature,
        {
            "llm_schema_mapper": "llm_schema_mapper",
            "transform_to_ecs":  "transform_to_ecs",
        },
    )

    builder.add_edge("llm_schema_mapper", "transform_to_ecs")
    builder.add_edge("transform_to_ecs",  END)

    return builder.compile()


# MAIN EXECUTION BLOCK

def main():
    # Shared in-memory cache (resets each process run)
    mapping_cache: dict = {}

    graph = build_graph()

    print("=" * 60)
    print("  ECS Normalisation Pipeline  (LangGraph + Ollama)")
    print("=" * 60)

    # Support processing multiple files in one session (cache benefits apply)
    while True:
        file_path = input("\nEnter path to log file (or 'q' to quit): ").strip()

        if file_path.lower() in ('q', 'quit', 'exit'):
            print("Goodbye.")
            break

        # Strip quotes from drag-and-drop paths
        if file_path.startswith(('"', "'")) and file_path.endswith(('"', "'")):
            file_path = file_path[1:-1]

        if not os.path.isfile(file_path):
            print(f"  Error: '{file_path}' not found or is not a file.")
            continue

        print(f"\n  Processing: {file_path}")
        print("-" * 60)

        try:
            initial_state: PipelineState = {
                "file_path":        file_path,
                "parsed_records":   [],
                "schema_signature": "",
                "mapping_cache":    mapping_cache,   # shared across runs
                "current_mapping":  {},
                "ecs_records":      [],
            }

            result = graph.invoke(initial_state)

            # Persist cache updates for the next file in this session
            mapping_cache = result["mapping_cache"]

            print("-" * 60)
            print(f"  Total ECS records produced: {len(result['ecs_records'])}")
            print("\n  Sample output (first 2 ECS records):")
            print(json.dumps(result["ecs_records"][:2], indent=2))

        except Exception as exc:
            print(f"\n  Pipeline error: {exc}")


if __name__ == "__main__":
    main()