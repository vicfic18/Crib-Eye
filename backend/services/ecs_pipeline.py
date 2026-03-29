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
from datetime import datetime, timezone
from typing import TypedDict, Any

import litellm
from elasticsearch import Elasticsearch, helpers
from langgraph.graph import StateGraph, START, END
from services.ecs_prompt import SYSTEM_PROMPT, build_mapping_user_prompt

# Configuration

from llm_config import LLM_MODEL, LLM_MAX_RETRIES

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

    sample_text = "\n".join(lines)

    # 1. Try parsing full sample as JSON
    try:
        json.loads(sample_text)
        return "JSON"
    except json.JSONDecodeError:
        pass

    # 2. Check for pseudo-JSON arrays (comma separated objects without [])
    try:
        json.loads("[" + sample_text.strip().rstrip(",") + "]")
        return "JSON"
    except json.JSONDecodeError:
        pass

    # 3. Quick heuristic: starts with { or [
    first_char = next((c for c in sample_text if c.strip()), "")
    if first_char in ("{", "["):
        return "JSON"

    # 4. JSONL fallback
    json_valid = sum(1 for line in lines if _is_valid_json(line))
    if len(lines) > 0 and json_valid / len(lines) >= 0.8:
        return "JSON"

    if any(
        line.startswith("<?xml") or "<Event" in line or "<syslog" in line
        for line in lines
    ):
        return "XML"

    try:
        if csv.Sniffer().sniff(sample_text).delimiter in [",", "\t", "|"]:
            return "CSV"
    except csv.Error:
        pass

    kvp_pattern = re.compile(r'([\w\.-]+)=("[^"]*"|\'[^\']*\'|[^\s,]+)')
    kvp_valid = sum(1 for line in lines if len(kvp_pattern.findall(line)) >= 3)
    if len(lines) > 0 and kvp_valid / len(lines) >= 0.8:
        return "KVP"

    return "UNSTRUCTURED"


def _is_valid_json(line):
    try:
        json.loads(line)
        return True
    except json.JSONDecodeError:
        return False


def parse_json_content(content: str) -> list[dict]:
    """Parse JSON/JSONL/pseudo-JSON content into records."""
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
        try:
            # Fallback for logs that have literal unescaped quotes preceded by escaped backslashes (e.g. \\")
            fixed_content = pseudo_content.replace('\\"', '\\\\"')
            data = json.loads(fixed_content)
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


def _build_unified_schema(records: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Merge all records into a single schema dict that contains every key
    seen across all records. Preserves type info from the first non-None
    value encountered for each key.
    """
    unified: dict[str, Any] = {}
    for record in records:
        for key, value in record.items():
            if key not in unified:
                unified[key] = value
    return unified


def generate_signature(state: PipelineState) -> dict:
    first_record = state["parsed_records"][0]
    key_string = "|".join(sorted(first_record.keys()))
    signature = hashlib.sha256(key_string.encode()).hexdigest()
    return {"schema_signature": signature}


_ECS_FIELD_PATTERN = re.compile(r"^@?[a-z0-9_]+(?:\.[a-z0-9_]+)*$")


_ECS_ALLOWED_EVENT_TYPE_VALUES = {
    "access",
    "admin",
    "allowed",
    "change",
    "connection",
    "creation",
    "deletion",
    "denied",
    "device",
    "end",
    "error",
    "group",
    "indicator",
    "info",
    "installation",
    "protocol",
    "start",
    "user",
}


_TIMESTAMP_PARSE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)


def _sanitize_custom_path_part(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return cleaned or "payload"


def _structured_fallback_target(sample_record: dict[str, Any], raw_key: str) -> str:
    lowered_keys = {key.lower() for key in sample_record}
    path_part = _sanitize_custom_path_part(raw_key)

    if {
        "awsregion",
        "eventsource",
    }.intersection(lowered_keys) or {
        "useridentity",
        "requestparameters",
        "responseelements",
    }.intersection(lowered_keys):
        return f"aws.cloudtrail.{path_part}"

    if any("kubernetes" in key for key in lowered_keys):
        return f"kubernetes.{path_part}"

    if {
        "creationtime",
        "workload",
        "actoripaddress",
        "extendedproperties",
        "deviceproperties",
    }.intersection(lowered_keys):
        return f"microsoft365.audit.{path_part}"

    return f"custom.{path_part}"


def _looks_like_timestamp_field(key: str, value: Any) -> bool:
    if isinstance(value, (dict, list)) or value is None:
        return False

    lowered_key = key.lower()
    if any(token in lowered_key for token in ("timestamp", "time", "date", "created")):
        return True

    if isinstance(value, (int, float)):
        return value > 0

    if isinstance(value, str):
        if re.search(r"\d{4}-\d{2}-\d{2}", value):
            return True
        if re.fullmatch(r"\d{10,13}", value):
            return True

    return False


def _pick_best_timestamp_key(sample_record: dict[str, Any]) -> str | None:
    best_key: str | None = None
    best_score = -1

    for key, value in sample_record.items():
        if not _looks_like_timestamp_field(key, value):
            continue

        lowered_key = key.lower()
        score = 10

        if key == "@timestamp":
            score += 100
        if "timestamp" in lowered_key:
            score += 90
        if lowered_key.endswith("time") or "time" in lowered_key:
            score += 75
        if "created" in lowered_key:
            score += 60
        if "date" in lowered_key:
            score += 50
        if isinstance(value, str) and re.search(r"\d{4}-\d{2}-\d{2}", value):
            score += 20

        if score > best_score:
            best_key = key
            best_score = score

    return best_key


def _iter_mapping_targets(mapped: Any) -> list[str]:
    if isinstance(mapped, dict) and "_self" in mapped:
        targets = [mapped["_self"]]
        extract_map = mapped.get("_extract", {})
        if isinstance(extract_map, dict):
            targets.extend(v for v in extract_map.values() if isinstance(v, str))
        return targets

    if isinstance(mapped, list):
        return [v for v in mapped if isinstance(v, str)]

    if isinstance(mapped, str):
        return [mapped]

    return []


def _parse_timestamp_value(value: Any) -> datetime | None:
    if value is None:
        return None

    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    if isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        try:
            epoch = float(value)
            if epoch > 1e12:
                epoch /= 1000.0
            return datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None

    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    normalized = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    for fmt in _TIMESTAMP_PARSE_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    return None


def _normalize_timestamp_value(value: Any) -> str | None:
    parsed = _parse_timestamp_value(value)
    if parsed is None:
        return None

    text = parsed.astimezone(timezone.utc).isoformat()
    if text.endswith("+00:00"):
        return text[:-6] + "Z"
    return text


def _timestamp_key_priority(raw_key: str, mapped: Any) -> int:
    lowered = raw_key.lower()
    compact = re.sub(r"[^a-z0-9]+", "", lowered)
    targets = {target.lower() for target in _iter_mapping_targets(mapped)}

    score = 0

    if raw_key == "@timestamp":
        score += 2000
    if "eventtime" in compact or "timestamp" in compact:
        score += 1200
    if "creationtime" in compact:
        score += 1000
    if "sent" in compact:
        score += 900
    if "received" in compact:
        score += 850
    if compact == "date" or compact.endswith("date"):
        score += 800
    if "time" in compact:
        score += 700
    if "created" in compact:
        score += 500

    if "email.sent" in targets:
        score += 250
    if "event.created" in targets:
        score -= 250

    if "modified" in compact:
        score -= 250
    if "retention" in compact or "meeting" in compact or "doc" in compact:
        score -= 300

    return score


def _rank_timestamp_source_keys(
    records: list[dict[str, Any]], mapping: dict[str, Any]
) -> list[str]:
    if not records:
        return []

    ranked: list[tuple[int, str]] = []
    sample_keys = list(records[0].keys())

    for raw_key in sample_keys:
        parseable_count = 0
        for record in records:
            if _parse_timestamp_value(record.get(raw_key)) is not None:
                parseable_count += 1

        if parseable_count == 0:
            continue

        score = (parseable_count * 10_000) + _timestamp_key_priority(
            raw_key, mapping.get(raw_key)
        )
        ranked.append((score, raw_key))

    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [raw_key for _, raw_key in ranked]


def _is_ecs_compatible_event_type_value(value: Any) -> bool:
    if isinstance(value, str):
        return value in _ECS_ALLOWED_EVENT_TYPE_VALUES

    if isinstance(value, list) and value:
        return all(
            isinstance(item, str) and item in _ECS_ALLOWED_EVENT_TYPE_VALUES
            for item in value
        )

    return False


def _normalize_mapping(
    sample_record: dict[str, Any], raw_mapping: dict
) -> dict[str, Any]:
    normalized: dict[str, Any] = {}

    for raw_key in sample_record:
        sample_value = sample_record[raw_key]
        target = raw_mapping.get(raw_key, f"labels.{raw_key}")

        def normalize_single_target(t: Any) -> str:
            if not isinstance(t, str):
                return (
                    _structured_fallback_target(sample_record, raw_key)
                    if isinstance(sample_value, (dict, list))
                    else f"labels.{raw_key}"
                )

            t = t.strip().strip("`").strip()
            t = t.strip('"').strip("'").strip()

            if not t:
                return (
                    _structured_fallback_target(sample_record, raw_key)
                    if isinstance(sample_value, (dict, list))
                    else f"labels.{raw_key}"
                )

            if t in {"labels", "label"} or "original_key_name" in t:
                return (
                    _structured_fallback_target(sample_record, raw_key)
                    if isinstance(sample_value, (dict, list))
                    else f"labels.{raw_key}"
                )

            if t.startswith("labels."):
                return (
                    _structured_fallback_target(sample_record, raw_key)
                    if isinstance(sample_value, (dict, list))
                    else t
                )

            candidate = t.lower()
            if not _ECS_FIELD_PATTERN.fullmatch(candidate):
                return (
                    _structured_fallback_target(sample_record, raw_key)
                    if isinstance(sample_value, (dict, list))
                    else f"labels.{raw_key}"
                )

            if candidate == "event.type" and not _is_ecs_compatible_event_type_value(
                sample_value
            ):
                return "event.action"

            return candidate

        # Handle extraction dict: {"_self": "...", "_extract": {"subKey": "ecs.field"}}
        if isinstance(target, dict) and "_self" in target:
            self_target = normalize_single_target(target["_self"])
            extract_map = {}
            if "_extract" in target and isinstance(target["_extract"], dict):
                for sub_key, sub_target in target["_extract"].items():
                    if isinstance(sub_target, str):
                        sub_candidate = sub_target.strip().lower()
                        if _ECS_FIELD_PATTERN.fullmatch(sub_candidate):
                            extract_map[sub_key] = sub_candidate
            if extract_map:
                normalized[raw_key] = {"_self": self_target, "_extract": extract_map}
            else:
                normalized[raw_key] = self_target
        elif isinstance(target, list):
            norm_list = []
            for t in target:
                n = normalize_single_target(t)
                if n not in norm_list:
                    norm_list.append(n)
            normalized[raw_key] = norm_list[0] if len(norm_list) == 1 else norm_list
        else:
            normalized[raw_key] = normalize_single_target(target)

    all_normalized_values = []
    for v in normalized.values():
        if isinstance(v, dict) and "_self" in v:
            all_normalized_values.append(v["_self"])
            all_normalized_values.extend(v.get("_extract", {}).values())
        elif isinstance(v, list):
            all_normalized_values.extend(v)
        else:
            all_normalized_values.append(v)

    if "@timestamp" not in all_normalized_values:
        timestamp_key = _pick_best_timestamp_key(sample_record)
        if timestamp_key is not None:
            normalized[timestamp_key] = "@timestamp"

    return normalized


def _extract_json_from_text(text: str) -> dict:
    """
    Extract a JSON object from LLM output with robust error recovery.

    Handles common LLM JSON formatting mistakes (in order of attempt):
    1. Direct parse after stripping markdown fences
    2. Remove trailing commas before } or ] and strip // # comments
    3. Replace single-quoted strings with double-quoted
    4. Walk backwards to recover truncated output
    """
    # Strip markdown code fences
    text = re.sub(r"```(?:json)?\s*", "", text).strip()
    text = re.sub(r"```\s*$", "", text).strip()

    start = text.find("{")
    end   = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in LLM response.")

    raw = text[start : end + 1]

    def _attempt(s: str):
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return None

    # Attempt 1: raw
    if (result := _attempt(raw)) is not None:
        return result

    def _patch(s: str) -> str:
        s = re.sub(r",\s*([}\]])", r"\1", s)          # trailing commas
        s = re.sub(r"//[^\n]*", "", s)                  # // comments
        s = re.sub(r"(?<![\"':#])#[^\n]*", "", s)      # # comments
        s = s.replace(": True", ": true").replace(": False", ": false").replace(": None", ": null")
        return s

    # Attempt 2: patched
    patched = _patch(raw)
    if (result := _attempt(patched)) is not None:
        return result

    # Attempt 3: normalise single-quoted strings (common with small models)
    single_fixed = re.sub(
        r"'([^'\\]*(?:\\.[^'\\]*)*)'",
        lambda m: '"' + m.group(1).replace('"', '\\"') + '"',
        patched,
    )
    if (result := _attempt(single_fixed)) is not None:
        return result

    # Attempt 4: walk backwards to recover truncated output
    for close_pos in range(len(raw) - 1, len(raw) // 2, -1):
        if raw[close_pos] == "}":
            candidate = _patch(raw[: close_pos + 1])
            if (result := _attempt(candidate)) is not None:
                print(f"  [json_recovery] Recovered JSON by truncating at pos {close_pos}")
                return result

    raise ValueError(
        f"Could not parse JSON from LLM response after all recovery attempts. "
        f"First 200 chars: {raw[:200]!r}"
    )


def llm_schema_mapper(state: PipelineState) -> dict:

    sample_record = _build_unified_schema(state["parsed_records"])
    user_prompt = build_mapping_user_prompt(sample_record)

    mapping: dict | None = None
    last_error: Exception | None = None

    for attempt in range(1, LLM_MAX_RETRIES + 1):
        try:
            litellm._turn_on_debug()
            response = litellm.completion(
                model=LLM_MODEL,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                stream=False,
                temperature=0,
                # Essential for 120B models on local hardware
                timeout=600,
            )
            raw_text = response.choices[0].message.content
            mapping = _normalize_mapping(
                sample_record, _extract_json_from_text(raw_text)
            )
            print("  [llm_schema_mapper] Normalized ECS mapping:")
            print(json.dumps(mapping, indent=2, sort_keys=True))
            break
        except (json.JSONDecodeError, ValueError) as exc:
            print(
                f"  [llm_schema_mapper] Attempt {attempt} failed to parse JSON: {exc}"
            )
            last_error = exc
        except Exception as exc:
            # Catching the 'unauthorized' here specifically to debug if it persists
            print(f"  [llm_schema_mapper] Connection/Auth Error: {exc}")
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
    timestamp_source_keys = _rank_timestamp_source_keys(
        state["parsed_records"], mapping
    )

    for record in state["parsed_records"]:
        # 1. Map to flat dotted keys
        flat_ecs_record = {}
        for k, v in record.items():
            mapped = mapping.get(k, f"labels.{k}")

            # Extraction mapping: {"_self": "...", "_extract": {"subKey": "ecs.field"}}
            if isinstance(mapped, dict) and "_self" in mapped:
                self_target = mapped["_self"]
                val = v
                if self_target.startswith("labels.") and isinstance(val, (dict, list)):
                    val = "__JSON__:" + json.dumps(val)
                flat_ecs_record[self_target] = val
                # Extract sub-fields from the original dict value
                if isinstance(v, dict) and "_extract" in mapped:
                    for sub_key, ecs_target in mapped["_extract"].items():
                        if sub_key in v:
                            flat_ecs_record[ecs_target] = v[sub_key]
                continue

            # One-to-many list mapping
            if isinstance(mapped, list):
                mapped_keys = mapped
            else:
                mapped_keys = [mapped]

            for mapped_key in mapped_keys:
                # ECS labels are strictly string-to-string.
                val = v
                if mapped_key.startswith("labels.") and isinstance(val, (dict, list)):
                    val = "__JSON__:" + json.dumps(val)
                flat_ecs_record[mapped_key] = val

        timestamp_value = None
        for raw_key in timestamp_source_keys:
            timestamp_value = _normalize_timestamp_value(record.get(raw_key))
            if timestamp_value is not None:
                break

        if timestamp_value is None:
            timestamp_value = _normalize_timestamp_value(
                flat_ecs_record.get("@timestamp")
            )

        if timestamp_value is None:
            flat_ecs_record.pop("@timestamp", None)
        else:
            flat_ecs_record["@timestamp"] = timestamp_value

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

    # Make documents immediately searchable for downstream pipeline phases
    es.indices.refresh(index=index)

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
