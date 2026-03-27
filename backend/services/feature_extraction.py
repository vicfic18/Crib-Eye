"""
Feature Extraction Service
==========================
Reads normalized ECS logs from Elasticsearch, aggregates them into
entity-based time windows, extracts statistical features with tsfresh,
and stores the resulting feature vectors back into Elasticsearch.

The output is designed to be consumed directly by PyOD for outlier detection.
"""

import os
import math
import warnings
from datetime import datetime, timezone, timedelta
from typing import Any

import pandas as pd
from tsfresh import extract_features
from tsfresh.feature_extraction import MinimalFCParameters
from tsfresh.utilities.dataframe_functions import impute
from elasticsearch import Elasticsearch, helpers

from services.ecs_pipeline import get_es_client, ES_HOST

# ── Configuration ──────────────────────────────────────────────────────────────

ES_SOURCE_INDEX = os.environ.get("ES_SOURCE_INDEX", "ecs-logs")
ES_FEATURE_INDEX = os.environ.get("ES_FEATURE_INDEX", "ecs-features")

FEATURE_WINDOW_MINUTES = int(os.environ.get("FEATURE_WINDOW_MINUTES", "5"))
SUB_INTERVAL_MINUTES = int(os.environ.get("SUB_INTERVAL_MINUTES", "1"))

# Suppress tsfresh progress bars and verbosity in production
warnings.filterwarnings("ignore", module="tsfresh")


# ── 1. Fetch ECS logs from Elasticsearch ───────────────────────────────────────


def fetch_ecs_logs(
    es: Elasticsearch,
    index: str = ES_SOURCE_INDEX,
    time_from: str | None = None,
    time_to: str | None = None,
    max_docs: int = 10_000,
) -> list[dict[str, Any]]:
    """
    Scroll-query the ECS logs index for documents within a time range.

    Parameters
    ----------
    es : Elasticsearch client
    index : index name (default: ecs-logs)
    time_from : ISO-8601 lower bound (inclusive). None = 1 hour ago.
    time_to : ISO-8601 upper bound (inclusive). None = now.
    max_docs : safety cap on number of documents fetched.

    Returns
    -------
    List of raw _source dicts from Elasticsearch.
    """
    now = datetime.now(timezone.utc)

    if time_from is None:
        time_from = (now - timedelta(hours=1)).isoformat()
    if time_to is None:
        time_to = now.isoformat()

    query = {
        "bool": {
            "filter": [
                {
                    "range": {
                        "@timestamp": {
                            "gte": time_from,
                            "lte": time_to,
                        }
                    }
                }
            ]
        }
    }

    docs: list[dict] = []
    resp = es.search(
        index=index,
        query=query,
        size=min(max_docs, 1000),
        sort=[{"@timestamp": "asc"}],
        scroll="2m",
    )

    scroll_id = resp.get("_scroll_id")
    hits = resp["hits"]["hits"]
    docs.extend(hit["_source"] for hit in hits)

    while hits and len(docs) < max_docs:
        resp = es.scroll(scroll_id=scroll_id, scroll="2m")
        hits = resp["hits"]["hits"]
        docs.extend(hit["_source"] for hit in hits)

    if scroll_id:
        try:
            es.clear_scroll(scroll_id=scroll_id)
        except Exception:
            pass

    print(f"  [feature_extraction] Fetched {len(docs)} ECS logs from '{index}'")
    return docs[:max_docs]


# ── 2. Build entity-based time-series DataFrame ───────────────────────────────


def _safe_nested_get(doc: dict, dotted_key: str, default=None):
    """Safely traverse nested dicts with a dotted key path."""
    parts = dotted_key.split(".")
    current = doc
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return default
        if current is None:
            return default
    return current


def _resolve_entity(doc: dict) -> str:
    """
    Determine the entity key for UEBA profiling.
    Priority: user.name > user.email > source.ip > "unknown"
    """
    for field in ("user.name", "user.email", "source.ip"):
        value = _safe_nested_get(doc, field)
        if value:
            return f"{field}::{value}"
    return "unknown::unknown"


def _parse_timestamp(ts_value) -> datetime | None:
    """Parse an @timestamp value into a datetime, handling common formats."""
    if ts_value is None:
        return None
    if isinstance(ts_value, datetime):
        return ts_value

    ts_str = str(ts_value)
    # Try ISO-8601 first
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(ts_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    # Epoch seconds / milliseconds
    try:
        epoch = float(ts_str)
        if epoch > 1e12:  # milliseconds
            epoch /= 1000
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (ValueError, OSError):
        pass

    return None


def build_entity_timeseries(
    logs: list[dict],
    window_minutes: int = FEATURE_WINDOW_MINUTES,
    sub_interval_minutes: int = SUB_INTERVAL_MINUTES,
) -> pd.DataFrame:
    """
    Group ECS logs by entity and time window, then compute numeric signals
    per sub-interval. Returns a DataFrame in tsfresh format:

        id       | time | event_count | unique_actions | unique_source_ips | ...
        user::X_W0 |  0   |     3       |       2        |        1          | ...
        user::X_W0 |  1   |     1       |       1        |        1          | ...

    Parameters
    ----------
    logs : list of ECS _source dicts
    window_minutes : size of each aggregation window (default: 5)
    sub_interval_minutes : granularity within each window (default: 1)
    """
    sub_intervals_per_window = window_minutes // sub_interval_minutes

    # Parse and annotate each log
    annotated: list[dict] = []
    for doc in logs:
        ts = _parse_timestamp(doc.get("@timestamp"))
        if ts is None:
            continue

        entity = _resolve_entity(doc)
        event_action = _safe_nested_get(doc, "event.action") or "unknown"
        source_ip = _safe_nested_get(doc, "source.ip") or "unknown"
        cloud_region = _safe_nested_get(doc, "cloud.region") or "unknown"
        target_name = _safe_nested_get(doc, "user.target.name") or "none"

        read_only = _safe_nested_get(doc, "aws.cloudtrail.read_only")
        is_write = 0 if read_only is True else 1 if read_only is False else 0

        annotated.append(
            {
                "timestamp": ts,
                "entity": entity,
                "event_action": event_action,
                "source_ip": source_ip,
                "cloud_region": cloud_region,
                "target_name": target_name,
                "is_write": is_write,
            }
        )

    if not annotated:
        return pd.DataFrame(
            columns=["id", "time", "event_count", "unique_actions",
                     "unique_source_ips", "unique_regions",
                     "unique_targets", "write_ratio"]
        )

    df = pd.DataFrame(annotated)
    df.sort_values("timestamp", inplace=True)

    # Determine global time boundaries
    t_min = df["timestamp"].min()
    t_max = df["timestamp"].max()

    total_span_minutes = max(
        (t_max - t_min).total_seconds() / 60, window_minutes
    )
    n_windows = max(1, math.ceil(total_span_minutes / window_minutes))

    rows: list[dict] = []

    for entity, group in df.groupby("entity"):
        for w_idx in range(n_windows):
            w_start = t_min + timedelta(minutes=w_idx * window_minutes)
            w_end = w_start + timedelta(minutes=window_minutes)

            window_data = group[
                (group["timestamp"] >= w_start) & (group["timestamp"] < w_end)
            ]

            series_id = f"{entity}__W{w_idx}"

            for s_idx in range(sub_intervals_per_window):
                s_start = w_start + timedelta(minutes=s_idx * sub_interval_minutes)
                s_end = s_start + timedelta(minutes=sub_interval_minutes)

                sub_data = window_data[
                    (window_data["timestamp"] >= s_start)
                    & (window_data["timestamp"] < s_end)
                ]

                event_count = len(sub_data)
                unique_actions = sub_data["event_action"].nunique() if event_count > 0 else 0
                unique_source_ips = sub_data["source_ip"].nunique() if event_count > 0 else 0
                unique_regions = sub_data["cloud_region"].nunique() if event_count > 0 else 0
                unique_targets = sub_data["target_name"].nunique() if event_count > 0 else 0
                write_ratio = sub_data["is_write"].mean() if event_count > 0 else 0.0

                rows.append(
                    {
                        "id": series_id,
                        "time": s_idx,
                        "event_count": event_count,
                        "unique_actions": unique_actions,
                        "unique_source_ips": unique_source_ips,
                        "unique_regions": unique_regions,
                        "unique_targets": unique_targets,
                        "write_ratio": write_ratio,
                    }
                )

    ts_df = pd.DataFrame(rows)
    print(
        f"  [feature_extraction] Built time-series DataFrame: "
        f"{len(ts_df)} rows, {ts_df['id'].nunique()} entity-windows"
    )
    return ts_df


# ── 3. Extract features with tsfresh ──────────────────────────────────────────


def extract_tsfresh_features(timeseries_df: pd.DataFrame) -> pd.DataFrame:
    """
    Run tsfresh feature extraction with MinimalFCParameters on the
    entity-windowed time-series DataFrame.

    Returns a DataFrame with one row per entity-window (indexed by `id`)
    and ~240 feature columns (6 signals × ~40 minimal features each).
    """
    if timeseries_df.empty:
        print("  [feature_extraction] Empty time-series, skipping extraction")
        return pd.DataFrame()

    signal_columns = [
        "event_count",
        "unique_actions",
        "unique_source_ips",
        "unique_regions",
        "unique_targets",
        "write_ratio",
    ]

    features_df = extract_features(
        timeseries_df,
        column_id="id",
        column_sort="time",
        column_value=None,  # multiple signal columns
        default_fc_parameters=MinimalFCParameters(),
        n_jobs=0,  # single-threaded to avoid multiprocessing overhead
        disable_progressbar=True,
    )

    # Replace NaN/Inf with 0 so PyOD doesn't choke
    impute(features_df)

    print(
        f"  [feature_extraction] Extracted {features_df.shape[1]} features "
        f"for {features_df.shape[0]} entity-windows"
    )
    return features_df


# ── 4. Store feature vectors in Elasticsearch ─────────────────────────────────


def _ensure_feature_index(es: Elasticsearch, index: str = ES_FEATURE_INDEX):
    """Create the feature index with appropriate mappings if it doesn't exist."""
    if es.indices.exists(index=index):
        return

    es.indices.create(
        index=index,
        body={
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
            },
            "mappings": {
                "properties": {
                    "entity": {"type": "keyword"},
                    "entity_type": {"type": "keyword"},
                    "entity_value": {"type": "keyword"},
                    "window_start": {"type": "date"},
                    "window_end": {"type": "date"},
                    "source_index": {"type": "keyword"},
                    "extracted_at": {"type": "date"},
                    "feature_count": {"type": "integer"},
                    # 'features' is a flat object with dynamic float fields
                    "features": {"type": "object", "enabled": True},
                }
            },
        },
    )
    print(f"  [feature_extraction] Created index '{index}'")


def store_features(
    es: Elasticsearch,
    features_df: pd.DataFrame,
    window_minutes: int = FEATURE_WINDOW_MINUTES,
    source_index: str = ES_SOURCE_INDEX,
    target_index: str = ES_FEATURE_INDEX,
) -> tuple[int, int]:
    """
    Bulk-insert feature vectors into the ecs-features index.

    Each document contains:
    - entity / entity_type / entity_value
    - window_start / window_end
    - features (flat dict of feature_name → float)
    - metadata (source_index, extracted_at, feature_count)
    """
    if features_df.empty:
        return 0, 0

    _ensure_feature_index(es, target_index)

    now_iso = datetime.now(timezone.utc).isoformat()

    def _actions():
        for series_id, row in features_df.iterrows():
            # Parse entity and window from the series_id: "user.name::bhavin_cli__W0"
            parts = str(series_id).rsplit("__W", 1)
            entity_full = parts[0]
            window_idx = int(parts[1]) if len(parts) > 1 else 0

            # Split entity into type::value
            if "::" in entity_full:
                entity_type, entity_value = entity_full.split("::", 1)
            else:
                entity_type, entity_value = "unknown", entity_full

            # Feature dict: sanitize column names for ES (no dots allowed in field names)
            feature_dict = {}
            for col, val in row.items():
                # tsfresh column names like 'event_count__sum_values' are fine
                # but some may contain characters ES doesn't like
                safe_col = str(col).replace('"', "").replace(" ", "_")
                feature_dict[safe_col] = float(val) if pd.notna(val) else 0.0

            doc = {
                "entity": entity_full,
                "entity_type": entity_type,
                "entity_value": entity_value,
                "window_index": window_idx,
                "window_start": None,  # filled by caller if needed
                "window_end": None,
                "source_index": source_index,
                "extracted_at": now_iso,
                "feature_count": len(feature_dict),
                "features": feature_dict,
            }

            yield {"_index": target_index, "_source": doc}

    success, failed = helpers.bulk(
        es,
        _actions(),
        chunk_size=500,
        max_retries=3,
        raise_on_error=False,
    )

    if failed:
        print(f"  [feature_extraction] {len(failed)} insertion failures (sample):")
        for err in (failed if isinstance(failed, list) else [])[:2]:
            print(f"    {err}")

    print(
        f"  [feature_extraction] Stored {success} feature vectors in '{target_index}'"
    )
    return success, len(failed) if isinstance(failed, list) else failed


# ── 5. Orchestrator ───────────────────────────────────────────────────────────


def run_feature_extraction(
    time_from: str | None = None,
    time_to: str | None = None,
    es: Elasticsearch | None = None,
) -> dict[str, Any]:
    """
    End-to-end feature extraction pipeline:
    1. Fetch ECS logs from Elasticsearch
    2. Build entity-based time-series
    3. Extract features with tsfresh
    4. Store feature vectors back into Elasticsearch

    Returns a summary dict suitable for API responses.
    """
    if es is None:
        es = get_es_client()

    # Step 1: Fetch logs
    logs = fetch_ecs_logs(es, ES_SOURCE_INDEX, time_from, time_to)
    if not logs:
        return {
            "success": True,
            "message": "No logs found in the specified time range",
            "logs_fetched": 0,
            "features_stored": 0,
        }

    # Step 2: Build time-series
    ts_df = build_entity_timeseries(logs, FEATURE_WINDOW_MINUTES, SUB_INTERVAL_MINUTES)
    if ts_df.empty:
        return {
            "success": True,
            "message": "No valid timestamped logs to process",
            "logs_fetched": len(logs),
            "features_stored": 0,
        }

    # Step 3: Extract features
    features_df = extract_tsfresh_features(ts_df)
    if features_df.empty:
        return {
            "success": True,
            "message": "Feature extraction produced no results",
            "logs_fetched": len(logs),
            "entity_windows": 0,
            "features_stored": 0,
        }

    # Step 4: Store in ES
    stored, failed = store_features(es, features_df)

    return {
        "success": True,
        "logs_fetched": len(logs),
        "entity_windows": features_df.shape[0],
        "features_per_entity": features_df.shape[1],
        "features_stored": stored,
        "features_failed": failed,
    }
