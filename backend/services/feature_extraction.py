"""
Feature Extraction Service
==========================
Reads normalized ECS logs from Elasticsearch, aggregates them into
entity-based time windows, extracts statistical features with tsfresh,
and stores the resulting feature vectors back into Elasticsearch.

The output is designed to be consumed directly by PyOD for outlier detection.
"""

import os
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
    # When no time range is provided, discover the actual data bounds from ES
    if time_from is None and time_to is None:
        try:
            agg_resp = es.search(
                index=index,
                size=0,
                aggs={
                    "min_ts": {"min": {"field": "@timestamp"}},
                    "max_ts": {"max": {"field": "@timestamp"}},
                },
            )
            min_val = agg_resp["aggregations"]["min_ts"].get("value_as_string")
            max_val = agg_resp["aggregations"]["max_ts"].get("value_as_string")
            if min_val and max_val:
                time_from = min_val
                time_to = max_val
        except Exception:
            pass

    if time_from is None or time_to is None:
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
    Determine the primary entity key for UEBA profiling.

    Priority order (most to least specific):
      user.name > user.email > host.name > source.ip > destination.ip > process.name

    If none of the above are present, constructs a descriptive label from
    event.provider + event.action rather than returning an opaque 'unknown'.
    """
    for field in ("user.name", "user.email", "host.name", "source.ip", "destination.ip", "process.name"):
        value = _safe_nested_get(doc, field)
        if value:
            return f"{field}::{value}"

    # Build a descriptive fallback from event context
    provider = _safe_nested_get(doc, "event.provider") or ""
    action   = _safe_nested_get(doc, "event.action") or ""
    outcome  = _safe_nested_get(doc, "event.outcome") or ""
    label_parts = [p for p in (provider, action, outcome) if p]
    if label_parts:
        return f"event::{'_'.join(label_parts)}"

    return "entity::unknown"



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
    if window_minutes <= 0 or sub_interval_minutes <= 0:
        raise ValueError("window_minutes and sub_interval_minutes must be positive")
    if window_minutes % sub_interval_minutes != 0:
        raise ValueError("window_minutes must be divisible by sub_interval_minutes")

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
    window_freq = f"{window_minutes}min"
    sub_interval_seconds = sub_interval_minutes * 60
    df["window_start"] = df["timestamp"].dt.floor(window_freq)
    df["time"] = (
        (df["timestamp"] - df["window_start"]).dt.total_seconds() // sub_interval_seconds
    ).astype(int)

    grouped = (
        df.groupby(["entity", "window_start", "time"], sort=True)
        .agg(
            event_count=("timestamp", "size"),
            unique_actions=("event_action", "nunique"),
            unique_source_ips=("source_ip", "nunique"),
            unique_regions=("cloud_region", "nunique"),
            unique_targets=("target_name", "nunique"),
            write_ratio=("is_write", "mean"),
        )
        .reset_index()
    )

    occupied_windows = (
        grouped[["entity", "window_start"]]
        .drop_duplicates()
        .sort_values(["entity", "window_start"])
        .reset_index(drop=True)
    )
    occupied_windows["window_index"] = occupied_windows.groupby("entity").cumcount()
    occupied_windows["id"] = (
        occupied_windows["entity"] + "__W" + occupied_windows["window_index"].astype(str)
    )

    ts_df = occupied_windows.loc[
        occupied_windows.index.repeat(sub_intervals_per_window)
    ].copy()
    ts_df["time"] = list(range(sub_intervals_per_window)) * len(occupied_windows)
    ts_df = ts_df.merge(
        grouped,
        on=["entity", "window_start", "time"],
        how="left",
    )

    fill_defaults = {
        "event_count": 0,
        "unique_actions": 0,
        "unique_source_ips": 0,
        "unique_regions": 0,
        "unique_targets": 0,
        "write_ratio": 0.0,
    }
    ts_df.fillna(fill_defaults, inplace=True)
    ts_df = ts_df.astype(
        {
            "event_count": int,
            "unique_actions": int,
            "unique_source_ips": int,
            "unique_regions": int,
            "unique_targets": int,
            "time": int,
        }
    )
    ts_df = ts_df[
        [
            "id",
            "time",
            "event_count",
            "unique_actions",
            "unique_source_ips",
            "unique_regions",
            "unique_targets",
            "write_ratio",
        ]
    ]
    print(
        f"  [feature_extraction] Built time-series DataFrame: "
        f"{len(ts_df)} rows, {ts_df['id'].nunique()} entity-windows"
    )
    return ts_df


# ── 3. Extract features with tsfresh ──────────────────────────────────────────


def extract_tsfresh_features(timeseries_df: pd.DataFrame) -> pd.DataFrame:
    if timeseries_df.empty:
        return pd.DataFrame()

    # The Security Logic: Map specific columns to specific math
    # This prevents 'tsfresh' from guessing and creating noise
    security_logic = {
        "event_count": {"maximum": None, "sum_values": None},
        "unique_actions": {"maximum": None},
        "unique_source_ips": {"maximum": None},
        "write_ratio": {"maximum": None, "mean": None}
    }

    features_df = extract_features(
        timeseries_df,
        column_id="id",
        column_sort="time",
        kind_to_fc_parameters=security_logic, # <--- CRITICAL CHANGE HERE
        n_jobs=0,
        disable_progressbar=True,
    )

    impute(features_df)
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

    # Make features immediately searchable for anomaly detection
    es.indices.refresh(index=target_index)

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
