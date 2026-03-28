# Feature Extraction Pipeline — Walkthrough

## What was built

A tsfresh-based feature extraction pipeline that bridges your ECS normalisation stage and PyOD outlier detection.

The current implementation is optimized for sparse long-range data. It scales with the number of events and occupied windows, not with the total elapsed time spanned by the dataset.

### Files created/modified

| File | Change |
|---|---|
| [feature_extraction.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/services/feature_extraction.py) | Core pipeline: fetch → occupied-window bucketing → extract → store |
| [features.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/api/features.py) | **NEW** — `POST /features/extract`, `GET /features/latest` |
| [main.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/main.py) | Registered `/features` router |
| [pyproject.toml](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/pyproject.toml) | Added `tsfresh>=0.20.0`, `pandas>=2.0.0` |
| [test_feature_extraction.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/tests/test_feature_extraction.py) | Unit tests including sparse long-timeline coverage |

## How it works

```mermaid
flowchart LR
    A["ecs-logs\n(Elasticsearch)"] -->|scroll query| B["fetch_ecs_logs()"]
    B --> C["build_entity_timeseries()"]
    C -->|"DataFrame:\nid | time | signals"| D["extract_tsfresh_features()"]
    D -->|"Feature matrix:\n6 features/entity-window"| E["store_features()"]
    E --> F["ecs-features\n(Elasticsearch)"]
    F -.->|"next stage"| G["PyOD\nOutlier Detection"]
```

### Pipeline stages

1. **Fetch** — Scroll-queries `ecs-logs` for a time range (default: last hour)
2. **Entity resolution** — Resolves the profiling key using `user.name` → `user.email` → `source.ip` → fallback
3. **Occupied-window bucketing** — Floors each event timestamp into a 5-minute `window_start`, computes its 1-minute sub-interval offset, and groups only the buckets that actually contain events
4. **Zero-fill inside occupied windows only** — Expands each occupied window to its 5 expected sub-interval rows so the series is well-formed for feature extraction, but does not materialize empty windows across inactive days or months
5. **Signal computation** — Per sub-interval: event count, unique actions, unique IPs, unique regions, unique targets, write ratio
6. **tsfresh extraction** — Applies a fixed `security_logic` mapping and currently extracts 6 deterministic features per entity-window
7. **Store** — Bulk-inserts feature vectors into `ecs-features` index with entity metadata

### Why this methodology changed

The original approach iterated through every 5-minute window between the global minimum and maximum timestamp for every entity. That made sparse long-range datasets extremely expensive because runtime scaled with elapsed wall-clock time rather than actual event volume.

The current approach computes each event's bucket directly and aggregates only occupied buckets. In practical terms:

- Old behavior: cost scaled with `entities × total_time_span`
- New behavior: cost scales with `events + occupied_windows`

This makes the pipeline robust for datasets covering hours, months, or years as long as the number of actual events remains manageable.

For example, a 75-record CloudTrail file spread across roughly 8 months would previously imply tens of thousands of 5-minute windows. With occupied-window bucketing, the same dataset produces only the windows that contain activity.

### Feature output structure (in `ecs-features`)

```json
{
  "entity": "user.name::bhavin_cli",
  "entity_type": "user.name",
  "entity_value": "bhavin_cli",
  "feature_count": 6,
  "extracted_at": "2026-03-27T...",
  "features": {
    "event_count__maximum": 2.0,
    "event_count__sum_values": 5.0,
    "unique_actions__maximum": 2.0,
    "unique_source_ips__maximum": 1.0,
    "write_ratio__maximum": 1.0
  }
}
```

### Current extracted features

The current `security_logic` configuration extracts:

- `event_count__maximum`
- `event_count__sum_values`
- `unique_actions__maximum`
- `unique_source_ips__maximum`
- `write_ratio__maximum`
- `write_ratio__mean`

## Test results

```
Running smoke tests...
  ✓ Helper tests passed
  ✓ Time-series building tests passed
  ✓ Feature extraction tests passed

All tests passed! ✅
```

## Usage

### Trigger extraction (with running ES + ingested logs)

```bash
# Extract features from logs in the last hour
curl -X POST http://localhost:8000/features/extract

# Extract for a specific time range
curl -X POST http://localhost:8000/features/extract \
  -H "Content-Type: application/json" \
  -d '{"time_from": "2021-03-02T21:00:00Z", "time_to": "2021-03-02T22:00:00Z"}'

# Inspect stored features
curl http://localhost:8000/features/latest

# Query ES directly
curl http://localhost:9200/ecs-features/_search?pretty
```

### PyOD consumption (next step)

The `ecs-features` index stores flat feature vectors that can be loaded directly into a pandas DataFrame for PyOD:

```python
from services.feature_extraction import fetch_ecs_logs, get_es_client
# Query ecs-features, extract the 'features' dict from each doc,
# stack into a DataFrame → feed to PyOD models (e.g. IForest, ECOD)
```
