# Feature Extraction Pipeline — Walkthrough

## What was built

A tsfresh-based feature extraction pipeline that bridges your ECS normalisation stage and PyOD outlier detection.

### Files created/modified

| File | Change |
|---|---|
| [feature_extraction.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/services/feature_extraction.py) | **NEW** — Core pipeline: fetch → window → extract → store |
| [features.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/api/features.py) | **NEW** — `POST /features/extract`, `GET /features/latest` |
| [main.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/main.py) | Registered `/features` router |
| [pyproject.toml](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/pyproject.toml) | Added `tsfresh>=0.20.0`, `pandas>=2.0.0` |
| [test_feature_extraction.py](file:///home/vicfic/prog/hacks/barclays/Crib-Eye/backend/tests/test_feature_extraction.py) | **NEW** — 10 unit tests |

## How it works

```mermaid
flowchart LR
    A["ecs-logs\n(Elasticsearch)"] -->|scroll query| B["fetch_ecs_logs()"]
    B --> C["build_entity_timeseries()"]
    C -->|"DataFrame:\nid | time | signals"| D["extract_tsfresh_features()"]
    D -->|"Feature matrix:\n60 features/entity"| E["store_features()"]
    E --> F["ecs-features\n(Elasticsearch)"]
    F -.->|"next stage"| G["PyOD\nOutlier Detection"]
```

### Pipeline stages

1. **Fetch** — Scroll-queries `ecs-logs` for a time range (default: last hour)
2. **Window** — Groups logs by entity (`user.name` → `source.ip` → fallback) into 5-min windows with 1-min sub-intervals
3. **Signal computation** — Per sub-interval: event count, unique actions, unique IPs, unique regions, unique targets, write ratio
4. **tsfresh extraction** — `MinimalFCParameters` produces ~60 statistical features (mean, median, variance, sum, min, max, etc.) per entity-window
5. **Store** — Bulk-inserts feature vectors into `ecs-features` index with entity metadata

### Feature output structure (in `ecs-features`)

```json
{
  "entity": "user.name::bhavin_cli",
  "entity_type": "user.name",
  "entity_value": "bhavin_cli",
  "feature_count": 60,
  "extracted_at": "2026-03-27T...",
  "features": {
    "event_count__sum_values": 5.0,
    "event_count__variance": 0.3,
    "unique_actions__mean": 1.8,
    "write_ratio__maximum": 1.0
  }
}
```

## Test results

```
Running smoke tests...
  ✓ Helper tests passed
  ✓ Time-series building tests passed (10 rows, 2 entity-windows)
  ✓ Feature extraction tests passed (60 features, 0 NaN values)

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
