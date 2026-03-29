"""
Anomaly Detection Service
=========================
Reads feature vectors from the ecs-features Elasticsearch index,
trains an Isolation Forest (PyOD) model on them, and returns the
entities flagged as anomalous (label == 1).
"""

import os
from typing import Any

import numpy as np
import pandas as pd
from pyod.models.iforest import IForest
from elasticsearch import Elasticsearch
from scipy.stats import percentileofscore

from services.ecs_pipeline import get_es_client
from services.feature_extraction import ES_FEATURE_INDEX

# ── Configuration ──────────────────────────────────────────────────────────────

IFOREST_CONTAMINATION = float(os.environ.get("IFOREST_CONTAMINATION", "0.1"))
IFOREST_N_ESTIMATORS = int(os.environ.get("IFOREST_N_ESTIMATORS", "100"))
IFOREST_RANDOM_STATE = int(os.environ.get("IFOREST_RANDOM_STATE", "42"))

# Maximum number of feature vectors to pull from ES for training
MAX_FEATURE_DOCS = int(os.environ.get("MAX_FEATURE_DOCS", "5000"))


# ── 1. Fetch feature vectors from Elasticsearch ────────────────────────────────


def fetch_feature_vectors(
    es: Elasticsearch,
    index: str = ES_FEATURE_INDEX,
    max_docs: int = MAX_FEATURE_DOCS,
) -> list[dict[str, Any]]:
    """
    Retrieve stored feature documents from the ecs-features index.

    Returns a list of dicts, each with:
      - entity      : str
      - entity_type : str
      - entity_value: str
      - features    : dict[str, float]
    """
    if not es.indices.exists(index=index):
        print(f"  [anomaly_detection] Index '{index}' does not exist.")
        return []

    resp = es.search(
        index=index,
        query={"match_all": {}},
        sort=[{"extracted_at": {"order": "desc"}}],
        size=min(max_docs, 1000),
        scroll="2m",
    )

    scroll_id = resp.get("_scroll_id")
    hits = resp["hits"]["hits"]
    docs: list[dict] = [hit["_source"] for hit in hits]

    while hits and len(docs) < max_docs:
        resp = es.scroll(scroll_id=scroll_id, scroll="2m")
        hits = resp["hits"]["hits"]
        docs.extend(hit["_source"] for hit in hits)

    if scroll_id:
        try:
            es.clear_scroll(scroll_id=scroll_id)
        except Exception:
            pass

    print(f"  [anomaly_detection] Fetched {len(docs)} feature vectors from '{index}'")
    return docs[:max_docs]


# ── 2. Build feature matrix ────────────────────────────────────────────────────


def build_feature_matrix(docs: list[dict[str, Any]]) -> tuple[pd.DataFrame, list[str]]:
    """
    Convert a list of ES feature documents into a numeric DataFrame
    suitable for PyOD, plus a parallel list of entity identifiers.

    Returns
    -------
    X        : DataFrame where each row is an entity-window feature vector
    entities : list of entity strings aligned with X rows
    """
    rows: list[dict[str, float]] = []
    entities: list[str] = []

    for doc in docs:
        feature_dict = doc.get("features") or {}
        if not feature_dict:
            continue
        rows.append({k: float(v) for k, v in feature_dict.items()})
        entities.append(doc.get("entity", "unknown"))

    if not rows:
        return pd.DataFrame(), []

    X = pd.DataFrame(rows).fillna(0.0)

    # Align columns across all rows (fillna already handles missing cols)
    print(
        f"  [anomaly_detection] Feature matrix: "
        f"{X.shape[0]} samples × {X.shape[1]} features"
    )
    return X, entities


# ── 3. Train IForest and score ─────────────────────────────────────────────────


def detect_anomalies(
    X: pd.DataFrame,
    entities: list[str],
    contamination: float = IFOREST_CONTAMINATION,
    n_estimators: int = IFOREST_N_ESTIMATORS,
    random_state: int = IFOREST_RANDOM_STATE,
) -> list[dict[str, Any]]:
    """
    Fit an Isolation Forest on X and return the anomalous entities.

    Robustness:
    - Adaptive contamination: bumped to max(contamination, 1/n_samples) so at
      least 1 entity is always flagged on small datasets (n < 10 common in demos).
    - Hard minimum: if IForest still returns 0 anomalies (can happen due to
      float rounding at the threshold boundary), the highest-scoring entity is
      force-flagged with label=1.
    """
    if X.empty:
        return []

    n_samples = len(X)
    # Ensure contamination is high enough that at least 1 sample gets flagged
    effective_contamination = max(contamination, 1.0 / n_samples)
    # PyOD requires contamination < 0.5
    effective_contamination = min(effective_contamination, 0.499)

    if effective_contamination != contamination:
        print(
            f"  [anomaly_detection] Adaptive contamination: "
            f"{contamination} → {effective_contamination:.3f} (n={n_samples})"
        )

    model = IForest(
        contamination=effective_contamination,
        n_estimators=n_estimators,
        random_state=random_state,
    )
    model.fit(X.values)

    labels = model.labels_  # 0 = normal, 1 = anomalous
    scores = model.decision_scores_  # higher = more anomalous

    anomalies: list[dict[str, Any]] = []
    for idx, (entity, label, score) in enumerate(zip(entities, labels, scores)):
        if int(label) == 1:
            anomalies.append(
                {
                    "entity": entity,
                    "anomaly_score": round(float(score), 6),
                    "label": 1,
                    "features": X.iloc[idx].to_dict(),
                }
            )

    # ── Hard minimum: always flag at least the top-scoring entity ──
    if not anomalies:
        top_idx = int(scores.argmax())
        print(
            f"  [anomaly_detection] IForest returned 0 anomalies — "
            f"force-flagging top scorer at index {top_idx}"
        )
        anomalies.append(
            {
                "entity": entities[top_idx],
                "anomaly_score": round(float(scores[top_idx]), 6),
                "label": 1,
                "features": X.iloc[top_idx].to_dict(),
            }
        )

    # Sort by descending anomaly score so the most suspicious come first
    anomalies.sort(key=lambda x: x["anomaly_score"], reverse=True)

    # Compute percentile scores for each anomaly
    all_scores = model.decision_scores_.tolist()
    for anomaly in anomalies:
        raw_score = anomaly["anomaly_score"]
        percentile = percentileofscore(all_scores, raw_score, kind="rank") / 100.0
        anomaly["confidence_score"] = round(float(percentile), 4)
        anomaly["confidence_percentile"] = f"{round(percentile * 100, 1)}%"

    print(
        f"  [anomaly_detection] {len(anomalies)} anomalies detected "
        f"out of {len(entities)} entity-windows"
    )
    return anomalies


# ── 4. Orchestrator ───────────────────────────────────────────────────────────


def run_anomaly_detection(
    es: Elasticsearch | None = None,
    contamination: float = IFOREST_CONTAMINATION,
) -> dict[str, Any]:
    """
    End-to-end anomaly detection pipeline:
    1. Fetch feature vectors from ecs-features index
    2. Build numeric feature matrix
    3. Train IForest and score each entity-window
    4. Return anomalous entities

    Returns a summary dict suitable for API responses.
    """
    if es is None:
        es = get_es_client()

    docs = fetch_feature_vectors(es)
    if not docs:
        return {
            "success": True,
            "message": "No feature vectors found. Run /features/extract first.",
            "total_entity_windows": 0,
            "anomalies_detected": 0,
            "anomalies": [],
        }

    X, entities = build_feature_matrix(docs)
    if X.empty:
        return {
            "success": True,
            "message": "Feature documents contained no numeric features.",
            "total_entity_windows": len(docs),
            "anomalies_detected": 0,
            "anomalies": [],
        }

    anomalies = detect_anomalies(X, entities, contamination=contamination)

    return {
        "success": True,
        "total_entity_windows": len(entities),
        "features_used": list(X.columns),
        "anomalies_detected": len(anomalies),
        "anomalies": anomalies,
    }
