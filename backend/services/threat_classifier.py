"""
Threat Classifier Service
=========================
Classifies anomaly clusters against the MITRE ATT&CK knowledge base
using a LangGraph ReAct agent that actively queries the ATT&CK database
to ground its classification in real technique descriptions.

The output enriches ECS events with threat.* fields and stores
classification results in Elasticsearch.
"""

import json
import os
import re
from datetime import datetime, timezone
from typing import Any

from elasticsearch import Elasticsearch

from services.ecs_pipeline import get_es_client
from services.agent_classifier import agent_classify
from services.attack_kb import (
    get_technique,
    score_candidates_by_keywords,
    compute_datasource_bonus,
)


# ── Configuration ───────────────────────────────────────────────���────────────

ES_CLUSTER_INDEX = os.environ.get("ES_CLUSTER_INDEX", "ecs-clusters")
ES_CLASSIFY_INDEX = os.environ.get("ES_CLASSIFY_INDEX", "ecs-classifications")
ES_LOG_INDEX = os.environ.get("ES_LOG_INDEX", "ecs-logs")

PRE_ENRICH_TOP_K = int(os.environ.get("PRE_ENRICH_TOP_K", "12"))
PRE_ENRICH_CANDIDATE_POOL = int(os.environ.get("PRE_ENRICH_CANDIDATE_POOL", "40"))
PRE_ENRICH_HINT_WEIGHT = float(os.environ.get("PRE_ENRICH_HINT_WEIGHT", "0.35"))
PRIOR_BLEND_WEIGHT = float(os.environ.get("PRIOR_BLEND_WEIGHT", "0.25"))


# ── 0. Pre-enrichment ────────────────────────────────────────────────────────

_ACTION_TOKEN_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|\d+")
_TEXT_TOKEN_RE = re.compile(r"[a-z0-9]{2,40}")

_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over",
    "event", "events", "request", "response", "message", "detail", "details",
    "label", "labels", "field", "fields", "value", "values", "type", "kind",
    "data", "info", "status", "version", "original", "record", "records",
    "errorcode", "errormessage", "eventversion", "requestid", "eventtype",
    "amazonaws", "cloudtrail", "com", "json", "null", "none", "true", "false",
}

_AUTH_ACTION_HINT_TOKENS = {
    "access", "accesskey", "key", "token", "session", "credential", "credentials",
    "password", "auth", "authenticate", "authentication", "signin", "login",
    "user", "account", "role", "assume", "identity",
}

_FAILURE_TEXT_HINTS = {
    "denied", "forbidden", "unauthorized", "invalid", "failure", "failed",
    "nosuchentity", "notauthorized", "error", "exception",
}


def _is_useful_token(token: str) -> bool:
    """Drop low-signal and noisy tokens for corpus-agnostic scoring."""
    if len(token) < 3 or len(token) > 40:
        return False
    if token in _STOPWORDS:
        return False
    if token.isdigit():
        return False
    if not any(ch.isalpha() for ch in token):
        return False
    if len(token) >= 20 and sum(ch.isdigit() for ch in token) > 6:
        return False
    return True


def _split_action_tokens(action: str) -> list[str]:
    """Split action names robustly across camel/snake/kebab/dotted styles."""
    if not action:
        return []

    normalized = action.replace(".", " ").replace("-", " ").replace("_", " ")
    tokens: list[str] = []

    for chunk in normalized.split():
        parts = _ACTION_TOKEN_RE.findall(chunk) or [chunk]
        for part in parts:
            token = part.strip().lower()
            if token and _is_useful_token(token):
                tokens.append(token)

    return tokens


def _tokenize_text(value: Any) -> list[str]:
    """Tokenize arbitrary text values while filtering low-quality noise."""
    if value is None:
        return []

    text = str(value).strip().lower()
    if not text:
        return []

    return [t for t in _TEXT_TOKEN_RE.findall(text) if _is_useful_token(t)]


def _extract_actor_and_target_identity(evt: dict) -> tuple[str, str]:
    """Best-effort actor/target extraction from normalized ECS events."""
    user_block = evt.get("user") or {}
    actor = user_block.get("name") or user_block.get("id") or ""

    target_block = user_block.get("target") or {}
    target = target_block.get("name") or target_block.get("id") or ""

    cloudtrail = ((evt.get("aws") or {}).get("cloudtrail") or {})
    identity = cloudtrail.get("user_identity") or {}

    if not actor:
        actor = identity.get("userName") or identity.get("principalId") or ""

    if not actor and isinstance(identity.get("arn"), str):
        arn = identity.get("arn", "")
        if "/" in arn:
            actor = arn.rsplit("/", 1)[-1]

    if isinstance(actor, str) and ":" in actor:
        actor = actor.split(":")[-1]

    if not target:
        req = cloudtrail.get("request_parameters") or {}
        if isinstance(req, dict):
            for key in (
                "userName",
                "username",
                "targetUserName",
                "roleName",
                "roleSessionName",
                "accessKeyId",
                "principalId",
            ):
                value = req.get(key)
                if isinstance(value, str) and value.strip():
                    target = value.strip()
                    break

    return str(actor), str(target)


def _event_has_failure_signal(evt: dict) -> bool:
    """Vendor-agnostic failure signal detection used for behavior hints."""
    event_block = evt.get("event") or {}
    if str(event_block.get("outcome", "")).strip().lower() == "failure":
        return True

    action_tokens = set(_split_action_tokens(str(event_block.get("action", ""))))
    if action_tokens & _FAILURE_TEXT_HINTS:
        return True

    labels = evt.get("labels") or {}
    for key, value in labels.items():
        key_text = str(key).lower()
        val_text = str(value).lower()
        if ("error" in key_text or "fail" in key_text) and str(value).strip():
            return True
        if any(hint in val_text for hint in _FAILURE_TEXT_HINTS):
            return True

    error_block = evt.get("error")
    if isinstance(error_block, dict):
        for value in error_block.values():
            if str(value).strip():
                return True

    return False


def _collect_event_keywords_and_hints(
    events: list[dict],
) -> tuple[set[str], set[str], set[str], dict[str, float]]:
    """Extract raw lexical evidence and generalized behavior-hint keywords."""
    raw_keywords: set[str] = set()
    event_fields: set[str] = set()

    identity_events = 0
    target_events = 0
    cross_identity_events = 0
    auth_like_events = 0
    success_like_events = 0
    failure_like_events = 0

    for evt in events:
        event_block = evt.get("event") or {}

        action_tokens = _split_action_tokens(str(event_block.get("action", "")))
        provider_tokens = _split_action_tokens(str(event_block.get("provider", "")))
        raw_keywords.update(action_tokens)
        raw_keywords.update(provider_tokens)

        # Label keys and values often carry critical vendor-specific context.
        labels = evt.get("labels") or {}
        for key, value in labels.items():
            raw_keywords.update(_tokenize_text(key))
            raw_keywords.update(_tokenize_text(value))

        # Pull additional textual evidence from common ECS fields.
        for path in (
            ("error", "message"),
            ("error", "code"),
            ("user_agent", "original"),
            ("process", "name"),
            ("process", "command_line"),
            ("file", "path"),
            ("dns", "question"),
        ):
            cursor: Any = evt
            for segment in path:
                if not isinstance(cursor, dict):
                    cursor = None
                    break
                cursor = cursor.get(segment)
            raw_keywords.update(_tokenize_text(cursor))

        actor, target = _extract_actor_and_target_identity(evt)
        if actor:
            identity_events += 1
            raw_keywords.update(_tokenize_text(actor))
        if target:
            target_events += 1
            raw_keywords.update(_tokenize_text(target))
        if actor and target and actor != target:
            cross_identity_events += 1

        action_token_set = set(action_tokens)
        if action_token_set & _AUTH_ACTION_HINT_TOKENS:
            auth_like_events += 1

        if _event_has_failure_signal(evt):
            failure_like_events += 1
        else:
            success_like_events += 1

        for field_prefix in (
            "process",
            "user",
            "source",
            "destination",
            "file",
            "dns",
            "cloud",
            "network",
            "host",
        ):
            sub = evt.get(field_prefix)
            if isinstance(sub, dict):
                for subkey in sub:
                    event_fields.add(f"{field_prefix}.{subkey}")

    total = max(len(events), 1)
    identity_ratio = identity_events / total
    target_ratio = target_events / total
    cross_ratio = cross_identity_events / total
    auth_like_ratio = auth_like_events / total
    success_ratio = success_like_events / total
    failure_ratio = failure_like_events / total

    hint_keywords: set[str] = set()
    if auth_like_ratio >= 0.25:
        hint_keywords.update({"account", "credential", "access", "identity", "authentication"})
    if target_ratio >= 0.20:
        hint_keywords.update({"account", "user", "identity", "credential"})
    if cross_ratio >= 0.05:
        hint_keywords.update({"account", "credential", "identity", "valid", "abuse"})
    if failure_ratio >= 0.35 and auth_like_ratio >= 0.20:
        hint_keywords.update({"credential", "authentication", "password", "brute"})
    if success_ratio >= 0.35 and auth_like_ratio >= 0.20:
        hint_keywords.update({"valid", "account", "authentication"})

    metrics = {
        "total": float(total),
        "identity_ratio": round(identity_ratio, 3),
        "target_ratio": round(target_ratio, 3),
        "cross_ratio": round(cross_ratio, 3),
        "auth_like_ratio": round(auth_like_ratio, 3),
        "success_ratio": round(success_ratio, 3),
        "failure_ratio": round(failure_ratio, 3),
    }

    return raw_keywords, event_fields, hint_keywords, metrics


def _normalize_channel_scores(candidates: list[dict]) -> dict[str, float]:
    """Normalize a candidate list to 0..1 by keyword_score."""
    if not candidates:
        return {}

    max_score = max(float(c.get("keyword_score", 0.0)) for c in candidates)
    if max_score <= 0:
        return {c["technique_id"]: 0.0 for c in candidates}

    return {
        c["technique_id"]: round(float(c.get("keyword_score", 0.0)) / max_score, 6)
        for c in candidates
    }


def _merge_candidate_channels(
    raw_candidates: list[dict],
    hint_candidates: list[dict],
    limit: int,
) -> list[dict]:
    """Blend lexical and behavioral candidate channels into a unified ranking."""
    raw_norm = _normalize_channel_scores(raw_candidates)
    hint_norm = _normalize_channel_scores(hint_candidates)

    merged: dict[str, dict] = {}

    def _ensure_entry(candidate: dict) -> dict:
        tid = candidate["technique_id"]
        if tid not in merged:
            merged[tid] = {
                "technique_id": tid,
                "name": candidate["name"],
                "tactics": candidate["tactics"],
                "matched_keywords": set(),
                "raw_channel_score": 0.0,
                "hint_channel_score": 0.0,
                "keyword_score": 0.0,
            }
        return merged[tid]

    for candidate in raw_candidates:
        entry = _ensure_entry(candidate)
        tid = candidate["technique_id"]
        entry["raw_channel_score"] = max(entry["raw_channel_score"], raw_norm.get(tid, 0.0))
        entry["matched_keywords"].update(candidate.get("matched_keywords", []))

    for candidate in hint_candidates:
        entry = _ensure_entry(candidate)
        tid = candidate["technique_id"]
        entry["hint_channel_score"] = max(entry["hint_channel_score"], hint_norm.get(tid, 0.0))
        entry["matched_keywords"].update(candidate.get("matched_keywords", []))

    for entry in merged.values():
        raw_score = float(entry["raw_channel_score"])
        hint_score = float(entry["hint_channel_score"])
        entry["keyword_score"] = round(
            ((1.0 - PRE_ENRICH_HINT_WEIGHT) * raw_score)
            + (PRE_ENRICH_HINT_WEIGHT * hint_score),
            6,
        )
        entry["matched_keywords"] = sorted(entry["matched_keywords"])

    ranked = sorted(
        merged.values(),
        key=lambda x: (
            x["keyword_score"],
            x["hint_channel_score"],
            x["raw_channel_score"],
        ),
        reverse=True,
    )
    return ranked[:limit]


def pre_enrich_cluster(events: list[dict]) -> tuple[str, list[dict]]:
    """
    Pre-compute ATT&CK candidates from two generalized evidence channels:
    - lexical channel (tokens directly extracted from events)
    - behavioral channel (dataset-agnostic behavior hints)
    """
    raw_keywords, event_fields, hint_keywords, metrics = _collect_event_keywords_and_hints(events)

    if not raw_keywords and not hint_keywords:
        return "", []

    pool_limit = max(PRE_ENRICH_TOP_K, PRE_ENRICH_CANDIDATE_POOL)
    raw_candidates = (
        score_candidates_by_keywords(sorted(raw_keywords), limit=pool_limit)
        if raw_keywords else []
    )
    hint_candidates = (
        score_candidates_by_keywords(sorted(hint_keywords), limit=pool_limit)
        if hint_keywords else []
    )

    candidates = _merge_candidate_channels(
        raw_candidates=raw_candidates,
        hint_candidates=hint_candidates,
        limit=PRE_ENRICH_TOP_K,
    )
    if not candidates:
        return "", []

    tech_ids = [c["technique_id"] for c in candidates]
    details = [get_technique(tid) for tid in tech_ids]

    grounded_candidates = []
    lines = [
        "=== PRE-ANALYSIS: CANDIDATE TECHNIQUES ===",
        "(Blended lexical + behavioral evidence scoring against MITRE ATT&CK)",
        (
            "Behavior metrics: "
            f"auth_like={metrics['auth_like_ratio']}, cross_identity={metrics['cross_ratio']}, "
            f"success={metrics['success_ratio']}, failure={metrics['failure_ratio']}"
        ),
        "",
    ]

    for candidate, detail in zip(candidates, details):
        if detail is None:
            continue

        ds_bonus = compute_datasource_bonus(detail, event_fields)
        tactics = ", ".join(detail["tactics"])
        matched = ", ".join(candidate["matched_keywords"][:10])
        desc = detail["description"][:500].replace("\n", " ")

        grounded_candidates.append({
            "technique_id": detail["technique_id"],
            "name": detail["name"],
            "tactics": detail["tactics"],
            "tactic_phases": detail.get("tactic_phases", []),
            "is_subtechnique": detail["is_subtechnique"],
            "keyword_score": candidate["keyword_score"],
            "raw_channel_score": candidate["raw_channel_score"],
            "hint_channel_score": candidate["hint_channel_score"],
            "ds_bonus": ds_bonus,
            "matched_keywords": candidate["matched_keywords"],
        })

        lines.append(f"--- {detail['technique_id']}: {detail['name']} ---")
        lines.append(f"  Tactics: {tactics}")
        lines.append(
            "  Evidence Score: "
            f"{candidate['keyword_score']:.3f} "
            f"(lexical={candidate['raw_channel_score']:.3f}, behavioral={candidate['hint_channel_score']:.3f}) "
            f"| Data Source Bonus: {ds_bonus:.3f}"
        )
        lines.append(f"  Matched Keywords: {matched}")
        lines.append(f"  Description: {desc}...")
        lines.append("")

    print(
        "  [pre_enrich] Generated "
        f"{len(grounded_candidates)} candidates "
        f"(raw_keywords={len(raw_keywords)}, behavior_hints={len(hint_keywords)})"
    )
    return "\n".join(lines), grounded_candidates


def _blend_with_candidate_prior(
    classifications: list[dict],
    grounded_candidates: list[dict],
) -> list[dict]:
    """Blend agent confidence with evidence priors for returned techniques."""
    if not classifications:
        return grounded_candidates_to_results(grounded_candidates)
    if not grounded_candidates:
        return classifications

    prior_max = max(float(c.get("keyword_score", 0.0)) for c in grounded_candidates)
    if prior_max <= 0:
        return classifications

    prior_map = {
        c["technique_id"]: float(c.get("keyword_score", 0.0)) / prior_max
        for c in grounded_candidates
    }

    blended: list[dict] = []
    for item in classifications:
        updated = dict(item)
        base_score = float(updated.get("score", 0.0))
        prior_score = float(prior_map.get(updated.get("technique_id", ""), 0.0))
        combined = ((1.0 - PRIOR_BLEND_WEIGHT) * base_score) + (PRIOR_BLEND_WEIGHT * prior_score)
        updated["score"] = round(max(base_score, combined), 4)
        updated["raw_score"] = updated["score"]
        blended.append(updated)

    blended.sort(key=lambda c: float(c.get("score", 0.0)), reverse=True)

    print(
        "  [threat_classifier] Blended agent output with evidence prior "
        f"(input={len(classifications)}, output={len(blended)})"
    )
    return blended[:3]


def _compute_authenticated_identity_signal(events: list[dict]) -> dict[str, Any]:
    """Compute dataset-agnostic signal for abuse of authenticated identities."""
    _, _, _, metrics = _collect_event_keywords_and_hints(events)

    auth_like_ratio = float(metrics.get("auth_like_ratio", 0.0))
    identity_ratio = float(metrics.get("identity_ratio", 0.0))
    target_ratio = float(metrics.get("target_ratio", 0.0))
    cross_ratio = float(metrics.get("cross_ratio", 0.0))
    success_ratio = float(metrics.get("success_ratio", 0.0))

    triggered = (
        float(metrics.get("total", 0.0)) >= 4
        and auth_like_ratio >= 0.25
        and identity_ratio >= 0.50
        and success_ratio >= 0.35
        and (cross_ratio >= 0.05 or target_ratio >= 0.20)
    )

    if not triggered:
        return {"triggered": False, "score": 0.0, "metrics": metrics}

    prior_score = round(
        min(
            0.97,
            0.62
            + (auth_like_ratio * 0.16)
            + (identity_ratio * 0.08)
            + (target_ratio * 0.12)
            + (cross_ratio * 0.14)
            + (success_ratio * 0.08),
        ),
        4,
    )

    return {
        "triggered": True,
        "score": prior_score,
        "metrics": metrics,
    }


def _apply_authenticated_identity_prior(
    events: list[dict],
    classifications: list[dict],
) -> list[dict]:
    """
    Add/promote T1078 when cluster behavior indicates authenticated identity abuse.

    This is behavior-based and dataset-agnostic: it relies on entity structure,
    action semantics, and success/failure patterns (not specific event names).
    """
    if not classifications:
        return classifications

    signal = _compute_authenticated_identity_signal(events)
    if not signal.get("triggered"):
        return classifications

    valid_accounts = get_technique("T1078")
    if valid_accounts is None:
        return classifications

    prior_score = float(signal.get("score", 0.0))
    base_primary = float(classifications[0].get("score", 0.0))
    target_score = round(max(base_primary, prior_score), 4)

    prior_tid = str(valid_accounts["technique_id"])
    prior_family = prior_tid.split(".", 1)[0]

    existing_idx = None
    for idx, item in enumerate(classifications):
        tid = str(item.get("technique_id", ""))
        if not tid:
            continue
        if tid == prior_tid or tid.split(".", 1)[0] == prior_family:
            existing_idx = idx
            break

    if existing_idx is not None:
        entry = dict(classifications.pop(existing_idx))
        entry["score"] = round(max(float(entry.get("score", 0.0)), target_score), 4)
        entry["raw_score"] = entry["score"]
        entry["method"] = f"{entry.get('method', 'agent')}+auth_prior"
        existing_keywords = list(entry.get("matched_keywords", []))
        for kw in ("valid", "account", "credentials", "identity"):
            if kw not in existing_keywords:
                existing_keywords.append(kw)
        entry["matched_keywords"] = existing_keywords[:20]
        if not entry.get("explanation"):
            entry[
                "explanation"
            ] = (
                "Observed behavior indicates abuse of authenticated identities "
                "consistent with account credential misuse."
            )
    else:
        entry = {
            "technique_id": valid_accounts["technique_id"],
            "name": valid_accounts["name"],
            "tactics": valid_accounts["tactics"],
            "tactic_phases": valid_accounts.get("tactic_phases", []),
            "score": target_score,
            "raw_score": target_score,
            "keyword_score": 0.0,
            "ds_bonus": 0.0,
            "seq_bonus": 0.0,
            "context_bonus": 0.0,
            "matched_keywords": ["valid", "account", "credentials", "identity"],
            "match_count": 4,
            "is_subtechnique": bool(valid_accounts.get("is_subtechnique", False)),
            "method": "auth_prior",
            "explanation": (
                "Observed behavior indicates abuse of authenticated identities "
                "consistent with account credential misuse."
            ),
        }

    merged = [entry, *classifications]
    deduped: list[dict] = []
    seen: set[str] = set()
    for item in merged:
        tid = item.get("technique_id", "")
        if not tid or tid in seen:
            continue
        seen.add(tid)
        deduped.append(item)

    print(
        "  [threat_classifier] Applied authenticated-identity prior "
        f"(score={target_score}, metrics={signal.get('metrics', {})})"
    )
    return deduped[:3]


def grounded_candidates_to_results(grounded_candidates: list[dict]) -> list[dict]:
    """Deterministic fallback from grounded candidates when agent yields nothing."""
    if not grounded_candidates:
        return []

    max_score = max(float(c.get("keyword_score", 0.0)) for c in grounded_candidates)
    if max_score <= 0:
        max_score = 1.0

    results: list[dict] = []
    for candidate in grounded_candidates[:3]:
        prior = float(candidate.get("keyword_score", 0.0)) / max_score
        confidence = round(min(0.95, 0.55 + (prior * 0.40)), 4)
        results.append({
            "technique_id": candidate["technique_id"],
            "name": candidate["name"],
            "tactics": candidate["tactics"],
            "tactic_phases": candidate.get("tactic_phases", []),
            "score": confidence,
            "raw_score": confidence,
            "keyword_score": float(candidate.get("keyword_score", 0.0)),
            "ds_bonus": float(candidate.get("ds_bonus", 0.0)),
            "seq_bonus": 0.0,
            "context_bonus": 0.0,
            "matched_keywords": list(candidate.get("matched_keywords", [])),
            "match_count": len(candidate.get("matched_keywords", [])),
            "is_subtechnique": bool(candidate.get("is_subtechnique", False)),
            "method": "evidence_prior",
            "explanation": "Derived from deterministic evidence-prior ranking.",
        })

    return results


# ── 1. Fetch cluster and events from Elasticsearch ──────────────────────────


def fetch_cluster(es: Elasticsearch, cluster_id: str) -> dict | None:
    """Fetch a cluster document from ecs-clusters by _id."""
    try:
        resp = es.get(index=ES_CLUSTER_INDEX, id=cluster_id)
        return resp["_source"]
    except Exception:
        return None


def fetch_cluster_events(
    es: Elasticsearch,
    entity_ids: list[str],
    time_from: str,
    time_to: str,
    max_docs: int = 5_000,
) -> list[dict]:
    """Fetch ECS events belonging to entities in the cluster."""
    should_clauses = []
    for eid in entity_ids:
        if "::" not in eid:
            continue
        field, value = eid.split("::", 1)
        should_clauses.append({"match_phrase": {field: value}})

    if not should_clauses:
        return []

    query = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": time_from, "lte": time_to}}},
            ],
            "should": should_clauses,
            "minimum_should_match": 1,
        }
    }

    docs: list[dict] = []
    try:
        resp = es.search(
            index=ES_LOG_INDEX,
            query=query,
            size=min(max_docs, 1000),
            sort=[{"@timestamp": "asc"}],
            scroll="2m",
        )
        scroll_id = resp.get("_scroll_id")
        hits = resp["hits"]["hits"]
        for hit in hits:
            doc = hit["_source"]
            doc["_id"] = hit["_id"]
            docs.append(doc)

        while hits and len(docs) < max_docs:
            resp = es.scroll(scroll_id=scroll_id, scroll="2m")
            hits = resp["hits"]["hits"]
            for hit in hits:
                doc = hit["_source"]
                doc["_id"] = hit["_id"]
                docs.append(doc)

        if scroll_id:
            try:
                es.clear_scroll(scroll_id=scroll_id)
            except Exception:
                pass
    except Exception as exc:
        print(f"  [threat_classifier] Event fetch error: {exc}")

    print(f"  [threat_classifier] Fetched {len(docs)} events for cluster")
    return docs


# ── 2. ECS enrichment ────────────────────────────────────────────────────────


def enrich_events(
    events: list[dict],
    classifications: list[dict],
    cluster_id: str,
) -> list[dict]:
    """Stamp threat.* ECS fields onto each event."""
    if not classifications:
        return events

    primary = classifications[0]

    threat_block = {
        "technique": {
            "id": [c["technique_id"] for c in classifications],
            "name": [c["name"] for c in classifications],
        },
        "tactic": {
            "name": primary["tactics"],
        },
        "classifier": {
            "confidence": primary["score"],
            "method": primary["method"],
            "cluster_id": cluster_id,
        },
    }

    for evt in events:
        evt["threat"] = threat_block

    return events


# ── 6. Store classification results ─────────────────────────────────────────


def _ensure_classify_index(es: Elasticsearch, index: str = ES_CLASSIFY_INDEX):
    """Create the classifications index if it doesn't exist."""
    if es.indices.exists(index=index):
        return

    es.indices.create(
        index=index,
        body={
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {
                "properties": {
                    "cluster_id": {"type": "keyword"},
                    "classified_at": {"type": "date"},
                    "method": {"type": "keyword"},
                    "primary_technique_id": {"type": "keyword"},
                    "primary_technique_name": {"type": "text"},
                    "primary_tactic": {"type": "keyword"},
                    "primary_score": {"type": "float"},
                    "all_techniques": {"type": "object", "enabled": True},
                    "matched_keywords": {"type": "keyword"},
                    "supporting_event_ids": {"type": "keyword"},
                    "explanation": {"type": "text"},
                    "enriched_event_count": {"type": "integer"},
                }
            },
        },
    )
    print(f"  [threat_classifier] Created index '{index}'")


def store_classification_es(
    es: Elasticsearch,
    cluster_id: str,
    classifications: list[dict],
    enriched_events: list[dict],
) -> bool:
    """Store the classification result in Elasticsearch."""
    _ensure_classify_index(es)

    if not classifications:
        return False

    primary = classifications[0]
    now_iso = datetime.now(timezone.utc).isoformat()

    event_ids = [
        evt.get("_id", evt.get("event", {}).get("id", ""))
        for evt in enriched_events
        if evt.get("_id") or evt.get("event", {}).get("id")
    ]

    doc = {
        "cluster_id": cluster_id,
        "classified_at": now_iso,
        "method": primary["method"],
        "primary_technique_id": primary["technique_id"],
        "primary_technique_name": primary["name"],
        "primary_tactic": primary["tactics"][0] if primary["tactics"] else "",
        "primary_score": primary["score"],
        "all_techniques": [
            {
                "technique_id": c["technique_id"],
                "name": c["name"],
                "tactic": c["tactics"][0] if c["tactics"] else "",
                "score": c["score"],
                "method": c["method"],
                "matched_keywords": c["matched_keywords"][:20],
            }
            for c in classifications
        ],
        "matched_keywords": primary["matched_keywords"][:30],
        "supporting_event_ids": event_ids[:50],
        "explanation": _generate_explanation(primary, classifications),
        "enriched_event_count": len(enriched_events),
    }

    es.index(index=ES_CLASSIFY_INDEX, id=cluster_id, document=doc)
    print(f"  [threat_classifier] Stored classification for cluster {cluster_id}")
    return True


def _generate_explanation(primary: dict, all_results: list[dict]) -> str:
    """Generate a human-readable explanation."""
    parts = [
        f"Primary technique: {primary['technique_id']} — {primary['name']} "
        f"({', '.join(primary['tactics'])}) with confidence {primary['score']:.2f}."
    ]

    if primary["matched_keywords"]:
        top_kw = primary["matched_keywords"][:10]
        parts.append(f"Matched keywords: {', '.join(top_kw)}.")

    if primary.get("explanation"):
        parts.append(primary["explanation"])

    if len(all_results) > 1:
        secondary = [f"{r['technique_id']} ({r['score']:.2f})" for r in all_results[1:]]
        parts.append(f"Secondary techniques: {', '.join(secondary)}.")

    return " ".join(parts)


# ── 7. Orchestrator ─────────────────────────────────────────────────────────


def run_threat_classification(
    cluster_id: str,
    cluster_doc: dict | None = None,
    events: list[dict] | None = None,
    es: Elasticsearch | None = None,
) -> dict[str, Any]:
    """
    End-to-end classification pipeline:
    1. Fetch cluster (or use provided)
    2. Fetch events (or use provided)
    3. Run LangGraph agent to classify against MITRE ATT&CK
    4. Enrich events with threat.* fields
    5. Store results

    Returns a summary dict suitable for API responses.
    """
    if es is None:
        es = get_es_client()

    # ── Step 1: Get cluster ──────────────────────────────────────────────

    cluster = cluster_doc
    if cluster is None:
        cluster = fetch_cluster(es, cluster_id)
    if cluster is None:
        return {
            "success": False,
            "error": f"Cluster '{cluster_id}' not found in {ES_CLUSTER_INDEX}",
        }

    cluster.setdefault("cluster_id", cluster_id)
    print(f"  [threat_classifier] Processing cluster '{cluster_id}'")

    # ── Step 2: Get events ───────────────────────────────────────────────

    cluster_events = events
    if cluster_events is None:
        entity_ids = cluster.get("entity_ids", [])
        time_from = cluster.get("time_from", "")
        time_to = cluster.get("time_to", "")
        if entity_ids and time_from and time_to:
            cluster_events = fetch_cluster_events(es, entity_ids, time_from, time_to)
        else:
            cluster_events = []

    if not cluster_events:
        return {
            "success": False,
            "error": "No events found for cluster entities/timerange",
            "cluster_id": cluster_id,
        }

    # ── Step 3: Pre-enrich + Agent classification ──────────────────────────

    pre_analysis_text, grounded_candidates = pre_enrich_cluster(cluster_events)
    results = agent_classify(
        cluster, cluster_events,
        pre_analysis=pre_analysis_text,
        grounded_candidates=grounded_candidates,
    )
    results = _blend_with_candidate_prior(results, grounded_candidates)
    results = _apply_authenticated_identity_prior(cluster_events, results)

    if not results and grounded_candidates:
        results = grounded_candidates_to_results(grounded_candidates)

    if not results:
        return {
            "success": True,
            "cluster_id": cluster_id,
            "message": "No ATT&CK techniques matched with sufficient confidence",
            "techniques_matched": 0,
        }

    method = str(results[0].get("method", "agent"))

    # ── Step 4: Enrich events ────────────────────────────────────────────

    enriched_events = enrich_events(cluster_events, results, cluster_id)

    # ── Step 5: Store results ────────────────────────────────────────────

    stored_es = False
    try:
        stored_es = store_classification_es(es, cluster_id, results, enriched_events)
    except Exception as exc:
        print(f"  [threat_classifier] ES storage error: {exc}")

    primary = results[0]
    return {
        "success": True,
        "cluster_id": cluster_id,
        "method": method,
        "primary_technique": {
            "technique_id": primary["technique_id"],
            "name": primary["name"],
            "tactic": primary["tactics"][0] if primary["tactics"] else "",
            "confidence": primary["score"],
        },
        "secondary_techniques": [
            {
                "technique_id": r["technique_id"],
                "name": r["name"],
                "tactic": r["tactics"][0] if r["tactics"] else "",
                "confidence": r["score"],
            }
            for r in results[1:]
        ],
        "matched_keywords": primary["matched_keywords"][:15],
        "events_enriched": len(enriched_events),
        "stored_es": stored_es,
    }
