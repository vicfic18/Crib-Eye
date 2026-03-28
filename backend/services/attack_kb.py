"""
ATT&CK Knowledge Base
=====================
SQLite access layer for the local MITRE ATT&CK database.
Provides keyword-IDF scoring and generic priors for the threat classifier.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "attack.db"

_conn: sqlite3.Connection | None = None


# ── 1. Connection management ─────────────────────────────────────────────────


def get_connection() -> sqlite3.Connection:
    """Return a module-level SQLite connection (created once)."""
    global _conn
    if _conn is None:
        if not DB_PATH.exists():
            raise FileNotFoundError(
                f"ATT&CK database not found at {DB_PATH}. "
                "Run: uv run python scripts/seed_attack_db.py"
            )
        _conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.row_factory = sqlite3.Row
    return _conn


# ── 2. Technique lookups ─────────────────────────────────────────────────────


def get_technique(technique_id: str) -> dict | None:
    """Fetch a single technique by ID."""
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM techniques WHERE technique_id = ?", (technique_id,)
    ).fetchone()
    if row is None:
        return None
    return _row_to_technique(row)


def _row_to_technique(row: sqlite3.Row) -> dict:
    return {
        "technique_id": row["technique_id"],
        "name": row["name"],
        "tactics": json.loads(row["tactics"]),
        "tactic_phases": json.loads(row["tactic_phases"]),
        "description": row["description"],
        "platforms": json.loads(row["platforms"]) if row["platforms"] else [],
        "data_sources": json.loads(row["data_sources"]) if row["data_sources"] else [],
        "is_subtechnique": bool(row["is_subtechnique"]),
    }


# ── 3. Keyword-IDF scoring ──────────────────────────────────────────────────


def score_candidates_by_keywords(
    event_keywords: list[str],
    limit: int = 30,
) -> list[dict]:
    """
    Score all techniques by IDF-weighted keyword overlap with event keywords.

    Returns techniques sorted by total IDF score, with matched keywords.
    This is the core scoring mechanism — no curated rules, no intermediate
    indicator layer.  The technique descriptions define what to look for,
    and IDF weights encode specificity.
    """
    if not event_keywords:
        return []

    conn = get_connection()
    placeholders = ",".join("?" for _ in event_keywords)

    # Single query: join keywords → techniques, sum IDF weights,
    # collect matched keywords
    query = f"""
        SELECT t.technique_id, t.name, t.tactics, t.tactic_phases,
               t.description, t.platforms, t.data_sources, t.is_subtechnique,
               SUM(k.weight) as keyword_score,
               COUNT(k.keyword) as match_count,
               GROUP_CONCAT(k.keyword, ',') as matched_keywords
        FROM technique_keywords k
        JOIN techniques t ON t.technique_id = k.technique_id
        WHERE k.keyword IN ({placeholders})
        GROUP BY t.technique_id
        ORDER BY keyword_score DESC
        LIMIT ?
    """
    rows = conn.execute(query, (*event_keywords, limit)).fetchall()

    results = []
    for r in rows:
        tech = _row_to_technique(r)
        tech["keyword_score"] = r["keyword_score"]
        tech["match_count"] = r["match_count"]
        tech["matched_keywords"] = r["matched_keywords"].split(",") if r["matched_keywords"] else []
        results.append(tech)

    return results


# ── 4. Sequence retrieval ────────────────────────────────────────────────────


def get_sequences_for_technique(technique_id: str) -> list[dict]:
    """Fetch sequence bonuses for a technique."""
    conn = get_connection()
    rows = conn.execute(
        """SELECT technique_id, prior_tactic, next_tactic, bonus
           FROM technique_sequences
           WHERE technique_id = ?""",
        (technique_id,),
    ).fetchall()
    return [
        {
            "prior_tactic": r["prior_tactic"],
            "next_tactic": r["next_tactic"],
            "bonus": r["bonus"],
        }
        for r in rows
    ]


# ── 5. Data source compatibility check ───────────────────────────────────────


# Map ECS event fields to ATT&CK data source component names.
# Labels must match the component names stored in the techniques table
# (resolved from the STIX relationship chain by seed_attack_db.py).
ECS_TO_DATASOURCE = {
    "process.name": "Process Creation",
    "process.command_line": "Command Execution",
    "event.action": "Application Log Content",
    "source.ip": "Network Connection Creation",
    "destination.ip": "Network Connection Creation",
    "destination.bytes": "Network Traffic Flow",
    "file.path": "File Access",
    "dns.question.name": "Network Traffic Content",
    "user.name": "Logon Session Creation",
    "cloud.region": "Cloud Service Enumeration",
    "cloud.account.id": "Cloud Service Enumeration",
}


def compute_datasource_bonus(
    technique: dict,
    event_field_names: set[str],
) -> float:
    """
    Generic prior: reward techniques whose data_sources are compatible
    with the ECS fields present in the cluster's events.

    Returns a bonus between 0.0 and 0.15.
    """
    tech_datasources = set(technique.get("data_sources", []))
    if not tech_datasources:
        return 0.0

    # Which data sources does our evidence cover?
    evidence_datasources = set()
    for field in event_field_names:
        ds = ECS_TO_DATASOURCE.get(field)
        if ds:
            evidence_datasources.add(ds)

    if not evidence_datasources:
        return 0.0

    overlap = tech_datasources & evidence_datasources
    if not overlap:
        return 0.0

    # Bonus proportional to coverage, capped at 0.15
    coverage = len(overlap) / len(tech_datasources)
    return round(min(coverage * 0.15, 0.15), 4)


# ── 6. Classification result storage ─────────────────────────────────────────


def store_mapping(
    cluster_id: str,
    technique_id: str,
    score: float,
    matched_keywords: list[str],
    supporting_event_ids: list[str],
    explanation: str,
    method: str = "idf",
    created_at: str = "",
) -> int:
    """Insert a classification mapping result."""
    conn = get_connection()
    cur = conn.execute(
        """INSERT INTO cluster_mappings
           (cluster_id, technique_id, score, matched_keywords,
            supporting_event_ids, explanation, method, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            cluster_id,
            technique_id,
            score,
            json.dumps(matched_keywords),
            json.dumps(supporting_event_ids),
            explanation,
            method,
            created_at,
        ),
    )
    conn.commit()
    return cur.lastrowid


def get_mappings_for_cluster(cluster_id: str) -> list[dict]:
    """Fetch all stored mappings for a cluster."""
    conn = get_connection()
    rows = conn.execute(
        """SELECT * FROM cluster_mappings
           WHERE cluster_id = ?
           ORDER BY score DESC""",
        (cluster_id,),
    ).fetchall()
    return [
        {
            "cluster_id": r["cluster_id"],
            "technique_id": r["technique_id"],
            "score": r["score"],
            "matched_keywords": json.loads(r["matched_keywords"]),
            "supporting_event_ids": json.loads(r["supporting_event_ids"]),
            "explanation": r["explanation"],
            "method": r["method"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def clear_mappings(cluster_id: str | None = None) -> int:
    """Delete mappings."""
    conn = get_connection()
    if cluster_id:
        cur = conn.execute(
            "DELETE FROM cluster_mappings WHERE cluster_id = ?", (cluster_id,)
        )
    else:
        cur = conn.execute("DELETE FROM cluster_mappings")
    conn.commit()
    return cur.rowcount


# ── 7. D3FEND Mappings ───────────────────────────────────────────────────────


def get_d3fend_mappings(technique_id: str) -> list[dict]:
    """
    Fetch D3FEND defensive mappings for a given MITRE ATT&CK technique ID.
    Returns a list of defensive techniques with their tactics and URLs.
    """
    conn = get_connection()
    # Check if the table exists first to avoid errors if seeding wasn't run
    table_check = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='d3fend_mappings'"
    ).fetchone()
    
    if not table_check:
        return []

    rows = conn.execute(
        """SELECT d3fend_tactic, d3fend_technique_name, d3fend_artifact, d3fend_url
           FROM d3fend_mappings
           WHERE attack_technique_id = ?""",
        (technique_id,),
    ).fetchall()
    
    return [
        {
            "tactic": r["d3fend_tactic"],
            "technique_name": r["d3fend_technique_name"],
            "artifact": r["d3fend_artifact"],
            "url": r["d3fend_url"],
        }
        for r in rows
    ]
