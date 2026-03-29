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


def list_techniques_by_tactic(tactic: str) -> list[dict]:
    """Return all techniques belonging to a tactic (e.g. 'Collection')."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM techniques WHERE tactics LIKE ?",
        (f"%{tactic}%",),
    ).fetchall()
    return [_row_to_technique(r) for r in rows]


def get_subtechniques(parent_id: str) -> list[dict]:
    """Return all sub-techniques for a parent technique ID (e.g. 'T1114')."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM techniques WHERE technique_id LIKE ? AND is_subtechnique = 1",
        (f"{parent_id}.%",),
    ).fetchall()
    return [_row_to_technique(r) for r in rows]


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
        tech["matched_keywords"] = (
            r["matched_keywords"].split(",") if r["matched_keywords"] else []
        )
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


# ── 8. Mitigations ──────────────────────────────────────────────────────────


def get_mitigations_for_technique(technique_id: str) -> list[dict]:
    """
    Fetch all official MITRE mitigations for a technique, including the
    technique-specific guidance from the 'mitigates' relationship.
    """
    conn = get_connection()
    table_check = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='technique_mitigations'"
    ).fetchone()
    if not table_check:
        return []

    rows = conn.execute(
        """SELECT m.mitigation_id, m.name, m.description AS general_description,
                  m.url, tm.description AS technique_specific_guidance
           FROM technique_mitigations tm
           JOIN mitigations m ON m.mitigation_id = tm.mitigation_id
           WHERE tm.technique_id = ?""",
        (technique_id,),
    ).fetchall()

    return [
        {
            "mitigation_id": r["mitigation_id"],
            "name": r["name"],
            "description": r["general_description"] or "",
            "technique_specific_guidance": r["technique_specific_guidance"] or "",
            "url": r["url"] or "",
        }
        for r in rows
    ]


# ── 9. Detections ───────────────────────────────────────────────────────────


def get_detections_for_technique(technique_id: str) -> list[dict]:
    """
    Fetch detection strategies for a technique from the 'detects' relationships.
    """
    conn = get_connection()
    table_check = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='technique_detections'"
    ).fetchone()
    if not table_check:
        return []

    rows = conn.execute(
        """SELECT detection_name, description
           FROM technique_detections
           WHERE technique_id = ?""",
        (technique_id,),
    ).fetchall()

    return [
        {
            "name": r["detection_name"] or "",
            "description": r["description"] or "",
        }
        for r in rows
    ]


# ── 10. URL helpers ─────────────────────────────────────────────────────────


def get_technique_url(technique_id: str) -> str:
    """Construct the MITRE ATT&CK URL for a technique ID."""
    # Sub-techniques: T1059.001 -> techniques/T1059/001
    if "." in technique_id:
        parts = technique_id.split(".")
        return f"https://attack.mitre.org/techniques/{parts[0]}/{parts[1]}"
    return f"https://attack.mitre.org/techniques/{technique_id}"


def get_mitigation_url(mitigation_id: str) -> str:
    """Construct the MITRE ATT&CK URL for a mitigation ID."""
    return f"https://attack.mitre.org/mitigations/{mitigation_id}"


# ── 11. Full technique details ──────────────────────────────────────────────


def get_technique_full(technique_id: str) -> dict | None:
    """
    Aggregate all available MITRE data for a technique:
    technique info + mitigations + detections + D3FEND defenses + URLs.
    """
    tech = get_technique(technique_id)
    if tech is None:
        return None

    tech["url"] = get_technique_url(technique_id)
    tech["mitigations"] = get_mitigations_for_technique(technique_id)
    tech["detections"] = get_detections_for_technique(technique_id)
    tech["d3fend_defenses"] = get_d3fend_mappings(technique_id)

    return tech
