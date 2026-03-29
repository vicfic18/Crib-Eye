"""
Seed ATT&CK Database
====================
Downloads the MITRE ATT&CK Enterprise STIX JSON bundle and populates
a local SQLite database with techniques, IDF-weighted keywords, and
tactic sequence data.

No curated rules, no hand-authored mappings. Scoring is done uniformly
via event_keywords ∩ technique_keywords (IDF weighted) with generic
priors (tactic order, data-source compatibility).

Usage (from backend/):
    uv run python scripts/seed_attack_db.py

The resulting attack.db is committed to the repo so no network access
is required at runtime.  Re-run this script to refresh the data.
"""

import json
import math
import re
import sqlite3
import urllib.request
from collections import Counter
from pathlib import Path

STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "attack.db"
STIX_CACHE = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack.json"


# ── Tactic phase ordering for sequence bonuses ───────────────────────────────

TACTIC_ORDER = {
    "reconnaissance": 0,
    "resource-development": 1,
    "initial-access": 2,
    "execution": 3,
    "persistence": 4,
    "privilege-escalation": 5,
    "defense-evasion": 6,
    "credential-access": 7,
    "discovery": 8,
    "lateral-movement": 9,
    "collection": 10,
    "command-and-control": 11,
    "exfiltration": 12,
    "impact": 13,
}

TACTIC_DISPLAY = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


# ── SQLite schema ────────────────────────────────────────────────────────────

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS techniques (
    technique_id   TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    tactics        TEXT NOT NULL,        -- JSON array of tactic display names
    tactic_phases  TEXT NOT NULL,        -- JSON array of STIX phase_name slugs
    description    TEXT,
    platforms      TEXT,                 -- JSON array
    data_sources   TEXT,                 -- JSON array
    is_subtechnique INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS technique_keywords (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id  TEXT NOT NULL,
    keyword       TEXT NOT NULL,
    weight        REAL DEFAULT 0.1,
    FOREIGN KEY (technique_id) REFERENCES techniques(technique_id)
);

CREATE TABLE IF NOT EXISTS technique_sequences (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id  TEXT NOT NULL,
    prior_tactic  TEXT,
    next_tactic   TEXT,
    bonus         REAL DEFAULT 0.2,
    FOREIGN KEY (technique_id) REFERENCES techniques(technique_id)
);

CREATE TABLE IF NOT EXISTS cluster_mappings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    cluster_id          TEXT NOT NULL,
    technique_id        TEXT NOT NULL,
    score               REAL NOT NULL,
    matched_keywords    TEXT,            -- JSON array
    supporting_event_ids TEXT,           -- JSON array
    explanation         TEXT,
    method              TEXT DEFAULT 'idf',
    created_at          TEXT NOT NULL,
    FOREIGN KEY (technique_id) REFERENCES techniques(technique_id)
);

CREATE TABLE IF NOT EXISTS mitigations (
    mitigation_id  TEXT PRIMARY KEY,     -- e.g. M1031
    name           TEXT NOT NULL,
    description    TEXT,
    url            TEXT                  -- https://attack.mitre.org/mitigations/M1031
);

CREATE TABLE IF NOT EXISTS technique_mitigations (
    technique_id   TEXT NOT NULL,
    mitigation_id  TEXT NOT NULL,
    description    TEXT,                 -- technique-specific guidance from relationship
    PRIMARY KEY (technique_id, mitigation_id),
    FOREIGN KEY (technique_id) REFERENCES techniques(technique_id),
    FOREIGN KEY (mitigation_id) REFERENCES mitigations(mitigation_id)
);

CREATE TABLE IF NOT EXISTS technique_detections (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id   TEXT NOT NULL,
    detection_name TEXT,
    description    TEXT,
    FOREIGN KEY (technique_id) REFERENCES techniques(technique_id)
);

CREATE INDEX IF NOT EXISTS idx_keywords_technique ON technique_keywords(technique_id);
CREATE INDEX IF NOT EXISTS idx_keywords_keyword ON technique_keywords(keyword);
CREATE INDEX IF NOT EXISTS idx_mappings_cluster ON cluster_mappings(cluster_id);
CREATE INDEX IF NOT EXISTS idx_tech_mitigations_tech ON technique_mitigations(technique_id);
CREATE INDEX IF NOT EXISTS idx_tech_mitigations_mit ON technique_mitigations(mitigation_id);
CREATE INDEX IF NOT EXISTS idx_tech_detections_tech ON technique_detections(technique_id);
"""


# ── Download / cache STIX bundle ─────────────────────────────────────────────

def download_stix() -> dict:
    """Download STIX JSON or use local cache."""
    if STIX_CACHE.exists():
        print(f"  [seed] Using cached STIX bundle: {STIX_CACHE}")
        with open(STIX_CACHE) as f:
            return json.load(f)

    print(f"  [seed] Downloading STIX bundle from {STIX_URL} ...")
    req = urllib.request.Request(STIX_URL, headers={"User-Agent": "crib-eye/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode())

    STIX_CACHE.parent.mkdir(parents=True, exist_ok=True)
    with open(STIX_CACHE, "w") as f:
        json.dump(data, f)
    print(f"  [seed] Cached STIX bundle to {STIX_CACHE}")
    return data


# ── Parse STIX objects ───────────────────────────────────────────────────────

def _extract_technique_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _extract_tactics(obj: dict) -> list[str]:
    return [
        phase["phase_name"]
        for phase in obj.get("kill_chain_phases", [])
        if phase.get("kill_chain_name") == "mitre-attack"
    ]


def _extract_platforms(obj: dict) -> list[str]:
    return obj.get("x_mitre_platforms", [])


def _extract_data_sources(obj: dict) -> list[str]:
    return obj.get("x_mitre_data_sources", [])


def _resolve_data_sources_from_stix(stix_data: dict) -> dict[str, list[str]]:
    """
    Resolve technique -> data-source labels via the STIX relationship chain:
      technique <-detects- detection-strategy -analytic_refs-> analytic -log_source_refs-> data-component
    The newer STIX bundles no longer embed x_mitre_data_sources on attack-patterns.
    """
    # 1. Build lookup tables
    sources: dict[str, str] = {}       # stix_id -> source name
    components: dict[str, dict] = {}   # stix_id -> {name, parent_ref}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "x-mitre-data-source":
            sources[obj["id"]] = obj.get("name", "")
        elif obj.get("type") == "x-mitre-data-component":
            components[obj["id"]] = {
                "name": obj.get("name", ""),
                "parent_ref": obj.get("x_mitre_data_source_ref", ""),
            }

    # 2. analytic id -> set of data-component ids
    analytic_to_dc: dict[str, set[str]] = {}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "x-mitre-analytic":
            dc_ids = set()
            for ref in obj.get("x_mitre_log_source_references", []):
                dc_ref = ref.get("x_mitre_data_component_ref")
                if dc_ref:
                    dc_ids.add(dc_ref)
            if dc_ids:
                analytic_to_dc[obj["id"]] = dc_ids

    # 3. detection-strategy -> set of analytic ids
    strategy_to_analytics: dict[str, set[str]] = {}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "x-mitre-detection-strategy":
            analytic_refs = obj.get("x_mitre_analytic_refs", [])
            if analytic_refs:
                strategy_to_analytics[obj["id"]] = set(analytic_refs)

    # 4. technique stix id -> external technique_id
    tech_stix_to_id: dict[str, str] = {}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tech_stix_to_id[obj["id"]] = ref["external_id"]

    # 5. detection-strategy -> technique via 'detects' relationships
    strategy_to_technique: dict[str, str] = {}
    for obj in stix_data.get("objects", []):
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "detects":
            tgt = obj.get("target_ref", "")
            if tgt in tech_stix_to_id:
                strategy_to_technique[obj["source_ref"]] = tech_stix_to_id[tgt]

    # 6. Resolve full chain: technique -> "Source: Component" labels
    result: dict[str, set[str]] = {}
    for strat_id, tid in strategy_to_technique.items():
        for aid in strategy_to_analytics.get(strat_id, set()):
            for dc_id in analytic_to_dc.get(aid, set()):
                comp = components.get(dc_id)
                if comp:
                    parent_name = sources.get(comp["parent_ref"], "")
                    label = f"{parent_name}: {comp['name']}" if parent_name else comp["name"]
                    result.setdefault(tid, set()).add(label)

    return {tid: sorted(ds) for tid, ds in result.items()}


STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "could",
    "should", "may", "might", "can", "shall", "to", "of", "in", "for",
    "on", "with", "at", "by", "from", "as", "into", "through", "during",
    "before", "after", "above", "below", "between", "out", "off", "over",
    "under", "again", "further", "then", "once", "and", "but", "or",
    "nor", "not", "so", "yet", "both", "either", "neither", "each",
    "every", "all", "any", "few", "more", "most", "other", "some",
    "such", "no", "only", "own", "same", "than", "too", "very", "that",
    "this", "these", "those", "it", "its", "they", "them", "their",
    "there", "here", "when", "where", "why", "how", "what", "which",
    "who", "whom", "if", "up", "about", "also", "just", "often", "many",
    "using", "used", "use", "e.g.", "i.e.", "etc.", "within", "well",
    "such", "able", "like", "new", "two", "one", "first", "however",
    "make", "need", "take", "case", "upon", "must", "including",
    "particular", "order", "part", "become", "since", "while",
    "adversaries", "adversary", "example",
}


def _tokenize_description(desc: str) -> list[str]:
    """Extract lowercase word tokens, removing stopwords."""
    words = re.findall(r"[a-z][a-z0-9_-]{2,}", desc.lower())
    return list(set(words) - STOPWORDS)


def parse_techniques(stix_data: dict) -> list[dict]:
    """Parse all attack-pattern objects into compact technique records."""
    # Resolve data sources via the STIX relationship chain
    # (the old x_mitre_data_sources field is no longer populated)
    resolved_ds = _resolve_data_sources_from_stix(stix_data)

    techniques = []
    for obj in stix_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            continue

        tid = _extract_technique_id(obj)
        if tid is None:
            continue

        tactic_phases = _extract_tactics(obj)
        tactic_display = [TACTIC_DISPLAY.get(p, p) for p in tactic_phases]

        # Use resolved relationship-based data sources, fall back to legacy field
        data_sources = resolved_ds.get(tid, []) or _extract_data_sources(obj)

        techniques.append({
            "technique_id": tid,
            "name": obj.get("name", ""),
            "tactics": tactic_display,
            "tactic_phases": tactic_phases,
            "description": obj.get("description", ""),
            "platforms": _extract_platforms(obj),
            "data_sources": data_sources,
            "is_subtechnique": 1 if "." in tid else 0,
        })

    return techniques


def parse_mitigations(stix_data: dict) -> list[dict]:
    """Parse all course-of-action objects into mitigation records."""
    mitigations = []
    for obj in stix_data.get("objects", []):
        if obj.get("type") != "course-of-action":
            continue
        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            continue

        mid = None
        url = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                mid = ref.get("external_id")
                url = ref.get("url", "")
                break
        if mid is None:
            continue

        mitigations.append({
            "mitigation_id": mid,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "url": url,
        })

    return mitigations


def parse_mitigation_relationships(stix_data: dict) -> tuple[list[dict], list[dict]]:
    """
    Parse 'mitigates' and 'detects' relationships from the STIX bundle.

    Returns (mitigation_rels, detection_rels) where each entry maps a
    source object to a target technique with a technique-specific description.
    """
    # Build lookup: STIX id -> external id for attack-patterns and course-of-actions
    stix_to_tech: dict[str, str] = {}
    stix_to_mit: dict[str, str] = {}
    # Also cache detection-strategy names
    stix_to_detect_name: dict[str, str] = {}

    for obj in stix_data.get("objects", []):
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type", "")
        if otype == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    stix_to_tech[obj["id"]] = ref["external_id"]
                    break
        elif otype == "course-of-action":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    stix_to_mit[obj["id"]] = ref["external_id"]
                    break
        elif otype == "x-mitre-detection-strategy":
            stix_to_detect_name[obj["id"]] = obj.get("name", "")

    mitigation_rels: list[dict] = []
    detection_rels: list[dict] = []

    for obj in stix_data.get("objects", []):
        if obj.get("type") != "relationship":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        rel_type = obj.get("relationship_type", "")
        source_ref = obj.get("source_ref", "")
        target_ref = obj.get("target_ref", "")
        desc = obj.get("description", "")

        if rel_type == "mitigates":
            mid = stix_to_mit.get(source_ref)
            tid = stix_to_tech.get(target_ref)
            if mid and tid:
                mitigation_rels.append({
                    "technique_id": tid,
                    "mitigation_id": mid,
                    "description": desc,
                })

        elif rel_type == "detects":
            tid = stix_to_tech.get(target_ref)
            det_name = stix_to_detect_name.get(source_ref, "")
            if tid:
                detection_rels.append({
                    "technique_id": tid,
                    "detection_name": det_name,
                    "description": desc,
                })

    return mitigation_rels, detection_rels


# ── IDF-based keyword weight computation ─────────────────────────────────────

def compute_idf_weights(techniques: list[dict]) -> dict[str, dict[str, float]]:
    """
    For each technique, compute IDF weights for its description keywords.
    IDF(keyword) = log(N / df(keyword))
    """
    n_techniques = len(techniques)
    if n_techniques <= 1:
        return {tech["technique_id"]: {} for tech in techniques}

    # Document frequency
    doc_freq: Counter = Counter()
    technique_keywords: dict[str, list[str]] = {}

    for tech in techniques:
        tokens = _tokenize_description(tech.get("description", ""))
        # Also tokenize the technique name — it's highly specific
        name_tokens = _tokenize_description(tech.get("name", ""))
        all_tokens = list(set(tokens + name_tokens))
        technique_keywords[tech["technique_id"]] = all_tokens
        for token in set(all_tokens):
            doc_freq[token] += 1

    max_idf = math.log(n_techniques)

    result: dict[str, dict[str, float]] = {}
    for tech in techniques:
        tid = tech["technique_id"]
        tokens = technique_keywords.get(tid, [])
        weights = {}
        for token in tokens:
            df = doc_freq.get(token, 1)
            idf = math.log(n_techniques / df)
            weights[token] = round(min(idf / max_idf, 1.0), 4)
        result[tid] = weights

    return result


# ── Build and populate SQLite ────────────────────────────────────────────────

def build_db(
    techniques: list[dict],
    idf_weights: dict[str, dict[str, float]],
    mitigations: list[dict],
    mitigation_rels: list[dict],
    detection_rels: list[dict],
) -> None:
    """Create and populate the attack.db SQLite database."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = sqlite3.connect(str(DB_PATH))
    cur = conn.cursor()
    cur.executescript(SCHEMA_SQL)

    # ── Insert techniques ────────────────────────────────────────────────
    for tech in techniques:
        cur.execute(
            """INSERT OR REPLACE INTO techniques
               (technique_id, name, tactics, tactic_phases, description,
                platforms, data_sources, is_subtechnique)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                tech["technique_id"],
                tech["name"],
                json.dumps(tech["tactics"]),
                json.dumps(tech["tactic_phases"]),
                tech["description"],
                json.dumps(tech["platforms"]),
                json.dumps(tech["data_sources"]),
                tech["is_subtechnique"],
            ),
        )

    # ── Insert IDF-weighted keywords ─────────────────────────────────────
    for tid, kw_weights in idf_weights.items():
        for keyword, weight in kw_weights.items():
            cur.execute(
                """INSERT INTO technique_keywords
                   (technique_id, keyword, weight)
                   VALUES (?, ?, ?)""",
                (tid, keyword, weight),
            )

    # ── Insert sequence bonuses ──────────────────────────────────────────
    for tech in techniques:
        tid = tech["technique_id"]
        phases = tech["tactic_phases"]

        for phase in phases:
            phase_idx = TACTIC_ORDER.get(phase)
            if phase_idx is None:
                continue

            if phase_idx > 0:
                for prior_phase, prior_idx in TACTIC_ORDER.items():
                    if prior_idx == phase_idx - 1:
                        cur.execute(
                            """INSERT INTO technique_sequences
                               (technique_id, prior_tactic, next_tactic, bonus)
                               VALUES (?, ?, ?, 0.15)""",
                            (tid, TACTIC_DISPLAY.get(prior_phase, prior_phase),
                             TACTIC_DISPLAY.get(phase, phase)),
                        )
                        break

    # ── Insert mitigations ───────────────────────────────────────────────
    for mit in mitigations:
        cur.execute(
            """INSERT OR REPLACE INTO mitigations
               (mitigation_id, name, description, url)
               VALUES (?, ?, ?, ?)""",
            (mit["mitigation_id"], mit["name"], mit["description"], mit["url"]),
        )

    # ── Insert technique-mitigation relationships ────────────────────────
    for rel in mitigation_rels:
        cur.execute(
            """INSERT OR REPLACE INTO technique_mitigations
               (technique_id, mitigation_id, description)
               VALUES (?, ?, ?)""",
            (rel["technique_id"], rel["mitigation_id"], rel["description"]),
        )

    # ── Insert technique-detection relationships ─────────────────────────
    for det in detection_rels:
        cur.execute(
            """INSERT INTO technique_detections
               (technique_id, detection_name, description)
               VALUES (?, ?, ?)""",
            (det["technique_id"], det["detection_name"], det["description"]),
        )

    conn.commit()

    # ── Summary ──────────────────────────────────────────────────────────
    counts = {}
    for table in ["techniques", "technique_keywords", "technique_sequences",
                  "mitigations", "technique_mitigations", "technique_detections"]:
        counts[table] = cur.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    conn.close()

    print(f"  [seed] Database created at {DB_PATH}")
    print(f"  [seed] {counts['techniques']} techniques")
    print(f"  [seed] {counts['technique_keywords']} keywords (IDF-weighted)")
    print(f"  [seed] {counts['technique_sequences']} sequence bonuses")
    print(f"  [seed] {counts['mitigations']} mitigations")
    print(f"  [seed] {counts['technique_mitigations']} technique-mitigation mappings")
    print(f"  [seed] {counts['technique_detections']} technique-detection mappings")


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    print("  [seed] Starting ATT&CK database build...")
    stix_data = download_stix()

    techniques = parse_techniques(stix_data)
    print(f"  [seed] Parsed {len(techniques)} techniques from STIX bundle")

    idf_weights = compute_idf_weights(techniques)
    print(f"  [seed] Computed IDF weights for {len(idf_weights)} techniques")

    mitigations = parse_mitigations(stix_data)
    print(f"  [seed] Parsed {len(mitigations)} mitigations from STIX bundle")

    mitigation_rels, detection_rels = parse_mitigation_relationships(stix_data)
    print(f"  [seed] Parsed {len(mitigation_rels)} mitigation relationships")
    print(f"  [seed] Parsed {len(detection_rels)} detection relationships")

    build_db(techniques, idf_weights, mitigations, mitigation_rels, detection_rels)
    print("  [seed] Done.")


if __name__ == "__main__":
    main()
