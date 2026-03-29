"""
Seed D3FEND Mappings
====================
Imports the MITRE D3FEND inferred mappings from a local CSV file into
the local attack.db SQLite database.

Usage:
    uv run python scripts/seed_d3fend.py
"""

import sqlite3
import pandas as pd
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "attack.db"
CSV_PATH = Path(__file__).resolve().parent.parent / "data" / "defend" / "d3fend-full-mappings.csv"

def seed_d3fend():
    print(f"  [d3fend] Importing mappings from {CSV_PATH}")
    
    if not CSV_PATH.exists():
        print(f"  [ERROR] CSV file not found at {CSV_PATH}")
        return

    # Load CSV using pandas for easy cleaning
    # We only need a subset of columns for our remediation engine
    cols_to_keep = [
        "off_tech_id",
        "def_tactic_label",
        "def_tech_label",
        "def_artifact_label",
        "def_tech"
    ]
    
    try:
        df = pd.read_csv(CSV_PATH)
        # Select and rename columns for the DB
        df_subset = df[cols_to_keep].copy()
        df_subset.columns = [
            "attack_technique_id",
            "d3fend_tactic",
            "d3fend_technique_name",
            "d3fend_artifact",
            "d3fend_url"
        ]
        
        # Deduplicate - many mappings might exist for the same tech/def combo due to different artifacts
        df_subset = df_subset.drop_duplicates()
        
        print(f"  [d3fend] Parsed {len(df_subset)} unique mapping rows")

        conn = sqlite3.connect(str(DB_PATH))
        
        # Create table
        conn.execute("DROP TABLE IF EXISTS d3fend_mappings")
        conn.execute("""
            CREATE TABLE d3fend_mappings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attack_technique_id TEXT NOT NULL,
                d3fend_tactic TEXT,
                d3fend_technique_name TEXT,
                d3fend_artifact TEXT,
                d3fend_url TEXT
            )
        """)
        
        # Insert data
        df_subset.to_sql("d3fend_mappings", conn, if_exists="append", index=False)
        
        # Add index for speed
        conn.execute("CREATE INDEX idx_d3fend_attack_id ON d3fend_mappings(attack_technique_id)")
        
        conn.commit()
        
        # Verify
        count = conn.execute("SELECT COUNT(*) FROM d3fend_mappings").fetchone()[0]
        print(f"  [d3fend] Successfully seeded {count} rows into d3fend_mappings table")
        
        conn.close()
        
    except Exception as e:
        print(f"  [ERROR] Seeding failed: {e}")

if __name__ == "__main__":
    seed_d3fend()
