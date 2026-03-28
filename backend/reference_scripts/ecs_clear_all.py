"""
ECS + Analytics Clear All
=========================
Clear all persisted pipeline state used by ingest, feature extraction,
anomaly clustering, and threat classification.

What this script clears:
1) Elasticsearch log index (dropped)
2) Elasticsearch feature index (dropped)
3) Elasticsearch cluster/anomaly index (dropped)
4) Elasticsearch classification index (dropped)
5) Optional Elasticsearch anomaly index (dropped if present)
6) SQLite cluster_mappings rows in backend/data/attack.db

Usage
-----
    python ecs_clear_all.py [--yes]

Examples
--------
    python ecs_clear_all.py
    python ecs_clear_all.py --yes

Environment variables
---------------------
    ES_HOST              default: http://localhost:9200
    ES_INDEX             default: ecs-logs
    ES_FEATURE_INDEX     default: ecs-features
    ES_CLUSTER_INDEX     default: ecs-clusters
    ES_CLASSIFY_INDEX    default: ecs-classifications
    ES_ANOMALY_INDEX     default: ecs-anomalies
"""

import argparse
import os
import sqlite3
import sys
from pathlib import Path

from elasticsearch import Elasticsearch


ES_HOST = os.environ.get("ES_HOST", "http://localhost:9200")
ES_LOG_INDEX = os.environ.get("ES_INDEX", "ecs-logs")
ES_FEATURE_INDEX = os.environ.get("ES_FEATURE_INDEX", "ecs-features")
ES_CLUSTER_INDEX = os.environ.get("ES_CLUSTER_INDEX", "ecs-clusters")
ES_CLASSIFY_INDEX = os.environ.get("ES_CLASSIFY_INDEX", "ecs-classifications")
ES_ANOMALY_INDEX = os.environ.get("ES_ANOMALY_INDEX", "ecs-anomalies")

DEFAULT_ATTACK_DB_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "attack.db"
)


def get_es_client() -> Elasticsearch:
    client = Elasticsearch(
        ES_HOST,
        verify_certs=False,
        ssl_show_warn=False,
    )
    try:
        client.info()
    except Exception as exc:
        raise ConnectionError(
            f"Cannot reach Elasticsearch at {ES_HOST}.\n"
            f"  Cause: {type(exc).__name__}: {exc}\n"
            "  Make sure Elasticsearch is running and reachable."
        ) from exc
    return client


def _get_count(es: Elasticsearch, index: str) -> int | None:
    try:
        return int(es.count(index=index).get("count", 0))
    except Exception:
        return None


def drop_index_if_exists(es: Elasticsearch, index: str) -> tuple[bool, int | None]:
    """
    Delete the index if it exists.

    Returns:
        (deleted, previous_doc_count_or_none)
    """
    if not es.indices.exists(index=index):
        return False, None

    count = _get_count(es, index)
    es.indices.delete(index=index)
    return True, count


def clear_sqlite_cluster_mappings(db_path: Path) -> tuple[bool, int, str]:
    """
    Clear cluster_mappings rows from attack.db.

    Returns:
        (success, deleted_rows, message)
    """
    if not db_path.exists():
        return True, 0, f"DB not found at '{db_path}' (nothing to clear)."

    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    try:
        table_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cluster_mappings'"
        ).fetchone()
        if table_exists is None:
            return True, 0, "Table 'cluster_mappings' does not exist (nothing to clear)."

        cur = conn.execute("DELETE FROM cluster_mappings")
        conn.commit()
        deleted = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
        return True, deleted, f"Deleted {deleted} row(s) from cluster_mappings."
    except Exception as exc:
        return False, 0, f"SQLite clear failed: {type(exc).__name__}: {exc}"
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Clear ECS logs, extracted features, anomalies/clusters, and classifications."
    )
    parser.add_argument(
        "--log-index",
        default=ES_LOG_INDEX,
        help=f"Log index to drop (default: {ES_LOG_INDEX})",
    )
    parser.add_argument(
        "--feature-index",
        default=ES_FEATURE_INDEX,
        help=f"Feature index to drop (default: {ES_FEATURE_INDEX})",
    )
    parser.add_argument(
        "--cluster-index",
        default=ES_CLUSTER_INDEX,
        help=f"Cluster index to drop (default: {ES_CLUSTER_INDEX})",
    )
    parser.add_argument(
        "--classify-index",
        default=ES_CLASSIFY_INDEX,
        help=f"Classification index to drop (default: {ES_CLASSIFY_INDEX})",
    )
    parser.add_argument(
        "--anomaly-index",
        default=ES_ANOMALY_INDEX,
        help=(
            "Optional anomaly index to drop (default: "
            f"{ES_ANOMALY_INDEX}). If it does not exist, it is skipped."
        ),
    )
    parser.add_argument(
        "--skip-anomaly-index",
        action="store_true",
        help="Skip dropping the optional anomaly index.",
    )
    parser.add_argument(
        "--db-path",
        default=str(DEFAULT_ATTACK_DB_PATH),
        help=f"Path to attack.db (default: {DEFAULT_ATTACK_DB_PATH})",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip confirmation prompt.",
    )
    args = parser.parse_args()

    targets: list[tuple[str, str]] = [
        ("ECS logs", args.log_index),
        ("Feature vectors", args.feature_index),
        ("Incident clusters", args.cluster_index),
        ("Threat classifications", args.classify_index),
    ]
    if not args.skip_anomaly_index:
        targets.append(("Anomaly index", args.anomaly_index))

    print("=" * 64)
    print("  ECS + Analytics Clear All")
    print("=" * 64)
    print(f"\n  Elasticsearch host: {ES_HOST}")
    print("  This will DELETE the following Elasticsearch indices if present:")
    for label, idx in targets:
        print(f"    - {label:22s} -> {idx}")
    print(f"  This will also clear SQLite mappings in: {args.db_path}")

    if not args.yes:
        answer = input("\n  Type 'yes' to confirm: ").strip().lower()
        if answer != "yes":
            print("  Aborted. No changes made.")
            sys.exit(0)

    errors: list[str] = []
    deleted_count = 0
    missing_count = 0
    seen_indices: set[str] = set()

    print("\n  Connecting to Elasticsearch...")
    es: Elasticsearch | None = None
    try:
        es = get_es_client()
        print("  Connected.")
    except ConnectionError as exc:
        msg = f"Elasticsearch unavailable: {exc}"
        errors.append(msg)
        print(f"  Warning: {msg}")

    if es is not None:
        print("\n  Clearing Elasticsearch indices...")
        for label, idx in targets:
            if idx in seen_indices:
                print(f"  - {label:22s}: skipped (same index already handled)")
                continue
            seen_indices.add(idx)

            try:
                deleted, prev_count = drop_index_if_exists(es, idx)
                if deleted:
                    deleted_count += 1
                    if prev_count is None:
                        print(f"  - {label:22s}: dropped '{idx}'")
                    else:
                        print(
                            f"  - {label:22s}: dropped '{idx}'"
                            f" (previous docs: {prev_count})"
                        )
                else:
                    missing_count += 1
                    print(f"  - {label:22s}: '{idx}' does not exist")
            except Exception as exc:
                err = f"Failed to drop index '{idx}': {type(exc).__name__}: {exc}"
                errors.append(err)
                print(f"  - {label:22s}: error ({err})")

    print("\n  Clearing SQLite classification mappings...")
    sqlite_ok, rows_deleted, sqlite_msg = clear_sqlite_cluster_mappings(
        Path(args.db_path)
    )
    print(f"  - {sqlite_msg}")
    if not sqlite_ok:
        errors.append(sqlite_msg)

    print("\n" + "-" * 64)
    print("  Clear summary")
    print("-" * 64)
    print(f"  Indices dropped          : {deleted_count}")
    print(f"  Indices not present      : {missing_count}")
    print(f"  SQLite rows deleted      : {rows_deleted}")
    print(f"  Errors                   : {len(errors)}")

    if errors:
        print("\n  Completed with errors:")
        for err in errors:
            print(f"    - {err}")
        sys.exit(1)

    print("\n  All clear operations completed successfully.")


if __name__ == "__main__":
    main()
