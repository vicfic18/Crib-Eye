"""
ECS Clear
==========
Barclays Hackathon - Delete all documents from the ECS index in Elasticsearch.

Two modes are available:

  delete_by_query  (default)
      Removes all documents from the index but keeps the index itself and
      its settings/mappings intact. The index is ready for immediate re-use.

  drop_index
      Deletes the index entirely. The next ingest run will recreate it
      automatically. Use this when you want a completely clean slate,
      including resetting any custom mappings.

Usage
-----
    python ecs_clear.py [--index INDEX] [--drop-index] [--yes]

    --index       Index to clear.  Default: ecs-logs (or ES_INDEX env var).
    --drop-index  Drop the entire index instead of just deleting documents.
    --yes         Skip the confirmation prompt (useful for scripted pipelines).

Environment variables
---------------------
    ES_HOST    default: http://localhost:9200
    ES_INDEX   default: ecs-logs
"""

import os
import sys
import argparse

from elasticsearch import Elasticsearch

# Configuration

ES_HOST  = os.environ.get("ES_HOST",  "http://localhost:9200")
ES_INDEX = os.environ.get("ES_INDEX", "ecs-logs")

# Elasticsearch helpers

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
            f"  Make sure the Docker container is running and the port is correct."
        ) from exc
    return client


def delete_all_documents(es: Elasticsearch, index: str) -> int:
    """
    Delete every document in the index using delete_by_query.
    Returns the number of documents deleted.
    """
    response = es.delete_by_query(
        index            = index,
        query            = {"match_all": {}},
        refresh          = True,    # make the deletion visible immediately
        wait_for_completion = True,
    )
    return response.get("deleted", 0)


def drop_index(es: Elasticsearch, index: str) -> None:
    """Delete the index entirely."""
    es.indices.delete(index=index)


# Main

def main():
    parser = argparse.ArgumentParser(
        description="Clear ECS-normalised log records from Elasticsearch."
    )
    parser.add_argument(
        "--index",
        default = ES_INDEX,
        help    = f"Elasticsearch index to clear (default: {ES_INDEX})",
    )
    parser.add_argument(
        "--drop-index",
        action  = "store_true",
        help    = "Drop the entire index instead of just deleting its documents.",
    )
    parser.add_argument(
        "--yes",
        action  = "store_true",
        help    = "Skip the confirmation prompt.",
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  ECS Clear")
    print("=" * 60)
    print(f"\n  Connecting to Elasticsearch at {ES_HOST}...")

    try:
        es = get_es_client()
    except ConnectionError as exc:
        print(f"\n  Error: {exc}")
        sys.exit(1)

    print(f"  Connected.")

    # Check the index exists
    if not es.indices.exists(index=args.index):
        print(f"\n  Index '{args.index}' does not exist. Nothing to clear.")
        sys.exit(0)

    # Show current document count
    count_resp   = es.count(index=args.index)
    total_in_idx = count_resp["count"]
    print(f"  Index '{args.index}' currently holds {total_in_idx} document(s).")

    if total_in_idx == 0:
        print("  The index is already empty.")
        sys.exit(0)

    # Describe what will happen
    if args.drop_index:
        action_desc = f"drop the entire index '{args.index}' (settings and mappings will be lost)"
    else:
        action_desc = f"delete all {total_in_idx} document(s) from '{args.index}' (index structure is preserved)"

    print(f"\n  This will {action_desc}.")

    # Confirmation
    if not args.yes:
        answer = input("  Are you sure? Type 'yes' to confirm: ").strip().lower()
        if answer != 'yes':
            print("  Aborted. No changes were made.")
            sys.exit(0)

    # Execute
    print()
    try:
        if args.drop_index:
            print(f"  Dropping index '{args.index}'...")
            drop_index(es, args.index)
            print(f"  Index '{args.index}' has been deleted.")
            print("  It will be recreated automatically on the next ingest run.")
        else:
            print(f"  Deleting all documents from '{args.index}'...")
            deleted = delete_all_documents(es, args.index)
            print(f"  Deleted : {deleted} document(s).")
            print(f"  Index '{args.index}' is now empty and ready for fresh data.")

    except Exception as exc:
        print(f"\n  Error during clear operation: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()