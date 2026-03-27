"""
ECS Reader
===========
Barclays Hackathon - Read and display normalised ECS records from Elasticsearch.

Retrieves all documents from the target index using the Scroll API so that
large indices (beyond the default 10,000 hit limit) are handled correctly.

Usage
-----
    python ecs_read.py [--index INDEX] [--limit N] [--raw]

    --index   Index to read from.  Default: ecs-logs (or ES_INDEX env var).
    --limit   Maximum number of records to display.  Default: 20.
              Pass 0 to display all records.
    --raw     Print the full Elasticsearch document envelope (_id, _index, etc.)
              instead of just the _source fields.

Environment variables
---------------------
    ES_HOST    default: http://localhost:9200
    ES_INDEX   default: ecs-logs
"""

import os
import sys
import json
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


def fetch_all_documents(es: Elasticsearch, index: str) -> list[dict]:
    """
    Retrieve every document from the index using the Scroll API.
    This works correctly regardless of how many documents are stored.
    """
    all_docs: list[dict] = []

    # Open a scroll context with a 2-minute window
    response = es.search(
        index  = index,
        query  = {"match_all": {}},
        scroll = "2m",
        size   = 500,       # documents per scroll page
        sort   = ["_doc"], # most efficient sort for scrolling
    )

    scroll_id = response["_scroll_id"]
    hits      = response["hits"]["hits"]

    while hits:
        all_docs.extend(hits)
        response  = es.scroll(scroll_id=scroll_id, scroll="2m")
        scroll_id = response["_scroll_id"]
        hits      = response["hits"]["hits"]

    # Clean up the scroll context so it does not linger on the server
    try:
        es.clear_scroll(scroll_id=scroll_id)
    except Exception:
        pass  # non-fatal if the context already expired

    return all_docs


# Main

def main():
    parser = argparse.ArgumentParser(
        description="Read ECS-normalised log records from Elasticsearch."
    )
    parser.add_argument(
        "--index",
        default = ES_INDEX,
        help    = f"Elasticsearch index to read from (default: {ES_INDEX})",
    )
    parser.add_argument(
        "--limit",
        type    = int,
        default = 20,
        help    = "Maximum number of records to display. 0 = all. (default: 20)",
    )
    parser.add_argument(
        "--raw",
        action  = "store_true",
        help    = "Show full Elasticsearch document envelope instead of just _source.",
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  ECS Reader")
    print("=" * 60)
    print(f"\n  Connecting to Elasticsearch at {ES_HOST}...")

    try:
        es = get_es_client()
    except ConnectionError as exc:
        print(f"\n  Error: {exc}")
        sys.exit(1)

    # Check the index exists before attempting a scroll
    if not es.indices.exists(index=args.index):
        print(f"\n  Index '{args.index}' does not exist. "
              "Run ecs_ingest.py first to populate it.")
        sys.exit(0)

    print(f"  Connected. Reading from index: '{args.index}'")

    # Total document count
    count_resp   = es.count(index=args.index)
    total_in_idx = count_resp["count"]
    print(f"  Total documents in index : {total_in_idx}")

    if total_in_idx == 0:
        print("\n  The index is empty. Nothing to display.")
        sys.exit(0)

    # Fetch
    print(f"\n  Fetching all {total_in_idx} documents via Scroll API...")
    all_docs = fetch_all_documents(es, args.index)
    print(f"  Retrieved : {len(all_docs)} documents")

    # Apply display limit
    limit        = args.limit if args.limit > 0 else len(all_docs)
    display_docs = all_docs[:limit]

    print("-" * 60)
    print(f"  Displaying {len(display_docs)} of {len(all_docs)} documents:\n")

    for i, doc in enumerate(display_docs, start=1):
        print(f"--- Record {i} (id: {doc['_id']}) ---")
        payload = doc if args.raw else doc["_source"]
        print(json.dumps(payload, indent=2))
        print()

    if limit < len(all_docs):
        remaining = len(all_docs) - limit
        print(f"  ... {remaining} more document(s) not shown.")
        print(f"  Run with --limit 0 to display all records.")


if __name__ == "__main__":
    main()