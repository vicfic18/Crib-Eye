# Crib Eye - Backend

# Setup
## Python Dependencies
Just let uv take care of it for you:
```bash
uv sync
```

## Elastic Search Installation
### MAke a directory for data storage
```bash
mkdir -p ~/elasticsearch-data
```
### Spin up the docker image
I assume u have docker installed and setup in your computer.
Just run: 
```bash
docker run -d \
  --name elasticsearch \
  -p 9200:9200 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  -v ~/elasticsearch-data:/usr/share/elasticsearch/data \
  docker.elastic.co/elasticsearch/elasticsearch:8.19.12
```

### Test if it is working
#### Insert a log entry
```bash
curl -X POST "localhost:9200/logs/_doc" \
-H "Content-Type: application/json" \
-d '{"event":"test","timestamp":"2026-03-27T10:00:00"}'
```
#### Read the data
```bash
curl "localhost:9200/logs/_search?pretty"
```
#### Testing Persistence
You can stop the server
```bash
docker stop elasticsearch
```
Start it again
```bash
docker start elasticsearch
```
And now try to read again:
```bash
curl "localhost:9200/logs/_search?pretty"
```

If you get the data you previously entered, you are good to go !

## Ollama Setup
I assume ollama is installed in your system.
> This model would run in ollama cloud, so ur computing resources wouldnt be a cosntraint. But you will be asked to signup to ollama.
Pull up the cloud image of Gpt OSS 20B model. 
```bash
ollama pull gpt-oss:20b-cloud
```

Make sure ollama service is running:
```bash
ollama serve
```

Now try running the chat:
```bash
ollama run gpt-oss:20b-cloud
```
If it works, it works !
You can exit the chat by running the bye command
```bash
/bye
```
# Running the backend
Make sure your elastic search docker is running. Then run:
```bash
uv run uvicorn main:app --host 0.0.0.0 --port 8000
```

# ECS Normalisation Pipeline

## Overview

`backend/reference_scripts/ecs_normaliser.py` ingests a raw security log file in any supported format, uses an LLM to translate its field names into Elastic Common Schema (ECS) field names, and produces normalised records ready for bulk insertion into Elasticsearch.

The pipeline is built on two libraries:

- **LangGraph** — orchestrates the processing steps as a directed graph of nodes, with conditional branching based on runtime state.
- **LiteLLM** — provides a unified interface for calling the Ollama-hosted `gpt-oss:20b-cloud` model.

A key design goal is that the LLM is called **at most once per unique schema shape**. If you process ten files that all have the same field names, the LLM runs once and the result is reused for the remaining nine. This is the "schema-once" property.

## Running the script
Inside the backend/reference_scripts/ run:
```bash
uv run ecs_normaliser.py
```

The script runs in a loop. It will prompt you for a file path, process it, print a sample of the normalised output, and then prompt you again. You can process multiple files in one session. Type `q` to exit.

```
Enter path to log file (or 'q' to quit): /path/to/your/attack.json
```

You can also drag and drop a file into the terminal. Surrounding quotes are stripped automatically.

## Supported input formats

The pipeline auto-detects the format of the log file. The following formats are supported:

- **JSON / JSONL** — either a single JSON array, a single JSON object, or one JSON object per line.
- **CSV** — comma, tab, or pipe-delimited files with a header row. The delimiter is detected automatically.
- **XML** — files containing `<Event>` or `<syslog>` elements, or any file beginning with an XML declaration. Namespace prefixes are stripped from tag names.
- **KVP** (Key-Value Pairs) — lines where fields are expressed as `key=value` or `key="value"`, common in Splunk and syslog outputs.

Unstructured and unknown formats are not handled in this version and will cause the pipeline to halt with an error message. I will work on it very shortly

## Pipeline stages

The pipeline is structured as a LangGraph state graph. A shared state object called `PipelineState` is passed between nodes. It carries the file path, the extracted records, the schema fingerprint, the mapping cache, the active mapping, and the final ECS records.

### Stage 1: extract_data

The first node reads the first 50 lines of the file and passes them to `sniff_log_format`, which applies a series of heuristic checks in priority order:

1. If 80% or more of the sampled lines are valid JSON objects, the format is JSON.
2. If any line starts with an XML declaration or contains `<Event` or `<syslog`, the format is XML.
3. If Python's `csv.Sniffer` detects a consistent delimiter of `,`, `\t`, or `|`, the format is CSV.
4. If 80% or more of the sampled lines contain three or more `key=value` pairs, the format is KVP.
5. Otherwise, the format is UNSTRUCTURED or UNKNOWN.

Once the format is determined, the node calls the corresponding parser (`parse_json`, `parse_csv`, `parse_xml`, or `parse_kvp`) on the full file. Each parser returns a list of Python dictionaries, one per log record. The list is written into the `parsed_records` field of the state.

### Stage 2: generate_signature

This node takes the first record from `parsed_records`, sorts its keys alphabetically, joins them with a `|` separator, and hashes the resulting string with SHA-256. The resulting hex digest is stored as `schema_signature`.

The signature acts as a unique fingerprint for the schema. Two files with identical field names will produce the same signature regardless of the order those fields appear in the file, the format of the file, or the values in the fields.

After this node runs, the pipeline checks whether `schema_signature` already exists as a key in `mapping_cache`.

- If it does, the pipeline skips Stage 3 and goes directly to Stage 4. This is the cache hit path.
- If it does not, the pipeline proceeds to Stage 3. This is the cache miss path.

### Stage 3: llm_schema_mapper (cache miss only)

This node is responsible for translating the raw field names of an unseen schema into ECS field names. It only runs when the current schema has not been seen before in this session.

The node takes the first record from `parsed_records` and serialises it as a JSON string. It then sends two messages to the LLM via `litellm.completion`:

- A system prompt that instructs the model to act as a security data engineer and output only a JSON dictionary mapping original keys to ECS keys. If a field has no sensible ECS equivalent, it should be mapped to `labels.<original_key_name>`.
- A user message containing the serialised sample record.

The LLM call uses `temperature=0` for deterministic output and `stream=False` to avoid a known streaming parse issue with `gpt-oss:20b`.

Because the model may occasionally return its answer wrapped in markdown fences or accompanied by explanatory text, the response is parsed defensively. The parser strips any markdown fences, then locates the first `{` and last `}` in the response and attempts to parse only that substring as JSON. This makes the extraction robust to minor formatting variations in the model output.

If the extracted text is not valid JSON, the node retries the entire LLM call. It will retry up to three times. If all three attempts fail to produce parseable JSON, the pipeline raises a `RuntimeError` and halts.

On success, the mapping is stored in two places: it is added to `mapping_cache` under the current `schema_signature`, and it is also written to `current_mapping` in the state so Stage 4 can use it immediately.

### Stage 4: transform_to_ecs

This node applies the field mapping to every record in `parsed_records`.

If the pipeline arrived here via the cache hit path (Stage 3 was skipped), `current_mapping` will be empty. In that case, the node retrieves the mapping from `mapping_cache` using the current `schema_signature` before proceeding.

For each record, every key is looked up in `current_mapping`. If the key is present, it is replaced with the corresponding ECS key. If a key was not included in the mapping for any reason, it falls back to `labels.<original_key_name>`. The values of all fields are carried over unchanged.

The resulting list of normalised records is written to `ecs_records` in the state, and the pipeline ends.

## In-memory cache

The `mapping_cache` dictionary is initialised once when the script starts and is passed into every graph invocation as part of the state. After each invocation, the updated cache (which may now contain a new entry) is read back out of the result and used as the input for the next invocation.

This means the cache accumulates across files within a single session. If you process a Splunk KVP file and then a JSONL file that happens to have the same field names, the LLM is only called once. The cache is not written to disk and is lost when the script exits.

## Environment variables

The script reads two optional environment variables at startup:

| Variable | Default | Description |
|---|---|---|
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Base URL of the Ollama server |
| `OLLAMA_MODEL` | `ollama_chat/gpt-oss:20b-cloud` | LiteLLM model string for the Ollama chat endpoint |

You can override these if Ollama is running on a different host or port, or if you want to swap to a different model without editing the source.

```bash
OLLAMA_BASE_URL=http://192.168.1.10:11434 python ecs_normaliser.py
```

## Output format

After each file is processed, the terminal prints the total number of ECS records produced and the first two records as formatted JSON, for example:

```json
[
  {
    "source.ip": "192.168.1.5",
    "event.action": "login_failed",
    "user.name": "admin",
    "event.created": "2026-03-27T10:00:00"
  },
  {
    "source.ip": "10.0.0.3",
    "event.action": "port_scan",
    "user.name": "unknown",
    "event.created": "2026-03-27T10:00:05"
  }
]
```

These records are structured for direct use with the Elasticsearch bulk API.