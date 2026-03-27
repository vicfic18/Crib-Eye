# Crib Eye

# Directory Structure
> All the directories and sub directories have their own README files. Please refer to them.
## backend/
Contains all the backend code.

## backend/reference_scripts
Contains important reference scripts that were used to build the backend. 

## logs_corpus/
Contains a assorted diverse subset of splunk attack logs. Should be good enough for our purposes. Feel free to inspect it and provide suggestions to improve it.

# Varg modus operandus

Go into backend

1. Run `docker compose up -d`
2. Run `uv run uvicorn main:app --host 0.0.0.0 --port 8000`
3. Test out the bruno API's to see if its working.
4. Ingest testing I used, logs_corpus/structured/cloud/datasets/attack_techniques/T1078/aws_createaccesskey/aws_cloudtrail_events.json
5. Clearing it use the `uv run reference_scripts/ecs_clear.py`


