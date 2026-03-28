from services.ecs_pipeline import transform_to_ecs


class TestTransformToEcsTimestamps:
    def test_prefers_consistent_timestamp_field_over_sparse_created(self):
        state = {
            "file_path": "upload",
            "content": "",
            "parsed_records": [
                {
                    "Created": "2025-07-11T00:09:29Z",
                    "Email date sent": "2025-07-11T00:10:47Z",
                    "Date": "2025-07-11 00:09:29Z",
                    "Last modified time": "2025-07-11T00:09:29Z",
                    "Subject/Title": "Prompt 1",
                },
                {
                    "Created": "",
                    "Email date sent": "2025-07-10T17:05:14Z",
                    "Date": "2025-07-10 17:05:14Z",
                    "Last modified time": "2025-07-10T17:05:22Z",
                    "Subject/Title": "Prompt 2",
                },
                {
                    "Created": "",
                    "Email date sent": "2025-07-15T15:11:09Z",
                    "Date": "2025-07-15 15:11:09Z",
                    "Last modified time": "2025-07-15T15:11:12Z",
                    "Subject/Title": "Prompt 3",
                },
            ],
            "schema_signature": "sig",
            "mapping_cache": {},
            "current_mapping": {
                "Created": "@timestamp",
                "Email date sent": "email.sent",
                "Date": "labels.date",
                "Last modified time": "labels.last_modified_time",
                "Subject/Title": "email.subject",
            },
            "ecs_records": [],
        }

        result = transform_to_ecs(state)
        timestamps = [record["@timestamp"] for record in result["ecs_records"]]

        assert timestamps == [
            "2025-07-11T00:10:47Z",
            "2025-07-10T17:05:14Z",
            "2025-07-15T15:11:09Z",
        ]

    def test_drops_empty_timestamp_when_no_parseable_candidate_exists(self):
        state = {
            "file_path": "upload",
            "content": "",
            "parsed_records": [{"Created": "", "Subject/Title": "Prompt 1"}],
            "schema_signature": "sig",
            "mapping_cache": {},
            "current_mapping": {
                "Created": "@timestamp",
                "Subject/Title": "email.subject",
            },
            "ecs_records": [],
        }

        result = transform_to_ecs(state)

        assert "@timestamp" not in result["ecs_records"][0]
