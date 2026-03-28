"""
Unit tests for the feature extraction pipeline.
Tests the core logic WITHOUT requiring a running Elasticsearch instance.
"""

import pandas as pd
from datetime import datetime, timezone, timedelta

from services.feature_extraction import (
    build_entity_timeseries,
    extract_tsfresh_features,
    _resolve_entity,
    _parse_timestamp,
    _safe_nested_get,
)


def _make_ecs_log(
    timestamp: str,
    user_name: str = "bhavin_cli",
    action: str = "CreateAccessKey",
    source_ip: str = "12.25.72.12",
    region: str = "us-east-1",
    target_name: str = "AtomicRedTeam",
    read_only: bool = False,
) -> dict:
    """Create a synthetic ECS-normalized log document."""
    return {
        "@timestamp": timestamp,
        "event": {"action": action, "provider": "iam.amazonaws.com"},
        "user": {"name": user_name, "target": {"name": target_name}},
        "source": {"ip": source_ip},
        "cloud": {"region": region, "account": {"id": "121521347698"}},
        "aws": {"cloudtrail": {"read_only": read_only}},
    }


class TestHelpers:
    def test_safe_nested_get(self):
        doc = {"a": {"b": {"c": 42}}}
        assert _safe_nested_get(doc, "a.b.c") == 42
        assert _safe_nested_get(doc, "a.b") == {"c": 42}
        assert _safe_nested_get(doc, "a.x", "default") == "default"
        assert _safe_nested_get(doc, "z.y.x", None) is None

    def test_resolve_entity_user_name(self):
        doc = {"user": {"name": "alice"}, "source": {"ip": "1.2.3.4"}}
        assert _resolve_entity(doc) == "user.name::alice"

    def test_resolve_entity_source_ip_fallback(self):
        doc = {"source": {"ip": "10.0.0.1"}}
        assert _resolve_entity(doc) == "source.ip::10.0.0.1"

    def test_resolve_entity_unknown(self):
        doc = {"event": {"action": "test"}}
        assert _resolve_entity(doc) == "unknown::unknown"

    def test_parse_timestamp_iso(self):
        ts = _parse_timestamp("2021-03-02T21:18:24Z")
        assert ts is not None
        assert ts.year == 2021
        assert ts.month == 3
        assert ts.day == 2

    def test_parse_timestamp_none(self):
        assert _parse_timestamp(None) is None
        assert _parse_timestamp("not-a-date") is None


class TestBuildEntityTimeseries:
    def _make_logs(self, n: int = 10) -> list[dict]:
        """Generate n logs spread over 10 minutes from a single user."""
        base = datetime(2021, 3, 2, 21, 0, 0, tzinfo=timezone.utc)
        actions = ["CreateAccessKey", "DeleteAccessKey", "ListUsers", "GetUser"]
        logs = []
        for i in range(n):
            ts = (base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            logs.append(
                _make_ecs_log(
                    timestamp=ts,
                    user_name="testuser",
                    action=actions[i % len(actions)],
                    source_ip=f"10.0.0.{i % 3 + 1}",
                    target_name=f"target_{i % 2}",
                    read_only=(i % 3 == 0),
                )
            )
        return logs

    def test_basic_shape(self):
        logs = self._make_logs(10)
        ts_df = build_entity_timeseries(logs, window_minutes=5, sub_interval_minutes=1)

        assert isinstance(ts_df, pd.DataFrame)
        assert not ts_df.empty
        assert "id" in ts_df.columns
        assert "time" in ts_df.columns
        assert "event_count" in ts_df.columns
        assert "unique_actions" in ts_df.columns

    def test_sub_intervals(self):
        logs = self._make_logs(10)
        ts_df = build_entity_timeseries(logs, window_minutes=5, sub_interval_minutes=1)

        # Each window should have 5 sub-intervals
        for series_id, group in ts_df.groupby("id"):
            assert len(group) == 5, f"Expected 5 sub-intervals, got {len(group)} for {series_id}"

    def test_empty_logs(self):
        ts_df = build_entity_timeseries([], window_minutes=5, sub_interval_minutes=1)
        assert ts_df.empty

    def test_multiple_entities(self):
        base = datetime(2021, 3, 2, 21, 0, 0, tzinfo=timezone.utc)
        logs = [
            _make_ecs_log(
                timestamp=(base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                user_name=f"user_{i % 2}",
            )
            for i in range(6)
        ]
        ts_df = build_entity_timeseries(logs, window_minutes=5, sub_interval_minutes=1)

        entities = ts_df["id"].str.rsplit("__W", n=1).str[0].unique()
        assert len(entities) == 2, f"Expected 2 entities, got {len(entities)}"

    def test_sparse_long_timeline_only_builds_occupied_windows(self):
        logs = [
            _make_ecs_log(timestamp="2021-01-01T00:00:00Z", user_name="user_a"),
            _make_ecs_log(timestamp="2021-12-31T23:59:00Z", user_name="user_a"),
        ]

        ts_df = build_entity_timeseries(logs, window_minutes=5, sub_interval_minutes=1)

        # Two occupied windows, each expanded to 5 sub-interval rows.
        assert ts_df["id"].nunique() == 2
        assert len(ts_df) == 10


class TestExtractFeatures:
    def test_feature_extraction(self):
        base = datetime(2021, 3, 2, 21, 0, 0, tzinfo=timezone.utc)
        logs = [
            _make_ecs_log(
                timestamp=(base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                user_name="testuser",
                action=["CreateAccessKey", "DeleteAccessKey", "ListUsers"][i % 3],
                source_ip=f"10.0.0.{i % 2 + 1}",
                read_only=(i % 2 == 0),
            )
            for i in range(10)
        ]

        ts_df = build_entity_timeseries(logs, window_minutes=5, sub_interval_minutes=1)
        features_df = extract_tsfresh_features(ts_df)

        assert isinstance(features_df, pd.DataFrame)
        assert not features_df.empty
        # Should have one row per entity-window
        assert features_df.shape[0] > 0
        # security_logic currently extracts 6 deterministic features
        assert features_df.shape[1] == 6
        # No NaN values after imputation
        assert features_df.isna().sum().sum() == 0

    def test_empty_input(self):
        features_df = extract_tsfresh_features(pd.DataFrame())
        assert features_df.empty


if __name__ == "__main__":
    import sys
    # Quick smoke test without pytest
    print("Running smoke tests...")

    h = TestHelpers()
    h.test_safe_nested_get()
    h.test_resolve_entity_user_name()
    h.test_resolve_entity_source_ip_fallback()
    h.test_resolve_entity_unknown()
    h.test_parse_timestamp_iso()
    h.test_parse_timestamp_none()
    print("  ✓ Helper tests passed")

    t = TestBuildEntityTimeseries()
    t.test_basic_shape()
    t.test_sub_intervals()
    t.test_empty_logs()
    t.test_multiple_entities()
    print("  ✓ Time-series building tests passed")

    f = TestExtractFeatures()
    f.test_feature_extraction()
    f.test_empty_input()
    print("  ✓ Feature extraction tests passed")

    print("\nAll tests passed! ✅")
    sys.exit(0)
