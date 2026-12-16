"""The stream screens show complete counts or no counts while a collector is unavailable."""
from contextlib import nullcontext

import pytest

from sade_backend.api import logs
from sade_backend.services import stream_source, vector_client

PRIMARY = "http://vector:8686"
SECOND = "http://vector-upload-2:8686"


@pytest.fixture
def collectors(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "unused")
    monkeypatch.setenv("SADE_VECTOR_API_URL", PRIMARY)
    monkeypatch.setenv("SADE_VECTOR_STREAM_REPLICAS", "vector-upload-2, VECTOR, VECTOR-UPLOAD-2")
    members = {
        PRIMARY: {
            "kafka_mapping": {"received": 8, "outputs": {"_default": 7}},
            "kafka_dropped": {"outputs": {"not_http": 1}},
            "syslog_mapping": {"received": 4, "outputs": {"_default": 4}},
            "syslog_dropped": {"outputs": {"not_allowed": 3}},
        },
        SECOND: {
            "kafka_mapping": {"received": 6, "outputs": {"_default": 3}},
            "kafka_dropped": {"outputs": {"not_http": 2, "period": 1}},
            "kafka_too_old": {"outputs": {"_default": 1}},
            "syslog_mapping": {"received": 5, "outputs": {"_default": 4}},
            "syslog_dropped": {"outputs": {"unparsed": 1}},
        },
    }
    monkeypatch.setattr(vector_client, "event_counts", members.__getitem__)
    return members


def test_stream_counts_combine_accepted_and_dropped_events_once(collectors):
    assert vector_client.stream_urls(PRIMARY) == [PRIMARY, SECOND]
    totals = logs._event_counts(True)
    assert logs.stream_counts("kafka", {}, totals) == {
        "received": 14, "stored": 9,
        "dropped": {"not_http": 3, "unparsed": 0, "period": 1, "already_read": 0, "too_old": 1},
    }
    assert logs.stream_counts("syslog", {}, totals) == {
        "received": 12, "stored": 8, "dropped": {"not_allowed": 3, "unparsed": 1, "not_http": 0, "too_old": 0},
    }


def test_upload_only_replica_does_not_change_stream_counts(collectors, monkeypatch):
    monkeypatch.delenv("SADE_VECTOR_STREAM_REPLICAS")
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "vector-upload-2")
    assert vector_client.upload_urls(PRIMARY) == [PRIMARY, SECOND]
    assert logs._event_counts(True) == collectors[PRIMARY]


def test_unavailable_collector_never_returns_partial_counts(collectors, monkeypatch):
    monkeypatch.setattr(vector_client, "healthy", lambda url: url != SECOND)
    assert not vector_client.streams_healthy(PRIMARY)
    assert logs._event_counts(False) == {}

    def read(url):
        if url == SECOND:
            raise vector_client.VectorUnavailable("reload")
        return collectors[url]

    monkeypatch.setattr(vector_client, "event_counts", read)
    assert logs._event_counts(True) == {}
    monkeypatch.setenv("SADE_VECTOR_STREAM_REPLICAS", "http://other:8080")
    assert not vector_client.streams_healthy(PRIMARY)


def test_reloading_one_mapping_only_hides_that_source(collectors):
    del collectors[SECOND]["syslog_mapping"]
    totals = logs._event_counts(True)
    assert logs.stream_counts("syslog", {}, totals) is None
    assert logs.stream_counts("kafka", {}, totals)["received"] == 14


def test_startup_removes_disconnected_streams_without_touching_uploads(monkeypatch, tmp_path):
    monkeypatch.setenv("SADE_DATABASE_URL", "unused")
    primary, replica = tmp_path / "primary", tmp_path / "replica"
    monkeypatch.setenv("SADE_VECTOR_MAPPING_DIR", str(primary))
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_MAPPING_DIR", str(replica))
    monkeypatch.setenv("SADE_VECTOR_STREAM_REPLICAS", "vector-upload-2")
    monkeypatch.setattr(logs.db, "connect", nullcontext)
    monkeypatch.setattr(logs, "saved_source", lambda conn, source: None)
    monkeypatch.setattr(logs.log_detection, "saved_rules", lambda: None)
    for directory in (primary, replica):
        sources = directory / "sources"
        sources.mkdir(parents=True)
        for source in stream_source.SOURCES:
            (sources / f"{source}.yaml").write_text("stale")
        (sources / "csv_upload.yaml").write_text("keep")
    logs.apply_saved_sources()
    for directory in (primary, replica):
        assert [p.name for p in (directory / "sources").iterdir()] == ["csv_upload.yaml"]
