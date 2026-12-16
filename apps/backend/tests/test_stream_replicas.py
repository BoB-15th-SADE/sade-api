"""Configuration lifecycle for the optional two-Vector Compose deployment."""
from unittest.mock import Mock

import pytest

from sade_backend.api import logs
from sade_backend.services import kafka_security, stream_source


@pytest.fixture
def pair(tmp_path, monkeypatch):
    primary, worker = tmp_path / "primary", tmp_path / "worker"
    monkeypatch.setenv("SADE_VECTOR_API_URL", "http://vector:8686")
    monkeypatch.setenv("SADE_VECTOR_MAPPING_DIR", str(primary))
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_MAPPING_DIR", str(worker))
    monkeypatch.setenv("SADE_VECTOR_STREAM_REPLICAS", "vector-upload-2")
    return primary, worker


def files(directory):
    return {p.relative_to(directory).as_posix(): p.read_text(encoding="utf-8") for p in directory.rglob("*.yaml")}


def test_one_kafka_group_per_stage_and_shared_period_and_secret_references(pair, monkeypatch):
    primary, worker = pair
    conf = stream_source.validate("kafka", {
        "bootstrap_servers": "broker:9092", "topics": "orders,updates", "group_id": "sade",
        "period_from": "2026-11-05", "period_until": "2026-11-06", "security_protocol": "SASL_SSL",
        "sasl_mechanism": "PLAIN", "sasl_username": "reader",
    })
    conf["secrets"] = {"sasl_password": True}
    # The preview identifier must be generated just once, even when writing across a second boundary.
    clock = Mock()
    clock.time.side_effect = [15, 16]
    monkeypatch.setattr(stream_source, "time", clock)
    stream_source.write_files("kafka", conf, "preview", None, str(primary))
    preview = files(primary)
    assert preview == files(worker)
    assert 'group_id: "sade-preview-15"' in preview["sources/kafka.yaml"]
    assert "transforms/kafka_mapping.yaml" not in preview
    assert kafka_security.BACKEND_FILE.as_posix() in preview
    assert "SECRET[" in preview["sources/kafka.yaml"]

    stream_source.write_files("kafka", conf, "live", None, str(primary))
    live = files(primary)
    assert live == files(worker)
    assert 'group_id: "sade-period-20261105-20261106"' in live["sources/kafka.yaml"]
    assert 'abort "period"' in live["transforms/kafka_mapping.yaml"]
    stream_source.remove_files("kafka", str(primary))
    assert files(primary) == files(worker) == {}


def test_syslog_splits_after_allowlist_and_never_sends_preview_to_worker(pair):
    primary, worker = pair
    conf = stream_source.validate("syslog", {
        "plain": {"tcp": True, "udp": True, "allow": ["10.0.0.0/8"]}, "timezone": "UTC",
    })
    stream_source.write_files("syslog", conf, "preview", None, str(primary))
    preview = files(primary)
    assert not files(worker)
    stream_source.write_files("syslog", conf, "live", None, str(primary))
    a, b = files(primary), files(worker)
    split = a["transforms/syslog_split.yaml"]
    assert "  - syslog\n  - syslog_plain_check\n" in split
    assert "syslog_plain_udp" not in split and "syslog_plain_tcp" not in split
    assert "syslog_split._unmatched" in a["transforms/syslog_mapping.yaml"]
    assert "reroute_unmatched: true" in split
    relay, receiver = a["sinks/syslog_relay.yaml"], b["sources/syslog.yaml"]
    assert "syslog_split.relay" in relay and "https://vector-upload-2:6000" in relay
    assert "type: vector" in receiver and ":6000" in receiver
    for side in (relay, receiver):
        assert "verify_certificate: true" in side and "ca_file:" in side and "key_file:" in side
    assert "syslog_plain_check.dropped" in a["transforms/syslog_dropped.yaml"]
    assert "syslog_plain" not in "".join(b.values())
    assert not any("syslog_sample" in k for k in b)
    assert "transforms/syslog_dropped_sample.yaml" in b
    for pipeline in (a, b):
        assert 'timezone: "UTC"' in pipeline["transforms/syslog_mapping.yaml"]
    stream_source.write_files("syslog", conf, "preview", None, str(primary))
    assert not files(worker)
    assert files(primary) == preview
    stream_source.remove_files("syslog", str(primary))
    assert not files(primary)


def test_reverting_to_upload_only_restores_direct_syslog_input(pair, monkeypatch):
    primary, worker = pair
    conf = stream_source.validate("syslog", {})
    stream_source.write_files("syslog", conf, "live", None, str(primary))
    before = files(worker)
    monkeypatch.delenv("SADE_VECTOR_STREAM_REPLICAS")
    stream_source.write_files("syslog", conf, "live", None, str(primary))
    active = files(primary)
    assert "  - syslog\n" in active["transforms/syslog_mapping.yaml"]
    assert "transforms/syslog_split.yaml" not in active and "sinks/syslog_relay.yaml" not in active
    assert files(worker) == before


def test_only_report_synced_rules_when_both_have_the_same_version(pair, monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "unused")
    paths = [p / "transforms/syslog_mapping.yaml" for p in pair]
    for path in paths:
        path.parent.mkdir(parents=True)
        path.write_text("# sensitive rules sha256:aaa")
    assert logs.stream_rules_versions()["syslog"] == "sha256:aaa"
    paths[1].write_text("# sensitive rules sha256:bbb")
    assert logs.stream_rules_versions()["syslog"] is None
    paths[1].unlink()
    assert logs.stream_rules_versions()["syslog"] is None


def test_reject_shared_mapping_dir_before_writing(pair, monkeypatch):
    primary, _ = pair
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_MAPPING_DIR", str(primary))
    with pytest.raises(RuntimeError, match="separate mapping directory"):
        stream_source.write_files("syslog", {}, "live", None, str(primary))
    assert not files(primary)
