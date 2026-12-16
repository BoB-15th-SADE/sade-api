"""Kafka and syslog (Notion "클로드1 & 클로드2 대화" Q3·Q4·Q6, 11-09): messages that were not stored are counted by
reason, plaintext syslog with an allow list, a time zone per source and topic, a service name per Kafka topic, and
access logs with fields after the combined layout. The VRL itself runs in deploy/vector-tests/stream_test.yaml."""
import pytest

from sade_backend.api import logs
from sade_backend.services import log_mapping, stream_source

KAFKA = {"bootstrap_servers": "broker:9092", "topics": "orders-log, web", "group_id": "sade"}


# ── time zones ──

def test_time_zones_are_kept_per_connection_and_topic():
    conf = stream_source.validate("kafka", {**KAFKA, "timezone": "UTC", "topic_timezones": {"web": "America/New_York"}})
    assert conf["timezone"] == "UTC" and conf["topic_timezones"] == {"web": "America/New_York"}
    # no setting: nothing saved, so a connection saved before keeps comparing equal
    assert "timezone" not in stream_source.validate("kafka", KAFKA)
    assert stream_source.validate("syslog", {"timezone": "Asia/Tokyo"}) == {"port": 6514, "tls": True, "timezone": "Asia/Tokyo"}


@pytest.mark.parametrize("body", [{"timezone": "KST"}, {"timezone": "Seoul"}, {"topic_timezones": {"web": "nowhere"}},
                                  {"topic_timezones": {"bad topic": "UTC"}}, {"topic_timezones": ["UTC"]}])
def test_unknown_time_zones_are_refused(body):
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("kafka", {**KAFKA, **body})


def test_the_transform_reads_times_in_the_source_zone():
    yaml = log_mapping.stream_transform_yaml({}, "kafka", timezone="UTC", topic_timezones={"web": "America/New_York"})
    assert 'timezone: "UTC"' in yaml
    assert 'if tz_topic == "web" {' in yaml and 'timezone: "America/New_York"' in yaml
    # a parsed time is passed on as a timestamp, so normalize does not read it again in SADE_LOG_TIMEZONE
    assert 'out."@timestamp" = t' in yaml
    # without per-topic zones there is no zone check at all
    assert "zoned" not in log_mapping.stream_vrl({}, "kafka", timezone="UTC")


def test_live_files_always_name_the_zone(tmp_path):
    stream_source.write_files("kafka", stream_source.validate("kafka", KAFKA), "live", None, str(tmp_path), [])
    text = (tmp_path / "transforms" / "kafka_mapping.yaml").read_text()
    assert f'timezone: "{stream_source.DEFAULT_TIMEZONE}"' in text


# ── a service name per Kafka topic ──

def test_service_name_per_topic():
    rule = {"kind": "alias", "keys": [], "topics": {"orders-log": "order", "web": " "}}
    assert log_mapping.validate_stream({"service.name": rule}, "kafka") == {
        "service.name": {"kind": "alias", "keys": [], "topics": {"orders-log": "order"}}}
    vrl = log_mapping.stream_vrl({"service.name": {"kind": "alias", "keys": ["svc"], "topics": {"orders-log": "order"}}}, "kafka")
    # after the merge, so the name wins over the message value; before the topic-name fallback
    assert vrl.index(". = merge(compact(_d), out)") < vrl.index('if tn_topic == "orders-log" {') < vrl.index(
        '."service.name" = _topic')


@pytest.mark.parametrize("mapping, source", [
    ({"service.name": {"kind": "alias", "keys": ["s"], "topics": {"t": "x"}}}, "syslog"),
    ({"host.name": {"kind": "alias", "keys": ["h"], "topics": {"t": "x"}}}, "kafka"),
    ({"service.name": {"kind": "alias", "keys": [], "topics": {}}}, "kafka"),
    ({"service.name": {"kind": "alias", "keys": [], "topics": {"bad topic": "x"}}}, "kafka"),
])
def test_bad_topic_names_are_refused(mapping, source):
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream(mapping, source)


# ── access logs ──

def test_access_logs_are_matched_at_the_start_only():
    vrl = "\n".join(log_mapping.parse_lines("msg", "b"))
    assert "parse_nginx_log" not in vrl and "parse_apache_log" not in vrl
    assert "(?P<rest>.*)$" in log_mapping.ACCESS_LOG
    assert '"http_x_forwarded_for"' in vrl and '"upstream_addr"' in vrl and '"request_time"' in vrl
    # $host is the requested virtual host, not the server that wrote the log
    assert '"http_host"' in vrl


# ── plaintext syslog ──

def test_plaintext_syslog_needs_an_allow_list():
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("syslog", {"plain": {"tcp": True, "allow": ""}})
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("syslog", {"plain": {"udp": True, "allow": "10.0.0.0/8, not-an-ip"}})
    conf = stream_source.validate("syslog", {"plain": {"tcp": True, "udp": False, "allow": "10.0.0.0/8, 192.168.1.5, 10.0.0.0/8"}})
    assert conf["plain"] == {"tcp": True, "udp": False, "allow": ["10.0.0.0/8", "192.168.1.5/32"]}
    # both off: no plaintext at all
    assert "plain" not in stream_source.validate("syslog", {"plain": {"tcp": False, "udp": False, "allow": "10.0.0.0/8"}})


def test_plaintext_listeners_check_the_sender():
    conf = stream_source.validate("syslog", {"plain": {"tcp": True, "udp": True, "allow": "10.0.0.0/8"}})
    files = {k.as_posix(): v for k, v in stream_source.plain_files(conf).items()}
    assert "address: 0.0.0.0:1514" in files["sources/syslog_plain_tcp.yaml"]
    assert 'permit_origin:\n  - "10.0.0.0/8"' in files["sources/syslog_plain_tcp.yaml"]
    # vector 0.43 does not apply permit_origin to UDP: the check transform drops other senders for both
    assert "permit_origin" not in files["sources/syslog_plain_udp.yaml"]
    check = files["transforms/syslog_plain_check.yaml"]
    assert 'ip_cidr_contains("10.0.0.0/8", ip)' in check and 'abort "not_allowed"' in check
    assert stream_source.stream_inputs("syslog", conf) == ["syslog", "syslog_plain_check"]
    assert stream_source.stream_inputs("syslog", {"port": 6514}) == ["syslog"]


def test_turning_plaintext_off_removes_its_files_after_their_readers(tmp_path):
    on = stream_source.validate("syslog", {"plain": {"tcp": True, "udp": True, "allow": "10.0.0.0/8"}})
    stream_source.write_files("syslog", on, "live", None, str(tmp_path))
    mapping = (tmp_path / "transforms" / "syslog_mapping.yaml").read_text()
    assert "  - syslog\n  - syslog_plain_check\n" in mapping
    assert (tmp_path / "sources" / "syslog_plain_udp.yaml").exists()
    only_udp = stream_source.validate("syslog", {"plain": {"udp": True, "allow": "10.0.0.0/8"}})
    stream_source.write_files("syslog", only_udp, "live", None, str(tmp_path))
    assert not (tmp_path / "sources" / "syslog_plain_tcp.yaml").exists()
    assert (tmp_path / "sources" / "syslog_plain_udp.yaml").exists()
    stream_source.write_files("syslog", stream_source.validate("syslog", {}), "live", None, str(tmp_path))
    assert not list((tmp_path / "sources").glob("syslog_plain_*"))
    assert not (tmp_path / "transforms" / "syslog_plain_check.yaml").exists()
    assert "syslog_plain_check" not in (tmp_path / "transforms" / "syslog_mapping.yaml").read_text()
    assert "syslog_plain_check" not in (tmp_path / "transforms" / "syslog_dropped.yaml").read_text()


# ── messages that were not stored ──

def test_dropped_messages_are_routed_by_reason():
    kafka = {k.as_posix(): v for k, v in stream_source.dropped_files("kafka", {}).items()}
    route = kafka["transforms/kafka_dropped.yaml"]
    assert "  - kafka_mapping.dropped\n" in route
    for reason in ("unparsed", "not_http", "period", "already_read"):
        assert f'  {reason}: .metadata.dropped.message == "{reason}"' in route
    assert "condition: '.\"log.source\" == \"kafka\"'" in kafka["transforms/kafka_too_old.yaml"]
    assert "  - kafka_too_old\n" in kafka["transforms/kafka_dropped_rate.yaml"]
    assert "/internal/vector/kafka/dropped" in kafka["sinks/kafka_dropped_out.yaml"]
    syslog = {k.as_posix(): v for k, v in stream_source.dropped_files(
        "syslog", {"plain": {"tcp": True, "udp": False, "allow": ["10.0.0.0/8"]}}).items()}
    assert "period" not in syslog["transforms/syslog_dropped.yaml"]
    assert "not_allowed" in syslog["transforms/syslog_dropped.yaml"]
    assert "  - syslog_plain_check.dropped\n" in syslog["transforms/syslog_dropped.yaml"]


def test_dropped_files_only_while_live(tmp_path):
    conf = stream_source.validate("kafka", KAFKA)
    stream_source.write_files("kafka", conf, "live", None, str(tmp_path), [])
    assert (tmp_path / "transforms" / "kafka_dropped.yaml").exists()
    assert "reroute_dropped: true" in (tmp_path / "transforms" / "kafka_mapping.yaml").read_text()
    stream_source.write_files("kafka", conf, "preview", None, str(tmp_path))
    assert not (tmp_path / "transforms" / "kafka_dropped.yaml").exists()
    assert not (tmp_path / "transforms" / "kafka_mapping.yaml").exists()
    stream_source.remove_files("kafka", str(tmp_path))
    assert not [p for p in tmp_path.rglob("*.yaml")]


def test_dropped_examples_keep_known_reasons_only():
    stream_source.clear_samples("kafka")
    kept = stream_source.add_dropped("kafka", [{"reason": "not_http", "text": "disk 91% full"}, {"reason": "x"}, "junk"])
    assert kept == 1
    assert [d["reason"] for d in stream_source.dropped_samples("kafka")] == ["not_http"]
    stream_source.clear_samples("kafka")
    assert stream_source.dropped_samples("kafka") == []


def test_counts_come_from_the_mapping_and_its_dropped_routes():
    counts = {
        "kafka_mapping": {"received": 100, "outputs": {"_default": 80, "dropped": 20}},
        "kafka_dropped": {"received": 20, "outputs": {"unparsed": 12, "not_http": 6, "period": 2}},
        "kafka_too_old": {"received": 5, "outputs": {"_default": 3}},
    }
    got = logs.stream_counts("kafka", {}, counts)
    assert got == {"received": 100, "stored": 77,
                   "dropped": {"unparsed": 12, "not_http": 6, "period": 2, "already_read": 0, "too_old": 3}}
    # not live yet (no mapping transform): nothing to show
    assert logs.stream_counts("kafka", {}, {}) is None
    syslog = logs.stream_counts("syslog", {}, {
        "syslog_mapping": {"received": 10, "outputs": {"_default": 10}},
        "syslog_dropped": {"received": 4, "outputs": {"not_allowed": 4}}})
    assert syslog["received"] == 14 and syslog["dropped"]["not_allowed"] == 4
