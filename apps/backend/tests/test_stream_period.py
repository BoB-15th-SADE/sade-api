import pytest

from sade_backend.services import log_mapping, stream_source

BASE = {"bootstrap_servers": "kafka:9092", "topics": "app-logs", "group_id": "sade", "auto_offset_reset": "latest"}


def test_no_period_keeps_the_group_and_has_no_filter():
    conf = stream_source.validate("kafka", BASE)
    assert "period_from" not in conf and conf["auto_offset_reset"] == "latest"
    assert stream_source.live_group(conf) == "sade"
    assert stream_source.period_window(conf) == (None, None)
    assert 'abort "period"' not in "\n".join(l for l in log_mapping.stream_vrl({}, "kafka", (None, None)).splitlines() if "ms" in l)


def test_period_is_whole_korean_days():
    conf = stream_source.validate("kafka", {**BASE, "period_from": "2026-11-05", "period_until": "2026-11-06"})
    assert conf["auto_offset_reset"] == "earliest"
    # 2026-11-05 00:00 KST = 2026-11-04T15:00Z, end = 2026-11-07 00:00 KST = 2026-11-06T15:00Z
    assert stream_source.period_window(conf) == (1793804400000, 1793977200000)
    assert stream_source.live_group(conf) == "sade-period-20261105-20261106"


def test_open_sides():
    only_end = stream_source.validate("kafka", {**BASE, "period_until": "2026-11-06"})
    assert stream_source.period_window(only_end) == (None, 1793977200000)
    # "latest" would skip every message already in Kafka, and they are the ones before the end date
    assert only_end["auto_offset_reset"] == "earliest"
    assert stream_source.live_group(only_end) == "sade-period-start-20261106"
    vrl = log_mapping.stream_vrl({}, "kafka", stream_source.period_window(only_end))
    assert 'if ms >= 1793977200000 { abort "period" }' in vrl and "if ms < " not in vrl


@pytest.mark.parametrize("period", [
    {"period_from": "yesterday"}, {"period_from": "2026-11-31"}, {"period_until": "20261105"},
    {"period_from": "2026-11-06", "period_until": "2026-11-05"},
])
def test_bad_periods_are_rejected(period):
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("kafka", {**BASE, **period})


def test_filter_reads_the_mapped_time_not_fixed_keys():
    vrl = log_mapping.stream_vrl({"@timestamp": {"kind": "alias", "keys": ["ts"]}}, "kafka", (1, 2))
    assert "get_env_var" not in vrl
    assert vrl.index("aliases = {") < vrl.index('v = get(out, ["@timestamp"])') < vrl.index('if ms < 1 { abort "period" }')


def test_the_check_may_run_before_topics_are_chosen():
    conf = stream_source.validate("kafka", {**BASE, "topics": ""}, need_topics=False)
    assert conf["topics"] == []
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("kafka", {**BASE, "topics": ""})


def test_syslog_refuses_a_period():
    assert stream_source.validate("syslog", {}) == {"port": 6514, "tls": True}
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("syslog", {"period_from": "2026-11-05"})


def test_unreadable_time_falls_back_to_the_input_time():
    for source in ("kafka", "syslog"):
        vrl = log_mapping.stream_vrl({}, source)
        assert 'if v != null && t == null { out = remove!(out, ["@timestamp"]) }' in vrl
        assert not [l for l in vrl.splitlines() if l.startswith("if ms")]  # no period, no time filter


def test_read_before_drops_what_an_earlier_group_stored():
    before = [{"from": 10, "until": 20, "started": {"t": {"0": 5}}, "committed": {"t": {"0": 9, "1": 3}}},
              {"from": None, "until": None, "started": {}, "committed": None}]
    vrl = log_mapping.stream_vrl({}, "kafka", (0, 30), before)
    assert 'seen = to_int(get({"t": {"0": 9, "1": 3}}, [k_topic, k_part]) ?? -1) ?? -1' in vrl
    assert 'first = to_int(get({"t": {"0": 5}}, [k_topic, k_part]) ?? 0) ?? 0' in vrl
    assert 'if k_off >= first && k_off < seen && ms >= 10 && ms < 20 { abort "already_read" }' in vrl
    assert vrl.count("k_off >= first") == 1  # an entry without a stop offset adds nothing
    assert vrl.index('if ms < 0 { abort "period" }') < vrl.index("k_off >= first") < vrl.index('if out."url.path" == null')
    assert "k_topic" not in log_mapping.stream_vrl({}, "kafka", (0, 30), before[1:])


def test_syslog_3164_header_time_is_read_in_the_log_timezone():
    vrl = log_mapping.stream_vrl({}, "syslog")
    assert "if .version == null && is_timestamp(hdr) {" in vrl
    assert '"@timestamp": hdr' in vrl
    kafka = log_mapping.stream_vrl({}, "kafka")
    assert "hdr = " not in kafka and "(hdr)" not in kafka and ": hdr" not in kafka


def test_period_can_be_given_to_the_minute():
    # 2026-11-05 10:30 KST = 01:30 UTC; until 2026-11-06 09:00 includes that minute, so it ends at 09:01 KST.
    conf = stream_source.validate("kafka", {**BASE, "period_from": "2026-11-05T10:30", "period_until": "2026-11-06 09:00:59"})
    assert (conf["period_from"], conf["period_until"]) == ("2026-11-05T10:30", "2026-11-06T09:00")
    assert stream_source.period_window(conf) == (1793842200000, 1793923260000)
    assert stream_source.live_group(conf) == "sade-period-20261105T1030-20261106T0900"
    assert stream_source.GROUP.match(stream_source.live_group(conf))


@pytest.mark.parametrize("period", [
    {"period_from": "2026-11-05T25:00"}, {"period_from": "2026-11-05T10"},
    {"period_from": "2026-11-05T10:30", "period_until": "2026-11-05T10:29"},
])
def test_bad_minute_periods_are_rejected(period):
    with pytest.raises(stream_source.SourceError):
        stream_source.validate("kafka", {**BASE, **period})


def test_a_one_minute_period_is_allowed():
    conf = stream_source.validate("kafka", {**BASE, "period_from": "2026-11-05T10:30", "period_until": "2026-11-05T10:30"})
    start, end = stream_source.period_window(conf)
    assert end - start == 60_000


def test_vector_test_uses_the_generated_sample_transform():
    # deploy/vector-tests/sample_mask_test.yaml checks that the preview hides sensitive values inside vector.
    import pathlib
    test = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "sample_mask_test.yaml"
    generated = "\n".join("      " + line if line else "" for line in stream_source.sample_vrl("kafka").splitlines())
    assert generated in test.read_text(encoding="utf-8"), (
        "deploy/vector-tests/sample_mask_test.yaml has an old copy of the sample transform; paste sample_vrl('kafka')")


def test_samples_keep_fifty_and_vector_sends_them_in_one_batch():
    files = stream_source.sample_files("kafka")
    sink = next(text for rel, text in files.items() if rel.name == "kafka_sample_out.yaml")
    assert stream_source.SAMPLE_KEEP == 50 and "max_events: 50" in sink
