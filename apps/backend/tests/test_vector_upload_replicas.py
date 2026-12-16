"""File uploads fan out across Vector workers; Kafka and syslog remain on the primary."""
from collections import Counter
from threading import Barrier

import pytest

from sade_backend.services import line_upload, log_mapping, vector_client


def test_primary_only_by_default_and_replicas_are_hostnames(monkeypatch):
    root = "http://vector:8081/lines"
    monkeypatch.delenv("SADE_VECTOR_UPLOAD_REPLICAS", raising=False)
    assert vector_client.upload_urls(root) == [root]
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "worker-2, VECTOR, worker-2 , worker-3")
    assert vector_client.upload_urls(root) == [root, "http://worker-2:8081/lines", "http://worker-3:8081/lines"]
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "http://worker-2:8686/foo")
    with pytest.raises(vector_client.VectorUnavailable):
        vector_client.upload_urls(root)


@pytest.mark.parametrize("prefix", ["csv_", "lines_"])
def test_replica_must_load_the_same_mapping_before_sending(monkeypatch, prefix):
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "worker-2")
    primary, replica = "http://vector:8686", "http://worker-2:8686"
    current = prefix + "new_mapping"
    running = {primary: {current}, replica: {prefix + "old_mapping"}}
    monkeypatch.setattr(vector_client, "components", running.__getitem__)
    assert not vector_client.wait_for_transform(primary, current, timeout=0, prefix=prefix)
    running[replica].add(current)
    assert not vector_client.wait_for_transform(primary, current, timeout=0, prefix=prefix)
    running[replica] = {current, "unrelated_mapping"}
    assert vector_client.wait_for_transform(primary, current, timeout=0, prefix=prefix)


def test_existing_and_replaced_mapping_files_are_mirrored(tmp_path, monkeypatch):
    primary, replica = tmp_path / "primary", tmp_path / "replica"
    monkeypatch.delenv("SADE_VECTOR_UPLOAD_MAPPING_DIR", raising=False)
    mapping = log_mapping.identity()
    original = log_mapping.write_transform(mapping, str(primary))
    stream = original.with_name("kafka_mapping.yaml")
    stream.write_text("primary only")
    line_rules = log_mapping.lines_default_mapping()
    before = log_mapping.write_lines_transform(line_rules, str(primary))
    assert not replica.exists()

    # A newly enabled replica receives the saved rules during startup, never the stream sources.
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_MAPPING_DIR", str(replica))
    log_mapping.write_transform(mapping, str(primary))
    log_mapping.write_lines_transform(line_rules, str(primary))
    assert (replica / "transforms" / original.name).read_bytes() == original.read_bytes()
    assert (replica / "transforms" / (before + ".yaml")).exists()
    mapping["service.name"] = {"kind": "column", "column": "app_name"}
    log_mapping.write_transform(mapping, str(primary))
    assert not original.exists()
    line_rules["service.name"] = {"kind": "fixed", "value": "other"}
    after = log_mapping.write_lines_transform(line_rules, str(primary))
    assert before != after
    assert stream.read_text() == "primary only"
    files = {f.name: f.read_bytes() for f in (primary / "transforms").glob("*.yaml") if f != stream}
    assert set(files) == {log_mapping.transform_id(mapping) + ".yaml", after + ".yaml"}
    assert files == {f.name: f.read_bytes() for f in (replica / "transforms").glob("*.yaml")}


def test_csv_and_line_iterators_use_both_workers_once_per_row(monkeypatch):
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "worker-2")
    monkeypatch.setattr(vector_client, "BATCH_ROWS", 2)
    monkeypatch.setattr(line_upload, "BATCH_LINES", 2)
    rows = [str(i) for i in range(9)]
    csv, lines = [], []

    def record_csv(url, records, profile, body_columns, access):
        assert (profile, body_columns, access) == ("saved", ["payload"], {"role": "app"})
        csv.extend((url, r["payload"]) for r in records)

    monkeypatch.setattr(vector_client, "post", record_csv)
    monkeypatch.setattr(line_upload, "post", lambda url, batch: lines.extend((url, r) for r in batch))
    assert vector_client.send("http://vector:8080/csv", ({"payload": i} for i in rows),
                              "saved", ["payload"], {"role": "app"}) == len(rows)
    assert line_upload.send("http://vector:8081/lines", iter(rows)) == len(rows)
    expected = ["vector" if i // 2 % 2 == 0 else "worker-2" for i in range(len(rows))]
    assert Counter(csv) == Counter((f"http://{host}:8080/csv", row) for host, row in zip(expected, rows))
    assert Counter(lines) == Counter((f"http://{host}:8081/lines", row) for host, row in zip(expected, rows))


def test_bounded_batches_respect_utf8_and_never_split_one_record(monkeypatch):
    monkeypatch.setattr(vector_client, "BATCH_BYTES", 8)
    rows = ["가", "나", "다", "oversized", "tail"]
    assert list(vector_client._batches(iter(rows), 10)) == [["가", "나"], ["다"], ["oversized"], ["tail"]]
    monkeypatch.setattr(vector_client, "BATCH_BYTES", 60)
    assert list(vector_client._batches(iter([{"a": "b"}, {"c": "d"}]), 20)) == [[{"a": "b"}], [{"c": "d"}]]


def test_dispatch_waits_for_both_replicas_and_propagates_failures(monkeypatch):
    monkeypatch.setenv("SADE_VECTOR_UPLOAD_REPLICAS", "worker-2")
    overlap = Barrier(2, timeout=5)
    sent = []

    def publish(url, rows):
        sent.append((url, rows))
        overlap.wait()
        if "worker-2" in url:
            raise vector_client.VectorUnavailable("failed")

    with pytest.raises(vector_client.VectorUnavailable, match="failed"):
        vector_client.dispatch("http://vector:8081/lines", ["a", "b"], publish, batch_size=1, workers=1)
    assert sorted(sent) == [("http://vector:8081/lines", ["a"]), ("http://worker-2:8081/lines", ["b"])]


def test_failed_batch_stops_reading_the_whole_iterator(monkeypatch):
    monkeypatch.delenv("SADE_VECTOR_UPLOAD_REPLICAS", raising=False)
    consumed = []

    def rows():
        for i in range(100):
            consumed.append(i)
            yield str(i)

    def fail(url, batch):
        raise vector_client.VectorUnavailable("failed")

    with pytest.raises(vector_client.VectorUnavailable):
        vector_client.dispatch("http://vector:8081/lines", rows(), fail, batch_size=2, workers=1)
    # At most one in flight and one ready to send.
    assert len(consumed) <= 4
