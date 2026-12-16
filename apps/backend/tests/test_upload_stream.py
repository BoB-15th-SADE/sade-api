"""Limits, encoding and cross-batch accounting for bounded uploads."""
import asyncio
import json
from contextlib import ExitStack

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sade_backend.api import logs
from sade_backend.main import app
from sade_backend.services import line_upload, log_detection, upload_stream, vector_client


def test_dashboard_uses_the_same_file_size_limit_as_both_inputs(monkeypatch):
    monkeypatch.setattr(logs, "MAX_UPLOAD", 5)
    client = TestClient(app)
    assert client.get("/api/logs/upload-limit").json() == {"max_bytes": 5}
    for name in ["csv", "lines"]:
        response = client.post(f"/api/logs/{name}", content=b"123456")
        assert response.status_code == 413


def test_tiny_http_chunks_are_grouped_without_losing_last_partial_block(monkeypatch):
    data = ("가나다,abc\r\n" * 1600).encode()
    monkeypatch.setattr(upload_stream, "BLOCK", 1024)
    monkeypatch.setattr(logs, "MAX_UPLOAD", len(data))
    chunks = iter(data)

    async def receive():
        byte = next(chunks, None)
        return {"type": "http.request", "body": bytes([byte]) if byte is not None else b"",
                "more_body": byte is not None}

    async def inspect(request, source):
        assert source.blocks == (len(data) + 1023) // 1024
        assert source.encoding == "utf-8-sig"
        return b"".join(source._blocks())

    request = Request({"type": "http", "headers": []}, receive)
    assert asyncio.run(logs._staged_upload(request, inspect, csv_file=False)) == data


def test_chunked_upload_rejects_excess_and_removes_staging_file(monkeypatch):
    monkeypatch.setattr(logs, "MAX_UPLOAD", 5)
    source = upload_stream.Upload()
    monkeypatch.setattr(upload_stream, "Upload", lambda: source)
    chunks = iter([b"1234", b"56"])

    async def receive():
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    async def unexpected(*args):
        pytest.fail("No batches should be sent after failed validation.")

    request = Request({"type": "http", "headers": []}, receive)
    response = asyncio.run(logs._staged_upload(request, unexpected, csv_file=False))
    assert response.status_code == 413
    assert source.file.closed


@pytest.mark.parametrize("route,content", [
    ("lines", b'{"valid":"first"}\n\xff'),
    ("csv", b'foo,bar\nx,y\n"not closed'),
    ("csv", b'foo,bar\nx,y\n\xff'),
])
def test_late_malformed_input_fails_before_sending(route, content):
    assert TestClient(app).post(f"/api/logs/{route}", content=content).status_code == 400


def test_csv_history_limit_applies_to_data_rows_before_sending(monkeypatch):
    monkeypatch.setattr(upload_stream, "MAX_UPLOAD_ROWS", 2)
    sent = []

    async def collect(request, source):
        sent.append(source.counts.rows)
        return {"rows": source.counts.rows}

    monkeypatch.setattr(logs, "_send_csv", collect)
    client = TestClient(app)
    data = b'path,body\r\n/a,"one\r\ntwo"\r\n\r\n, \r\n/b,2\r\n'
    assert client.post("/api/logs/csv", content=data).json() == {"rows": 2}
    response = client.post("/api/logs/csv", content=data + b"/c,3")
    assert response.status_code == 400
    assert "Split the CSV" in response.json()["error"]
    assert sent == [2]


@pytest.mark.parametrize("encoding", ["utf-8", "cp949"])
def test_line_history_limit_excludes_blank_and_ansi_only_lines(monkeypatch, encoding):
    monkeypatch.setattr(upload_stream, "MAX_UPLOAD_ROWS", 2)
    data = '{"url.path":"/가"}\r\n\r\n\x1b[31m \n{"url.path":"/나"}'.encode(encoding)
    upload = upload_stream.Upload()
    with upload.file:
        upload.write(data)
        upload.prepare(False)
    upload = upload_stream.Upload()
    with upload.file:
        upload.write(data)
        upload.write(b'\n{"url.path":"/extra"}')
        with pytest.raises(ValueError, match="Split the log"):
            upload.prepare(False)


@pytest.mark.parametrize("encoding", ["utf-8-sig", "cp949"])
def test_multibyte_and_quoted_record_across_tiny_chunks(monkeypatch, encoding):
    upload = upload_stream.Upload()
    sent = []
    monkeypatch.setattr(vector_client, "send", lambda url, rows, *args: sent.extend(rows))
    mapping = {"service.name": {"kind": "column", "column": "svc"}}
    with upload.file:
        payload = 'svc,path\r\n"안녕\r\n하세요",/a\r\n,/b\r\n"안녕\r\n하세요",/a'.encode(encoding)
        for i in range(0, len(payload), 2):
            upload.write(payload[i:i+2])
        upload.prepare(True)
        assert upload.encoding == encoding
        upload.send("unused", mapping, 1)
    assert sent == [
        {"svc": "안녕\r\n하세요", "path": "/a"},
        {"svc": "", "path": "/b"},
        {"svc": "안녕\r\n하세요", "path": "/a"},
    ]
    assert upload.counts == upload_stream.Counts(rows=3, empty=1, distinct=1)


@pytest.mark.parametrize("separator", ["\v", "\f", "\x85", "\u2028", "\u2029"])
def test_csv_preserves_non_csv_line_separators_across_chunks(monkeypatch, separator):
    payload = f"service,path,details\r\norders,/search,one{separator}two\rorders,/cart,end\n".encode()
    expected = vector_client.read_csv(payload)[1]
    sent = []
    monkeypatch.setattr(vector_client, "send", lambda url, rows, *args: sent.extend(rows))
    upload = upload_stream.Upload()
    with upload.file:
        for i in range(len(payload)):
            upload.write(payload[i:i+1])
        upload.prepare(True)
        upload.send("unused", {"url.path": {"kind": "column", "column": "path"}}, 1)
    assert sent == expected
    assert upload.counts == upload_stream.Counts(rows=2, distinct=2)


def test_repeated_log_lines_in_different_batches(monkeypatch):
    monkeypatch.setattr(line_upload, "BATCH_LINES", 1)
    sent = []
    monkeypatch.setattr(line_upload, "send", lambda url, lines: sent.extend(lines))
    upload = upload_stream.Upload()
    lines = [json.dumps({"url.path": path}) for path in ("/a", "/b", "/a")]
    with upload.file:
        for line in lines:
            upload.write(line.encode() + b"\n")
        upload.file.seek(0)
        assert b"url.path" not in upload.file.read()
        upload.prepare(False)
        upload.send("unused", {"url.path": {"kind": "keys", "keys": ["url.path"]}}, 1)
    assert sent == lines
    assert upload.counts == upload_stream.Counts(rows=3, distinct=2)


def test_long_line_rejected_even_if_completed_in_second_chunk(monkeypatch):
    monkeypatch.setattr(upload_stream, "MAX_RECORD", 10)
    upload = upload_stream.Upload()
    with upload.file:
        upload.write(b"12345678")
        upload.write(b"9ab\nother")
        with pytest.raises(ValueError, match="maximum length"):
            upload.prepare(False)


def test_compressed_and_raw_staging_chunks_round_trip_without_utf8_preflight_replay(monkeypatch):
    upload = upload_stream.Upload()
    with upload.file:
        payload = b'{"url.path":"/example","service.name":"cart"}\n' * 5000
        upload.write(payload)
        upload.write(b"X")
        assert 0 < upload.file.tell() < len(payload) // 10
        with monkeypatch.context() as patch:
            patch.setattr(upload, "_blocks", lambda: pytest.fail("unnecessary UTF-8 replay"))
            upload.prepare(False)
        assert b"".join(upload._blocks()) == payload + b"X"


@pytest.mark.parametrize("partition_limit", [100, 2])
def test_partitioned_digests_count_duplicates_across_spill_and_cleanup(monkeypatch, partition_limit):
    monkeypatch.setattr(upload_stream, "IN_MEMORY_KEYS", 3)
    monkeypatch.setattr(upload_stream, "PARTITION_KEYS", partition_limit)
    with ExitStack() as stack:
        index = upload_stream._Distinct(stack)
        # Force a skewed distribution to exercise the SQLite fallback without
        # opening hundreds of temporary files or generating a large data set.
        import hashlib
        data = []
        for i in range(50000):
            raw = str(i).encode()
            if hashlib.blake2b(raw, key=index.key, digest_size=16).digest()[0] == 0:
                data.append(raw)
            if len(data) == 10:
                break
        assert len(data) == 10
        for raw in [*data, *data, *data[:3]]:
            index.add(raw)
        assert len(index.buckets) == 1
        assert index.count() == 10
    assert all(f.closed for f in index.buckets.values())


def test_missing_final_multibyte_character_does_not_bypass_preflight():
    upload = upload_stream.Upload()
    with upload.file:
        upload.write(b'{"url.path":"/a"}\n')
        upload.write(b"\xe3")
        with pytest.raises(ValueError, match="neither UTF-8 nor CP949"):
            upload.prepare(False)


def test_csv_sends_unmapped_columns_for_vector_row_hash_and_automatic_traceparent(monkeypatch):
    mapping = {
        "service.name": {"kind": "fixed", "value": "shop"},
        "url.path": {"kind": "request_line", "column": "request"},
        "@timestamp": {"kind": "join", "column": "day", "column2": "time"},
    }
    access = {"source_ip_column": "ip", "upstream_status_column": "response"}
    columns = log_detection.body_columns(mapping)
    assert not columns
    upload = upload_stream.Upload()
    sent = []

    def collect(url, rows, profile, body_columns, context):
        assert body_columns is columns and context is access
        payload = vector_client.lines(rows, profile, body_columns, context)
        sent.extend(json.loads(line)["row"] for line in payload.split("\n"))

    monkeypatch.setattr(vector_client, "post", collect)
    trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    header = "day,time,request,url.scheme,ip,response,Headers.TraceParent,user_agent\n"
    row = f"2099-01-01,10:00:00,GET /test HTTP/1.1,https,192.0.2.42,200,{trace},"
    payload = (header + "".join(row + suffix * 20000 + "\n" for suffix in "aba")).encode()
    with upload.file:
        upload.write(payload)
        upload.prepare(True)
        upload.send("unused", mapping, 90, body_columns=columns, access=access)
    assert upload.counts == upload_stream.Counts(rows=3, distinct=2)
    assert sent == vector_client.read_csv(payload)[1]


@pytest.mark.parametrize("distinct,expected", [
    (5_000_000, [logs.ARRIVED_LINES, logs.NEW_LINES]),
    (230_000_000, [logs._LARGE_ARRIVED, logs._LARGE_NEW]),
])
def test_upload_count_query_selection(distinct, expected, monkeypatch):
    calls = []

    def count(query, params, timeout, cfg):
        assert timeout == 1800
        calls.append(query)
        return [{"n": 3 if len(calls) == 1 else 1}]

    monkeypatch.setattr(logs.clickhouse, "query", count)
    assert asyncio.run(logs._upload_counts("since", distinct, None)) == (3, 1)
    assert calls == expected
