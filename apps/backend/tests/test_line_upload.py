"""Uploaded log line files (POST /api/logs/lines): Caddy JSON access logs and the lines that share a file with them.
The vector side is deploy/vector-tests/lines_upload_test.yaml (lines_upload_case.py). All values are made up."""

import importlib.util
import json
import logging
import os
import pathlib
import urllib.request

import pytest
from fastapi.testclient import TestClient

from sade_backend.api import logs
from sade_backend.main import app
from sade_backend.services import line_upload, log_mapping

VECTOR_TEST = pathlib.Path(__file__).parents[3] / "deploy" / "vector-tests" / "lines_upload_test.yaml"
NOW = 1735725600.0 + 3600  # an hour after the case lines


def _case():
    path = pathlib.Path(__file__).with_name("lines_upload_case.py")
    spec = importlib.util.spec_from_file_location("lines_upload_case", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CASE = _case()


def test_vector_test_holds_the_generated_transform():
    assert VECTOR_TEST.read_text(encoding="utf-8") == CASE.test_yaml(log_mapping.lines_vrl(CASE.MAPPING)), (
        "regenerate: uv run python apps/backend/tests/lines_upload_case.py > deploy/vector-tests/lines_upload_test.yaml")


def test_backend_keeps_the_lines_vector_keeps():
    """line_upload.split sends exactly the lines the vector test sees stored, and counts the others by reason."""
    lines = [line for _, line, _, _ in CASE.KEPT] + [line for _, line in CASE.DROPPED]
    out = line_upload.split(lines, CASE.MAPPING, days=30, now=NOW)
    assert out.send == [line for _, line, _, _ in CASE.KEPT]
    assert (out.unparsed, out.not_request, out.older) == (1, 1, 0)


def test_lines_older_than_the_retention_are_counted_not_sent():
    line = CASE.KEPT[0][1]
    out = line_upload.split([line], CASE.MAPPING, days=30, now=NOW + 31 * 86400)
    assert (out.send, out.older) == ([], 1)


def test_caddy_console_lines_and_color_codes_are_read():
    console = ('2025/01/01 10:00:00.123\t\x1b[34mINFO\x1b[0m\thttp.log.access.log0\thandled request\t'
               '{"request": {"client_ip": "203.0.113.45", "method": "GET", "host": "example.com", "uri": "/a"}, '
               '"status": 200}')
    lines, info = line_upload.read(f"\n{console}\r\n\n{CASE.KEPT[0][1]}\n".encode())
    assert len(lines) == 2 and info == {"encoding": "utf-8", "console_lines": 1}
    body = json.loads(lines[0])
    assert body["ts"] == "2025-01-01T10:00:00.123Z" and body["request"]["uri"] == "/a"
    assert log_mapping.parse_time(body["ts"]) == 1735725600.123
    assert line_upload.split(lines, CASE.MAPPING, days=30, now=NOW).send == lines


def test_times_caddy_writes_are_read():
    for value, epoch in [(1735725600.5, 1735725600.5), ("1735725600123.456", 1735725600.123456),
                         ("1735725600123456000", 1735725600.123456), ("2025/01/01 10:00:00.250", 1735725600.25),
                         ("01/Jan/2025:10:00:00 +0000", 1735725600.0), ("2025-01-01T10:00:00Z", 1735725600.0)]:
        assert log_mapping.parse_time(value) == pytest.approx(epoch), value


def test_suggested_keys_cover_caddy_traefik_and_istio():
    keys = {f: r["keys"] for f, r in log_mapping.lines_default_mapping().items()}
    stream = {f: r["keys"] for f, r in log_mapping.default_stream_mapping().items()}
    # Kafka and syslog keep the keys they had: a saved source without a mapping names its services as before
    assert not {"request.method", "RequestMethod", "authority", "ClientHost"} & {k for rule in stream.values() for k in rule}
    assert {"request.method", "RequestMethod"} <= set(keys["http.request.method"])
    assert {"request.uri", "RequestPath"} <= set(keys["url.path"])
    # Caddy's client_ip is the client after trusted_proxies: tried before the connection's remote_ip
    assert keys["client.ip"].index("request.client_ip") < keys["client.ip"].index("request.remote_ip")
    assert {"request.host", "RequestHost", "authority"} <= set(keys["host.name"])
    # a forwarding header in an access log is what the client sent: suggested only for uploaded lines, whose transform
    # uses it only when the direct peer is an internal address (lines_upload_test.yaml)
    assert not any("X-Forwarded-For" in k for rule in stream.values() for k in rule)
    assert "request.headers.X-Forwarded-For" in log_mapping.lines_default_mapping()["network.forwarded_ip"]["keys"]
    vrl = log_mapping.lines_vrl(CASE.MAPPING)
    assert "ip_cidr_contains(cidr, peer)" in vrl and 'out."sade.auth" = "credential"' in vrl
    assert "ip_cidr_contains(cidr, peer)" not in log_mapping.stream_vrl(CASE.MAPPING, "kafka")


def test_a_fixed_destination_does_not_make_a_line_a_request():
    """The gateway's upstream is typed once for every line: Caddy's own log lines still hold no request."""
    tls = CASE.DROPPED[0][1]
    assert line_upload.split([tls], CASE.MAPPING, days=30, now=NOW).not_request == 1
    vrl = log_mapping.lines_vrl(CASE.MAPPING)
    assert vrl.index('abort "not_http"') < vrl.index('out."destination.address" = "shop-web"')


def test_a_fixed_value_is_only_for_uploaded_lines():
    fixed = {"service.name": {"kind": "fixed", "value": " shop-web "}}
    assert log_mapping.validate_stream(fixed, log_mapping.LINES) == {"service.name": {"kind": "fixed", "value": "shop-web"}}
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream(fixed, "kafka")
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream({"service.name": {"kind": "fixed", "value": ""}}, log_mapping.LINES)
    vrl = log_mapping.lines_vrl(CASE.MAPPING)
    assert 'out."service.name" = "caddy"' in vrl and '_d = {"log.source": "csv"}' in vrl


def test_a_gateway_environment_is_only_for_uploaded_lines():
    profile = {log_mapping.LINES_GATEWAY: {"environment": "prod"}}
    assert log_mapping.validate_stream(profile, log_mapping.LINES) == profile
    for bad in ({"environment": "Prod!"}, {"environment": "prod", "x": 1}, "prod"):
        with pytest.raises(log_mapping.MappingError):
            log_mapping.validate_stream({log_mapping.LINES_GATEWAY: bad}, log_mapping.LINES)
    with pytest.raises(log_mapping.MappingError):
        log_mapping.validate_stream(profile, "kafka")
    without = {k: v for k, v in CASE.MAPPING.items() if k != log_mapping.LINES_GATEWAY}
    assert "sade.access_event" in log_mapping.lines_vrl(CASE.MAPPING)
    assert "sade.access_event" not in log_mapping.lines_vrl(without)


def test_writing_a_new_lines_transform_removes_the_earlier_one(tmp_path):
    first = log_mapping.write_lines_transform(CASE.MAPPING, str(tmp_path))
    second = log_mapping.write_lines_transform({**CASE.MAPPING, "service.name": {"kind": "fixed", "value": "b"}}, str(tmp_path))
    assert first != second and first.startswith("lines_") and second.endswith("_mapping")
    assert sorted(p.stem for p in (tmp_path / "transforms").iterdir()) == [second]
    text = (tmp_path / "transforms" / f"{second}.yaml").read_text(encoding="utf-8")
    assert "inputs:\n  - lines_upload\n" in text and "drop_on_abort: true" in text


# ── POST /api/logs/lines ──

class _Response:
    def __init__(self, value=None):
        self.value = value

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, *_):
        return json.dumps(self.value).encode() if self.value is not None else b""


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None


class _FakeDB:
    def __init__(self, mapping):
        self.mapping = mapping
        self.uploads = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, params=()):
        if "SELECT mapping, updated_at FROM ops.log_mapping" in sql:
            import datetime as dt
            return _Result([(self.mapping, dt.datetime(2025, 1, 1))] if self.mapping else [])
        if "INSERT INTO ops.log_mapping" in sql:
            import datetime as dt
            return _Result([(dt.datetime(2025, 1, 1),)])
        if "INSERT INTO ops.log_csv_upload" in sql:
            self.uploads.append(params)
            return _Result([(7,)])
        return _Result([])


@pytest.fixture
def stack(monkeypatch, tmp_path):
    """vector's API (the lines transforms written count as loaded), its lines input and ClickHouse."""
    sent: list[str] = []
    stored: set[str] = set()
    before: set[str] = set()
    arrived: set[str] = set()
    monkeypatch.setenv("SADE_VECTOR_MAPPING_DIR", str(tmp_path))
    if not os.environ.get("SADE_DATABASE_URL"):
        monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")

    def urlopen(req, timeout=None):
        if req.full_url.endswith("/graphql"):
            loaded = [p.stem for p in tmp_path.glob("transforms/lines_*_mapping.yaml")]
            return _Response({"data": {"components": {"edges": [{"node": {"componentId": c}} for c in [*loaded, "normalize"]]}}})
        assert req.full_url == "http://vector:8081/lines"
        for line in req.data.decode().split("\n"):
            sent.append(line)
            stored.add(line)
            arrived.add(line)
        return _Response()

    def query(sql, params=None, **_):
        if sql == logs.NEW_LINES:
            return [{"n": len(stored - before)}]
        if sql == logs.ARRIVED_LINES:
            return [{"n": len(arrived)}]
        arrived.clear()
        before.clear()
        before.update(stored)
        return [{"now": "2025-01-01 11:00:00.000"}]

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(logs.clickhouse, "query", query)
    monkeypatch.setattr(logs.log_detection, "_saved_payload", lambda: None)
    split = line_upload.split
    monkeypatch.setattr(line_upload, "split", lambda lines, mapping, days: split(lines, mapping, days, now=NOW))
    return sent


def _db(monkeypatch, mapping):
    fake = _FakeDB(mapping)
    monkeypatch.setattr(logs.db, "connect", lambda *a, **k: fake)
    return fake


FILE = "\n".join([*(line for _, line, _, _ in CASE.KEPT), *(line for _, line in CASE.DROPPED), CASE.KEPT[0][1]]) + "\n"


def test_upload_sends_the_lines_as_they_are_and_counts_every_line(stack, monkeypatch, caplog, capsys):
    db = _db(monkeypatch, CASE.MAPPING)
    caplog.set_level(logging.DEBUG)
    client = TestClient(app)
    res = client.post("/api/logs/lines?name=access.log", content=FILE.encode())
    assert res.status_code == 200, res.text
    body = res.json()
    kept = len(CASE.KEPT)
    # the repeated line is one stored line
    assert (body["rows_in_file"], body["rows_stored"], body["rows_already_sent"]) == (kept + 3, kept, 1)
    assert (body["rows_unparsed"], body["rows_not_request"], body["rows_empty"], body["older_than_retention"]) == (1, 1, 2, 0)
    assert body["time_mapped"] is True and body["upload_id"] == 7
    assert stack == [line for _, line, _, _ in CASE.KEPT] + [CASE.KEPT[0][1]]
    assert db.uploads[0][0] == "access.log" and db.uploads[0][1] == "lines"
    # the same file again stores nothing new
    again = client.post("/api/logs/lines?name=access.log", content=FILE.encode()).json()
    assert (again["rows_stored"], again["rows_already_sent"]) == (0, kept + 1)
    # header, cookie and query values of the lines appear in no answer or log of backend
    out = capsys.readouterr()
    for secret in CASE.SECRETS:
        assert secret not in caplog.text + out.out + out.err + res.text


def test_upload_needs_a_saved_mapping_and_a_log_file(stack, monkeypatch):
    _db(monkeypatch, None)
    client = TestClient(app)
    res = client.post("/api/logs/lines?name=access.log", content=FILE.encode())
    assert res.status_code == 400 and "Map the fields" in res.json()["error"]
    assert client.post("/api/logs/lines?name=a.csv", content=b"x").status_code == 400
    _db(monkeypatch, CASE.MAPPING)
    assert client.post("/api/logs/lines?name=a.jsonl", content=b"\n \n").status_code == 400
    assert stack == []


def test_saving_the_mapping_writes_the_transform(stack, monkeypatch, tmp_path):
    _db(monkeypatch, None)
    client = TestClient(app)
    res = client.put("/api/logs/lines/mapping", json={"mapping": CASE.MAPPING})
    assert res.status_code == 200, res.text
    assert res.json()["mapping"]["service.name"] == {"kind": "fixed", "value": "caddy"}
    assert [p.stem for p in (tmp_path / "transforms").iterdir()] == [log_mapping.lines_transform_id(CASE.MAPPING)]
    bad = client.put("/api/logs/lines/mapping", json={"mapping": {"url.path": {"kind": "column", "column": "x"}}})
    assert bad.status_code == 400
    got = client.get("/api/logs/lines/mapping").json()
    assert got["mapping"] is None and "request.uri" in got["default_mapping"]["url.path"]["keys"]
    assert "request.headers.X-Forwarded-For" in got["default_mapping"]["network.forwarded_ip"]["keys"]
