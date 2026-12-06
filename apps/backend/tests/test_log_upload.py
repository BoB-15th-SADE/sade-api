"""POST /api/logs/csv sends sade.detections to vector, never logs the body values, and reports how many rows were new
log lines (ClickHouse keeps one row per line, content_hash). All values are made up."""

import json
import logging
import os
import urllib.error
import urllib.request

import pytest
from fastapi.testclient import TestClient

from sade_backend.api import logs
from sade_backend.main import app

FAKE_EMAIL = "fake.user.7731@example.test"
FAKE_PHONE = "010-0000-7731"
FAKE_CARD = "4111111111111111"
FAKE_VALUES = (FAKE_EMAIL, FAKE_PHONE, FAKE_CARD, "0000-7731")
CSV = (
    "service,path,req,res\n"
    f'user-service,/users,"{{""email"": ""{FAKE_EMAIL}""}}","{{""memo"": ""{FAKE_PHONE}""}}"\n'
    f'pay-service,/pay,"card {FAKE_CARD}",\n'
    'order-service,/orders,"{""orderId"": 1}","{""status"": ""PAID""}"\n'
)
COLUMNS = ["service", "path", "req", "res"]
MAPPING = {
    "service.name": {"kind": "column", "column": "service"},
    "url.path": {"kind": "column", "column": "path"},
    "http.request.body.content": {"kind": "column", "column": "req"},
    "http.response.body.content": {"kind": "column", "column": "res"},
}


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return b""


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class _FakeDB:
    """Stands in for PostgreSQL in the tests without a database: one saved mapping (or none)."""

    def __init__(self, mapping):
        self.mapping = mapping

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql, params=()):
        if "SELECT mapping FROM ops.log_csv_profile" in sql:
            return _Result([(self.mapping,)] if self.mapping else [])
        return _Result([])


class _ClickHouse:
    """Stands in for vector and ClickHouse: one stored row per distinct line (content_hash), the clock, and the count
    of lines an upload added (logs.NEW_LINES)."""

    def __init__(self):
        self.lines: set[str] = set()
        self.before: set[str] = set()
        self.arrived: set[str] = set()
        self.mapped = ("service", "path", "req", "res")

    def query(self, sql, params=None, **_):
        if sql == logs.NEW_LINES:
            return [{"n": len(self.lines - self.before)}]
        if sql == logs.ARRIVED_LINES:
            return [{"n": len(self.arrived)}]
        self.arrived = set()
        self.before = set(self.lines)
        return [{"now": "2026-11-08 12:00:00.000"}]

    def store(self, row, mapped=("service", "path", "req", "res")):
        if any(str(row.get(c) or "").strip() for c in mapped):  # vector drops a row with no mapped value
            self.lines.add(json.dumps(row, sort_keys=True))
            self.arrived.add(json.dumps(row, sort_keys=True))


class _Sent(list):
    """Lines posted to vector; `house` is the stand-in ClickHouse they went to; `loaded` the CSV transforms vector
    runs (None: the ones written)."""
    house: _ClickHouse
    loaded: list[str] | None = None


class _Json(_Response):
    def __init__(self, value):
        self.value = value

    def read(self, *_):
        return json.dumps(self.value).encode()


@pytest.fixture
def vector(monkeypatch, tmp_path):
    """Capture what backend posts to vector. vector's API lists the CSV transforms written to the mapping folder (as
    if it had reloaded them), or `sent.loaded` when a test sets it."""
    sent = _Sent()
    house = sent.house = _ClickHouse()
    monkeypatch.setenv("SADE_VECTOR_MAPPING_DIR", str(tmp_path))

    def urlopen(req, timeout=None):
        if req.full_url.endswith("/graphql"):
            loaded = sent.loaded if sent.loaded is not None else [p.stem for p in tmp_path.glob("transforms/csv_*_mapping.yaml")]
            return _Json({"data": {"components": {"edges": [{"node": {"componentId": c}} for c in [*loaded, "normalize"]]}}})
        for line in req.data.decode().splitlines():
            sent.append(json.loads(line))
            house.store(sent[-1]["row"], house.mapped)
        return _Response()

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(logs.clickhouse, "query", house.query)
    if not os.environ.get("SADE_DATABASE_URL"):  # settings.load() needs one; the DB test's client sets the real one
        monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")
    return sent


@pytest.fixture
def fake_db(monkeypatch):
    def use(mapping):
        fake = _FakeDB(mapping)
        monkeypatch.setattr(logs.db, "connect", lambda *a, **k: fake)
        # These are mocked upload tests: the optional rules read must not open a real common-db connection.
        monkeypatch.setattr(logs.log_detection, "_saved_payload", lambda: None)
        return fake
    return use


def _no_values(text: str) -> None:
    for value in FAKE_VALUES:
        assert value not in text


def test_upload_sends_detections_and_logs_no_values(vector, fake_db, caplog, capsys):
    fake_db(MAPPING)
    caplog.set_level(logging.DEBUG)
    res = TestClient(app).post("/api/logs/csv?name=x.csv", content=CSV.encode())
    assert res.status_code == 200 and res.json()["rows_sent"] == 3
    assert [line["detections"] for line in vector] == [["email", "phone"], ["card_number"], []]
    assert all(set(line) == {"row", "profile", "detections", "priority_evidence"} for line in vector)
    for line in vector:
        evidence = line["priority_evidence"]
        assert set(evidence) == {"schema_version", "coverage", "observations"}
        assert evidence["schema_version"] == "priority-evidence-v1"
        _no_values(json.dumps(evidence))  # Words such as request_body describe coverage, not raw bodies.
        for obs in evidence["observations"]:
            assert set(obs) == {"point_id", "point_kind", "direction", "scheme", "scheme_basis", "external", "sensitive"}
            for mark in obs["sensitive"]:
                assert set(mark) == {"type_id", "location", "detection", "value_present", "credential_kind", "context_confirmed"}
    assert {line["profile"] for line in vector} == {logs.log_mapping.profile_id(COLUMNS)}
    out = capsys.readouterr()
    _no_values(caplog.text + out.out + out.err + res.text)


def test_attested_csv_upload_passes_provenance_and_rejects_missing_required_mapping(vector, fake_db):
    content = b"service,path,method,status,client_ip,upstream,upstream_status\nnginx,/api/items,GET,200,203.0.113.7,shop-api,200\n"
    params = ("?access_environment=prod&access_role=gateway&access_source_ip_column=client_ip"
              "&access_target_service=shop-api&access_upstream_status_column=upstream_status")
    fake_db({"service.name": {"kind": "column", "column": "service"},
             "url.path": {"kind": "column", "column": "path"}})
    rejected = TestClient(app).post("/api/logs/csv" + params, content=content)
    assert rejected.status_code == 400 and "http.request.method" in rejected.text
    assert not vector

    fake_db({"service.name": {"kind": "column", "column": "service"},
             "url.path": {"kind": "column", "column": "path"},
             "http.request.method": {"kind": "column", "column": "method"},
             "http.response.status_code": {"kind": "fixed", "value": "200"},
             "destination.address": {"kind": "column", "column": "upstream"}})
    assert TestClient(app).post("/api/logs/csv" + params, content=content).status_code == 400

    fake_db({"service.name": {"kind": "column", "column": "service"},
             "url.path": {"kind": "column", "column": "path"},
             "http.request.method": {"kind": "column", "column": "method"},
             "http.response.status_code": {"kind": "column", "column": "status"},
             "destination.address": {"kind": "column", "column": "upstream"}})
    sent = TestClient(app).post("/api/logs/csv" + params, content=content)
    assert sent.status_code == 200
    assert vector[0]["access_context"] == {"environment": "prod", "role": "gateway", "source_ip_column": "client_ip",
                                            "target_service": "shop-api", "upstream_status_column": "upstream_status"}


def test_the_same_file_again_stores_nothing_new(vector, fake_db):
    fake_db(MAPPING)
    client = TestClient(app)
    assert client.post("/api/logs/csv", content=CSV.encode()).json()["rows_sent"] == 3
    again = client.post("/api/logs/csv", content=CSV.encode()).json()
    assert (again["rows_sent"], again["rows_already_sent"], again["rows_in_file"]) == (0, 3, 3)
    assert again["rows_stored"] == 0 and again["rows_empty"] == 0
    # every row is sent again; ClickHouse keeps one row per line
    assert len(vector) == 6


def test_equal_rows_in_one_file_are_one_line_and_empty_rows_are_not_counted_as_sent_before(vector, fake_db):
    # res is left unmapped here, so a row with only a res value has no mapped value
    fake_db({k: v for k, v in MAPPING.items() if k != "http.response.body.content"})
    vector.house.mapped = ("service", "path", "req")
    lines = CSV.splitlines()
    body = "\n".join([*lines, lines[1], ',,,"x"']) + "\n"
    res = TestClient(app).post("/api/logs/csv", content=body.encode()).json()
    # 5 rows: 3 lines, the first repeated, and a row with no mapped value (vector drops it)
    assert (res["rows_in_file"], res["rows_already_sent"], res["rows_sent"]) == (5, 1, 4)
    # every row is one of: stored, already stored, too old, empty
    assert (res["rows_stored"], res["rows_already_sent"], res["older_than_retention"], res["rows_empty"]) == (3, 1, 0, 1)


def test_the_upload_keeps_its_duplicate_and_dropped_counts(vector, fake_db):
    db = fake_db({k: v for k, v in MAPPING.items() if k != "http.response.body.content"})
    vector.house.mapped = ("service", "path", "req")
    seen = []
    plain = db.execute
    db.execute = lambda sql, params=(): seen.append((sql, params)) or plain(sql, params)
    lines = CSV.splitlines()
    TestClient(app).post("/api/logs/csv?name=dup.csv", content=("\n".join([*lines, lines[1], ',,,"x"']) + "\n").encode())
    [(_, params)] = [x for x in seen if "INSERT INTO ops.log_csv_upload" in x[0]]
    # 5 rows: 3 stored, 1 already sent, 1 empty, 0 too old
    assert params[4:6] == (5, 3) and params[7:] == (1, 1, 0, 0)


def test_upload_says_whether_a_time_is_mapped_and_records_the_upload(vector, fake_db):
    """Without @timestamp the storage time is the log time, so the same file sent again is stored again: the screen
    warns when time_mapped is false. Each upload is recorded so it can be cancelled (services/log_store.py)."""
    db = fake_db(MAPPING)
    seen = []
    plain = db.execute
    db.execute = lambda sql, params=(): seen.append((sql, params)) or plain(sql, params)
    res = TestClient(app).post("/api/logs/csv?name=gw.csv", content=CSV.encode()).json()
    assert res["time_mapped"] is False and "upload_id" in res
    [(_, params)] = [x for x in seen if "INSERT INTO ops.log_csv_upload" in x[0]]
    # rows_in_file, rows_stored, time_mapped, then the file's other counts (Log Sources uploads table)
    assert params[0] == "gw.csv" and params[4:] == (3, 3, False, 0, 0, 0, 0)
    fake_db({**MAPPING, "@timestamp": {"kind": "column", "column": "path"}})
    assert TestClient(app).post("/api/logs/csv", content=CSV.encode()).json()["time_mapped"] is True


def test_upload_without_a_mapping_for_these_columns_is_refused(vector, fake_db):
    fake_db(None)
    res = TestClient(app).post("/api/logs/csv", content=CSV.encode())
    assert res.status_code == 400 and "No mapping is saved" in res.json()["error"]
    assert vector == []


def test_rows_wait_until_vector_runs_the_saved_mapping(vector, fake_db, monkeypatch):
    """Issue #48: rows sent before vector reloaded the transform matched no saved mapping and were dropped, then
    counted as already stored. Now nothing is sent until vector runs the transform of the saved rules."""
    wait = logs.vector_client.wait_for_transform
    monkeypatch.setattr(logs.vector_client, "wait_for_transform", lambda url, component: wait(url, component, 0.2, 0.05))
    fake_db(MAPPING)
    client = TestClient(app)
    vector.loaded = ["csv_0123456789_mapping"]  # the transform of earlier rules
    res = client.post("/api/logs/csv", content=CSV.encode())
    assert res.status_code == 503 and "has not loaded the saved mapping" in res.json()["error"] and vector == []
    vector.loaded = None  # vector reloaded
    res = client.post("/api/logs/csv", content=CSV.encode())
    assert res.status_code == 200 and res.json()["rows_stored"] == 3 and len(vector) == 3


def test_vector_down_error_has_no_values(monkeypatch, fake_db, caplog, tmp_path):
    fake_db(MAPPING)
    monkeypatch.setenv("SADE_VECTOR_MAPPING_DIR", str(tmp_path))
    monkeypatch.setattr(logs.vector_client, "wait_for_transform", lambda *a, **k: True)
    monkeypatch.setattr(logs.clickhouse, "query", lambda *a, **k: [{"now": "2026-11-08 12:00:00.000"}])
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://unused@127.0.0.1:1/unused_test")

    def down(req, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", down)
    caplog.set_level(logging.DEBUG)
    res = TestClient(app).post("/api/logs/csv", content=CSV.encode())
    assert res.status_code == 502 and "not stored twice" in res.json()["error"]
    _no_values(caplog.text + res.text)


def test_upload_uses_the_mapping_saved_for_its_columns(client, vector, tmp_path):
    """DB test: the mapping saved with PUT /api/logs/mapping for these columns decides which columns are checked,
    and a second upload of the same file adds no line."""
    saved = client.put("/api/logs/mapping", json={"mapping": MAPPING, "columns": COLUMNS, "file_name": "x.csv"})
    assert saved.status_code == 200 and saved.json()["profile"] == logs.log_mapping.profile_id(COLUMNS)
    res = client.post("/api/logs/csv", content=CSV.encode())
    assert res.status_code == 200
    assert [line["detections"] for line in vector] == [["email", "phone"], ["card_number"], []]
    [path] = (tmp_path / "transforms").glob("csv_*_mapping.yaml")
    transform = path.read_text(encoding="utf-8")
    assert "detections = .detections" in transform and saved.json()["profile"] in transform
    again = client.post("/api/logs/csv", content=CSV.encode()).json()
    assert (again["rows_sent"], again["rows_already_sent"]) == (0, 3)


def test_upload_applies_saved_data_type_rules(vector, fake_db, monkeypatch, caplog):
    """Data Types rules saved on the Policy tab (ops.sensitive_rules) reach the CSV detection: a custom field name,
    a custom value pattern, and a type turned off."""
    from sade_backend.services import log_detection, policy_engine
    fake_db(MAPPING)
    payload = policy_engine.clean_rules([t for t in policy_engine.TYPE_IDS if t != "phone"], [
        {"type_id": "email", "mode": "field", "names": ["cust_eml"], "pattern": None, "enabled": True},
        {"type_id": "account_number", "mode": "value", "names": [], "pattern": "ACC-[0-9]{8}", "enabled": True},
    ])
    monkeypatch.setattr(logs.log_detection, "saved_rules", lambda: log_detection.user_rules(payload))
    csv = ("service,path,req,res\n"
           'user-service,/users,"{""cust_eml"": ""x""}","{""memo"": ""ACC-00007731""}"\n'
           f'user-service,/users,"{{""memo"": ""{FAKE_PHONE}""}}",\n')
    caplog.set_level(logging.DEBUG)
    res = TestClient(app).post("/api/logs/csv?name=x.csv", content=csv.encode())
    assert res.status_code == 200, res.text
    assert [line["detections"] for line in vector] == [["account_number", "email"], []]
    assert "ACC-00007731" not in caplog.text + res.text
