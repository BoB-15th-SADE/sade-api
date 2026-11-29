"""Pinned address search/cursor validation and the additive public schema, without a database."""

import pytest
from fastapi.testclient import TestClient

from sade_backend import cursor
from sade_backend.main import app
from sade_backend.services import client_ips


@pytest.mark.parametrize("q,mode,normalized", [
    (" ", "all", ""), (" 192.0.2.7 ", "exact", "192.0.2.7"),
    ("2001:0DB8:0000:0:0:0:0:1", "exact", "2001:db8::1"),
    ("192.0.2.7/24", "cidr", "192.0.2.0/24"), ("2001:DB8::7/64", "cidr", "2001:db8::/64"),
    (" 2001:DB8 ", "substring", "2001:db8"), ("%_!", "substring", "%_!"),
])
def test_search_normalization(q, mode, normalized):
    search = client_ips.normalize_query(q)
    assert (search.mode, search.q) == (mode, normalized)


@pytest.mark.parametrize("q", ["10.0.0.1/33", "not/a-cidr", "2001:db8::/129", "fe80::1%eth0", "fe80::1%",
                               "fe80::1%eth0/64"])
def test_bad_query_rejected(q):
    with pytest.raises(client_ips.InvalidQuery):
        client_ips.normalize_query(q)


@pytest.mark.parametrize("last", [[], [1], [None], ["10.0.0.1", "10.0.0.2"], ["fe80::1%eth0"],
                                    ["10.0.0.1/32"], ["not-an-ip"], ["2001:0db8::1"]])
def test_cursor_requires_one_canonical_host(last):
    search = client_ips.normalize_query("")
    token = cursor.encode(cursor.Cursor("run", client_ips.filters("client:a", search, 20), "ip", last))
    with pytest.raises(cursor.InvalidCursor):
        client_ips.read_cursor(token, "run", "client:a", search, 20)


@pytest.mark.parametrize("params", [{}, {"run_id": "r"}, {"node_id": "n"},
                                    {"run_id": "", "node_id": "n"}, {"run_id": "r", "node_id": ""},
                                    {"run_id": "r", "node_id": "n", "limit": 0},
                                    {"run_id": "r", "node_id": "n", "limit": 101},
                                    {"run_id": "r" * 201, "node_id": "n"},
                                    {"run_id": "r", "node_id": "n" * 2001},
                                    {"run_id": "r", "node_id": "n", "q": "q" * 129},
                                    {"run_id": "r", "node_id": "n", "q": "bad/cidr"}])
def test_query_validation_precedes_database_access(params, monkeypatch):
    from sade_backend import db

    def no_database():
        pytest.fail("Invalid query must not acquire a database connection")

    monkeypatch.setattr(db, "connection", no_database)
    response = TestClient(app).get("/api/v1/flow/client-ips", params=params)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"


def test_openapi_snapshot_is_optional_ninth_field_and_page_is_typed():
    doc = app.openapi()
    schemas = doc["components"]["schemas"]
    origin = schemas["ClientOrigin"]
    assert len(origin["required"]) == 8 and "ip_snapshot" not in origin["required"]
    assert origin["properties"]["ip_snapshot"]["anyOf"] == [
        {"$ref": "#/components/schemas/ClientIpSnapshot"}, {"type": "null"}]
    snapshot = schemas["ClientIpSnapshot"]
    assert set(snapshot["required"]) == {"status", "total", "unattributed_count", "reanalysis_required"}
    assert snapshot["properties"]["status"]["enum"] == ["complete", "capped", "legacy", "not_available"]
    endpoint = doc["paths"]["/api/v1/flow/client-ips"]["get"]
    params = {p["name"]: p for p in endpoint["parameters"]}
    assert params["run_id"]["required"] and params["node_id"]["required"]
    assert endpoint["responses"]["200"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ClientIpPage"}
