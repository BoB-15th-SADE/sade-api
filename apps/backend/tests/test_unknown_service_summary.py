"""Unnamed-service summary contains useful metadata without exposing raw paths or client IPs."""
from sade_backend.services import log_store


def test_summary_groups_host_fallback_and_masks_client_metadata(monkeypatch):
    calls = []

    def query(sql, params=None, **kwargs):
        calls.append(sql)
        if "count() AS n" in sql:
            return [{"n": 2}]
        return [{"source": "csv", "host": "web-01", "source_ip": "203.0.113.47",
                 "request_address": "/users/…", "rows": 2,
                 "paths": ["/users/alice@example.com/orders/123", "/users/joe/orders/456"]}]

    monkeypatch.setattr(log_store.clickhouse, "query", query)
    out = log_store.unnamed_service_summary(object())
    assert out["total"] == 2
    assert out["groups"] == [{"source": "csv", "host": "web-01", "source_network": "203.0.113.0/24",
                              "request_address": "/users/…", "rows": 2,
                              "example_paths": ["/users/{segment}/orders/{segment}"]}]
    assert "203.0.113.47" not in str(out)
    assert "alice@example.com" not in str(out)
    assert "`service.name` = ''" in calls[0]


def test_summary_has_no_group_query_when_empty(monkeypatch):
    calls = []

    def query(sql, params=None, **kwargs):
        calls.append(sql)
        return [{"n": 0}]

    monkeypatch.setattr(log_store.clickhouse, "query", query)
    assert log_store.unnamed_service_summary(object()) == {"total": 0, "groups": [], "truncated": False}
    assert len(calls) == 1
