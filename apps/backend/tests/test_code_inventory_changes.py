"""Code scan deltas count distinct API identities, not raw declaration rows."""

from sade_backend.code_sources import _api_change_counts


def test_api_change_counts_uses_service_method_and_path():
    previous = {"apis": [
        {"service": {"name": "orders"}, "method": "GET", "path": "/orders"},
        {"service": {"name": "orders"}, "method": "DELETE", "path": "/orders/{id}"},
        {"service": {"name": "orders"}, "method": "GET", "path": "/orders"},
    ]}
    current = {"apis": [
        {"service": {"name": "orders"}, "method": "GET", "path": "/orders"},
        {"service": {"name": "billing"}, "method": "GET", "path": "/orders"},
    ]}

    assert _api_change_counts(current, previous) == (1, 1)
    assert _api_change_counts(current, current) == (0, 0)
    assert _api_change_counts(current, None) == (None, None)


def test_api_change_counts_matches_mapped_api_path_identity():
    previous = {"apis": [
        {"service": {"name": "users"}, "method": "GET", "path": "/users/{id}"},
        {"service": {"name": "orders"}, "method": "POST", "path": "/orders/"},
    ]}
    current = {"apis": [
        {"service": {"name": "users"}, "method": "GET", "path": "/users/{userId}"},
        {"service": {"name": "orders"}, "method": "POST", "path": "/orders"},
        {"service": {"name": "users"}, "method": "POST", "path": "/users"},
    ]}

    assert _api_change_counts(current, previous) == (1, 0)
