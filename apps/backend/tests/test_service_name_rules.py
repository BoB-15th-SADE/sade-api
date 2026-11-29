import pytest

from sade_backend.services import service_name_rules as rules


def test_accepts_ordered_host_ip_and_path_rules():
    value = rules.validate([
        {"kind": "host", "pattern": "web-01", "service": "orders"},
        {"kind": "ip_range", "pattern": "10.2.0.0/16", "service": "orders"},
        {"kind": "path_prefix", "pattern": "/orders", "service": "orders"},
    ])
    assert [r["kind"] for r in value] == ["host", "ip_range", "path_prefix"]


@pytest.mark.parametrize("item", [
    {"kind": "ip_range", "pattern": "10.2.1.7/24", "service": "orders"},
    {"kind": "path_prefix", "pattern": "/orders?token=secret", "service": "orders"},
    {"kind": "host", "pattern": "web-*", "service": "orders"},
    {"kind": "host", "pattern": "web-01", "service": "bad' SQL"},
])
def test_rejects_ambiguous_or_unsafe_rule(item):
    with pytest.raises(rules.RuleError):
        rules.validate([item])


def test_empty_rules_preserve_default_behavior():
    assert rules.validate([]) == []


def test_trailing_path_slash_does_not_break_child_matching():
    assert rules.validate([{"kind": "path_prefix", "pattern": "/orders/", "service": "orders"}])[0]["pattern"] == "/orders"
