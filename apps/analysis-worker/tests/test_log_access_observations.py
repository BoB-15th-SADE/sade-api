import json

import pytest

from sade_analysis_worker.log_analysis import access_observations

RID = "a" * 32
PATH = "/api/items/32"


def row(role, *, status=403, peer="203.0.113.7", rid=RID, method="GET", path=PATH,
        environment="poc", service="shop-api", target=True, no_upstream=False,
        upstream=None, route_matched=True, target_conflict=False, observed_ms=1_795_780_000_000, **metadata):
    return {"metadata": json.dumps({"role": role, "environment": environment, "service": service,
                                   "target": target, "no_upstream": no_upstream,
                                   "upstream_status": upstream, "route_matched": route_matched,
                                   "target_conflict": target_conflict, **metadata}),
            "status": status, "peer_ip": peer, "rid": rid, "method": method, "path": path, "observed_ms": observed_ms}


def observations(*rows):
    shadow = {"sade.api_key": "shop-api:GET:/api/items/{}", "sade.calls": 17,
              "sade.client_ips": {"ips": ["10.0.0.5"], "truncated": False}}
    access_observations.attach({"sade.apis": [shadow]}, list(rows), set())
    assert shadow["sade.calls"] == 17
    assert shadow["sade.client_ips"] == {"ips": ["10.0.0.5"], "truncated": False}
    return shadow.get(access_observations.FIELD, [])


def test_exact_gateway_app_id_establishes_app_403_using_gateway_peer():
    assert observations(row("gateway", peer="::ffff:203.0.113.7"),
                        row("app", peer="198.51.100.77")) == [
        {"environment": "poc", "ip": "203.0.113.7", "outcome": "reached", "response_from": "app", "status": 403}]


def test_attested_csv_app_direct_peer_can_establish_reachability_but_route_miss_cannot():
    reached = row("app", status=200, rid="", peer="10.0.0.2", route=PATH,
                  source_ip="203.0.113.7", csv_attested=True)
    assert observations(reached) == [
        {"environment": "poc", "ip": "203.0.113.7", "outcome": "reached", "response_from": "app", "status": 200}]
    missed = row("app", status=404, rid="", route=PATH, source_ip="203.0.113.7", csv_attested=True)
    assert observations(missed)[0]["outcome"] == "unknown"
    untrusted = row("app", status=200, rid="", route=PATH, source_ip="203.0.113.7")
    assert observations(untrusted)[0]["ip"] is None


def test_trusted_app_route_matches_inventory_even_when_the_raw_slug_is_not_an_id():
    api = {"sade.api_key": "shop-api:GET:/api/items/{}"}
    path = "/api/items/featured-item"
    access_observations.attach({"sade.apis": [api]}, [
        row("gateway", path=path),
        row("app", path=path, route="/api/items/:slug"),
    ], set())
    assert api[access_observations.FIELD] == [
        {"environment": "poc", "ip": "203.0.113.7", "outcome": "reached", "response_from": "app", "status": 403},
    ]


@pytest.mark.parametrize("code", [403, 404])
def test_explicit_absence_of_upstream_earns_gateway_attribution(code):
    assert observations(row("gateway", status=code, target=False, no_upstream=True)) == [
        {"environment": "poc", "ip": "203.0.113.7", "outcome": "gateway_blocked", "response_from": "gateway", "status": code}]
    assert observations(row("gateway", status=code, target=False))[0]["outcome"] == "unknown"


def test_confirmed_upstream_reaches_app_without_app_log_and_keeps_final_response_origin_unknown_on_mismatch():
    assert observations(row("gateway", upstream=403))[0]["response_from"] == "app"
    mismatch = observations(row("gateway", upstream=200))[0]
    assert (mismatch["outcome"], mismatch["response_from"], mismatch["status"]) == ("reached", "unknown", 403)
    for upstream in (404, 405, 502, 504):
        assert observations(row("gateway", status=upstream, upstream=upstream))[0]["outcome"] == "unknown"


@pytest.mark.parametrize("mismatch", [{"rid": ""}, {"rid": "b" * 32}, {"environment": "other"},
                                      {"method": "POST"}, {"path": "/api/items/33"}, {"service": "other"}])
def test_app_logs_with_unmatched_identity_never_borrow_edge_addresses(mismatch):
    result = observations(row("gateway"), row("app", **mismatch))
    assert not any(record["outcome"] == "reached" and record["ip"] for record in result)


def test_ambiguous_same_request_or_wrong_upstream_preserves_only_unattributed_app_reach():
    result = observations(row("gateway"), row("gateway", peer="198.51.100.7"), row("app"))
    assert {entry["outcome"] for entry in result} == {"unknown", "reached"}
    assert all(entry["ip"] is None for entry in result)
    result = observations(row("gateway", target=False, target_conflict=True), row("app"))
    assert all(entry["ip"] is None for entry in result)


def test_app_with_unmatched_route_or_no_join_does_not_supply_confirmed_external_address():
    no_route = observations(row("app", route_matched=False))
    assert (no_route[0]["outcome"], no_route[0]["response_from"]) == ("unknown", "app")
    no_gateway = observations(row("app"))
    assert (no_gateway[0]["outcome"], no_gateway[0]["ip"]) == ("reached", None)
    no_ip = observations(row("gateway", upstream=403, peer="fe80::1%eth0"))
    assert (no_ip[0]["outcome"], no_ip[0]["ip"]) == ("reached", None)


def test_full_address_set_remains_reclassifiable_beyond_legacy_preview():
    events = [row("gateway", upstream=403, peer=f"198.18.0.{i}", rid=f"{i:032x}") for i in range(1, 131)]
    result = observations(*events)
    assert len(result) == 130
    assert {record["ip"] for record in result} == {f"198.18.0.{i}" for i in range(1, 131)}


def test_opaque_exact_id_connects_rewrite_to_existing_app_route():
    rid = "req:v2+opaque/7="
    edge = row("gateway", path="/external/v1/items/32", rid=rid, allow_path_rewrite=True, source_ip="2001:0db8::3")
    app = row("app", rid=rid, route="/api/items/:itemId")
    assert observations(edge, app) == [
        {"environment": "poc", "ip": "2001:db8::3", "outcome": "reached", "response_from": "app", "status": 403}]


@pytest.mark.parametrize("overrides", [
    {"rid": "req:v2+opaque/7= "},
    {"rid": "req:v2+Opaque/7="},
    {"route": "/unrelated/items/:id"},
    {"route": "/api/items/*"},
    {"environment": "other"},
    {"method": "POST"},
    {"service": "other"},
    {"observed_ms": 1_795_780_060_001},
    {"observed_ms": None},
])
def test_rewrite_requires_unique_bounded_id_and_matching_app_route(overrides):
    rid = "req:v2+opaque/7="
    edge = row("gateway", path="/external/items/32", rid=rid, allow_path_rewrite=True, source_ip="203.0.113.7")
    app_args = {"rid": rid, "route": "/api/items/{itemId}", **overrides}
    assert not any(record["ip"] for record in observations(edge, row("app", **app_args)))


def test_duplicate_opaque_id_on_different_app_paths_does_not_correlate():
    rid = "req:v2+opaque/7="
    edge = row("gateway", path="/external/items/32", rid=rid, allow_path_rewrite=True, source_ip="203.0.113.7")
    app = row("app", rid=rid, route="/api/items/:itemId")
    other = row("app", rid=rid, path="/ordinary/action", route="/ordinary/action")
    assert not any(record["ip"] for record in observations(edge, app, other))


@pytest.mark.parametrize("rid", ["a" * 129, "contains a space", "invalid\x01id", "none", "0" * 32])
def test_invalid_opaque_id_cannot_correlate_even_when_equal(rid):
    edge = row("gateway", rid=rid, source_ip="203.0.113.7")
    app = row("app", rid=rid, route="/api/items/:id")
    assert not any(record["ip"] and record["outcome"] == "reached" for record in observations(edge, app))


@pytest.mark.parametrize("address", [None, "0.0.0.0", "::", "255.255.255.255", "ff02::1", ["203.0.113.7"]])
def test_unverifiable_address_never_falls_back_to_gateway_peer(address):
    edge = row("gateway", peer="203.0.113.3", source_ip=address)
    app = row("app", peer="198.51.100.2", route="/api/items/:id")
    assert observations(edge, app)[0]["ip"] is None
