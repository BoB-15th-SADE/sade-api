"""The whole hand-made scenario (inputs/) against the expected result files (expected/)."""

import json
from pathlib import Path

import pytest

from sade_analysis_worker.mapping import MappingRetryableError, build_results
from .conftest import without_priority

EXPECTED = Path(__file__).parent / "expected"

# Required keys from docs/contracts/result_inventory.json and result_flow.json.
INVENTORY_KEYS = {"sade.run_id", "sade.services", "sade.apis"}
SERVICE_KEYS = {"sade.service", "sources", "hosts"}
API_KEYS = {
    "sade.api_key", "sade.service", "http.request.method", "sade.path_template", "sade.path_key", "sade.summary",
    "sade.sources", "sade.status", "sade.hosts", "sade.access", "sade.mismatch", "sade.sensitive_labels",
    "sade.sensitive_state", "sade.fields", "sade.code", "sade.usage",
    "sade.exposure", "sade.reachable", "sade.gateway_bypass", "sade.external", "sade.exposure_from",
    "sade.base_urls", "sade.external_paths",
}
MISMATCH_KEYS = {"direction", "part", "name", "field_path", "status_code", "mime_type", "kind"}
FIELD_KEYS = {"direction", "part", "field_path", "name", "type", "status_code", "mime_type", "sensitive", "in", "sensitive_from"}
CODE_KEYS = {"scan_id", "repo", "commit", "url", "file", "line", "handler", "access", "db_access"}
DB_ACCESS_KEYS = {"database", "system", "operation", "tables", "entity_type", "repository_call", "resolution", "evidence"}
USAGE_KEYS = {"calls", "first_seen", "last_seen", "status_counts", "reason"}
SOURCES_KEYS = {"code", "spec", "log"}
FLOW_KEYS = {"sade.run_id", "nodes", "edges", "unresolved", "layers"}
NODE_KEYS = {"id", "type", "label", "sources", "hosts", "ips", "system", "sensitive", "exposed", "bypass"}
EDGE_KEYS = {"id", "source", "target", "kind", "code", "observed", "count", "apis", "tables", "labels", "labels_estimated"}
EDGE_API_KEYS = {"from_api", "to_api", "request_labels", "response_labels", "estimated"}
TABLE_KEYS = {"name", "schema", "operation", "by_api"}

ENUMS = {
    "sade.status": {"documented", "not_in_spec", "shadow", "unknown"},
    "sade.sensitive_state": {"analyzed", "not_analyzed", "value_unavailable"},
    "auth": {"declared", "not_declared", "unknown"},
    "reason": {"ok", "no_logs_for_service", "not_called"},
    "field_type": {"str", "int", "num", "bool", "obj", "arr", "unknown"},
    "part": {"body", "header", "query", "path", "cookie"},
    "mismatch": {"not_in_spec", "not_in_code", "not_in_log", "type_differs"},
    "node_type": {"service", "clients", "database", "external"},
    "edge_kind": {"http", "route", "database"},
    "edge_code": {"resolved", "candidate", None},
    "exposure": {"public", "partner", "internal", "unknown"},
    "external": {"public", "none", "unknown"},
    "exposure_from": {"log_ip", "log_service", "code_route", "settings_gateway", "spec_servers", "spec_x_internal"},
    "operation": {"read", "write", "read_write", None},
}


def expected(name):
    return json.loads((EXPECTED / name).read_text(encoding="utf-8"))


def roundtrip(value):
    return json.loads(json.dumps(value))


def test_matches_expected_files(inputs, counts):
    inventory, flow = build_results(inputs, counts)
    assert without_priority(roundtrip(inventory)) == expected("result_inventory.json")
    assert roundtrip(flow) == expected("result_flow.json")


def test_same_inputs_give_same_output(inputs, counts):
    first = json.dumps(build_results(inputs, counts))
    second = json.dumps(build_results(inputs, counts))
    assert first == second


def test_count_calls_by_path_gets_the_log_api_and_window(inputs, counts):
    build_results(inputs, counts)
    window = ("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")
    assert counts.calls == [
        ("order", "GET", "/shop/reports/{}", ("/shop/reports/2024",), *window),
        ("users", "GET", "/api/users/{}", ("/api/users/0",), *window),  # log shape, before the gateway rewrite
    ]


def test_count_failure_is_a_retryable_error(inputs, failing_counts):
    with pytest.raises(MappingRetryableError):
        build_results(inputs, failing_counts)


def test_missing_count_function_is_a_retryable_error(inputs):
    with pytest.raises(MappingRetryableError):
        build_results(inputs, None)


def _has(obj, keys, where):
    missing = keys - set(obj)
    assert not missing, f"{where} is missing {sorted(missing)}"


def test_required_fields_are_filled(inputs, counts):
    inventory, flow = roundtrip(build_results(inputs, counts))
    _has(inventory, INVENTORY_KEYS, "inventory")
    for service in inventory["sade.services"]:
        _has(service, SERVICE_KEYS, service.get("sade.service"))
        _has(service["sources"], SOURCES_KEYS, "service sources")
    for api in inventory["sade.apis"]:
        where = api.get("sade.api_key")
        _has(api, API_KEYS, where)
        for key in ("sade.api_key", "sade.service", "http.request.method", "sade.path_template", "sade.path_key"):
            assert isinstance(api[key], str) and api[key], (where, key)
        assert api["sade.api_key"] == f"{api['sade.service']}:{api['http.request.method']}:{api['sade.path_key']}"
        assert api["sade.status"] in ENUMS["sade.status"]
        assert api["sade.sensitive_state"] in ENUMS["sade.sensitive_state"]
        assert api["sade.exposure"] in ENUMS["exposure"] and set(api["sade.exposure_from"]) <= ENUMS["exposure_from"]
        assert api["sade.external"] in ENUMS["external"]
        assert api["sade.reachable"] in (True, False, None) and api["sade.gateway_bypass"] in (True, False, None)
        _has(api["sade.sources"], SOURCES_KEYS, where)
        assert set(api["sade.access"]["auth"]) == {"spec", "code", "log"}
        assert api["sade.access"]["auth_summary"] in {"required", "none", "mismatch", "unknown"} and api["sade.access"]["scope"] is None
        for item in api["sade.base_urls"]:
            assert set(item) == {"url", "from", "calls"} and item["from"] in {"settings", "log", "code_route", "spec"}
        for item in api["sade.external_paths"]:
            assert {"path", "from"} <= set(item) <= {"path", "from", "configured_by", "route_status", "environment"}
            assert item["from"] in {"log", "code_route", "settings_gateway"} and item["path"] != api["sade.path_template"]
        assert set(api["sade.access"]["auth"].values()) <= ENUMS["auth"]
        assert api["sade.mismatch"] is None or all(m["kind"] in ENUMS["mismatch"] and set(m) == MISMATCH_KEYS for m in api["sade.mismatch"])
        _has(api["sade.usage"], USAGE_KEYS, where)
        assert api["sade.usage"]["reason"] in ENUMS["reason"]
        for field in api["sade.fields"]:
            _has(field, FIELD_KEYS, f"{where} field")
            assert field["type"] in ENUMS["field_type"] and field["part"] in ENUMS["part"]
            assert set(field["sensitive"]) == {"labels", "field_matched", "value_matched"}
        if api["sade.code"] is not None:
            _has(api["sade.code"], CODE_KEYS, where)
            for access in api["sade.code"]["db_access"]:
                _has(access, DB_ACCESS_KEYS, where)
                assert (access["database"] is None) == (access["resolution"] == "unresolved")

    _has(flow, FLOW_KEYS, "flow")
    node_ids = {node["id"] for node in flow["nodes"]}
    for node in flow["nodes"]:
        _has(node, NODE_KEYS, node.get("id"))
        assert node["type"] in ENUMS["node_type"]
        if node["type"] != "service":
            assert node["exposed"] is False and node["bypass"] is False
    for edge in flow["edges"]:
        _has(edge, EDGE_KEYS, edge.get("id"))
        assert edge["kind"] in ENUMS["edge_kind"] and edge["code"] in ENUMS["edge_code"]
        assert edge["id"] == f"{edge['source']}->{edge['target']}#{edge['kind']}"
        assert {edge["source"], edge["target"]} <= node_ids
        api_keys = {api["sade.api_key"] for api in inventory["sade.apis"]}
        for item in edge["apis"]:
            assert set(item) == EDGE_API_KEYS and {item["from_api"], item["to_api"]} - {None} <= api_keys
        if edge["kind"] == "database":
            assert edge["apis"] == [] and edge["labels_estimated"] is True
            for table in edge["tables"]:
                assert set(table) == TABLE_KEYS and table["operation"] in ENUMS["operation"] and set(table["by_api"]) <= api_keys
        else:
            assert edge["tables"] == [] and edge["labels"] == [] and edge["labels_estimated"] is False
    for item in flow["unresolved"]:
        keys = {"from", "kind", "count"}
        if item["kind"] == "database":
            keys.add("evidence")
            assert sum(row["count"] for row in item["evidence"]) == item["count"]
        assert set(item) == keys and item["kind"] in {"http", "route", "database"}
    assert set(flow["layers"]) == {"code", "spec", "log"}
    edge_ids = {edge["id"] for edge in flow["edges"]}
    for layer in flow["layers"].values():
        assert set(layer["nodes"]) <= node_ids and set(layer["edges"]) <= edge_ids


def test_scenario_covers_screen_cases():
    """Cases the integration check needs from real data: each appears at least once."""
    inventory = json.loads((EXPECTED / "result_inventory.json").read_text(encoding="utf-8"))
    flow = json.loads((EXPECTED / "result_flow.json").read_text(encoding="utf-8"))
    apis = {api["sade.api_key"]: api for api in inventory["sade.apis"]}

    # mismatch rows and a code/spec auth difference on the same API
    memo = apis["payment-service:PUT:/payments/{}/memo"]
    assert memo["sade.mismatch"] and memo["sade.access"]["auth_summary"] == "mismatch"
    assert memo["sade.access"]["auth"]["code"] == "declared" and memo["sade.access"]["auth"]["spec"] == "not_declared"

    code = [api["sade.code"] for api in apis.values() if api["sade.code"]]
    assert any(db["database"] is None for c in code for db in c["db_access"] or [])  # unknown DB target
    arguments = [a["arguments"] for c in code for a in c["access"] or []]
    assert None in arguments and [] in arguments
    assert any(api["sade.gateway_bypass"] is True for api in apis.values())
    assert any(item["kind"] == "database" for item in flow["unresolved"])

    def sensitive_directions(api):
        return {f["direction"] for f in api["sade.fields"] or [] if f["sensitive"]["labels"]}

    assert any(sensitive_directions(api) == {"response"} for api in apis.values())
