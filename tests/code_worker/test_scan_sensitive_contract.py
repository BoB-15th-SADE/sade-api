"""The generated CodeScan bundle is accepted by the sensitive rule engine."""

from copy import deepcopy

import pytest
from jsonschema import Draft202012Validator, ValidationError

from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.validation import validator
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_flow


@pytest.mark.parametrize("kind", ["inventory", "flow"])
def test_privacy_source_keeps_legacy_request_locations_and_strict_provenance(kind):
    contract = validator(kind).schema
    source_contract = Draft202012Validator({"$defs": contract["$defs"], "$ref": "#/$defs/privacy_source"})
    source = {"field": "email", "file": "main.py", "line": 1, "types": ["email"]}
    source_contract.validate(source)
    for location in ("body", "query", "path", "header", "cookie", "form", "file"):
        source_contract.validate({**source, "in": location})
    database = {**source, "kind": "database_document", "model": "Person",
                "schema_field": {"file": "models.js", "line": 3}}
    source_contract.validate(database)
    for invalid in ({**source, "unexpected": True}, {**source, "in": "response"},
                    {**database, "schema_field": {"file": "models.js", "line": 0}}):
        with pytest.raises(ValidationError):
            source_contract.validate(invalid)


def test_generated_scan_can_be_classified():
    snapshot = SourceSnapshot(
        repo="acme/sample",
        url="https://github.com/acme/sample",
        commit="a" * 40,
        scan_root=None,
        files={
            "pom.xml": "<project><artifactId>sample</artifactId></project>",
            "src/main/java/acme/CustomerController.java": (
                "package acme; import org.springframework.web.bind.annotation.*; "
                "@RestController class CustomerController { "
                '@GetMapping("/customers/{id}") String get(@PathVariable String id) { return id; } }'
            ),
        },
    )
    artifacts = scan_snapshot(snapshot, "integration-scan")
    bundle = {
        "inventory": artifacts["code_inventory.json"],
        "flow": artifacts["code_flow.json"],
        "openapi": {
            name.removeprefix("OpenAPI/").removesuffix(".json"): document
            for name, document in artifacts.items()
            if name.startswith("OpenAPI/")
        },
    }

    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00+09:00")

    assert report["status"] in {"completed", "partial"}


def test_scan_contract_rejects_placeholder_as_http_path():
    snapshot = SourceSnapshot(
        "acme/sample", "https://github.com/acme/sample", "c" * 40, None,
        {"app/src/main/java/x/C.java": '@RestController class C { @GetMapping("/x") String x() { return "x"; } }'},
    )
    flow = deepcopy(scan_snapshot(snapshot, "invalid-path")["code_flow.json"])
    flow["nodes"]["other"] = {"kind": "service", "name": "other", "evidence": [{"file": "x", "line": 1}]}
    flow["edges"].append({
        "from": next(iter(flow["nodes"])), "to": "other", "kind": "http_call",
        "resolution": "candidate", "basis": "api_match",
        "evidence": [{"file": "x", "line": 1}],
        "http_call": {"method": "GET", "path": "${rates.url}/latest", "library": "OpenFeign"},
    })
    with pytest.raises(ValueError, match="http_call/path"):
        validate_flow(flow)


def test_unresolved_feign_base_url_does_not_break_classification():
    snapshot = SourceSnapshot(
        repo="acme/sample", url="https://github.com/acme/sample",
        commit="b" * 40, scan_root=None,
        files={
            "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
            "app/src/main/java/x/Controller.java": (
                '@RestController class Controller { private RatesClient rates; '
                '@GetMapping("/rates") String rates() { return rates.latest(); } }'
            ),
            "app/src/main/java/x/RatesClient.java": (
                '@FeignClient(name="rates", url="${rates.url}") '
                'interface RatesClient { @GetMapping("/latest") String latest(); }'
            ),
        },
    )
    artifacts = scan_snapshot(snapshot, "unresolved-feign")
    flow = artifacts["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["to"] is None
    assert edge["http_call"]["path"] == "/latest"
    bundle = {
        "inventory": artifacts["code_inventory.json"], "flow": flow,
        "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                    for name, document in artifacts.items() if name.startswith("OpenAPI/")},
    }
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}


def test_gateway_route_with_unknown_payload_does_not_break_classification():
    snapshot = SourceSnapshot(
        "acme/sample", "https://github.com/acme/sample", "d" * 40, None,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n  application:\n    name: gateway\n  cloud:\n    gateway:\n"
                "      routes:\n        - id: orders\n          uri: lb://orders\n"
                "          predicates:\n            - Path=/orders/**\n"),
            "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
            "orders/src/main/java/x/C.java": (
                '@RestController class C { @GetMapping("/orders") String get() { return "ok"; } }'),
        },
    )
    artifacts = scan_snapshot(snapshot, "gateway-classify")
    bundle = {
        "inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
        "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                    for name, document in artifacts.items() if name.startswith("OpenAPI/")},
    }
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}


def test_a_gateway_route_with_an_own_filter_does_not_break_classification():
    snapshot = SourceSnapshot(
        "acme/sample", "https://github.com/acme/sample", "d" * 40, None,
        {
            "gateway/src/main/resources/application.yml": (
                "spring:\n  application:\n    name: gateway\n  cloud:\n    gateway:\n"
                "      routes:\n        - id: orders\n          uri: lb://orders\n"
                "          predicates:\n            - Path=/orders/**\n          filters:\n            - AuditBody\n"),
            "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
            "orders/src/main/java/x/C.java": (
                '@RestController class C { @GetMapping("/orders") String get() { return "ok"; } }'),
        },
    )
    artifacts = scan_snapshot(snapshot, "gateway-own-filter")
    bundle = {"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
              "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                          for name, document in artifacts.items() if name.startswith("OpenAPI/")}}
    report, _ = analyze(bundle, {}, "2026-11-30T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}
    route = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "route")
    assert route["route"]["rewrite"] is None
    assert "GATEWAY_REWRITE_UNRESOLVED" in {issue["code"] for issue in artifacts["code_flow.json"]["scan"]["issues"]}
