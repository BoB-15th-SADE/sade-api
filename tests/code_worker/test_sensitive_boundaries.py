"""Generic consumer regressions: variants, evidence and bounded traversal."""
import copy

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.analysis.sensitive.extraction import extract
from sade_code_worker.analysis.sensitive.mapping import mapping_payload
from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.validation import inventory_semantics, validate_bundle
from sade_analysis_worker.mapping.build import build_results
from sade_analysis_worker.mapping.model import MappingInputs


def sample_bundle(scan_id="boundary-scan"):
    artifacts = scan_snapshot(SourceSnapshot("example/sample", "https://github.com/example/sample",
        "a" * 40, None, {"src/main/java/x/C.java":
        '@RestController class C { @GetMapping("/value") String get() { return "ok"; } }'}), scan_id)
    return dict(inventory=artifacts["code_inventory.json"], flow=artifacts["code_flow.json"],
                openapi={k[8:-5]: v for k, v in artifacts.items() if k.startswith("OpenAPI/")})


def test_duplicate_api_occurrences_keep_own_hints_and_mapper_labels():
    bundle = sample_bundle()
    first = bundle["inventory"]["apis"][0]
    first["fields"]["responses"][0]["body"] = {"content": [{"media_type": "application/json",
        "schema": {"type": "object", "properties": {"email": {"type": "string"}}}}]}
    second = copy.deepcopy(first)
    second["code"]["handler"] = "C.alternative"
    second["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"] = {"phone": {"type": "string"}}
    bundle["inventory"]["apis"].append(second)
    validate_bundle(bundle)
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00Z")
    assert {f["target"]["inventory_at"] for f in report["fields"]} == {"/apis/0", "/apis/1"}
    payload, _ = mapping_payload(bundle, report)
    inputs = dict(code_inventory=bundle["inventory"], code_flow=bundle["flow"],
                  generated_specs=list(bundle["openapi"].values()), code_sensitive=payload,
                  code_analysis={"status": "partial"})
    result, _ = build_results(MappingInputs("variants", **inputs))
    row = result["sade.apis"][0]
    assert set(row["sade.sensitive_labels"]) >= {"email", "phone"}
    assert row["sade.sensitive_analysis"]["code"]["status"] == "partial"
    original_inventory = copy.deepcopy(bundle["inventory"])
    bundle["inventory"]["apis"].reverse()
    reversed_result, _ = build_results(MappingInputs("variants", **inputs))
    original_semantics, reversed_semantics = copy.deepcopy(result), copy.deepcopy(reversed_result)
    for before, after in zip(original_semantics["sade.apis"], reversed_semantics["sade.apis"], strict=True):
        original_priority, reversed_priority = before.pop("sade.priority"), after.pop("sade.priority")
        for key in ("grade", "status", "provisional", "signals", "context", "matched_rules"):
            assert original_priority[key] == reversed_priority[key]
        pointers = []
        for priority, raw in ((original_priority, original_inventory), (reversed_priority, bundle["inventory"])):
            actual = [e["pointer"] for e in priority["evidence"] if e["source"] == "code" and e["signal"] == "anonymous_allowed"]
            for pointer in actual:
                target = raw
                for token in pointer.lstrip("/").split("/"):
                    target = target[int(token)] if isinstance(target, list) else target[token.replace("~1", "/").replace("~0", "~")]
                assert target["schema_version"] == "code-access-declarations-v1"
            pointers.append(actual)
        assert pointers[0] != pointers[1]  # Actual source indices change; provenance is not fabricated invariant.
    assert reversed_semantics == original_semantics


def test_same_api_generated_hint_is_not_donated_between_declarations():
    bundle = sample_bundle()
    first = bundle["inventory"]["apis"][0]
    first["fields"]["responses"][0]["body"] = {"content": [{"media_type": "application/json",
        "schema": {"type": "object", "properties": {"opaque": {"type": "string"}}}}]}
    second = copy.deepcopy(first)
    second["code"]["handler"] = "C.other"
    second["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]["opaque"]["format"] = "email"
    bundle["inventory"]["apis"].append(second)
    next(iter(bundle["openapi"].values()))["paths"]["/value"]["get"]["responses"]["200"]["content"] = {
        "application/json": {"schema": copy.deepcopy(second["fields"]["responses"][0]["body"]["content"][0]["schema"])}}
    validate_bundle(bundle)
    fields = [d for d in extract(bundle).fields if d.tokens == ("opaque",)]
    assert [d.schema.get("format") for d in fields] == [None, "email"]
    assert all(s["artifact"] == "code_inventory.json" for d in fields for s in d.sources)


def test_canonical_path_variants_retain_labels_and_type_conflicts():
    bundle = sample_bundle()
    first = bundle["inventory"]["apis"][0]
    first["path"] = "/value/{id:[0-9]+}"
    first["fields"]["responses"][0]["body"] = {"content": [{"media_type": "application/json",
        "schema": {"type": "object", "properties": {"email": {"type": "string"}}}}]}
    second = copy.deepcopy(first)
    second["path"] = "/value/{id:[a-z]+}"
    second["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"] = {"phone": {"type": "string"}}
    bundle["inventory"]["apis"].append(second)
    labels = [{"service": first["service"]["name"], "method": "GET", "path": api["path"],
               "direction": "response", "part": "body", "field_path": [name],
               "status_code": "200", "mime_type": "application/json", "labels": [label], "field_matched": True}
              for api, name, label in [(first, "email", "EMAIL"), (second, "phone", "PHONE")]]
    first["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]["shared"] = {"type": "string"}
    second["fields"]["responses"][0]["body"]["content"][0]["schema"]["properties"]["shared"] = {"type": "integer"}
    first["code"]["access"], second["code"]["access"] = [], None
    inputs = dict(code_inventory=bundle["inventory"], code_flow=bundle["flow"], code_sensitive=labels,
                  code_analysis={"status": "completed"})
    result, _ = build_results(MappingInputs("canonical", **inputs))
    assert len(result["sade.apis"]) == 1
    assert result["sade.apis"][0]["sade.sensitive_labels"] == ["EMAIL", "PHONE"]
    assert next(f for f in result["sade.apis"][0]["sade.fields"] if f["field_path"] == ["shared"])["type"] == "unknown"
    assert result["sade.apis"][0]["sade.access"]["auth"]["code"] == "unknown"
    assert result["sade.apis"][0]["sade.sensitive_analysis"]["code"]["status"] == "partial"
    original_inventory = copy.deepcopy(bundle["inventory"])
    bundle["inventory"]["apis"].reverse()
    reversed_result = build_results(MappingInputs("canonical", **inputs))[0]
    original_semantics, reversed_semantics = copy.deepcopy(result), copy.deepcopy(reversed_result)
    for before, after in zip(original_semantics["sade.apis"], reversed_semantics["sade.apis"], strict=True):
        original_priority, reversed_priority = before.pop("sade.priority"), after.pop("sade.priority")
        for key in ("grade", "status", "provisional", "signals", "context", "matched_rules"):
            assert original_priority[key] == reversed_priority[key]
        pointers = []
        for priority, raw in ((original_priority, original_inventory), (reversed_priority, bundle["inventory"])):
            actual = [e["pointer"] for e in priority["evidence"] if e["source"] == "code" and e["signal"] == "anonymous_allowed"]
            for pointer in actual:
                target = raw
                for token in pointer.lstrip("/").split("/"):
                    target = target[int(token)] if isinstance(target, list) else target[token.replace("~1", "/").replace("~0", "~")]
                assert target["schema_version"] == "code-access-declarations-v1"
            pointers.append(actual)
        assert pointers[0] != pointers[1]
    assert reversed_semantics == original_semantics


def test_same_status_variants_validate_and_do_not_share_generated_hints():
    bundle = sample_bundle()
    api = bundle["inventory"]["apis"][0]
    response = api["fields"]["responses"][0]
    response["body"] = {"content": [{"media_type": "application/json",
        "schema": {"type": "object", "properties": {"opaque": {"type": "string"}}}}]}
    other = copy.deepcopy(response)
    other["body"]["content"][0]["schema"]["properties"]["opaque"]["format"] = "email"
    api["fields"]["responses"].append(other)
    spec = next(iter(bundle["openapi"].values()))
    spec["paths"]["/value"]["get"]["responses"]["200"]["content"] = {
        "application/json": {"schema": copy.deepcopy(other["body"]["content"][0]["schema"])}}
    validate_bundle(bundle)
    fields = [f for f in extract(bundle).fields if f.tokens == ("opaque",)]
    assert len(fields) == 2
    assert [f.schema.get("format") for f in fields] == [None, "email"]
    assert all(s["artifact"] == "code_inventory.json" for f in fields for s in f.sources)
    assert fields[0].sources != fields[1].sources


def test_null_status_variants_are_not_duplicate_statuses():
    bundle = sample_bundle()
    responses = bundle["inventory"]["apis"][0]["fields"]["responses"]
    responses[0]["status_code"] = None
    other = copy.deepcopy(responses[0])
    other["body"] = {"state": "absent"}
    responses.append(other)
    inventory_semantics(bundle["inventory"])
    responses.append(copy.deepcopy(other))
    with pytest.raises(ValueError, match="identical response"):
        inventory_semantics(bundle["inventory"])


def test_small_quantum_does_not_drop_later_apis_or_unresolved_declarations():
    bundle = sample_bundle()
    inv = bundle["inventory"]
    first = inv["apis"][0]
    first["fields"]["request"]["body"] = {"content": [{
        "media_type": "application/json", "schema": {"type": "object", "properties": {
            f"field{i}": {"type": "string"} for i in range(20)}}}]}
    for i in range(1, 6):
        other = copy.deepcopy(first)
        other["path"] = f"/skipped/{i}"
        other["fields"]["request"]["parameters"] = None
        other["fields"]["responses"] = None
        inv["apis"].append(other)
    result = extract(bundle, quantum=4)
    assert len(result.fields) > 4
    assert {d.target["inventory_at"] for d in result.fields} == {f"/apis/{i}" for i in range(6)}
    assert not any(i["code"] == "EXTRACTION_LIMIT" for i in result.issues)
    # Unresolved placeholders are still visited for every API.
    for api in inv["apis"]:
        api["fields"]["request"]["parameters"] = None
        api["fields"]["request"]["body"] = {"state": "unresolved"}
        api["fields"]["responses"] = None
    assert len(extract(bundle, quantum=4).coverage) == 6


def test_whole_unresolved_response_does_not_crash_mapper_projection():
    bundle = sample_bundle()
    bundle["inventory"]["apis"][0]["fields"]["responses"] = None
    result = extract(bundle)
    report = {"fields": [{"target": d.target, "state": "unresolved", "matches": []} for d in result.fields]}
    payload, _ = mapping_payload(bundle, report)
    assert not any(r["direction"] == "response" for r in payload)


def test_invalid_producer_values_and_cross_scan_inputs_still_fail():
    bundle = sample_bundle()
    bundle["inventory"]["apis"][0]["path"] = "${unresolved}/value"
    with pytest.raises(ValueError, match="contract"):
        analyze(bundle, {}, "2026-11-08T00:00:00Z")
    bundle = sample_bundle()
    bundle["flow"]["scan"]["id"] = "different-scan"
    with pytest.raises(ValueError, match="different scans"):
        validate_bundle(bundle)


def test_scheduled_extraction_is_independent_of_json_object_order():
    bundle = sample_bundle()
    bundle["inventory"]["apis"][0]["fields"]["request"]["body"] = {"content": [{
        "media_type": "application/json", "schema": {"type": "object", "properties": {
            "zebra": {"type": "string"}, "email": {"type": "string"}, "alpha": {"type": "string"}}}}]}
    def reverse_objects(value):
        if isinstance(value, dict):
            return {k: reverse_objects(v) for k, v in reversed(list(value.items()))}
        if isinstance(value, list):
            return [reverse_objects(v) for v in value]
        return value
    for quantum in (2, 100):
        assert extract(bundle, quantum=quantum) == extract(reverse_objects(bundle), quantum=quantum)
