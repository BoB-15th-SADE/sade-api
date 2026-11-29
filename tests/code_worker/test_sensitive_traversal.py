"""Generic regressions for complete finite traversal, context and projection."""
import copy
from datetime import date
import json

from sade_common.fields import flatten_fields
from sade_common.schema_walk import SchemaGraph
from sade_code_worker.analysis.sensitive.extraction import extract
from sade_code_worker.analysis.sensitive.pipeline import analyze, _for_storage
from sade_code_worker.analysis.sensitive.rules import classify, validate_config
from sade_analysis_worker.mapping.build import build_results
from sade_analysis_worker.mapping.model import MappingInputs
from .test_sensitive_boundaries import sample_bundle


def body(bundle, schema):
    bundle["inventory"]["apis"][0]["fields"]["request"]["body"] = {
        "content": [{"media_type": "application/json", "schema": schema}]}


def test_more_than_fifty_thousand_fields_do_not_starve_the_last_api():
    bundle = sample_bundle()
    body(bundle, {"type": "object", "properties": {
        f"property{i}": {"type": "string"} for i in range(50005)}})
    last = copy.deepcopy(bundle["inventory"]["apis"][0])
    last["path"] = "/last"
    last["fields"]["request"]["body"] = {"content": [{"media_type": "application/json",
        "schema": {"type": "object", "properties": {"email": {"type": "string"}}}}]}
    bundle["inventory"]["apis"].append(last)
    result = extract(bundle, quantum=7)
    assert len(result.fields) > 50000
    assert len(result.coverage) == 2 and all(a["processed"] for a in result.coverage)
    tail = next(d for d in result.fields if d.target["inventory_at"] == "/apis/1" and d.tokens == ("email",))
    assert result.fields.index(tail) < 50000
    assert classify(tail, validate_config({}), date(2026, 11, 8))["state"] == "detected"
    assert not any(i["code"] == "EXTRACTION_LIMIT" for i in result.issues)


def test_deep_finite_field_is_classified_and_reaches_mapper():
    bundle = sample_bundle()
    schema = {"type": "object", "properties": {"email": {"type": "string"}}}
    for i in range(60):
        schema = {"type": "object", "properties": {f"level{i}": schema}}
    body(bundle, schema)
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00Z")
    payload = _for_storage(bundle, report)
    found = next(p for p in payload if "email" in p["labels"])
    assert len(found["field_path"]) == 61
    mapped, _ = build_results(MappingInputs("deep", code_inventory=bundle["inventory"],
        code_flow=bundle["flow"], code_sensitive=payload))
    assert "email" in mapped["sade.apis"][0]["sade.sensitive_labels"]
    assert not any(i["code"].startswith("MAPPING_FIELD_") for i in report["issues"])


def test_same_definition_keeps_person_context_at_each_use_site():
    bundle = sample_bundle()
    bundle["inventory"].setdefault("$defs", {})["Shared"] = {"type": "object", "properties": {"name": {"type": "string"}}}
    body(bundle, {"type": "object", "properties": {
        "product": {"$ref": "#/$defs/Shared"}, "profile": {"$ref": "#/$defs/Shared"}}})
    result = extract(bundle)
    decisions = {d.tokens: classify(d, validate_config({}), date(2026, 11, 8))
                 for d in result.fields if d.tokens and d.tokens[-1] == "name"}
    assert decisions[("product", "name")]["state"] == "no_match"
    assert decisions[("profile", "name")]["state"] == "detected"


def test_recursive_reference_preserves_known_siblings_without_reentry():
    document = {"$defs": {"User": {"type": "object", "properties": {
        "email": {"type": "string"}, "children": {"type": "array", "items": {
            "$ref": "#/$defs/User", "properties": {"secret": {"type": "string"}}}}}}}}
    graph = SchemaGraph(document)
    occurrences = list(graph.walk({"$ref": "#/$defs/User"}, ""))
    assert sum(o.recursive_ref is not None for o in occurrences) == 1
    assert any(o.tokens == ("children", 0, "secret") for o in occurrences)
    assert sum(bool(o.tokens) and o.tokens[-1] == "email" for o in occurrences) == 1


def test_structural_cache_does_not_mutate_source_or_merge_response_evidence():
    bundle = sample_bundle()
    before = json.dumps(bundle, sort_keys=True)
    first = extract(bundle, quantum=1)
    second = extract(bundle, quantum=1024)
    def identities(result):
        return sorted(json.dumps(dict(target=d.target, schema=d.schema, sources=d.sources), sort_keys=True)
                      for d in result.fields)
    assert identities(first) == identities(second)
    assert json.dumps(bundle, sort_keys=True) == before


def test_openapi_reference_object_chain_is_not_cut_after_ten_links():
    schemas = {"User": {"type": "object", "properties": {"email": {"type": "string"}}}}
    bodies = {f"body{i}": {"$ref": f"#/components/requestBodies/body{i+1}"} for i in range(80)}
    bodies["body80"] = {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}
    document = {"openapi": "3.0.3", "paths": {"/users": {"post": {
        "requestBody": {"$ref": "#/components/requestBodies/body0"}, "responses": {}}}},
        "components": {"requestBodies": bodies, "schemas": schemas}}
    assert [r["name"] for r in flatten_fields(document, path="/users", method="POST").rows] == ["email"]


def test_declared_body_root_format_is_not_lost_at_projection():
    bundle = sample_bundle()
    body(bundle, {"type": "string", "format": "email"})
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00Z")
    payload = _for_storage(bundle, report)
    assert any(p["field_path"] == [] and "email" in p["labels"] for p in payload)
    mapped, _ = build_results(MappingInputs("root", code_inventory=bundle["inventory"],
        code_flow=bundle["flow"], code_sensitive=payload))
    assert "email" in mapped["sade.apis"][0]["sade.sensitive_labels"]


def test_large_artifact_file_is_not_rejected_by_a_fixed_byte_cutoff(tmp_path):
    from sade_code_worker.analysis.sensitive.validation import read_json
    path = tmp_path / "large.json"
    path.write_text(" " * (33 * 1024 * 1024) + "{}", encoding="utf-8")
    assert read_json(path) == {}


def test_reference_location_is_stable_before_and_after_json_serialization():
    shared = {"type": "object", "properties": {"email": {"type": "string"}}}
    document = {"$defs": {"User": shared}, "other": shared}
    def locations(doc):
        return [(o.at, o.path) for o in SchemaGraph(doc).walk({"$ref": "#/$defs/User"}, "")]
    assert locations(document) == locations(json.loads(json.dumps(document)))
    assert locations(document)[0][0] == "/$defs/User"


def test_conflicting_reference_annotations_keep_outer_evidence_unresolved():
    bundle = sample_bundle()
    bundle["inventory"]["$defs"] = {"Alias": {"$ref": "#/$defs/Text", "format": "phone"},
                                  "Text": {"type": "string"}}
    body(bundle, {"type": "object", "properties": {
        "opaque": {"$ref": "#/$defs/Alias", "format": "email"}}})
    result = extract(bundle)
    declaration = next(d for d in result.fields if d.tokens == ("opaque",))
    assert declaration.unresolved and declaration.schema["format"] == "email"
    assert any(i["code"] == "DECLARATION_HINT_CONFLICT" for i in result.issues)


def test_existing_classifier_metadata_guard_is_visible_in_api_coverage():
    bundle = sample_bundle()
    body(bundle, {"type": "object", "properties": {"x" * 257: {"type": "string"}}})
    report, _ = analyze(bundle, {}, "2026-11-08T00:00:00Z")
    assert any(i["code"] == "FIELD_NAME_UNSUPPORTED" for i in report["issues"])
    assert report["api_coverage"][0]["unresolved_declarations"] == sum(f["state"] == "unresolved" for f in report["fields"])
