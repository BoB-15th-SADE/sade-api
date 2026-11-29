"""Synthetic inputs only. Python/VRL parity fixture also runs through CSV/syslog/Kafka."""
import json
import hashlib
from pathlib import Path

import pytest
import yaml

from sade_backend.services import log_detection, log_mapping, vector_client

CASES = [
    {"url.path": "https://sample.test/a?password=made-up&token=&memo=a%40b.co", "http.request.body.content": '{}'},
    {"url.path": "/users/a@b.co", "http.request.body.content": '{"email":"x","password":""}',
     "http.response.body.content": '{"memo":"010-1234-5678"}'},
    {"url.path": "/a", "http.request.body.content": 'not JSON: a@b.co'},
    {"url.path": "/a?api_key=example&plain=ok", "http.request.body.content": '[{"cardNo":"x"},4111111111111111]'},
    {"url.path": "/a?pwd=", "http.request.body.content": '[]', "http.response.body.content": '{}'},
    {"url.path": "/a?pwd=first=second&customerName=demo"},
    {"url.path": "/a?%70assword=example", "http.request.body.content": '{"password":true}'},
    {"url.path": "/a", "http.response.body.content": '{"n":12.25,"email":null}'},
    {"url.path": "/a", "headers.x-forwarded-proto": "http", "sade.priority_evidence": {"raw": "discard"}},
]


@pytest.mark.parametrize("event", CASES)
def test_metadata_keeps_no_values_and_no_invented_point(event):
    evidence = log_detection.priority_evidence(event)
    assert evidence["schema_version"] == "priority-evidence-v1"
    for obs in evidence["observations"]:
        assert obs["point_id"] is None and obs["point_kind"] == "unknown" and obs["external"] is None
        for mark in obs["sensitive"]:
            assert mark["context_confirmed"] is None
            assert set(mark) == {"type_id", "location", "detection", "value_present", "credential_kind", "context_confirmed"}
    text = json.dumps(evidence)
    for value in ("made-up", "a@b.co", "010-1234-5678", "4111111111111111", "first=second", "discard"):
        assert value not in text


def test_csv_uses_explicit_body_mapping_and_saved_rules_before_url_removal():
    rules = log_detection.user_rules({"custom_rules": [{"type_id": "api_key", "mode": "value", "pattern": "DEMO-[0-9]{4}", "enabled": True}]})
    mapping = {"url.path": {"kind": "request_line", "column": "request"},
               "http.response.body.content": {"kind": "column", "column": "response"}}
    columns = log_detection.body_columns(mapping, rules)
    row = {"request": "GET /a?pwd=example HTTP/1.1", "response": '{"memo":"DEMO-1234"}'}
    sent = json.loads(vector_client.lines([row], "p", columns))
    evidence = sent["priority_evidence"]
    assert evidence["coverage"]["request_body"] == "not_available"
    assert any(m["location"] == "query" for m in evidence["observations"][0]["sensitive"])
    assert any(m["type_id"] == "api_key" and m["detection"] == "format" for m in evidence["observations"][1]["sensitive"])
    assert "DEMO-1234" not in json.dumps(evidence)


def vector_fixture():
    doc = {"transforms": {}, "tests": []}
    for source in ("csv", "kafka", "syslog"):
        name = source + "_mapping"
        code = log_mapping.vrl(log_mapping.identity()) if source == "csv" else log_mapping.stream_vrl(log_mapping.default_stream_mapping(), source)
        doc["transforms"][name] = {"type": "remap", "inputs": [], "source": code}
        inputs, conditions = [], []
        for i, case in enumerate(CASES):
            event = {"service.name": "sample", "http.request.method": "POST", **case}
            event["url.path"] = case["url.path"] + ("&" if "?" in case["url.path"] else "?") + f"case={i}"
            if source == "csv":
                initial = {"row": event, "priority_evidence": log_detection.priority_evidence(event)}
            else:
                initial = {"message": json.dumps(event), "timestamp": "2026-11-15T10:00:00Z"}
            inputs.append({"insert_at": name, "type": "vrl", "source": ". = " + json.dumps(initial).replace("$", "$$")})
            expected = log_detection.priority_evidence(event)
            checks = [f'."url.path" == {json.dumps(event["url.path"])}',
                      f'."sade.priority_evidence".coverage == {json.dumps(expected["coverage"])}']
            for n, obs in enumerate(expected["observations"]):
                target = f'."sade.priority_evidence".observations[{n}]'
                checks += [f'{target}.scheme == {json.dumps(obs["scheme"])}', f'{target}.point_kind == "unknown"',
                           f'length(array!({target}.sensitive)) == {len(obs["sensitive"])}']
                checks += [f'includes(array!({target}.sensitive), {json.dumps(mark)})' for mark in obs["sensitive"]]
            conditions.append({"type": "vrl", "source": " && ".join(checks)})
        doc["tests"].append({"name": source + " priority parity", "inputs": inputs,
                             "outputs": [{"extract_from": name, "conditions": conditions}]})
    rules = log_detection.user_rules({"custom_rules": [{"type_id": "api_key", "mode": "value", "pattern": "DEMO-[0-9]{4}", "enabled": True}]})
    event = {"service.name": "sample", "http.request.method": "POST", "url.path": "/custom",
             "http.request.body.content": '{"memo":"DEMO-1234"}'}
    expected = log_detection.priority_evidence(event, rules)["observations"][0]["sensitive"]
    doc["transforms"]["custom_mapping"] = {"type": "remap", "inputs": [], "source": log_mapping.stream_vrl(log_mapping.default_stream_mapping(), "kafka", rules=rules)}
    doc["tests"].append({"name": "custom value-format metadata parity",
        "inputs": [{"insert_at": "custom_mapping", "type": "vrl", "source": ". = " + json.dumps({"message": json.dumps(event)})}],
        "outputs": [{"extract_from": "custom_mapping", "conditions": [{"type": "vrl", "source":
            'length(array!(.\"sade.priority_evidence\".observations[0].sensitive)) == ' + str(len(expected)) + ' && ' +
            ' && '.join('includes(array!(.\"sade.priority_evidence\".observations[0].sensitive), ' + json.dumps(m) + ')' for m in expected)}]}]})
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def test_vector_fixture_is_current():
    path = Path(__file__).parents[3] / "deploy/vector-tests/priority_evidence_test.yaml"
    assert path.read_text(encoding="utf-8") == vector_fixture()


def storage_fixture():
    root = Path(__file__).parents[3]
    normalize = yaml.safe_load((root / "deploy/vector/transforms/normalize.yaml").read_text(encoding="utf-8"))
    normalize["inputs"] = ["csv_mapping"]
    mask = yaml.safe_load((root / "deploy/vector/transforms/mask.yaml").read_text(encoding="utf-8"))
    base = {"service.name": "sample", "http.request.method": "POST", "url.path": "/a",
            "http.request.body.content": '{"email":"made-up@example.test"}', "sade.line": "existing-line-fingerprint"}
    fingerprint = hashlib.sha256(json.dumps(base, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    evidence = log_detection.priority_evidence(base)
    doc = {"transforms": {"csv_mapping": {"type": "remap", "inputs": [], "source": "."},
                           "normalize": normalize, "mask": mask}, "tests": []}
    for name, metadata in (("legacy", None), ("current", evidence), ("malformed", {"schema_version": "future", "secret": "DO-NOT-PERSIST"})):
        initial = dict(base)
        if metadata is not None:
            initial["sade.priority_evidence"] = metadata
        checks = [f'assert_eq!(get!(., ["content_hash"]), "{fingerprint}")',
                  'assert_eq!(get!(., ["http.request.body.content"]), "{\\\"email\\\":\\\"<string>\\\"}")']
        if name == "legacy":
            checks += ['assert!(!exists(."sade.priority_evidence"))']
        elif name == "current":
            checks += ['pe = parse_json!(string!(get!(., ["sade.priority_evidence"])))',
                       'assert_eq!(pe.schema_version, "priority-evidence-v1")',
                       'assert!(!contains(encode_json(pe), "made-up"))']
        else:
            checks += ['assert_eq!(get!(., ["sade.priority_evidence"]), "{}")']
        doc["tests"].append({"name": "priority storage " + name,
            "inputs": [{"insert_at": "normalize", "type": "vrl", "source": ". = " + json.dumps(initial)}],
            "outputs": [{"extract_from": "mask", "conditions": [{"type": "vrl", "source": "\n".join(checks)}]}]})
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def test_storage_fixture_is_current():
    path = Path(__file__).parents[3] / "deploy/vector-tests/priority_storage_test.yaml"
    assert path.read_text(encoding="utf-8") == storage_fixture()


def test_fixed_mapping_is_not_observed_body_or_transport():
    columns = log_detection.body_columns({"url.path": {"kind": "fixed", "value": "http://example.test/a?password=fake"},
                                         "http.request.body.content": {"kind": "fixed", "value": '{"password":"fake"}'}})
    evidence = log_detection.priority_row({}, columns)
    assert set(evidence["coverage"].values()) == {"not_available"}
    assert all(obs["scheme"] == "unknown" and not obs["sensitive"] for obs in evidence["observations"])
