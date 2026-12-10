"""The backend reads frozen priority objects; it never evaluates the priority algorithm."""
import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from sade_backend.dev.fake_results import fake_apis
from sade_backend.models import ApiDetail, ApiListItem, ApiPriority, read_priority
from sade_backend.problems import ProblemException
from sade_backend.services import inventory_csv, results

CONTRACTS = Path(__file__).resolve().parents[3] / "docs/contracts"
SCHEMA = json.loads((CONTRACTS / "api_priority.schema.json").read_text(encoding="utf-8"))
EXAMPLES = json.loads((CONTRACTS / "api_priority_examples.json").read_text(encoding="utf-8"))["stored_examples"]
VALIDATOR = Draft202012Validator(SCHEMA)


@pytest.mark.parametrize("name", EXAMPLES)
def test_stored_examples_preserve_every_field_and_json_primitive(name):
    priority = EXAMPLES[name]
    assert read_priority(priority).model_dump(mode="json", by_alias=True) == priority
    VALIDATOR.validate(read_priority(priority).model_dump(mode="json", by_alias=True))


@pytest.mark.parametrize("missing", [True, False])
def test_old_rows_and_explicit_null_use_exact_frozen_legacy_response(missing):
    payload = copy.deepcopy(fake_apis()[0])
    if not missing:
        payload["sade.priority"] = None
    for model in (ApiListItem, ApiDetail):
        shown = model.model_validate({**payload, "api_ref": "ref"}).model_dump(mode="json", by_alias=True)
        assert shown["priority"] == EXAMPLES["legacy_response"]


@pytest.mark.parametrize("path,value", [
    (("grade",), "P9"), (("status",), "complete"), (("provisional",), 1),
    (("status",), "provisional"), (("grade",), None),
    (("rule_version",), None), (("evidence_version",), "unsupported"),
    (("signals", "S"), "true"), (("signals", "S"), False),
    (("signals", "M"), True), (("reference", "calls"), True),
    (("reference", "calls"), -1), (("quality", "status"), "evaluated"),
    (("quality", "input_refs"), ["same", "same"]), (("quality", "log_window", "from"), 123),
    (("matched_rules",), ["P1_EXTERNAL_HTTP_SENSITIVE", "P1_EXTERNAL_HTTP_SENSITIVE"]),
    (("matched_rules",), ["P3_SENSITIVE"]), (("missing_inputs",), [""]),
    (("evidence", 0, "extra_raw_value"), "must-not-be-returned"),
    (("reasons", 0, "signals"), ["O", "O"]),
])
def test_malformed_new_payload_is_rejected_by_both_frozen_schema_and_dto(path, value):
    priority = copy.deepcopy(EXAMPLES["qualified_observation"])
    parent = priority
    for key in path[:-1]:
        parent = parent[key]
    parent[path[-1]] = value
    assert not VALIDATOR.is_valid(priority)
    with pytest.raises(ValidationError):
        read_priority(priority)


@pytest.mark.parametrize("priority", [{}, [], False, "invalid"])
def test_falsey_malformed_objects_never_become_legacy(priority):
    with pytest.raises(ValidationError):
        read_priority(priority)
    with pytest.raises(ProblemException) as error:
        results.with_priority({"sade.priority": priority})
    assert error.value.status_code == 409


def test_backend_does_not_recompute_a_schema_valid_stored_grade():
    priority = copy.deepcopy(EXAMPLES["qualified_observation"])
    priority.update(grade="P3", matched_rules=["P3_SENSITIVE"])
    VALIDATOR.validate(priority)
    # S/E/O would yield a different grade in the mapper. This layer only preserves stored schema-valid data.
    assert read_priority(priority).model_dump(mode="json", by_alias=True) == priority


def test_csv_legacy_columns_and_new_cells_are_injection_safe_without_evidence_values():
    payload = copy.deepcopy(fake_apis()[0])
    priority = copy.deepcopy(EXAMPLES["qualified_observation"])
    priority["reasons"][0]["code"] = "=untrusted_reason_code"
    payload["sade.priority"] = priority
    payload["sade.log_via"] = [{"service": "=untrusted_gateway", "calls": 1}]
    assert inventory_csv.HEADER["en"][-5:] == (
        "Priority", "Priority Status", "Priority Reasons", "Priority Rule Version", "Call observation",
    )
    assert inventory_csv.row(payload)[-5:] == [
        "P1", "evaluated", "'=untrusted_reason_code", "api-priority-v1", "'=untrusted_gateway (1)",
    ]
    assert "trusted-egress-point" not in inventory_csv.render([payload])


def test_default_priority_copies_are_not_shared_between_legacy_rows():
    first = read_priority()
    first.missing_inputs.append("local-mutation")
    assert read_priority().missing_inputs == ["legacy_priority_missing"]
