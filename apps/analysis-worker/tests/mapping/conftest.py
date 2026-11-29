import json
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sade_analysis_worker.mapping import MappingInputs, SpecUpload

HERE = Path(__file__).parent
INPUTS = HERE / "inputs"
EXPECTED = HERE / "expected"
PRIORITY_VALIDATOR = Draft202012Validator(json.loads((HERE.parents[3] / "docs/contracts/api_priority.schema.json").read_text(encoding="utf-8")))


def without_priority(value):
    """Validate additive API evidence and compare every old value against the golden files."""
    value = deepcopy(value)
    def strip(item):
        if isinstance(item, dict):
            if "sade.api_key" in item:
                PRIORITY_VALIDATOR.validate(item.pop("sade.priority"))
                keys = item.pop("sade.source_log_keys", [])
                assert all(isinstance(key, str) and key for key in keys)
                assert keys == sorted(set(keys))
            for child in item.values():
                strip(child)
        elif isinstance(item, list):
            for child in item:
                strip(child)
    strip(value)
    return value


def _read(name: str):
    return json.loads((INPUTS / name).read_text(encoding="utf-8"))


def scenario_inputs() -> MappingInputs:
    return MappingInputs(
        run_id="run-test-1",
        code_inventory=_read("code_inventory.json"),
        code_flow=_read("code_flow.json"),
        generated_specs=[_read("openapi_generated_order-service.json"), _read("openapi_generated_payment-service.json")],
        code_sensitive=_read("sensitive_code.json"),
        spec_uploads=[
            SpecUpload("payment-service", _read("spec_upload_payment-service.json"), _read("sensitive_spec_payment-service.json")),
            SpecUpload("user-service", _read("spec_upload_user-service.json"), _read("sensitive_spec_user-service.json")),
            SpecUpload("admin-service", _read("spec_upload_admin-service.json"), None),
        ],
        log_inventory=_read("log_inventory.json"),
        log_flow=_read("log_flow.json"),
        settings=_read("settings.json"),
    )


class FakeCounts:
    """Stands in for role 4's ClickHouse `count_calls_by_path`."""

    def __init__(self, fail: bool = False):
        self.table = _read("path_counts.json")
        self.fail = fail
        self.calls = []

    def __call__(self, *, service, method, path_key, exact_paths, window):
        self.calls.append((service, method, path_key, tuple(exact_paths), window["from"], window["to"]))
        if self.fail:
            raise ConnectionError("clickhouse down")
        stored = self.table[f"{service} {method} {path_key}"]
        return {"exact": {p: stored["exact"][p] for p in exact_paths if p in stored["exact"]}, "other": stored["other"]}


@pytest.fixture
def inputs() -> MappingInputs:
    return scenario_inputs()


@pytest.fixture
def counts() -> FakeCounts:
    return FakeCounts()


@pytest.fixture
def failing_counts() -> FakeCounts:
    return FakeCounts(fail=True)
