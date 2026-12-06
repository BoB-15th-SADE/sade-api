"""Regression lock for the shared-IR refactor (stage 1 safety net).

- every IR fixture's full scan output stays byte for byte the same (ir_baseline/snapshots)
- the metrics stay the same (ir_baseline/metrics.json)
- the scanner's differences from the hand-written answers stay exactly the recorded list (ir_baseline/answer_diffs.json):
  a new difference is a regression, a disappearing one is a fix to explain.
To rewrite them on purpose (not SADE_GOLDEN, which would rewrite spring_suite_digests.json with only these tests):
SADE_IR_BASELINE=record PYTHONHASHSEED=0 pytest tests/code_worker/test_ir_baseline.py
"""

import json
import os

import pytest

from .ir_baseline_harness import BASELINE, NAMES, anonymous_gains, compare, metrics, scan, view

RECORD = os.environ.get("SADE_IR_BASELINE") == "record"
ANSWERED = sorted(path.stem for path in (BASELINE / "answers").glob("*.json"))
_results: dict[str, dict] = {}


def _scan(name: str) -> dict:
    if name not in _results:
        _results[name] = scan(name)
    return _results[name]


def _write(path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def _merge_record(path, name: str, value) -> None:
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    data[name] = value
    _write(path, dict(sorted(data.items())))


@pytest.mark.parametrize("name", NAMES)
def test_ir_fixture_output_is_unchanged(name):
    text = json.dumps(_scan(name), ensure_ascii=False, indent=1) + "\n"
    golden = BASELINE / "snapshots" / f"{name}.json"
    if RECORD and golden.exists():
        assert anonymous_gains(json.loads(golden.read_text(encoding="utf-8")), _scan(name)) == [], \
            "refusing to record: a route became anonymous"
    if RECORD:
        golden.parent.mkdir(parents=True, exist_ok=True)
        golden.write_text(text, encoding="utf-8", newline="\n")
    assert text == golden.read_text(encoding="utf-8"), f"{name} scan output changed"


@pytest.mark.parametrize("name", NAMES)
def test_ir_fixture_metrics_are_unchanged(name):
    found = metrics(_scan(name))
    path = BASELINE / "metrics.json"
    if RECORD:
        _merge_record(path, name, found)
    assert found == json.loads(path.read_text(encoding="utf-8"))[name]


@pytest.mark.parametrize("name", ANSWERED)
def test_differences_from_the_answer_are_the_recorded_ones(name):
    answer = json.loads((BASELINE / "answers" / f"{name}.json").read_text(encoding="utf-8"))
    found = compare(answer, view(_scan(name)))
    path = BASELINE / "answer_diffs.json"
    if RECORD:
        _merge_record(path, name, found)
    assert found == json.loads(path.read_text(encoding="utf-8"))[name]


@pytest.mark.parametrize("sample, expected", [("development", []), ("judgement", [
    "route location: s GET /a answer=a.java:30 scanner=a.java:29"])])
def test_the_annotation_line_counts_as_the_method_only_in_development_answers(sample, expected):
    answer = {"sample": sample, "calls": [], "privacy_sinks": [],
              "routes": [{"service": "s", "method": "GET", "path": "/a", "file": "a.java", "line": 30,
                          "line_range": [29, 31], "auth": "required"}]}
    seen = {"routes": {"s GET /a": {"file": "a.java", "line": 29, "auth": "required", "active": True}},
            "calls": [], "privacy_sinks": []}
    assert compare(answer, seen) == expected


def test_a_route_turning_anonymous_is_caught():
    def artifacts(*modes):
        apis = [{"service": {"name": "s"}, "method": "GET", "path": f"/{index}",
                 "code": {"access": [], "auth_evidence": mode and {"mode": mode}}} for index, mode in enumerate(modes)]
        return {"code_inventory.json": {"apis": apis}, "code_flow.json": {}}
    # /0 unknown, /1 none_declared (no evidence, access []), /2 required, /3 anonymous already
    before = artifacts("unknown", None, "required", "anonymous")
    assert anonymous_gains(before, artifacts("anonymous", "anonymous", "anonymous", "anonymous")) == [
        "s GET /0: unknown -> anonymous", "s GET /1: none_declared -> anonymous"]
    assert anonymous_gains(before, before) == []


def test_a_call_to_an_unlinked_endpoint_at_the_service_host_is_not_a_link():
    answer = {"routes": [], "privacy_sinks": [], "calls": [{"file": "a.js", "line": 2, "method": "GET",
                                                           "target": {"service": "t", "method": "GET", "path": "/b"}}]}
    seen = {"routes": {}, "privacy_sinks": [], "calls": [
        {"sources": [["a.js", 2]], "target": "t", "target_kind": "http_endpoint", "resolution": "unresolved",
         "target_api": None, "method": "GET", "path": "/b"}]}
    assert compare(answer, seen) == ["call target: a.js:2 GET answer=service t scanner=http_endpoint t (unresolved)"]


def test_the_comparison_catches_each_kind_of_difference():
    answer = {"routes": [{"service": "s", "method": "GET", "path": "/a", "file": "a.js", "line": 1, "auth": "anonymous"}],
              "calls": [{"file": "a.js", "line": 2, "method": "GET",
                         "target": {"service": "t", "method": "GET", "path": "/b"}}],
              "privacy_sinks": [{"entry_api": {"service": "s", "method": "GET", "path": "/a"}, "parameter": "email",
                                 "sink": {"kind": "http", "file": "a.js", "line": 2},
                                 "target": {"service": "t", "method": "GET", "path": "/b"}}]}
    seen = {"routes": {"s GET /a": {"file": "a.js", "line": 1, "auth": "unknown", "active": True},
                       "s GET /x": {"file": "a.js", "line": 9, "auth": "unknown", "active": True}},
            "calls": [{"sources": [["a.js", 2]], "target": "t", "target_kind": "service", "resolution": "resolved",
                       "target_api": {"method": "GET", "path": "/c"}, "method": "GET", "path": "/c"}],
            "privacy_sinks": [{"kind": "http", "file": "a.js", "line": 2, "target": None}]}
    assert compare(answer, seen) == [
        "call target_api: a.js:2 GET answer=GET /b scanner=GET /c",
        "privacy target: s GET /a email -> http a.js:2 answer=t scanner=None",
        "route auth: s GET /a answer=anonymous scanner=unknown",
        "route extra: s GET /x",
    ]
