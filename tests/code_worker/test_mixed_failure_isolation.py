"""Stage 1c of the shared-IR refactor: a Spring + Node.js + PHP repository (fixtures/ir/polyglot_shop).

Requirement: one language's analyzer raising must not take the other languages' results with it. The failure is
reported as a LANGUAGE_ANALYSIS_FAILED issue (scan status partial); a scan with no other language still fails.
"""

import pytest

import sade_code_worker.scan.languages as languages
import sade_code_worker.scan.php as php

from .ir_baseline_harness import scan

SPRING = ("member-service", "GET", "/members/{id}")
NODE = {("bff", "GET", "/api/carts/{id}"), ("bff", "POST", "/api/checkout")}
PHP = {("billing", "GET", "/api/invoices/{id}"), ("billing", "POST", "/api/invoices")}


def _keys(artifacts: dict) -> set:
    return {(api["service"]["name"], api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}


def _raise(*args, **kwargs):
    raise RuntimeError("analyzer failed on purpose")


def test_mixed_repo_keeps_spring_and_node_results():
    keys = _keys(scan("polyglot_shop"))
    assert SPRING in keys and NODE <= keys


def test_mixed_repo_keeps_php_results():
    assert PHP <= _keys(scan("polyglot_shop"))


def _failure(artifacts: dict, language: str) -> None:
    for name in ("code_inventory.json", "code_flow.json"):
        scan = artifacts[name]["scan"]
        assert scan["status"] == "partial"
        assert [issue["detail"].split(" analysis failed")[0] for issue in scan["issues"]
                if issue["code"] == "LANGUAGE_ANALYSIS_FAILED"] == [f"The {language}"]


def test_node_failure_keeps_spring_and_php_results(monkeypatch):
    monkeypatch.setattr(languages, "analyze_node", _raise)
    artifacts = scan("polyglot_shop")
    keys = _keys(artifacts)
    assert SPRING in keys and PHP <= keys and not NODE & keys
    _failure(artifacts, "Node.js")


def test_spring_failure_keeps_node_and_php_results(monkeypatch):
    monkeypatch.setattr(languages, "analyze", _raise)
    artifacts = scan("polyglot_shop")
    keys = _keys(artifacts)
    assert NODE <= keys and PHP <= keys and SPRING not in keys
    _failure(artifacts, "Spring")


def test_php_failure_keeps_spring_and_node_results(monkeypatch):
    monkeypatch.setattr(php, "analyze_php", _raise)
    artifacts = scan("polyglot_shop")
    keys = _keys(artifacts)
    assert SPRING in keys and NODE <= keys and not PHP & keys
    _failure(artifacts, "PHP")


def test_a_scan_whose_only_analyzer_fails_still_fails(monkeypatch):
    monkeypatch.setattr(languages, "analyze_node", _raise)
    with pytest.raises(RuntimeError, match="on purpose"):
        scan("express_shop")
