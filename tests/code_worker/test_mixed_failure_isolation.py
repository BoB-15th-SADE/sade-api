"""Stage 1c of the shared-IR refactor: a Spring + Node.js + PHP repository (fixtures/ir/polyglot_shop).

Requirement: one language's analyzer raising must not take the other languages' results with it.
Cases the current code does not meet are xfail(strict=True): they record today's behavior, and the day the
behavior is fixed they fail (XPASS) so the marker is removed on purpose, not forgotten.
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


@pytest.mark.xfail(strict=True, reason="with a Node.js package in the repository the PHP files are dropped "
                                       "(scan.without_php); PHP joins languages.merge() in stage 3")
def test_mixed_repo_keeps_php_results():
    assert PHP <= _keys(scan("polyglot_shop"))


@pytest.mark.xfail(strict=True, raises=RuntimeError,
                   reason="scan_with_node does not isolate a Node.js analyzer failure: the whole scan raises")
def test_node_failure_keeps_spring_results(monkeypatch):
    monkeypatch.setattr(languages, "analyze_node", _raise)
    artifacts = scan("polyglot_shop")
    assert SPRING in _keys(artifacts)
    assert artifacts["code_inventory.json"]["scan"]["status"] == "partial"


@pytest.mark.xfail(strict=True, raises=RuntimeError,
                   reason="scan_with_node does not isolate a Spring analyzer failure: the whole scan raises")
def test_spring_failure_keeps_node_results(monkeypatch):
    monkeypatch.setattr(languages, "analyze", _raise)
    artifacts = scan("polyglot_shop")
    assert NODE <= _keys(artifacts)
    assert artifacts["code_inventory.json"]["scan"]["status"] == "partial"


def test_php_failure_keeps_spring_and_node_results(monkeypatch):
    # Passes today only because the PHP analyzer is not called for this repository (see the xfail above);
    # after stage 3 it is the real check.
    monkeypatch.setattr(php, "analyze_php", _raise)
    keys = _keys(scan("polyglot_shop"))
    assert SPRING in keys and NODE <= keys
