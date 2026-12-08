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


def test_a_php_compose_reading_failure_keeps_spring_and_node_results(monkeypatch):
    # review of #133: the PHP view's Compose reading runs inside the PHP isolation
    real, calls = languages.analyze_compose, []

    def compose(files):
        calls.append(1)
        if len(calls) > 1:                         # the first reading is the whole scan's, the next one PHP's
            raise RuntimeError("compose failed on purpose")
        return real(files)
    monkeypatch.setattr(languages, "analyze_compose", compose)
    artifacts = scan("polyglot_shop")
    keys = _keys(artifacts)
    assert SPRING in keys and NODE <= keys and not PHP & keys
    _failure(artifacts, "PHP")


def test_a_scan_whose_only_analyzer_fails_still_fails(monkeypatch):
    monkeypatch.setattr(languages, "analyze_node", _raise)
    with pytest.raises(RuntimeError, match="on purpose"):
        scan("express_shop")


def test_a_log_only_api_after_a_language_failure_is_not_shadow_in_the_mapping(monkeypatch):
    """Review of #133: the Mapper reads LANGUAGE_ANALYSIS_FAILED. With the PHP analysis failed on purpose, a logged API
    the scanned code does not list is not Shadow: the failed analyzer's services are not known, so this holds for every
    service of the repository (bff is Node.js). billing (the PHP service) is declared by no code or spec of the run, so
    it could not be Shadow anyway and keeps no failure mark (second review of #133)."""
    from sade_analysis_worker.mapping import MappingInputs, build_results

    def logged(service, path, calls):
        return {"sade.service": service, "http.request.method": "GET", "sade.path_template": path, "sade.calls": calls,
                "sade.status_counts": {"200": calls}, "sade.first_seen": "2026-12-08T01:00:00Z",
                "sade.last_seen": "2026-12-08T02:00:00Z"}
    logs = {"sade.window": {"from": "2026-12-08T00:00:00Z", "to": "2026-12-09T00:00:00Z"},
            "sade.apis": [logged("bff", "/api/hidden", 3), logged("billing", "/api/invoices/{id}", 2)]}

    def statuses(artifacts):
        inventory, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                                   code_flow=artifacts["code_flow.json"], log_inventory=logs))
        return {api["sade.api_key"]: (api["sade.status"], api["sade.usage"]["calls"],
                                      api["sade.usage"].get("undetermined"))
                for api in inventory["sade.apis"] if api["sade.api_key"] in ("bff:GET:/api/hidden",
                                                                             "billing:GET:/api/invoices/{}")}

    assert statuses(scan("polyglot_shop"))["bff:GET:/api/hidden"] == ("shadow", 3, None)
    monkeypatch.setattr(php, "analyze_php", _raise)
    assert statuses(scan("polyglot_shop")) == {"bff:GET:/api/hidden": ("unknown", 3, "language_analysis_failed"),
                                               "billing:GET:/api/invoices/{}": ("unknown", 2, None)}


def test_only_an_api_that_could_be_shadow_is_marked_after_a_language_failure(monkeypatch):
    """Review of #133: usage.undetermined = language_analysis_failed only where the failure stops a Shadow: a log-only
    API never answered with a 2xx, or an API documentation page, is unknown anyway and keeps no failure mark."""
    from sade_analysis_worker.mapping import MappingInputs, build_results

    def logged(path, counts):
        return {"sade.service": "bff", "http.request.method": "GET", "sade.path_template": path,
                "sade.calls": sum(counts.values()), "sade.status_counts": counts,
                "sade.first_seen": "2026-12-08T01:00:00Z", "sade.last_seen": "2026-12-08T02:00:00Z"}
    logs = {"sade.window": {"from": "2026-12-08T00:00:00Z", "to": "2026-12-09T00:00:00Z"},
            "sade.apis": [logged("/api/hidden", {"200": 3}), logged("/api/gone", {"404": 4}),
                          logged("/v3/api-docs", {"200": 1})]}
    monkeypatch.setattr(php, "analyze_php", _raise)
    artifacts = scan("polyglot_shop")
    inventory, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                               code_flow=artifacts["code_flow.json"], log_inventory=logs))
    rows = {api["sade.api_key"]: (api["sade.status"], api["sade.usage"].get("undetermined"))
            for api in inventory["sade.apis"] if api["sade.api_key"].startswith("bff:GET:/")}
    assert {key: rows[key] for key in ("bff:GET:/api/hidden", "bff:GET:/api/gone", "bff:GET:/v3/api-docs")} == {
        "bff:GET:/api/hidden": ("unknown", "language_analysis_failed"),
        "bff:GET:/api/gone": ("unknown", None),
        "bff:GET:/v3/api-docs": ("unknown", None)}
