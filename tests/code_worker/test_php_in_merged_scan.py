"""Stage 3 of the shared-IR refactor: PHP joins languages.merge() whenever another language is in the repository."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

from .ir_baseline_harness import files, view

BROKEN_COMPOSE = {"tools/docker-compose.yml": "services: [not, a, mapping]\n"}


def _scan(drop: str | None = None, extra: dict | None = None) -> dict:
    found = {path: text for path, text in {**files("polyglot_shop"), **(extra or {})}.items()
             if drop is None or not path.startswith(drop)}
    php = frozenset(path for path in found if path.endswith(".php") or path.endswith("composer.json"))
    return scan_snapshot(SourceSnapshot("fixture/polyglot", "https://github.com/fixture/polyglot", "f" * 40, None,
                                        found, php_paths=php), "php-merge")


def _routes(artifacts: dict) -> set:
    return {(api["service"]["name"], api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}


def test_node_calls_reach_the_php_service_apis():
    calls = {(call["from"], call["target"], call["target_kind"], (call["target_api"] or {}).get("path"))
             for call in view(_scan())["calls"]}
    assert calls == {("bff", "billing", "service", "/api/invoices/{id}"), ("bff", "billing", "service", "/api/invoices")}


def test_spring_and_php_without_node_are_merged():
    routes = _routes(_scan(drop="bff/"))
    assert ("member-service", "GET", "/members/{id}") in routes
    assert {("billing", "GET", "/api/invoices/{id}"), ("billing", "POST", "/api/invoices")} <= routes


def test_php_adds_no_second_copy_of_the_compose_issues():
    def compose_issues(artifacts):
        return [issue for issue in artifacts["code_flow.json"]["scan"]["issues"] if issue["code"] == "COMPOSE_PARSE"]
    without_php = compose_issues(_scan(drop="billing/", extra=BROKEN_COMPOSE))
    assert without_php and compose_issues(_scan(extra=BROKEN_COMPOSE)) == without_php
