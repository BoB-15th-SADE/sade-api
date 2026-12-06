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
    assert calls == {("bff", "billing", "service", "/api/invoices/{id}"), ("bff", "billing", "service", "/api/invoices"),
                     ("member-service", "bff", "service", "/api/carts/{id}")}    # EXPECTED_CHANGES S2 (stage 7)


def test_spring_and_php_without_node_are_merged():
    routes = _routes(_scan(drop="bff/"))
    assert ("member-service", "GET", "/members/{id}") in routes
    assert {("billing", "GET", "/api/invoices/{id}"), ("billing", "POST", "/api/invoices")} <= routes


def test_php_adds_no_second_copy_of_the_compose_issues():
    def compose_issues(artifacts):
        return [issue for issue in artifacts["code_flow.json"]["scan"]["issues"] if issue["code"] == "COMPOSE_PARSE"]
    without_php = compose_issues(_scan(drop="billing/", extra=BROKEN_COMPOSE))
    assert without_php and compose_issues(_scan(extra=BROKEN_COMPOSE)) == without_php


PLAIN_CLASH = {
    "docker-compose.yml": "services:\n  orders:\n    image: php:8.3-apache\n    volumes:\n      - ./legacy:/var/www/html\n",
    "orders-java/pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>c</groupId><artifactId>orders</artifactId>"
                           "<version>1</version>\n<dependencies><dependency><groupId>org.springframework.boot</groupId>"
                           "<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n",
    "orders-java/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
    "orders-java/src/main/java/c/OrderController.java":
        'package c;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class OrderController {\n'
        '    @GetMapping("/orders/{id}")\n    public String get(@PathVariable Long id) { return "o"; }\n}\n',
    "legacy/invoice.php": "<?php\n$id = $_GET['id'];\necho json_encode(['id' => $id]);\n",
}


def test_plain_php_keeps_a_compose_name_another_language_uses():
    # Known issue 11, pinned: decision 8 covers Composer projects only. A PHP site served file by file keeps its Compose
    # key although the Spring service has the same name, so the scan has two service nodes named `orders`.
    artifacts = scan_snapshot(SourceSnapshot("fixture/plain", "https://github.com/fixture/plain", "f" * 40, None,
                                             PLAIN_CLASH, php_paths=frozenset({"legacy/invoice.php"})), "plain")
    assert _routes(artifacts) == {("orders", "GET", "/invoice.php"), ("orders", "GET", "/orders/{id}")}
    assert sorted(node["name"] for node in artifacts["code_flow.json"]["nodes"].values()
                  if node.get("kind") == "service") == ["orders", "orders"]
    assert not [issue for issue in artifacts["code_inventory.json"]["scan"]["issues"]
                if issue["code"] == "SERVICE_NAME_FALLBACK"]
