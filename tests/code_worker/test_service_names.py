"""Spring and Node services are named by one rule (scan/service_names.py), and keep their other declared names."""

import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.service_names import NameCandidate, aliases, choose, literal


def _scan(files):
    return scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files), "scan-1")


def _services(artifacts):
    return {node["name"]: node for node in artifacts["code_flow.json"]["nodes"].values() if node["kind"] == "service"}


SPRING = {
    "order-api/src/main/resources/application.properties": "spring.application.name=order-service\n",
    "order-api/src/main/java/x/OrderController.java": '''package x;
        @RestController class OrderController {
          @GetMapping("/orders") String list() { return "ok"; }
        }''',
}
EXPRESS = {
    "payment-api/package.json": json.dumps({"name": "@shop/payment", "dependencies": {"express": "^4"},
                                            "scripts": {"start": "node src/server.js"}}),
    "payment-api/src/server.js": "const app = require('express')();\napp.post('/payments', (req, res) => res.json({}));\n"
                                 "app.listen(3000);\n",
}
COMPOSE = """services:
  order:
    build: ./order-api
    container_name: shop-order-1
  payment-api:
    build: ./payment-api
    container_name: ${PREFIX:-}payment
    environment:
      OTEL_SERVICE_NAME: payments
"""


def test_both_languages_show_the_deployment_name_and_keep_the_others():
    services = _services(_scan({**SPRING, **EXPRESS, "docker-compose.yml": COMPOSE}))
    # Spring used to show spring.application.name; now both languages show the Compose key (or OTEL_SERVICE_NAME)
    assert set(services) == {"order", "payments"}
    assert {(a["kind"], a["name"]) for a in services["order"]["aliases"]} == {
        ("app_name", "order-service"), ("container_name", "shop-order-1")}
    # one name declared twice (package.json and container_name) is listed once
    assert [(a["kind"], a["name"]) for a in services["payments"]["aliases"]] == [
        ("app_name", "payment"), ("compose_key", "payment-api")]


def test_without_deployment_files_the_names_stay_as_before():
    services = _services(_scan({**SPRING, **EXPRESS}))
    assert set(services) == {"order-service", "payment"}
    assert "aliases" not in services["order-service"] and "aliases" not in services["payment"]


def test_rule_order_and_literals():
    candidates = [NameCandidate("api", "folder"), NameCandidate("shop-api", "app_name"),
                  NameCandidate("api", "compose_key"), NameCandidate("shop-api-1", "container_name")]
    assert choose(candidates).name == "api" and choose(candidates).kind == "compose_key"
    # the folder is never an alias; the rest are sorted by kind
    assert [a["name"] for a in aliases("api", candidates)] == ["shop-api", "shop-api-1"]
    assert literal("${PREFIX:-}api") == "api"
    assert literal("${PREFIX}api") is None
    assert literal("plain") == "plain"
