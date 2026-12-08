"""Decision 8 (a PHP service whose declared name another language's service already uses takes its folder path) seen
from the analysis-worker mapper, which joins code, spec and log services by name (mapping/names.py).

The renamed PHP service keeps its declared name as an alias, as Node.js services do. That name is another code
service's, so the mapper matches a log under it per API (mapping/build._code_aliases, as scopes.py does for equally
named services of two scans): to the one whose code declares the method and path. Before this (KNOWN_ISSUES 9) such a
log joined the other service and the PHP API showed up twice, code-only and log-only.
"""

from sade_analysis_worker.mapping import MappingInputs, build_results

from .ir_baseline_harness import scan

WINDOW = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}


def _log(service: str) -> dict:
    return {"sade.job_id": "log-1", "sade.window": WINDOW, "sade.apis": [{
        "sade.api_key": f"{service}:GET:/invoices/{{id}}", "sade.service": service, "http.request.method": "GET",
        "sade.path_template": "/invoices/{id}", "sade.kind": "http", "sade.calls": 5, "sade.status_counts": {"200": 5},
        "sade.first_seen": "2026-11-01T01:00:00Z", "sade.last_seen": "2026-11-01T02:00:00Z",
        "sade.client_ips": {"ips": [], "truncated": False}}]}


def _sources(log_service: str, path: str = "/invoices/{id}") -> dict[str, dict]:
    artifacts = scan("name_clash_shop")
    log = _log(log_service)
    log["sade.apis"][0].update({"sade.api_key": f"{log_service}:GET:{path}", "sade.path_template": path})
    inventory, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                               code_flow=artifacts["code_flow.json"], log_inventory=log))
    return {f"{api['sade.service']} {api['http.request.method']} {api['sade.path_template']}": api["sade.sources"]
            for api in inventory["sade.apis"] if api["sade.path_template"] == path}


def test_logs_under_the_declared_name_meet_the_renamed_php_service():
    assert _sources("orders") == {"legacy-orders GET /invoices/{id}": {"code": True, "spec": False, "log": True}}


def test_logs_under_the_folder_name_meet_the_renamed_php_service():
    assert _sources("legacy-orders") == {"legacy-orders GET /invoices/{id}": {"code": True, "spec": False, "log": True}}


def test_logs_under_the_shared_name_for_the_other_service_stay_with_it():
    assert _sources("orders", "/orders/{id}") == {"orders GET /orders/{id}": {"code": True, "spec": False, "log": True}}


def test_the_renamed_php_service_keeps_its_declared_name_as_an_alias():
    nodes = scan("name_clash_shop")["code_flow.json"]["nodes"].values()
    php = next(node for node in nodes if node.get("kind") == "service" and node["name"] == "legacy-orders")
    assert php["aliases"] == [{"name": "orders", "kind": "app_name",
                               "source": {"file": "legacy-orders/composer.json", "line": 1}}]



# ---------- the same mapper rule within one language (decision: it applies to every language) ----------

def _scan_files(found: dict[str, str]) -> dict:
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    return scan_snapshot(SourceSnapshot("fixture/clash", "https://github.com/fixture/clash", "c" * 40, None, found), "x")


def _log_sources(artifacts: dict, service: str, path: str) -> dict[str, dict]:
    log = _log(service)
    log["sade.apis"][0].update({"sade.api_key": f"{service}:GET:{path}", "sade.path_template": path})
    inventory, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                               code_flow=artifacts["code_flow.json"], log_inventory=log))
    return {f"{api['sade.service']} GET {path}": api["sade.sources"]
            for api in inventory["sade.apis"] if api["sade.path_template"] == path}


def _services(artifacts: dict) -> dict[str, list[str]]:
    return {node["name"]: [alias["name"] for alias in node.get("aliases") or []]
            for node in artifacts["code_flow.json"]["nodes"].values() if node.get("kind") == "service"}


def test_two_spring_services_sharing_a_name_take_their_own_logs():
    # orders runs as OTEL_SERVICE_NAME order-svc (Compose key orders); another module is spring.application.name orders
    from .ir_baseline_harness import files
    found = files("link_rules_shop")
    found.update({
        "legacy/pom.xml": found["orders/pom.xml"].replace("<artifactId>orders</artifactId>",
                                                          "<artifactId>legacy</artifactId>"),
        "legacy/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
        "legacy/src/main/java/rules/legacy/LegacyApplication.java": found[
            "orders/src/main/java/rules/orders/OrdersApplication.java"].replace("rules.orders", "rules.legacy")
            .replace("OrdersApplication", "LegacyApplication"),
        "legacy/src/main/java/rules/legacy/InvoiceController.java": (
            "package rules.legacy;\n\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\n"
            "public class InvoiceController {\n    @GetMapping(\"/invoices/{id}\")\n"
            "    public String get(@PathVariable Long id) {\n        return \"invoice \" + id;\n    }\n}\n"),
    })
    artifacts = _scan_files(found)
    services = _services(artifacts)
    assert services["order-svc"] == ["orders"] and services["orders"] == []
    assert _log_sources(artifacts, "orders", "/orders/{id}") == {
        "order-svc GET /orders/{id}": {"code": True, "spec": False, "log": True}}
    assert _log_sources(artifacts, "orders", "/invoices/{id}") == {
        "orders GET /invoices/{id}": {"code": True, "spec": False, "log": True}}


def test_two_node_services_sharing_a_name_take_their_own_logs():
    # catalog runs as OTEL_SERVICE_NAME catalog-svc (Compose key catalog); another package is named catalog
    from .ir_baseline_harness import files
    found = files("link_rules_shop")
    found["docker-compose.yml"] = found["docker-compose.yml"].replace(
        "  catalog:\n    build: ./catalog\n",
        "  catalog:\n    build: ./catalog\n    environment:\n      OTEL_SERVICE_NAME: catalog-svc\n")
    found.update({
        "catalog-v1/package.json": '{"name": "catalog", "main": "src/app.js", "dependencies": {"express": "^4.19.2"}}',
        "catalog-v1/src/app.js": ("const express = require('express');\nconst app = express();\n"
                                  "app.get('/old-items', (req, res) => res.json([]));\napp.listen(3000);\n"),
    })
    artifacts = _scan_files(found)
    services = _services(artifacts)
    assert services["catalog-svc"] == ["catalog"] and services["catalog"] == []
    assert _log_sources(artifacts, "catalog", "/featured") == {
        "catalog-svc GET /featured": {"code": True, "spec": False, "log": True}}
    assert _log_sources(artifacts, "catalog", "/old-items") == {
        "catalog GET /old-items": {"code": True, "spec": False, "log": True}}
