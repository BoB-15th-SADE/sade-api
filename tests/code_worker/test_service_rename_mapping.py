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

