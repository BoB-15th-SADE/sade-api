"""Decision 8 (a PHP service whose declared name another language's service already uses takes its folder path) seen
from the analysis-worker mapper, which joins code, spec and log services by name (mapping/names.py).

Current behaviour, pinned and not fixed (KNOWN_ISSUES 9): when the renamed PHP service's runtime logs carry the declared
name, they join the other service of that name and the PHP API shows up twice: code-only under the folder name and
log-only under the other service. Before decision 8 both code services were one `orders`, so code and log met.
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


def _sources(log_service: str) -> dict[str, dict]:
    artifacts = scan("name_clash_shop")
    inventory, _ = build_results(MappingInputs("run", code_inventory=artifacts["code_inventory.json"],
                                               code_flow=artifacts["code_flow.json"], log_inventory=_log(log_service)))
    return {f"{api['sade.service']} {api['http.request.method']} {api['sade.path_template']}": api["sade.sources"]
            for api in inventory["sade.apis"] if api["sade.path_template"] == "/invoices/{id}"}


def test_logs_under_the_declared_name_split_from_the_renamed_php_service():
    assert _sources("orders") == {
        "legacy-orders GET /invoices/{id}": {"code": True, "spec": False, "log": False},
        "orders GET /invoices/{id}": {"code": False, "spec": False, "log": True},
    }


def test_logs_under_the_folder_name_meet_the_renamed_php_service():
    assert _sources("legacy-orders") == {"legacy-orders GET /invoices/{id}": {"code": True, "spec": False, "log": True}}


def test_the_renamed_php_service_keeps_no_alias_for_its_declared_name():
    nodes = scan("name_clash_shop")["code_flow.json"]["nodes"].values()
    php = next(node for node in nodes if node.get("kind") == "service" and node["name"] == "legacy-orders")
    assert "aliases" not in php
