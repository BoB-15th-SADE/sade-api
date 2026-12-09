"""Mapping keeps one asset while attributing its evidence to exact deployment inputs."""
from dataclasses import replace

from sade_analysis_worker.log_analysis import aggregate
from sade_analysis_worker.mapping import MappingInputs, SpecUpload, build_results

CODE = "staging.code_inventory:source"
SPEC = "staging.openapi_spec:official"
LOG = "staging.log_inventory:events"


def _inputs():
    route = {"method": "GET", "path": "/v1/records"}
    api = {**route, "service": {"name": "service"}, "fields": {},
           "code": {"file": "main.py", "line": 3, "handler": "records"}}
    code = {"scan": {"id": "scan", "issues": []}, "repo": {}, "apis": [api]}
    flow = {"nodes": {"s": {"kind": "service", "name": "service"}},
            "edges": [{"kind": "database_access", "resolution": "unresolved", "from": "s", "to": None,
                       "entry_api": route, "database": {"operation": "read", "tables": [{"name": "records"}]},
                       "evidence": [{"file": "main.py", "line": 4}]}]}
    events = []
    for env, calls, last in [("north", 2, "04.001"), ("south", 1, "08.002")]:
        ts = "2026-12-09 00:00:" + last
        events.append({"service": "ledger", "environment": env, "method": "GET", "path": "/v1/records",
                       "calls": calls, "status": "200", "first_seen": ts, "last_seen": ts})
    logs = aggregate.inventory("logs", {}, events)
    scope = {"service": "ledger", "code_service": "service", "code_input_ref": CODE,
             "registered_routes": [route], "deployment_ref": "verified-routes",
             "observation": {"log_input_ref": LOG, "complete": True, "minimum_seconds": 75,
                             "start": "2026-12-09T00:00:00Z", "end": "2026-12-09T00:02:00Z"}}
    scopes = [{**scope, "environment": "north", "official_spec_ref": SPEC, "official_path_prefix": "/v1"},
              {**scope, "environment": "south"}]
    doc = {"openapi": "3.1.0", "info": {"title": "ledger", "version": "1"},
           "paths": {"/v1/records": {"get": {"responses": {}}}}}
    return MappingInputs("run", code_inventory=code, code_flow=flow, code_input_ref=CODE,
                         spec_uploads=[SpecUpload("ledger", doc, input_ref=SPEC)], log_inventory=logs,
                         log_input_ref=LOG, settings={"deployment_scopes": scopes})


def test_deployment_binding_preserves_asset_and_db_reference_and_scopes_counts():
    inventory, flow = build_results(_inputs())
    row, = inventory["sade.apis"]
    assert row["sade.api_key"] == "ledger:GET:/v1/records"
    assert row["sade.sources"] == {"code": True, "spec": True, "log": True}
    assert row["sade.code"]["db_access"][0]["tables"][0]["name"] == "records"
    assert any(n["id"] == "svc:ledger" for n in flow["nodes"])
    north, south = row["sade.deployment_evidence"]
    assert north["official"] is True and south["official"] is None
    assert north["deployed"] is south["deployed"] is True
    assert north["code_input_ref"] == south["code_input_ref"] == CODE
    assert (north["usage"]["calls"], north["usage"]["last_seen"]) == (2, "2026-12-09T00:00:04.001000Z")
    assert (south["usage"]["calls"], south["usage"]["last_seen"]) == (1, "2026-12-09T00:00:08.002000Z")


def test_stale_code_and_spec_references_do_not_match():
    inputs = _inputs()
    inventory, _ = build_results(replace(inputs, code_input_ref="another-scan",
        spec_uploads=[replace(inputs.spec_uploads[0], input_ref="another-spec")]))
    rows = {r["sade.service"]: r for r in inventory["sade.apis"]}
    assert set(rows) == {"service", "ledger"}
    assert rows["ledger"]["sade.sources"]["code"] is False
    assert all(r["official"] is None and "code_input_ref" not in r for r in rows["ledger"]["sade.deployment_evidence"])


def test_missing_scope_and_missing_service_never_create_zero():
    inputs = _inputs()
    api, = inputs.log_inventory["sade.apis"]
    del api["sade.environment_usage"]["south"]
    row, = build_results(inputs)[0]["sade.apis"]
    assert row["sade.deployment_evidence"][1]["usage"]["calls"] is None
    assert row["sade.state_scope_incomplete"] is True

    inputs.log_inventory.update({"sade.apis": [], "sade.unassigned_routes": [
        {"method": "GET", "path_template": "/v1/records"}]})
    row, = build_results(inputs)[0]["sade.apis"]
    assert all(r["usage"]["calls"] is None and r["zombie"] is None for r in row["sade.deployment_evidence"])


def test_stale_observation_and_partial_capture_have_no_negative_count():
    inputs = _inputs()
    inputs.log_inventory["sade.apis"] = []
    north, south = inputs.settings["deployment_scopes"]
    north["observation"] = {**north["observation"], "log_input_ref": "another-log"}
    south["observation"] = {**south["observation"], "complete": False}
    row, = build_results(inputs)[0]["sade.apis"]
    north, south = row["sade.deployment_evidence"]
    assert north["observation"] is None
    assert south["observation"]["complete"] is False
    assert north["usage"]["calls"] is south["usage"]["calls"] is None


def test_empty_legacy_inventory_cannot_attest_to_any_scoped_zero():
    inputs = replace(_inputs(), log_inventory={"sade.apis": []})
    row, = build_results(inputs)[0]["sade.apis"]
    for env in row["sade.deployment_evidence"]:
        assert env["observation"] is None
        assert env["usage"]["calls"] is env["zombie"] is None


def test_configuration_is_not_deployed_and_unconfirmed_environments_are_retained():
    inputs = _inputs()
    api, = inputs.code_inventory["apis"]
    api["exposure"] = {"urls": [{"path": "/v1", "route_status": "configuration", "env": "dev"}]}
    api["code"]["environments"] = {"dev": "unconfirmed", "test": "not_registered"}
    row, = build_results(inputs)[0]["sade.apis"]
    states = {env["environment"]: env["deployed"] for env in row["sade.deployment_evidence"]}
    assert states == {"north": True, "south": True, "dev": None, "test": False}
