"""One test per mapping rule, on small inline inputs (mapping_rules.md chapter numbers in names)."""

import dataclasses

import pytest

from sade_analysis_worker.mapping import MappingInputs, MappingRetryableError, SpecUpload, build_results


def test_multiscan_service_collision_includes_nodes_without_apis():
    def code(scan):
        return MappingInputs('run', code_inventory={'scan': {'id': scan}, 'apis': []},
            code_flow={'scan': {'id': scan}, 'nodes': {'gateway': {'kind': 'service', 'name': 'gateway'}}, 'edges': []})
    inv, flow = build_results(MappingInputs('run', code_bundles=(code('scan-a'), code('scan-b'))))
    warning = inv['sade.service_name_collisions'][0]
    assert warning['name'] == 'gateway' and len(warning['scopes']) == 2
    scoped = {item['service'] for item in warning['scopes']}
    assert len(scoped) == 2
    assert scoped == {service['sade.service'] for service in inv['sade.services']}
    assert all(service['sade.service_name_collisions'] == [warning] for service in inv['sade.services'])
    assert {f'svc:{name}' for name in scoped} <= {node['id'] for node in flow['nodes']}
    assert flow['sade.service_name_collisions'] == inv['sade.service_name_collisions']

WINDOW = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}
NO_FIELDS = {"request": {"parameters": [], "body": {"state": "absent"}}, "responses": [{"status_code": "200", "headers": [], "body": {"state": "absent"}}]}


def code_api(service, method, path, fields=None, access=()):
    return {
        "service": {"name": service},
        "method": method,
        "path": path,
        "fields": fields or NO_FIELDS,
        "code": {"file": "A.java", "line": 1, "handler": "A.h", "access": None if access is None else list(access)},
    }


def inventory(*apis, status="completed", issues=(), defs=None):
    doc = {"schema_version": "1.0.0", "scan": {"id": "s1", "status": status, "issues": list(issues)}, "repo": {"name": "r", "commit": "c"}, "apis": list(apis)}
    if defs:
        doc["$defs"] = defs
    return doc


def log_api(service, method, template, calls=1, status_counts=None, **extra):
    return {
        "sade.service": service,
        "http.request.method": method,
        "sade.path_template": template,
        "sade.calls": calls,
        "sade.status_counts": status_counts or {"200": calls},
        "sade.first_seen": "2026-11-01T01:00:00Z",
        "sade.last_seen": "2026-11-01T02:00:00Z",
        **extra,
    }


def logs(*apis):
    return {"sade.window": WINDOW, "sade.apis": list(apis)}


def spec(paths, **extra):
    return {"openapi": "3.1.0", "info": {"title": "x", "version": "1"}, "paths": paths, **extra}


def generated(service, servers=None, paths=None):
    doc = {"openapi": "3.1.0", "info": {"title": service, "version": "s1"}, "paths": paths or {}}
    if servers is not None:
        doc["servers"] = [{"url": url} for url in servers]
    return doc


def run(count=None, **kwargs):
    return build_results(MappingInputs(run_id="r", **kwargs), count)


def apis(inventory_result):
    return {api["sade.api_key"]: api for api in inventory_result["sade.apis"]}


def test_application_log_aggregation_preserves_calls_until_the_mapper_classifies_them():
    from sade_analysis_worker.log_analysis import aggregate
    events = [dict(service="web", method="GET", path=path, status=status, calls=calls,
                   first_seen="2026-11-01 00:00:00", last_seen="2026-11-01 00:01:00")
              for path, status, calls in [("/member/login.jsp", "404", 5), ("/absent.php", "404", 7),
                                          ("/assets/site.css", "200", 6), ("/missing", "404", 2)]]
    aggregated = aggregate.inventory("test", WINDOW, events)
    inv, _ = run(code_inventory=inventory(code_api("web", "GET", "/member/login.jsp")), log_inventory=aggregated)
    rows = {r["sade.path_template"]: r for r in inv["sade.apis"]}
    assert sum(r["sade.usage"]["calls"] for r in rows.values()) == 20
    assert rows["/member/login.jsp"]["sade.usage"]["status_counts"] == {"404": 5}
    assert "sade.observation_reason" not in rows["/member/login.jsp"]
    assert rows["/absent.php"]["sade.observation_reason"] == "scanner_probe"
    assert rows["/assets/site.css"]["sade.observation_reason"] == "static_file"


def test_unregistered_error_only_requests_are_separate_from_registered_calls():
    service = "catalog"
    def observed(method, path, calls=1, statuses=None):
        return log_api(service, method, path, calls, statuses or {"404": calls})

    inv, _ = run(code_inventory=inventory(code_api(service, "GET", "/items/{id}")),
        spec_uploads=[SpecUpload(service, spec({"/spec-only": {"get": {"responses": {}}}}))],
        settings={"deployment_scopes": [{"service": service, "environment": "prod", "deployment_ref": "verified",
            "registered_routes": [{"method": "GET", "path": "/deployed/{slug}"}]}]},
        log_inventory=logs(observed("GET", "/items/123"), observed("PUT", "/items/123", 1, {"405": 1}),
            observed("GET", "/spec-only"), observed("GET", "/deployed/example"),
            observed("GET", "/missing", 3, {"404": 2, "405": 1}),
            observed("GET", "/mixed", 2, {"200": 1, "404": 1}), observed("GET", "/partial", 2, {"404": 1})))
    rows = {(r["http.request.method"], r["sade.path_template"]): r for r in inv["sade.apis"]}
    other = [r for r in rows.values() if r.get("sade.observation_reason")]
    assert len(other) == 2 and {r["http.request.method"] for r in other} == {"PUT", "GET"}
    assert {r["http.request.method"]: r["sade.observation_reason"] for r in other} == {"GET": "only_404_405", "PUT": "unsupported_method"}
    assert rows["GET", "/missing"]["sade.usage"]["calls"] == 3
    for path in ("/items/{id}", "/spec-only", "/deployed/{slug}", "/mixed", "/partial"):
        assert "sade.observation_reason" not in rows["GET", path]
    assert rows["GET", "/items/{id}"]["sade.usage"]["status_counts"] == {"404": 1}
    assert rows["GET", "/spec-only"]["sade.usage"]["reason"] == "route_not_found"
    assert rows["GET", "/spec-only"]["sade.state_value"] is None

    inv, _ = run(code_inventory=inventory(code_api(service, "GET", "/catalog/{slug}")),
        log_inventory=logs(observed("PUT", "/catalog/blue-widget", 1, {"405": 1}),
                           observed("GET", "/v3/api-docs", 1, {"200": 1})))
    reasons = {r["sade.path_template"]: r.get("sade.observation_reason") for r in inv["sade.apis"]}
    assert reasons["/catalog/blue-widget"] == "unsupported_method"
    assert reasons["/v3/api-docs"] == "framework_doc"


def test_colliding_code_apis_keep_repository_provenance_and_unscoped_logs_separate():
    def bundle(repo_name, scan):
        fields = {"request": {"parameters": [], "body": {"state": "absent"}},
                  "responses": [{"status_code": "200", "headers": [], "body": {"content": [{
                      "media_type": "application/json", "schema": {"type": "object", "properties": {"email": {"type": "string"}}}}]}}]}
        doc = inventory(code_api("shop-api", "GET", "/health", fields))
        doc["scan"]["id"] = scan
        doc["repo"] = {"name": repo_name, "url": f"https://github.example/{repo_name}", "commit": "abc"}
        flow = {"scan": {"id": scan}, "repo": doc["repo"],
                "nodes": {"gw": {"kind": "service", "name": "nginx"},
                          "app": {"kind": "service", "name": "shop-api",
                                  "aliases": [{"name": "shop-api", "kind": "otel_service_name"}] if scan == "scan-a" else []}},
                "edges": [{"kind": "route", "from": "gw", "to": "app", "resolution": "resolved",
                           "basis": "route_rule", "route": {"match": {"kind": "prefix", "path": "/health", "methods": ["GET"]},
                                                          "rewrite": {"kind": "identity"}}}]}
        sensitive = [{"service": "shop-api", "method": "GET", "path": "/health", "direction": "response",
                      "part": "body", "field_path": ["email"], "status_code": "200", "mime_type": "application/json",
                      "labels": ["email"], "field_matched": True}]
        return MappingInputs("r", code_inventory=doc, code_flow=flow, code_sensitive=sensitive,
                             generated_specs=(generated("shop-api", paths={"/health": {"get": {"summary": repo_name,
                                                                                                     "responses": {"200": {"description": "OK"}}}}}),))

    first, second = bundle("team/shop-a", "scan-a"), bundle("team/shop-b", "scan-b")
    inputs = MappingInputs("r", code_bundles=(first, second),
                           log_inventory=logs(log_api("shop-api", "GET", "/health", calls=4)))
    result, graph = build_results(inputs)
    code_apis = [api for api in result["sade.apis"] if api["sade.sources"]["code"]]
    assert len(code_apis) == 2 and len({api["sade.api_key"] for api in code_apis}) == 2
    assert {api["sade.code"]["repo"] for api in code_apis} == {"team/shop-a", "team/shop-b"}
    assert {api["sade.summary"] for api in code_apis} == {"team/shop-a", "team/shop-b"}
    assert all(api["sade.sensitive_labels"] == ["email"] for api in code_apis)
    assert all(api["sade.usage"]["calls"] == 0 for api in code_apis)
    assert apis(result)["shop-api:GET:/health"]["sade.usage"]["calls"] == 4
    for warning in result['sade.service_name_collisions']:
        affected = {warning['name'], *(scope['service'] for scope in warning['scopes'])}
        assert {service['sade.service'] for service in result['sade.services']
                if warning in service.get('sade.service_name_collisions', [])} == (
                    affected & {service['sade.service'] for service in result['sade.services']})
    assert len([edge for edge in graph["edges"] if edge["kind"] == "route"]) == 2
    assert len({node["id"] for node in graph["nodes"] if node["type"] == "service"}) == 5
    assert first.code_inventory["apis"][0]["service"]["name"] == "shop-api"  # source documents are untouched
    reversed_result, reversed_graph = build_results(dataclasses.replace(inputs, code_bundles=(second, first)))
    assert {api["sade.api_key"] for api in reversed_result["sade.apis"]} == {api["sade.api_key"] for api in result["sade.apis"]}
    assert {node["id"] for node in reversed_graph["nodes"]} == {node["id"] for node in graph["nodes"]}


def test_non_uri_versions_keep_distinct_selectors_on_one_inventory_asset():
    rows = []
    for version in ("alpha", "beta"):
        row = code_api("store", "GET", "/items")
        row["code"]["request_versions"] = [
            {"kind": "header", "header": "X-Edition", "key": None, "value": version, "state": "exact",
             "file": "items.ts", "line": 5, "handler": version}
        ]
        rows.append(row)
    mapped, _ = run(code_inventory=inventory(*rows))
    assert list(apis(mapped)) == ["store:GET:/items"]
    versions = mapped["sade.apis"][0]["sade.code"]["request_versions"]
    assert {selector["value"] for selector in versions} == {"alpha", "beta"}


def test_code_provenance_stays_with_its_api():
    payment = code_api("shop", "POST", "/payments")
    payment["code"].update({
        "owner_candidates": [{"handle": "@team/payments", "source_file": ".github/CODEOWNERS",
                              "pattern": "/payments/", "line": 3}],
        "first_change": {"author_login": "alice", "commit": "a" * 40, "at": "2024-01-01T00:00:00Z"},
        "last_change": {"author_login": "bob", "commit": "b" * 40, "at": "2024-02-01T00:00:00Z"},
    })
    orders = code_api("shop", "GET", "/orders")
    orders["code"].update({"owner_candidates": [], "first_change": None, "last_change": None})

    result, _ = run(code_inventory=inventory(payment, orders))
    mapped = apis(result)
    payment_code = mapped["shop:POST:/payments"]["sade.code"]
    assert payment_code["owner_candidates"] == payment["code"]["owner_candidates"]
    assert payment_code["first_change"] == payment["code"]["first_change"]
    assert payment_code["last_change"] == payment["code"]["last_change"]
    assert mapped["shop:GET:/orders"]["sade.code"]["owner_candidates"] == []
    assert mapped["shop:GET:/orders"]["sade.code"]["first_change"] is None
    assert mapped["shop:GET:/orders"]["sade.code"]["last_change"] is None


def test_log_query_names_mark_declared_and_log_only_fields_without_mismatch():
    declared = {"request": {"parameters": [{"in": "query", "name": "page", "schema": {"type": "integer"}}],
                            "body": {"state": "absent"}}, "responses": []}
    inv, _ = run(code_inventory=inventory(code_api("shop", "GET", "/items", declared)),
                 log_inventory=logs(log_api("shop", "GET", "/items",
                                            **{"sade.query_parameters": ["page", "sort"]})))
    api = apis(inv)["shop:GET:/items"]
    fields = {f["name"]: f for f in api["sade.fields"]}
    assert fields["page"]["in"] == {"code": True, "spec": False, "log": True}
    assert fields["sort"]["in"] == {"code": False, "spec": False, "log": True}
    assert fields["sort"]["type"] == "unknown"
    assert api["sade.mismatch"] is None


# ---- chapter 2: service names -------------------------------------------------------------------


def test_2_alias_joins_services_and_code_name_wins():
    inv, _ = run(
        code_inventory=inventory(code_api("order-service", "GET", "/a")),
        log_inventory=logs(log_api("order", "GET", "/a")),
        settings={"service_aliases": [{"alias": "order", "service": "order-service"}]},
    )
    assert list(apis(inv)) == ["order-service:GET:/a"]
    assert apis(inv)["order-service:GET:/a"]["sade.sources"] == {"code": True, "spec": False, "log": True}


def test_2_no_guessing_without_alias():
    inv, _ = run(code_inventory=inventory(code_api("order-service", "GET", "/a")), log_inventory=logs(log_api("Order-Service", "GET", "/a")))
    assert sorted(apis(inv)) == ["Order-Service:GET:/a", "order-service:GET:/a"]


def test_2_spec_name_used_when_no_code():
    inv, _ = run(
        spec_uploads=[SpecUpload("users", spec({"/u": {"get": {"responses": {"200": {"description": ""}}}}}))],
        log_inventory=logs(log_api("user-svc", "GET", "/u")),
        settings={"service_aliases": [{"alias": "user-svc", "service": "users"}]},
    )
    assert list(apis(inv)) == ["users:GET:/u"]


# ---- chapter 3: API identity, context-path, attaching logs -------------------------------------


def stats(calls, status_counts=None, first="2026-11-01T01:00:00Z", last="2026-11-01T02:00:00Z"):
    return {"calls": calls, "status_counts": status_counts or {"200": calls}, "first_seen": first, "last_seen": last}


def test_3_fixed_and_param_paths_are_split_by_exact_and_other():
    def count(*, service, method, path_key, exact_paths, window):
        assert (service, method, path_key, exact_paths, window) == ("s", "GET", "/reports/{}", ["/reports/2024"], WINDOW)
        return {"exact": {"/reports/2024": stats(2)}, "other": stats(1, {"500": 1}, last="2026-11-01T09:00:00Z")}

    inv, _ = run(
        count,
        code_inventory=inventory(code_api("s", "GET", "/reports/2024"), code_api("s", "GET", "/reports/{year}")),
        log_inventory=logs(log_api("s", "GET", "/reports/{}", calls=3)),
    )
    found = apis(inv)
    assert found["s:GET:/reports/2024"]["sade.usage"]["calls"] == 2
    assert found["s:GET:/reports/{}"]["sade.usage"]["calls"] == 1
    assert found["s:GET:/reports/{}"]["sade.usage"]["status_counts"] == {"500": 1}
    assert found["s:GET:/reports/{}"]["sade.usage"]["last_seen"] == "2026-11-01T09:00:00Z"


def test_3_remainder_without_param_api_becomes_log_only():
    def count(*, exact_paths, **_):
        assert exact_paths == ["/reports/2023", "/reports/2024"]
        return {"exact": {"/reports/2024": stats(2)}, "other": stats(1)}

    inv, _ = run(
        count,
        code_inventory=inventory(code_api("s", "GET", "/reports/2024"), code_api("s", "GET", "/reports/2023")),
        log_inventory=logs(log_api("s", "GET", "/reports/{}", calls=3)),
    )
    found = apis(inv)
    assert found["s:GET:/reports/2024"]["sade.usage"]["calls"] == 2
    assert found["s:GET:/reports/2023"]["sade.usage"]["calls"] == 0
    assert found["s:GET:/reports/{}"]["sade.sources"] == {"code": False, "spec": False, "log": True}
    assert found["s:GET:/reports/{}"]["sade.usage"]["calls"] == 1


def test_3_exact_paths_are_sent_in_log_shape_before_gateway_rewrite():
    def count(*, service, path_key, exact_paths, **_):
        assert (service, path_key, exact_paths) == ("s", "/api/users/{}", ["/api/users/0"])
        return {"exact": {"/api/users/0": stats(3)}, "other": stats(7)}

    inv, _ = run(
        count,
        code_inventory=inventory(code_api("s", "GET", "/users/0"), code_api("s", "GET", "/users/{id}"), code_api("s", "GET", "/users/me")),
        log_inventory=logs(log_api("s", "GET", "/api/users/{}", calls=10), log_api("s", "GET", "/api/users/me", calls=4)),
        settings={"gateway_rules": [{"prefix": "/api/users", "service": "s", "rewrite_to": "/users"}]},
    )
    found = apis(inv)
    assert [found[k]["sade.usage"]["calls"] for k in ("s:GET:/users/0", "s:GET:/users/{}", "s:GET:/users/me")] == [3, 7, 4]


def test_3_count_failure_stops_mapping():
    def count(**_):
        raise TimeoutError("clickhouse")

    with pytest.raises(MappingRetryableError):
        run(count, code_inventory=inventory(code_api("s", "GET", "/r/1"), code_api("s", "GET", "/r/{n}")), log_inventory=logs(log_api("s", "GET", "/r/{}")))


def test_3_trailing_slash_is_one_api():
    inv, _ = run(
        code_inventory=inventory(code_api("order", "GET", "/api/orders"), code_api("order", "POST", "/api/carts/")),
        spec_uploads=[SpecUpload("order", spec({"/api/carts": {"post": {}}}), None)],
        log_inventory=logs(log_api("order", "GET", "/api/orders/", calls=3), log_api("order", "GET", "/api/orders", calls=2)),
    )
    found = apis(inv)
    assert set(found) == {"order:GET:/api/orders", "order:POST:/api/carts"}
    orders = found["order:GET:/api/orders"]
    assert orders["sade.sources"] == {"code": True, "spec": False, "log": True}
    assert orders["sade.usage"]["calls"] == 5
    assert orders["sade.path_template"] == "/api/orders"
    carts = found["order:POST:/api/carts"]
    assert carts["sade.sources"] == {"code": True, "spec": True, "log": False}
    assert carts["sade.path_template"] == "/api/carts/"  # the template keeps the code's own spelling


def test_3_log_only_trailing_slash_is_one_api_and_root_stays():
    inv, _ = run(log_inventory=logs(log_api("order", "GET", "/x/", calls=1), log_api("order", "GET", "/x", calls=4), log_api("order", "GET", "/")))
    found = apis(inv)
    assert set(found) == {"order:GET:/x", "order:GET:/"}
    assert found["order:GET:/x"]["sade.usage"]["calls"] == 5


def test_3_trailing_slash_rows_are_split_once():
    asked = []

    def count(**kwargs):
        asked.append(kwargs)
        return {"exact": {"/reports/2024": {"calls": 4, "status_counts": {"200": 4}, "first_seen": "2026-11-01T01:00:00Z", "last_seen": "2026-11-01T02:00:00Z"}},
                "other": {"calls": 3, "status_counts": {"200": 3}, "first_seen": "2026-11-01T01:00:00Z", "last_seen": "2026-11-01T02:00:00Z"}}

    inv, _ = run(
        count,
        code_inventory=inventory(code_api("order", "GET", "/reports/2024"), code_api("order", "GET", "/reports/{year}")),
        log_inventory=logs(log_api("order", "GET", "/reports/{id}", calls=5), log_api("order", "GET", "/reports/{id}/", calls=2)),
    )
    assert [(c["path_key"], c["exact_paths"]) for c in asked] == [("/reports/{}", ["/reports/2024"])]
    found = apis(inv)
    assert found["order:GET:/reports/2024"]["sade.usage"]["calls"] == 4
    assert found["order:GET:/reports/{}"]["sade.usage"]["calls"] == 3


def test_3_case_counts_by_default():
    inv, _ = run(
        code_inventory=inventory(code_api("order", "GET", "/api/Orders")),
        log_inventory=logs(log_api("order", "GET", "/api/orders")),
    )
    assert set(apis(inv)) == {"order:GET:/api/Orders", "order:GET:/api/orders"}


@pytest.mark.parametrize("setting", ["order", "pay, order", "*"])
def test_3_case_is_ignored_for_services_named_in_the_environment(monkeypatch, setting):
    monkeypatch.setenv("SADE_PATH_CASE_INSENSITIVE_SERVICES", setting)
    inv, _ = run(
        code_inventory=inventory(code_api("order", "GET", "/api/Orders/{id}"), code_api("other", "GET", "/A")),
        spec_uploads=[SpecUpload("order", spec({"/API/orders/{orderId}": {"get": {}}}), None)],
        log_inventory=logs(log_api("order", "GET", "/api/orders/{id}", calls=2), log_api("order", "GET", "/api/ORDERS/{id}", calls=1),
                           log_api("other", "GET", "/a")),
    )
    found = apis(inv)
    order = found["order:GET:/api/Orders/{}"]  # the code's spelling names the API
    assert order["sade.sources"] == {"code": True, "spec": True, "log": True}
    assert order["sade.usage"]["calls"] == 3
    assert [key for key in found if key.startswith("order:")] == ["order:GET:/api/Orders/{}"]
    assert ("other:GET:/a" in found) == (setting != "*")  # a service that is not named still compares case


def test_3_single_match_needs_no_count_call():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/r/{n}")), log_inventory=logs(log_api("s", "GET", "/r/42")))
    assert apis(inv)["s:GET:/r/{}"]["sade.usage"]["calls"] == 1


def test_next_catch_all_matches_zero_or_many_segments_only_for_the_declared_route():
    optional = code_api("web", "GET", "/files/{path}")
    required = code_api("web", "GET", "/docs/{path}")
    for row, mode in ((optional, "optional"), (required, "required")):
        row["code"]["next_route"] = {"catch_all": mode}
    mapped, _ = run(code_inventory=inventory(optional, required, code_api("web", "GET", "/files/help")),
                    log_inventory=logs(log_api("web", "GET", "/files", 2), log_api("web", "GET", "/files/a/b", 3),
                                       log_api("web", "GET", "/files/help", 1), log_api("web", "GET", "/docs", 4),
                                       log_api("web", "GET", "/docs/v1/intro", 5)))
    found = apis(mapped)
    assert found["web:GET:/files/{}"]["sade.usage"]["calls"] == 5
    assert found["web:GET:/files/{}"]["sade.usage"]["last_seen"] == "2026-11-01T02:00:00Z"
    assert found["web:GET:/files/help"]["sade.usage"]["calls"] == 1
    assert not found["web:GET:/docs"]["sade.sources"]["code"]
    assert found["web:GET:/docs/{}"]["sade.usage"]["calls"] == 5


@pytest.mark.parametrize("path", ["/api/books/chapters", "/api/{}/chapters"])
def test_next_nested_dynamic_route_beats_general_catch_all(path):
    broad = code_api("web", "GET", "/api/{rest}")
    nested = code_api("web", "GET", "/api/{category}/{rest}")
    for row in (broad, nested):
        row["code"]["next_route"] = {"catch_all": "required"}
    mapped, _ = run(code_inventory=inventory(broad, nested),
                      log_inventory=logs(log_api("web", "GET", path, 3)))
    found = apis(mapped)
    assert found["web:GET:/api/{}/{}"]["sade.usage"]["calls"] == 3
    assert found["web:GET:/api/{}/{}"]["sade.usage"]["last_seen"] == "2026-11-01T02:00:00Z"


def test_next_selects_path_before_method_and_leaves_automatic_methods_separate():
    def route(method, path, **meta):
        api = code_api("web", method, path)
        api["code"]["next_route"] = {"router": "pages", **meta}
        return api

    mapped, _ = run(code_inventory=inventory(route("GET", "/api/{rest}", catch_all="required"),
                        route("GET", "/api/{name}"), route("GET", "/api/help"), route("HEAD", "/api/help"),
                        route("OPTIONS", "/api/help"), route("POST", "/api/post"), route("*", "/api/sdk", method_resolved=False)),
                    log_inventory=logs(*(log_api("web", method, path, 1) for method, path in [
                        ("GET", "/api/foo"), ("GET", "/api/foo/bar"), ("GET", "/api/help"), ("HEAD", "/api/help"),
                        ("OPTIONS", "/api/help"), ("HEAD", "/api/foo"), ("GET", "/api/post"), ("GET", "/api/sdk")])))
    found = apis(mapped)
    for key in ("GET:/api/{}", "GET:/api/{...}", "GET:/api/help", "HEAD:/api/help", "OPTIONS:/api/help"):
        assert found["web:" + key]["sade.usage"]["calls"] == 1
    for key in ("HEAD:/api/foo", "GET:/api/post", "GET:/api/sdk"):
        assert not found["web:" + key]["sade.sources"]["code"]
    assert found["web:*:/api/sdk"]["sade.usage"]["calls"] == 0


def test_3_plain_log_value_joins_the_declared_param():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/products/{slug}")),
        log_inventory=logs(log_api("s", "GET", "/products/iphone-15", calls=2), log_api("s", "GET", "/products/galaxy", calls=3)),
    )
    found = apis(inv)
    assert sorted(found) == ["s:GET:/products/{}"]
    assert found["s:GET:/products/{}"]["sade.sources"] == {"code": True, "spec": False, "log": True}
    assert found["s:GET:/products/{}"]["sade.usage"]["calls"] == 5


def test_3_fixed_path_wins_over_param_for_a_plain_log_value():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/products/new"), code_api("s", "GET", "/products/{slug}")),
        log_inventory=logs(log_api("s", "GET", "/products/new", calls=4), log_api("s", "GET", "/products/iphone-15", calls=1)),
    )  # no count function: nothing has to be split by exact path
    found = apis(inv)
    assert sorted(found) == ["s:GET:/products/new", "s:GET:/products/{}"]
    assert found["s:GET:/products/new"]["sade.usage"]["calls"] == 4
    assert found["s:GET:/products/{}"]["sade.usage"]["calls"] == 1


def test_3_closest_declared_path_takes_a_plain_log_value():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/{a}/{b}"), code_api("s", "GET", "/shop/{b}"), code_api("s", "GET", "/{a}/detail"),
                                 code_api("s", "*", "/shop/iphone")),
        log_inventory=logs(log_api("s", "GET", "/shop/galaxy"), log_api("s", "GET", "/brand/detail"), log_api("s", "GET", "/shop/detail"),
                           log_api("s", "GET", "/x/y"), log_api("s", "GET", "/shop/iphone"), log_api("s", "POST", "/shop/galaxy")),
    )
    calls = {key: api["sade.usage"]["calls"] for key, api in apis(inv).items()}
    assert calls == {
        "s:*:/shop/iphone": 1,  # a fixed path of any method before a parameter of the same method
        "s:GET:/shop/{}": 2,  # /shop/galaxy, and /shop/detail: the fixed segment further left wins
        "s:GET:/{}/detail": 1,
        "s:GET:/{}/{}": 0,  # no fixed segment: never takes a plain value (11-11)
        "s:GET:/x/y": 1,
        "s:POST:/shop/galaxy": 1,  # another method: stays log-only
    }


def test_3_param_only_path_does_not_take_a_plain_log_value():
    # A route of only {param}s would swallow probes; they stay log-only and show as Shadow (11-11).
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/{slug}")),
        log_inventory=logs(log_api("s", "GET", "/admin", calls=2), log_api("s", "GET", "/actuator", calls=1)),
    )
    found = apis(inv)
    assert sorted(found) == ["s:GET:/actuator", "s:GET:/admin", "s:GET:/{}"]
    assert found["s:GET:/admin"]["sade.status"] == "shadow" and found["s:GET:/admin"]["sade.usage"]["calls"] == 2
    assert found["s:GET:/{}"]["sade.sources"]["log"] is False


FAILED_LANGUAGE = {"code": "LANGUAGE_ANALYSIS_FAILED", "at": "/repo",
                   "detail": "The PHP analysis failed and its APIs and calls are missing from this result: ValueError: x"}


def test_a_log_only_api_of_a_repository_whose_language_analysis_failed_is_not_shadow():
    # Spring code (orders) is listed; the PHP analysis of the same repository failed, so its services are unknown
    inv, _ = run(
        code_inventory=inventory(code_api("orders", "GET", "/orders"), status="partial", issues=[FAILED_LANGUAGE]),
        log_inventory=logs(log_api("orders", "GET", "/orders"), log_api("orders", "GET", "/admin", calls=2),
                           log_api("billing", "GET", "/bills", calls=4)),
        spec_uploads=[SpecUpload("billing", spec({"/health": {"get": {"responses": {"200": {"description": "ok"}}}}}))],
    )
    found = apis(inv)
    for key, calls in (("orders:GET:/admin", 2), ("billing:GET:/bills", 4)):
        assert found[key]["sade.status"] == "unknown", key
        assert found[key]["sade.usage"]["reason"] == "ok" and found[key]["sade.usage"]["calls"] == calls
        assert found[key]["sade.usage"]["undetermined"] == "language_analysis_failed"
    assert found["orders:GET:/orders"]["sade.usage"].get("undetermined") is None
    # without the failure the same logs are Shadow, with no marker
    inv, _ = run(code_inventory=inventory(code_api("orders", "GET", "/orders")),
                 log_inventory=logs(log_api("orders", "GET", "/admin", calls=2)))
    assert apis(inv)["orders:GET:/admin"]["sade.status"] == "shadow"
    assert apis(inv)["orders:GET:/admin"]["sade.usage"].get("undetermined") is None


def test_3_two_params_only_path_does_not_take_plain_log_values():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/{a}/{b}")), log_inventory=logs(log_api("s", "GET", "/x/y")))
    found = apis(inv)
    assert sorted(found) == ["s:GET:/x/y", "s:GET:/{}/{}"]
    assert found["s:GET:/x/y"]["sade.status"] == "shadow"


def test_3_param_only_path_still_takes_an_id_shaped_log_value():
    # The 11-06 rule is unchanged: log analysis already wrote an ID-looking value as {}, which meets any {}.
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/{slug}")), log_inventory=logs(log_api("s", "GET", "/{id}", calls=3)))
    found = apis(inv)
    assert sorted(found) == ["s:GET:/{}"] and found["s:GET:/{}"]["sade.usage"]["calls"] == 3


def test_3_gateway_rewrite_to_a_fixed_path_wins_over_a_param_on_the_path_as_seen():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/{a}/{b}/{c}"), code_api("s", "GET", "/orders/list")),
        log_inventory=logs(log_api("s", "GET", "/api/orders/list")),
        settings={"gateway_rules": [{"prefix": "/api/", "service": "s", "rewrite_to": "/"}]},
    )
    assert apis(inv)["s:GET:/orders/list"]["sade.usage"]["calls"] == 1


def test_3_param_takes_one_segment_unless_the_environment_says_rest(monkeypatch):
    inputs = dict(code_inventory=inventory(code_api("s", "GET", "/files/{name}")), log_inventory=logs(log_api("s", "GET", "/files/a/b")))
    assert sorted(apis(run(**inputs)[0])) == ["s:GET:/files/a/b", "s:GET:/files/{}"]
    monkeypatch.setenv("SADE_PATH_LAST_PARAM_MATCHES_REST", "true")
    found = apis(run(**inputs)[0])
    assert sorted(found) == ["s:GET:/files/{}"] and found["s:GET:/files/{}"]["sade.usage"]["calls"] == 1


def test_3_log_id_tokens_match_declared_fixed_segment_or_param():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/orders/507f1f77bcf86cd799439011"), code_api("s", "GET", "/carts/{cartId}")),
        log_inventory=logs(log_api("s", "GET", "/orders/507f1f77bcf86cd799439011", calls=2), log_api("s", "GET", "/carts/abcDEF_ghiJKL-mnoPQR_stu1", calls=3)),
    )
    found = apis(inv)
    assert found["s:GET:/orders/507f1f77bcf86cd799439011"]["sade.usage"]["calls"] == 2
    assert found["s:GET:/carts/{}"]["sade.usage"]["calls"] == 3
    assert len(found) == 2


def test_3_null_method_or_path_is_skipped():
    inv, _ = run(code_inventory=inventory(code_api("s", None, "/a"), code_api("s", "GET", None)))
    assert inv["sade.apis"] == []


def test_3_star_method_takes_only_calls_without_exact_method():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "*", "/any"), code_api("s", "GET", "/any")),
        log_inventory=logs(log_api("s", "GET", "/any", calls=2), log_api("s", "POST", "/any", calls=5)),
    )
    found = apis(inv)
    assert found["s:GET:/any"]["sade.usage"]["calls"] == 2
    assert found["s:*:/any"]["sade.usage"]["calls"] == 5
    assert found["s:*:/any"]["http.request.method"] == "*"


def test_3_context_path_from_servers_matching_logs():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/orders")),
        generated_specs=[generated("s", ["http://h:8080/api", "https://h/shop/"])],
        log_inventory=logs(log_api("s", "GET", "/shop/orders")),
    )
    api = apis(inv)["s:GET:/shop/orders"]
    assert api["sade.path_template"] == "/shop/orders" and api["sade.usage"]["calls"] == 1


def test_3_context_path_first_server_without_logs_and_none_without_servers():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/o"), code_api("t", "GET", "/o")), generated_specs=[generated("s", ["http://h/api", "http://h/shop"]), generated("t")])
    assert sorted(apis(inv)) == ["s:GET:/api/o", "t:GET:/o"]


def test_3_customer_spec_gets_its_own_servers_path():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/orders")),
        generated_specs=[generated("s", ["http://h:8080/shop"])],
        spec_uploads=[SpecUpload("s", spec({"/orders": {"get": {"responses": {}}}}, servers=[{"url": "https://api.example.com/shop"}]))],
    )
    api = apis(inv)["s:GET:/shop/orders"]
    assert api["sade.sources"] == {"code": True, "spec": True, "log": False} and api["sade.status"] == "documented"


def test_3_settings_context_path_beats_spec_servers():
    inv, _ = run(
        spec_uploads=[SpecUpload("s", spec({"/o": {"get": {"responses": {}}}}, servers=[{"url": "https://h/v9"}]))],
        settings={"context_paths": [{"service": "s", "path": "/ctx/"}]},
    )
    assert list(apis(inv)) == ["s:GET:/ctx/o"] and apis(inv)["s:GET:/ctx/o"]["sade.path_template"] == "/ctx/o"


def test_3_settings_context_path_is_used():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/o")), settings={"context_paths": [{"service": "s", "path": "/ctx"}]})
    assert list(apis(inv)) == ["s:GET:/ctx/o"]


# ---- chapter 4: rewriting gateway log paths ----------------------------------------------------


def route_flow(rewrite, match=None):
    return {
        "scan": {"id": "s1"},
        "nodes": {"gw": {"kind": "service", "name": "gw"}, "svc": {"kind": "service", "name": "s"}},
        "edges": [
            {
                "from": "gw", "to": "svc", "kind": "route", "resolution": "resolved",
                "route": {"match": match or {"kind": "prefix", "path": "/front/", "methods": ["GET"]}, "rewrite": rewrite, "payload_passthrough": True, "edge": True},
            }
        ],
    }


def test_4_route_rewrite_replace_prefix():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/items/{id}")),
        code_flow=route_flow({"kind": "replace_prefix", "from": "/front", "to": ""}),
        log_inventory=logs(log_api("s", "GET", "/front/items/7")),
    )
    assert apis(inv)["s:GET:/items/{}"]["sade.usage"]["calls"] == 1


def test_4_route_method_filter_and_null_rewrite():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "POST", "/items")),
        code_flow=route_flow({"kind": "replace_prefix", "from": "/front", "to": ""}),
        log_inventory=logs(log_api("s", "POST", "/front/items")),
    )
    assert "s:POST:/front/items" in apis(inv)  # route allows GET only
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/items")), code_flow=route_flow(None), log_inventory=logs(log_api("s", "GET", "/front/items")))
    assert "s:GET:/front/items" in apis(inv)


def test_4_set_path_and_template_match():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/health")),
        code_flow=route_flow({"kind": "set_path", "path": "/health"}, {"kind": "template", "path": "/ping/{x}", "methods": ["*"]}),
        log_inventory=logs(log_api("s", "GET", "/ping/abc")),
    )
    assert apis(inv)["s:GET:/health"]["sade.usage"]["calls"] == 1


def test_4_settings_rule_beats_route_rule():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/v2/items"), code_api("s", "GET", "/items")),
        code_flow=route_flow({"kind": "replace_prefix", "from": "/front", "to": ""}),
        log_inventory=logs(log_api("s", "GET", "/front/items")),
        settings={"gateway_rules": [{"prefix": "/front", "service": "s", "rewrite_to": "/v2"}]},
    )
    assert apis(inv)["s:GET:/v2/items"]["sade.usage"]["calls"] == 1
    assert apis(inv)["s:GET:/items"]["sade.usage"]["calls"] == 0


def test_4_no_rewrite_when_path_already_matches():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/front/items"), code_api("s", "GET", "/items")),
        code_flow=route_flow({"kind": "replace_prefix", "from": "/front", "to": ""}),
        log_inventory=logs(log_api("s", "GET", "/front/items")),
    )
    assert apis(inv)["s:GET:/front/items"]["sade.usage"]["calls"] == 1


# ---- chapter 4: rows a gateway or BFF recorded go to the owner service (11-11, #155) ---------------


def calls_flow(*pairs):
    """log_flow with service-to-service calls (source, target, count)."""
    return {"sade.services": [], "sade.calls": [{"from": s, "to": t, "to_type": "service", "count": c} for s, t, c in pairs]}


def test_4_bff_row_joins_owner_by_route_from_bff():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/items")),
        code_flow=route_flow({"kind": "replace_prefix", "from": "/front", "to": ""}),
        log_inventory=logs(log_api("gw", "GET", "/front/items", calls=4,
                                   **{"sade.api_key": "gw:GET:/front/items"})),
    )
    found = apis(inv)
    assert sorted(found) == ["s:GET:/items"]  # no gw:GET:/front/items row
    assert found["s:GET:/items"]["sade.usage"]["calls"] == 4
    assert found["s:GET:/items"]["sade.source_log_keys"] == ["gw:GET:/front/items"]
    assert found["s:GET:/items"]["sade.log_via"] == [{"service": "gw", "calls": 4, "matched_by": "route"}]
    assert {"path": "/front/items", "from": "log", "configured_by": "code_route"} in found["s:GET:/items"]["sade.external_paths"]


@pytest.mark.parametrize("complete, expected", [(True, "gateway_not_called"), (False, "gateway_scope_incomplete")])
def test_gateway_zero_is_limited_to_the_attested_ingress(complete, expected):
    from sade_analysis_worker.log_analysis import aggregate
    events = [dict(service="gateway", method="POST", path="/api/users/login", status="200", calls=41,
                   environment="test", first_seen="2026-11-01 01:00:00", last_seen="2026-11-01 01:01:00")]
    agg = aggregate.inventory("logs", WINDOW, events)
    routes = [code_api("users", m, p) for m, p in [
        ("POST", "/users/login"), ("PUT", "/users/{id}"), ("GET", "/stock")]]
    observation = dict(start=WINDOW["from"], end=WINDOW["to"], log_input_ref="ref", minimum_seconds=60,
                       complete=complete)
    result, _ = run(code_inventory=inventory(*routes), log_inventory=agg, log_input_ref="ref", settings={
        "gateway_rules": [{"prefix": "/api/users", "service": "users", "rewrite_to": "/users"}],
        "deployment_scopes": [{"service": "gateway", "environment": "test", "observation": observation}]})
    rows = apis(result)
    login = rows["users:POST:/users/login"]
    assert login["sade.usage"]["calls"] == 41 and login["sade.log_via"][0]["service"] == "gateway"
    idle = rows["users:PUT:/users/{}"]
    assert idle["sade.usage"]["reason"] == expected
    assert idle["sade.usage"]["gateway_coverage"] == [dict(gateway="gateway", environment="test",
        path="/api/users/{id}", start=WINDOW["from"], end=WINDOW["to"], complete=complete)]
    assert idle["sade.state_value"] is None
    assert rows["users:GET:/stock"]["sade.usage"]["reason"] == "no_logs_for_service"


def test_4_gateway_row_joins_owner_by_settings_rule():
    inv, _ = run(
        code_inventory=inventory(code_api("cart", "POST", "/items")),
        log_inventory=logs(log_api("gateway", "POST", "/cart/items", calls=3)),
        settings={"gateway_rules": [{"prefix": "/cart/", "service": "cart", "rewrite_to": "/"}]},
    )
    found = apis(inv)
    assert sorted(found) == ["cart:POST:/items"]
    assert found["cart:POST:/items"]["sade.usage"]["calls"] == 3
    assert found["cart:POST:/items"]["sade.log_via"] == [{"service": "gateway", "calls": 3, "matched_by": "settings"}]


def test_4_bff_row_joins_the_one_called_owner_with_same_path():
    path = "/product/storefront/products/featured"
    inv, _ = run(
        code_inventory=inventory(code_api("product", "GET", path)),
        log_inventory=logs(log_api("storefront-bff", "GET", path, calls=55)),
        log_flow=calls_flow(("storefront-bff", "product", 55)),
    )
    found = apis(inv)
    assert sorted(found) == [f"product:GET:{path}"]  # the BFF row no longer shows as its own (Shadow) API
    owner = found[f"product:GET:{path}"]
    assert owner["sade.usage"]["calls"] == 55 and owner["sade.sources"]["log"] is True  # was 0, code only
    assert owner["sade.log_via"] == [{"service": "storefront-bff", "calls": 55, "matched_by": "same_path_and_call"}]
    assert owner["sade.external_paths"] == []  # same path: nothing was rewritten


def test_4_owner_own_log_count_is_not_doubled():
    path = "/customer/backoffice/customers"
    inv, _ = run(
        code_inventory=inventory(code_api("customer", "GET", path)),
        log_inventory=logs(log_api("customer", "GET", path, calls=12), log_api("backoffice-bff", "GET", path, calls=12)),
        log_flow=calls_flow(("backoffice-bff", "customer", 12)),
    )
    owner = apis(inv)[f"customer:GET:{path}"]
    assert sorted(apis(inv)) == [f"customer:GET:{path}"]
    assert owner["sade.usage"]["calls"] == 12  # the service's own log, not 12 + 12
    assert owner["sade.log_via"] == [{"service": "backoffice-bff", "calls": 12, "matched_by": "same_path_and_call"}]


def test_4_two_hops_count_the_busiest_passing_service_once():
    # gateway -> storefront-bff -> product: the same requests are in both their logs, so the owner takes the busiest
    # passing service (with its statuses and times), not the sum; log_via keeps both
    path = "/product/storefront/products/featured"
    inv, _ = run(
        code_inventory=inventory(code_api("product", "GET", path)),
        log_inventory=logs(log_api("gateway", "GET", path, calls=1, status_counts={"500": 1}),
                           log_api("storefront-bff", "GET", path, calls=55)),
        log_flow=calls_flow(("gateway", "storefront-bff", 56), ("gateway", "product", 1), ("storefront-bff", "product", 55)),
    )
    owner = apis(inv)[f"product:GET:{path}"]
    assert sorted(apis(inv)) == [f"product:GET:{path}"]
    assert owner["sade.usage"]["calls"] == 55 and owner["sade.usage"]["status_counts"] == {"200": 55}
    assert owner["sade.log_via"] == [
        {"service": "gateway", "calls": 1, "matched_by": "same_path_and_call"},
        {"service": "storefront-bff", "calls": 55, "matched_by": "same_path_and_call"},
    ]


def test_4_same_path_in_two_called_services_stays():
    inv, _ = run(
        code_inventory=inventory(code_api("a", "GET", "/health"), code_api("b", "GET", "/health")),
        log_inventory=logs(log_api("bff", "GET", "/health", calls=2)),
        log_flow=calls_flow(("bff", "a", 1), ("bff", "b", 1)),
    )
    found = apis(inv)
    assert found["bff:GET:/health"]["sade.usage"]["calls"] == 2
    assert found["a:GET:/health"]["sade.usage"]["calls"] == 0 and found["b:GET:/health"]["sade.usage"]["calls"] == 0


def test_4_not_called_service_or_bff_own_api_stays():
    path = "/product/storefront/products/featured"
    # the BFF never called product in logs: no evidence that it passed the request on
    inv, _ = run(code_inventory=inventory(code_api("product", "GET", path)), log_inventory=logs(log_api("storefront-bff", "GET", path, calls=5)))
    assert apis(inv)[f"storefront-bff:GET:{path}"]["sade.usage"]["calls"] == 5
    # the BFF declares the same path itself: its own API is found first
    inv, _ = run(
        code_inventory=inventory(code_api("product", "GET", path), code_api("storefront-bff", "GET", path)),
        log_inventory=logs(log_api("storefront-bff", "GET", path, calls=5)),
        log_flow=calls_flow(("storefront-bff", "product", 5)),
    )
    found = apis(inv)
    assert found[f"storefront-bff:GET:{path}"]["sade.usage"]["calls"] == 5
    assert found[f"product:GET:{path}"]["sade.usage"]["calls"] == 0 and found[f"product:GET:{path}"]["sade.log_via"] == []


def test_4_same_path_forwarding_uses_fixed_comparison_only():
    # #110 lets a declared {} take a plain value inside one service; across services that is not evidence enough
    inv, _ = run(
        code_inventory=inventory(code_api("product", "GET", "/products/{slug}")),
        log_inventory=logs(log_api("bff", "GET", "/products/iphone-15")),
        log_flow=calls_flow(("bff", "product", 1)),
    )
    assert apis(inv)["bff:GET:/products/iphone-15"]["sade.usage"]["calls"] == 1


# ---- chapters 5 and 7: fields and mismatch -----------------------------------------------------


def body_fields(schema, media):
    return {"request": {"parameters": [], "body": {"content": [{"media_type": media, "schema": schema}]}}, "responses": [{"status_code": "200", "headers": [], "body": {"state": "absent"}}]}


def spec_with_body(content):
    return spec({"/p": {"post": {"requestBody": {"content": content}, "responses": {"200": {"description": ""}}}}})


OBJ_A = {"type": "object", "properties": {"a": {"type": "string"}}}


def test_5_null_mime_merges_with_single_other_mime():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "POST", "/p", body_fields(OBJ_A, None))),
        spec_uploads=[SpecUpload("s", spec_with_body({"application/json": {"schema": OBJ_A}}))],
    )
    api = apis(inv)["s:POST:/p"]
    assert [(f["name"], f["mime_type"], f["in"]["code"], f["in"]["spec"]) for f in api["sade.fields"]] == [("a", "application/json", True, True)]
    assert api["sade.mismatch"] == []


def test_5_null_mime_stays_apart_when_other_side_has_two():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "POST", "/p", body_fields(OBJ_A, None))),
        spec_uploads=[SpecUpload("s", spec_with_body({"application/json": {"schema": OBJ_A}, "application/xml": {"schema": OBJ_A}}))],
    )
    api = apis(inv)["s:POST:/p"]
    assert [(f["mime_type"], f["in"]["code"], f["in"]["spec"]) for f in api["sade.fields"]] == [(None, True, False), ("application/json", False, True), ("application/xml", False, True)]
    assert [(m["mime_type"], m["kind"]) for m in api["sade.mismatch"]] == [(None, "not_in_spec"), ("application/json", "not_in_code"), ("application/xml", "not_in_code")]


def test_5_type_differs_uses_code_type():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "POST", "/p", body_fields({"type": "object", "properties": {"a": {"type": "integer"}}}, "application/json"))),
        spec_uploads=[SpecUpload("s", spec_with_body({"application/json": {"schema": OBJ_A}}))],
    )
    api = apis(inv)["s:POST:/p"]
    assert api["sade.fields"][0]["type"] == "int"
    assert api["sade.mismatch"] == [
        {"direction": "request", "part": "body", "name": "a", "field_path": ["a"], "status_code": None, "mime_type": "application/json", "kind": "type_differs"}
    ]


def test_7_mismatch_null_when_not_compared():
    unresolved = {"request": {"parameters": None, "body": {"state": "absent"}}, "responses": []}
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/a"), code_api("s", "GET", "/b", unresolved)), spec_uploads=[SpecUpload("s", spec({"/b": {"get": {"responses": {"200": {"description": ""}}}}}))])
    assert apis(inv)["s:GET:/a"]["sade.mismatch"] is None  # code only
    assert apis(inv)["s:GET:/b"]["sade.mismatch"] is None  # code fields unresolved


def test_1_partial_scan_issue_skips_mismatch_only():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "POST", "/p", body_fields(OBJ_A, "application/json")), status="partial", issues=[{"code": "x", "at": "/apis/0/fields", "detail": ""}]),
        spec_uploads=[SpecUpload("s", spec_with_body({"application/json": {"schema": {"type": "object"}}}))],
    )
    api = apis(inv)["s:POST:/p"]
    assert api["sade.mismatch"] is None
    assert api["sade.sources"]["code"] and api["sade.fields"]


# ---- chapter 6: sensitive ----------------------------------------------------------------------


def test_6_labels_follow_field_key_not_shared_type():
    defs = {"User": {"type": "object", "properties": {"email": {"type": "string"}}}}
    fields = {
        "request": {"parameters": [], "body": {"content": [{"media_type": "application/json", "schema": {"$ref": "#/$defs/User"}}]}},
        "responses": [{"status_code": "200", "headers": [], "body": {"content": [{"media_type": "application/json", "schema": {"$ref": "#/$defs/User"}}]}}],
    }
    item = {"service": "s", "method": "POST", "path": "/u", "direction": "request", "part": "body", "field_path": ["email"], "status_code": None, "mime_type": "application/json", "labels": ["email"], "field_matched": True}
    inv, _ = run(code_inventory=inventory(code_api("s", "POST", "/u", fields), defs=defs), code_sensitive=[item])
    api = apis(inv)["s:POST:/u"]
    by_direction = {f["direction"]: f for f in api["sade.fields"]}
    assert by_direction["request"]["sensitive"] == {"labels": ["email"], "field_matched": True, "value_matched": False}
    assert by_direction["request"]["sensitive_from"] == {"code": True, "spec": False, "log": False}
    assert by_direction["response"]["sensitive"]["labels"] == []
    assert api["sade.sensitive_labels"] == ["email"] and api["sade.sensitive_state"] == "analyzed"


def test_6_sensitive_states():
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/code")),
        log_inventory=logs(log_api("s", "GET", "/plain"), log_api("s", "GET", "/labelled", **{"sade.sensitive_labels": {"phone": 3}})),
    )
    found = apis(inv)
    assert found["s:GET:/code"]["sade.sensitive_state"] == "not_analyzed"
    assert found["s:GET:/plain"]["sade.sensitive_state"] == "value_unavailable"
    assert found["s:GET:/labelled"]["sade.sensitive_state"] == "analyzed"
    assert found["s:GET:/labelled"]["sade.sensitive_labels"] == ["phone"]


# ---- chapter 7: auth ---------------------------------------------------------------------------


@pytest.mark.parametrize("last_name,last_args,expected", [
    ("AuthGuard", ["jwt"], "declared"), ("RolesGuard", ["jwt"], "unknown"),
    ("AuthGuard", ["local"], "unknown"),
])
def test_alternative_controllers_compare_guard_policy(last_name, last_args, expected):
    refs = [code_api("s", "POST", "/upload", access=[{"name": name, "arguments": args,
                    "source": {"file": f"controller{i}.ts", "line": i + 1}}])
            for i, (name, args) in enumerate([("AuthGuard", ["jwt"]), ("AuthGuard", ["jwt"]), (last_name, last_args)])]
    inv, _ = run(code_inventory=inventory(*refs))
    assert apis(inv)["s:POST:/upload"]["sade.access"]["auth"]["code"] == expected


def test_7_auth_from_code_and_spec():
    access = [{"name": "Secured", "arguments": [], "source": {"file": None, "line": None}}]
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/a", access=access), code_api("s", "GET", "/b", access=None), code_api("s", "GET", "/c")),
        spec_uploads=[SpecUpload("s", spec({"/a": {"get": {"responses": {}}}, "/b": {"get": {"security": [], "responses": {}}}}, security=[{"k": []}]))],
    )
    found = apis(inv)
    assert found["s:GET:/a"]["sade.access"]["auth"] == {"spec": "declared", "code": "declared", "log": "unknown"}
    assert found["s:GET:/b"]["sade.access"]["auth"] == {"spec": "not_declared", "code": "unknown", "log": "unknown"}
    assert found["s:GET:/c"]["sade.access"]["auth"] == {"spec": "unknown", "code": "unknown", "log": "unknown"}


@pytest.mark.parametrize(
    ("code", "spec_auth", "summary"),
    [
        ("declared", "not_declared", "mismatch"),  # spec has auth, code declares none (or the other way)
        ("not_declared", "declared", "required"),
        ("declared", "declared", "required"),
        ("declared", "unknown", "required"),  # only one source decided
        ("not_declared", "unknown", "unknown"),
        ("unknown", "not_declared", "none"),
        ("unknown", "unknown", "unknown"),
    ],
)
def test_7_auth_summary(code, spec_auth, summary):
    access = {"declared": [{"name": "Secured", "arguments": [], "source": {"file": None, "line": None}}], "not_declared": [], "unknown": None}[code]
    uploads = []
    if spec_auth != "unknown":
        security = [{"k": []}] if spec_auth == "declared" else []
        uploads = [SpecUpload("s", spec({"/a": {"get": {"security": security, "responses": {}}}}))]
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/a", access=access)), spec_uploads=uploads)
    got = apis(inv)["s:GET:/a"]["sade.access"]
    assert got["auth"]["code"] == ("unknown" if code == "not_declared" else code) and got["auth"]["spec"] == spec_auth
    assert got["auth_summary"] == summary and got["scope"] is None


# ---- chapter 8: status and usage ---------------------------------------------------------------


def test_8_status_order_and_usage_reason():
    inv, _ = run(
        code_inventory=inventory(code_api("withspec", "GET", "/code-only"), code_api("codeonly", "GET", "/c")),
        spec_uploads=[SpecUpload("withspec", spec({"/doc": {"get": {"responses": {}}}}))],
        log_inventory=logs(
            log_api("withspec", "GET", "/log-only"),
            log_api("codeonly", "GET", "/shadow", status_counts={"401": 1}),
            log_api("codeonly", "GET", "/missing", status_counts={"404": 2, "405": 1}, calls=3),
            log_api("logonly", "GET", "/x"),
        ),
    )
    found = apis(inv)
    assert found["withspec:GET:/doc"]["sade.status"] == "documented"
    assert found["withspec:GET:/code-only"]["sade.status"] == "not_in_spec"
    assert found["withspec:GET:/log-only"]["sade.status"] == "shadow"  # shadow comes before not_in_spec
    assert found["codeonly:GET:/shadow"]["sade.status"] == "unknown"  # a 401 alone does not show the path exists
    assert found["codeonly:GET:/missing"]["sade.status"] == "unknown"
    assert found["codeonly:GET:/c"]["sade.status"] == "unknown"
    assert found["logonly:GET:/x"]["sade.status"] == "unknown"
    assert found["codeonly:GET:/c"]["sade.usage"]["reason"] == "not_called"
    assert found["withspec:GET:/doc"]["sade.usage"]["reason"] == "not_called"


@pytest.mark.parametrize("code_path,statuses,calls,expected", [
    ("/other", {"404": 6, "405": 1}, 7, "route_not_found"),
    ("/probe", {"404": 7}, 7, "ok"), (None, {"405": 7}, 7, "ok"),
    ("/other", {"404": 6, "200": 1}, 7, "ok"), ("/other", {"401": 7}, 7, "ok"),
    ("/other", {"403": 7}, 7, "ok"), ("/other", {"404": 6}, 7, "ok"),
])
def test_spec_only_usage_preserves_failed_attempts(code_path, statuses, calls, expected):
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", code_path)) if code_path else None,
                 spec_uploads=[SpecUpload("s", spec({"/probe": {"get": {"responses": {}}}}))],
                 log_inventory=logs(log_api("s", "GET", "/probe", status_counts=statuses, calls=calls)))
    usage = apis(inv)["s:GET:/probe"]["sade.usage"]
    assert (usage["reason"], usage["calls"], usage["status_counts"]) == (expected, calls, statuses)


@pytest.mark.parametrize("from_gateway,deployed", [(True, False), (False, True)])
def test_spec_404_requires_app_evidence_and_no_deployed_registration(from_gateway, deployed):
    settings = {"gateway_rules": [{"prefix": "/edge", "service": "s", "rewrite_to": "/"}]} if from_gateway else {}
    if deployed:
        settings["deployment_scopes"] = [{"service": "s", "environment": "prod", "deployment_ref": "verified",
                                          "registered_routes": [{"method": "GET", "path": "/probe"}]}]
    observed = log_api("edge" if from_gateway else "s", "GET", "/edge/probe" if from_gateway else "/probe",
                       status_counts={"404": 3}, calls=3)
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/other")), settings=settings,
                 spec_uploads=[SpecUpload("s", spec({"/probe": {"get": {"responses": {}}}}))],
                 log_inventory=logs(observed))
    result = apis(inv)["s:GET:/probe"]
    assert result["sade.row_kind"] == "api"
    assert result["sade.usage"]["reason"] == "ok"
    assert result["sade.usage"]["status_counts"] == {"404": 3}
    assert result["sade.state_value"] != "zombie"


def test_8_no_logs_for_service():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/a")), log_inventory=logs(log_api("other", "GET", "/a")))
    assert apis(inv)["s:GET:/a"]["sade.usage"] == {"calls": 0, "first_seen": None, "last_seen": None, "status_counts": {}, "reason": "no_logs_for_service"}


# ---- chapter 9: flow ---------------------------------------------------------------------------


def db_flow(*db_nodes, edges=()):
    nodes = {"a": {"kind": "service", "name": "a"}, "b": {"kind": "service", "name": "b"}}
    nodes.update({node_id: {"kind": "database", **node} for node_id, node in db_nodes})
    return {"scan": {"id": "s1"}, "nodes": nodes, "edges": list(edges)}


def db_edge(source, target, resolution="resolved"):
    return {"from": source, "to": target, "kind": "database_access", "resolution": resolution, "database": {"operation": "read", "tables": None}}


def node_ids(flow):
    return [node["id"] for node in flow["nodes"]]


def test_9_db_nodes_merge_only_when_all_four_known():
    full = {"system": "postgresql", "host": "h", "port": 5432, "name": "shop"}
    partial = {"system": "postgresql", "host": None, "port": None, "name": "shop"}
    _, flow = run(code_flow=db_flow(("d1", full), ("d2", full), ("d3", partial), ("d4", partial), edges=[db_edge("a", "d1"), db_edge("b", "d2"), db_edge("a", "d3"), db_edge("b", "d4")]))
    assert [n for n in node_ids(flow) if n.startswith("db:")] == ["db:postgresql/h:5432/shop", "db:s1/d3", "db:s1/d4"]


def test_9_db_node_without_a_port_merges_on_the_drivers_default_port():
    written = {"system": "mongodb", "host": "localhost", "port": 27017, "name": "test"}
    default = {"system": "mongodb", "host": "localhost", "port": None, "name": "test"}
    unknown = {"system": "oracle", "host": "localhost", "port": None, "name": "test"}
    _, flow = run(code_flow=db_flow(("d1", written), ("d2", default), ("d3", unknown),
                                    edges=[db_edge("a", "d1"), db_edge("b", "d2"), db_edge("a", "d3")]))
    assert [n for n in node_ids(flow) if n.startswith("db:")] == ["db:mongodb/localhost:27017/test", "db:s1/d3"]


def outbound(target, path, calls, *, writers=("customer",), to_type="external"):
    """customer's outbound log names an API row after `target`; log_flow calls `target` as `to_type`."""
    log_inventory = logs(log_api(target, "GET", path, calls=calls, **{"sade.sensitive_labels": ["email"]}))
    log_flow = {"sade.services": [{"sade.service": w, "hosts": [f"{w}-1"]} for w in writers],
                "sade.calls": [{"from": "customer", "to": target, "to_type": to_type, "count": calls}]}
    return log_inventory, log_flow


def test_9_egress_only_target_is_one_external_node():
    log_inventory, log_flow = outbound("api.tosspayments.com", "/v1/payments/confirm", 1)
    inv, flow = run(code_inventory=inventory(code_api("customer", "GET", "/me")), log_inventory=log_inventory, log_flow=log_flow)
    assert [n["id"] for n in flow["nodes"] if "tosspayments" in n["id"]] == ["ext:api.tosspayments.com"]  # no svc: node
    edge = {e["id"]: e for e in flow["edges"]}["svc:customer->ext:api.tosspayments.com#http"]
    key = "api.tosspayments.com:GET:/v1/payments/confirm"
    assert edge["count"] == 1 and edge["apis"] == [
        {"from_api": None, "to_api": key, "request_labels": ["email"], "response_labels": [], "estimated": True}]
    api = apis(inv)[key]  # the Inventory row stays, marked as an outside target
    assert api["sade.external_target"] is True and api["sade.usage"]["calls"] == 1 and api["sade.sensitive_labels"] == ["email"]
    assert [s["sade.service"] for s in inv["sade.services"]] == ["customer"]
    assert apis(inv)["customer:GET:/me"]["sade.external_target"] is False


def test_9_address_services_makes_log_external_target_a_service():
    # identity is an internal service whose logs are not collected: people name it a service
    log_inventory, log_flow = outbound("identity", "/admin/realms/Yas/users/{id}", 35)
    inv, flow = run(code_inventory=inventory(code_api("customer", "GET", "/me")), log_inventory=log_inventory, log_flow=log_flow,
                    settings={"address_services": [{"address": "identity", "service": "identity"}]})
    assert [n["id"] for n in flow["nodes"] if "identity" in n["id"]] == ["svc:identity"]
    assert {e["id"]: e for e in flow["edges"]}["svc:customer->svc:identity#http"]["count"] == 35
    assert apis(inv)["identity:GET:/admin/realms/Yas/users/{}"]["sade.external_target"] is False
    assert "identity" in [s["sade.service"] for s in inv["sade.services"]]


def test_9_log_writer_or_code_service_stays_a_service():
    # writes logs of its own
    log_inventory, log_flow = outbound("identity", "/users", 3, writers=("customer", "identity"))
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    assert "svc:identity" in [n["id"] for n in flow["nodes"]]
    # has code
    log_inventory, log_flow = outbound("identity", "/users", 3)
    inv, flow = run(code_inventory=inventory(code_api("identity", "GET", "/users")), log_inventory=log_inventory, log_flow=log_flow)
    assert "svc:identity" in [n["id"] for n in flow["nodes"]]
    assert apis(inv)["identity:GET:/users"]["sade.external_target"] is False


def test_9_called_as_service_stays_a_service():
    log_inventory, log_flow = outbound("identity", "/users", 3, to_type="service")
    inv, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    assert "svc:identity" in [n["id"] for n in flow["nodes"]] and "ext:identity" not in [n["id"] for n in flow["nodes"]]
    assert apis(inv)["identity:GET:/users"]["sade.external_target"] is False


def test_9_log_db_attaches_only_to_one_code_db_of_same_caller():
    shop = {"system": "postgresql", "host": None, "port": None, "name": "shop"}
    log_flow = {
        "sade.services": [],
        "sade.calls": [
            {"from": "a", "to": "shop", "to_type": "database", "db_system": "PostgreSQL", "count": 3},
            {"from": "b", "to": "shop", "to_type": "database", "db_system": "postgresql", "count": 4},
        ],
    }
    _, flow = run(code_flow=db_flow(("d1", shop), edges=[db_edge("a", "d1")]), log_flow=log_flow)
    edges = {e["id"]: e for e in flow["edges"]}
    assert edges["svc:a->db:s1/d1#database"]["observed"] and edges["svc:a->db:s1/d1#database"]["count"] == 3
    assert edges["svc:b->db:log/b/postgresql/shop#database"] == {
        "id": "svc:b->db:log/b/postgresql/shop#database", "source": "svc:b", "target": "db:log/b/postgresql/shop",
        "kind": "database", "code": None, "observed": True, "count": 4,
        "apis": [], "tables": [], "labels": [], "labels_estimated": True,
    }


def db_calls(*calls):
    """log_flow database calls (caller, address, db_system, count)."""
    return {"sade.services": [], "sade.calls": [
        {"from": f, "to": t, "to_type": "database", "db_system": s, "count": c} for f, t, s, c in calls]}


CUSTOMER_DB = {"system": "postgresql", "host": "postgres", "port": 5432, "name": "customer"}


def test_9_log_db_one_per_service_merges():
    # the code knows one postgresql DB for a, the logs one postgresql address: the same DB (11-11, #153)
    _, flow = run(code_flow=db_flow(("d1", CUSTOMER_DB), edges=[db_edge("a", "d1")]),
                  log_flow=db_calls(("a", "customer-postgresql", "postgresql", 76)))
    node_id = "db:postgresql/postgres:5432/customer"
    dbs = [n for n in flow["nodes"] if n["type"] == "database"]
    assert [n["id"] for n in dbs] == [node_id]
    assert dbs[0]["label"] == "customer" and dbs[0]["hosts"] == ["customer-postgresql"]
    assert dbs[0]["sources"] == {"code": True, "spec": False, "log": True}
    edge = {e["id"]: e for e in flow["edges"]}[f"svc:a->{node_id}#database"]
    assert edge["code"] == "resolved" and edge["observed"] and edge["count"] == 76


def test_9_log_db_other_system_stays_apart():
    _, flow = run(code_flow=db_flow(("d1", CUSTOMER_DB), edges=[db_edge("a", "d1")]),
                  log_flow=db_calls(("a", "cart-redis", "redis", 5)))
    dbs = {n["id"]: n for n in flow["nodes"] if n["type"] == "database"}
    assert sorted(dbs) == ["db:log/a/redis/cart-redis", "db:postgresql/postgres:5432/customer"]
    assert dbs["db:postgresql/postgres:5432/customer"]["sources"]["log"] is False


def test_9_log_db_two_code_dbs_stays_apart():
    other = {**CUSTOMER_DB, "name": "audit"}
    _, flow = run(code_flow=db_flow(("d1", CUSTOMER_DB), ("d2", other), edges=[db_edge("a", "d1"), db_edge("a", "d2")]),
                  log_flow=db_calls(("a", "customer-postgresql", "postgresql", 3)))
    assert "db:log/a/postgresql/customer-postgresql" in [n["id"] for n in flow["nodes"]]
    assert all(not n["sources"]["log"] for n in flow["nodes"] if n["id"].startswith("db:postgresql/"))


def test_9_log_db_two_log_addresses_stays_apart():
    _, flow = run(code_flow=db_flow(("d1", CUSTOMER_DB), edges=[db_edge("a", "d1")]),
                  log_flow=db_calls(("a", "customer-postgresql", "postgresql", 3), ("a", "customer-replica", "postgresql", 2)))
    ids = [n["id"] for n in flow["nodes"]]
    assert "db:log/a/postgresql/customer-postgresql" in ids and "db:log/a/postgresql/customer-replica" in ids
    code_db = {n["id"]: n for n in flow["nodes"]}["db:postgresql/postgres:5432/customer"]
    assert code_db["sources"]["log"] is False and code_db["hosts"] == []


def test_9_unresolved_edges_are_counted_not_drawn():
    flow_in = {
        "scan": {"id": "s1"},
        "nodes": {"a": {"kind": "service", "name": "a"}, "b": {"kind": "service", "name": "b"}},
        "edges": [
            {"from": "a", "to": None, "kind": "http_call", "resolution": "unresolved", "target_candidates": [{"to": "b"}, {"to": "a"}], "http_call": {}},
            {"from": "a", "to": "b", "kind": "http_call", "resolution": "unresolved", "http_call": {}},
            {"from": "a", "to": "b", "kind": "http_call", "resolution": "candidate", "http_call": {}},
            {"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "http_call": {}},
        ],
    }
    _, flow = run(code_flow=flow_in)
    assert flow["unresolved"] == [{"from": "svc:a", "kind": "http", "count": 2}]
    assert [(e["id"], e["code"]) for e in flow["edges"]] == [("svc:a->svc:b#http", "resolved")]


def test_only_unresolved_database_relations_contribute_to_placeholder_evidence():
    pending = {
        "from": "a", "to": None, "kind": "database_access", "resolution": "unresolved",
        "entry_api": {"method": "GET", "path": "/orders"},
        "database": {"operation": "read", "tables": [{"name": "orders"}]},
        "evidence": [{"file": "order.ts", "line": 42}],
    }
    confirmed = {**pending, "to": "db1", "resolution": "resolved"}
    _, flow = run(code_flow=db_flow(("db1", CUSTOMER_DB), edges=[pending, pending, confirmed]))
    group, = flow["unresolved"]
    assert (group["from"], group["kind"], group["count"]) == ("svc:a", "database", 2)
    record, = group["evidence"]
    assert (record["method"], record["path"], record["operation"], record["tables"]) == (
        "GET", "/orders", "read", ["orders"],
    )
    assert (record["file"], record["line"], record["count"]) == ("order.ts", 42, 2)
    assert [(edge["code"], edge["count"]) for edge in flow["edges"]] == [("resolved", 0)]


def test_unresolved_database_groups_preserve_entry_origin_and_conditional_calls():
    edge = {"from": "a", "to": None, "kind": "database_access", "resolution": "unresolved",
            "evidence": [{"file": "store.ts", "line": 15}], "database": {"operation": "write"}}
    startup = {"kind": "startup", "source": {"file": "main.ts", "line": 1}}
    scheduled = {"kind": "scheduled", "source": {"file": "jobs.ts", "line": 3}}
    other_timer = {"kind": "scheduled", "source": {"file": "jobs.ts", "line": 4}}
    edges = [edge, {**edge, "entry_origin": startup}, {**edge, "entry_origin": scheduled},
             {**edge, "entry_origin": other_timer}, {**edge, "entry_origin": scheduled, "conditional_call": True}]
    _, flow = run(code_flow=db_flow(edges=[*edges, edges[-1]]))
    group, = flow["unresolved"]
    assert group["count"] == 6
    records = group["evidence"]
    assert [(r.get("entry_origin"), r.get("conditional_call"), r["count"]) for r in records] == [
        (None, None, 1), (startup, None, 1), (scheduled, None, 1), (other_timer, None, 1), (scheduled, True, 2)]
    assert "entry_origin" not in records[0] and "conditional_call" not in records[0]


def test_9_endpoint_hosts_and_layers():
    flow_in = {
        "scan": {"id": "s1"},
        "nodes": {
            "a": {"kind": "service", "name": "a"},
            "e1": {"kind": "http_endpoint", "scheme": "http", "host": "b", "port": 80},
            "e2": {"kind": "http_endpoint", "scheme": "https", "host": "pay.example.com", "port": 8443},
            "e3": {"kind": "http_endpoint", "scheme": "http", "host": "10.0.0.5", "port": 9000},
        },
        "edges": [{"from": "a", "to": t, "kind": "http_call", "resolution": "resolved", "http_call": {}} for t in ("e1", "e2", "e3")],
    }
    _, flow = run(
        code_flow=flow_in,
        spec_uploads=[SpecUpload("c", spec({}))],
        log_inventory=logs(log_api("b", "GET", "/x")),
        log_flow={"sade.services": [{"sade.service": "b", "hosts": ["h2", "h1"]}], "sade.calls": [{"from": "clients", "to": "b", "to_type": "service", "count": 9}], "sade.clients": [{"to": "b", "ips": ["1.1.1.1"], "count": 9}]},
        settings={"address_services": [{"address": "10.0.0.5:9000", "service": "c"}]},
    )
    assert node_ids(flow) == ["client:clients", "ext:pay.example.com:8443", "svc:a", "svc:b", "svc:c"]
    nodes = {n["id"]: n for n in flow["nodes"]}
    assert nodes["svc:b"]["hosts"] == ["h1", "h2"] and nodes["client:clients"]["ips"] == ["1.1.1.1"]
    assert flow["layers"]["spec"] == {"nodes": ["svc:c"], "edges": []}
    assert flow["layers"]["log"] == {"nodes": ["client:clients", "svc:b"], "edges": ["client:clients->svc:b#http"]}
    assert flow["layers"]["code"]["edges"] == ["svc:a->ext:pay.example.com:8443#http", "svc:a->svc:b#http", "svc:a->svc:c#http"]


def test_9_log_call_goes_to_one_code_edge_http_route_database():
    nodes = {"a": {"kind": "service", "name": "a"}, "b": {"kind": "service", "name": "b"}, "d": {"kind": "database", "system": "pg", "name": "b", "host": None, "port": None}}
    edges = [
        {"from": "a", "to": "b", "kind": "route", "resolution": "resolved", "route": {"match": None, "rewrite": None, "payload_passthrough": None}},
        {"from": "a", "to": "b", "kind": "http_call", "resolution": "candidate", "http_call": {}},
        {"from": "a", "to": "d", "kind": "database_access", "resolution": "resolved", "database": {"operation": None, "tables": None}},
    ]
    log_flow = {"sade.services": [], "sade.calls": [{"from": "a", "to": "b", "to_type": "service", "count": 3}, {"from": "a", "to": "b", "to_type": "database", "db_system": "mysql", "count": 2}]}
    _, flow = run(code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": edges}, log_flow=log_flow)
    got = {e["id"]: (e["code"], e["observed"], e["count"]) for e in flow["edges"]}
    assert got["svc:a->svc:b#http"] == ("candidate", True, 3)
    assert got["svc:a->svc:b#route"] == ("resolved", False, 0)
    assert got["svc:a->db:log/a/mysql/b#database"] == (None, True, 2)


def test_9_unknown_db_target_is_counted_and_kept_in_db_access():
    flow_in = {
        "scan": {"id": "s1"},
        "nodes": {"a": {"kind": "service", "name": "a"}},
        "edges": [{"from": "a", "to": None, "kind": "database_access", "resolution": "unresolved", "entry_api": {"method": "GET", "path": "/x"}, "evidence": [{"file": "R.java", "line": 3}], "database": {"operation": "read", "tables": [{"name": "t"}]}}],
    }
    inv, flow = run(code_inventory=inventory(code_api("a", "GET", "/x")), code_flow=flow_in)
    assert flow["unresolved"] == [{
        "from": "svc:a", "kind": "database", "count": 1,
        "evidence": [{"scan_id": "s1", "method": "GET", "path": "/x",
                      "api_key": "a:GET:/x",
                      "operation": "read", "tables": ["t"], "file": "R.java", "line": 3,
                      "reason": "database_destination_unresolved", "count": 1}],
    }]
    assert apis(inv)["a:GET:/x"]["sade.code"]["db_access"] == [
        {"database": None, "system": None, "operation": "read", "tables": [{"name": "t", "schema": None}], "entity_type": None, "repository_call": None, "resolution": "unresolved", "evidence": [{"file": "R.java", "line": 3, "handler": None}]}
    ]


def test_9_database_candidates_are_separate_links_without_observed_calls():
    flow_in = {
        "scan": {"id": "s1"},
        "nodes": {
            "a": {"kind": "service", "name": "a"},
            "d1": {"kind": "database", "system": "postgresql", "name": "shop", "host": "db1", "port": 5432},
            "d2": {"kind": "database", "system": "postgresql", "name": "shop", "host": "db2", "port": 5432},
        },
        "edges": [{"from": "a", "to": target, "kind": "database_access", "resolution": "candidate",
                   "entry_api": {"method": "GET", "path": "/x"},
                   "evidence": [{"file": "R.java", "line": 3}],
                   "database": {"operation": "read", "tables": None}}
                  for target in ("d1", "d2")],
    }
    inv, flow = run(code_inventory=inventory(code_api("a", "GET", "/x")), code_flow=flow_in)
    db_edges = [edge for edge in flow["edges"] if edge["kind"] == "database"]
    assert len(db_edges) == 2
    assert {(edge["code"], edge["observed"], edge["count"]) for edge in db_edges} == {
        ("candidate", False, 0)}
    assert len(apis(inv)["a:GET:/x"]["sade.code"]["db_access"]) == 2
    assert {row["resolution"] for row in apis(inv)["a:GET:/x"]["sade.code"]["db_access"]} == {"candidate"}


def test_9_log_call_on_code_edge_of_other_kind():
    flow_in = {
        "scan": {"id": "s1"},
        "nodes": {"gw": {"kind": "service", "name": "gw"}, "a": {"kind": "service", "name": "a"}},
        "edges": [{"from": "gw", "to": "a", "kind": "route", "resolution": "candidate", "route": {"match": None, "rewrite": None, "payload_passthrough": None}}],
    }
    _, flow = run(code_flow=flow_in, log_flow={"sade.services": [], "sade.calls": [{"from": "gw", "to": "a", "to_type": "service", "count": 7}]})
    assert [(e["id"], e["code"], e["observed"], e["count"]) for e in flow["edges"]] == [("svc:gw->svc:a#route", "candidate", True, 7)]


def test_9_service_node_sensitive_flag():
    item = {"service": "a", "method": "GET", "path": "/x", "direction": "request", "part": "query", "field_path": ["q"], "status_code": None, "mime_type": None, "labels": ["ssn"], "field_matched": True}
    fields = {"request": {"parameters": [{"in": "query", "name": "q", "schema": {"type": "string"}}], "body": {"state": "absent"}}, "responses": []}
    _, flow = run(code_inventory=inventory(code_api("a", "GET", "/x", fields), code_api("b", "GET", "/y")), code_sensitive=[item])
    assert {n["id"]: n["sensitive"] for n in flow["nodes"]} == {"svc:a": True, "svc:b": False}


# ---- chapter 9 (v1.2): APIs, tables and labels on edges -----------------------------------------


def sensitive(service, method, path, direction, field, label):
    return {"service": service, "method": method, "path": path, "direction": direction, "part": "body", "field_path": [field], "status_code": "200" if direction == "response" else None, "mime_type": "application/json", "labels": [label], "field_matched": True}


def body(direction, field):
    content = [{"media_type": "application/json", "schema": {"type": "object", "properties": {field: {"type": "string"}}}}]
    if direction == "request":
        return {"request": {"parameters": [], "body": {"content": content}}, "responses": []}
    return {"request": {"parameters": [], "body": {"state": "absent"}}, "responses": [{"status_code": "200", "headers": [], "body": {"content": content}}]}


def link_inputs(edges, extra_nodes=None):
    nodes = {"a": {"kind": "service", "name": "a"}, "b": {"kind": "service", "name": "b"}, **(extra_nodes or {})}
    code = inventory(
        code_api("a", "POST", "/in", body("request", "card")),
        code_api("b", "GET", "/items/{id}", body("response", "phone")),
        code_api("b", "POST", "/items", body("request", "email")),
    )
    labels = [sensitive("a", "POST", "/in", "request", "card", "card_number"), sensitive("b", "GET", "/items/{id}", "response", "phone", "phone"), sensitive("b", "POST", "/items", "request", "email", "email")]
    return {"code_inventory": code, "code_sensitive": labels, "code_flow": {"scan": {"id": "s1"}, "nodes": nodes, "edges": edges}}


def edge_by_id(flow, edge_id):
    return next(e for e in flow["edges"] if e["id"] == edge_id)


def test_9_http_edge_apis_from_entry_and_target_api():
    edges = [
        {"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "entry_api": {"method": "POST", "path": "/in"}, "target_api": {"method": "GET", "path": "/items/{itemId}"}, "http_call": {"method": "GET", "path": None}},
        # target_api left out: it equals http_call
        {"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "entry_api": {"method": "POST", "path": "/in"}, "http_call": {"method": "POST", "path": "/items"}},
        # neither: service-level only
        {"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "http_call": {"method": "GET", "path": "/items/1"}},
    ]
    _, flow = run(**link_inputs(edges))
    assert edge_by_id(flow, "svc:a->svc:b#http")["apis"] == [
        {"from_api": "a:POST:/in", "to_api": "b:GET:/items/{}", "request_labels": [], "response_labels": ["phone"], "estimated": False},
        {"from_api": "a:POST:/in", "to_api": "b:POST:/items", "request_labels": ["email"], "response_labels": [], "estimated": False},
    ]


def test_9_http_call_alone_finds_the_called_api():
    # v1.3: target_api left out means it equals http_call, even without entry_api
    _, flow = run(**link_inputs([{"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "http_call": {"method": "POST", "path": "/items"}}]))
    assert edge_by_id(flow, "svc:a->svc:b#http")["apis"] == [{"from_api": None, "to_api": "b:POST:/items", "request_labels": ["email"], "response_labels": [], "estimated": False}]


def test_9_explicit_target_is_preferred_and_equal_call_is_not_counted_twice():
    edge = {"from": "a", "to": "b", "kind": "http_call", "resolution": "candidate",
        "entry_api": {"method": "POST", "path": "/in"},
        "target_api": {"method": "GET", "path": "/items/{id}"},
        "http_call": {"method": "POST", "path": "/items"}}
    _, explicit = run(**link_inputs([edge]))
    line = edge_by_id(explicit, "svc:a->svc:b#http")
    assert line["code"] == "candidate"  # API metadata does not establish resolution.
    assert [a['to_api'] for a in line['apis']] == ['b:GET:/items/{}']
    equal = {**edge, 'http_call': dict(edge['target_api'])}
    _, equal_flow = run(**link_inputs([equal, equal]))
    assert edge_by_id(equal_flow, "svc:a->svc:b#http")['apis'] == line['apis']


def test_9_no_api_found_leaves_a_service_level_edge():
    edges = [{"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "http_call": {"method": "GET", "path": None}}, {"from": "a", "to": "b", "kind": "http_call", "resolution": "resolved", "http_call": {"method": "PUT", "path": "/nothing"}}]
    _, flow = run(**link_inputs(edges))
    assert edge_by_id(flow, "svc:a->svc:b#http")["apis"] == []


def test_9_external_edge_labels_are_estimated_from_calling_api():
    ext = {"x": {"kind": "http_endpoint", "scheme": "https", "host": "api.pay.com", "port": None}}
    edges = [{"from": "a", "to": "x", "kind": "http_call", "resolution": "resolved", "entry_api": {"method": "POST", "path": "/in"}, "http_call": {"method": "POST", "path": "/v1/charge"}}]
    _, flow = run(**link_inputs(edges, ext))
    edge = edge_by_id(flow, "svc:a->ext:api.pay.com#http")
    assert edge["apis"] == [{"from_api": "a:POST:/in", "to_api": None, "request_labels": ["card_number"], "response_labels": [], "estimated": True}]
    assert edge["tables"] == [] and edge["labels"] == [] and edge["labels_estimated"] is False


def test_9_route_edge_apis_are_the_routed_service_apis():
    edges = [{"from": "a", "to": "b", "kind": "route", "resolution": "resolved", "route": {"match": {"kind": "exact", "path": "/gw/items/{x}", "methods": ["GET"]}, "rewrite": {"kind": "replace_prefix", "from": "/gw", "to": ""}}}]
    _, flow = run(**link_inputs(edges))
    assert edge_by_id(flow, "svc:a->svc:b#route")["apis"] == [{"from_api": None, "to_api": "b:GET:/items/{}", "request_labels": [], "response_labels": ["phone"], "estimated": False}]


def test_9_database_edge_tables_and_estimated_labels():
    db = {"d": {"kind": "database", "system": "pg", "name": "shop", "host": None, "port": None}}
    edges = [
        {"from": "b", "to": "d", "kind": "database_access", "resolution": "resolved", "entry_api": {"method": "GET", "path": "/items/{id}"}, "database": {"operation": "read", "tables": [{"name": "items", "schema": "public"}]}},
        {"from": "b", "to": "d", "kind": "database_access", "resolution": "resolved", "entry_api": {"method": "POST", "path": "/items"}, "database": {"operation": "write", "tables": [{"name": "items", "schema": "public"}]}},
    ]
    _, flow = run(**link_inputs(edges, db))
    edge = edge_by_id(flow, "svc:b->db:s1/d#database")
    assert edge["tables"] == [
        {"name": "items", "schema": "public", "operation": "read", "by_api": ["b:GET:/items/{}"]},
        {"name": "items", "schema": "public", "operation": "write", "by_api": ["b:POST:/items"]},
    ]
    # read takes response labels, write takes request labels
    assert edge["labels"] == ["email", "phone"] and edge["labels_estimated"] is True and edge["apis"] == []


def test_9_unknown_operation_merges_into_the_same_apis_known_access():
    db = {"d": {"kind": "database", "system": "pg", "name": "shop", "host": None, "port": None}}

    def access(method, path, operation):
        return {"from": "b", "to": "d", "kind": "database_access", "resolution": "resolved",
                "entry_api": {"method": method, "path": path},
                "database": {"operation": operation, "tables": [{"name": "items", "schema": "public"}]}}
    edges = [access("GET", "/items/{id}", "read"), access("GET", "/items/{id}", None), access("POST", "/items", None)]
    _, flow = run(**link_inputs(edges, db))
    assert edge_by_id(flow, "svc:b->db:s1/d#database")["tables"] == [
        {"name": "items", "schema": "public", "operation": None, "by_api": ["b:POST:/items"]},
        {"name": "items", "schema": "public", "operation": "read", "by_api": ["b:GET:/items/{}"]},
    ]


def test_9_database_kind_without_an_address_gets_its_own_node_and_tables():
    # mongoose.connect(process.env.MONGODB_URI): the code knows the kind (mongodb) and the collection, not the address
    mongo = {"from": "b", "to": None, "kind": "database_access", "resolution": "unresolved",
             "entry_api": {"method": "POST", "path": "/items"}, "evidence": [{"file": "app.js", "line": 9}],
             "database": {"technology": "mongodb", "operation": "write", "tables": [{"name": "Member"}]}}
    unknown_kind = {"from": "b", "to": None, "kind": "database_access", "resolution": "unresolved",
                    "entry_api": {"method": "GET", "path": "/items/{id}"}, "evidence": [{"file": "app.js", "line": 12}],
                    "database": {"technology": "jpa", "operation": "read", "tables": [{"name": "items"}]}}
    result, flow = run(**link_inputs([mongo, mongo, unknown_kind]))
    node = next(n for n in flow["nodes"] if n["id"] == "db:unresolved/b/mongodb")
    assert (node["type"], node["label"], node["system"], node["address_unresolved"]) == ("database", "MongoDB", "mongodb", True)
    assert node["hosts"] == [] and node["sources"] == {"code": True, "spec": False, "log": False}
    edge = edge_by_id(flow, "svc:b->db:unresolved/b/mongodb#database")
    assert edge["code"] == "candidate" and edge["observed"] is False
    assert edge["tables"] == [{"name": "Member", "schema": None, "operation": "write", "by_api": ["b:POST:/items"]}]
    assert edge["labels"] == ["email"]
    # an access whose kind is unknown stays with the unresolved rows; the mongodb one is no longer counted there
    group, = flow["unresolved"]
    assert (group["from"], group["count"], [r["tables"] for r in group["evidence"]]) == ("svc:b", 1, [["items"]])
    assert all("address_unresolved" not in n for n in flow["nodes"] if n["id"] != node["id"])
    assert {(access["database"], access["system"], access["resolution"])
            for access in apis(result)["b:POST:/items"]["sade.code"]["db_access"]} == {
        ("db:unresolved/b/mongodb", "mongodb", "unresolved")}
    access, = apis(result)["b:GET:/items/{}"]["sade.code"]["db_access"]
    assert (access["database"], access["system"], access["resolution"]) == (None, None, "unresolved")


# ---- chapter 11: external exposure -------------------------------------------------------------


def route_edge(match, rewrite=None, to="b", resolution="resolved"):
    """A route of gateway gw, which the code scan judged reachable from outside (route.edge)."""
    return {"from": "gw", "to": to, "kind": "route", "resolution": resolution,
            "route": {"match": match, "rewrite": rewrite or {"kind": "identity"}, "edge": True}}


CALLED = (log_api("b", "GET", "/b/items"), log_api("b", "POST", "/b/items"), log_api("c", "GET", "/c/x"))


def exposure_run(edges, clients=None, settings=None, spec_uploads=(), log_rows=CALLED):
    """Services gw, b, c. By default every code API was called once (the fallback needs calls)."""
    nodes = {"gw": {"kind": "service", "name": "gw"}, "b": {"kind": "service", "name": "b"}, "c": {"kind": "service", "name": "c"}}
    code = inventory(code_api("b", "GET", "/b/items"), code_api("b", "POST", "/b/items"), code_api("c", "GET", "/c/x"))
    log_flow = {"sade.services": [], "sade.calls": [], "sade.clients": clients or []}
    inv, flow = run(
        code_inventory=code,
        code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": edges},
        log_inventory=logs(*log_rows),
        log_flow=log_flow,
        settings=settings or {},
        spec_uploads=list(spec_uploads),
    )
    return apis(inv), {n["id"]: n for n in flow["nodes"]}


def exposure_of(api):
    return api["sade.exposure"], api["sade.reachable"], api["sade.gateway_bypass"], api["sade.exposure_from"]


def test_11_route_makes_api_reachable_without_logs():
    got, nodes = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})], log_rows=())
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", True, None, ["code_route"])
    assert exposure_of(got["b:POST:/b/items"]) == ("unknown", False, None, ["code_route"])  # method filter
    assert exposure_of(got["c:GET:/c/x"]) == ("unknown", False, None, ["code_route"])  # no route to c
    assert nodes["svc:b"]["exposed"] is False and nodes["svc:c"]["exposed"] is False



def test_11_another_repositorys_gateway_says_nothing_about_a_service_it_does_not_route_to():
    """Two code scans: a gateway repository (gw routes /b to b; c has no route) and a repository with no gateway (n).
    n is judged with no gateway material: no code_route basis and an unknown bypass, never "through the gateway"."""
    def bundle(scan, nodes, edges, *code_apis):
        return MappingInputs("r", code_inventory={**inventory(*code_apis), "scan": {"id": scan, "status": "completed", "issues": []}},
                             code_flow={"scan": {"id": scan}, "nodes": nodes, "edges": edges})
    shop = bundle("s1", {"gw": {"kind": "service", "name": "gw"}, "b": {"kind": "service", "name": "b"},
                         "c": {"kind": "service", "name": "c"}},
                  [route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})],
                  code_api("b", "GET", "/b/items"), code_api("c", "GET", "/c/x"))
    other = bundle("s2", {"n": {"kind": "service", "name": "n"}}, [], code_api("n", "POST", "/users"))
    log_flow = {"sade.services": [], "sade.calls": [{"from": "clients", "to": "gw", "to_type": "service", "count": 3}],
                "sade.clients": [{"to": "gw", "ips": ["203.0.113.9"], "count": 3}]}
    inv, _ = run(code_bundles=(shop, other), log_inventory=logs(), log_flow=log_flow)
    got = apis(inv)
    assert exposure_of(got["n:POST:/users"]) == ("unknown", None, None, [])
    # the gateway repository's own services keep their gateway judgement
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", True, False, ["code_route"])
    assert exposure_of(got["c:GET:/c/x"]) == ("unknown", False, False, ["code_route"])  # behind gw, no route to it


def test_estimated_client_ingress_does_not_establish_gateway_bypass():
    clients = [{"to": "gw", "ips": ["203.0.113.2"], "count": 1},
               {"to": "b", "ips": [], "count": 2, "estimated_count": 2}]
    got, _ = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b"})], clients=clients)
    assert got["b:GET:/b/items"]["sade.gateway_bypass"] is None


def test_11_bypass_needs_a_gateway_in_front_and_direct_client_calls():
    clients = [{"to": "gw", "ips": ["203.0.113.9"], "count": 3}, {"to": "b", "ips": ["203.0.113.9"], "count": 1}]
    got, _ = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})], clients=clients)
    assert got["b:GET:/b/items"]["sade.gateway_bypass"] is True   # clients called b directly although gw fronts it
    assert got["c:GET:/c/x"]["sade.gateway_bypass"] is False      # scanned with gw, never called directly

@pytest.mark.parametrize(
    ("match", "rewrite", "reached"),
    [
        ({"kind": "prefix", "path": "/api/"}, {"kind": "replace_prefix", "from": "/api", "to": ""}, True),
        ({"kind": "prefix", "path": "/api/"}, {"kind": "replace_prefix", "from": "/api", "to": "/b"}, True),
        ({"kind": "exact", "path": "/z"}, {"kind": "set_path", "path": "/b/items"}, True),
        ({"kind": "exact", "path": "/z"}, {"kind": "set_path", "path": "/b/other"}, False),
        ({"kind": "template", "path": "/{seg}/items"}, {"kind": "identity"}, True),
        ({"kind": "exact", "path": "/b/items/more"}, {"kind": "identity"}, False),
    ],
)
def test_11_route_conditions_are_read_backwards(match, rewrite, reached):
    got, _ = exposure_run([route_edge(match, rewrite)])
    assert got["b:GET:/b/items"]["sade.reachable"] is reached


def test_11_route_with_unread_conditions_is_uncertain_not_reachable():
    """A route that also needs a header or a client address (route.conditions) cannot say who reaches the API."""
    edge = route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})
    edge["route"]["conditions"] = ["header", "remoteaddr"]
    got, _ = exposure_run([edge], log_rows=())
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", None, None, ["code_route"])
    assert got["b:GET:/b/items"]["sade.external"] == "unknown"
    plain = route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})
    got, _ = exposure_run([edge, plain], log_rows=())
    assert got["b:GET:/b/items"]["sade.reachable"] is True               # another way in without conditions still counts


def chain_run(edges, services):
    """Code routes between named services; b owns GET /b/items. Nothing was called."""
    nodes = {s: {"kind": "service", "name": s} for s in services}
    inv, _ = run(code_inventory=inventory(code_api("b", "GET", "/b/items")),
                 code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": edges},
                 log_inventory=logs(), log_flow={"sade.services": [], "sade.calls": [], "sade.clients": []}, settings={})
    return apis(inv)["b:GET:/b/items"]


def hop(source, target, path="/b", conditions=None, rewrite=None, methods=None, public=True):
    """A route; public: the code scan's route.edge for its gateway (read where nothing forwards to that gateway)."""
    edge = {"from": source, "to": target, "kind": "route", "resolution": "resolved",
            "route": {"match": {"kind": "segment_prefix", "path": path, **({"methods": methods} if methods else {})},
                      "rewrite": rewrite or {"kind": "identity"}, **({"edge": public} if public is not None else {})}}
    if conditions:
        edge["route"]["conditions"] = conditions
    return edge


def test_11_gateway_in_front_with_unread_conditions_is_not_reachable_proof():
    """edge (allow/deny) -> gw -> b: the last route has no conditions, the one in front does."""
    got = chain_run([hop("edge", "gw", "/", ["remoteaddr"]), hop("gw", "b")], ["edge", "gw", "b"])
    assert (got["sade.reachable"], got["sade.external"]) == (None, "unknown")
    got = chain_run([hop("edge", "gw", "/"), hop("gw", "b")], ["edge", "gw", "b"])
    assert got["sade.reachable"] is True
    # the gateway in front forwards other paths only: gw takes /b, but gw is not shown to be reachable (code scan: UNKNOWN)
    got = chain_run([hop("edge", "gw", "/admin", ["remoteaddr"]), hop("gw", "b")], ["edge", "gw", "b"])
    assert got["sade.reachable"] is None


def test_11_gateway_chain_rewrites_are_followed_back():
    strip = {"kind": "replace_prefix", "from": "/api", "to": ""}
    got = chain_run([hop("edge", "gw", "/api", ["header"], strip), hop("gw", "b")], ["edge", "gw", "b"])
    assert got["sade.reachable"] is None        # /api/b/items at edge -> /b/items at gw: the conditions apply
    got = chain_run([hop("edge", "gw", "/other", ["header"], strip), hop("gw", "b")], ["edge", "gw", "b"])
    assert got["sade.reachable"] is None


@pytest.mark.parametrize(("rules", "reached"), [(8, True), (9, None)])
def test_11_chain_limit_is_eight_rules_like_the_code_scan(rules, reached):
    names = [f"g{i}" for i in range(rules)] + ["b"]
    got = chain_run([hop(a, b, "/") if b != "b" else hop(a, b) for a, b in zip(names, names[1:])], names)
    assert got["sade.reachable"] is reached


def test_11_overlapping_gateway_rules_are_walked_once_per_chain():
    """7 gateways in a row with 7 overlapping rules each (7**7 ways back): each rule is read once per chain."""
    from unittest import mock
    from sade_analysis_worker.mapping.paths import GatewayRoute
    names = [f"g{k}" for k in range(7)] + ["b"]
    edges = [hop(a, c, "/", ["remoteaddr"] if a == "g0" else None) if c != "b" else hop(a, c)
             for a, c in zip(names, names[1:]) for _ in range(7)]
    with mock.patch.object(GatewayRoute, "reaches", autospec=True, side_effect=GatewayRoute.reaches) as read:
        got = chain_run(edges, names)
    assert got["sade.reachable"] is None                # the entry rules all have unread conditions
    assert read.call_count < 3000


@pytest.mark.parametrize(("public", "reached"), [(True, True), (False, None), (None, None)])
def test_11_an_entry_gateway_is_as_reachable_as_the_code_scan_judged_it(public, reached):
    """edge -> gw -> b: nothing forwards to edge; the code scan's route.edge says whether outside gets in there
    (an internal entry in front leaves b not shown to be reachable, as before: not proof it is not)."""
    got = chain_run([hop("edge", "gw", "/", public=public), hop("gw", "b")], ["edge", "gw", "b"])
    assert got["sade.reachable"] is reached


def test_11_gateway_loop_in_front_is_not_known():
    got = chain_run([hop("g1", "b"), hop("g2", "g1", "/"), hop("g1", "g2", "/")], ["g1", "g2", "b"])
    assert got["sade.reachable"] is None


def test_11_unreadable_or_open_route_gives_null_not_false():
    got, _ = exposure_run([route_edge({"kind": "exact", "path": "/b/items"}), route_edge(None, None, to=None, resolution="unresolved")])
    assert got["b:GET:/b/items"]["sade.reachable"] is True
    assert got["c:GET:/c/x"]["sade.reachable"] is None and got["c:GET:/c/x"]["sade.exposure_from"] == ["code_route"]  # uncertain route was considered
    got, _ = exposure_run([{"from": "gw", "to": "b", "kind": "route", "resolution": "resolved", "route": {"match": None, "rewrite": None}}])
    assert got["b:GET:/b/items"]["sade.reachable"] is None


def test_11_no_gateway_gives_null_reachable_and_bypass():
    got, _ = exposure_run([], clients=[{"to": "b", "ips": ["8.8.8.8"], "count": 1}])
    assert exposure_of(got["b:GET:/b/items"]) == ("public", None, None, ["log_service"])


def test_11_service_level_exposure_and_bypass():
    clients = [{"to": "gw", "ips": ["8.8.8.8"], "count": 5}, {"to": "c", "ips": ["10.0.0.9", "203.0.113.5"], "count": 2}]
    settings = {"internal_networks": ["10.0.0.0/8"], "partner_ips": [{"name": "p", "cidr": "203.0.113.0/24"}]}
    got, nodes = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b", "methods": ["GET"]})], clients, settings)
    # behind the gateway: gets the gateway's Clients IPs only where the route reaches
    assert exposure_of(got["b:GET:/b/items"]) == ("public", True, False, ["log_service", "code_route"])
    assert exposure_of(got["b:POST:/b/items"]) == ("unknown", False, False, ["code_route"])
    # called by Clients directly while a gateway exists: bypass
    assert exposure_of(got["c:GET:/c/x"]) == ("partner", False, True, ["log_service", "code_route"])
    assert nodes["svc:c"]["bypass"] is True and nodes["svc:c"]["exposed"] is False and nodes["svc:b"]["bypass"] is False


@pytest.mark.parametrize(
    ("ips", "settings", "expected"),
    [
        (["10.1.1.1", "192.168.0.3", "127.0.0.1", "172.20.0.1"], {}, "internal"),  # default private ranges
        (["192.168.0.3"], {"internal_networks": ["10.0.0.0/8"]}, "public"),  # settings replace the default
        (["10.1.1.1", "198.51.100.2"], {"partner_ips": [{"name": "p", "cidr": "198.51.100.0/24"}]}, "partner"),
        (["198.51.100.2", "8.8.8.8"], {"partner_ips": [{"name": "p", "cidr": "198.51.100.0/24"}]}, "public"),
        (["::1", "fd00::5", "fe80::1"], {}, "internal"),  # v1.3 IPv6 defaults
        (["2001:4860:4860::8888"], {}, "public"),
        (["fd00::5"], {"internal_networks": ["10.0.0.0/8"]}, "public"),
        ([], {}, "unknown"),
    ],
)
def test_11_exposure_from_client_ips(ips, settings, expected):
    got, _ = exposure_run([], clients=[{"to": "c", "ips": ips, "count": 1}], settings=settings)
    assert got["c:GET:/c/x"]["sade.exposure"] == expected


def test_11_fallback_only_for_called_apis():
    clients = [{"to": "b", "ips": ["8.8.8.8"], "count": 1}, {"to": "c", "ips": ["8.8.8.8"], "count": 1}]
    got, nodes = exposure_run([], clients, log_rows=(log_api("c", "GET", "/c/x"),))
    assert exposure_of(got["c:GET:/c/x"]) == ("public", None, None, ["log_service"])
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", None, None, [])  # never called
    assert nodes["svc:b"]["exposed"] is False


def test_11_per_api_client_ips_beat_the_fallback():
    rows = (log_api("c", "GET", "/c/x", **{"sade.client_ips": {"ips": ["10.0.0.1"], "truncated": False}}), log_api("b", "GET", "/b/items", **{"sade.client_ips": {"ips": [], "truncated": False}}))
    got, _ = exposure_run([], [{"to": "c", "ips": ["8.8.8.8"], "count": 1}], log_rows=rows)
    assert exposure_of(got["c:GET:/c/x"]) == ("internal", None, None, ["log_ip"])
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", None, None, ["log_ip"])


def test_11_forwarded_client_ips_reach_owner_exposure():
    # The BFF saw the outside caller; the owner's own row has only the BFF's private address (11-11, #155).
    path = "/product/items"
    inv, _ = run(
        code_inventory=inventory(code_api("product", "GET", path)),
        log_inventory=logs(log_api("product", "GET", path, calls=3, **{"sade.client_ips": {"ips": ["10.0.0.9"], "truncated": False}}),
                           log_api("bff", "GET", path, calls=3, **{"sade.client_ips": {"ips": ["8.8.8.8"], "truncated": False}})),
        log_flow=calls_flow(("bff", "product", 3)),
    )
    owner = apis(inv)[f"product:GET:{path}"]
    assert owner["sade.exposure"] == "public" and owner["sade.exposure_from"] == ["log_ip"]
    assert owner["sade.external"] == "public" and owner["sade.usage"]["calls"] == 3


def test_11_settings_gateway_rule_is_a_reachable_basis():
    settings = {"gateway_rules": [{"prefix": "/api/c", "service": "c", "rewrite_to": "/c"}]}
    got, _ = exposure_run([], settings=settings, log_rows=())
    assert exposure_of(got["c:GET:/c/x"]) == ("unknown", True, None, ["settings_gateway"])
    assert exposure_of(got["b:GET:/b/items"]) == ("unknown", None, None, [])  # b is not named in a rule
    # with a code gateway too: either basis true is enough, both are kept
    got, _ = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b"})], settings=settings, log_rows=())
    assert exposure_of(got["c:GET:/c/x"])[1:] == (True, None, ["code_route", "settings_gateway"])
    assert exposure_of(got["b:GET:/b/items"])[1:] == (True, None, ["code_route"])
    # a rule for c that does not reach this path: false
    got, _ = exposure_run([], settings={"gateway_rules": [{"prefix": "/api/c", "service": "c", "rewrite_to": "/other"}]}, log_rows=())
    assert exposure_of(got["c:GET:/c/x"]) == ("unknown", False, None, ["settings_gateway"])


@pytest.mark.parametrize(
    ("ips", "rule_to", "external"),
    [
        (["8.8.8.8"], "/other", "public"),  # called from outside
        (["198.51.100.2"], "/other", "public"),  # partner is outside the organization
        (["10.0.0.1"], "/c", "public"),  # only internal calls, but a gateway rule reaches it
        (["10.0.0.1"], "/other", "none"),  # internal calls and no path in: both bases agree
        (None, "/other", "unknown"),  # no calls: no observed basis
        (["10.0.0.1"], None, "unknown"),  # no rule for c: no configured basis
    ],
)
def test_11_external_is_none_only_when_both_bases_say_so(ips, rule_to, external):
    rows = () if ips is None else (log_api("c", "GET", "/c/x", **{"sade.client_ips": {"ips": ips, "truncated": False}}),)
    settings = {"partner_ips": [{"name": "p", "cidr": "198.51.100.0/24"}]}
    if rule_to:
        settings["gateway_rules"] = [{"prefix": "/api/c", "service": "c", "rewrite_to": rule_to}]
    got, nodes = exposure_run([], settings=settings, log_rows=rows)
    assert got["c:GET:/c/x"]["sade.external"] == external
    assert nodes["svc:c"]["exposed"] is False


INTERNAL_SPEC = spec({"/c/x": {"get": {"responses": {}}}}, servers=[{"url": "http://10.0.0.20:8080"}])
INTERNAL_CALL = (log_api("c", "GET", "/c/x", **{"sade.client_ips": {"ips": ["10.0.0.1"], "truncated": False}}),)


def test_11_none_when_every_gateway_route_is_resolved():
    # gw routes only to b; c is internal by logs and the resolved gateway routes do not reach it
    got, nodes = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b"})], spec_uploads=[SpecUpload("c", INTERNAL_SPEC)], log_rows=INTERNAL_CALL)
    assert exposure_of(got["c:GET:/c/x"]) == ("internal", False, None, ["log_ip", "code_route"])
    assert got["c:GET:/c/x"]["sade.external"] == "none" and nodes["svc:c"]["exposed"] is False


def test_11_uncertain_route_keeps_reachable_null_over_false():
    # same, plus a route whose target is unknown: it might reach c, so no "not exposed"
    edges = [route_edge({"kind": "segment_prefix", "path": "/b"}), route_edge(None, None, to=None, resolution="unresolved")]
    got, _ = exposure_run(edges, spec_uploads=[SpecUpload("c", INTERNAL_SPEC)], log_rows=INTERNAL_CALL)
    assert exposure_of(got["c:GET:/c/x"]) == ("internal", None, None, ["log_ip", "code_route"])
    assert got["c:GET:/c/x"]["sade.external"] == "unknown"
    # an unreadable route condition is uncertain too
    unreadable = [{"from": "gw", "to": "c", "kind": "route", "resolution": "resolved", "route": {"match": None, "rewrite": None}}]
    got, _ = exposure_run(unreadable, spec_uploads=[SpecUpload("c", INTERNAL_SPEC)], log_rows=INTERNAL_CALL)
    assert got["c:GET:/c/x"]["sade.reachable"] is None and got["c:GET:/c/x"]["sade.external"] == "unknown"
    assert "code_route" in got["c:GET:/c/x"]["sade.exposure_from"]


def test_11_uncertain_route_is_not_resolved_by_a_spec_address():
    edges = [route_edge(None, None, to=None, resolution="unresolved")]
    public = spec({"/c/x": {"get": {"responses": {}}}}, servers=[{"url": "https://api.example.com"}])
    got, _ = exposure_run(edges, spec_uploads=[SpecUpload("c", public)], log_rows=INTERNAL_CALL)
    assert got["c:GET:/c/x"]["sade.reachable"] is None and got["c:GET:/c/x"]["sade.external"] == "unknown"
    assert got["c:GET:/c/x"]["sade.exposure_from"] == ["log_ip", "code_route"]


def test_11_no_gateway_is_not_uncertain():
    # no route material at all: the spec cannot decide reachability
    got, _ = exposure_run([], spec_uploads=[SpecUpload("c", INTERNAL_SPEC)], log_rows=INTERNAL_CALL)
    assert exposure_of(got["c:GET:/c/x"]) == ("internal", None, None, ["log_ip"])
    assert got["c:GET:/c/x"]["sade.external"] == "unknown"


def test_9_node_called_by_clients_without_public_apis_keeps_its_edge():
    log_flow = {"sade.services": [], "sade.calls": [{"from": "clients", "to": "gw", "to_type": "service", "count": 3}, {"from": "gw", "to": "b", "to_type": "service", "count": 3}], "sade.clients": []}
    code_flow = {"scan": {"id": "s1"}, "nodes": {"gw": {"kind": "service", "name": "gw"}, "b": {"kind": "service", "name": "b"}}, "edges": []}
    _, flow = run(code_inventory=inventory(code_api("b", "GET", "/b")), code_flow=code_flow, log_flow=log_flow)
    nodes = {n["id"]: n for n in flow["nodes"]}
    assert nodes["svc:gw"]["exposed"] is False and nodes["svc:b"]["exposed"] is False
    assert any(edge["target"] == "svc:gw" and nodes[edge["source"]]["type"] == "clients" for edge in flow["edges"])


def test_11_spec_servers_and_x_internal_do_not_override_gateway_routes():
    doc = spec({"/c/x": {"get": {"responses": {}}}, "/c/y": {"get": {"x-internal": True, "responses": {}}}}, servers=[{"url": "https://api.example.com"}])
    local = spec({"/b/items": {"get": {"responses": {}}}}, servers=[{"url": "http://localhost:8080"}, {"url": "http://10.0.0.3"}])
    got, _ = exposure_run([route_edge({"kind": "segment_prefix", "path": "/b"})], spec_uploads=[SpecUpload("c", doc), SpecUpload("b", local)])
    assert exposure_of(got["c:GET:/c/x"])[1:] == (False, None, ["code_route"])
    assert exposure_of(got["c:GET:/c/y"])[1:] == (False, None, ["code_route"])
    assert exposure_of(got["b:GET:/b/items"])[1:] == (True, None, ["code_route"])
    got, _ = exposure_run([], spec_uploads=[SpecUpload("b", local), SpecUpload("c", spec({"/c/x": {"get": {"responses": {}}}}))])
    assert exposure_of(got["b:GET:/b/items"])[1:] == (None, None, [])
    assert exposure_of(got["c:GET:/c/x"])[1:] == (None, None, [])  # no server host to judge


def test_11_x_internal_does_not_suppress_public_log_evidence():
    document = spec({"/c/x": {"get": {"x-internal": True, "responses": {}}}},
                    servers=[{"url": "http://10.0.0.20"}])
    rows = (log_api("c", "GET", "/c/x", **{"sade.client_ips": {"ips": ["8.8.8.8"], "truncated": False}}),)
    got, _ = exposure_run([], spec_uploads=[SpecUpload("c", document)], log_rows=rows)
    api = got["c:GET:/c/x"]
    assert exposure_of(api) == ("public", None, None, ["log_ip"])
    assert api["sade.external"] == "public"


@pytest.mark.parametrize(("server", "x_internal", "base_urls"), [
    ("https://api.example.com/v1", False, [{"url": "https://api.example.com", "from": "spec", "calls": None}]),
    ("http://10.0.0.20:8080", False, []),
    ("https://api.example.com/v1", True, [{"url": "https://api.example.com", "from": "spec", "calls": None}]),
])
def test_11_spec_only_cannot_establish_external_access(server, x_internal, base_urls):
    operation = {"security": [], "responses": {}}
    if x_internal:
        operation["x-internal"] = True
    document = spec({"/items": {"get": operation}}, servers=[{"url": server}])
    inventory_result, _ = run(spec_uploads=[SpecUpload("catalog", document)])
    api = next(iter(apis(inventory_result).values()))
    assert exposure_of(api) == ("unknown", None, None, [])
    assert api["sade.external"] == "unknown"
    assert api["sade.base_urls"] == base_urls
    assert api["sade.access"]["auth"]["spec"] == "not_declared"
    assert api["sade.priority"]["signals"]["E"] is None
    assert api["sade.priority"]["context"]["public_access"] is None


# ---- chapter 12: base URLs and outside paths ---------------------------------------------------


def address_run(edges=(), settings=None, spec_uploads=(), log_rows=()):
    nodes = {"gw": {"kind": "service", "name": "gw"}, "b": {"kind": "service", "name": "b"}}
    code = inventory(code_api("b", "GET", "/b/items/{itemId}"), code_api("b", "POST", "/b/items"))
    inv, _ = run(
        code_inventory=code,
        code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": list(edges)},
        log_inventory=logs(*log_rows),
        settings=settings or {},
        spec_uploads=list(spec_uploads),
    )
    return apis(inv)


def test_12_base_urls_sources_order_and_filters():
    settings = {"address_services": [
        {"address": "b-internal:8080", "service": "b"},  # no dot
        {"address": "10.0.0.5:8080", "service": "b"},  # IP
        {"address": "Shop.Example.com:8443", "service": "b"},  # lower case, port dropped
    ]}
    route = route_edge({"kind": "segment_prefix", "path": "/b", "host": "api.example.com"})
    rows = (log_api("b", "GET", "/b/items/1", **{"sade.base_urls": [
        {"scheme": "https", "domain": "shop.example.com", "calls": 5},  # same domain as settings
        {"scheme": "https", "domain": "m.example.com", "calls": 9},
        {"scheme": None, "domain": "localhost", "calls": 7},
        {"scheme": "http", "domain": "192.168.0.3", "calls": 2},
    ]}),)
    public = spec({"/b/items/{id}": {"get": {"responses": {}}}}, servers=[{"url": "https://docs.example.com/v1"}, {"url": "http://localhost:8080"}, {"url": "http://203.0.113.9"}])
    got = address_run([route], settings, [SpecUpload("b", public)], rows)
    assert got["b:GET:/b/items/{}"]["sade.base_urls"] == [
        {"url": "https://shop.example.com", "from": "settings", "calls": 5},  # merged: settings first, scheme and calls from the log
        {"url": "https://m.example.com", "from": "log", "calls": 9},
        {"url": "api.example.com", "from": "code_route", "calls": None},  # no scheme is guessed
        {"url": "https://docs.example.com", "from": "spec", "calls": None},  # path dropped, localhost and IP left out
    ]
    # settings and route hosts are per service and per reached API; the spec and logs were only for GET
    assert got["b:POST:/b/items"]["sade.base_urls"] == [
        {"url": "shop.example.com", "from": "settings", "calls": None},
        {"url": "api.example.com", "from": "code_route", "calls": None},
    ]


def test_12_no_address_gives_empty_list():
    assert address_run()["b:GET:/b/items/{}"]["sade.base_urls"] == []


def test_12_external_paths_from_log_route_and_settings():
    route = route_edge({"kind": "prefix", "path": "/gw/"}, {"kind": "replace_prefix", "from": "/gw", "to": ""})
    settings = {"gateway_rules": [{"prefix": "/api/b", "service": "b", "rewrite_to": "/b"}]}
    rows = (log_api("b", "GET", "/gw/b/items/{}"),)  # seen in front of the gateway, rewritten by the route
    got = address_run([route], settings, log_rows=rows)
    # v1.6.1: the log path and the route path have one key: one row, named spelling, first source; the route that
    # also configures the logged path is kept apart as configured_by
    assert got["b:GET:/b/items/{}"]["sade.external_paths"] == [
        {"path": "/gw/b/items/{itemId}", "from": "log", "configured_by": "code_route"},
        {"path": "/api/b/items/{itemId}", "from": "settings_gateway"},
    ]
    assert got["b:POST:/b/items"]["sade.external_paths"] == [{"path": "/gw/b/items", "from": "code_route"}, {"path": "/api/b/items", "from": "settings_gateway"}]


def test_12_unchanged_path_is_not_an_outside_path():
    identity = route_edge({"kind": "segment_prefix", "path": "/b"})
    got = address_run([identity], log_rows=(log_api("b", "GET", "/b/items/1"),))
    assert got["b:GET:/b/items/{}"]["sade.external_paths"] == []
    set_path = route_edge({"kind": "exact", "path": "/legacy/add"}, {"kind": "set_path", "path": "/b/items"})
    assert address_run([set_path])["b:POST:/b/items"]["sade.external_paths"] == [{"path": "/legacy/add", "from": "code_route"}]
    # the service path itself, spelled with other names, is not an outside path either
    renamed = route_edge({"kind": "segment_prefix", "path": "/b"})
    rows = (log_api("b", "GET", "/b/items/{}"),)
    assert address_run([renamed], log_rows=rows)["b:GET:/b/items/{}"]["sade.external_paths"] == []


@pytest.mark.parametrize(
    ("match", "path"),
    [
        ({"kind": "prefix", "path": "/api/"}, "/api/**"),
        ({"kind": "segment_prefix", "path": "/api"}, "/api/**"),
        ({"kind": "prefix", "path": "/ap"}, "/ap**"),
        ({"kind": "template", "path": "/old/{id}"}, "/old/{id}"),
    ],
)
def test_12_set_path_route_from_a_prefix_is_a_pattern(match, path):
    route = route_edge(match, {"kind": "set_path", "path": "/b/items"})
    assert address_run([route])["b:POST:/b/items"]["sade.external_paths"] == [{"path": path, "from": "code_route"}]


def test_12_external_paths_are_not_cut_after_twenty_routes():
    routes = [route_edge({"kind": "segment_prefix", "path": f"/outside{i}"},
                         {"kind": "set_path", "path": "/b/items"}) for i in range(25)]
    assert len(address_run(routes)["b:POST:/b/items"]["sade.external_paths"]) == 25


def test_12_wildcard_host_is_not_a_base_url():
    route = route_edge({"kind": "segment_prefix", "path": "/b", "host": "*.example.com"})
    assert address_run([route])["b:GET:/b/items/{}"]["sade.base_urls"] == []


def test_12_http_and_https_of_one_domain_stay_two_rows():
    settings = {"address_services": [{"address": "shop.example.com", "service": "b"}]}
    route = route_edge({"kind": "segment_prefix", "path": "/b", "host": "shop.example.com"})
    rows = (log_api("b", "GET", "/b/items/1", **{"sade.base_urls": [
        {"scheme": "http", "domain": "shop.example.com", "calls": 3},
        {"scheme": "https", "domain": "shop.example.com", "calls": 8},
    ]}),)
    got = address_run([route], settings, log_rows=rows)
    # the rows without a scheme (settings, route) join https, the one with more calls
    assert got["b:GET:/b/items/{}"]["sade.base_urls"] == [
        {"url": "https://shop.example.com", "from": "settings", "calls": 8},
        {"url": "http://shop.example.com", "from": "log", "calls": 3},
    ]


# ---- chapter 10: code block and summary --------------------------------------------------------


def test_10_summary_prefers_customer_spec():
    gen = generated("s", paths={"/a": {"get": {"summary": "gen a"}}, "/b2": {"get": {"summary": "gen b", "x-sade-inventory-path": "/b"}}})
    inv, _ = run(
        code_inventory=inventory(code_api("s", "GET", "/a"), code_api("s", "GET", "/b")),
        generated_specs=[gen],
        spec_uploads=[SpecUpload("s", spec({"/a": {"get": {"summary": "customer a", "responses": {}}}}))],
    )
    assert apis(inv)["s:GET:/a"]["sade.summary"] == "customer a"
    assert apis(inv)["s:GET:/b"]["sade.summary"] == "gen b"


def test_10_generated_spec_is_not_a_spec_source():
    inv, _ = run(code_inventory=inventory(code_api("s", "GET", "/a")), generated_specs=[generated("s", paths={"/a": {"get": {}}})])
    api = apis(inv)["s:GET:/a"]
    assert api["sade.sources"]["spec"] is False and api["sade.status"] == "unknown"
    assert inv["sade.services"][0]["sources"]["spec"] is False


def test_empty_inputs_give_empty_results():
    inv, flow = run()
    assert inv == {"sade.run_id": "r", "sade.services": [], "sade.apis": []}
    assert flow == {"sade.run_id": "r", "nodes": [], "edges": [], "unresolved": [], "layers": {"code": {"nodes": [], "edges": []}, "spec": {"nodes": [], "edges": []}, "log": {"nodes": [], "edges": []}}}


def test_5_log_labels_from_log_analysis_make_log_only_api_analyzed():
    """log_analysis.aggregate output fed to the mapper: the field turns value_unavailable into analyzed."""
    from sade_analysis_worker.log_analysis import aggregate

    rows = [{"service": "s", "method": "GET", "path": p, "status": "200", "calls": "2",
             "first_seen": "2026-11-01 00:00:00", "last_seen": "2026-11-01 01:00:00"} for p in ("/labelled/7", "/plain")]
    labels = [{"service": "s", "method": "GET", "path": "/labelled/7", "label": "PHONE", "n": "2"}]
    window = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}

    before = aggregate.inventory("log-1", window, rows, labels)
    for api in before["sade.apis"]:
        del api["sade.sensitive_labels"]  # a log_inventory row from before 3b-2
    found = apis(run(log_inventory=before)[0])
    assert {k: v["sade.sensitive_state"] for k, v in found.items()} == {"s:GET:/labelled/{}": "value_unavailable", "s:GET:/plain": "value_unavailable"}

    after = aggregate.inventory("log-2", window, rows, labels)
    found = apis(run(log_inventory=after)[0])
    assert found["s:GET:/labelled/{}"]["sade.sensitive_state"] == "analyzed"
    assert found["s:GET:/labelled/{}"]["sade.sensitive_labels"] == ["PHONE"]
    assert found["s:GET:/plain"]["sade.sensitive_state"] == "analyzed"  # looked at, nothing found
    assert found["s:GET:/plain"]["sade.sensitive_labels"] == []


# ---- chapter 4 (11-27): requests a gateway answered itself ---------------------------------------

def answered(service, method, path, kind, calls=1, status="200"):
    return {"sade.service": service, "http.request.method": method, "sade.path_template": path,
            "sade.traffic_kind": kind, "sade.calls": calls, "sade.status_counts": {status: calls},
            "sade.first_seen": "2026-11-01T01:00:00Z", "sade.last_seen": "2026-11-01T02:00:00Z"}


def gateway_logs(apis, items, totals=None):
    doc = logs(*apis)
    if totals is None:
        found = {}
        for item in items:
            key = (item["sade.service"], item["sade.traffic_kind"])
            found[key] = found.get(key, 0) + item["sade.calls"]
        totals = [{"sade.service": s, "sade.traffic_kind": k, "sade.calls": n} for (s, k), n in sorted(found.items())]
    doc["sade.gateway_answered"] = {"apis": list(items), "truncated": False, "totals": totals}
    return doc


GW = "www.example.com"
SPEC = {"/api/news/{slug}": {"get": {}}, "/uploads/news/{name}": {"get": {}}, "/files/sanitized/{id}": {"get": {}}}


def gateway_run(items, apis=(), settings=None, flow=True):
    return run(
        spec_uploads=[SpecUpload("news", spec(SPEC), None)],
        log_inventory=gateway_logs(list(apis), items),
        log_flow=calls_flow((GW, "news", 5)) if flow else None,
        settings=settings or {},
    )


def test_4_gateway_pages_static_files_redirects_and_probes_are_not_apis():
    items = [answered(GW, "GET", "/", "page", 30), answered(GW, "GET", "/about", "page", 2),
             answered(GW, "GET", "/assets/app.js", "static", 9), answered(GW, "GET", "/.env", "probe", 3, "503"),
             answered(GW, "GET", "/.well-known/acme-challenge/x1", "static", 1),
             answered(GW, "GET", "/news/1", "redirect", 4, "301")]
    inv, _ = gateway_run(items)
    assert sorted(apis(inv)) == ["news:GET:/api/news/{}", "news:GET:/files/sanitized/{}", "news:GET:/uploads/news/{}"]
    service = next(s for s in inv["sade.services"] if s["sade.service"] == GW)
    assert service["sade.gateway_traffic"] == {"calls": 49, "kinds": {"page": 32, "probe": 3, "redirect": 4, "static": 10},
                                               "declared_calls": 0, "truncated": False}


def test_4_a_declared_path_the_gateway_served_itself_stays_an_api_with_its_calls():
    # nginx serves /uploads/news/* from disk; the app's spec declares the path, so it is that API's traffic
    items = [answered(GW, "GET", "/uploads/news/a1.webp", "static", 6), answered(GW, "GET", "/", "page", 3)]
    inv, _ = gateway_run(items)
    upload = apis(inv)["news:GET:/uploads/news/{}"]
    assert upload["sade.usage"]["calls"] == 6 and upload["sade.sources"] == {"code": False, "spec": True, "log": True}
    assert upload["sade.log_via"] == [{"service": GW, "calls": 6, "matched_by": "gateway_answered"}]
    service = next(s for s in inv["sade.services"] if s["sade.service"] == GW)
    assert service["sade.gateway_traffic"]["declared_calls"] == 6


def test_4_gateway_answers_do_not_add_to_the_apps_own_calls():
    # a 503 nginx answered for an API the app also logged: the app's count stays the API's count (chapter 4)
    items = [answered(GW, "GET", "/api/news/hello", "api", 2, "503")]
    inv, _ = gateway_run(items, apis=[log_api("news", "GET", "/api/news/{slug}", calls=7)])
    news = apis(inv)["news:GET:/api/news/{}"]
    assert news["sade.usage"]["calls"] == 7
    assert news["sade.log_via"] == [{"service": GW, "calls": 2, "matched_by": "gateway_answered"}]


def test_4_gateway_answers_join_a_declared_api_of_its_own_service_first():
    items = [answered(GW, "GET", "/status/page", "page", 2)]
    inv, _ = run(spec_uploads=[SpecUpload(GW, spec({"/status/page": {"get": {}}}), None)],
                 log_inventory=gateway_logs([], items))
    assert apis(inv)[f"{GW}:GET:/status/page"]["sade.usage"]["calls"] == 2


def test_4_undeclared_api_requests_the_gateway_answered_stay_marked():
    items = [answered(GW, "POST", "/api/graphql", "api", 3, "503"), answered(GW, "POST", "/api", "api", 1, "503")]
    inv, _ = gateway_run(items)
    found = apis(inv)
    probe = found[f"{GW}:POST:/api/graphql"]
    assert probe["sade.gateway_probe"] is True and probe["sade.usage"]["calls"] == 3
    assert probe["sade.sources"] == {"code": False, "spec": False, "log": True}
    assert found[f"{GW}:POST:/api"]["sade.gateway_probe"] is True
    assert "sade.gateway_probe" not in found["news:GET:/api/news/{}"]


def test_4_without_calls_to_the_app_a_gateway_answer_is_not_moved_to_it():
    # the gateway never passed anything to `news` in the logs: no evidence that /uploads/news/* is its path
    items = [answered(GW, "GET", "/uploads/news/a1.webp", "static", 6)]
    inv, _ = gateway_run(items, flow=False)
    assert apis(inv)["news:GET:/uploads/news/{}"]["sade.usage"]["calls"] == 0


def test_4_a_settings_rule_moves_a_gateway_answer_too():
    items = [answered(GW, "GET", "/media/news/a1.webp", "static", 2)]
    inv, _ = gateway_run(items, flow=False,
                         settings={"gateway_rules": [{"prefix": "/media/", "service": "news", "rewrite_to": "/uploads/"}]})
    assert apis(inv)["news:GET:/uploads/news/{}"]["sade.usage"]["calls"] == 2


# ---- chapter 2 (11-27): alias suggestions ------------------------------------------------------

def suggestion_inputs(log_paths, settings=None, spec_paths=None):
    paths = spec_paths or {f"/api/admin/item{i}": {"get": {}} for i in range(6)}
    return dict(spec_uploads=[SpecUpload("shop-admin", spec(paths), None)],
                log_inventory=logs(*(log_api("shop-api", "GET", p) for p in log_paths)),
                settings=settings or {})


def suggestions_of(inv):
    return {s["sade.service"]: s.get("sade.alias_suggestions") for s in inv["sade.services"]}


def test_2_shared_paths_suggest_an_alias_but_do_not_merge():
    inv, _ = run(**suggestion_inputs([f"/api/admin/item{i}" for i in range(4)] + ["/api/other"]))
    assert suggestions_of(inv)["shop-api"] == [{
        "service": "shop-admin", "display": "shop-admin", "shared_apis": 4, "log_apis": 5,
        "examples": ["GET /api/admin/item0", "GET /api/admin/item1", "GET /api/admin/item2"]}]
    assert "shop-api:GET:/api/admin/item0" in apis(inv)  # still apart until the alias is set
    assert suggestions_of(inv)["shop-admin"] is None


def test_2_no_suggestion_once_the_alias_is_set():
    inv, _ = run(**suggestion_inputs([f"/api/admin/item{i}" for i in range(4)],
                                     settings={"service_aliases": [{"alias": "shop-api", "service": "shop-admin"}]}))
    assert all(value is None for value in suggestions_of(inv).values())


def test_2_too_few_shared_paths_suggest_nothing():
    # two shared APIs, or three among many other APIs (under 30 %), are not enough
    assert suggestions_of(run(**suggestion_inputs(["/api/admin/item0", "/api/admin/item1"]))[0]).get("shop-api") is None
    many = [f"/api/admin/item{i}" for i in range(3)] + [f"/api/mine/x{i}" for i in range(8)]
    assert suggestions_of(run(**suggestion_inputs(many))[0]).get("shop-api") is None


def test_2_ten_shared_paths_are_enough_whatever_the_share():
    spec_paths = {f"/api/admin/item{i}": {"get": {}} for i in range(10)}
    many = [f"/api/admin/item{i}" for i in range(10)] + [f"/api/mine/x{i}" for i in range(40)]
    found = suggestions_of(run(**suggestion_inputs(many, spec_paths=spec_paths))[0])["shop-api"]
    assert found[0]["shared_apis"] == 10 and found[0]["log_apis"] == 50


def test_2_health_paths_and_plain_word_params_do_not_count():
    spec_paths = {"/health": {"get": {}}, "/metrics": {"get": {}}, "/ready": {"get": {}}, "/api/news/{slug}": {"get": {}},
                  "/api/tags/{tag}": {"get": {}}}
    log_paths = ["/health", "/metrics", "/ready", "/api/news/hello", "/api/tags/sports"]
    assert suggestions_of(run(**suggestion_inputs(log_paths, spec_paths=spec_paths))[0]).get("shop-api") is None


def test_2_route_params_count_as_shared():
    spec_paths = {"/api/news/{slug}": {"get": {}}, "/api/tags/{tag}": {"get": {}}, "/api/items/{id}/parts": {"get": {}}}
    log_paths = ["/api/news/{slug}", "/api/tags/{tag}", "/api/items/{id}/parts"]
    found = suggestions_of(run(**suggestion_inputs(log_paths, spec_paths=spec_paths))[0])["shop-api"]
    assert found[0]["shared_apis"] == 3


def test_2_the_same_path_with_another_method_is_not_shared():
    # GET and PATCH /api/account/settings are two APIs: only method and path together count
    spec_paths = {f"/api/account/item{i}": {"get": {}} for i in range(4)}
    log = [log_api("shop-api", "PATCH", f"/api/account/item{i}") for i in range(4)]
    inv, _ = run(spec_uploads=[SpecUpload("shop-admin", spec(spec_paths), None)], log_inventory=logs(*log))
    assert suggestions_of(inv).get("shop-api") is None
    log += [log_api("shop-api", "GET", f"/api/account/item{i}") for i in range(3)]
    inv, _ = run(spec_uploads=[SpecUpload("shop-admin", spec(spec_paths), None)], log_inventory=logs(*log))
    assert suggestions_of(inv)["shop-api"][0]["shared_apis"] == 3


def test_2_a_code_star_method_does_not_make_a_shared_api():
    inv, _ = run(code_inventory=inventory(*(code_api("shop-admin", "*", f"/api/account/item{i}") for i in range(4))),
                 log_inventory=logs(*(log_api("shop-api", "PATCH", f"/api/account/item{i}") for i in range(4))))
    assert suggestions_of(inv).get("shop-api") is None


# The spec was uploaded under the domain, which is also nginx's service.name; the app logs as another name.
DOMAIN_SPEC = {"/api/account/settings": {"get": {}, "patch": {}}, "/api/news/{slug}": {"get": {}},
               "/api/notices": {"get": {}}, "/api/events": {"get": {}}}


def domain_inputs(settings=None):
    app_rows = [log_api("shop-app", "GET", "/api/account/settings", calls=1),
                log_api("shop-app", "GET", "/api/news/{slug}", calls=4),
                log_api("shop-app", "GET", "/api/notices", calls=2)]
    nginx = [answered(GW, "GET", "/", "page", 30), answered(GW, "GET", "/assets/app.js", "static", 9),
             answered(GW, "POST", "/api/graphql", "api", 1, "503")]
    # nginx's copies of the forwarded requests were dropped by log analysis (same request IDs as the app's lines)
    return dict(spec_uploads=[SpecUpload(GW, spec(DOMAIN_SPEC), None)], log_inventory=gateway_logs(app_rows, nginx),
                log_flow=calls_flow((GW, "shop-app", 7)), settings=settings or {})


def test_2_spec_under_the_gateway_domain_suggests_the_app_name_not_the_domain():
    inv, _ = run(**domain_inputs())
    found = apis(inv)
    # before the alias: the same API twice, once per name
    assert found[f"{GW}:GET:/api/account/settings"]["sade.usage"]["calls"] == 0
    assert found["shop-app:GET:/api/account/settings"]["sade.usage"]["calls"] == 1
    suggestion, = suggestions_of(inv)["shop-app"]
    assert suggestion["service"] == GW and suggestion["shared_apis"] == 3
    # the domain has a spec, so it is never the one suggested to be renamed
    assert suggestions_of(inv)[GW] is None


def test_2_after_the_alias_the_app_rows_join_the_domain_spec_and_nginx_pages_stay_out():
    inv, _ = run(**domain_inputs({"service_aliases": [{"alias": "shop-app", "service": GW}]}))
    found = apis(inv)
    settings = found[f"{GW}:GET:/api/account/settings"]
    assert settings["sade.usage"]["calls"] == 1 and settings["sade.sources"]["log"] is True  # the app's line, once
    assert found[f"{GW}:PATCH:/api/account/settings"]["sade.usage"]["calls"] == 0  # another API
    assert found[f"{GW}:GET:/api/news/{{}}"]["sade.usage"]["calls"] == 4
    assert not any(k.startswith("shop-app:") for k in found)
    # nginx's own pages and files are not APIs of the merged service; its undeclared API request stays marked
    assert f"{GW}:GET:/" not in found and f"{GW}:GET:/assets/app.js" not in found
    assert found[f"{GW}:POST:/api/graphql"]["sade.gateway_probe"] is True
    service = next(s for s in inv["sade.services"] if s["sade.service"] == GW)
    assert service["sade.gateway_traffic"]["kinds"] == {"api": 1, "page": 30, "static": 9}
    assert "sade.alias_suggestions" not in service


def test_4_rows_the_inventory_hides_are_still_stored_with_their_marks():
    # The inventory list and its counts leave gateway_probe and external_target rows out (backend), so the
    # mapper must keep both rows and both marks: Flow's External edge and API details read them.
    import json

    from sade_analysis_worker.mapping.store import inventory_row

    inv, _ = gateway_run([answered(GW, "POST", "/api/graphql", "api", 3, "503")])
    probe = apis(inv)[f"{GW}:POST:/api/graphql"]
    assert json.loads(inventory_row("run-1", probe)[-1])["sade.gateway_probe"] is True

    log_inventory, log_flow = outbound("files.example.net", "/api/v1/filescan", 2)
    inv, flow = run(code_inventory=inventory(code_api("customer", "GET", "/me")), log_inventory=log_inventory, log_flow=log_flow)
    key = "files.example.net:GET:/api/v1/filescan"
    row = inventory_row("run-1", apis(inv)[key])
    assert row[1] == key and json.loads(row[-1])["sade.external_target"] is True
    edge = {e["id"]: e for e in flow["edges"]}["svc:customer->ext:files.example.net#http"]
    assert [a["to_api"] for a in edge["apis"]] == [key]
    assert "sade.gateway_probe" not in json.loads(inventory_row("run-1", apis(inv)["customer:GET:/me"])[-1])


def test_11_methods_narrow_at_every_gateway_like_the_code_scan():
    """edge forwards GET only, gw POST only: POST /b/items passes gw but no request from outside carries it there."""
    def reachable(code_method, edge_methods, gw_methods):
        nodes = {s: {"kind": "service", "name": s} for s in ("edge", "gw", "b")}
        edges = [hop("edge", "gw", "/", methods=edge_methods), hop("gw", "b", methods=gw_methods)]
        inv, _ = run(code_inventory=inventory(code_api("b", code_method, "/b/items")),
                     code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": edges},
                     log_inventory=logs(), log_flow={"sade.services": [], "sade.calls": [], "sade.clients": []}, settings={})
        return apis(inv)[f"b:{code_method}:/b/items"]["sade.reachable"]

    assert reachable("POST", ["GET"], ["POST"]) is None          # gw takes it, edge does not forward it
    assert reachable("POST", ["GET", "POST"], ["POST"]) is True
    assert reachable("*", ["GET"], ["POST"]) is None             # an any-method API: {POST} & {GET} is empty
    assert reachable("*", ["GET"], None) is True                 # GET passes both


def test_12_the_code_scan_s_outside_paths_through_every_hop_are_used_as_they_are():
    """code_inventory exposure.urls (the code scan followed edge -> gateway -> service): those paths, not a one-hop
    rebuild from the route; an API without them still gets the route's own outside path."""
    nodes = {"gw": {"kind": "service", "name": "gw"}, "b": {"kind": "service", "name": "b"}}
    post = code_api("b", "POST", "/b/items")
    post["exposure"] = {"status": "EXPOSED", "urls": [
        {"url": "https://api.example.com/api/gw/b/items", "path": "/api/gw/b/items", "gateways": ["edge", "gw"]}]}
    route = route_edge({"kind": "prefix", "path": "/gw/"}, {"kind": "replace_prefix", "from": "/gw", "to": ""})
    inv, _ = run(code_inventory=inventory(code_api("b", "GET", "/b/items/{itemId}"), post),
                 code_flow={"scan": {"id": "s1"}, "nodes": nodes, "edges": [route]}, log_inventory=logs(), settings={})
    got = apis(inv)
    assert got["b:POST:/b/items"]["sade.external_paths"] == [{"path": "/api/gw/b/items", "from": "code_route"}]
    assert got["b:GET:/b/items/{}"]["sade.external_paths"] == [{"path": "/gw/b/items/{itemId}", "from": "code_route"}]


def _service_of(inv, name):
    return next((s for s in inv["sade.services"] if s["sade.service"] == name), None)




# ---- names the code scan read (Compose key, container_name, OTEL_SERVICE_NAME, app name) ----------------

def _named_flow(service, *names, kind="container_name"):
    node = {"kind": "service", "name": service, "evidence": [{"file": "docker-compose.yml", "line": 1}],
            "aliases": [{"name": n, "kind": kind} for n in names]}
    return {"nodes": {"service_" + service: node}, "edges": []}


def test_2_a_log_under_a_declared_container_name_joins_with_only_two_apis():
    # Too few shared APIs for the automatic merge by APIs; the Compose file says the container is this service.
    code = inventory(code_api("payment", "POST", "/payments"), code_api("payment", "GET", "/payments/{id}"))
    inv, flow = run(code_inventory=code, code_flow=_named_flow("payment", "shop-payment-1"),
                    log_inventory=logs(log_api("shop-payment-1", "POST", "/payments")))
    assert _service_of(inv, "shop-payment-1") is None
    assert apis(inv)["payment:POST:/payments"]["sade.usage"]["calls"] == 1
    assert _service_of(inv, "payment")["sade.auto_aliases"] == [
        {"alias": "shop-payment-1", "source": "code", "kind": "container_name"}]
    assert {n["id"] for n in flow["nodes"] if n["id"].startswith("svc:")} == {"svc:payment"}


def test_2_a_name_two_code_services_declare_joins_neither():
    code = inventory(code_api("orders", "GET", "/orders"), code_api("users", "GET", "/users"))
    flow = {"nodes": {**_named_flow("orders", "app")["nodes"], **_named_flow("users", "app")["nodes"]}, "edges": []}
    inv, _ = run(code_inventory=code, code_flow=flow, log_inventory=logs(log_api("app", "GET", "/orders")))
    assert _service_of(inv, "app") is not None
    assert all("sade.auto_aliases" not in s for s in inv["sade.services"])


def test_2_a_declared_name_unused_by_specs_and_logs_is_not_listed():
    code = inventory(code_api("payment", "POST", "/payments"))
    inv, _ = run(code_inventory=code, code_flow=_named_flow("payment", "payment-1"))
    assert "sade.auto_aliases" not in _service_of(inv, "payment")


# ---- request hosts a log names in place of a service (chapter 2, 11-29) -----------------------------

def _host_logs():
    rows = [log_api("shop.example.com", "GET", "/api/items"), log_api("203.0.113.7", "GET", "/api/items"),
            log_api("shop-api", "GET", "/api/items")]
    flow = {"sade.window": WINDOW,
            "sade.services": [{"sade.service": "shop.example.com", "hosts": ["nginx"]},
                              {"sade.service": "203.0.113.7", "hosts": ["nginx"]},
                              {"sade.service": "shop-api", "hosts": ["c0ffee", "beef01"]}],
            "sade.calls": [{"from": "clients", "to": "shop.example.com", "to_type": "service", "count": 5},
                           {"from": "clients", "to": "203.0.113.7", "to_type": "service", "count": 2},
                           {"from": "shop.example.com", "to": "shop-api", "to_type": "service", "count": 5}]}
    return logs(*rows), flow


def test_2_a_domain_or_ip_written_by_one_gateway_is_a_request_host_not_a_service():
    log_inventory, log_flow = _host_logs()
    code = inventory(code_api("shop-api", "GET", "/api/items"))
    code_flow = {"nodes": {"service_nginx": {"kind": "service", "name": "nginx", "evidence": [{"file": "n.conf", "line": 1}]},
                           "service_shop": {"kind": "service", "name": "shop-api", "evidence": [{"file": "a", "line": 1}]}},
                 "edges": []}
    inv, flow = run(code_inventory=code, code_flow=code_flow, log_inventory=log_inventory, log_flow=log_flow)
    ids = {n["id"]: n for n in flow["nodes"]}
    assert {"host:shop.example.com", "host:203.0.113.7"} <= set(ids)
    assert ids["host:shop.example.com"]["type"] == "host"
    assert not {"svc:shop.example.com", "svc:203.0.113.7"} & set(ids)
    pairs = {(e["source"], e["target"]) for e in flow["edges"]}
    assert ("host:shop.example.com", "svc:nginx") in pairs and ("host:203.0.113.7", "svc:nginx") in pairs
    assert ("svc:nginx", "svc:shop-api") in pairs
    assert not any(e["target"] == "svc:shop-api" and e["source"].startswith("client:") for e in flow["edges"])
    assert {s["sade.service"] for s in inv["sade.services"]} == {"nginx", "shop-api"}
    # the gateway's rows join the API of the service it passed them to: one row, no nginx-only copy
    assert set(apis(inv)) == {"shop-api:GET:/api/items"}


def test_2_a_dotted_name_with_several_writers_stays_a_service():
    log_inventory, log_flow = _host_logs()
    log_flow["sade.services"][0]["hosts"] = ["nginx-a", "nginx-b"]
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    assert "svc:shop.example.com" in {n["id"] for n in flow["nodes"]}


def test_2_pods_of_one_gateway_are_one_writer():
    # Two pods of one nginx Deployment wrote the host's rows: they are one program, as they are one service.
    log_inventory, log_flow = _host_logs()
    log_flow["sade.services"][0]["hosts"] = ["nginx-7d9f8b6c4-x2kqp", "nginx-7d9f8b6c4-q5wtz"]
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    ids = {n["id"] for n in flow["nodes"]}
    assert "host:shop.example.com" in ids and "svc:shop.example.com" not in ids
    pairs = {(e["source"], e["target"]) for e in flow["edges"]}
    assert ("host:shop.example.com", "svc:nginx") in pairs


def _shared_host_logs():
    # orders (a pod) and pay (a container ID) each log their own requests under the internal host they were sent to.
    host = "api.internal.example.com"
    rows = [log_api(host, "GET", "/orders", calls=6, **{"sade.writers": ["orders"]}),
            log_api(host, "GET", "/pay", calls=3, **{"sade.writers": ["c0ffee01"]}),
            log_api(host, "GET", "/health", calls=4, **{"sade.writers": ["c0ffee01", "orders"]}),
            log_api("orders", "GET", "/orders/{id}"), log_api("pay", "GET", "/pay/{id}")]
    flow = {"sade.window": WINDOW,
            "sade.services": [{"sade.service": host, "hosts": ["c0ffee01", "orders-7d9f8b6c4-k8m2q"]},
                              {"sade.service": "orders", "hosts": ["orders-7d9f8b6c4-x2kqp"]},
                              {"sade.service": "pay", "hosts": ["c0ffee01"]},
                              {"sade.service": "web", "hosts": ["web"]}],
            "sade.calls": [{"from": "clients", "to": host, "to_type": "service", "count": 9},
                           {"from": "web", "to": host, "to_type": "service", "count": 4}]}
    return logs(*rows), flow


def test_2_one_host_logged_by_two_services_goes_to_each_of_them():
    log_inventory, log_flow = _shared_host_logs()
    inv, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    assert set(apis(inv)) == {"orders:GET:/orders", "pay:GET:/pay", "orders:GET:/health", "pay:GET:/health",
                              "orders:GET:/orders/{}", "pay:GET:/pay/{}"}
    assert "api.internal.example.com" not in {s["sade.service"] for s in inv["sade.services"]}
    ids = {n["id"] for n in flow["nodes"]}
    assert "host:api.internal.example.com" in ids and "svc:api.internal.example.com" not in ids
    counts = {(e["source"], e["target"]): e for e in flow["edges"]}
    assert {("host:api.internal.example.com", "svc:orders"), ("host:api.internal.example.com", "svc:pay"),
            ("svc:web", "host:api.internal.example.com")} <= set(counts)


def test_2_a_host_logged_by_machines_the_logs_do_not_know_stays_a_service():
    # web-01 and web-02 write only the domain's rows: one program on two machines, not two services behind a host.
    log_inventory, log_flow = _one_writer_logs("shop.example.com", "web-01", log_api("shop.example.com", "GET", "/items"))
    log_flow["sade.services"][0]["hosts"] = ["web-01", "web-02"]
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    ids = {n["id"] for n in flow["nodes"]}
    assert "svc:shop.example.com" in ids and "host:shop.example.com" not in ids


# ---- a spec under another name is only suggested (chapter 2, 11-29) ---------------------------------

def _paths(n, prefix="/api/shop/item"):
    return [f"{prefix}{i}" for i in range(n)]


def test_2_a_spec_under_another_name_is_suggested_not_merged():
    inv, _ = run(code_inventory=inventory(*(code_api("api", "GET", p) for p in _paths(12))),
                 spec_uploads=[SpecUpload("shop.example.com", spec({p: {"get": {}} for p in _paths(12)}), None)])
    spec_service = _service_of(inv, "shop.example.com")
    assert spec_service is not None and "sade.auto_aliases" not in (_service_of(inv, "api") or {})
    assert [(s["service"], s["shared_apis"], s["spec_apis"]) for s in spec_service["sade.alias_suggestions"]] == [("api", 12, 12)]


def test_2_a_small_spec_is_suggested_and_a_person_s_rule_merges_it():
    code = inventory(*(code_api("api", "GET", p) for p in _paths(4)))
    uploads = [SpecUpload("api.example.com", spec({p: {"get": {}} for p in _paths(4)}), None)]
    inv, _ = run(code_inventory=code, spec_uploads=uploads)
    assert _service_of(inv, "api.example.com")["sade.alias_suggestions"][0]["service"] == "api"
    inv, _ = run(code_inventory=code, spec_uploads=uploads,
                 settings={"service_aliases": [{"alias": "api.example.com", "service": "api"}]})
    assert _service_of(inv, "api.example.com") is None
    assert {k.split(":")[0] for k in apis(inv)} == {"api"}


def _one_writer_logs(name, writer, *rows):
    flow = {"sade.window": WINDOW, "sade.services": [{"sade.service": name, "hosts": [writer]}],
            "sade.calls": [{"from": "clients", "to": name, "to_type": "service", "count": 3}]}
    return logs(*rows), flow


def test_2_a_dotted_name_that_code_declares_stays_a_service():
    # Review on PR #3: a Kubernetes DNS name in code and logs, written by one Pod, is that service, not an entry.
    name = "orders.prod.svc.cluster.local"
    log_inventory, log_flow = _one_writer_logs(name, "orders-7d9f-abcde", log_api(name, "GET", "/orders", calls=3))
    inv, flow = run(code_inventory=inventory(code_api(name, "GET", "/orders")),
                    log_inventory=log_inventory, log_flow=log_flow)
    assert apis(inv)[f"{name}:GET:/orders"]["sade.usage"]["calls"] == 3
    assert set(apis(inv)) == {f"{name}:GET:/orders"}
    ids = {n["id"] for n in flow["nodes"]}
    assert f"svc:{name}" in ids and f"host:{name}" not in ids and "svc:orders-7d9f-abcde" not in ids


def test_2_a_dotted_name_a_person_merged_stays_a_service():
    log_inventory, log_flow = _one_writer_logs("shop.example.com", "nginx", log_api("shop.example.com", "GET", "/items"))
    inv, flow = run(code_inventory=inventory(code_api("shop-api", "GET", "/items")),
                    log_inventory=log_inventory, log_flow=log_flow,
                    settings={"service_aliases": [{"alias": "shop.example.com", "service": "shop-api"}]})
    assert apis(inv)["shop-api:GET:/items"]["sade.usage"]["calls"] == 1
    assert not any(n["id"].startswith("host:") for n in flow["nodes"])


@pytest.mark.parametrize("name", ["orders.prod.svc.cluster.local", "orders.prod.svc", "orders.service.consul",
                                  "com.acme.orders", "org.acme.orders"])
def test_2_a_service_discovery_and_reverse_dns_names_are_services_even_without_code(name):
    # Kubernetes Service DNS (<service>.<namespace>.svc...), Consul (<service>.service.consul) and reverse-DNS
    # program names (com.acme.orders) name a program, never the address a client typed.
    log_inventory, log_flow = _one_writer_logs(name, "pod-1", log_api(name, "GET", "/orders"))
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    ids = {n["id"] for n in flow["nodes"]}
    assert f"svc:{name}" in ids and f"host:{name}" not in ids


@pytest.mark.parametrize("name", ["kr.shop.example.com", "dev.example.com", "api.example.co.kr"])
def test_2_a_regional_and_environment_subdomains_are_still_request_hosts(name):
    log_inventory, log_flow = _one_writer_logs(name, "nginx", log_api(name, "GET", "/items"))
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow)
    assert f"host:{name}" in {n["id"] for n in flow["nodes"]}


def test_2_a_spec_named_by_its_domain_does_not_stop_a_request_host():
    # People upload a spec under the domain it serves; that label is an address, so the host rule still applies.
    log_inventory, log_flow = _one_writer_logs("shop.example.com", "nginx", log_api("shop.example.com", "GET", "/items"))
    _, flow = run(log_inventory=log_inventory, log_flow=log_flow,
                  spec_uploads=[SpecUpload("shop.example.com", spec({"/items": {"get": {}}}))])
    assert "host:shop.example.com" in {n["id"] for n in flow["nodes"]}


def test_3_split_counts_of_a_request_host_query_the_name_the_log_stored():
    # Review on PR #3: the rows now carry the gateway's name, but the stored log rows still carry the host's.
    seen = []

    def count(*, service, exact_paths, **_):
        seen.append(service)
        return {"exact": {"/reports/2024": stats(2)}, "other": stats(1)} if service == "shop.example.com" else {}

    log_inventory, log_flow = _one_writer_logs("shop.example.com", "nginx",
                                               log_api("shop.example.com", "GET", "/reports/{}", calls=3))
    inv, _ = run(count, code_inventory=inventory(code_api("nginx", "GET", "/reports/2024"),
                                                 code_api("nginx", "GET", "/reports/{year}")),
                 log_inventory=log_inventory, log_flow=log_flow)
    assert seen == ["shop.example.com"]
    found = apis(inv)
    assert found["nginx:GET:/reports/2024"]["sade.usage"]["calls"] == 2
    assert found["nginx:GET:/reports/{}"]["sade.usage"]["calls"] == 1


def test_2_a_domain_a_person_merged_for_its_spec_is_still_the_gateway_s_entry():
    # 8765 after PR #3: specs uploaded under their domains were merged into `api`, and nginx (a code service) wrote the
    # log rows under the same domain. The domain stays where requests came in: clients -> host -> nginx -> api, with
    # no client line straight into api and no api -> api loop.
    name = "admin.example.com"
    rows = [log_api(name, "GET", "/api/items"), log_api("api-1", "GET", "/api/items")]
    log_flow = {"sade.window": WINDOW,
                "sade.services": [{"sade.service": name, "hosts": ["nginx"]}, {"sade.service": "api-1", "hosts": ["c1", "c2"]}],
                "sade.calls": [{"from": "clients", "to": name, "to_type": "service", "count": 5},
                               {"from": name, "to": "api-1", "to_type": "service", "count": 5}]}
    code_flow = {"nodes": {"service_nginx": {"kind": "service", "name": "nginx", "evidence": [{"file": "n.conf", "line": 1}]},
                           "service_api": {"kind": "service", "name": "api", "evidence": [{"file": "a", "line": 1}]}},
                 "edges": []}
    inv, flow = run(code_inventory=inventory(code_api("api", "GET", "/api/items")), code_flow=code_flow,
                    spec_uploads=[SpecUpload(name, spec({"/api/items": {"get": {}}}), None)],
                    log_inventory=logs(*rows), log_flow=log_flow,
                    settings={"service_aliases": [{"alias": name, "service": "api"}, {"alias": "api-1", "service": "api"}]})
    pairs = {(e["source"], e["target"]) for e in flow["edges"]}
    assert (f"host:{name}", "svc:nginx") in pairs and ("svc:nginx", "svc:api") in pairs
    assert ("svc:api", "svc:api") not in pairs
    assert not any(src.startswith("client:") and dst == "svc:api" for src, dst in pairs)
    assert set(apis(inv)) == {"api:GET:/api/items"}


def test_auth_observations_of_logs_reach_the_api_usage_only_when_observed():
    inv, _ = run(log_inventory=logs(
        log_api("shop", "GET", "/api/orders/{}", calls=5, status_counts={"200": 3, "401": 2},
                **{"sade.auth_observed": {"credential": 3, "none": 2}}),
        log_api("shop", "GET", "/health", calls=1)))
    found = apis(inv)
    assert found["shop:GET:/api/orders/{}"]["sade.usage"]["auth_observed"] == {"credential": 3, "none": 2}
    assert "auth_observed" not in found["shop:GET:/health"]["sade.usage"]



def test_conditional_reqwest_resolved_call_keeps_its_construction_evidence():
    flow = {"nodes": {"app": {"kind": "service", "name": "agent"},
                      "target": {"kind": "http_endpoint", "host": "ledger", "port": 8000}},
            "edges": [{"from": "app", "to": "target", "kind": "http_call", "resolution": "resolved",
                       "conditional_call": True, "http_call": {"method": "GET", "path": "/v1", "library": "reqwest"},
                       "evidence": [{"file": "src/main.rs", "line": n} for n in (12, 4, 4, 12)]}]}
    _, graph = run(code_flow=flow)
    edge, = graph["edges"]
    site, = edge["sites"]
    assert site == {"file": "src/main.rs", "line": 12, "resolution": "resolved", "method": "GET",
                    "path": "/v1", "conditional_call": True, "related_locations": [{"file": "src/main.rs", "line": 4}]}


def test_unresolved_reqwest_calls_keep_distinct_builders_at_one_dispatch():
    flow = {"nodes": {"app": {"kind": "service", "name": "agent"}},
            "edges": [{"from": "app", "to": None, "kind": "http_call", "resolution": "unresolved",
                       "conditional_call": True, "http_call": {"method": "GET", "path": "/v1", "library": "reqwest"},
                       "evidence": [{"file": "client.rs", "line": n} for n in (12, builder)]}
                      for builder in (4, 6)]}
    _, graph = run(code_flow=flow)
    unresolved, = graph["unresolved"]
    assert unresolved["count"] == 2
    assert [(rec["count"], rec["line"], rec["related_locations"]) for rec in unresolved["http_evidence"]] == [
        (1, 12, [{"file": "client.rs", "line": line}]) for line in (4, 6)]
