"""Which APIs reach a database's tables, directly or through calls, and which of them the outside can call."""

from sade_backend import api_ref
from sade_backend.dev.fake_results import api
from sade_backend.models import ApiDetail
from sade_backend.services import flow as flows, table_reach


def detail(service, method, path, external):
    raw = api(service, method, path, sources="code", status="documented")
    raw["sade.external"] = external
    return ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})


def test_a_table_lists_its_apis_and_the_external_apis_that_reach_it_through_calls():
    gw = detail("user-service", "POST", "/api/orders", "public")
    order = detail("order-service", "POST", "/orders", "none")
    report = detail("payment-service", "GET", "/reports", "none")
    graph = flows.Graph(
        nodes=[{"id": i, "type": t} for i, t in [("client:clients", "clients"), ("svc:user-service", "service"),
                                                    ("svc:order-service", "service"), ("svc:payment-service", "service"), ("db:pg/orders", "database")]],
        edges=[
            {"id": "c", "source": "client:clients", "target": "svc:payment-service", "kind": "http",
             "apis": [{"from_api": None, "to_api": report.api_key}]},
            {"id": "g", "source": "svc:user-service", "target": "svc:order-service", "kind": "route",
             "apis": [{"from_api": gw.api_key, "to_api": order.api_key}]},
            {"id": "d1", "source": "svc:order-service", "target": "db:pg/orders", "kind": "database", "labels": ["PHONE"],
             "tables": [{"schema": "public", "name": "orders", "operation": "write", "by_api": [order.api_key, "gone:GET:/x"]}]},
            {"id": "d2", "source": "svc:payment-service", "target": "db:pg/orders", "kind": "database", "labels": [],
             "tables": [{"schema": "public", "name": "orders", "operation": "read", "by_api": [report.api_key]}]},
        ])
    result = table_reach.reach(graph, [gw, order, report], "db:pg/orders")
    assert result["node"] == "db:pg/orders"
    [table] = result["tables"]
    assert (table["schema"], table["name"], table["operations"], table["labels"]) == ("public", "orders", ["read", "write"], ["PHONE"])
    # The order API is internal; the report API is called by clients directly, so it is external.
    assert [(a["path"], a["external"]) for a in table["apis"]] == [("/orders", False), ("/reports", True)]
    assert table["unidentified_apis"] == 1
    # The public gateway API reaches the table through the order API, one call up.
    [entry] = table["external_entries"]
    assert (entry["method"], entry["path"], entry["calls"]) == ("POST", "/api/orders", 1)
    assert entry["via"]["path"] == "/orders" and entry["via"]["external"] is False


def test_another_node_has_no_tables():
    graph = flows.Graph(nodes=[{"id": "db:x", "type": "database"}], edges=[])
    assert table_reach.reach(graph, [], "db:x") == {"node": "db:x", "tables": []}
