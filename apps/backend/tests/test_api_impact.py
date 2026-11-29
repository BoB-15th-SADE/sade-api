"""Impact of one API from the flow graph (services/impact.py, GET /apis/{api_ref}/impact)."""
from uuid import uuid4

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis, fake_flow, fake_services, insert_run
from sade_backend.services import flow as flows
from sade_backend.services import impact

GRAPH = flows.Graph.from_payload(fake_flow())


def test_follows_only_the_calls_of_this_api_and_the_tables_it_uses():
    r = impact.impact(GRAPH, "order-service:POST:/api/orders", "order-service")
    first = [s for s in r["downstream"] if s["depth"] == 1]
    assert [(s["node"], s["method"], s["path"]) for s in first] == [("payment-service", "POST", "/api/payments")]
    assert first[0]["evidence"] == {"observed": True, "count": 870, "code": "candidate", "estimated": False}
    # The next step is what that payment API calls, not every call of payment-service.
    assert {s["path"] for s in r["downstream"] if s["depth"] == 2} == {"/api/orders/{}/status"}
    assert [(t["table"], t["operation"]) for t in r["tables"] if t["depth"] == 1] == [("orders", "read_write")]
    assert set(r["tables"][0]["labels"]) == {"주소", "카드번호", "전화번호"} and r["tables"][0]["evidence"]["estimated"]
    # Edges of order-service that name no API are kept apart: the API may or may not take part.
    assert {(e["direction"], e["node"]) for e in r["service_level"]} >= {("in", "Clients"), ("out", "geo.example.com")}
    assert "geo.example.com" not in {s["node"] for s in r["downstream"]}


def test_a_gateway_route_brings_in_who_reaches_the_gateway():
    r = impact.impact(GRAPH, "user-service:GET:/api/users/{}", "user-service")
    assert [(s["depth"], s["node"]) for s in r["upstream"]] == [(1, "api-gateway"), (2, "Clients")]
    assert r["upstream"][0]["response_labels"] == ["이메일", "전화번호"]
    assert {"이메일", "전화번호", "카드번호"} <= set(r["sensitive"])


def test_an_api_with_no_flow_reaches_nothing():
    r = impact.impact(flows.Graph.from_payload(None), "x:GET:/a", "x")
    assert not r["flow_available"] and r["upstream"] == r["downstream"] == r["tables"] == r["unresolved_databases"] == []


def test_unresolved_db_evidence_only_follows_the_selected_api_and_its_callees():
    orders = {"method": "POST", "path": "/api/orders", "count": 2}
    payments = {"method": "POST", "path": "/legacy/payments", "count": 3,
                "api_key": "payment-service:POST:/api/payments"}
    sibling = {**orders, "method": "GET"}
    background = {"count": 5}
    unrelated = {**orders, "api_key": None}
    graph = flows.Graph(nodes=GRAPH.nodes, edges=GRAPH.edges, unresolved=[
        {"from": "svc:order-service", "kind": "database", "evidence": [orders, sibling, background, unrelated]},
        {"from": "svc:payment-service", "kind": "database", "evidence": [payments]},
    ])
    result = impact.impact(graph, "order-service:POST:/api/orders", "order-service")
    assert result["unresolved_databases"] == [
        {"parent": "order-service:POST:/api/orders", "count": 2, "evidence": [orders]},
        {"parent": "payment-service:POST:/api/payments", "count": 3, "evidence": [payments]},
    ]


def test_unresolved_http_exposes_only_calls_owned_by_the_selected_api_and_its_callees():
    orders = {"api_key": "order-service:POST:/api/orders", "count": 2, "library": "contentful",
              "file": "catalogue.ts", "line": 21, "conditional_call": True}
    sibling = {**orders, "api_key": "order-service:GET:/api/orders"}
    payments = {**orders, "api_key": "payment-service:POST:/api/payments", "count": 1}
    graph = flows.Graph(nodes=GRAPH.nodes, edges=GRAPH.edges, unresolved=[
        {"from": "svc:order-service", "kind": "http", "http_evidence": [orders, sibling]},
        {"from": "svc:payment-service", "kind": "http", "http_evidence": [payments]},
        {"from": "svc:order-service", "kind": "http", "count": 7},
    ])
    result = impact.impact(graph, orders["api_key"], "order-service")
    assert result["unresolved_http_calls"] == [
        {"parent": orders["api_key"], "count": 2, "evidence": [orders]},
        {"parent": payments["api_key"], "count": 1, "evidence": [payments]},
    ]


def test_the_endpoint_reads_the_selected_run(conn, client):
    run = "impact-test-" + uuid4().hex
    insert_run(conn, run, fake_apis(), fake_services(), latest=False, flow=fake_flow())
    try:
        ref = api_ref.encode("order-service:POST:/api/orders")
        response = client.get(f"/api/v1/apis/{ref}/impact", params={"run_id": run})
        assert response.status_code == 200 and response.headers["SADE-Run-Id"] == run
        body = response.json()
        assert body["flow_available"] and body["downstream"][0]["node"] == "payment-service"
        assert client.get(f"/api/v1/apis/{api_ref.encode('nope:GET:/x')}/impact", params={"run_id": run}).status_code == 404
    finally:
        for table in ("inventory", "service", "flow", "run"):
            conn.execute(f"DELETE FROM result.{table} WHERE run_id=%s", (run,))
