"""Where each sensitive data type goes: received, returned, passed between services, stored, sent outside, logged."""

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis, fake_flow
from sade_backend.models import ApiDetail, DbAccess, PrivacyTaint
from sade_backend.services import data_flows, flow as flows

HISTORY = {"first_found_at": None, "last_found_at": None, "first_called_at": None, "last_called_at": None,
           "last_call": "not_called"}


def _apis() -> list[ApiDetail]:
    return [ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"]), "history": HISTORY})
            for raw in fake_apis()]


def _rows(result, label, kind):
    return [r for t in result.types if t.label == label for r in t.rows if r.kind == kind]


def test_lists_each_place_a_type_goes_with_ids_on_the_graph():
    graph = flows.Graph.from_payload(fake_flow())
    result = data_flows.analyze(graph, _apis())

    assert result.flow_available is True
    card_type = next(t for t in result.types if t.label == "card_number")
    assert (card_type.category, card_type.sensitivity) == ("financial", "high")
    card = _rows(result, "card_number", "collect")
    assert [(r.service, r.method, r.path, r.field) for r in card] == [
        ("order-service", "POST", "/api/orders", "payment.cardNumber")]
    # user-service returns the phone number to order-service: a transfer back on the call.
    phone = _rows(result, "phone", "transfer")
    assert [(r.service, r.direction, r.target) for r in phone] == [
        ("user-service", "response", "order-service GET /api/orders/{}")]
    assert phone[0].edge_ids == ["svc:user-service->svc:order-service#http"]
    # The mapper copies the calling API's labels onto an outside call: shown, but not as certain.
    outside = _rows(result, "account_number", "external")
    assert [(r.target, r.certain) for r in outside] == [("api.pg-gateway.example:443", False)]

    node_ids, edge_ids = graph.node_ids(), {e["id"] for e in graph.edges}
    for t in result.types:
        for r in t.rows:
            assert set(r.node_ids) <= node_ids and set(r.edge_ids) <= edge_ids


def test_a_traced_write_is_stored_and_an_untraced_one_is_only_inferred():
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    signup.code.db_access = [DbAccess.model_validate({
        "database": "db:postgresql/user-db:5432/users", "system": "postgresql", "operation": "write",
        "tables": [{"name": "users", "schema": None}], "entity_type": None, "repository_call": None,
        "resolution": "resolved", "evidence": []})]
    table = "users"
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "partial", "unresolved": [], "findings": [
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "database", "file": "UserController.java", "line": 52}, "via": []},
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "log", "file": "UserService.java", "line": 9, "call": "log.info"}, "via": []}]})

    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)

    stored = _rows(result, "email", "store")
    assert [(r.field, r.target, r.certain, r.line) for r in stored if r.path == "/api/users"] == [
        ("email", table, True, 52)]
    # The password is received by the same API and the table is written, but no trace reaches it.
    inferred = _rows(result, "password", "store")
    assert [(r.path, r.target, r.certain) for r in inferred] == [("/api/users", table, False)]
    logged = _rows(result, "email", "log")
    assert [(r.field, r.target, r.file) for r in logged] == [("email", "log.info", "UserService.java")]

    # Once the taint analysis of the API is complete, a received label it sends to no table is not inferred stored.
    signup.code.privacy_taint = signup.code.privacy_taint.model_copy(update={"status": "complete"})
    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)
    assert [r for r in _rows(result, "password", "store") if r.path == "/api/users"] == []
    assert [(r.target, r.certain) for r in _rows(result, "email", "store") if r.path == "/api/users"] == [(table, True)]


def test_the_traced_table_and_outside_path_of_a_sink_are_used_and_settle_inferred_outside_calls():
    apis = _apis()
    refund = next(a for a in apis if a.api_key == "payment-service:POST:/api/payments/{}/refund")
    refund.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": {"field": "refundAccount", "file": "PaymentController.java", "line": 30, "types": ["account_number"]},
         "sink": {"kind": "http", "file": "RefundService.java", "line": 61, "method": "POST", "path": "/v1/refunds"},
         "via": []}]})
    graph = flows.Graph.from_payload(fake_flow())

    outside = _rows(data_flows.analyze(graph, apis), "account_number", "external")
    assert [(r.target, r.certain, r.line) for r in outside if r.certain] == [("POST /v1/refunds", True, 61)]
    # The mapper copies the label onto the API's call to the PG: kept as inferred while the taint result agrees ...
    assert [r.target for r in outside if not r.certain] == ["api.pg-gateway.example:443"]

    # ... and dropped once the complete taint result sends the label to no outside host.
    refund.code.privacy_taint = refund.code.privacy_taint.model_copy(update={"findings": []})
    assert _rows(data_flows.analyze(graph, apis), "account_number", "external") == []


def test_an_empty_run_has_no_types():
    assert data_flows.analyze(flows.Graph(nodes=[], edges=[]), []).model_dump() == {"flow_available": False, "types": []}
