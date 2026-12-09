"""Where each sensitive data type goes: received, returned, passed between services, stored, sent outside, logged.
Every row is a fact from code, spec or logs; nothing is guessed from the tables an API happens to touch."""

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis, fake_flow
from sade_backend.models import ApiDetail, DbAccess, NextRoute, PrivacyTaint
from sade_backend.services import data_flows, flow as flows

HISTORY = {"first_found_at": None, "last_found_at": None, "first_called_at": None, "last_called_at": None,
           "last_call": "not_called"}


def _apis() -> list[ApiDetail]:
    return [ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"]), "history": HISTORY})
            for raw in fake_apis()]


def _rows(result, label, kind):
    return [r for t in result.types if t.label == label for r in t.rows if r.kind == kind]


def _writes(api: ApiDetail, *tables: str) -> None:
    api.code.db_access = [DbAccess.model_validate({
        "database": None, "system": "postgresql", "operation": op, "tables": [{"name": t, "schema": None}],
        "entity_type": None, "repository_call": None, "resolution": "unresolved", "evidence": []})
        for t, op in ((t, "write") for t in tables)] + [DbAccess.model_validate({
            "database": None, "system": "postgresql", "operation": "read", "tables": [{"name": "session", "schema": None}],
            "entity_type": None, "repository_call": None, "resolution": "unresolved", "evidence": []})]


def test_lists_each_place_a_type_goes_with_ids_on_the_graph():
    graph = flows.Graph.from_payload(fake_flow())
    result = data_flows.analyze(graph, _apis())

    assert result.flow_available is True
    assert next(t for t in result.types if t.label == "card_number").category == "financial"
    collect = _rows(result, "card_number", "collect")
    assert [(r.service, r.method, r.path, r.field, r.evidence) for r in collect] == [
        ("order-service", "POST", "/api/orders", "payment.cardNumber", ["code"])]
    # user-service returns the phone number to order-service: a transfer back on the call.
    phone = _rows(result, "phone", "transfer")
    assert [(r.service, r.direction, r.target) for r in phone] == [
        ("user-service", "response", "order-service GET /api/orders/{}")]
    assert phone[0].edge_ids == ["svc:user-service->svc:order-service#http"]
    # The mapper copies the calling API's labels onto an outside call: not a row, the host stays on the API row.
    assert _rows(result, "account_number", "external") == []
    refund = _rows(result, "account_number", "collect")
    assert [r.outside for r in refund] == [["api.pg-gateway.example:443"]]

    node_ids, edge_ids = graph.node_ids(), {e["id"] for e in graph.edges}
    for t in result.types:
        for r in t.rows:
            assert set(r.node_ids) <= node_ids and set(r.edge_ids) <= edge_ids


def test_a_table_is_a_store_only_when_code_traces_the_value_into_it():
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    _writes(signup, "users", "audit_log")
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "partial", "unresolved": [], "findings": [
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "database", "file": "UserController.java", "line": 52, "table": "users", "operation": "write"},
         "via": []},
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "log", "file": "UserService.java", "line": 9, "call": "log.info"}, "via": []},
        # Looking a row up by the email stores nothing.
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "database", "file": "UserService.java", "line": 30, "table": "users", "operation": "read"},
         "via": []},
        # A call taken for a database call by its name: stored somewhere, table unknown, not confirmed.
        {"source": {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]},
         "sink": {"kind": "database", "file": "UserService.java", "line": 70, "call": "save", "guessed": True},
         "via": []}]})

    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)

    stored = [r for r in _rows(result, "email", "store") if r.path == "/api/users"]
    assert [(r.field, r.target, r.line, r.evidence) for r in stored] == [
        ("email", None, 70, []), ("email", "users", 52, ["code"])]
    # The password is received too, but no trace reaches a table: no store row, only the API's own tables.
    assert _rows(result, "password", "store") == []
    received = [r for r in _rows(result, "password", "collect") if r.path == "/api/users"]
    assert [[(t.name, t.operations) for t in r.tables] for r in received] == [
        [("audit_log", ["write"]), ("session", ["read"]), ("users", ["write"])]]
    logged = _rows(result, "email", "log")
    assert [(r.field, r.target, r.file) for r in logged] == [("email", "log.info", "UserService.java")]


def test_nextjs_column_traces_supply_one_request_field_when_the_schema_lacks_it():
    signup = next(a for a in _apis() if a.api_key == "user-service:POST:/api/users")
    signup.code.next_route = NextRoute(handler_resolved=True, automatic_methods=[])
    original_fields = signup.fields
    signup.fields = []
    signup.sensitive_labels = []
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": {"field": "email", "file": "app/api/users/route.ts", "line": 2, "types": ["email"]},
         "sink": {"kind": "database", "file": "repository.ts", "line": 3, "table": "users",
                  "column": column, "operation": "write"}, "via": []}
        for column in ("work_email", "backup_email")]})
    graph = flows.Graph.from_payload(fake_flow())

    result = data_flows.analyze(graph, [signup])
    received = _rows(result, "email", "collect")
    assert [(r.field, r.part, r.direction, r.file, r.evidence) for r in received] == [
        ("email", "body", "request", "app/api/users/route.ts", ["code"])]
    assert {r.sink.column for r in _rows(result, "email", "store")} == {"work_email", "backup_email"}

    signup.fields = original_fields
    assert len(_rows(data_flows.analyze(graph, [signup]), "email", "collect")) == 1


def test_sql_statement_access_keeps_insert_target_and_select_source_separate():
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    signup.code.db_access = [DbAccess.model_validate({
        "database": None, "system": "postgresql", "operation": "write",
        "tables": [{"name": "archive", "schema": None}, {"name": "orders", "schema": None}],
        "statements": [{"command": "INSERT", "tables_complete": True,
                        "tables": [{"name": "archive", "access": "write"},
                                   {"name": "orders", "access": "read"}]}],
        "entity_type": None, "repository_call": {"type_name": "JdbcTemplate", "method_name": "update"},
        "resolution": "unresolved", "evidence": [],
    })]

    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)
    received = next(r for r in _rows(result, "email", "collect") if r.path == "/api/users")
    assert [(t.name, t.operations, t.calls) for t in received.tables] == [
        ("archive", ["insert"], ["update"]),
        ("orders", ["read"], ["update"]),
    ]


def test_a_traced_call_to_a_resolved_host_that_is_no_service_of_ours_is_shared_outside():
    # The code worker names the call's resolved target: a service of ours or an outside host. No target: the address
    # is unknown (an environment variable), and may be ours.
    apis = _apis()
    refund = next(a for a in apis if a.api_key == "payment-service:POST:/api/payments/{}/refund")
    source = {"field": "refundAccount", "file": "PaymentController.java", "line": 30, "types": ["account_number"]}
    refund.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": source, "sink": {"kind": "http", "file": "RefundService.java", "line": 61, "method": "POST",
                                    "path": "/v1/refunds", "target": "api.mailgun.example"}, "via": []},
        {"source": source, "sink": {"kind": "http", "file": "UserClient.java", "line": 8, "method": "POST",
                                    "path": "${USER_SERVICE_URL}/users"}, "via": []},
        {"source": source, "sink": {"kind": "http", "file": "OrderClient.java", "line": 12, "method": "POST",
                                    "path": "/api/orders", "target": "order-service"}, "via": []}]})

    outside = _rows(data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis), "account_number", "external")

    assert [(r.target, r.line, r.evidence) for r in outside] == [("api.mailgun.example", 61, ["code"])]


def test_a_traced_mail_send_goes_outside_named_by_its_client():
    # A mail client's send names no host, yet the message leaves: it is an outside place, named by the client.
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    source = {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]}
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": source, "sink": {"kind": "http", "file": "mail.ts", "line": 12, "method": "SMTP", "call": "sendMail",
                                    "library": "nodemailer"}, "via": []},
        # A plain call with no host stays out: the address is unknown and may be ours.
        {"source": source, "sink": {"kind": "http", "file": "client.ts", "line": 8, "method": "POST",
                                    "library": "axios"}, "via": []}]})

    outside = [r for r in _rows(data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis), "email", "external")
               if r.path == "/api/users" and r.sink is not None]

    assert [(r.target, r.line, r.evidence, r.sink.library) for r in outside] == [("nodemailer", 12, ["code"], "nodemailer")]


def test_a_trace_that_carries_only_a_part_of_the_value_is_a_fragment():
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    source = {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]}
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        # email.substring(0, 3) logged: a part only. The whole email stored: no fragment mark.
        {"source": source, "sink": {"kind": "log", "file": "UserService.java", "line": 9, "call": "log.info"}, "via": [],
         "fragment": True},
        {"source": source, "sink": {"kind": "database", "file": "UserService.java", "line": 52, "table": "users",
                                    "operation": "write"}, "via": []}]})

    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)

    assert [(r.kind, r.fragment) for r in _rows(result, "email", "log")] == [("log", True)]
    assert [(r.target, r.fragment) for r in _rows(result, "email", "store") if r.path == "/api/users"] == [("users", False)]
    # Read back from the stored output, the mark is there only where the code worker wrote it.
    dumped = signup.code.privacy_taint.model_dump(exclude_none=True)["findings"]
    assert [f.get("fragment") for f in dumped] == [True, None]


def test_a_traced_row_keeps_the_sink_so_screens_can_name_the_store():
    apis = _apis()
    signup = next(a for a in apis if a.api_key == "user-service:POST:/api/users")
    source = {"field": "email", "file": "UserController.java", "line": 40, "types": ["email"]}
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": source, "sink": {"kind": "database", "file": "kv.ts", "line": 79, "operation": "write",
                                    "repository": "redis", "database": "cache", "system": "redis",
                                    "function": "setNx"}, "via": []},
        {"source": source, "sink": {"kind": "log", "file": "mail.ts", "line": 68, "call": "this.log?.info"}, "via": []}]})

    result = data_flows.analyze(flows.Graph.from_payload(fake_flow()), apis)

    stored = [r for r in _rows(result, "email", "store") if r.path == "/api/users"]
    assert [(r.target, r.sink.repository, r.sink.database, r.sink.system, r.sink.operation) for r in stored] == [
        (None, "redis", "cache", "redis", "write")]
    assert [r.sink.call for r in _rows(result, "email", "log")] == ["this.log?.info"]
    # The sink's own fields survive a round trip through the stored output.
    dumped = signup.code.privacy_taint.model_dump(exclude_none=True)["findings"]
    assert dumped[0]["sink"]["repository"] == "redis"
    # Rows not from a code trace carry no sink.
    assert all(r.sink is None for r in _rows(result, "email", "collect"))


def test_a_call_between_services_no_one_confirmed_has_no_evidence():
    payload = fake_flow()
    edge = next(e for e in payload["edges"] if e["id"] == "svc:user-service->svc:order-service#http")
    edge.update(code="candidate", observed=False)

    phone = _rows(data_flows.analyze(flows.Graph.from_payload(payload), _apis()), "phone", "transfer")

    assert [r.evidence for r in phone] == [[]]


def test_database_calls_read_as_common_operations():
    cases = {
        ("select", "read"): "select", ("selectDistinct", "read"): "select", ("findById", "read"): "select",
        ("existsByEmail", "read"): "select", ("get", "read"): "select", ("ttl", "read"): "select",
        ("insert", "write"): "insert", ("create", "write"): "insert",
        ("update", "write"): "update", ("incrby", "write"): "update", ("expire", "write"): "update", ("set", "write"): "update",
        ("save", "write"): "upsert", ("saveAll", "write"): "upsert",
        ("delete", "write"): "delete", ("deleteById", "write"): "delete", ("del", "write"): "delete",
        # A find-and-change call by what it changes; populate only reads.
        ("findOneAndUpdate", "write"): "update", ("findByIdAndUpdate", "write"): "update",
        ("findOneAndDelete", "write"): "delete", ("findByNameAndEmail", "read"): "select", ("populate", "read"): "select",
        # Raw queries and query-builder steps say nothing by their name.
        ("query", "write"): "write", ("execute", "read"): "read", ("createQueryBuilder", "write"): "write",
        ("addSelect", "read"): "read",
        ("then", "write"): "write", (None, "read_write"): "write", (None, None): None,
    }
    assert {k: data_flows.operation(*k) for k in cases} == cases


def test_an_empty_run_has_no_types():
    assert data_flows.analyze(flows.Graph(nodes=[], edges=[]), []).model_dump() == {"flow_available": False, "types": []}
