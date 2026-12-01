"""A database whose kind the code names but whose address it does not (mongoose.connect(process.env.MONGODB_URI)).

The mapper draws such accesses to one node per service and kind, `address_unresolved`, with the collections and APIs
on its edge. Table reach, an API's impact and the data flows then read it like any other database node."""

from sade_backend import api_ref
from sade_backend.dev.fake_results import api
from sade_backend.models import ApiDetail, DbAccess, FlowNode, PrivacyTaint
from sade_backend.services import data_flows, flow as flows, impact, table_reach

NODE = "db:unresolved/user-service/mongodb"
EDGE = "svc:user-service->" + NODE + "#database"
HISTORY = {"first_found_at": None, "last_found_at": None, "first_called_at": None, "last_called_at": None,
           "last_call": "not_called"}


def _node(node_id, type_, label, **extra):
    return {"id": node_id, "type": type_, "label": label, "sources": {"code": True, "spec": False, "log": False},
            "hosts": [], "ips": [], "system": extra.pop("system", None), "sensitive": False, "exposed": False,
            "bypass": False, **extra}


def _graph(signup_key):
    return flows.Graph(
        nodes=[_node("svc:user-service", "service", "user-service"),
               _node(NODE, "database", "MongoDB", system="mongodb", address_unresolved=True)],
        edges=[{"id": EDGE, "source": "svc:user-service", "target": NODE, "kind": "database", "code": "candidate",
                "observed": False, "count": 0, "apis": [], "labels": ["email"], "labels_estimated": True,
                "tables": [{"name": "Member", "schema": None, "operation": "write", "by_api": [signup_key]}]}])


def _signup():
    raw = api("user-service", "POST", "/members", sources="code", status="documented")
    signup = ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"]), "history": HISTORY})
    signup.code.db_access = [DbAccess.model_validate({
        "database": NODE, "system": "mongodb", "operation": "write", "tables": [{"name": "Member", "schema": None}],
        "entity_type": None, "repository_call": {"type_name": "Member", "method_name": "create"},
        "resolution": "unresolved", "evidence": []})]
    signup.code.privacy_taint = PrivacyTaint.model_validate({"status": "complete", "unresolved": [], "findings": [
        {"source": {"field": "email", "file": "app.js", "line": 8, "types": ["email"]},
         "sink": {"kind": "database", "file": "app.js", "line": 9, "table": "Member", "operation": "write"},
         "via": []}]})
    return signup


def test_the_node_keeps_its_address_unknown_mark_and_others_do_not_gain_it():
    graph = _graph("user-service:POST:/members")
    unknown, service = (FlowNode.model_validate(n) for n in reversed(graph.nodes))
    assert unknown.model_dump()["address_unresolved"] is True
    assert "address_unresolved" not in service.model_dump()


def test_table_reach_impact_and_data_flows_see_the_collection():
    signup = _signup()
    graph = _graph(signup.api_key)

    [table] = table_reach.reach(graph, [signup], NODE)["tables"]
    assert (table["name"], table["operations"], [a["path"] for a in table["apis"]]) == ("Member", ["write"], ["/members"])

    result = impact.impact(graph, signup.api_key, "user-service")
    assert [(t["store"], t["table"], t["edge"]) for t in result["tables"]] == [("MongoDB", "Member", EDGE)]
    assert result["unresolved_databases"] == []

    [store] = [r for t in data_flows.analyze(graph, [signup]).types if t.label == "email" for r in t.rows
               if r.kind == "store"]
    assert (store.target, store.evidence) == ("Member", ["code"])
    assert NODE in store.node_ids and EDGE in store.edge_ids
