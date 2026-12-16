"""MongoTemplate calls use MongoDB configuration, including in mixed applications."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(body, client="MongoTemplate", package="org.springframework.data.mongodb.core", mongo=True, jdbc=True, wildcard=False):
    files = {
        "app/src/main/java/x/Orders.java": f'''package x;
            import {package}.{"*" if wildcard else client};
            import org.springframework.data.mongodb.core.mapping.{"*" if wildcard else "Document"};
            @Document(collection="order_data") class Order {{}}
            @RestController class Orders {{
              private {client} db;
              @PostMapping("/orders") void orders(Order order, String name) {{ {body} }}
            }}''',
        "app/src/main/resources/application.properties": ("spring.datasource.url=jdbc:postgresql://db:5432/shop\n" if jdbc else "")
            + ("spring.data.mongodb.uri=mongodb://mongo:27017/store" if mongo else ""),
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "mongo")
    validate_artifacts(artifacts)
    return artifacts


def _edges(artifacts):
    return [item for item in artifacts["code_flow.json"]["edges"] if item["kind"] == "database_access"]


@pytest.mark.parametrize("call,operation", [
    ("find(q, Order.class)", "read"),
    ("findById(id, Order.class)", "read"),
    ("exists(q, Order.class)", "read"),
    ("count(q, Order.class)", "read"),
    ("save(order)", "write"),
    ("insert(order)", "write"),
    ("updateFirst(q, u, Order.class)", "write"),
    ("remove(order)", "write"),
    ("findAndModify(q, u, Order.class)", "read_write"),
])
def test_mixed_database_selection(call, operation):
    artifacts = _scan("db." + call + ";")
    edge, = _edges(artifacts)
    assert edge["entry_api"]["path"] == "/orders"
    assert edge["database"]["technology"] == "mongodb"
    assert edge["database"]["operation"] == operation
    target = artifacts["code_flow.json"]["nodes"][edge["to"]]
    assert (target["system"], target["host"], target["name"]) == ("mongodb", "mongo", "store")


def test_mongo_operations_does_not_fall_back_to_jdbc():
    edge, = _edges(_scan("db.findAll(Order.class);", "MongoOperations", mongo=False))
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"


def test_other_template_and_builders_ignored():
    assert not _edges(_scan("db.save(order);", package="example"))
    assert not _edges(_scan("db.query(Order.class);"))


@pytest.mark.parametrize("call,collection", [
    ("findById(\"id\", Order.class)", "order_data"),
    ("save(order)", "order_data"),
    ("insert(new Order())", "order_data"),
    ('find(q, Order.class, "archived")', "archived"),
    ('save(order, "snapshot")', "snapshot"),
    ('updateMulti(q, u, "history")', "history"),
    ("find(q, Order.class, name)", None),
    ("save(order, name)", None),
])
def test_collection_overloads(call, collection):
    edge, = _edges(_scan("db." + call + ";"))
    tables = [{"name": collection}] if collection else None
    assert edge["database"]["tables"] == tables


def test_mapped_mongo_write():
    from sade_analysis_worker.mapping import MappingInputs, build_results
    from sade_backend.models import DbAccess

    artifacts = _scan("db.save(order);")
    inventory, flow = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"]))
    api, = inventory["sade.apis"]
    access, = api["sade.code"]["db_access"]
    assert DbAccess.model_validate(access).tables[0].name == "order_data"
    edge, = [edge for edge in flow["edges"] if edge["kind"] == "database"]
    assert edge["tables"][0]["name"] == "order_data"
    assert edge["tables"][0]["operation"] == "write"


def test_sql_client_cannot_use_mongo_uri():
    artifacts = _scan('db.sql("delete from orders").update();', "JdbcClient",
                      "org.springframework.jdbc.core.simple", jdbc=False)
    edge, = _edges(artifacts)
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"


@pytest.mark.parametrize("client", ["MongoTemplate", "MongoOperations"])
def test_wildcard_client_and_document_imports(client):
    edge, = _edges(_scan("db.findAll(Order.class);", client=client, wildcard=True))
    assert edge["database"]["tables"] == [{"name": "order_data"}]
    assert not _edges(_scan("db.findAll(Order.class);", client=client, package="example", wildcard=True))
