"""MongoTemplate calls use MongoDB configuration, including in mixed applications."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(body, client="MongoTemplate", package="org.springframework.data.mongodb.core", mongo=True):
    files = {
        "app/src/main/java/x/Orders.java": f'''package x;
            import {package}.{client};
            import org.springframework.data.mongodb.core.mapping.Document;
            @Document(collection="order_data") class Order {{}}
            @RestController class Orders {{
              private {client} db;
              @PostMapping("/orders") void orders(Order order, String name) {{ {body} }}
            }}''',
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:postgresql://db:5432/shop\n"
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
