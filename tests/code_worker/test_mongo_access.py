"""MongoTemplate calls use MongoDB configuration, including in mixed applications."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(body, client="MongoTemplate", package="org.springframework.data.mongodb.core", mongo=True, jdbc=True,
          wildcard=False, *, model="", properties="spring.data.mongodb.uri=mongodb://mongo:27017/store"):
    files = {
        "app/src/main/java/x/Orders.java": f'''package x;
            import {package}.{"*" if wildcard else client};
            import org.springframework.data.mongodb.core.mapping.{"*" if wildcard else "Document"};
            @Document(collection="order_data") class Order {{}}
            {model}
            @RestController class Orders {{
              private {client} db;
              @PostMapping("/orders") void orders(Order order, String name) {{ {body} }}
            }}''',
        "app/src/main/resources/application.properties": ("spring.datasource.url=jdbc:postgresql://db:5432/shop\n" if jdbc else "")
            + (properties if mongo else ""),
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


@pytest.mark.parametrize("model,collection", [
    ("class LineItem {}", "lineItem"),
    ("@Document class LineItem {}", "lineItem"),
    ("@Document() class LineItem {}", "lineItem"),
    ('@Document(collection="#{tenant.name}") class LineItem {}', None),
    ("@Document(collection=DYNAMIC) class LineItem {}", None),
    ('@example.Document("other") class LineItem {}', None),
    ("", None),
])
def test_default_collection_requires_a_known_entity_without_a_dynamic_mapping(model, collection):
    edge, = _edges(_scan("db.findAll(LineItem.class);", model=model))
    assert edge["database"]["tables"] == ([{"name": collection}] if collection else None)


@pytest.mark.parametrize("call,collection", [
    ('getCollection("events").count()', "events"),
    ('getCollection(name).count()', None),
    ('aggregate(pipeline, "events", Order.class)', "events"),
    ('aggregate(pipeline, LineItem.class, Order.class)', "lineItem"),
    ('aggregate(pipeline, name, Order.class)', None),
    ('aggregate(typedPipeline, Order.class)', None),
])
def test_read_uses_input_collection_only(call, collection):
    edge, = _edges(_scan("db." + call + ";", model="class LineItem {}"))
    detail = edge["database"]
    assert detail["technology"] == "mongodb"
    assert detail["operation"] == "read"
    assert detail["tables"] == ([{"name": collection}] if collection else None)
    assert detail["statements"][0]["tables_complete"] is bool(collection and not call.startswith("aggregate"))


def test_count_requires_a_collection_from_a_mongo_client():
    assert not _edges(_scan('db.getCollection("events");'))
    assert not _edges(_scan('db.getCollection("events").count();', package="example"))
    assert not _edges(_scan('db.other("events").count();'))
    assert not _edges(_scan('db.aggregate(pipeline, "events", Order.class);', package="example"))


def test_separate_mongo_properties_resolve_in_a_mixed_application():
    artifacts = _scan("db.findAll(Order.class);", properties=(
        "spring.data.mongodb.host=localhost\n"
        "spring.data.mongodb.port=${DB_PORT:27018}\n"
        "spring.data.mongodb.database=shop_db"))
    edge, = _edges(artifacts)
    assert edge["resolution"] == "resolved"
    target = artifacts["code_flow.json"]["nodes"][edge["to"]]
    assert (target["system"], target["host"], target["port"], target["name"]) == (
        "mongodb", "localhost", 27018, "shop_db")
    assert {s["line"] for s in target["evidence"] if s["file"].endswith("application.properties")} == {2, 3, 4}


@pytest.mark.parametrize("settings", [
    "",
    "spring.data.mongodb.host=${UNKNOWN}",
    "spring.data.mongodb.host=localhost\nspring.data.mongodb.port=65536",
    "spring.data.mongodb.host=localhost\nspring.data.mongodb.port=bad",
    "spring.data.mongodb.host=localhost\nspring.data.mongodb.uri=${UNKNOWN}",
])
def test_separate_mongo_properties_do_not_guess_a_destination(settings):
    edge, = _edges(_scan("db.findAll(Order.class);", properties="spring.data.mongodb.database=shop\n" + settings))
    assert edge["resolution"] == "unresolved" and edge["to"] is None


@pytest.mark.parametrize("uri", ["mongodb://db", "mongodb+srv://db/auth?authSource=admin"])
def test_explicit_database_overrides_uri_path_and_preserves_both_sources(uri):
    artifacts = _scan("db.findAll(Order.class);", properties=(
        f"spring.data.mongodb.uri={uri}\nspring.data.mongodb.database=${{DB_NAME:retail}}"))
    edge, = _edges(artifacts)
    assert edge["resolution"] == "resolved"
    target = artifacts["code_flow.json"]["nodes"][edge["to"]]
    assert (target["host"], target["name"]) == ("db", "retail")
    assert {s["line"] for s in target["evidence"] if s["file"].endswith("application.properties")} == {2, 3}


@pytest.mark.parametrize("properties", [
    "spring.data.mongodb.host=db\nspring.data.mongodb.port=27018",
    "spring.data.mongodb.uri=mongodb://db",
    "spring.data.mongodb.uri=mongodb://db/wrong\nspring.data.mongodb.database=${UNKNOWN}",
])
def test_missing_or_unknown_database_cannot_be_resolved(properties):
    artifacts = _scan("db.findAll(Order.class);", properties=properties)
    edge, = _edges(artifacts)
    assert edge["resolution"] != "resolved"
    if edge["to"]:
        assert artifacts["code_flow.json"]["nodes"][edge["to"]]["name"] is None


def _configured_template(extra="", uri_arg="address"):
    return _scan("db.findAll(Order.class);", mongo=False, model='''
        @org.springframework.context.annotation.Configuration class Settings {
          @org.springframework.context.annotation.Bean
          public com.mongodb.MongoClient client() {
            String address = "mongodb://db:27017/auth?replicaSet=private";
            return new com.mongodb.MongoClient(new com.mongodb.MongoClientURI(''' + uri_arg + '''));
          }
          @org.springframework.context.annotation.Bean
          public MongoTemplate template() { return new MongoTemplate(client(), "retail"); }
          ''' + extra + '''
        }
    ''')


def test_single_template_bean_with_explicit_database_uses_client_address():
    artifacts = _configured_template()
    edge, = _edges(artifacts)
    assert edge["resolution"] == "resolved"
    target = artifacts["code_flow.json"]["nodes"][edge["to"]]
    assert (target["host"], target["port"], target["name"]) == ("db", 27017, "retail")
    assert "replicaSet" not in str(target)


def test_ambiguous_template_beans_or_dynamic_client_address_do_not_resolve():
    for artifacts in (_configured_template(uri_arg="external()"), _configured_template(extra='''
            @org.springframework.context.annotation.Bean
            MongoTemplate other() { return new MongoTemplate(client(), "wholesale"); }
    ''')):
        edge, = _edges(artifacts)
        assert edge["resolution"] == "unresolved"
