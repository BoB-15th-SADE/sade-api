"""Reactive SQL evidence is independent of blocking data sources."""

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import DbAccess
from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


_PROPERTIES = "app/src/main/resources/application.properties"
_URL = "spring.r2dbc.url=r2dbc:postgresql://reactive:5432/shop"
_FACTORY = """
    import io.r2dbc.spi.ConnectionFactory;
    @RestController class Items {
      ConnectionFactory factory;
      @GetMapping("/items") Publisher<?> items() { return factory.create(); }
    }
"""


def _artifacts(source, config=_URL):
    files = {"app/src/main/java/x/Items.java": "package x; " + source}
    files.update(config if isinstance(config, dict) else {_PROPERTIES: config})
    snapshot = SourceSnapshot("example/repo", "https://github.com/example/repo", "a" * 40, None, files)
    artifacts = scan_snapshot(snapshot, "r2dbc-access")
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    validate_sensitive_flow(flow, [])
    return artifacts


def _scan(source, config=_URL):
    flow = _artifacts(source, config)["code_flow.json"]
    return flow, [edge for edge in flow["edges"] if edge["kind"] == "database_access"]


def test_connection_factory_uses_active_profile_and_placeholder_without_credentials():
    flow, edges = _scan(_FACTORY, {
        _PROPERTIES: "spring.profiles.active=prod\n" + _URL,
        "app/src/main/resources/application-prod.yml": """
spring:
  r2dbc:
    url: r2dbc:pool:postgresql://user:secret@${DB_HOST}:6432/ledger?password=hidden
""",
        "compose.yml": "services:\n  app:\n    build: ./app\n    environment:\n      DB_HOST: prod-db\n",
    })
    edge, = edges
    node = flow["nodes"][edge["to"]]
    assert [node[key] for key in ("system", "host", "port", "name")] == ["postgresql", "prod-db", 6432, "ledger"]
    assert edge["resolution"] == "resolved"
    assert edge["database"]["technology"] == "r2dbc"
    assert edge["database"]["operation"] is None
    assert edge["database"]["execution"] == {"type_name": "io.r2dbc.spi.ConnectionFactory", "method_name": "create"}
    assert any(source["file"] == "compose.yml" for source in edge["evidence"])
    assert "secret" not in str(flow) and "hidden" not in str(flow)


def test_compose_url_overrides_r2dbc_only():
    flow, edges = _scan(_FACTORY, {
        _PROPERTIES: _URL + "\nspring.datasource.url=jdbc:mysql://jdbc-db/other",
        "compose.yml": """
services:
  app:
    build: ./app
    environment:
      SPRING_R2DBC_URL: r2dbc:mysql://override/app
""",
    })
    edge, = edges
    assert flow["nodes"][edge["to"]]["host"] == "override"


def test_unknown_profile_has_only_reactive_candidates():
    flow, edges = _scan(_FACTORY, {
        _PROPERTIES: "spring.profiles.active=${PROFILE}\nspring.datasource.url=jdbc:mysql://jdbc-db/other",
        "app/src/main/resources/application-a.properties": _URL,
        "app/src/main/resources/application-b.properties": "spring.r2dbc.url=r2dbc:mysql://mysql/other",
    })
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"reactive", "mysql"}


@pytest.mark.parametrize("url", ["", "jdbc:mysql://jdbc-db/other", "r2dbc:mysql://${HOST}/users",
                                 "r2dbc:mysql://db:99999/users"])
def test_missing_or_invalid_url_never_uses_jdbc(url):
    _, edges = _scan(_FACTORY, f"spring.datasource.url=jdbc:mysql://jdbc-db/other\nspring.r2dbc.url={url}")
    edge, = edges
    assert edge["to"] is None and edge["resolution"] == "unresolved"


def test_connection_factories_literal_is_evidence_but_factory_construction_is_not_access():
    flow, edges = _scan("""
        import io.r2dbc.spi.ConnectionFactories;
        @RestController class Items {
          @GetMapping("/items") Publisher<?> items() {
            ConnectionFactories.get("r2dbc:postgresql://unused/db");
            var factory = ConnectionFactories.get("r2dbc:h2:mem:///demo");
            return factory.create();
          }
        }
    """)
    edge, = edges
    assert edge["basis"] == "code_reference"
    assert flow["nodes"][edge["to"]]["name"] == "demo"
    assert flow["nodes"][edge["to"]]["system"] == "h2"


def test_foreign_and_unused_factories_do_not_execute():
    assert not _scan(_FACTORY.replace("io.r2dbc.spi", "org.example"))[1]
    assert not _scan(_FACTORY.replace("return factory.create();", "factory.create(); return null;"))[1]


def _client(body, returns="Mono<?>"):
    return f"""
        import org.springframework.r2dbc.core.DatabaseClient;
        import reactor.core.publisher.Mono;
        import reactor.core.publisher.Flux;
        @RestController class Items {{
          DatabaseClient client;
          @GetMapping("/items") {returns} items(String id) {{ {body} }}
        }}
    """


@pytest.mark.parametrize(("result", "returns", "execution"), [
    ("fetch().one()", "Mono<?>", "one"),
    ("map((row, meta) -> row.get(0)).all()", "Flux<?>", "all"),
    ("mapValue(String.class).first()", "Mono<?>", "first"),
])
def test_client_reads_physical_tables_and_binds_without_exposing_literals(result, returns, execution):
    flow, edges = _scan(_client(f"""
        var spec = client.sql("SELECT p.id FROM shop.products p JOIN prices r ON r.id=p.id "
            + "WHERE p.id=:id AND p.note='private'");
        return spec.bind("id", id).{result};
    """, returns))
    edge, = edges
    assert edge["entry_api"] == {"method": "GET", "path": "/items"}
    assert flow["nodes"][edge["to"]]["name"] == "shop"
    db = edge["database"]
    assert db["execution"] == {"type_name": "org.springframework.r2dbc.core.DatabaseClient",
                               "method_name": execution}
    assert db["tables"] == [{"name": "products", "schema": "shop"}, {"name": "prices"}]
    assert db["operation"] == "read"
    assert db["statements"][0]["tables_complete"] is True
    assert "private" not in db["query"]["statement"]


def test_client_write_follows_local_publisher_and_ignores_unconsumed_sql():
    _, edges = _scan(_client("""
        client.sql("DELETE FROM discarded").then();
        var ignored = client.sql("SELECT * FROM ignored").fetch().all();
        client.sql("DELETE FROM constructed").bind("id", id);
        var write = client.sql("UPDATE customers SET name=:name WHERE id=:id")
                          .bindNull("name", String.class).bind("id", id).fetch().rowsUpdated();
        return write.then();
    """))
    edge, = edges
    assert edge["database"]["execution"]["method_name"] == "rowsUpdated"
    assert edge["database"]["statements"] == [
        {"command": "UPDATE", "tables_complete": True, "tables": [{"name": "customers", "access": "write"}]}]


def test_client_explicit_subscribe_and_composed_deferred_queries():
    _, edges = _scan(_client("""
        client.sql("INSERT INTO audit(id) VALUES ($1)").bind(0, id).then().subscribe();
        return Mono.defer(() -> client.sql("SELECT id FROM items").fetch().one())
                   .flatMap(item -> client.sql("DELETE FROM prices").then());
    """))
    assert {edge["database"]["tables"][0]["name"]: edge["database"]["operation"] for edge in edges} == {
        "audit": "write", "items": "read", "prices": "write"}


def test_client_direct_factory_is_used_even_in_method_without_controller():
    flow, edges = _scan("""
        import io.r2dbc.spi.ConnectionFactories;
        import org.springframework.r2dbc.core.DatabaseClient;
        class Job {
          void archive() {
            var client = DatabaseClient.create(ConnectionFactories.get("r2dbc:postgresql://archive/db"));
            client.sql("DELETE FROM old_items").fetch().rowsUpdated().block();
          }
        }
    """)
    edge, = edges
    assert "entry_api" not in edge
    assert flow["nodes"][edge["to"]]["host"] == "archive"
    assert edge["basis"] == "code_reference"


def test_client_dynamic_query_and_dynamic_connection_are_conservative():
    _, edges = _scan(_client("""
        return DatabaseClient.create(io.r2dbc.spi.ConnectionFactories.get(id))
            .sql("SELECT * FROM " + id).fetch().one();
    """))
    edge, = edges
    assert edge["to"] is None
    assert edge["database"]["operation"] == "read"
    assert edge["database"]["tables"] is None
    assert "query" not in edge["database"]


def test_client_requires_spring_type_and_a_subscription_path():
    source = _client('return client.sql("SELECT * FROM t").fetch().one();')
    assert not _scan(source.replace("org.springframework.r2dbc.core", "com.example"))[1]
    assert not _scan(_client("""
        var unused = client.sql("SELECT * FROM t").fetch().one();
        unused = Mono.empty();
        return unused;
    """))[1]
    assert not _scan(_client("""
        return Mono.just(id).map(i -> client.sql("DELETE FROM t").then());
    """))[1]


def test_unique_connection_factory_bean_replaces_boot_url_for_injected_client():
    flow, edges = _scan("""
        import io.r2dbc.spi.ConnectionFactory;
        import io.r2dbc.spi.ConnectionFactories;
        import org.springframework.r2dbc.core.DatabaseClient;
        @Configuration class DatabaseConfig {
          @Bean ConnectionFactory connectionFactory() {
            return ConnectionFactories.get("r2dbc:postgresql://custom-db/orders");
          }
        }
        @RestController class Items {
          DatabaseClient client;
          @GetMapping("/items") Mono<?> items() {
            return client.sql("SELECT * FROM purchases").fetch().one();
          }
        }
    """)
    edge, = edges
    assert flow["nodes"][edge["to"]]["host"] == "custom-db"
    assert edge["basis"] == "code_reference"


_REPOSITORY = """
    import org.springframework.data.r2dbc.repository.R2dbcRepository;
    import org.springframework.data.r2dbc.repository.Query;
    import org.springframework.data.repository.reactive.ReactiveCrudRepository;
    import org.springframework.data.relational.core.mapping.Table;
    import reactor.core.publisher.Mono;
    import reactor.core.publisher.Flux;
    @Table(value = "products", schema = "shop") record Item(Long id, String name) {}
    interface Items extends R2dbcRepository<Item, Long> {
      @Query("SELECT p.id FROM catalog p WHERE p.id = :id")
      Mono<Item> lookup(Long id);
      @Query("DELETE FROM audit_events WHERE item_id = :id")
      Mono<Integer> clearEvents(Long id);
    }
"""


@pytest.mark.parametrize("base", ["ReactiveCrudRepository", "R2dbcRepository"])
def test_reactive_repository_crud_is_linked_to_api_and_relational_mapping(base):
    source = _REPOSITORY.replace("extends R2dbcRepository", "extends " + base) + """
        @RestController class Catalog {
          Items items;
          @GetMapping("/items") Flux<Item> list() { return items.findAll(); }
          @PostMapping("/items") Mono<Item> add(@RequestBody Mono<Item> item) {
            return item.flatMap(i -> items.save(i));
          }
          @DeleteMapping("/items") Mono<Void> remove() { return items.deleteById(1L); }
        }
    """
    artifacts = _artifacts(source)
    flow = artifacts["code_flow.json"]
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 3
    for edge in edges:
        assert edge["resolution"] == "resolved"
        db = edge["database"]
        method = edge["entry_api"]["method"]
        assert db["technology"] == "r2dbc"
        assert db["operation"] == ("read" if method == "GET" else "write")
        assert db["entity_type"] == "Item"
        assert db["repository_call"] == {"type_name": "Items", "method_name": {
            "GET": "findAll", "POST": "save", "DELETE": "deleteById"}[method]}
        assert db["tables"] == [{"name": "products", "schema": "shop"}]
    inventory, result = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=flow))
    assert len(inventory["sade.apis"]) == 3
    for api in inventory["sade.apis"]:
        access, = api["sade.code"]["db_access"]
        assert DbAccess.model_validate(access).tables[0].name == "products"
    assert {table["operation"] for edge in result["edges"] if edge["kind"] == "database"
            for table in edge["tables"] if table["name"] == "products"} == {"read", "write"}


def test_repository_query_is_sql_in_service_and_unlinked_job():
    flow, edges = _scan(_REPOSITORY + """
        @RestController class Catalog {
          ItemService service;
          @GetMapping("/items") Mono<Item> list() { return service.lookup(); }
        }
        class ItemService {
          Items items;
          Mono<Item> lookup() { return items.lookup(2L); }
          void purge() { items.clearEvents(2L).subscribe(); }
        }
    """)
    assert len(edges) == 2
    read, write = sorted(edges, key=lambda edge: edge["database"]["operation"])
    assert read["entry_api"]["path"] == "/items"
    assert read["database"]["tables"] == [{"name": "catalog"}]
    assert read["database"]["query"]["language"] == "sql"
    assert write["database"]["tables"] == [{"name": "audit_events"}]
    assert write["database"]["statements"][0]["command"] == "DELETE"
    assert "entry_api" not in write
    assert all(flow["nodes"][edge["to"]]["host"] == "reactive" for edge in edges)


def test_mixed_jdbc_and_r2dbc_do_not_share_targets_or_execute_discarded_calls():
    flow, edges = _scan("import org.springframework.jdbc.core.JdbcTemplate;" + _REPOSITORY + """
        @RestController class Catalog {
          Items items;
          JdbcTemplate jdbc;
          @GetMapping("/items") Mono<Item> list() {
            items.deleteAll();
            jdbc.queryForList("SELECT * FROM archive");
            return items.findById(1L);
          }
        }
    """, _URL + "\nspring.datasource.url=jdbc:mysql://blocking/legacy")
    assert len(edges) == 2
    assert {edge["database"]["technology"]: flow["nodes"][edge["to"]]["host"] for edge in edges} == {
        "r2dbc": "reactive", "jdbc_template": "blocking"}


def test_reactive_crud_without_relational_evidence_is_not_jdbc_or_r2dbc():
    _, edges = _scan("""
        import org.springframework.data.repository.reactive.ReactiveCrudRepository;
        record Item(long id) {}
        interface Items extends ReactiveCrudRepository<Item, Long> {}
        @RestController class Catalog {
          Items items;
          @GetMapping("/items") Flux<Item> list() { return items.findAll(); }
        }
    """, "spring.datasource.url=jdbc:mysql://blocking/legacy")
    assert not edges


def test_reactive_method_reference_and_unknown_table():
    _, edges = _scan(_REPOSITORY.replace('@Table(value = "products", schema = "shop") ', '') + """
        @RestController class Catalog {
          Items items;
          @PostMapping("/items") Mono<Item> add(@RequestBody Mono<Item> value) {
             return value.flatMap(items::save);
          }
        }
    """)
    edge, = edges
    assert edge["database"]["operation"] == "write"
    assert edge["database"]["tables"] is None


def test_dropped_service_result_is_not_an_api_access_but_explicit_subscription_is():
    _, edges = _scan(_REPOSITORY + """
        @RestController class Catalog {
          ItemService service;
          @GetMapping("/ignored") Mono<Void> ignore() { service.read(); return Mono.empty(); }
          @GetMapping("/read") Mono<Item> read() { return service.read(); }
        }
        class ItemService {
          Items items;
          Mono<Item> read() {
            items.clearEvents(1L).subscribe();
            return items.findById(1L);
          }
        }
    """)
    assert sorted((edge["entry_api"]["path"], edge["database"]["operation"]) for edge in edges) == [
        ("/ignored", "write"), ("/read", "read"), ("/read", "write")]


def test_competing_factories_never_assume_a_default_destination():
    _, edges = _scan(_REPOSITORY + """
        @Configuration class Config {
          @Bean io.r2dbc.spi.ConnectionFactory first() {
            return io.r2dbc.spi.ConnectionFactories.get("r2dbc:mysql://first/products");
          }
          @Bean io.r2dbc.spi.ConnectionFactory second() {
            return io.r2dbc.spi.ConnectionFactories.get("r2dbc:mysql://second/products");
          }
        }
        @RestController class Catalog {
          Items items;
          @GetMapping("/items") Flux<Item> list() { return items.findAll(); }
        }
    """)
    edge, = edges
    assert edge["resolution"] == "unresolved" and edge["to"] is None


def test_client_factory_field_initializer_and_non_subscribing_object_method():
    flow, edges = _scan("""
        import io.r2dbc.spi.ConnectionFactories;
        import org.springframework.r2dbc.core.DatabaseClient;
        @RestController class Job {
          final DatabaseClient client = DatabaseClient.create(
              ConnectionFactories.get("r2dbc:postgresql://warehouse/db"));
          @GetMapping("/orders") Mono<?> orders() {
            return this.client.sql("SELECT * FROM orders").fetch().one();
          }
          @GetMapping("/string") String description() {
            return this.client.sql("DELETE FROM orders").then().toString();
          }
        }
    """)
    edge, = edges
    assert flow["nodes"][edge["to"]]["host"] == "warehouse"
    assert edge["database"]["operation"] == "read"


@pytest.mark.parametrize("mixed", [False, True])
def test_reactive_crud_document_keeps_mongodb_access(mixed):
    source = '''
        import org.springframework.data.repository.reactive.ReactiveCrudRepository;
        import org.springframework.data.mongodb.core.mapping.Document;
        import reactor.core.publisher.Mono;
        @Document("orders") class Order {}
        interface Orders extends ReactiveCrudRepository<Order, String> {}
        @RestController class Items {
          Orders repo;
          @GetMapping("/orders") Mono<Order> orders() {
            repo.deleteAll();
            return repo.findById("sample");
          }
          void purge() { repo.deleteAll().subscribe(); }
        }
    '''
    config = "spring.data.mongodb.uri=mongodb://mongo:27017/store"
    if mixed:
        source += '''
            @Configuration class Config {
              @Bean io.r2dbc.spi.ConnectionFactory factory() {
                return io.r2dbc.spi.ConnectionFactories.get("r2dbc:mysql://factory/products");
              }
            }'''
        config += "\n" + _URL + "\nspring.datasource.url=jdbc:postgresql://blocking:5432/shop"
    flow, edges = _scan(source, config)
    assert len(edges) == 2
    read, write = sorted(edges, key=lambda edge: edge["database"]["operation"])
    assert read["entry_api"]["path"] == "/orders" and "entry_api" not in write
    for edge in edges:
        assert edge["database"]["technology"] == "mongodb"
        assert edge["database"]["tables"] == [{"name": "orders"}]
        assert flow["nodes"][edge["to"]]["host"] == "mongo"


@pytest.mark.parametrize("body", [
    "service.cleanup(); return service.wrapper();",
    "service.wrapper(); return service.cleanup();",
    "service.cleanup(); return service.nested();",
])
def test_discarded_invocation_must_not_hide_a_consumed_path(body):
    _, edges = _scan('''
        import org.springframework.r2dbc.core.DatabaseClient;
        import reactor.core.publisher.Mono;
        @Service class ItemService {
            DatabaseClient db;
            Mono<Void> cleanup() { return db.sql("DELETE FROM old_orders").then(); }
            Mono<Void> wrapper() { return cleanup(); }
            Mono<Void> nested() { return wrapper(); }
        }
        @RestController class Items {
            ItemService service;
            @PostMapping("/items") Mono<Void> run() { ''' + body + ''' }
        }''')
    edge, = edges
    assert edge["entry_api"]["path"] == "/items"
    assert edge["database"]["tables"] == [{"name": "old_orders"}]
    assert edge["database"]["operation"] == "write"


@pytest.mark.parametrize("body", [
    '''var stmt = client.sql("DELETE FROM orders");
       if (id != null) stmt = client.sql("DELETE FROM archived");
       return stmt.fetch().rowsUpdated();''',
    '''String sql = "DELETE FROM orders";
       if (id != null) { sql = "DELETE FROM archived"; }
       return client.sql(sql).then();''',
    '''var stmt = id == null ? client.sql("DELETE FROM orders") : client.sql("DELETE FROM archived");
       var alias = stmt;
       return alias.then();''',
    '''var stmt = client.sql("DELETE FROM orders WHERE id=:id");
       if (id != null) stmt = client.sql("DELETE FROM archived WHERE id=:id");
       var result = stmt.bind("id", id).fetch();
       return result.rowsUpdated();''',
])
def test_client_conditional_source_keeps_only_common_command(body):
    flow, edges = _scan(_client(body))
    edge, = edges
    assert flow["nodes"][edge["to"]]["host"] == "reactive"
    access = edge["database"]
    assert access["operation"] == "write"
    assert access["tables"] is None and not access.get("query")
    assert access["statements"] == [{"command": "DELETE", "tables_complete": False, "tables": None}]


def test_client_different_commands_do_not_inherit_last_write():
    _, edges = _scan(_client('''
        var stmt = client.sql("SELECT id FROM items");
        if (id != null) stmt = client.sql("DELETE FROM ignored");
        return stmt.then();
    '''))
    edge, = edges
    access = edge["database"]
    assert access["operation"] is None and access["tables"] is None
    assert not access["statements"][0]["tables_complete"]


def test_unconditional_overwrite_after_branch_and_compound_sql():
    _, edges = _scan(_client('''
        var stmt = client.sql("DELETE FROM orders");
        if (id != null) stmt = client.sql("DELETE FROM archived");
        String sql = "UPDATE inventory";
        sql += " SET active = false";
        stmt = client.sql(sql);
        return stmt.fetch().rowsUpdated();
    '''))
    edge, = edges
    assert edge["database"]["tables"] == [{"name": "inventory"}]
    assert edge["database"]["statements"][0]["tables_complete"]


def test_conditional_factories_cannot_borrow_the_last_address():
    _, edges = _scan(_client('''
        var stmt = DatabaseClient.create(io.r2dbc.spi.ConnectionFactories.get("r2dbc:postgresql://one/db"))
            .sql("DELETE FROM events");
        if (id != null) stmt = DatabaseClient.create(io.r2dbc.spi.ConnectionFactories.get("r2dbc:postgresql://two/db"))
            .sql("DELETE FROM events");
        return stmt.then();
    '''))
    edge, = edges
    assert edge["to"] is None
    assert edge["database"]["tables"] == [{"name": "events"}]


def test_typed_client_from_an_opaque_factory_keeps_sql_without_guessing_address():
    _, edges = _scan(_client('''
        DatabaseClient other = lookupClient(id);
        return other.sql("DELETE FROM queue").then();
    '''))
    edge, = edges
    assert edge["database"]["tables"] == [{"name": "queue"}]
    assert edge["to"] is None and edge["resolution"] == "unresolved"


def test_conditional_sql_argument_shares_only_the_command():
    _, edges = _scan(_client('''
        return client.sql(id == null ? "DELETE FROM orders" : "DELETE FROM archive").then();
    '''))
    edge, = edges
    assert edge["database"]["statements"] == [
        {"command": "DELETE", "tables_complete": False, "tables": None}]


def _derived_repository(model, base="R2dbcRepository", package="org.springframework.data.repository.reactive"):
    return f"""
        import org.springframework.data.r2dbc.repository.R2dbcRepository;
        import {package}.ReactiveSortingRepository;
        import org.springframework.data.domain.Sort;
        import org.springframework.data.annotation.Id;
        import org.springframework.data.relational.core.mapping.Table;
        import reactor.core.publisher.Flux;
        {model}
        interface Orders extends {base}<OrderLine, Long> {{}}
        @RestController class Catalog {{
          Orders orders;
          @GetMapping("/lines") Flux<OrderLine> list(Sort sort) {{
            orders.findById(1L);
            return orders.findAll(sort);
          }}
        }}
    """


@pytest.mark.parametrize("model,expected", [
    ("class OrderLine { @Id long id; }", [{"name": "order_line"}]),
    ("record OrderLine(@Id Long id) {}", [{"name": "order_line"}]),
    ("@Table class OrderLine {}", [{"name": "order_line"}]),
    ('@Table(schema="sales") class OrderLine {}', [{"name": "order_line", "schema": "sales"}]),
    ('@Table("#{tenant.name}") class OrderLine { @Id long id; }', None),
    ('@Table(name=UNKNOWN) class OrderLine { @Id long id; }', None),
    ('@example.Table("ignored") class OrderLine { @Id long id; }', None),
    ('@example.Table class OrderLine { @Id long id; }', None),
    ('@jakarta.persistence.Table(name="legacy") class OrderLine { @Id long id; }', None),
    ("class OrderLine { @example.Id long id; }", None),
])
def test_default_relational_name_needs_spring_mapping_evidence(model, expected):
    _, edges = _scan(_derived_repository(model))
    edge, = edges
    assert edge["database"]["tables"] == expected
    assert edge["database"]["statements"][0]["tables_complete"] is False


def test_sorting_repository_uses_only_the_consumed_publisher_and_reactive_target():
    source = _derived_repository("@Table class OrderLine {}", "ReactiveSortingRepository")
    flow, edges = _scan(source, _URL + "\nspring.datasource.url=jdbc:mysql://blocking/legacy")
    edge, = edges
    assert edge["database"]["technology"] == "r2dbc"
    assert edge["database"]["tables"] == [{"name": "order_line"}]
    assert edge["database"]["repository_call"]["method_name"] == "findAll"
    assert flow["nodes"][edge["to"]]["host"] == "reactive"


def test_sorting_repository_does_not_reuse_jdbc_or_assume_a_foreign_base():
    config = "spring.datasource.url=jdbc:mysql://blocking/legacy"
    assert not _scan(_derived_repository("class OrderLine { @Id long id; }", "ReactiveSortingRepository"), config)[1]
    assert not _scan(_derived_repository("@Table class OrderLine {}", "ReactiveSortingRepository", "example"))[1]
    source = _derived_repository("@Table class OrderLine {}", "ReactiveSortingRepository")
    _, edges = _scan(source, config + "\nspring.r2dbc.url=r2dbc:postgresql:////db:5432/test")
    edge, = edges
    assert edge["database"]["technology"] == "r2dbc"
    assert edge["resolution"] == "unresolved" and edge["to"] is None


def test_sorting_repository_document_in_mixed_application_keeps_its_mongo_destination():
    source = _derived_repository(
        '@org.springframework.data.mongodb.core.mapping.Document("lines") class OrderLine {}',
        "ReactiveSortingRepository")
    flow, edges = _scan(source, _URL + "\nspring.data.mongodb.uri=mongodb://mongo/store")
    edge, = edges
    assert edge["database"]["technology"] == "mongodb"
    assert edge["database"]["tables"] == [{"name": "lines"}]
    assert flow["nodes"][edge["to"]]["host"] == "mongo"


@pytest.mark.parametrize("mapping,expected", [("@Table", None), ('@Table("lines")', [{"name": "lines"}])])
def test_custom_naming_strategy_only_blocks_implicit_tables(mapping, expected):
    source = _derived_repository(mapping + " class OrderLine {}") + """
        @Configuration class Config {
          @Bean org.springframework.data.relational.core.mapping.NamingStrategy namingStrategy() {
            return new CustomNamingStrategy();
          }
        }
    """
    _, edges = _scan(source)
    edge, = edges
    assert edge["database"]["tables"] == expected


@pytest.mark.parametrize("parameter", ["Pageable", "Sort"])
def test_unfiltered_derived_query_with_paging_or_sorting(parameter):
    _, edges = _scan(f"""
        import org.springframework.data.domain.{parameter};
        import org.springframework.data.annotation.Id;
        import org.springframework.data.repository.reactive.ReactiveCrudRepository;
        import reactor.core.publisher.Flux;
        record Invoice(@Id Long id) {{}}
        interface Invoices extends ReactiveCrudRepository<Invoice, Long> {{
          Flux<Invoice> findAllBy({parameter} options);
          default Flux<Invoice> findAllBy(String ignored) {{ return Flux.empty(); }}
        }}
        @RestController class Billing {{
          Invoices invoices;
          @GetMapping("/page") Flux<Invoice> page({parameter} options) {{
            invoices.findAllBy(options);
            return invoices.findAllBy(options);
          }}
          @GetMapping("/local") Flux<Invoice> local() {{ return invoices.findAllBy("local"); }}
        }}
    """)
    edge, = edges
    assert edge["entry_api"]["path"] == "/page"
    assert edge["database"]["operation"] == "read"
    assert edge["database"]["tables"] == [{"name": "invoice"}]


def test_find_all_by_with_a_foreign_pageable_is_not_a_derived_paging_query():
    _, edges = _scan("""
        import custom.Pageable;
        import org.springframework.data.r2dbc.repository.R2dbcRepository;
        import reactor.core.publisher.Flux;
        record Invoice(Long id) {}
        interface Invoices extends R2dbcRepository<Invoice, Long> {
          Flux<Invoice> findAllBy(Pageable options);
        }
        @RestController class Billing {
          Invoices invoices;
          @GetMapping("/page") Flux<Invoice> page(Pageable options) {
            return invoices.findAllBy(options);
          }
        }
    """)
    assert not edges


@pytest.mark.parametrize("package", ["jakarta.persistence", "javax.persistence"])
def test_empty_jpa_table_does_not_hide_spring_id_or_supply_a_database(package):
    source = _derived_repository("@" + package + ".Table class OrderLine { @Id long id; }")
    _, edges = _scan(source, "spring.r2dbc.url=<url>\nspring.datasource.url=jdbc:mysql://legacy/main")
    edge, = edges
    assert edge["database"]["tables"] == [{"name": "order_line"}]
    assert edge["resolution"] == "unresolved" and edge["to"] is None
    _, edges = _scan(source.replace("@Id long", "@jakarta.persistence.Id long"))
    assert edges[0]["database"]["tables"] is None


_INHERITED = """
    import org.springframework.data.relational.core.mapping.Table;
    import org.springframework.data.repository.reactive.ReactiveCrudRepository;
    import org.springframework.data.r2dbc.repository.R2dbcRepository;
    import reactor.core.publisher.Mono;
    @Table("invoices") class Invoice {}
    @Table("receipts") class Receipt {}
    interface Invoices extends R2dbcRepository<Invoice, Long> {}
    interface Receipts extends R2dbcRepository<Receipt, Long> {}
    abstract class BaseStore<T> {
        private final ReactiveCrudRepository data;
        BaseStore(String name, ReactiveCrudRepository repo) { this.data = repo; }
        Mono<Boolean> exists(Long id) { return data.existsById(id); }
        Mono<T> update(Long id, T item) {
            return exists(id).flatMap(found -> this.data.save(item));
        }
    }
    @Service class InvoiceStore extends BaseStore<Invoice> {
        InvoiceStore(Invoices invoices) { super("main", invoices); }
    }
    @Service class ReceiptStore extends BaseStore<Receipt> {
        ReceiptStore(Receipts receipts) { super("other", receipts); }
    }
    abstract class BaseApi<T> {
        private final BaseStore<T> store;
        BaseApi(BaseStore<T> injected) { this.store = injected; }
        @PutMapping("/{id}") Mono<T> update(@PathVariable Long id, @RequestBody T item) {
            return store.update(id, item);
        }
        @GetMapping("/unused") Mono<Void> unused() { store.exists(1L); return Mono.empty(); }
    }
    @RestController @RequestMapping("/bills") class Billing extends BaseApi<Invoice> {
        Billing(InvoiceStore service) { super(service); }
    }
    @RestController @RequestMapping("/payments") class Payments extends BaseApi<Receipt> {
        Payments(ReceiptStore service) { super(service); }
    }
"""


def test_inherited_endpoint_tracks_the_repository_forwarded_through_each_super_constructor():
    _, edges = _scan(_INHERITED)
    assert sorted((e["entry_api"]["path"], e["database"]["repository_call"]["type_name"],
                   e["database"]["operation"], e["database"]["tables"][0]["name"]) for e in edges) == [
        ("/bills/{id}", "Invoices", "read", "invoices"),
        ("/bills/{id}", "Invoices", "write", "invoices"),
        ("/payments/{id}", "Receipts", "read", "receipts"),
        ("/payments/{id}", "Receipts", "write", "receipts"),
    ]


@pytest.mark.parametrize(("before", "after"), [
    ('super("main", invoices)', 'super("main", select(invoices))'),
    ('this.data = repo', 'this.data = select(repo)'),
    ('this.data = repo', 'repo = select(repo); this.data = repo'),
    ('private final ReactiveCrudRepository data', 'private ReactiveCrudRepository data'),
    ('Billing(InvoiceStore service)', 'Billing() { super(null); } Billing(InvoiceStore service)'),
])
def test_inherited_endpoint_does_not_guess_a_repository_from_generic_arguments(before, after):
    _, edges = _scan(_INHERITED.replace(before, after))
    assert not any(edge.get("entry_api", {}).get("path") == "/bills/{id}" for edge in edges)


def test_two_receivers_of_the_same_inherited_method_keep_both_accesses():
    _, edges = _scan(_INHERITED + """
        @RestController class Combined {
            InvoiceStore first;
            ReceiptStore second;
            @GetMapping("/both") Mono<?> both() {
                return Mono.zip(first.exists(1L), second.exists(2L));
            }
        }
    """)
    assert sorted(edge["database"]["tables"][0]["name"] for edge in edges
                  if edge["entry_api"]["path"] == "/both") == ["invoices", "receipts"]
