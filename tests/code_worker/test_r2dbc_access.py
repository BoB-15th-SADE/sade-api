"""Reactive SQL evidence is independent of blocking data sources."""

import pytest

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


def _scan(source, config=_URL):
    files = {"app/src/main/java/x/Items.java": "package x; " + source}
    files.update(config if isinstance(config, dict) else {_PROPERTIES: config})
    snapshot = SourceSnapshot("example/repo", "https://github.com/example/repo", "a" * 40, None, files)
    artifacts = scan_snapshot(snapshot, "r2dbc-access")
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    validate_sensitive_flow(flow, [])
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
