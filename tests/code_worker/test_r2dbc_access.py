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
