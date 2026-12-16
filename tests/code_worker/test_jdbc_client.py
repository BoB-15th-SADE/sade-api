"""Spring JdbcClient statements only count at execution sites."""

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _accesses(body, package="org.springframework.jdbc.core.simple"):
    files = {
        "app/src/main/java/x/Orders.java": f'''package x;
            import {package}.JdbcClient;
            @RestController class Orders {{
              private JdbcClient client;
              @PostMapping("/orders") void orders(String table) {{ {body} }}
            }}''',
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:postgresql://db:5432/shop",
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "client")
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    validate_sensitive_flow(flow, [])
    return [edge["database"] for edge in flow["edges"] if edge["kind"] == "database_access"]


@pytest.mark.parametrize("terminal", ["list", "single", "optional", "stream", "set"])
def test_mapped_query(terminal):
    access, = _accesses(f'client.sql("select id from orders").query(Long.class).{terminal}();')
    assert access["technology"] == "jdbc_client"
    assert access["execution"]["method_name"] == terminal
    assert access["operation"] == "read"
    assert access["tables"] == [{"name": "orders"}]


def test_update_and_unused_builders():
    access, = _accesses('''
        client.sql("delete from ignored");
        client.sql("select * from skipped").query(String.class);
        this.client.sql("update orders set status = 'private'").update();
    ''')
    assert access["operation"] == "write"
    assert access["tables"] == [{"name": "orders"}]
    assert access["query"]["statement"] == "update orders set status = ?"


def test_unrelated_type():
    assert not _accesses('client.sql("delete from ignored").update();', "com.example")
