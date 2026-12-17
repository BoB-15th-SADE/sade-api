"""Spring JdbcClient statements only count at execution sites."""

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _accesses(body, package="org.springframework.jdbc.core.simple", imported="JdbcClient", fields=""):
    files = {
        "app/src/main/java/x/Orders.java": f'''package x;
            import {package}.{imported};
            @RestController class Orders {{
              private JdbcClient client; {fields}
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


def test_follows_local_spec_and_parameter_binding_without_collecting_values():
    access, = _accesses('''
        String sql = "select * from orders where id = :id";
        JdbcClient.StatementSpec statement = client.sql(sql);
        var rows = statement.param("id", "private").query();
        rows.listOfRows();
    ''')
    assert access["tables"] == [{"name": "orders"}]
    assert "private" not in str(access)


def test_only_latest_assignment_executes():
    access, = _accesses('''
        var stmt = client.sql("delete from skipped");
        stmt = client.sql("delete from orders where id = ?");
        stmt.params(1).update();
    ''')
    assert access["tables"] == [{"name": "orders"}]


def test_dynamic_table_retains_only_known_command():
    access, = _accesses('client.sql("update " + table + " set active=true").paramSource(bean).update();')
    assert access["operation"] == "write"
    assert access["statements"] == [{"command": "UPDATE", "tables_complete": False, "tables": None}]


def test_unrelated_chain_or_unexecuted_spec():
    access, = _accesses('''
        var pending = client.sql("delete from orders").param(1);
        client.sql("select * from orders").query(String.class).list().stream();
    ''')
    assert access["execution"]["method_name"] == "list"


@pytest.mark.parametrize("body", [
    '''var stmt = client.sql("delete from orders");
       if (table != null) stmt = client.sql("delete from archive");
       stmt.update();''',
    '''String sql = "delete from orders";
       if (table != null) { sql = "delete from archive"; }
       client.sql(sql).update();''',
    '''var stmt = table == null ? client.sql("delete from orders") : client.sql("delete from archive");
       stmt.update();''',
])
def test_conditional_sql_does_not_claim_the_last_table(body):
    access, = _accesses(body)
    assert access["operation"] == "write"
    assert access["tables"] is None and not access.get("query")
    assert access["statements"] == [{"command": "DELETE", "tables_complete": False, "tables": None}]


def test_client_wildcard_import_requires_matching_package():
    call = 'client.sql("SELECT id FROM orders").query(Long.class).single();'
    assert _accesses(call, imported="*")[0]["tables"] == [{"name": "orders"}]
    assert not _accesses(call, "example", "*")


def test_dynamic_local_sql_keeps_its_known_prefix():
    access, = _accesses('String sql = "DELETE FROM " + table; client.sql(sql).update();')
    assert access["operation"] == "write" and access["tables"] is None


def test_unknown_conditional_builder_prevents_confirming_the_other_branch():
    access, = _accesses('''
        var stmt = client.sql("DELETE FROM orders");
        if (table != null) stmt = externalBuilder(table);
        stmt.update();
    ''')
    assert not access["statements"][0]["tables_complete"]
    assert access["tables"] is None


def test_compound_assignment_keeps_sql_prefix_and_parameters():
    access, = _accesses('''
        String sql = "DELETE FROM orders";
        sql += " WHERE id = ?";
        client.sql(sql).param(1L).update();
    ''')
    assert access["operation"] == "write"
    assert access["tables"] == [{"name": "orders"}]
    assert access["query"]["statement"] == "DELETE FROM orders WHERE id = ?"


def test_multiple_appends_after_reset_include_all_read_tables():
    access, = _accesses('''
        String sql = "SELECT * FROM ignored";
        sql += " WHERE active = true";
        sql = "SELECT a.id FROM accounts a";
        sql += " JOIN orders o ON a.id = o.owner";
        sql += " WHERE a.active = true";
        client.sql(sql).query(Long.class).list();
    ''')
    assert access["operation"] == "read"
    assert {t["name"] for t in access["tables"]} == {"accounts", "orders"}


@pytest.mark.parametrize("append", [
    'sql += table;',
    'if (table != null) sql += " WHERE id IN (SELECT id FROM history)";',
])
def test_uncertain_append_never_records_a_fragment_as_the_entire_statement(append):
    access, = _accesses('String sql = "DELETE FROM orders"; ' + append + ' client.sql(sql).update();')
    assert access["operation"] == "write"
    assert access["tables"] is None and not access.get("query")
    assert not access["statements"][0]["tables_complete"]


def test_text_block_constant_resolves_without_leaking_literals():
    access, = _accesses('''
        client.sql(LOOKUP).query(String.class).optional();
    ''', fields='''
        private static final String LOOKUP = """
            SELECT title
            FROM books WHERE title = 'private'""";
    ''')
    assert access["tables"] == [{"name": "books"}]
    assert access["operation"] == "read"
    assert "private" not in str(access)


def test_conditional_text_blocks_share_target_without_claiming_a_specific_command():
    access, = _accesses('''
        var spec = client.sql(table == null ? ADD : EDIT).param("code", table);
        spec.update();
    ''', fields='''
        static final String ADD = """
            INSERT INTO inventory (code) VALUES (:code)""";
        static final String EDIT = """
            UPDATE inventory SET code = :code""";
    ''')
    assert access["tables"] == [{"name": "inventory"}]
    assert access["operation"] == "write"
    assert not access.get("query")
    assert access["statements"] == [{"command": None, "tables_complete": True,
                                     "tables": [{"name": "inventory", "access": "write"}]}]


@pytest.mark.parametrize("alternative", [
    '"DELETE FROM other"',
    '"UPDATE archive.items SET code = ?"',
    '"SELECT * FROM items"',
    'externalSql()',
])
def test_conditional_sql_does_not_merge_different_roles_schemas_or_unknowns(alternative):
    access, = _accesses(f'client.sql(table == null ? "DELETE FROM items" : {alternative}).update();')
    assert access["tables"] is None
    assert not access.get("query")
