"""SQL commands and per-table access are preserved at DB execution sites."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.spring_boot.sql_statements import analyze_sql, operation_of_statements


def _detail(body: str, *, url: str = "jdbc:postgresql://db:5432/shop") -> dict:
    files = {
        "app/src/main/java/x/Items.java": '''package x;
          import org.springframework.jdbc.core.JdbcTemplate;
          @RestController class Items {
            private JdbcTemplate jdbc;
            @GetMapping("/items") void run(String table) { ''' + body + ''' }
          }''',
        "app/src/main/resources/application.yml": f"spring:\n  datasource:\n    url: {url}\n",
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "sql-details")
    validate_artifacts(artifacts)
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    return edges[0]["database"]


def test_select_join_records_both_read_tables():
    detail = _detail('jdbc.queryForList("SELECT * FROM users u JOIN orders o ON o.user_id = u.id");')
    assert detail["operation"] == "read"
    assert detail["tables"] == [{"name": "users"}, {"name": "orders"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "orders", "access": "read"}],
    }]


def test_unsupported_postgres_syntax_does_not_claim_complete_without_dialect():
    sql = "SELECT * FROM users WHERE data @> ?::jsonb AND id IN (SELECT user_id FROM orders)"
    assert analyze_sql(sql) == [{"command": "SELECT", "tables_complete": False, "tables": None}]


def test_postgres_jsonb_cast_preserves_subquery_table():
    sql = "SELECT * FROM users WHERE data @> ?::jsonb AND id IN (SELECT user_id FROM orders)"
    detail = _detail(f'jdbc.queryForList("{sql}");')
    assert detail["tables"] == [{"name": "users"}, {"name": "orders"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "orders", "access": "read"}],
    }]


def test_update_from_records_target_write_and_source_read():
    detail = _detail('jdbc.update("UPDATE users u SET active = true FROM orders o WHERE o.user_id = u.id");')
    assert detail["operation"] == "write"
    assert detail["statements"] == [{
        "command": "UPDATE", "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}, {"name": "orders", "access": "read"}],
    }]


def test_insert_select_records_target_write_and_source_read():
    detail = _detail('jdbc.update("INSERT INTO archive (id) SELECT id FROM users");')
    assert detail["statements"] == [{
        "command": "INSERT", "tables_complete": True,
        "tables": [{"name": "archive", "access": "write"}, {"name": "users", "access": "read"}],
    }]


def test_cte_name_is_not_reported_as_physical_table():
    detail = _detail('jdbc.queryForList("WITH recent AS (SELECT id FROM orders) SELECT * FROM users JOIN recent ON recent.id = users.id");')
    assert detail["tables"] == [{"name": "users"}, {"name": "orders"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "orders", "access": "read"}],
    }]


def test_dynamic_table_keeps_confirmed_select_command_without_claiming_table():
    detail = _detail('jdbc.queryForList("SELECT * FROM " + table);')
    assert detail["operation"] == "read"
    assert detail["tables"] is None
    assert "query" not in detail
    assert detail["statements"] == [{"command": "SELECT", "tables_complete": False, "tables": None}]


def test_dynamic_prefix_does_not_invent_command():
    detail = _detail('jdbc.execute(table + " SELECT * FROM users");')
    assert detail["operation"] is None
    assert detail["tables"] is None
    assert detail["statements"] == [{"command": None, "tables_complete": False, "tables": None}]


def test_two_sql_commands_stay_separate():
    detail = _detail('jdbc.execute("DELETE FROM users; INSERT INTO archive (id) VALUES (1)");')
    assert [item["command"] for item in detail["statements"]] == ["DELETE", "INSERT"]
    assert detail["tables"] == [{"name": "users"}, {"name": "archive"}]


def test_schema_qualified_join_and_subquery_keep_physical_names():
    detail = _detail('jdbc.queryForList("SELECT * FROM public.users u JOIN public.orders o ON o.user_id = u.id WHERE EXISTS (SELECT 1 FROM audit.events e WHERE e.user_id = u.id)");')
    assert detail["tables"] == [
        {"name": "users", "schema": "public"}, {"name": "orders", "schema": "public"},
        {"name": "events", "schema": "audit"},
    ]
    assert detail["statements"][0]["tables_complete"] is True


def test_unknown_sql_command_does_not_claim_tables():
    detail = _detail('jdbc.execute("CALL rebuild_user_cache()");')
    assert detail["statements"] == [{"command": None, "tables_complete": False, "tables": None}]


def test_known_and_unknown_commands_do_not_claim_overall_read_only():
    statements = analyze_sql("SELECT * FROM users; CALL rebuild_user_cache()")
    assert [item["command"] for item in statements] == ["SELECT", None]
    assert operation_of_statements(statements) is None


def test_table_ddl_marks_every_target_as_write():
    assert analyze_sql("DROP TABLE users, orders") == [{
        "command": "DROP", "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}, {"name": "orders", "access": "write"}],
    }]


def test_create_index_marks_affected_table_as_write():
    assert analyze_sql("CREATE INDEX idx_user_name ON users(name)") == [{
        "command": "CREATE", "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}],
    }]


def test_drop_index_does_not_report_index_name_as_table():
    assert analyze_sql("DROP INDEX idx_user_name ON users") == [{
        "command": "DROP", "tables_complete": False, "tables": None,
    }]


def test_union_reads_both_tables():
    detail = _detail('jdbc.queryForList("SELECT id FROM users UNION SELECT user_id FROM orders");')
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "orders", "access": "read"}],
    }]


def test_truncate_marks_its_table_as_write():
    detail = _detail('jdbc.execute("TRUNCATE TABLE users");')
    assert detail["statements"] == [{
        "command": "TRUNCATE", "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}],
    }]


def test_mysql_quoted_schema_and_table_use_destination_dialect():
    detail = _detail('jdbc.queryForList("SELECT * FROM `shop`.`users`");',
                     url="jdbc:mysql://db:3306/shop")
    assert detail["tables"] == [{"name": "users", "schema": "shop"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "schema": "shop", "access": "read"}],
    }]
