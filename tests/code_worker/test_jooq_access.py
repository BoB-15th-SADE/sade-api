"""jOOQ database access is anchored at execution of a DSLContext query."""

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(body: str, *, imports: str = "", members: str = "", extra: dict[str, str] | None = None,
          config: str = "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n") -> dict:
    files = {
        "app/src/main/java/x/OrdersApi.java": f"""package x;
            import org.jooq.DSLContext;
            import org.jooq.impl.DSL;
            {imports}
            @RestController class OrdersApi {{
              private DSLContext ctx;
              {members}
              @PostMapping("/orders") void run(String input) {{
                {body}
              }}
            }}""",
        "app/src/main/resources/application.yml": config,
        **(extra or {}),
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "jooq-access")
    validate_artifacts(artifacts)
    validate_sensitive_flow(artifacts["code_flow.json"], [])
    return artifacts


def _edges(artifacts: dict) -> list[dict]:
    return [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]


@pytest.mark.parametrize(("builder", "terminal", "command", "operation"), [
    ('select().from(DSL.table("sales.orders")).limit(1)', "fetch", "SELECT", "read"),
    ('selectFrom(DSL.table(DSL.name("sales", "orders")))', "fetchOne", "SELECT", "read"),
    ('insertInto(DSL.table("sales.orders")).values(input)', "execute", "INSERT", "write"),
    ('update(DSL.table("sales.orders")).set(DSL.field("status"), input)', "execute", "UPDATE", "write"),
    ('deleteFrom(DSL.table("sales.orders")).where(DSL.trueCondition())', "execute", "DELETE", "write"),
    ('insertInto(DSL.table("sales.orders")).values(input).returning()', "fetchOne", "INSERT", "write"),
])
def test_executed_builder_records_command_and_table(builder, terminal, command, operation):
    artifacts = _scan(f"this.ctx.{builder}.{terminal}();")
    edge, = _edges(artifacts)
    assert edge["entry_api"] == {"method": "POST", "path": "/orders"}
    assert edge["resolution"] == "resolved"
    assert artifacts["code_flow.json"]["nodes"][edge["to"]]["host"] == "db"
    assert edge["database"] == {
        "technology": "jooq",
        "execution": {"type_name": "org.jooq.DSLContext", "method_name": terminal},
        "operation": operation,
        "tables": [{"schema": "sales", "name": "orders"}],
        "statements": [{"command": command, "tables_complete": True,
                        "tables": [{"schema": "sales", "name": "orders", "access": operation}]}],
    }


def test_static_imports_and_constants_work_outside_api():
    artifacts = _scan("", imports="import static org.jooq.impl.DSL.*;", members="""
        static final String TABLE = "stale_orders";
        void cleanup() { ctx.deleteFrom(table(name(TABLE))).execute(); }
    """)
    edge, = _edges(artifacts)
    assert "entry_api" not in edge
    assert edge["database"]["tables"] == [{"name": "stale_orders"}]


def test_builder_only_and_unrelated_context_are_ignored():
    artifacts = _scan("""
        ctx.selectFrom(DSL.table("orders"));
        ctx.update(DSL.table("orders")).set(DSL.field("status"), input);
        other.select().from(DSL.table("orders")).fetch();
        ctx.select().from(DSL.table("orders")).getSQL();
    """, members="private example.DSLContext other;")
    assert _edges(artifacts) == []


@pytest.mark.parametrize("target", [
    'DSL.table(input)', 'DSL.table("orders_" + input)', 'DSL.table(DSL.name(input, "orders"))',
    'DSL.table("orders where data = 1")', 'example.DSL.table("orders")',
])
def test_unknown_table_keeps_confirmed_command(target):
    edge, = _edges(_scan(f"ctx.selectFrom({target}).fetch();", config=""))
    assert edge["resolution"] == "unresolved"
    assert edge["database"]["operation"] == "read"
    assert edge["database"]["tables"] is None
    assert edge["database"]["statements"][0]["tables_complete"] is False


def test_named_datasource_is_selected_for_jooq():
    artifacts = _scan('ctx.selectFrom(DSL.table("orders")).fetch();',
                      imports="import com.baomidou.dynamic.datasource.annotation.DS;",
                      members='@DS("replica")', config="""
spring:
  datasource:
    dynamic:
      primary: master
      datasource:
        master:
          url: jdbc:postgresql://master:5432/shop
        replica:
          url: jdbc:postgresql://replica:5432/shop
""")
    edge, = _edges(artifacts)
    assert artifacts["code_flow.json"]["nodes"][edge["to"]]["host"] == "replica"


def test_multiline_query_reports_the_terminal_line_once():
    edge, = _edges(_scan('''ctx.select().from(DSL.table("orders"))
                    .fetch()
                    .stream().collect(toList());'''))
    assert edge["evidence"][0]["line"] == 10
    assert edge["evidence"][0]["handler"] == "DSLContext.fetch"
