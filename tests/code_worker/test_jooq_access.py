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


_GENERATED = {
    "app/src/main/java/gen/Tables.java": """package gen;
        import gen.tables.Orders;
        public class Tables {
            public static final Orders ORDERS = Orders.ORDERS;
        }""",
    "app/src/main/java/gen/tables/Orders.java": """package gen.tables;
        import gen.Sales;
        import org.jooq.impl.DSL;
        import org.jooq.impl.TableImpl;
        public class Orders extends TableImpl<OrdersRecord> {
            public static final Orders ORDERS = new Orders();
            private Orders(Name alias, Table<OrdersRecord> aliased) {
                super(alias, null, aliased, null, DSL.comment("not_a_table"));
            }
            public Orders() { this(DSL.name("purchase_orders"), null); }
            public Orders(String alias) { this(DSL.name(alias), ORDERS); }
            @Override public Schema getSchema() { return aliased() ? null : Sales.SALES; }
        }""",
    "app/src/main/java/gen/Sales.java": """package gen;
        import org.jooq.impl.SchemaImpl;
        public class Sales extends SchemaImpl {
            public static final Sales SALES = new Sales();
            private Sales() { super("shop_sales", null); }
        }""",
}


def test_generated_table_alias_and_join_reach_api_details_and_flow():
    from sade_analysis_worker.mapping import MappingInputs, build_results
    from sade_backend.models import DbAccess

    artifacts = _scan("""
        var o = Tables.ORDERS.as("o");
        ctx.select().from(o).leftJoin(DSL.table("shop.users").as("u"))
            .on(DSL.trueCondition()).fetch();
    """, imports="import gen.Tables;", extra=_GENERATED)
    edge, = _edges(artifacts)
    assert edge["database"]["tables"] == [
        {"name": "purchase_orders", "schema": "shop_sales"}, {"name": "users", "schema": "shop"}]
    assert {source["file"] for source in edge["evidence"]} >= set(_GENERATED)
    mapped, flow = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"]))
    api = next(item for item in mapped["sade.apis"] if item["sade.path_template"] == "/orders")
    access, = api["sade.code"]["db_access"]
    detail = DbAccess.model_validate(access)
    assert edge["database"]["technology"] == "jooq"
    assert detail.statements[0].tables_complete
    assert [(t.schema_, t.name, t.access) for t in detail.statements[0].tables] == [
        ("shop_sales", "purchase_orders", "read"), ("shop", "users", "read")]
    db_edge, = [e for e in flow["edges"] if e["kind"] == "database"]
    assert {(t["name"], t["operation"]) for t in db_edge["tables"]} == {
        ("purchase_orders", "read"), ("users", "read")}


@pytest.mark.parametrize("imports", [
    "import static gen.Tables.ORDERS;", "import static gen.tables.Orders.ORDERS;",
    "import static gen.Tables.*;",
])
def test_static_table_import_for_writes(imports):
    edge, = _edges(_scan("ctx.deleteFrom(ORDERS).execute();", imports=imports, extra=_GENERATED))
    assert edge["database"]["statements"] == [{
        "command": "DELETE", "tables_complete": True,
        "tables": [{"name": "purchase_orders", "schema": "shop_sales", "access": "write"}],
    }]


def test_super_constructor_and_joined_update_keep_source_and_target_roles():
    extra = {**_GENERATED, "app/src/main/java/gen/tables/Orders.java": """package gen.tables;
        import gen.Sales;
        public class Orders extends org.jooq.impl.TableImpl<OrdersRecord> {
            public static final Orders ORDERS = new Orders();
            public Orders() { super("purchase_orders", Sales.SALES); }
        }"""}
    edge, = _edges(_scan("""
        ctx.update(Tables.ORDERS).set(DSL.field("status"), input)
            .from(DSL.table("users")).where(DSL.trueCondition()).execute();
    """, imports="import gen.Tables;", extra=extra))
    assert edge["database"]["statements"] == [{
        "command": "UPDATE", "tables_complete": True,
        "tables": [{"name": "purchase_orders", "schema": "shop_sales", "access": "write"},
                   {"name": "users", "access": "read"}],
    }]


def test_missing_generated_declaration_cannot_be_guessed_from_field_or_similar_class():
    extra = {path: file for path, file in _GENERATED.items() if not path.endswith("Tables.java")}
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).fetch();", imports="import gen.Tables;", extra=extra))
    assert edge["database"]["tables"] is None
    assert edge["database"]["statements"] == [{
        "command": "SELECT", "tables_complete": False, "tables": None,
        "tables_incomplete_reason": "unresolved_mapping",
    }]


@pytest.mark.parametrize("clause", [
    '.join(DSL.table(input)).on(DSL.trueCondition())',
    '.join(ctx.selectFrom(DSL.table("items")).asTable("i")).on(DSL.trueCondition())',
    '.whereExists(ctx.selectFrom(DSL.table("users")))',
    '.where("id IN (SELECT user_id FROM users)")',
    '.where(DSL.condition("id IN (SELECT user_id FROM users)"))',
])
def test_unknown_join_or_subquery_preserves_only_confirmed_outer_table(clause):
    edge, = _edges(_scan(f'ctx.select().from(DSL.table("orders")){clause}.fetch();'))
    assert edge["database"]["tables"] is None
    statement, = edge["database"]["statements"]
    assert not statement["tables_complete"]
    assert statement["tables"] == [{"name": "orders", "access": "read"}]


def test_reassigned_local_does_not_keep_stale_alias():
    edge, = _edges(_scan("""
        var alias = Tables.ORDERS.as("o");
        if (input != null) { alias = getOtherTable(input); }
        ctx.selectFrom(alias).fetch();
    """, imports="import gen.Tables;", extra=_GENERATED))
    assert edge["database"]["tables"] is None


def test_join_aliases_for_same_table_are_not_additional_physical_tables():
    edge, = _edges(_scan("""
        ctx.select().from(Tables.ORDERS.as("o"))
            .join(Tables.ORDERS.as("parent")).on(DSL.trueCondition()).fetch();
    """, imports="import gen.Tables;", extra=_GENERATED))
    assert edge["database"]["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "purchase_orders", "schema": "shop_sales", "access": "read"}],
    }]


def test_local_alias_shadows_static_import_even_after_assignment():
    edge, = _edges(_scan("""
        var ORDERS = DSL.table("current");
        ORDERS = DSL.table(input);
        ctx.selectFrom(ORDERS).fetch();
    """, imports="import static gen.Tables.ORDERS;", extra=_GENERATED))
    assert edge["database"]["tables"] is None


@pytest.mark.parametrize("replacement", [
    "return chooseSchema() ? null : Sales.SALES;",
    "if (chooseSchema()) { return Other.OTHER; } return Sales.SALES;",
    "return Missing.MISSING;",
])
def test_unconfirmed_generated_schema_is_not_assumed(replacement):
    extra = {path: src.replace("return aliased() ? null : Sales.SALES;", replacement)
             for path, src in _GENERATED.items()}
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).fetch();", imports="import gen.Tables;", extra=extra))
    assert edge["database"]["tables"] is None
    assert edge["database"]["statements"][0]["tables_incomplete_reason"] == "unresolved_mapping"


def test_direct_static_dsl_table_and_self_joined_update():
    extra = {"app/src/main/java/gen/Tables.java": """package gen;
        import org.jooq.impl.DSL;
        public class Tables {
            public static final Table<?> ORDERS = DSL.table(DSL.name("sales", "order_history"));
        }"""}
    edge, = _edges(_scan("""
        ctx.update(Tables.ORDERS).set(DSL.field("status"), input)
            .from(Tables.ORDERS.as("old")).where(DSL.trueCondition()).execute();
    """, imports="import gen.Tables;", extra=extra))
    assert edge["database"]["statements"] == [{
        "command": "UPDATE", "tables_complete": True,
        "tables": [{"name": "order_history", "schema": "sales", "access": "read_write"}],
    }]


def test_cyclic_table_references_stay_unknown():
    extra = {"app/src/main/java/gen/Tables.java": """package gen;
        public class Tables {
            public static final Table<?> ORDERS = Tables.OTHER;
            public static final Table<?> OTHER = Tables.ORDERS;
        }"""}
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).fetch();", imports="import gen.Tables;", extra=extra))
    assert edge["database"]["tables"] is None


@pytest.mark.parametrize("expr", ["ids", "alias"])
def test_local_subquery_in_predicate_marks_statement_incomplete(expr):
    edge, = _edges(_scan(f'''
        var ids = ctx.select(DSL.field("id", Long.class)).from(DSL.table("invoices"));
        var alias = ids;
        ctx.selectFrom(DSL.table("orders")).where(DSL.field("id", Long.class).in({expr})).fetch();
    '''))
    statement, = edge["database"]["statements"]
    assert statement["tables"] == [{"name": "orders", "access": "read"}]
    assert not statement["tables_complete"]
    assert statement["tables_incomplete_reason"] == "unresolved_query"


def test_unrelated_local_builder_does_not_affect_scalar_filters():
    edge, = _edges(_scan('''
        var ignored = ctx.selectFrom(DSL.table("other"));
        Long id = 1L;
        ctx.selectFrom(DSL.table("orders")).where(DSL.field("id", Long.class).eq(id)).fetch();
    '''))
    assert edge["database"]["statements"][0]["tables_complete"]


@pytest.mark.parametrize("target", ["orders", "this.orders"])
def test_instance_table_alias_follows_generated_declaration(target):
    edge, = _edges(_scan(f"ctx.selectFrom({target}).fetch();", imports="import gen.tables.Orders;",
                         members="Orders orders = Orders.ORDERS;", extra=_GENERATED))
    assert edge["database"]["tables"] == [{"name": "purchase_orders", "schema": "shop_sales"}]
    assert any(s["file"].endswith("/Orders.java") for s in edge["evidence"])


@pytest.mark.parametrize("assignment", ["orders", "this.orders"])
def test_mutable_instance_alias_with_another_assignment_is_not_stable(assignment):
    edge, = _edges(_scan("ctx.selectFrom(orders).fetch();", imports="import gen.tables.Orders;",
                         members=f"""Orders orders = Orders.ORDERS;
                             void change(Orders next) {{ {assignment} = next; }}""", extra=_GENERATED))
    assert edge["database"]["tables"] is None


_POM = """<project><build><plugins><plugin>
    <groupId>org.jooq</groupId><artifactId>jooq-codegen-maven</artifactId>
    <configuration><generator><target><packageName>gen</packageName></target></generator></configuration>
    </plugin></plugins></build></project>"""
_GRADLE = """apply plugin: 'nu.studer.jooq'
    jooq { main { generator {
        strategy { name = 'org.jooq.util.DefaultGeneratorStrategy' }
        target { packageName = 'gen' }
    } } }"""


@pytest.mark.parametrize("build", [{"app/pom.xml": _POM}, {"app/build.gradle": _GRADLE}])
@pytest.mark.parametrize(("target", "imports"), [
    ("Tables.ORDER_ITEMS", "import gen.Tables; import gen.tables.pojos.OrderItems;"),
    ("OrderItems.ORDER_ITEMS", "import gen.tables.OrderItems; import gen.tables.records.OrderItemsRecord;"),
    ("ORDER_ITEMS", "import static gen.tables.OrderItems.ORDER_ITEMS; import gen.tables.records.OrderItemsRecord;"),
])
def test_absent_codegen_uses_matching_generated_type_and_column_reference(target, imports, build):
    artifacts = _scan(f"ctx.selectFrom({target}).fetch();", imports=imports, extra=build, members=f"""
        void insert() {{ ctx.insertInto({target}, {target}.ID).values(1).execute(); }}
    """)
    edges = _edges(artifacts)
    assert {edge["database"]["operation"] for edge in edges} == {"read", "write"}
    for edge in edges:
        path, content = next(iter(build.items()))
        line = next(i for i, text in enumerate(content.splitlines(), 1) if "packageName" in text)
        assert {"file": path, "line": line} in edge["evidence"]
        assert any(ref.get("handler") == "inferred from jOOQ code generation" for ref in edge["evidence"])
        assert edge["database"]["tables"] == [{"name": "order_items"}]
        assert edge["database"]["statements"][0]["tables_complete"]


@pytest.mark.parametrize(("imports", "members"), [
    ("import gen.Tables;", "void other() { use(Tables.ORDERS.ID); }"),
    ("import gen.Tables; import other.tables.pojos.Orders;", "void other() { use(Tables.ORDERS.ID); }"),
    ("import gen.Tables; import gen.tables.records.OrdersRecord;", "void other() { use(Tables.OTHER.ID); }"),
    ("import gen.Tables; import gen.tables.pojos.Orders;", "String comment = \"Tables.ORDERS.ID\";"),
    ("import gen.Tables; import gen.tables.pojos.Orders;", "Object Tables; void other() { use(Tables.ORDERS.ID); }"),
    ("import gen.Tables; import gen.tables.pojos.Orders;", "void other(Object Tables) { use(Tables.ORDERS.ID); }"),
])
def test_incomplete_or_shadowed_codegen_evidence_stays_unknown(imports, members):
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).fetch();", imports=imports, members=members,
                         extra={"app/pom.xml": _POM}))
    assert edge["database"]["tables"] is None


def test_codegen_convention_does_not_override_unresolved_declaration():
    extra = {"app/pom.xml": _POM, "app/src/main/java/gen/Tables.java": """package gen;
        public class Tables {
            public static final Table<?> ORDERS = lookup();
        }"""}
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).where(Tables.ORDERS.ID.eq(1)).fetch();",
                         imports="import gen.Tables; import gen.tables.records.OrdersRecord;", extra=extra))
    assert edge["database"]["tables"] is None


def test_local_shadow_of_imported_holder_is_not_generated_table():
    edge, = _edges(_scan("""
        var Tables = choose(input);
        ctx.selectFrom(Tables.ORDERS).where(Tables.ORDERS.ID.eq(1)).fetch();
    """, imports="import gen.Tables; import gen.tables.pojos.Orders;", extra={"app/pom.xml": _POM}))
    assert edge["database"]["tables"] is None


@pytest.mark.parametrize("build", [
    {}, {"other/pom.xml": _POM}, {"app/pom.xml": _POM.replace(">gen<", ">other<")},
    {"app/pom.xml": _POM.replace("<target>", "<strategy><name>x.Custom</name></strategy><target>")},
    {"app/build.gradle": _GRADLE.replace("org.jooq.util.DefaultGeneratorStrategy", "x.Custom")},
    {"app/pom.xml": _POM.replace("<generator>", "<generator><name>x.Custom</name>")},
    {"app/build.gradle": _GRADLE.replace("generator {", "generator { name = 'x.Custom'")},
])
def test_missing_or_custom_codegen_cannot_prove_physical_name(build):
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).where(Tables.ORDERS.ID.eq(1)).fetch();",
                         imports="import gen.Tables; import gen.tables.pojos.Orders;", extra=build))
    assert edge["database"]["tables"] is None


def test_returned_key_reused_as_scalar_does_not_make_the_next_insert_a_subquery():
    edges = _edges(_scan("""
        Long id = ctx.insertInto(DSL.table("purchases")).values(input).returning().fetchOne().getId();
        ctx.insertInto(DSL.table("purchase_lines")).set(DSL.field("parent_id"), id).execute();
    """))
    assert [e["database"]["tables"] for e in edges] == [[{"name": "purchases"}], [{"name": "purchase_lines"}]]


@pytest.mark.parametrize(("builder", "terminal", "operation"), [
    ('select().from(DSL.table("lines"))', "fetchInto(String.class)", "read"),
    ('update(DSL.table("lines")).set(DSL.field("name"), input)', "execute()", "write"),
])
def test_local_query_builder_executed_after_conditional_steps(builder, terminal, operation):
    edge, = _edges(_scan(f"""
        var query = ctx.{builder};
        if (input != null) query.limit(1);
        query.where(DSL.trueCondition()).{terminal};
    """))
    assert edge["database"]["tables"] == [{"name": "lines"}]
    assert edge["database"]["operation"] == operation


def test_local_builder_tracks_intervening_join_and_excludes_other_builders():
    edge, = _edges(_scan("""
        var query = ctx.select().from(DSL.table("lines"));
        var unused = ctx.selectFrom(DSL.table("other"));
        query.join(DSL.table("sales")).on(DSL.trueCondition());
        query.fetch();
    """))
    assert edge["database"]["tables"] == [{"name": "lines"}, {"name": "sales"}]


@pytest.mark.parametrize(("terminal", "command"), [
    ("store", None), ("insert", "INSERT"), ("update", "UPDATE"), ("delete", "DELETE"),
])
def test_new_record_write_requires_execution_and_preserves_target(terminal, command):
    edge, = _edges(_scan(f"""
        var row = this.ctx.newRecord(Tables.ORDERS, input);
        row.{terminal}();
    """, imports="import gen.Tables;", extra=_GENERATED))
    db = edge["database"]
    assert db["execution"] == {"type_name": "org.jooq.UpdatableRecord", "method_name": terminal}
    assert db["operation"] == "write"
    assert db["tables"] == [{"name": "purchase_orders", "schema": "shop_sales"}]
    assert db["statements"][0]["command"] == command
    assert any(ref.get("handler") == "DSLContext.newRecord" for ref in edge["evidence"])


def test_unexecuted_reassigned_and_unrelated_records_and_queries_do_not_create_access():
    assert not _edges(_scan("""
        var row = ctx.newRecord(Tables.ORDERS);
        if (input != null) row = getOther();
        row.store();
        var unused = ctx.newRecord(Tables.ORDERS);
        other.newRecord(Tables.ORDERS).insert();
        var query = ctx.selectFrom(Tables.ORDERS);
        query = getQuery();
        query.fetch();
    """, members="private example.DSLContext other;", imports="import gen.Tables;", extra=_GENERATED))


@pytest.mark.parametrize("overload", ["", "T findOne(ID id, boolean cached);"])
def test_inherited_custom_repository_call_reaches_jooq_implementation(overload):
    edges = _edges(_scan("repo.findOne(1L);", members="private OrdersRepository repo;", extra={
        "app/src/main/java/x/OrdersRepository.java": """package x;
            interface StoreRepository<T, ID> { T findOne(ID id); OVERLOAD }
            interface OrdersRepository extends StoreRepository<Order, Long> {}""".replace("OVERLOAD", overload),
        "app/src/main/java/x/OrdersImpl.java": """package x;
            import org.jooq.DSLContext;
            import org.jooq.impl.DSL;
            @Repository class OrdersImpl implements OrdersRepository {
                DSLContext ctx;
                public Order findOne(Long id) {
                    return ctx.selectFrom(DSL.table("sales")).fetchOneInto(Order.class);
                }
            }""",
    }))
    edge, = edges
    assert edge["entry_api"]["path"] == "/orders"
    assert edge["database"]["technology"] == "jooq"
    assert edge["database"]["tables"] == [{"name": "sales"}]


def test_codegen_direct_table_import_with_columns_does_not_need_record_import():
    edge, = _edges(_scan("""
        var q = ctx.select(ORDER_LINES.ID).from(ORDER_LINES);
        q.where(ORDER_LINES.NAME.eq(input)).fetch();
    """, imports="import static gen.tables.OrderLines.ORDER_LINES;", extra={"app/pom.xml": _POM}))
    assert edge["database"]["tables"] == [{"name": "order_lines"}]


_MARKUP = """def xml = new groovy.xml.MarkupBuilder(writer)
    .configuration('xmlns': 'http://www.jooq.org/xsd/jooq-codegen-3.10.0.xsd') {
        generator() { target() { packageName('gen') } }
    }
    org.jooq.util.GenerationTool.generate(config)"""


def test_generated_link_table_evidence_can_be_shared_between_repositories():
    edges = _edges(_scan("""
        ctx.select().from(Tables.ORDER_LINES).where(Tables.ORDER_LINES.ID.eq(1)).fetch();
        links.create(input);
    """, imports="import gen.shop.Tables;", members="private Links links;", extra={
        "app/build.gradle": _MARKUP,
        "app/src/main/java/x/Links.java": """package x;
            import gen.shop.Tables;
            import gen.shop.tables.records.OrderLinesRecord;
            import org.jooq.DSLContext;
            class Links {
                DSLContext ctx;
                void create(String value) {
                    OrderLinesRecord row = ctx.newRecord(Tables.ORDER_LINES, value);
                    row.insert();
                }
            }""",
    }))
    assert {e["database"]["operation"] for e in edges} == {"read", "write"}
    for edge in edges:
        assert edge["database"]["tables"] == [{"name": "order_lines"}]
        assert {s["file"] for s in edge["evidence"]} >= {
            "app/build.gradle", "app/src/main/java/x/Links.java", "app/src/main/java/x/OrdersApi.java"}


@pytest.mark.parametrize("build", [
    _MARKUP.replace("org.jooq.util.GenerationTool", "other.GenerationTool"),
    _MARKUP.replace("target()", "strategy() { name('custom.Naming') } target()"),
    _MARKUP.replace("target()", "name('custom.Generator')\n target()"),
])
def test_unproven_markup_generation_does_not_infer_tables(build):
    edge, = _edges(_scan("ctx.selectFrom(Tables.ORDERS).where(Tables.ORDERS.ID.eq(1)).fetch();",
                         imports="import gen.Tables; import gen.tables.pojos.Orders;", extra={"app/build.gradle": build}))
    assert edge["database"]["tables"] is None


def test_typed_local_dsl_context_remains_an_execution_root():
    edge, = _edges(_scan("""
        DSLContext context = getContext();
        context.selectFrom(DSL.table("sales")).fetch();
    """))
    assert edge["database"]["tables"] == [{"name": "sales"}]


@pytest.mark.parametrize(("module", "schema"), [("other", "shop"), ("app", "foreign")])
def test_codegen_companions_cannot_cross_modules_or_schemas(module, schema):
    edge, = _edges(_scan("ctx.selectFrom(Tables.LINES).where(Tables.LINES.ID.eq(1)).fetch();",
                         imports="import gen.shop.Tables;", extra={
        "app/build.gradle": _MARKUP,
        f"{module}/src/main/java/x/Links.java": f"""package x;
            import gen.{schema}.Tables;
            import gen.{schema}.tables.records.LinesRecord;
            class Links {{ LinesRecord row; }}""",
    }))
    assert edge["database"]["tables"] is None


def test_direct_generated_import_requires_distinct_column_evidence_without_companion():
    edge, = _edges(_scan("""
        ctx.select(ORDER_LINES.ID).from(ORDER_LINES).where(ORDER_LINES.ID.eq(1)).fetch();
    """, imports="import static gen.tables.OrderLines.ORDER_LINES;", extra={"app/pom.xml": _POM}))
    assert edge["database"]["tables"] is None


def test_local_query_unknown_join_preserves_only_known_sources():
    edge, = _edges(_scan("""
        var q = ctx.select().from(DSL.table("lines"));
        q.join(DSL.table(input)).on(DSL.trueCondition());
        q.fetch();
    """))
    assert edge["database"]["tables"] is None
    assert edge["database"]["statements"][0]["tables"] == [{"name": "lines", "access": "read"}]


def test_concrete_generic_repository_uses_explicit_jooq_body():
    edges = _edges(_scan("store.findAll();", members="private InventoryStore store;", extra={
        "app/src/main/java/x/InventoryStore.java": """package x;
            import org.jooq.DSLContext;
            import org.jooq.impl.DSL;
            interface LocalRepository<T, ID> { Object findAll(); }
            @Repository class InventoryStore implements LocalRepository<Inventory, Long> {
                private DSLContext sql;
                public Object findAll() { return sql.selectFrom(DSL.table("stock")).fetch(); }
            }""",
    }))
    linked, = [edge for edge in edges if edge.get("entry_api")]
    assert linked["database"]["technology"] == "jooq"
    assert linked["database"]["tables"] == [{"name": "stock"}]


@pytest.mark.parametrize("package,expected", [
    ("gen", [{"name": "purchase_orders", "schema": "shop_sales"}]),
    ("unrelated", None),
])
def test_checked_in_maven_codegen_is_table_evidence_only(package, expected):
    from sade_code_worker.github_source_reader import GitHubSourceReader

    generated = {path.replace("src/main/", "src/generated/"): text for path, text in _GENERATED.items()}
    extra = {**generated, "app/pom.xml": f"""
      <project><profiles><profile><build><plugins><plugin>
        <groupId>org.jooq</groupId><artifactId>jooq-codegen-maven</artifactId>
        <configuration><generator><target>
          <packageName>{package}</packageName><directory>src/generated/java</directory>
        </target></generator></configuration>
      </plugin></plugins></build></profile></profiles></project>""",
        "app/src/generated/java/gen/Unexpected.java": """package gen;
            @RestController class Unexpected {
                @GetMapping("/unrelated") void run() {}
            }"""}
    artifacts = _scan("ctx.selectFrom(Tables.ORDERS).fetch();", imports="import gen.Tables;", extra=extra)
    edge, = _edges(artifacts)
    assert edge["database"]["tables"] == expected
    assert "/unrelated" not in str(artifacts["code_inventory.json"])
    for path in generated:
        assert GitHubSourceReader._wanted(path, "app")
        assert not GitHubSourceReader._wanted(path, "elsewhere")


def test_checked_in_metadata_does_not_displace_application_sources_at_fetch_limit():
    from sade_code_worker.github_source_reader import _read_order

    assert _read_order("app/src/main/java/x/Users.java") < _read_order("app/src/generated/java/gen/Tables.java")
