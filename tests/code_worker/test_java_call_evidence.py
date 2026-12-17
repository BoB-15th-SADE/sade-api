"""Source-only call selection: receiver scopes, exact overloads, @Qualifier and @Primary injection."""


from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

CONTROLLER = "shop/src/main/java/shop/Orders.java"
SQL_STUB = "shop/src/main/java/org/springframework/jdbc/core/JdbcTemplate.java"


def _scan(files: dict[str, str]) -> dict:
    inputs = {
        "shop/src/main/resources/application.yml": (
            "spring:\n  application:\n    name: shop\n  datasource:\n    url: jdbc:postgresql://db/shop\n"
        ),
        **files,
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, inputs), "java-resolution")
    validate_artifacts(artifacts)
    return artifacts["code_flow.json"]


def _tables(flow: dict) -> dict[str, str]:
    return {edge["entry_api"]["path"]: edge["database"]["tables"][0]["name"]
            for edge in flow["edges"]
            if edge["kind"] == "database_access" and "entry_api" in edge}


def _table_sets(flow: dict) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for edge in flow["edges"]:
        if edge["kind"] == "database_access" and "entry_api" in edge:
            found.setdefault(edge["entry_api"]["path"], set()).add(edge["database"]["tables"][0]["name"])
    return found


def test_source_receiver_uses_explicit_field_and_local_scope():
    flow = _scan({CONTROLLER: '''
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;

        @RestController class Orders {
            FieldLookup resolver;
            @GetMapping("/field") void field() {
                LocalLookup resolver = new LocalLookup();
                this.resolver.run();
            }
            @GetMapping("/after-block") void after() {
                { LocalLookup resolver = new LocalLookup(); }
                resolver.run();
            }
            @GetMapping("/in-block") void inside() {
                { LocalLookup resolver = new LocalLookup(); resolver.run(); }
            }
        }
        class FieldLookup {
            JdbcTemplate jdbc;
            void run() { jdbc.queryForList("SELECT name FROM field_table"); }
        }
        class LocalLookup {
            JdbcTemplate jdbc;
            void run() { jdbc.queryForList("SELECT name FROM local_table"); }
        }
    '''})
    assert _tables(flow) == {
        "/field": "field_table", "/after-block": "field_table", "/in-block": "local_table",
    }


def test_source_selects_overloads_by_argument_types_and_follows_every_one_left():
    flow = _scan({CONTROLLER: '''
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;

        @RestController class Orders {
            Lookup resolver;
            Clock clock;
            @GetMapping("/text") void text() { resolver.handle("item"); }
            @GetMapping("/numeric") void numeric() { resolver.handle(2); }
            @GetMapping("/returned") void returned() { resolver.handle(value()); }
            @GetMapping("/unknown") void unknown() { resolver.handle(clock.read()); }
            String value() { return "item"; }
        }
        class Lookup {
            JdbcTemplate jdbc;
            void handle(String text) { jdbc.queryForList("SELECT name FROM text_items"); }
            void handle(int number) { jdbc.queryForList("SELECT name FROM numeric_items"); }
        }
    '''})
    # value() is declared to return String: its type picks the overload
    assert _table_sets(flow) == {"/text": {"text_items"}, "/numeric": {"numeric_items"}, "/returned": {"text_items"},
                                 "/unknown": {"text_items", "numeric_items"}}   # a library value: both are followed
    assert any(issue["code"] == "CALL_AMBIGUOUS" for issue in flow["scan"]["issues"])


def test_declared_field_injection_uses_literal_qualifier_and_primary():
    flow = _scan({CONTROLLER: '''
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.beans.factory.annotation.Autowired;
        import org.springframework.beans.factory.annotation.Qualifier;
        import org.springframework.context.annotation.Primary;
        import org.springframework.context.annotation.Profile;
        import org.springframework.stereotype.Service;

        @RestController class Orders {
            @Autowired @Qualifier("backup") Lookup secondary;
            @Autowired Lookup primary;
            @Autowired @Qualifier("canary") Lookup conditional;
            @GetMapping("/secondary") void secondary() { this.secondary.run(); }
            @GetMapping("/primary") void primary() { primary.run(); }
            @GetMapping("/conditional") void conditional() { conditional.run(); }
            @GetMapping("/local") void local(Lookup secondary) { secondary.run(); }
        }
        interface Lookup { void run(); }
        @Service @Primary class MainLookup implements Lookup {
            JdbcTemplate jdbc;
            public void run() { jdbc.queryForList("SELECT name FROM main_items"); }
        }
        @Service("backup") class BackupLookup implements Lookup {
            JdbcTemplate jdbc;
            public void run() { jdbc.queryForList("SELECT name FROM backup_items"); }
        }
        @Service @Qualifier("canary") @Profile("trial") class CanaryLookup implements Lookup {
            JdbcTemplate jdbc;
            public void run() { jdbc.queryForList("SELECT name FROM canary_items"); }
        }
    '''})
    # the qualifier names a @Profile bean: when the application runs, that is the bean injected
    assert _table_sets(flow) == {"/primary": {"main_items"}, "/secondary": {"backup_items"}, "/conditional": {"canary_items"},
                                 # not an injected field: any implementation may be the one, every one is followed
                                 "/local": {"main_items", "backup_items", "canary_items"}}
    injected = [edge for edge in flow["edges"] if edge.get("entry_api", {}).get("path") in ("/primary", "/secondary", "/conditional")]
    assert all(any(part.get("handler", "").startswith("Spring bean candidate ") for part in edge["via"])
               for edge in injected)
    assert any(issue["code"] == "CALL_TARGET_SEVERAL" for issue in flow["scan"]["issues"])


def _constructor_accesses(constructor, field="final Lookup lookup;", call="lookup.run();"):
    flow = _scan({CONTROLLER: f'''
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.jdbc.core.simple.JdbcClient;

        @RestController class Orders {{
            {field}
            {constructor}
            @GetMapping("/orders") void orders() {{ {call} }}
        }}
        interface Lookup {{ void run(); }}
        @Service class TemplateLookup implements Lookup {{
            JdbcTemplate jdbc;
            public void run() {{ jdbc.queryForList("select * from orders"); }}
        }}
        @Service class ClientLookup implements Lookup {{
            JdbcClient jdbc;
            public void run() {{ jdbc.sql("select * from orders").query(String.class).list(); }}
        }}
    '''})
    return [edge["database"]["technology"] for edge in flow["edges"]
            if edge["kind"] == "database_access" and edge.get("entry_api", {}).get("path") == "/orders"]


def test_constructor_concrete_parameter_excludes_unused_implementation():
    assert _constructor_accesses("Orders(TemplateLookup lookup) { this.lookup = lookup; }") == ["jdbc_template"]
    assert _constructor_accesses("Orders(ClientLookup selected) { lookup = selected; }",
                                 call="this.lookup.run();") == ["jdbc_client"]


def test_ambiguous_constructor_or_reassigned_field_keeps_both_implementations():
    both = {"jdbc_client", "jdbc_template"}
    assert set(_constructor_accesses("Orders(Lookup lookup) { this.lookup = lookup; }")) == both
    assert set(_constructor_accesses("""
        Orders(TemplateLookup a) { this.lookup = a; }
        Orders(ClientLookup b) { this.lookup = b; }
    """)) == both
    assert set(_constructor_accesses("""
        Orders(TemplateLookup a) { this.lookup = a; }
        void replace(ClientLookup other) { lookup = other; }
    """, field="Lookup lookup;")) == both
    assert set(_constructor_accesses("""
        Orders(TemplateLookup a, ClientLookup b, boolean flag) { this.lookup = flag ? a : b; }
    """)) == both
    assert set(_constructor_accesses("""
        Orders(TemplateLookup a, Lookup selected) {
            Lookup lookup;
            lookup = a;
            this.lookup = selected;
        }
    """)) == both
