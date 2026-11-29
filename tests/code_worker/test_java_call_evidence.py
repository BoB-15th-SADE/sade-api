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


def test_source_selects_an_exact_overload_and_keeps_unknown_call_ambiguous():
    flow = _scan({CONTROLLER: '''
        package shop;
        import org.springframework.jdbc.core.JdbcTemplate;

        @RestController class Orders {
            Lookup resolver;
            @GetMapping("/text") void text() { resolver.handle("item"); }
            @GetMapping("/numeric") void numeric() { resolver.handle(2); }
            @GetMapping("/unknown") void unknown() { resolver.handle(value()); }
            String value() { return "item"; }
        }
        class Lookup {
            JdbcTemplate jdbc;
            void handle(String text) { jdbc.queryForList("SELECT name FROM text_items"); }
            void handle(int number) { jdbc.queryForList("SELECT name FROM numeric_items"); }
        }
    '''})
    assert _tables(flow) == {"/text": "text_items", "/numeric": "numeric_items"}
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
    assert _tables(flow) == {"/primary": "main_items", "/secondary": "backup_items"}
    entry_edges = [edge for edge in flow["edges"] if "entry_api" in edge]
    assert all(any(part.get("handler", "").startswith("Spring bean candidate ") for part in edge["via"])
               for edge in entry_edges)
