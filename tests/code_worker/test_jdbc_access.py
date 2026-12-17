"""Direct JDBC executions produce DB flow without inventing Repository calls."""

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts, validate_flow


def _flow(source: str, config: str | dict[str, str] = "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n") -> dict:
    files = {"app/src/main/java/x/Items.java": "package x; " + source}
    if isinstance(config, dict):
        files.update(config)
    else:
        files["app/src/main/resources/application.yaml"] = config
    artifacts = scan_snapshot(SourceSnapshot(
        "example/repo", "https://github.com/example/repo", "a" * 40, None, files), "jdbc-access")
    validate_artifacts(artifacts)
    return artifacts["code_flow.json"]


def _db_edges(flow: dict) -> list[dict]:
    return [edge for edge in flow["edges"] if edge["kind"] == "database_access"]


def test_jdbc_template_query_emits_api_database_access_with_sql_evidence():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT name FROM items WHERE id = ?", 1);
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["entry_api"] == {"method": "GET", "path": "/items"}
    assert edges[0]["resolution"] == "resolved"
    assert edges[0]["database"]["operation"] == "read"
    assert edges[0]["database"]["tables"] == [{"name": "items"}]
    assert edges[0]["database"]["query"]["statement"] == "SELECT name FROM items WHERE id = ?"
    assert edges[0]["database"]["technology"] == "jdbc_template"
    assert edges[0]["database"]["execution"] == {
        "type_name": "org.springframework.jdbc.core.JdbcTemplate", "method_name": "queryForList"}
    assert "repository_call" not in edges[0]["database"]


def test_query_method_with_insert_returning_is_write():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @PostMapping("/quota") String reserve() {
            jdbc.queryForList("INSERT INTO quota (id) VALUES (?) RETURNING id", 1);
            return "ok";
          }
        }
    ''')
    edge = _db_edges(flow)[0]
    assert edge["database"]["operation"] == "write"
    assert edge["database"]["tables"] == [{"name": "quota"}]


def test_accessor_is_not_execution_but_chained_execute_is():
    flow = _flow('''
        import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
        @RestController class Items {
          private NamedParameterJdbcTemplate jdbc;
          @PostMapping("/items") String items(String sql) {
            jdbc.getJdbcOperations();
            jdbc.getJdbcOperations().execute(sql);
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["database"]["operation"] is None
    assert edges[0]["database"]["tables"] is None
    assert edges[0]["evidence"][0]["handler"] == "JdbcOperations.execute"


def test_unrelated_get_connection_is_not_jdbc_but_jpa_execute_update_is_detected():
    flow = _flow('''
        import jakarta.persistence.EntityManager;
        @RestController class Items {
          private RedisConnectionFactory redis;
          private EntityManager entityManager;
          @GetMapping("/items") String items() {
            redis.getConnection();
            entityManager.createQuery("DELETE FROM Item").executeUpdate();
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["database"]["technology"] == "jpa"
    assert edges[0]["database"]["operation"] == "write"


def test_prepared_statement_emits_one_edge_at_execution_not_connection():
    flow = _flow('''
        import javax.sql.DataSource;
        import java.sql.Connection;
        import java.sql.PreparedStatement;
        @RestController class Items {
          private DataSource dataSource;
          @GetMapping("/items") String items() throws Exception {
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement("SELECT name FROM items WHERE id = ?")) {
              stmt.setLong(1, 7);
              stmt.executeQuery();
            }
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["entry_api"] == {"method": "GET", "path": "/items"}
    assert edges[0]["database"]["operation"] == "read"
    assert edges[0]["database"]["tables"] == [{"name": "items"}]
    assert edges[0]["database"]["technology"] == "jdbc"
    assert edges[0]["database"]["execution"] == {
        "type_name": "java.sql.PreparedStatement", "method_name": "executeQuery"}


def test_driver_manager_url_targets_its_own_database():
    flow = _flow('''
        import java.sql.Connection;
        import java.sql.DriverManager;
        import java.sql.Statement;
        @RestController class Items {
          @PostMapping("/items") String items() throws Exception {
            Connection conn = DriverManager.getConnection("jdbc:postgresql://direct-db:5432/direct");
            Statement stmt = conn.createStatement();
            stmt.executeUpdate("DELETE FROM items WHERE id = 1");
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert flow["nodes"][edges[0]["to"]]["host"] == "direct-db"
    assert edges[0]["database"]["operation"] == "write"
    assert edges[0]["database"]["query"]["statement"] == "DELETE FROM items WHERE id = ?"
    assert edges[0]["database"]["execution"] == {
        "type_name": "java.sql.Statement", "method_name": "executeUpdate"}


def test_database_access_contract_rejects_unknown_technology():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items");
            return "ok";
          }
        }
    ''')
    _db_edges(flow)[0]["database"]["technology"] = "invented"
    with pytest.raises(ValueError, match="database/technology"):
        validate_flow(flow)


def test_database_access_format_is_accepted_by_sensitive_flow_contract():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items");
            return "ok";
          }
        }
    ''')
    validate_sensitive_flow(flow, [])


def test_jdbc_call_gets_one_edge_per_possible_configured_database():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items");
            return "ok";
          }
        }
    ''', {
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${ACTIVE_PROFILE}\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://dev-db:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://prod-db:5432/shop\n",
    })
    edges = _db_edges(flow)
    assert len(edges) == 2
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"dev-db", "prod-db"}


def test_text_block_sql_and_nested_get_jdbc_operations_are_detected():
    flow = _flow('''
        import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
        @RestController class Items {
          private NamedParameterJdbcTemplate jdbc;
          @PostMapping("/quota") String reserve() {
            jdbc.getJdbcOperations().queryForList("""
                INSERT INTO quota (id) VALUES (?) RETURNING id
                """, Integer.class, 1);
            return "ok";
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["database"]["operation"] == "write"
    assert edges[0]["database"]["tables"] == [{"name": "quota"}]


def test_driver_manager_dynamic_url_does_not_fall_back_to_default_datasource():
    flow = _flow('''
        import java.sql.Connection;
        import java.sql.DriverManager;
        import java.sql.Statement;
        @RestController class Items {
          @GetMapping("/items") String items(String url) throws Exception {
            Connection conn = DriverManager.getConnection(url);
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM items");
            return "ok";
          }
        }
    ''')
    edge = _db_edges(flow)[0]
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"


def test_unreached_jdbc_execution_keeps_service_database_edge_without_entry_api():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          @GetMapping("/items") String items() { return "ok"; }
        }
        class Background {
          private JdbcTemplate jdbc;
          void clean() { jdbc.update("DELETE FROM old_items"); }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert "entry_api" not in edges[0]
    assert edges[0]["database"]["operation"] == "write"


def test_dynamic_datasource_annotation_selects_named_jdbc_target():
    flow = _flow('''
        import com.baomidou.dynamic.datasource.annotation.DS;
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @DS("replica")
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items");
            return "ok";
          }
        }
    ''', "spring:\n  datasource:\n    dynamic:\n      primary: master\n"
         "      datasource:\n        master:\n          url: jdbc:postgresql://master:5432/shop\n"
         "        replica:\n          url: jdbc:postgresql://replica:5432/shop\n")
    edge = _db_edges(flow)[0]
    assert flow["nodes"][edge["to"]]["host"] == "replica"
    assert edge["resolution"] == "resolved"


def test_qualified_template_without_bean_mapping_keeps_dynamic_databases_as_candidates():
    flow = _flow('''
        import org.springframework.beans.factory.annotation.Qualifier;
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          @Qualifier("customJdbc") private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items");
            return "ok";
          }
        }
    ''', "spring:\n  datasource:\n    dynamic:\n      primary: master\n"
         "      datasource:\n        master:\n          url: jdbc:postgresql://master:5432/shop\n"
         "        replica:\n          url: jdbc:postgresql://replica:5432/shop\n")
    edges = _db_edges(flow)
    assert len(edges) == 2
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"master", "replica"}


def test_static_query_omits_comment_and_literal_values():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items WHERE email = 'person@example.com' -- secret note");
            return "ok";
          }
        }
    ''')
    query = _db_edges(flow)[0]["database"]["query"]["statement"]
    assert "person@example.com" not in query
    assert "secret note" not in query
    assert "email = ?" in query


def test_jdbc_connection_and_statement_assigned_after_declaration():
    flow = _flow('''
        import javax.sql.DataSource;
        import java.sql.Connection;
        import java.sql.Statement;
        @RestController class Items {
          private DataSource dataSource;
          @GetMapping("/items") String items() throws Exception {
            Connection conn;
            conn = dataSource.getConnection();
            Statement stmt;
            stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM items");
            return "ok";
          }
        }
    ''')
    assert len(_db_edges(flow)) == 1


def test_reassigned_connection_does_not_keep_stale_datasource_origin():
    flow = _flow('''
        import javax.sql.DataSource;
        import java.sql.Connection;
        import java.sql.PreparedStatement;
        @RestController class Items {
          private DataSource dataSource;
          @GetMapping("/items") String items(Connection other) throws Exception {
            Connection conn = dataSource.getConnection();
            conn = other;
            PreparedStatement stmt = conn.prepareStatement("SELECT * FROM items");
            stmt.executeQuery();
            return "ok";
          }
        }
    ''')
    assert _db_edges(flow) == []


def test_qualified_raw_datasource_does_not_resolve_to_unrelated_primary():
    flow = _flow('''
        import javax.sql.DataSource;
        import java.sql.Connection;
        import java.sql.Statement;
        import org.springframework.beans.factory.annotation.Qualifier;
        @RestController class Items {
          @Qualifier("reportingDataSource") private DataSource dataSource;
          @GetMapping("/items") String items() throws Exception {
            Connection conn = dataSource.getConnection();
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM items");
            return "ok";
          }
        }
    ''', "spring:\n  datasource:\n    dynamic:\n      primary: master\n"
         "      datasource:\n        master:\n          url: jdbc:postgresql://master:5432/shop\n"
         "        replica:\n          url: jdbc:postgresql://replica:5432/shop\n")
    edges = _db_edges(flow)
    assert len(edges) == 2
    assert {edge["resolution"] for edge in edges} == {"candidate"}


def test_join_query_records_every_parsed_table():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") String items() {
            jdbc.queryForList("SELECT * FROM items i JOIN owners o ON o.id = i.owner_id");
            return "ok";
          }
        }
    ''')
    assert _db_edges(flow)[0]["database"]["tables"] == [{"name": "items"}, {"name": "owners"}]


def test_unreached_jdbc_candidates_with_same_host_keep_distinct_ports():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          @GetMapping("/items") String items() { return "ok"; }
        }
        class Background {
          private JdbcTemplate jdbc;
          void clean() { jdbc.update("DELETE FROM old_items"); }
        }
    ''', {
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${ACTIVE_PROFILE}\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:6432/shop\n",
    })
    edges = _db_edges(flow)
    assert len(edges) == 2
    assert len({edge["to"] for edge in edges}) == 2
    assert {flow["nodes"][edge["to"]]["port"] for edge in edges} == {5432, 6432}


def test_chained_datasource_connection_and_prepared_statement_execute():
    flow = _flow('''
        import javax.sql.DataSource;
        @RestController class Items {
          private DataSource dataSource;
          @GetMapping("/items") void items() throws Exception {
            dataSource.getConnection().prepareStatement("SELECT * FROM items").executeQuery();
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["database"]["technology"] == "jdbc"
    assert edges[0]["database"]["execution"] == {
        "type_name": "java.sql.PreparedStatement", "method_name": "executeQuery"}
    assert edges[0]["database"]["tables"] == [{"name": "items"}]


def test_chained_driver_manager_connection_uses_direct_url():
    flow = _flow('''
        import java.sql.DriverManager;
        @RestController class Items {
          @PostMapping("/items") void items() throws Exception {
            DriverManager.getConnection("jdbc:postgresql://direct-db:5432/direct")
                .createStatement().executeUpdate("DELETE FROM items");
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert flow["nodes"][edges[0]["to"]]["host"] == "direct-db"
    assert edges[0]["database"]["operation"] == "write"


def test_datasource_utils_connection_is_traced_to_datasource():
    flow = _flow('''
        import javax.sql.DataSource;
        import java.sql.Connection;
        import java.sql.Statement;
        import org.springframework.jdbc.datasource.DataSourceUtils;
        @RestController class Items {
          private DataSource dataSource;
          @GetMapping("/items") void items() throws Exception {
            Connection conn = DataSourceUtils.getConnection(dataSource);
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM items");
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 1
    assert edges[0]["database"]["tables"] == [{"name": "items"}]


def test_jdbc_template_resolves_local_sql_string_but_not_reassigned_value():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          private JdbcTemplate jdbc;
          @GetMapping("/items") void items(String dynamic) {
            String sql = "SELECT * FROM items";
            jdbc.queryForList(sql);
            sql = dynamic;
            jdbc.queryForList(sql);
          }
        }
    ''')
    edges = _db_edges(flow)
    assert len(edges) == 2
    assert edges[0]["database"]["tables"] == [{"name": "items"}]
    assert edges[1]["database"]["tables"] is None


def test_unrelated_connection_factory_chain_is_not_jdbc():
    flow = _flow('''
        class OtherFactory {
          OtherConnection getConnection() { return null; }
        }
        class OtherConnection {
          OtherStatement prepareStatement(String sql) { return null; }
        }
        class OtherStatement {
          void executeQuery() { }
        }
        @RestController class Items {
          private OtherFactory factory;
          @GetMapping("/items") void items() {
            factory.getConnection().prepareStatement("SELECT * FROM items").executeQuery();
          }
        }
    ''')
    assert _db_edges(flow) == []


def test_jdbc_template_tracks_var_sql_in_nested_blocks_and_discards_conditional_tables():
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          JdbcTemplate jdbc;
          @GetMapping("/items") void items(boolean archived) {
            var sql = "SELECT * FROM items";
            jdbc.query(sql, mapper);
            try { jdbc.queryForObject(sql, mapper, 1); } catch (Exception ignored) {}
            if (archived) sql = "DELETE FROM archive";
            jdbc.execute(sql);
          }
        }
    ''')
    first, nested, conditional = [edge["database"] for edge in _db_edges(flow)]
    for detail in (first, nested):
        assert detail["operation"] == "read"
        assert detail["tables"] == [{"name": "items"}]
    assert conditional["tables"] is None
    assert conditional["operation"] is None


@pytest.mark.parametrize(("scope", "extra", "expected"), [
    ("runtime", "", "catalog"),
    ("test", "", None),
    ("runtime", "spring.datasource.generate-unique-name=true", None),
    ("runtime", "spring.datasource.url=jdbc:h2:~/explicit", "explicit"),
    ("runtime", "spring.datasource.url=${DB_URL}", None),
    ("runtime", "spring.datasource.jndi-name=jdbc/External", None),
])
def test_named_embedded_h2_requires_runtime_driver_and_no_override(scope, extra, expected):
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          JdbcTemplate jdbc;
          @GetMapping("/items") void items() { jdbc.queryForList("SELECT * FROM items"); }
        }
    ''', {
        "app/pom.xml": f"""<project><dependencies><dependency>
          <groupId>com.h2database</groupId><artifactId>h2</artifactId><scope>{scope}</scope>
        </dependency></dependencies></project>""",
        "app/src/main/resources/application.properties": (
            "spring.datasource.name=catalog\nspring.datasource.generate-unique-name=false\n" + extra),
    })
    edge, = _db_edges(flow)
    if expected:
        assert edge["resolution"] == "resolved"
        node = flow["nodes"][edge["to"]]
        assert (node["system"], node["name"], node["host"]) == ("h2", expected, None)
    else:
        assert edge["to"] is None


@pytest.mark.parametrize("suffix", [
    'if (term != null) sql += " AND title = ?";',
    'if (term != null) { sql += " AND id > ?"; } sql += " ORDER BY id";',
])
def test_optional_filter_preserves_common_table_without_claiming_a_fixed_query(suffix):
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          JdbcTemplate db;
          @GetMapping("/list") void list(String term) {
            String sql = "SELECT * FROM books WHERE 1=1";
            ''' + suffix + '''
            db.query(sql, (r, i) -> 1);
          }
        }
    ''')
    access, = _db_edges(flow)
    db = access["database"]
    assert db["operation"] == "read"
    assert db["tables"] == [{"name": "books"}]
    assert not db.get("query")
    assert db["statements"][0]["tables_complete"]


@pytest.mark.parametrize("argument,prior,read", [
    ("null", "row.setTitle(row.getTitle());", False),
    ("key", "", True),
    ("null", "row.setKey(42);", True),
    ("null", "prepare(row);", True),
    ("null", "row = load();", True),
])
def test_factory_value_can_exclude_only_provably_unreachable_id_check(argument, prior, read):
    flow = _flow('''
        import org.springframework.jdbc.core.JdbcTemplate;
        @RestController class Items {
          Store store;
          @PostMapping("/save") void post(Form form, Integer key) {
            store.save(form.convert(''' + argument + '''));
          }
        }
        record Form(String title) {
          Row convert(Integer key) {
            Row row = new Row();
            row.setKey(key);
            row.setTitle(title);
            return row;
          }
        }
        class Row {
          private Integer key;
          private String title;
          void setKey(Integer key) { this.key = key; }
          Integer getKey() { return key; }
          void setTitle(String title) { this.title = title; }
          String getTitle() { return title; }
        }
        class Store {
          JdbcTemplate db;
          void save(Row row) {
            ''' + prior + '''
            if (row.getKey() != null) {
              check(row.getKey());
            }
            db.update("INSERT INTO records(title) VALUES (?)", row.getTitle());
          }
          void check(Integer key) { db.queryForList("SELECT * FROM records WHERE id = ?", key); }
        }
    ''')
    # An unreachable call is still inventoried, but must not be linked to this API.
    assert sorted(edge["database"]["operation"] for edge in _db_edges(flow)) == ["read", "write"]
    linked = [edge for edge in _db_edges(flow) if edge.get("entry_api")]
    assert sorted(edge["database"]["operation"] for edge in linked) == (
        ["read", "write"] if read else ["write"])
