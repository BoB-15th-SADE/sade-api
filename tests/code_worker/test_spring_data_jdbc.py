"""Disambiguate Spring Data JDBC from other Spring Data stores."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _access(source, call="repo.findAll()", build=None):
    files = {
        "app/src/main/java/x/Orders.java": '''package x;
            import org.springframework.data.repository.CrudRepository;
            ''' + source + '''
            @RestController class Orders {
              private OrderRepo repo;
              @PostMapping("/orders") void orders() { ''' + call + '''; }
            }''',
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:postgresql://db:5432/shop",
    }
    files.update(build or {})
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "data-jdbc")
    validate_artifacts(artifacts)
    edge, = [item for item in artifacts["code_flow.json"]["edges"] if item["kind"] == "database_access"]
    assert edge["entry_api"]["path"] == "/orders"
    return edge["database"]


@pytest.mark.parametrize("annotation,table", [
    ('@Table("orders")', {"name": "orders"}),
    ('@Table(value="orders", schema="sales")', {"name": "orders", "schema": "sales"}),
    ('@Table(name="orders")', {"name": "orders"}),
])
def test_relational_table(annotation, table):
    access = _access(f'''
        import org.springframework.data.relational.core.mapping.Table;
        {annotation} class Order {{}}
        interface OrderRepo extends CrudRepository<Order, Long> {{}}
    ''')
    assert access["technology"] == "spring_data_jdbc"
    assert access["operation"] == "read"
    assert access["tables"] == [table]


@pytest.mark.parametrize("build,expected", [
    ({"app/build.gradle.kts": 'implementation("org.springframework.boot:spring-boot-starter-data-jdbc")'}, True),
    ({"app/pom.xml": "<dependency><artifactId>spring-data-jdbc</artifactId></dependency>"}, True),
    ({"other/build.gradle": "implementation 'org.springframework.data:spring-data-jdbc'"}, False),
    ({"app/build.gradle": "implementation 'org.springframework.data:spring-data-jdbc'\n"
                          "implementation 'org.springframework.data:spring-data-jpa'"}, False),
    ({}, False),
])
def test_generic_crud_requires_store_evidence_in_same_module(build, expected):
    access = _access('''
        class Order {}
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''', "repo.save(order)", build)
    assert (access.get("technology") == "spring_data_jdbc") is expected
    assert access["operation"] == "write"


def test_jpa_entity_in_jdbc_module():
    access = _access('''
        import jakarta.persistence.Table;
        @Entity @Table(name="jpa_orders") class Order {}
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''', build={"app/build.gradle": "implementation 'org.springframework.data:spring-data-jdbc'"})
    assert access.get("technology") != "spring_data_jdbc"
    assert access["tables"] == [{"name": "jpa_orders"}]


def test_jdbc_query_is_sql_and_overrides_entity_table():
    access = _access('''
        import org.springframework.data.jdbc.repository.query.Query;
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order {}
        interface OrderRepo extends CrudRepository<Order, Long> {
          @Query("update order_log set status='private' where order_id = :id")
          int archive(Long id);
        }
    ''', "repo.archive(1L)")
    assert access["query"]["language"] == "sql"
    assert access["tables"] == [{"name": "order_log"}]
    assert access["operation"] == "write"
    assert "private" not in str(access)


@pytest.mark.parametrize("child,complete", [('@Table("lines") class Line {}', True), ("", False)])
def test_aggregate_save_tracks_declared_children(child, complete):
    access = _access('''
        import org.springframework.data.relational.core.mapping.Table;
        import org.springframework.data.relational.core.mapping.MappedCollection;
        @Table("orders") class Order {
            @MappedCollection(idColumn="order_id") List<Line> lines;
        }
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''' + child, "repo.save(order)")
    expected = ["orders", "lines"] if complete else ["orders"]
    assert [table["name"] for table in access["tables"]] == expected
    statement, = access["statements"]
    assert statement["tables_complete"] is complete
    assert all(item["access"] == "write" for item in statement["tables"])


@pytest.mark.parametrize("mapping", [
    '@Table("#{tenant.tableName()}")', '@Table(name="${tenant.table}")',
    '@Table(value="orders", schema="#{tenant.schema()}")',
])
def test_runtime_mapping_is_not_a_physical_table(mapping):
    access = _access(f'''
        import org.springframework.data.relational.core.mapping.Table;
        {mapping} class Order {{}}
        interface OrderRepo extends CrudRepository<Order, Long> {{}}
    ''', "repo.save(new Order())")
    assert access["operation"] == "write"
    assert access["tables"] is None
    assert not access["statements"][0]["tables_complete"]


def test_relational_child_without_mapped_collection_and_transient_member():
    access = _access('''
        import org.springframework.data.relational.core.mapping.*;
        import org.springframework.data.annotation.Transient;
        @Table("orders") class Order {
            java.util.Set<Line> lines;
            @Transient java.util.List<Memo> notes;
        }
        @Table("order_lines") class Line {}
        @Table("notes") class Memo {}
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''', "repo.save(new Order())")
    assert access["tables"] == [{"name": "orders"}, {"name": "order_lines"}]


def test_jdbc_query_removes_numeric_literals_and_comments():
    access = _access('''
        import org.springframework.data.jdbc.repository.query.Query;
        class Order {}
        interface OrderRepo extends CrudRepository<Order, Long> {
          @Query("SELECT * FROM orders WHERE id = 1234567890 /* private */") Order one();
        }
    ''', "repo.one()")
    assert access["tables"] == [{"name": "orders"}]
    assert "1234567890" not in str(access) and "private" not in str(access)


def test_single_child_and_its_nested_members_are_writes():
    access = _access('''
        import org.springframework.data.annotation.Id;
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order { @Id Long id; Line item = new Line(); }
        @Table(name="order_line", schema="shop") class Line { String name; java.util.Set<Tag> tags; }
        @Table("line_tags") class Tag { String code; }
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''', "repo.save(new Order())")
    assert access["tables"] == [{"name": "orders"}, {"name": "order_line", "schema": "shop"},
                                {"name": "line_tags"}]
    statement, = access["statements"]
    assert statement["tables_complete"]
    assert all(t["access"] == "write" for t in statement["tables"])


@pytest.mark.parametrize("child", ["Line item;", "java.util.Set<Line> items;", "Missing external;"])
def test_unknown_child_mapping_is_incomplete(child):
    access = _access(f'''
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order {{ {child} }}
        class Line {{ String name; }}
        interface OrderRepo extends CrudRepository<Order, Long> {{}}
    ''', "repo.save(new Order())")
    assert access["tables"] == [{"name": "orders"}]
    statement, = access["statements"]
    assert not statement["tables_complete"]
    assert statement["tables_incomplete_reason"] == "unresolved_mapping"


def test_embedded_transient_read_only_and_id_references_are_not_child_tables():
    access = _access('''
        import org.springframework.data.relational.core.mapping.*;
        import org.springframework.data.jdbc.core.mapping.AggregateReference;
        import org.springframework.data.annotation.*;
        @Table("orders") class Order {
            @Id Long id;
            @Embedded.Nullable Address address;
            @Transient Address scratch;
            @ReadOnlyProperty Address readOnly;
            static Address shared;
            AggregateReference<Address, Long> addressId;
            java.util.Set<String> flags;
        }
        @Table("addresses") class Address { String street; }
        interface OrderRepo extends CrudRepository<Order, Long> {}
    ''', "repo.save(new Order())")
    assert access["tables"] == [{"name": "orders"}]
    assert access["statements"][0]["tables_complete"]


@pytest.mark.parametrize(("call", "operation", "tables"), [
    ("repo.findLinesById(1L)", "read", {"accounts", "lines"}),
    ("repo.deleteLinesById(1L)", "write", {"lines"}),
])
def test_inherited_query_uses_declaring_interface_imports_instead_of_aggregate(call, operation, tables):
    access = _access('''
        import fragments.Parent;
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order { Line line; }
        @Table("lines") class Line {}
        interface OrderRepo extends CrudRepository<Order, Long>, Parent {}
    ''', call, {"app/src/main/java/fragments/Parent.java": '''
        package fragments;
        import org.springframework.data.jdbc.repository.query.Query;
        interface Queries {
            @Query("select l.* from accounts a join lines l on a.id=l.id where a.id=:id")
            List<Line> findLinesById(Long id);
            @Query("delete from lines where id=:id")
            int deleteLinesById(Long id);
        }
        public interface Parent extends Queries {}
    '''})
    assert access["technology"] == "spring_data_jdbc"
    assert access["operation"] == operation
    assert {table["name"] for table in access["tables"]} == tables
    assert access["query"]["language"] == "sql"


def test_local_query_precedes_superinterface():
    access = _access('''
        import org.springframework.data.jdbc.repository.query.Query;
        class Order {}
        interface Parent { @Query("delete from incorrect") int removeAll(); }
        interface OrderRepo extends CrudRepository<Order, Long>, Parent {
            @Query("delete from current_rows") int removeAll();
        }
    ''', "repo.removeAll()")
    assert access["tables"] == [{"name": "current_rows"}]


def test_unresolved_inherited_query_does_not_claim_root_table():
    access = _access('''
        import org.springframework.data.jdbc.repository.query.Query;
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order {}
        interface Parent { @Query(SQL) int deleteLinesById(Long id); }
        interface OrderRepo extends CrudRepository<Order, Long>, Parent {}
    ''', "repo.deleteLinesById(1L)")
    assert access["tables"] is None
    assert access["operation"] is None


@pytest.mark.parametrize("annotation", ["", "@Table", "@Table()"])
def test_default_data_jdbc_table_for_repository_root(annotation):
    access = _access(f'''
        import org.springframework.data.relational.core.mapping.Table;
        {annotation} class OrderLine {{}}
        interface OrderRepo extends CrudRepository<OrderLine, Long> {{}}
    ''', build={"app/build.gradle": "implementation 'org.springframework.data:spring-data-jdbc'"})
    assert access["tables"] == [{"name": "order_line"}]


def test_default_table_disabled_by_custom_naming_strategy():
    access = _access('''
        import org.springframework.data.relational.core.mapping.NamingStrategy;
        class CustomNames implements NamingStrategy {}
        class OrderLine {}
        interface OrderRepo extends CrudRepository<OrderLine, Long> {}
    ''', build={"app/build.gradle": "implementation 'org.springframework.data:spring-data-jdbc'"})
    assert access["tables"] is None


def test_competing_parent_queries_do_not_pick_a_table_or_operation():
    access = _access('''
        import org.springframework.data.jdbc.repository.query.Query;
        import org.springframework.data.relational.core.mapping.Table;
        @Table("orders") class Order {}
        interface First { @Query("delete from a") int deleteItems(); }
        interface Second { @Query("delete from b") int deleteItems(); }
        interface OrderRepo extends CrudRepository<Order, Long>, First, Second {}
    ''', "repo.deleteItems()")
    assert access["tables"] is None
    assert access["operation"] is None
