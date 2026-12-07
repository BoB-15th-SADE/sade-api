"""DB operation and physical table facts require source evidence."""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _edges(entity: str, repository: str, calls: str, config: str = "") -> list[dict]:
    files = {
        "app/src/main/java/x/Item.java": f"package x; {entity}",
        "app/src/main/java/x/ItemRepository.java": f"package x; {repository}",
        "app/src/main/java/x/Items.java": (
            "package x; @RestController class Items { private ItemRepository repository; "
            f'@GetMapping("/items") String items() {{ {calls} return "ok"; }} }}'
        ),
    }
    if config:
        files["app/src/main/resources/application.yml"] = config
    flow = scan_snapshot(SourceSnapshot("acme/app", "https://github.com/acme/app",
                                        "a" * 40, None, files), "database-metadata")["code_flow.json"]
    return [edge for edge in flow["edges"] if edge["kind"] == "database_access"]


def test_table_schema_is_preserved_with_annotation_evidence():
    edges = _edges('@Entity @Table(name="items", schema="catalog") class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["tables"] == [{"name": "items", "schema": "catalog"}]
    assert any(source["file"].endswith("Item.java") for source in edges[0]["evidence"])
    assert edges[0]["database"]["technology"] == "jpa"
    assert edges[0]["database"]["execution"] == {
        "type_name": "ItemRepository", "method_name": "findAll"}


def test_repository_save_with_known_entity_table_has_complete_direct_table_list():
    edges = _edges('''@MappedSuperclass class Audit { String createdBy; }
                   @Entity @Table(name="cart_item") class Item extends Audit { Long productId; }''',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.save(new Item());")
    assert edges[0]["database"]["statements"] == [{
        "command": None, "tables_complete": True,
        "tables": [{"name": "cart_item", "access": "write"}],
    }]


def test_repository_save_with_relation_keeps_table_list_incomplete():
    edges = _edges('@Entity @Table(name="cart_item") class Item { @ManyToMany java.util.List<Tag> tags; }',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.save(new Item());")
    statement = edges[0]["database"]["statements"][0]
    assert statement["tables"] == [{"name": "cart_item", "access": "write"}]
    assert statement["tables_complete"] is False
    assert statement["tables_incomplete_reason"] == "unresolved_mapping"


def test_generic_crud_repository_does_not_claim_jpa():
    edges = _edges('@Entity class Item {}',
                   "interface ItemRepository extends CrudRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["technology"] is None
    assert edges[0]["database"]["execution"] == {
        "type_name": "ItemRepository", "method_name": "findAll"}


def test_nested_constraint_name_is_not_mistaken_for_table_name():
    edges = _edges('@Entity @Table(uniqueConstraints=@UniqueConstraint(name="uq_item")) class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["tables"] is None


def test_explicit_table_name_after_nested_constraint_is_used():
    edges = _edges('@Entity @Table(uniqueConstraints=@UniqueConstraint(name="uq_item"), name="items") class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["tables"] == [{"name": "items"}]


def test_empty_table_annotation_does_not_raise_or_invent_a_name():
    edges = _edges('@Entity @Table() class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["tables"] is None


def test_table_annotation_without_parentheses_does_not_raise():
    edges = _edges('@Entity @Table class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();")
    assert edges[0]["database"]["tables"] is None


def test_standard_physical_naming_strategy_resolves_implicit_table():
    edges = _edges('@Entity(name="CatalogItem") class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();",
                   "spring:\n  jpa:\n    hibernate:\n      naming:\n        physical-strategy: org.hibernate.boot.model.naming.PhysicalNamingStrategyStandardImpl\n")
    assert edges[0]["database"]["tables"] == [{"name": "CatalogItem"}]
    assert {source["file"] for source in edges[0]["evidence"]} >= {
        "app/src/main/java/x/Item.java", "app/src/main/resources/application.yml"}


def test_jpa_compliant_implicit_and_camel_case_physical_naming_resolve_table():
    edges = _edges('@Entity(name="CatalogItem") class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();",
                   "spring:\n  jpa:\n    hibernate:\n      naming:\n"
                   "        physical-strategy: org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy\n"
                   "        implicit-strategy: org.hibernate.boot.model.naming.ImplicitNamingStrategyJpaCompliantImpl\n")
    assert edges[0]["database"]["tables"] == [{"name": "catalog_item"}]


def test_custom_naming_strategy_leaves_implicit_table_unresolved():
    edges = _edges('@Entity class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> {}",
                   "repository.findAll();",
                   "spring:\n  jpa:\n    hibernate:\n      naming:\n        physical-strategy: com.acme.CustomNamingStrategy\n")
    assert edges[0]["database"]["tables"] is None


def test_custom_repository_name_is_not_treated_as_spring_data_query():
    edges = _edges('@Entity class Item {}',
                   "interface ItemRepository extends JpaRepository<Item, Long> { Item findCached(); }",
                   "repository.findCached();")
    assert edges[0]["database"]["operation"] is None


def test_static_query_with_leading_comment_sets_operation():
    edges = _edges('@Entity class Item {}',
                   '''interface ItemRepository extends JpaRepository<Item, Long> {
                       @Query(value="/* audit */ SELECT i FROM Item i") Item lookup();
                   }''', "repository.lookup();")
    assert edges[0]["database"]["operation"] == "read"


def test_explicit_query_with_unknown_verb_does_not_use_derived_method_name():
    edges = _edges('@Entity class Item {}',
                   '''interface ItemRepository extends JpaRepository<Item, Long> {
                       @Query(value="WITH moved AS (DELETE FROM items RETURNING *) SELECT * FROM moved")
                       Item findByName();
                   }''', "repository.findByName();")
    assert edges[0]["database"]["operation"] is None


def test_native_repository_query_uses_sql_table_instead_of_entity_table():
    edges = _edges('@Entity @Table(name="items") class Item {}',
                   '''interface ItemRepository extends JpaRepository<Item, Long> {
                       @Query(value="SELECT * FROM archive", nativeQuery=true) Item archived();
                   }''', "repository.archived();")
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "archive"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "archive", "access": "read"}],
    }]


def test_repository_jpql_join_maps_all_explicit_entities():
    edges = _edges('''@Entity @Table(name="items") class Item {}
                   @Entity @Table(name="owners") class Owner {}''',
                   '''interface ItemRepository extends JpaRepository<Item, Long> {
                       @Query("SELECT i FROM Item i JOIN Owner o ON o.id = i.ownerId") Item joined();
                   }''', "repository.joined();")
    detail = edges[0]["database"]
    assert detail["tables"] == [{"name": "items"}, {"name": "owners"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "items", "access": "read"}, {"name": "owners", "access": "read"}],
    }]


@pytest.mark.parametrize(("annotation", "language", "statement"), [
    ('''@Query("""
        SELECT DISTINCT i
        FROM Item i
        WHERE i.name = 'private'
        """)''', "jpql", "SELECT DISTINCT i\nFROM Item i\nWHERE i.name = :literal"),
    ('''@Query(value = """
        SELECT i FROM Item i WHERE i.name = 'value=nativeQuery=true'
        """)''', "jpql", "SELECT i FROM Item i WHERE i.name = :literal"),
    ('''@Query(nativeQuery = true, value = """
        SELECT * FROM items WHERE name = 'private'
        """)''', "sql", "SELECT * FROM items WHERE name = :literal"),
])
def test_repository_query_text_block_is_read_and_sanitized(annotation, language, statement):
    [edge] = _edges('@Entity @Table(name="items") class Item {}',
                    f"interface ItemRepository extends JpaRepository<Item, Long> {{ {annotation} Item lookup(); }}",
                    "repository.lookup();")
    assert edge["database"]["query"] == {"language": language, "statement": statement}
    assert edge["database"]["operation"] == "read"
    assert any(source["file"].endswith("ItemRepository.java") for source in edge["evidence"])


def test_repository_query_concatenated_with_text_block_stays_unresolved():
    [edge] = _edges('@Entity class Item {}',
                    '''interface ItemRepository extends JpaRepository<Item, Long> {
                        @Query(value = """
                            SELECT i FROM Item i
                            """ + FILTER) Item findByName();
                    }''', "repository.findByName();")
    assert "query" not in edge["database"]
    assert edge["database"]["operation"] is None
