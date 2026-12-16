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
