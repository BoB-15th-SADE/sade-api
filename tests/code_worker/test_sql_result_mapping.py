"""SQL table roles survive code scan, result mapping, and the API response model."""

from string import Template

import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_backend.models import DbAccess
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


@pytest.mark.parametrize(("jdbc_type", "execute"), [
    ("JdbcTemplate", 'jdbc.update("UPDATE users u SET active = true FROM orders o WHERE o.user_id = u.id")'),
    ("simple.JdbcClient", 'jdbc.sql("UPDATE users u SET active = true FROM orders o WHERE o.user_id = u.id").update()'),
])
def test_join_table_roles_reach_api_details(jdbc_type, execute):
    files = {
        "app/src/main/java/x/Items.java": Template('''package x;
            import org.springframework.jdbc.core.$jdbc_type;
            @RestController class Items {
              private ItemService service;
              @PostMapping("/items") void save() { service.save(); }
            }
            @Service class ItemService {
              private $client jdbc;
              void save() {
                $execute;
              }
            }''').substitute(jdbc_type=jdbc_type, client=jdbc_type.split('.')[-1], execute=execute),
        "app/src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n",
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "sql-map")
    mapped, result_flow = build_results(MappingInputs(
        "run", code_inventory=artifacts["code_inventory.json"], code_flow=artifacts["code_flow.json"]))
    api = next(item for item in mapped["sade.apis"] if item["sade.path_template"] == "/items")
    access = api["sade.code"]["db_access"][0]
    assert access["statements"] == [{
        "command": "UPDATE", "tables_complete": True,
        "tables": [{"name": "users", "access": "write"}, {"name": "orders", "access": "read"}],
    }]
    assert DbAccess.model_validate(access).statements[0].tables[1].access == "read"
    db_edge = next(edge for edge in result_flow["edges"] if edge["kind"] == "database")
    assert {(table["name"], table["operation"]) for table in db_edge["tables"]} == {
        ("users", "write"), ("orders", "read")}
