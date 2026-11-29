"""Repository DB candidates remain visible when configuration cannot pick one."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(configs: dict[str, str]):
    files = {
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private ItemRepository repository;
              @GetMapping("/items") String items() { repository.findAll(); return "ok"; }
            }''',
        "app/src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepository<Item, Long> {}''',
        "app/src/main/java/x/Item.java": "package x; @Entity class Item {}",
        **configs,
    }
    artifacts = scan_snapshot(SourceSnapshot(
        "example/repo", "https://github.com/example/repo", "a" * 40, None, files), "db-candidates")
    validate_artifacts(artifacts)
    return artifacts["code_flow.json"]


def test_unknown_profile_emits_each_known_database_as_candidate():
    flow = _scan({
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${ACTIVE_PROFILE}\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://dev-db:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://prod-db:5432/shop\n",
    })
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 2
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"dev-db", "prod-db"}
    for edge in edges:
        host = flow["nodes"][edge["to"]]["host"]
        profile = "dev" if host == "dev-db" else "prod"
        assert any(source["file"].endswith(f"application-{profile}.yaml") for source in edge["evidence"])


def test_multiple_dynamic_datasources_without_primary_emit_candidates():
    flow = _scan({
        "app/src/main/resources/application.yaml": '''spring:
  datasource:
    dynamic:
      datasource:
        master:
          url: jdbc:postgresql://master:5432/shop
        replica:
          url: jdbc:postgresql://replica:5432/shop
''',
    })
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 2
    assert {edge["resolution"] for edge in edges} == {"candidate"}
    assert {flow["nodes"][edge["to"]]["host"] for edge in edges} == {"master", "replica"}


def test_known_profile_excludes_inactive_database():
    flow = _scan({
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: dev\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://dev-db:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://prod-db:5432/shop\n",
    })
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["resolution"] == "resolved"
    assert flow["nodes"][edges[0]["to"]]["host"] == "dev-db"


def test_candidates_with_same_host_and_name_keep_distinct_ports():
    flow = _scan({
        "app/src/main/resources/application.yaml": "spring:\n  profiles:\n    active: ${ACTIVE_PROFILE}\n",
        "app/src/main/resources/application-dev.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n",
        "app/src/main/resources/application-prod.yaml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:6432/shop\n",
    })
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 2
    assert len({edge["to"] for edge in edges}) == 2
    assert {flow["nodes"][edge["to"]]["port"] for edge in edges} == {5432, 6432}
