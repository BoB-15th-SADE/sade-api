from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from pathlib import Path
from copy import deepcopy

import pytest
from sade_code_worker.analysis.sensitive.pipeline import analyze as classify_sensitive
from sade_code_worker.scan.contract_validation import validate_artifacts


def test_spring_compose_scan_builds_three_contract_artifacts():
    snapshot = SourceSnapshot(
        repo="acme/shop",
        url="https://github.com/acme/shop",
        commit="a" * 40,
        scan_root=None,
        files={
            "orders/pom.xml": "<project><artifactId>orders</artifactId></project>",
            "orders/src/main/resources/application.yml": (
                "spring:\n  application:\n    name: orders-service\n"
                "  datasource:\n    url: jdbc:postgresql://${DB_HOST:db}:5432/orders\n"
            ),
            "orders/src/main/java/shop/OrderController.java": """
                package shop;
                import org.springframework.web.bind.annotation.*;
                @RestController
                @RequestMapping("/orders")
                class OrderController {
                    private final OrderService service;
                    OrderController(OrderService service) { this.service = service; }
                    @GetMapping("/{id}")
                    public OrderDto get(@PathVariable Long id) {
                        return service.get(id);
                    }
                }
            """,
            "orders/src/main/java/shop/OrderService.java": """
                package shop;
                class OrderService {
                    private final OrderRepository repository;
                    OrderService(OrderRepository repository) { this.repository = repository; }
                    OrderDto get(Long id) {
                        Order order = repository.findById(id).orElseThrow();
                        return new OrderDto(order.id);
                    }
                }
            """,
            "orders/src/main/java/shop/OrderRepository.java": """
                package shop;
                interface OrderRepository extends JpaRepository<Order, Long> {}
            """,
            "orders/src/main/java/shop/Order.java": """
                package shop;
                @Entity
                @Table(name = "orders")
                class Order { Long id; }
            """,
            "orders/src/main/java/shop/OrderDto.java": """
                package shop;
                record OrderDto(Long id) {}
            """,
            "compose.yaml": """
                services:
                  orders:
                    build: ./orders
                    environment:
                      DB_HOST: db
                    depends_on: [db]
                  db:
                    image: postgres:16
                    ports: ["15432:5432"]
            """,
        },
    )

    progress = []
    artifacts = scan_snapshot(snapshot, "scan-1", on_progress=progress.append)
    assert progress == sorted(progress) and progress[-1] == 1.0
    assert len(progress) > 5

    inventory = artifacts["code_inventory.json"]
    flow = artifacts["code_flow.json"]
    openapi = artifacts["OpenAPI/orders.json"]
    api = inventory["apis"][0]
    assert (api["service"]["name"], api["method"], api["path"]) == (
        "orders", "GET", "/orders/{id}"
    )
    assert api["fields"]["request"]["parameters"][0]["name"] == "id"
    assert api["code"]["file"] == "orders/src/main/java/shop/OrderController.java"
    assert openapi["info"]["version"] == "scan-1"
    assert openapi["x-sade"]["scan"]["id"] == "scan-1"
    assert "/orders/{id}" in openapi["paths"]
    db_edge = next(edge for edge in flow["edges"] if edge["kind"] == "database_access")
    assert db_edge["resolution"] == "resolved"
    assert db_edge["database"]["tables"] == [{"name": "orders"}]
    assert flow["nodes"][db_edge["to"]]["port"] == 5432
    assert any(src["file"] == "compose.yaml" for src in db_edge["evidence"])


def test_api_provenance_uses_codeowners_and_only_handler_changes():
    path = "app/src/main/java/shop/Controller.java"
    original = ('@RestController class Controller { @GetMapping("/pay") '
                'String pay() { return "one"; } String other() { return "x"; } }')
    unrelated = original.replace('return "x"', 'return "y"')
    current = unrelated.replace('return "one"', 'return "two"')
    commits = [
        {"sha": "c" * 40, "parents": [{"sha": "b" * 40}], "author": {"login": "latest"},
         "commit": {"author": {"date": "2024-03-01T00:00:00Z"}}},
        {"sha": "b" * 40, "parents": [{"sha": "a" * 40}], "author": {"login": "unrelated"},
         "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}},
        {"sha": "a" * 40, "parents": [{"sha": "0" * 40}], "author": {"login": "creator"},
         "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}},
    ]

    class HistoryReader:
        def list_file_commits(self, repo, commit, file):
            assert (repo, commit, file) == ("acme/shop", "d" * 40, path)
            return commits, True

        def read_file_at_commit(self, repo, file, commit):
            assert (repo, file) == ("acme/shop", path)
            return {"a" * 40: original, "b" * 40: unrelated,
                    "c" * 40: current}.get(commit)

        def file_status_at_commit(self, repo, file, commit):
            return "added" if commit == "a" * 40 else "modified"

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "d" * 40,
        "app", {path: current, ".github/CODEOWNERS": (
            "*.java @fallback\n/app/src/main/java/ @team/payments @alice\n")})
    code = scan_snapshot(snapshot, "scan-provenance", history_reader=HistoryReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["owner_candidates"] == [
        {"handle": "@team/payments", "source_file": ".github/CODEOWNERS",
         "pattern": "/app/src/main/java/", "line": 2},
        {"handle": "@alice", "source_file": ".github/CODEOWNERS",
         "pattern": "/app/src/main/java/", "line": 2},
    ]
    assert code["first_change"] is None
    assert code["last_change"] == {
        "author_login": "latest", "commit": "c" * 40, "at": "2024-03-01T00:00:00Z"}


def test_api_last_change_reads_history_only_down_to_the_newest_change():
    path = "app/src/main/java/shop/Controller.java"
    versions = [f'@RestController class Controller {{ @GetMapping("/pay") String pay() {{ return "{n}"; }} }}'
                for n in range(30)]
    commits = [{"sha": f"{n:040x}", "parents": [{"sha": f"{n - 1:040x}"}] if n else [],
                "author": {"login": f"dev{n}"}, "commit": {"author": {"date": f"2024-01-{n + 1:02d}T00:00:00Z"}}}
               for n in reversed(range(30))]

    class CountingReader:
        def __init__(self):
            self.reads = []

        def list_file_commits(self, repo, commit, file):
            return commits, True

        def read_file_at_commit(self, repo, file, commit):
            self.reads.append(commit)
            return versions[int(commit, 16)]

    reader = CountingReader()
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", f"{29:040x}", None, {path: versions[29]})
    code = scan_snapshot(snapshot, "newest-first", history_reader=reader)["code_inventory.json"]["apis"][0]["code"]
    assert code["last_change"]["author_login"] == "dev29"
    assert reader.reads == [f"{28:040x}"]   # the newest version is the snapshot itself; only its parent is fetched


def test_api_history_asks_for_a_commit_status_once_per_file():
    path = "app/src/main/java/shop/Controller.java"
    source = ('@RestController class Controller { '
              '@GetMapping("/one") String one() { return "one"; } '
              '@GetMapping("/two") String two() { return "two"; } }')

    class RenamedReader:
        statuses = 0

        def list_file_commits(self, repo, commit, file):
            return [{"sha": "b" * 40, "parents": [{"sha": "a" * 40}], "author": {"login": "mover"},
                     "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}}], True

        def read_file_at_commit(self, repo, file, commit):
            return None

        def file_status_at_commit(self, repo, file, commit):
            self.statuses += 1
            return "renamed"

    reader = RenamedReader()
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40, None, {path: source})
    apis = scan_snapshot(snapshot, "status-once", history_reader=reader)["code_inventory.json"]["apis"]
    assert len(apis) == 2 and all(api["code"]["last_change"] is None for api in apis)
    assert reader.statuses == 1


def test_api_provenance_does_not_call_a_file_rename_api_creation():
    path = "app/src/main/java/shop/Controller.java"
    source = '@RestController class Controller { @GetMapping("/pay") String pay() { return "ok"; } }'

    class RenamedReader:
        def list_file_commits(self, repo, commit, file):
            return [{"sha": "b" * 40, "parents": [{"sha": "a" * 40}],
                     "author": {"login": "mover"},
                     "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}}], True

        def read_file_at_commit(self, repo, file, commit):
            return source if commit == "b" * 40 else None

        def file_status_at_commit(self, repo, file, commit):
            return "renamed"

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40,
                              None, {path: source})
    code = scan_snapshot(snapshot, "renamed", history_reader=RenamedReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["first_change"] is None
    assert code["last_change"] is None


def test_api_last_change_is_when_mapping_was_added_to_existing_method():
    path = "app/src/main/java/shop/Controller.java"
    before = '@RestController class Controller { String pay() { return "ok"; } }'
    after = before.replace('String pay()', '@GetMapping("/pay") String pay()')

    class MappingReader:
        def list_file_commits(self, repo, commit, file):
            return [
                {"sha": "b" * 40, "parents": [{"sha": "a" * 40}],
                 "author": {"login": "mapper"}, "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}},
                {"sha": "a" * 40, "parents": [], "author": {"login": "method_creator"},
                 "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}},
            ], True

        def read_file_at_commit(self, repo, file, commit):
            return before if commit == "a" * 40 else after

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40,
                              None, {path: after})
    code = scan_snapshot(snapshot, "mapping-added", history_reader=MappingReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["last_change"]["author_login"] == "mapper"


def test_api_history_shares_git_fetches_for_handlers_in_one_file():
    path = "app/src/main/java/shop/Controller.java"
    source = ('@RestController class Controller { '
              '@GetMapping("/one") String one() { return "one"; } '
              '@GetMapping("/two") String two() { return "two"; } }')

    class CountingReader:
        lists = 0
        reads = 0

        def list_file_commits(self, repo, commit, file):
            self.lists += 1
            return [{"sha": "a" * 40, "parents": [], "author": {"login": "alice"},
                     "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}}], True

        def read_file_at_commit(self, repo, file, commit):
            self.reads += 1
            return source

    reader = CountingReader()
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40,
                              None, {path: source})
    inventory = scan_snapshot(snapshot, "shared-history", history_reader=reader)["code_inventory.json"]
    assert len(inventory["apis"]) == 2
    assert reader.lists == 1
    assert reader.reads == 1


def test_api_history_survives_handler_parameter_type_change():
    path = "app/src/main/java/shop/Controller.java"
    old = '@RestController class Controller { @GetMapping("/pay") String pay(String id) { return id; } }'
    new = old.replace("String id", "Long id").replace("return id", "return id.toString()")

    class SignatureReader:
        def list_file_commits(self, repo, commit, file):
            return [
                {"sha": "b" * 40, "parents": [{"sha": "a" * 40}],
                 "author": {"login": "editor"}, "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}},
                {"sha": "a" * 40, "parents": [], "author": {"login": "creator"},
                 "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}},
            ], True

        def read_file_at_commit(self, repo, file, commit):
            return old if commit == "a" * 40 else new

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40,
                              None, {path: new})
    code = scan_snapshot(snapshot, "type-change", history_reader=SignatureReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["last_change"]["author_login"] == "editor"


def test_api_last_change_tracks_current_route_after_path_change():
    path = "app/src/main/java/shop/Controller.java"
    old = '@RestController class Controller { @GetMapping("/old") String pay() { return "ok"; } }'
    new = old.replace('/old', '/pay')

    class RouteReader:
        def list_file_commits(self, repo, commit, file):
            return [
                {"sha": "b" * 40, "parents": [{"sha": "a" * 40}],
                 "author": {"login": "route_editor"}, "commit": {"author": {"date": "2024-02-01T00:00:00Z"}}},
                {"sha": "a" * 40, "parents": [], "author": {"login": "old_creator"},
                 "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}},
            ], True

        def read_file_at_commit(self, repo, file, commit):
            return old if commit == "a" * 40 else new

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "b" * 40,
                              None, {path: new})
    code = scan_snapshot(snapshot, "route-change", history_reader=RouteReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["last_change"]["author_login"] == "route_editor"


def test_api_last_change_is_unknown_after_ambiguous_merge():
    path = "app/src/main/java/shop/Controller.java"
    source = '@RestController class Controller { @GetMapping("/pay") String pay() { return "new"; } }'

    class MergeReader:
        def list_file_commits(self, repo, commit, file):
            return [
                {"sha": "c" * 40, "parents": [{"sha": "b" * 40}, {"sha": "d" * 40}],
                 "author": {"login": "merger"}, "commit": {"author": {"date": "2024-03-01T00:00:00Z"}}},
                {"sha": "a" * 40, "parents": [], "author": {"login": "creator"},
                 "commit": {"author": {"date": "2024-01-01T00:00:00Z"}}},
            ], True

        def read_file_at_commit(self, repo, file, commit):
            return source

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "c" * 40,
                              None, {path: source})
    code = scan_snapshot(snapshot, "merge", history_reader=MergeReader())[
        "code_inventory.json"]["apis"][0]["code"]
    assert code["last_change"] is None


def test_inventory_validator_rejects_invalid_api_provenance():
    path = "app/src/main/java/shop/Controller.java"
    source = '@RestController class Controller { @GetMapping("/pay") String pay() { return "ok"; } }'
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40,
                              None, {path: source})
    inventory = scan_snapshot(snapshot, "invalid-provenance")["code_inventory.json"]
    inventory["apis"][0]["code"]["owner_candidates"] = [{"handle": "@alice"}]
    with pytest.raises(ValueError, match="owner_candidates"):
        from sade_code_worker.scan.contract_validation import validate_inventory
        validate_inventory(inventory)


def test_unresolved_config_does_not_create_fake_database_node():
    snapshot = SourceSnapshot(
        repo="acme/shop", url="https://github.com/acme/shop", commit="b" * 40,
        scan_root=None,
        files={
            "app/src/main/resources/application.properties": "spring.datasource.url=${DB_URL}\n",
            "app/src/main/java/x/A.java": "@RestController class A { @GetMapping(\"/x\") String x() { return \"x\"; } }",
        },
    )
    artifacts = scan_snapshot(snapshot, "scan-2")
    assert not any(node["kind"] == "database" for node in artifacts["code_flow.json"]["nodes"].values())
    assert artifacts["code_flow.json"]["scan"]["status"] == "partial"


def test_native_config_server_classpath_applies_named_client_config():
    snapshot = SourceSnapshot(
        "acme/shop", "https://github.com/acme/shop", "b" * 40, None,
        {
            "config/src/main/resources/application.yml": (
                "spring:\n  cloud:\n    config:\n      server:\n        native:\n"
                "          search-locations: classpath:/config/shared\n"),
            "config/src/main/resources/config/shared/orders-service.yml": (
                "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/orders\n"),
            "orders/src/main/resources/bootstrap.yml": "spring:\n  application:\n    name: orders-service\n",
            "orders/src/main/java/x/OrderController.java": (
                '@RestController class OrderController { @GetMapping("/orders") '
                'String get() { return "ok"; } }'),
        },
    )
    flow = scan_snapshot(snapshot, "native-config")["code_flow.json"]
    databases = [node for node in flow["nodes"].values() if node["kind"] == "database"]
    assert len(databases) == 1
    assert databases[0]["name"] == "orders"
    assert {item["file"] for item in databases[0]["evidence"]} == {
        "config/src/main/resources/config/shared/orders-service.yml"
    }


def test_zuul_route_from_named_native_config_targets_unique_service():
    snapshot = SourceSnapshot(
        "acme/shop", "https://github.com/acme/shop", "c" * 40, None,
        {
            "config/src/main/resources/application.yml": (
                "spring:\n  cloud:\n    config:\n      server:\n        native:\n"
                "          search-locations: classpath:/config/shared\n"),
            "config/src/main/resources/config/shared/gateway.yml": (
                "zuul:\n  routes:\n    accounts:\n      path: /accounts/**\n"
                "      serviceId: account-service\n"),
            "gateway/src/main/resources/bootstrap.yml": "spring:\n  application:\n    name: gateway\n",
            "accounts/src/main/resources/application.yml": "spring:\n  application:\n    name: account-service\n",
            "accounts/src/main/java/x/AccountController.java": (
                '@RestController class AccountController { @GetMapping("/accounts") '
                'String get() { return "ok"; } }'),
        },
    )
    artifacts = scan_snapshot(snapshot, "zuul-config")
    flow = artifacts["code_flow.json"]
    routes = [edge for edge in flow["edges"] if edge["kind"] == "route"]
    assert len(routes) == 1
    assert flow["nodes"][routes[0]["from"]]["name"] == "gateway"
    assert flow["nodes"][routes[0]["to"]]["name"] == "account-service"
    assert routes[0]["resolution"] == "candidate"
    assert routes[0]["route"]["match"]["path"] == "/accounts"
    assert routes[0]["basis"] == "service_name"
    bundle = {
        "inventory": artifacts["code_inventory.json"], "flow": flow,
        "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                    for name, document in artifacts.items() if name.startswith("OpenAPI/")},
    }
    report, _ = classify_sensitive(bundle, {}, "2026-11-08T00:00:00+09:00")
    assert report["status"] in {"completed", "partial"}


def test_http_client_and_gateway_route_have_separate_edges():
    snapshot = SourceSnapshot(
        repo="acme/shop", url="https://github.com/acme/shop", commit="c" * 40,
        scan_root=None,
        files={
            "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: orders\n",
            "orders/src/main/java/x/Orders.java": """
                @RestController class Orders {
                    private RestTemplate client;
                    @GetMapping("/orders") String get() {
                        return client.getForObject("http://gateway:8080/api/payments", String.class);
                    }
                }
            """,
            "gateway/src/main/resources/application.yml": """
spring:
  application:
    name: gateway
  cloud:
    gateway:
      routes:
        - id: payments
          uri: http://payment:8080
          predicates:
            - Path=/api/payments/**
          filters:
            - StripPrefix=1
""",
        },
    )
    artifacts = scan_snapshot(snapshot, "scan-3")
    flow = artifacts["code_flow.json"]
    http = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    route = next(edge for edge in flow["edges"] if edge["kind"] == "route")
    assert http["http_call"]["method"] == "GET"
    assert http["to"] in flow["nodes"]
    assert route["route"]["match"]["path"] == "/api/payments"
    assert route["route"]["rewrite"] == {"kind": "replace_prefix", "from": "/api", "to": ""}


def test_context_path_is_server_not_inventory_path():
    snapshot = SourceSnapshot(
        repo="acme/app", url="https://github.com/acme/app", commit="d" * 40,
        scan_root=None,
        files={
            "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\nserver:\n  servlet:\n    context-path: /shop\n",
            "app/src/main/java/x/C.java": '@RestController class C { @GetMapping("/items") String items() { return "ok"; } }',
        },
    )
    result = scan_snapshot(snapshot, "scan-4")
    assert result["code_inventory.json"]["apis"][0]["path"] == "/items"
    spec = result["OpenAPI/app.json"]
    assert spec["servers"][0]["url"] == "/shop"
    assert "/items" in spec["paths"]


def test_mapping_media_type_is_not_mistaken_for_api_path():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "e" * 40, None, {
        "app/src/main/java/x/C.java": '''@RestController class C {
            @PostMapping(value = "/items", consumes = "application/json")
            String create(@RequestBody String body) { return body; }
            @GetMapping(path = "/export", produces = "text/csv")
            String export() { return ""; }
        }''',
    })
    artifacts = scan_snapshot(snapshot, "scan-5")
    assert {api["path"] for api in artifacts["code_inventory.json"]["apis"]} == {"/items", "/export"}
    by_path = {api["path"]: api for api in artifacts["code_inventory.json"]["apis"]}
    assert by_path["/items"]["fields"]["request"]["body"]["content"][0]["media_type"] == "application/json"
    assert by_path["/export"]["fields"]["responses"][0]["body"]["content"][0]["media_type"] == "text/csv"


def test_inherited_interface_and_superclass_mappings_from_fixture():
    root = Path(__file__).parent / "fixtures/spring_shop"
    # sorted: the API order of a scan follows the order of its files, and rglob's order differs between Windows and Linux
    files = {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
             for path in sorted(root.rglob("*")) if path.is_file() and "/src/test/" not in path.as_posix()}
    artifacts = scan_snapshot(SourceSnapshot("fixture/shop", "https://github.com/fixture/shop",
                                             "f" * 40, None, files), "fixture-1")
    endpoints = {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}
    assert ("GET", "/api/v1/orders/{id:[0-9a-f-]+}") in endpoints
    assert ("GET", "/api/v1/orders") in endpoints
    assert ("DELETE", "/api/v1/orders/{id}") in endpoints
    assert ("POST", "/api/v1/orders/{id}/attachments") in endpoints
    attached = next(api for api in artifacts["code_inventory.json"]["apis"]
                    if api["path"] == "/api/v1/orders/{id}/attachments")
    assert any(item["name"] == "PreAuthorize" and item["source"]["file"].endswith("AdminPost.java")
               for item in attached["code"]["access"])
    inventory_defs = artifacts["code_inventory.json"]["$defs"]
    assert "required" not in inventory_defs["CreateOrderRequest"]
    assert "internalFlag" not in inventory_defs["CreateOrderRequest"]["properties"]
    assert inventory_defs["CreateOrderRequest"]["properties"]["contactEmail"]["format"] == "email"
    spec_defs = artifacts["OpenAPI/order-api.json"]["components"]["schemas"]
    assert {"customerId", "lines"} <= set(spec_defs["CreateOrderRequest"]["required"])
    assert spec_defs["CreateOrderRequest"]["properties"]["contactEmail"]["format"] == "email"
    assert spec_defs["CreateOrderRequest"]["properties"]["lines"]["maxItems"] == 20


def test_static_repository_query_is_sanitized_and_has_source():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "1" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/app\n",
        "app/src/main/java/x/C.java": '''@RestController class C {
            private R repo;
            @GetMapping("/items") String list() { return repo.lookup().toString(); }
        }''',
        "app/src/main/java/x/R.java": '''interface R extends JpaRepository<Item, Long> {
            @Query(value = "SELECT i FROM Item i WHERE i.name = 'private' ")
            List<Item> lookup();
        }''',
        "app/src/main/java/x/Item.java": '@Entity @Table(name="items") class Item { Long id; }',
    })
    edge = next(edge for edge in scan_snapshot(snapshot, "scan-query")["code_flow.json"]["edges"]
                if edge["kind"] == "database_access")
    assert edge["database"]["query"] == {
        "language": "jpql", "statement": "SELECT i FROM Item i WHERE i.name = :literal "}
    assert any(source["file"].endswith("R.java") for source in edge["evidence"])


def test_unreadable_repository_query_is_marked_unresolved():
    result = scan_snapshot(SourceSnapshot("acme/app", "https://github.com/acme/app", "1" * 40, None, {
        "app/src/main/java/x/C.java": '''@RestController class C {
            private R repo;
            @GetMapping("/items") String list() { return repo.lookup().toString(); }
        }''',
        "app/src/main/java/x/R.java": '''interface R extends JpaRepository<Item, Long> {
            @Query(value = "" + "SELECT i FROM Item i") List<Item> lookup();
        }''',
        "app/src/main/java/x/Item.java": '@Entity class Item { Long id; }',
    }), "scan-query-unresolved")
    flow = result["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "database_access")
    assert "query" not in edge["database"]
    assert edge["database"]["operation"] is None
    assert any(issue["code"] == "QUERY_UNRESOLVED" for issue in flow["scan"]["issues"])


def test_gateway_root_wildcard_keeps_root_prefix():
    result = scan_snapshot(SourceSnapshot("acme/app", "https://github.com/acme/app", "1" * 40, None, {
        "gateway/src/main/resources/application.yml": '''spring:
  cloud:
    gateway:
      routes:
        - id: root
          uri: http://app:8080
          predicates: [Path=/**]
''',
    }), "scan-root-route")
    route = next(edge["route"] for edge in result["code_flow.json"]["edges"] if edge["kind"] == "route")
    assert route["match"]["kind"] == "segment_prefix"
    assert route["match"]["path"] == "/"


def test_profile_specific_service_name_is_not_selected_as_runtime_name():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "2" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: base-name\n",
        "app/src/main/resources/application-prod.yml": "spring:\n  application:\n    name: prod-name\n",
        "app/src/main/java/x/C.java": '@RestController class C { @GetMapping("/x") String x() { return "x"; } }',
    })
    inventory = scan_snapshot(snapshot, "scan-profile")["code_inventory.json"]
    assert inventory["apis"][0]["service"]["name"] == "app"
    assert inventory["scan"]["status"] == "partial"
    assert any(issue["code"] == "SERVICE_NAME_FALLBACK" for issue in inventory["scan"]["issues"])


def test_openapi_path_constraint_collision_is_reported():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "3" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '''@RestController class C {
            @GetMapping("/{id:[0-9]+}") String number(@PathVariable String id) { return id; }
            @GetMapping("/{id:[a-z]+}") String letters(@PathVariable String id) { return id; }
        }''',
    })
    result = scan_snapshot(snapshot, "scan-collision")
    assert len(result["code_inventory.json"]["apis"]) == 2
    spec = result["OpenAPI/app.json"]
    assert list(spec["paths"]) == []
    assert any(issue["code"] == "OPENAPI_PATH_COLLISION" for issue in spec["x-sade"]["scan"]["issues"])


def test_validator_rejects_missing_route_contract_field():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "4" * 40, None, {
        "gateway/src/main/resources/application.yml": '''spring:
  application:
    name: gateway
  cloud:
    gateway:
      routes:
        - id: app
          uri: http://app:8080
          predicates: [Path=/api/**]
''',
    })
    artifacts = scan_snapshot(snapshot, "scan-route")
    invalid = deepcopy(artifacts)
    del invalid["code_flow.json"]["edges"][0]["route"]["payload_passthrough"]
    with pytest.raises(ValueError, match="payload_passthrough|route"):
        validate_artifacts(invalid)


def test_multiple_service_implementations_are_all_followed():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "5" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '@RestController class C { private Work service; @GetMapping("/x") String x() { return service.run(); } }',
        "app/src/main/java/x/Work.java": 'interface Work { String run(); }',
        "app/src/main/java/x/A.java": 'class A implements Work { public String run() { return "a"; } }',
        "app/src/main/java/x/B.java": 'class B implements Work { public String run() { return "b"; } }',
    })
    flow = scan_snapshot(snapshot, "scan-ambiguous")["code_flow.json"]
    assert flow["edges"] == []
    graph = flow["call_graph"]
    names = {item["id"]: item["function"] for item in graph["functions"]}
    assert {names[edge["to"]] for edge in graph["edges"] if names[edge["from"]] == "C.x"} == {"A.run", "B.run"}
    assert any(issue["code"] == "CALL_TARGET_SEVERAL" for issue in flow["scan"]["issues"])


def test_single_service_implementation_reaches_http_call():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "6" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '@RestController class C { private Work service; @GetMapping("/x") String x() { return service.run(); } }',
        "app/src/main/java/x/Work.java": 'interface Work { String run(); }',
        "app/src/main/java/x/A.java": '''class A implements Work {
            private RestTemplate client;
            public String run() { return client.getForObject("https://api.example.com/x", String.class); }
        }''',
    })
    flow = scan_snapshot(snapshot, "scan-single")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["host"] == "api.example.com"
    assert any(source["file"].endswith("A.java") for source in edge["via"])


def test_feign_name_is_kept_unresolved_without_inventing_a_host():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "7" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '@RestController class C { private PaymentClient client; @PostMapping("/pay") String pay() { return client.capture(); } }',
        "app/src/main/java/x/PaymentClient.java": '''@FeignClient(name="payment-service", path="/payments")
            interface PaymentClient { @PostMapping("/capture") String capture(); }''',
    })
    flow = scan_snapshot(snapshot, "scan-feign")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["to"] is None and edge["resolution"] == "unresolved"
    assert edge["http_call"]["path"] == "/payments/capture"
    assert edge["target_hint"] == "FeignClient name=payment-service"


def test_feign_name_matches_one_declared_service_as_candidate():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "8" * 40, None, {
        "caller/src/main/resources/application.yml": "spring:\n  application:\n    name: caller\n",
        "caller/src/main/java/x/C.java": '@RestController class C { private PaymentClient client; @PostMapping("/pay") String pay() { return client.capture(); } }',
        "caller/src/main/java/x/PaymentClient.java": '@FeignClient(name="payment-service") interface PaymentClient { @PostMapping("/capture") String capture(); }',
        "payment/src/main/resources/application.yml": "spring:\n  application:\n    name: payment-service\n",
        "payment/src/main/java/x/Payment.java": '@RestController class Payment { @PostMapping("/capture") String capture() { return "ok"; } }',
    })
    flow = scan_snapshot(snapshot, "feign-target")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["name"] == "payment-service"
    assert edge["resolution"] == "candidate"
    assert edge["basis"] == "service_name"
    from sade_code_worker.analysis.sensitive.validation import validate
    validate("flow", flow)


def _feign_url_flow(annotation: str, *, caller_config: str = "", compose_env: str = "",
                    profile_config: str = "") -> dict:
    files = {
        "caller/src/main/resources/application.yml": (
            "spring:\n  application:\n    name: caller\n" + caller_config
        ),
        "caller/src/main/java/x/C.java": (
            '@RestController class C { private TargetClient client; '
            '@GetMapping("/check") String check() { return client.fetch(); } }'
        ),
        "caller/src/main/java/x/TargetClient.java": (
            f'{annotation} interface TargetClient {{ @GetMapping("/item") String fetch(); }}'
        ),
        "router/src/main/resources/application.yml": "spring:\n  application:\n    name: router-service\n",
        "router/src/main/java/x/R.java": '@RestController class R { @GetMapping("/item") String item() { return "ok"; } }',
        "target/src/main/resources/application.yml": "spring:\n  application:\n    name: target-service\n",
        "target/src/main/java/x/T.java": '@RestController class T { @GetMapping("/item") String item() { return "ok"; } }',
        "compose.yaml": (
            "services:\n  caller:\n    build: ./caller\n" + compose_env +
            "  router:\n    build: ./router\n    ports: [\"8765:8765\"]\n"
            "  target:\n    build: ./target\n    ports: [\"8081:8081\"]\n"
        ),
    }
    if profile_config:
        files["caller/src/main/resources/application-ide.yml"] = profile_config
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "f" * 40, None, files)
    return scan_snapshot(snapshot, "feign-url")["code_flow.json"]


def test_feign_annotation_url_resolves_default_and_compose_override():
    annotation = '@FeignClient(name="target-service", url="${TARGET_URL:http://router:8765}")'
    for compose_env, expected in (
        ("", "router"),
        ("    environment:\n      TARGET_URL: http://target:8081\n", "target"),
    ):
        flow = _feign_url_flow(annotation, compose_env=compose_env)
        edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
        assert flow["nodes"][edge["to"]]["name"] == expected


def test_feign_configured_url_takes_precedence_over_name():
    flow = _feign_url_flow(
        '@FeignClient(name="target-service")',
        caller_config=(
            "  cloud:\n    openfeign:\n      client:\n        config:\n"
            "          target-service:\n            url: ${ROUTER_URL:http://router:8765}\n"
        ),
        profile_config=(
            "spring:\n  cloud:\n    openfeign:\n      client:\n        config:\n"
            "          target-service:\n            url: http://target:8081\n"
        ),
    )
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["name"] == "router"
    assert edge["basis"] == "configured_address"
    assert {source["file"] for source in edge["evidence"]} >= {
        "caller/src/main/resources/application.yml",
    }


def test_feign_configured_url_uses_active_profile_override():
    flow = _feign_url_flow(
        '@FeignClient(name="target-service")',
        caller_config=(
            "  cloud:\n    openfeign:\n      client:\n        config:\n"
            "          target-service:\n            url: http://router:8765\n"
        ),
        profile_config=(
            "spring:\n  cloud:\n    openfeign:\n      client:\n        config:\n"
            "          target-service:\n            url: http://target:8081\n"
        ),
        compose_env="    environment:\n      SPRING_PROFILES_ACTIVE: ide\n",
    )
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["name"] == "target"


def test_feign_annotation_url_takes_precedence_over_configured_url():
    flow = _feign_url_flow(
        '@FeignClient(name="target-service", url="http://router:8765")',
        caller_config=(
            "  cloud:\n    openfeign:\n      client:\n        config:\n"
            "          target-service:\n            url: http://target:8081\n"
        ),
    )
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["name"] == "router"


@pytest.mark.parametrize("annotation,caller_config", [
    ('@FeignClient(name="target-service", url="${MISSING_URL}")', ""),
    ('@FeignClient(name="target-service")',
     "  cloud:\n    openfeign:\n      client:\n        config:\n"
     "          target-service:\n            url: ${MISSING_URL}\n"),
])
def test_feign_unresolved_declared_url_does_not_fall_back_to_name(annotation, caller_config):
    flow = _feign_url_flow(annotation, caller_config=caller_config)
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"
    assert any(issue["code"] == "EDGE_UNRESOLVED" for issue in flow["scan"]["issues"])


def test_lb_gateway_uri_matches_one_declared_service_as_candidate():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "9" * 40, None, {
        "gateway/src/main/resources/application.yml": """spring:
  application:
    name: api-gateway
  cloud:
    gateway:
      routes:
        - id: customers
          uri: lb://customers-service
          predicates:
            - Path=/customers/**
""",
        "customers/src/main/resources/application.yml": "spring:\n  application:\n    name: customers-service\n",
        "customers/src/main/java/x/Customers.java": '@RestController class Customers { @GetMapping("/customers") String all() { return "ok"; } }',
    })
    flow = scan_snapshot(snapshot, "lb-target")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "route")
    assert flow["nodes"][edge["to"]]["name"] == "customers-service"
    assert edge["resolution"] == "candidate"
    assert edge["basis"] == "service_name"
    from sade_code_worker.analysis.sensitive.validation import validate
    validate("flow", flow)


def test_webclient_get_uri_is_recorded_as_http_call():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "a" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '''@RestController class C {
            private WebClient client;
            @GetMapping("/owners/{id}") String owner(@PathVariable String id) {
                return client.get().uri("http://customers-service/owners/{id}", id)
                    .retrieve().bodyToMono(String.class).block();
            }
        }''',
    })
    flow = scan_snapshot(snapshot, "webclient-get")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["http_call"] == {"method": "GET", "path": "/owners/{id}", "library": "WebClient"}
    assert flow["nodes"][edge["to"]]["host"] == "customers-service"


def test_webclient_static_base_url_joins_relative_uri():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "d" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: app\n",
        "app/src/main/java/x/C.java": '''@RestController class C {
            private WebClient client = WebClient.create("http://customers-service");
            @GetMapping("/owners") String owners() {
                return client.get().uri("/owners").retrieve().bodyToMono(String.class).block();
            }
        }''',
    })
    flow = scan_snapshot(snapshot, "webclient-base")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["host"] == "customers-service"
    assert edge["http_call"]["path"] == "/owners"


def test_webclient_inline_create_joins_relative_uri():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "e" * 40, None, {
        "app/src/main/java/x/C.java": '''@RestController class C {
            @GetMapping("/owners") String owners() {
                return WebClient.create("http://customers-service").get().uri("/owners")
                    .retrieve().bodyToMono(String.class).block();
            }
        }''',
    })
    flow = scan_snapshot(snapshot, "webclient-inline")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["host"] == "customers-service"
    assert edge["http_call"]["path"] == "/owners"


def test_outbound_addresses_follow_the_active_profile():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "7" * 40, None, {
        "app/src/main/resources/application.yml":
            "spring:\n  application:\n    name: app\n  profiles:\n    active: prod\npay:\n  url: http://pay-dev\n",
        "app/src/main/resources/application-prod.yml": "pay:\n  url: http://pay-prod\n",
        "app/src/main/java/x/C.java": '''@RestController class C {
            @Value("${pay.url}") private String url;
            private RestClient client;
            @GetMapping("/x") String x() { return client.get()
                .uri(UriComponentsBuilder.fromUriString(url).path("/items").build().toUri()).retrieve().body(String.class); }
        }''',
    })
    flow = scan_snapshot(snapshot, "scan-profile-address")["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["host"] == "pay-prod"


def test_a_history_rate_limit_does_not_fail_the_scan():
    import httpx

    source = '@RestController class Controller { @GetMapping("/a") String a() { return "a"; } }'
    other = '@RestController class Other { @GetMapping("/b") String b() { return "b"; } }'

    class RateLimitedReader:
        calls = 0

        def list_file_commits(self, repo, commit, file):
            RateLimitedReader.calls += 1
            request = httpx.Request("GET", "https://api.github.com/x")
            raise httpx.HTTPStatusError("rate limited", request=request, response=httpx.Response(403, request=request))

    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, {
        "app/src/main/java/shop/Controller.java": source, "app/src/main/java/shop/Other.java": other})
    inventory = scan_snapshot(snapshot, "rate-limited", history_reader=RateLimitedReader())["code_inventory.json"]
    assert len(inventory["apis"]) == 2
    assert all(api["code"]["last_change"] is None for api in inventory["apis"])
    assert [i["code"] for i in inventory["scan"]["issues"]].count("API_HISTORY_UNAVAILABLE") == 1
    assert RateLimitedReader.calls == 1


def test_webclient_from_a_bean_method_uses_its_configured_base_url():
    snapshot = SourceSnapshot("acme/app", "https://github.com/acme/app", "d" * 40, None, {
        "app/src/main/resources/application.yml": ("spring:\n  application:\n    name: app\n"
                                                   "clients:\n  pg-url: http://pg-gateway:8080\n"),
        "app/src/main/java/x/Config.java": '''@Configuration class Config {
            @Bean WebClient pgClient(WebClient.Builder builder, @Value("${clients.pg-url}") String baseUrl) {
                return builder.clone().baseUrl(baseUrl).build();
            }
            @Bean WebClient otherClient(WebClient.Builder builder) {
                return builder.baseUrl("http://other-service").build();
            }
        }''',
        "app/src/main/java/x/C.java": '''@RestController class C {
            private final WebClient pg;
            private final WebClient other;
            C(@Qualifier("pgClient") WebClient pg, WebClient otherClient) { this.pg = pg; this.other = otherClient; }
            @PostMapping("/pay") String pay() {
                other.get().uri("/ping").retrieve().bodyToMono(String.class).block();
                return pg.post().uri("/pg/v1/payments").retrieve().bodyToMono(String.class).block();
            }
        }''',
    })
    flow = scan_snapshot(snapshot, "webclient-bean")["code_flow.json"]
    targets = {edge["http_call"]["path"]: flow["nodes"][edge["to"]]["host"] if edge["to"] else None
               for edge in flow["edges"] if edge["kind"] == "http_call"}
    # without @Qualifier the constructor parameter name picks the bean, as Spring does
    assert targets == {"/pg/v1/payments": "pg-gateway", "/ping": "other-service"}
