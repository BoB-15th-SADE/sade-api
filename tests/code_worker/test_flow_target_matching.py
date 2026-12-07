"""Source-backed outbound service and Spring MVC target matching."""

from copy import deepcopy

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


def _scan(files):
    return scan_snapshot(SourceSnapshot("example/repo", "https://github.com/example/repo",
                                        "a" * 40, None, files), "scan-target")


def test_root_module_jpa_repository_implementation_is_reached_through_service():
    artifacts = _scan({
        "src/main/resources/application.properties":
            "spring.application.name=shop\nspring.datasource.url=jdbc:postgresql://db:5432/shop\n",
        "src/main/java/x/C.java": '''package x;
            @RestController class C { private S service;
              @GetMapping("/items") String items() { return service.items(); }
            }''',
        "src/main/java/x/S.java": '''package x;
            @Service class S { private ItemRepository repository;
              String items() { repository.findAll(); return "ok"; }
            }''',
        "src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepositoryImplementation<Item, Long> {}''',
        "src/main/java/x/Item.java": '''package x;
            @Entity @Table(name="items") class Item {}''',
    })
    flow = artifacts["code_flow.json"]
    edges = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["database"]["tables"] == [{"name": "items"}]
    assert edges[0]["entry_api"] == {"method": "GET", "path": "/items"}
    assert edges[0]["resolution"] == "resolved"


def test_h2_memory_datasource_has_database_node_without_host():
    artifacts = _scan({
        "app/src/main/resources/application.properties":
            "spring.datasource.url=jdbc:h2:mem:shop;MODE=MYSQL\n",
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private ItemRepository repository;
              @GetMapping("/items") String items() { repository.findAll(); return "ok"; }
            }''',
        "app/src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepository<Item, Long> {}''',
        "app/src/main/java/x/Item.java": '''package x;
            @Entity @Table(name="items") class Item {}''',
    })
    flow = artifacts["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "database_access")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["system"] == "h2"
    assert flow["nodes"][edge["to"]]["name"] == "shop"
    assert flow["nodes"][edge["to"]]["host"] is None


def test_mongodb_uri_and_repository_call_create_database_access():
    artifacts = _scan({
        "accounts/src/main/resources/application.yml": """spring:
  application:
    name: accounts
  data:
    mongodb:
      uri: mongodb://mongo:27017/accounts
""",
        "accounts/src/main/java/x/Account.java": '@Document(collection="accounts") class Account { String id; }',
        "accounts/src/main/java/x/AccountRepository.java": 'interface AccountRepository extends MongoRepository<Account, String> { }',
        "accounts/src/main/java/x/Accounts.java": '''@RestController class Accounts {
            private AccountRepository repository;
            @GetMapping("/accounts/{id}") Account get(@PathVariable String id) {
                return repository.findById(id).orElse(null);
            }
        }''',
    })
    flow = artifacts["code_flow.json"]
    databases = [node for node in flow["nodes"].values() if node["kind"] == "database"]
    assert len(databases) == 1
    assert databases[0]["system"] == "mongodb"
    assert databases[0]["host"] == "mongo"
    assert databases[0]["name"] == "accounts"
    access = next(edge for edge in flow["edges"] if edge["kind"] == "database_access")
    assert access["resolution"] == "resolved"
    assert access["database"]["entity_type"] == "Account"
    assert access["database"]["technology"] == "mongodb"


def test_runtime_dependency_datasource_config_applies_to_application():
    artifacts = _scan({
        "settings.gradle.kts": 'include(":app", ":persistence")\n',
        "app/build.gradle.kts": 'dependencies { runtimeOnly(project(":persistence")) }',
        "persistence/src/main/resources/application.yaml":
            "spring:\n  datasource:\n    url: jdbc:h2:mem:shop\n",
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private ItemRepository repository;
              @GetMapping("/items") String items() { repository.findAll(); return "ok"; }
            }''',
        "persistence/src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepository<Item, Long> {}''',
        "persistence/src/main/java/x/Item.java": '''package x;
            @Entity @Table(name="items") class Item {}''',
    })
    flow = artifacts["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "database_access")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["name"] == "shop"


def test_compile_only_implementation_is_not_assumed_deployed():
    artifacts = _scan({
        "settings.gradle.kts": 'include(":app", ":plugin")\n',
        "app/build.gradle.kts": 'dependencies { compileOnly(project(":plugin")) }',
        "app/src/main/resources/application.properties":
            "spring.datasource.url=jdbc:postgresql://db:5432/shop\n",
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private S service;
              @GetMapping("/items") String items() { return service.list(); }
            }''',
        "app/src/main/java/x/S.java": 'package x; interface S { String list(); }',
        "plugin/src/main/java/x/Impl.java": '''package x;
            class Impl implements S { private ItemRepository repository;
              public String list() { repository.findAll(); return "ok"; }
            }''',
        "plugin/src/main/java/x/ItemRepository.java":
            'package x; interface ItemRepository extends JpaRepository<Item, Long> {}',
        "plugin/src/main/java/x/Item.java": 'package x; @Entity @Table(name="items") class Item {}',
    })
    assert not [e for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access"]


def test_profile_only_datasource_is_not_selected_without_profile():
    artifacts = _scan({
        "app/src/main/resources/application-prod.yaml":
            "spring:\n  datasource:\n    url: jdbc:postgresql://prod-db:5432/shop\n",
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private ItemRepository repository;
              @GetMapping("/items") String items() { repository.findAll(); return "ok"; }
            }''',
        "app/src/main/java/x/ItemRepository.java":
            'package x; interface ItemRepository extends JpaRepository<Item, Long> {}',
        "app/src/main/java/x/Item.java": 'package x; @Entity @Table(name="items") class Item {}',
    })
    edge = next(e for e in artifacts["code_flow.json"]["edges"] if e["kind"] == "database_access")
    assert edge["to"] is None and edge["resolution"] == "unresolved"


def test_gradle_runtime_module_implementation_connects_controller_to_repository():
    artifacts = _scan({
        "settings.gradle.kts": 'include(":app", ":core", ":persistence")\n',
        "app/build.gradle.kts": 'dependencies { implementation(project(":core")); runtimeOnly(project(":persistence")) }',
        "persistence/build.gradle.kts": 'dependencies { implementation(project(":core")) }',
        "app/src/main/resources/application.properties":
            "spring.application.name=shop\nspring.datasource.url=jdbc:postgresql://db:5432/shop\n",
        "app/src/main/java/x/C.java": '''package x;
            @RestController class C { private S service;
              @GetMapping("/items") String items() { return service.items(); }
            }''',
        "core/src/main/java/x/S.java": '''package x;
            @Service class S { private Items items;
              String items() { return items.list(); }
            }''',
        "core/src/main/java/x/Items.java": '''package x;
            interface Items { String list(); }''',
        "persistence/src/main/java/x/ItemsAdapter.java": '''package x;
            @Repository class ItemsAdapter implements Items { private ItemRepository repository;
              public String list() { repository.findAll(); return "ok"; }
            }''',
        "persistence/src/main/java/x/ItemRepository.java": '''package x;
            interface ItemRepository extends JpaRepository<Item, Long> {}''',
        "persistence/src/main/java/x/Item.java": '''package x;
            @Entity @Table(name="items") class Item {}''',
    })
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["entry_api"] == {"method": "GET", "path": "/items"}
    assert edges[0]["database"]["tables"] == [{"name": "items"}]


def _services(target_controller: str, caller_controller: str, extra: dict | None = None):
    return {
        "compose.yml": '''services:
  caller:
    build: ./caller
  target:
    build: ./target
    ports: ["18080:8080"]
''',
        "caller/src/main/resources/application.properties": "spring.application.name=caller\n",
        "target/src/main/resources/application.properties": "spring.application.name=target\nserver.port=8080\n",
        "caller/src/main/java/x/Caller.java": caller_controller,
        "target/src/main/java/x/Target.java": target_controller,
        **(extra or {}),
    }


def test_compose_host_and_container_port_link_to_unique_target_api():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items/42").retrieve().body(String.class); } }',
    ))
    flow = artifacts["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["kind"] == "service"
    assert flow["nodes"][edge["to"]]["name"] == "target"
    assert edge["entry_api"] == {"method": "GET", "path": "/start"}
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}


@pytest.mark.parametrize(("base_url", "client"), [
    ("http://target:8080", "builder.build()"),
    ("${TARGET_URL}", "builder.build()"),
    ("http://target:8080", 'RestClient.builder().baseUrl("http://target:8080").build()'),
])
def test_http_service_proxy_uses_its_interface_and_customized_rest_client(base_url, client):
    files = _services(
        '''@RestController class Target {
            @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; }
            @PostMapping("/items") String create(@RequestBody String item) { return item; }
        }''',
        '''@RestController class Caller {
            private final Items client;
            Caller(Items client) { this.client = client; }
            @GetMapping("/start/{id}") String start(@PathVariable String id) { return client.item(id); }
            @PostMapping("/start") String start(@RequestBody String item) { return client.create(item); }
        }''',
        {
            "caller/src/main/java/x/Items.java": '''package x;
                import org.springframework.web.service.annotation.*;
                @HttpExchange(url = "/items") interface Items {
                    @GetExchange("/{id}") String item(@PathVariable String id);
                    @PostExchange String create(@RequestBody String item);
                }''',
            "caller/src/main/java/x/Clients.java": '''package x;
                import org.springframework.boot.context.properties.ConfigurationProperties;
                import org.springframework.boot.restclient.RestClientCustomizer;
                import org.springframework.context.annotation.Bean;
                import org.springframework.context.annotation.Configuration;
                import org.springframework.web.client.RestClient;
                import org.springframework.web.client.support.RestClientAdapter;
                import org.springframework.web.service.invoker.HttpServiceProxyFactory;
                @Configuration class Clients {
                    private Settings settings;
                    @Bean RestClientCustomizer customizer() {
                        return b -> b.baseUrl(settings.itemsUrl()).requestFactory(requestFactory());
                    }
                    @Bean Items items(RestClient.Builder builder) {
                        var client = builder.build();
                        var adapter = RestClientAdapter.create(client);
                        var factory = HttpServiceProxyFactory.builderFor(adapter).build();
                        return factory.createClient(Items.class);
                    }
                }
                @ConfigurationProperties(prefix = "shop") record Settings(String itemsUrl) {}''',
        },
    )
    path = "caller/src/main/java/x/Clients.java"
    files[path] = files[path].replace("var client = builder.build();", f"var client = {client};")
    files["caller/src/main/java/x/Caller.java"] = "package x; " + files["caller/src/main/java/x/Caller.java"]
    files["caller/src/main/resources/application.properties"] += f"shop.items-url={base_url}\n"
    artifacts = _scan(files)
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    edges = [edge for edge in flow["edges"] if edge["kind"] == "http_call"]
    assert {(edge["http_call"]["method"], edge["http_call"]["path"]) for edge in edges} == {
        ("GET", "/items/{id}"), ("POST", "/items"),
    }
    assert all(edge["http_call"]["library"] == "HttpServiceProxyFactory" for edge in edges)
    for edge in edges:
        sources = {item["file"] for item in edge["evidence"]}
        assert {"caller/src/main/java/x/Caller.java", "caller/src/main/java/x/Items.java", path} <= sources
        if client == "builder.build()":
            assert "caller/src/main/resources/application.properties" in sources
        if base_url.startswith("http"):
            assert flow["nodes"][edge["to"]]["name"] == "target"
            assert edge["target_api"] == {key: edge["http_call"][key] for key in ("method", "path")}
        else:
            assert edge["to"] is None and edge["resolution"] == "unresolved"
    issues = flow["scan"]["issues"]
    assert not any(issue["code"] == "CALL_TARGET_UNRESOLVED" for issue in issues)
    assert sum(issue["code"] == "HTTP_CLIENT_UNRESOLVED" for issue in issues) == (0 if base_url.startswith("http") else 2)


def test_ambiguous_target_handler_keeps_service_without_target_api():
    artifacts = _scan(_services(
        '@RestController class Target { '
        '@GetMapping("/items/{id}") String first(@PathVariable String id) { return id; } '
        '@GetMapping("/items/{name}") String second(@PathVariable String name) { return name; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items/42").retrieve().body(String.class); } }',
    ))
    flow = artifacts["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert flow["nodes"][edge["to"]]["kind"] == "service"
    assert "target_api" not in edge


def test_conditional_mapping_is_not_selected_without_request_condition_evidence():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping(path="/items", params="mode=full") String item() { return "ok"; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items").retrieve().body(String.class); } }',
    ))
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert "target_api" not in edge


def test_literal_mapping_is_preferred_over_variable_mapping():
    artifacts = _scan(_services(
        '@RestController class Target { '
        '@GetMapping("/items/new") String create() { return "ok"; } '
        '@GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items/new").retrieve().body(String.class); } }',
    ))
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["target_api"] == {"method": "GET", "path": "/items/new"}


def test_trailing_slash_is_not_assumed_equivalent_for_target_mapping():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items/").retrieve().body(String.class); } }',
    ))
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert "target_api" not in edge


def test_target_context_path_is_used_only_for_matching():
    files = _services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/api/items/42").retrieve().body(String.class); } }',
    )
    files["target/src/main/resources/application.properties"] += "server.servlet.context-path=/api\n"
    artifacts = _scan(files)
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}
    assert next(api for api in artifacts["code_inventory.json"]["apis"]
                if api["service"]["name"] == "target")["path"] == "/items/{id}"


def test_gateway_rewrite_links_only_gateway_route_to_target_api():
    files = _services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://gateway:8081/api/items/42").retrieve().body(String.class); } }',
        {"gateway/src/main/resources/application.yml": '''spring:
  application:
    name: gateway
  cloud:
    gateway:
      routes:
        - id: target
          uri: http://target:8080
          predicates: [Path=/api/items/42, Method=GET]
          filters: [StripPrefix=1]
'''},
    )
    files["compose.yml"] += "  gateway:\n    build: ./gateway\n    ports: [\"8081:8081\"]\n"
    flow = _scan(files)["code_flow.json"]
    call = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    route = next(edge for edge in flow["edges"] if edge["kind"] == "route")
    assert flow["nodes"][call["to"]]["name"] == "gateway"
    assert "target_api" not in call
    assert flow["nodes"][route["to"]]["name"] == "target"
    assert route["target_api"] == {"method": "GET", "path": "/items/{id}"}


def test_gateway_profile_routes_keep_their_own_targets_and_rewrite_rules():
    artifacts = _scan({
        "gateway/src/main/resources/application.yml": "spring:\n  application:\n    name: gateway\n",
        "gateway/src/main/resources/application-dev.yaml": r'''spring:
  cloud:
    gateway:
      routes:
        - id: api
          uri: http://dev-api:8080
          predicates: [Path=/api/**]
          filters:
            - RewritePath=/api/(?<segment>.*), /$\{segment}
        - id: nextjs
          uri: http://dev-nextjs:3000
          predicates: [Path=/**]
''',
        "gateway/src/main/resources/application-prod.yaml": '''spring:
  cloud:
    gateway:
      routes:
        - id: api
          uri: http://prod-api:8080
          predicates: [Path=/api/**]
          filters: [StripPrefix=1]
        - id: nextjs
          uri: http://prod-nextjs:3000
          predicates: [Path=/**]
''',
    })
    flow = artifacts["code_flow.json"]
    routes = {(edge["route"]["profile"], edge["route"]["route_id"]): edge
              for edge in flow["edges"] if edge["kind"] == "route"}
    assert len(routes) == 4
    assert flow["nodes"][routes["dev", "api"]["to"]]["host"] == "dev-api"
    assert routes["dev", "api"]["route"]["raw_rewrite"] == r"RewritePath=/api/(?<segment>.*), /$\{segment}"
    assert routes["dev", "api"]["route"]["rewrite"] is None
    assert flow["nodes"][routes["prod", "api"]["to"]]["host"] == "prod-api"
    assert routes["prod", "api"]["route"]["rewrite"] == {"kind": "replace_prefix", "from": "/api", "to": ""}
    assert flow["nodes"][routes["dev", "nextjs"]["to"]]["host"] == "dev-nextjs"
    assert flow["nodes"][routes["prod", "nextjs"]["to"]]["host"] == "prod-nextjs"
    assert any(issue["code"] == "GATEWAY_REWRITE_UNRESOLVED" and issue["at"].endswith("/route/rewrite")
               for issue in flow["scan"]["issues"])
    validate_artifacts(artifacts)


def test_gateway_optional_slash_rewrite_is_reflected_in_flows():
    artifacts = _scan({
        "gateway/src/main/resources/application.yml": '''spring:
  application.name: gateway
  cloud.gateway.default-filters:
    - DedupeResponseHeader=X-Origin RETAIN_FIRST
''',
        "gateway/src/main/resources/application-prod.yml": '''spring:
  cloud.gateway.routes:
    - id: catalog
      uri: http://catalog-service:8081
      predicates: [Path=/catalog/**, Method=GET, Host=bookstore.example]
      filters:
        - RewritePath=/catalog/?(?<segment>.*), /${segment}
    - id: openapi
      uri: http://docs-service:8080
      predicates: [Path=/v3/api-docs/**]
      filters:
        - RewritePath=/v3/api-docs/?(?<segment>.*), /${segment}/v3/api-docs
''',
    })
    flow = artifacts["code_flow.json"]
    routes = [(i, edge["route"]) for i, edge in enumerate(flow["edges"]) if edge["kind"] == "route"]
    catalog = [route for _, route in routes if route["route_id"] == "catalog"]
    assert [(route["match"]["kind"], route["match"]["path"], route["rewrite"]) for route in catalog] == [
        ("exact", "/catalog", {"kind": "set_path", "path": "/"}),
        ("prefix", "/catalog/", {"kind": "replace_prefix", "from": "/catalog/", "to": "/"}),
    ]
    assert all(route["profile"] == "prod" and route["match"]["methods"] == ["GET"]
               and route["match"]["host"] == "bookstore.example" for route in catalog)
    openapi = next(i for i, route in routes if route["route_id"] == "openapi")
    assert [issue["at"] for issue in flow["scan"]["issues"] if issue["code"] == "GATEWAY_REWRITE_UNRESOLVED"] == [
        f"/edges/{openapi}/route/rewrite",
    ]
    validate_artifacts(artifacts)


def test_gateway_service_name_from_compose_environment_is_used_for_route():
    files = _services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://gateway:8081/api/items").retrieve().body(String.class); } }',
        {"gateway/src/main/resources/application.yml": '''spring:
  cloud:
    gateway:
      routes:
        - id: target
          uri: http://target:8080
          predicates: [Path=/api/items, Method=GET]
          filters: [StripPrefix=1]
'''},
    )
    files["compose.yml"] += '''  gateway:
    build: ./gateway
    ports: ["8081:8081"]
    environment:
      SPRING_APPLICATION_NAME: edge-gateway
'''
    flow = _scan(files)["code_flow.json"]
    call = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    route = next(edge for edge in flow["edges"] if edge["kind"] == "route")
    assert call["to"] == route["from"]
    assert flow["nodes"][route["to"]]["name"] == "target"
    assert route["target_api"] == {"method": "GET", "path": "/items"}


@pytest.mark.parametrize("address", ["http://target:invalid/items", "http://[bad/items"])
def test_invalid_declared_http_address_keeps_call_unresolved(address):
    files = _services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("' + address + '").retrieve().body(String.class); } }',
    )
    flow = _scan(files)["code_flow.json"]
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"


@pytest.mark.parametrize(("selection", "configured_url", "expected_host"), [
    ("unique", "http://target:8080/api", "target"),
    ("qualified", "http://target:8080/api", "target"),
    ("ambiguous", "http://target:8080/api", None),
    ("active_profile", "http://target:8080/api", "target"),
    ("unknown_profile", "http://target:8080/api", None),
    ("primary", "http://target:8080/api", "target"),
    ("unique", "${CATALOG_URL}", None),
])
def test_restclient_resolves_injected_bean_base_url(selection, configured_url, expected_host):
    qualifier = '@Qualifier("items") ' if selection == "qualified" else ""
    main_bean = "@Primary" if selection == "primary" else (
        '@Profile("staging")' if selection.endswith("profile") else "")
    other_bean = '@Profile("prod")' if selection.endswith("profile") else ""
    competitors = f'''@Bean {other_bean} RestClient unrelated() {{
        return RestClient.create("http://unrelated:8080");
    }}''' if selection != "unique" else ""
    files = _services(
        '''package x;
        @RestController class Target {
            @GetMapping("/api/items/{id}") String item(@PathVariable String id) { return id; }
        }''',
        f'''package x;
            import org.springframework.web.client.RestClient;
            import org.springframework.beans.factory.annotation.Qualifier;
            @RestController class Caller {{
                private final RestClient client;
                Caller({qualifier}RestClient injected) {{ this.client = injected; }}
                @GetMapping("/start/{{id}}") String start(@PathVariable String id) {{
                    return client.get().uri("/items/{{id}}", id).retrieve().body(String.class);
                }}
            }}''',
        {
            "caller/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
            "target/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
            "caller/src/main/java/x/Clients.java": f'''package x;
                import org.springframework.context.annotation.*;
                import org.springframework.web.client.RestClient;
                import org.springframework.boot.context.properties.ConfigurationProperties;
                @Configuration class Clients {{
                    @Bean(name="items") {main_bean}
                    RestClient catalogClient(RestClient.Builder builder, Settings settings) {{
                        return builder.baseUrl(settings.itemsUrl()).requestFactory(requestFactory()).build();
                    }}
                    {competitors}
                }}
                @ConfigurationProperties(prefix="inventory") record Settings(String itemsUrl) {{}}''',
        },
    )
    files["caller/src/main/resources/application.properties"] += f"inventory.items-url={configured_url}\n"
    if selection == "active_profile":
        files["caller/src/main/resources/application.properties"] += "spring.profiles.active=staging\n"
    artifacts = _scan(files)
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    edge, = (edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert edge["http_call"] == {"method": "GET", "path": "/api/items/{id}" if expected_host else "/items/{id}",
                                  "library": "RestClient"}
    if expected_host:
        assert flow["nodes"][edge["to"]]["name"] == expected_host
        assert edge["target_api"] == {"method": "GET", "path": "/api/items/{id}"}
        assert {row["file"] for row in edge["evidence"]} >= {
            "caller/src/main/java/x/Clients.java", "caller/src/main/resources/application.properties"}
    else:
        assert edge["to"] is None and edge["resolution"] == "unresolved"
    assert sum(i["code"] == "EDGE_UNRESOLVED" for i in flow["scan"]["issues"]) == (0 if expected_host else 1)


def test_restclient_builder_base_url_joins_relative_uri():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        'Caller(RestClient.Builder builder) { this.client = builder.baseUrl("http://target:8080").build(); } '
        '@GetMapping("/start") String start() { return client.get().uri("/items/42").retrieve().body(String.class); } }',
    ))
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}


def test_uri_builder_appends_path_before_existing_query():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { '
        'return client.get().uri(UriComponentsBuilder.fromUriString("http://target:8080?lang=en")'
        '.path("/items/42").build().toUri()).retrieve().body(String.class); } }',
    ))
    edge = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["http_call"]["path"] == "/items/42"
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}


def test_restclient_builder_uses_value_property_and_compose_override():
    files = _services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { @Value("${payments.base-url}") private String baseUrl; '
        'private RestClient client; Caller(RestClient.Builder builder) { this.client = builder.baseUrl(baseUrl).build(); } '
        '@GetMapping("/start") String start() { return client.get().uri("/items/42").retrieve().body(String.class); } }',
        {"caller/src/main/resources/application-payments.properties": "payments.base-url=https://wrong.example\n"},
    )
    files["compose.yml"] = files["compose.yml"].replace("build: ./caller", "build: ./caller\n    environment:\n      PAYMENTS_BASEURL: http://target:8080")
    edge = next(edge for edge in _scan(files)["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}


def test_unset_service_url_uses_unique_property_service_as_candidate():
    files = _services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { @Value("${yas.services.target}") private String targetUrl; '
        'private RestClient client; @GetMapping("/start") String start() { '
        'return client.get().uri(UriComponentsBuilder.fromUriString(targetUrl)'
        '.path("/items/42").build().toUri()).retrieve().body(String.class); } }',
    )
    files["compose.yml"] = files["compose.yml"].replace(
        "build: ./caller", "build: ./caller\n    environment:\n      - YAS_SERVICES_TARGET")
    edge = next(edge for edge in _scan(files)["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["resolution"] == "candidate"
    assert edge["basis"] == "api_match"
    assert edge["to"] == "service_target_target"
    assert edge["target_api"] == {"method": "GET", "path": "/items/{id}"}


def test_unknown_property_service_does_not_invent_candidate():
    files = _services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { @Value("${yas.services.external}") private String targetUrl; '
        'private RestClient client; @GetMapping("/start") String start() { '
        'return client.get().uri(UriComponentsBuilder.fromUriString(targetUrl)'
        '.path("/items").build().toUri()).retrieve().body(String.class); } }',
    )
    edge = next(edge for edge in _scan(files)["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    assert edge["resolution"] == "unresolved"
    assert edge["to"] is None
    assert "target_api" not in edge


def test_generic_property_service_name_is_candidate_without_address():
    files = _services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { @Value("${clients.target.base-url}") private String targetUrl; '
        'private RestClient client; @GetMapping("/start") String start() { '
        'return client.get().uri(UriComponentsBuilder.fromUriString(targetUrl)'
        '.path("/items").build().toUri()).retrieve().body(String.class); } }',
    )
    edge = next(e for e in _scan(files)["code_flow.json"]["edges"] if e["kind"] == "http_call")
    assert edge["resolution"] == "candidate"
    assert edge["to"] == "service_target_target"
    assert edge["target_api"] == {"method": "GET", "path": "/items"}


def test_external_host_and_generic_property_keep_external_endpoint():
    files = _services(
        '@RestController class Target { @PostMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { @Value("${clients.target.base-url}") private String targetUrl; '
        'private RestClient client; @PostMapping("/start") String start() { '
        'return client.post().uri(UriComponentsBuilder.fromUriString(targetUrl)'
        '.path("/items").build().toUri()).retrieve().body(String.class); } }',
    )
    files["caller/src/main/resources/application.properties"] = "clients.target.base-url=https://external.example\n"
    flow = _scan(files)["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "http_call")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["kind"] == "http_endpoint"
    assert flow["nodes"][edge["to"]]["host"] == "external.example"
    assert "target_api" not in edge


def test_property_name_without_matching_target_api_keeps_external_host():
    files = _services(
        '@RestController class Target { @GetMapping("/different") String item() { return "ok"; } }',
        '@RestController class Caller { @Value("${clients.target.base-url}") private String targetUrl; '
        'private RestClient client; @GetMapping("/start") String start() { '
        'return client.get().uri(UriComponentsBuilder.fromUriString(targetUrl)'
        '.path("/items").build().toUri()).retrieve().body(String.class); } }',
    )
    files["caller/src/main/resources/application.properties"] = "clients.target.base-url=https://external.example\n"
    flow = _scan(files)["code_flow.json"]
    edge = next(e for e in flow["edges"] if e["kind"] == "http_call")
    assert edge["resolution"] == "resolved"
    assert flow["nodes"][edge["to"]]["kind"] == "http_endpoint"
    assert "target_api" not in edge


def test_validator_rejects_target_api_outside_target_service():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items/42").retrieve().body(String.class); } }',
    ))
    invalid = deepcopy(artifacts)
    edge = next(edge for edge in invalid["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    edge["target_api"] = {"method": "GET", "path": "/start"}
    with pytest.raises(ValueError, match="target_api"):
        validate_artifacts(invalid)


def test_validator_rejects_entry_api_outside_caller_service():
    artifacts = _scan(_services(
        '@RestController class Target { @GetMapping("/items") String item() { return "ok"; } }',
        '@RestController class Caller { private RestClient client; '
        '@GetMapping("/start") String start() { return client.get().uri("http://target:8080/items").retrieve().body(String.class); } }',
    ))
    invalid = deepcopy(artifacts)
    edge = next(edge for edge in invalid["code_flow.json"]["edges"] if edge["kind"] == "http_call")
    edge["entry_api"] = {"method": "GET", "path": "/items"}
    with pytest.raises(ValueError, match="entry_api"):
        validate_artifacts(invalid)
