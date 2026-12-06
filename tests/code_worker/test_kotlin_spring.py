"""Kotlin Spring sources participate in the same scan and flow as Java sources."""

from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.languages import route_identity_for


def _scan(files):
    return scan_snapshot(SourceSnapshot("example/shop", "https://github.com/example/shop",
                                        "a" * 40, None, files), "scan-kotlin")


def test_source_reader_includes_kotlin_sources_and_gradle_kotlin_dsl():
    wanted = GitHubSourceReader._wanted
    assert wanted("settings.gradle.kts", None)
    assert wanted("app/build.gradle.kts", None)
    assert wanted("app/src/main/kotlin/shop/Orders.kt", None)
    assert wanted("app/src/main/java/shop/Mixed.kt", None)
    assert not wanted("app/src/test/kotlin/shop/OrdersTest.kt", None)


def test_kotlin_controller_service_repository_flow():
    artifacts = _scan({
        "settings.gradle.kts": 'include(":app", ":core", ":persistence")',
        "app/build.gradle.kts": 'dependencies { implementation(project(":core")); implementation(project(":persistence")) }',
        "app/src/main/resources/application.properties":
            "spring.application.name=shop\nspring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/shop/Orders.kt": '''package shop
            import org.springframework.web.bind.annotation.*
            @RestController
            @RequestMapping("/orders")
            class Orders(private val service: OrderService) {
                @GetMapping("/{id}")
                fun get(@PathVariable id: String): Order = service.get(id)
            }''',
        "core/src/main/kotlin/shop/OrderService.kt": '''package shop
            interface OrderService { fun get(id: String): Order }
            @Service
            class DefaultOrderService(private val repository: OrderRepository): OrderService {
                override fun get(id: String): Order {
                    repository.findById(id)
                    return Order(id)
                }
            }''',
        "persistence/src/main/kotlin/shop/OrderRepository.kt": '''package shop
            interface OrderRepository : JpaRepository<Order, String>
            @Entity
            @Table(name = "orders")
            data class Order(val id: String)
            ''',
    })
    inventory = artifacts["code_inventory.json"]
    assert [(api["method"], api["path"]) for api in inventory["apis"]] == [("GET", "/orders/{id}")]
    assert inventory["apis"][0]["code"]["language"] == "kotlin"
    flow = artifacts["code_flow.json"]
    graph = flow["call_graph"]
    assert {item["function"] for item in graph["functions"]} >= {"Orders.get", "DefaultOrderService.get"}
    assert any(edge["kind"] == "database_access" and edge["database"]["technology"] == "jpa"
               and edge["database"]["tables"] == [{"name": "orders"}] for edge in flow["edges"])
    validate_artifacts(artifacts)


def test_java_controller_reaches_kotlin_service_and_java_repository():
    artifacts = _scan({
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/java/shop/Orders.java": '''package shop;
            @RestController class Orders { private OrderService service;
                @GetMapping("/orders") String get() { return service.get(); }
            }''',
        "app/src/main/kotlin/shop/OrderService.kt": '''package shop
            @Service class OrderService(private val repository: OrderRepository) {
                fun get(): String { repository.findAll(); return "ok" }
            }''',
        "app/src/main/java/shop/OrderRepository.java": '''package shop;
            interface OrderRepository extends JpaRepository<Order, Long> {}''',
        "app/src/main/java/shop/Order.java": '''package shop;
            @Entity @Table(name="orders") class Order {}''',
    })
    flow = artifacts["code_flow.json"]
    assert any(edge["kind"] == "database_access" and edge["entry_api"]["path"] == "/orders"
               for edge in flow["edges"])


def test_kotlin_controller_survives_when_node_backend_is_detected():
    artifacts = _scan({
        "app/src/main/kotlin/demo/Controller.kt": '''package demo
            @RestController class Controller {
                @GetMapping("/kotlin") fun get(): String = "ok"
            }''',
        "package.json": '{"name":"node","dependencies":{"express":"4"},"scripts":{"start":"node src/app.js"}}',
        "src/app.js": '''const express = require('express');
            const app = express(); app.get('/node', (req, res) => res.send('ok')); app.listen(3000);''',
    })
    assert "/kotlin" in {api["path"] for api in artifacts["code_inventory.json"]["apis"]}


def test_kotlin_route_identity_survives_body_change():
    identify = route_identity_for("src/main/kotlin/shop/Orders.kt")
    first = identify('''package shop
        @RestController class Orders {
            @GetMapping("/orders") fun get(): String = "one"
        }''', handler="get")
    second = identify('''package shop
        @RestController class Orders {
            @GetMapping("/orders") fun get(): String = "two"
        }''', handler="get")
    assert first is not None and second is not None
    assert first[0] == second[0] and first[2] == second[2]
    assert first[1] != second[1]


def test_kotlin_controller_reaches_java_service_and_repository():
    artifacts = _scan({
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/shop/Orders.kt": '''package shop
            @RestController class Orders(private val service: OrderService) {
                @GetMapping("/orders") fun get(): String = service.get()
            }''',
        "app/src/main/java/shop/OrderService.java": '''package shop;
            @Service class OrderService { private OrderRepository repository;
                String get() { repository.findAll(); return "ok"; }
            }''',
        "app/src/main/java/shop/OrderRepository.java": '''package shop;
            interface OrderRepository extends JpaRepository<Order, Long> {}''',
        "app/src/main/java/shop/Order.java": '''package shop;
            @Entity @Table(name="orders") class Order {}''',
    })
    assert any(edge["kind"] == "database_access" and edge["entry_api"]["path"] == "/orders"
               for edge in artifacts["code_flow.json"]["edges"])


def test_kotlin_constants_and_nullable_dto_shape_reach_openapi():
    artifacts = _scan({
        "app/src/main/kotlin/shop/Paths.kt": 'package shop\nconst val API = "/api/v1"\n',
        "app/src/main/kotlin/shop/Orders.kt": '''package shop
            @RestController @RequestMapping("$API/orders")
            class Orders {
                @PostMapping fun create(@RequestBody body: OrderDto): OrderDto = body
                @GetMapping("/{id}") fun get(@RequestParam note: String?): OrderDto = OrderDto("1", note)
            }''',
        "app/src/main/kotlin/shop/OrderDto.kt": '''package shop
            data class OrderDto(val id: String, val note: String?)
            ''',
    })
    apis = artifacts["code_inventory.json"]["apis"]
    assert {(api["method"], api["path"]) for api in apis} == {
        ("POST", "/api/v1/orders"), ("GET", "/api/v1/orders/{id}")}
    post = next(api for api in apis if api["method"] == "POST")
    assert post["fields"]["request"]["body"]["content"][0]["schema"]["$ref"]
    get = next(api for api in apis if api["method"] == "GET")
    assert get["fields"]["request"]["parameters"][0]["name"] == "note"
    spec = artifacts["OpenAPI/app.json"]
    assert spec["paths"]["/api/v1/orders/{id}"]["get"]["parameters"][0]["required"] is False
    assert spec["components"]["schemas"]["OrderDto"]["required"] == ["id"]


def test_bad_kotlin_file_does_not_hide_valid_controller():
    artifacts = _scan({
        "src/main/kotlin/demo/Bad.kt": "package demo\nclass Bad(???)\n",
        "src/main/kotlin/demo/Good.kt": '''package demo
            @RestController class Good {
                @GetMapping("/good") fun get(): String = "ok"
            }''',
    })
    assert [api["path"] for api in artifacts["code_inventory.json"]["apis"]] == ["/good"]
    assert "KOTLIN_PARSE" in {issue["code"] for issue in artifacts["code_inventory.json"]["scan"]["issues"]}


def test_kotlin_service_to_mybatis_mapper_reports_sql():
    artifacts = _scan({
        "app/src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db/shop\n",
        "app/src/main/kotlin/shop/Users.kt": '''package shop
            import org.apache.ibatis.annotations.Mapper
            import org.apache.ibatis.annotations.Select
            @Mapper interface UserMapper {
                @Select("SELECT email FROM users WHERE id = #{id}")
                fun find(id: Long): String
            }
            @Service class UserService(private val mapper: UserMapper) {
                fun user(): String = mapper.find(1)
            }
            @RestController class Users(private val service: UserService) {
                @GetMapping("/users") fun users(): String = service.user()
            }''',
    })
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["database"]["technology"] == "mybatis"
    assert edges[0]["database"]["tables"] == [{"name": "users"}]


def test_kotlin_jdbc_template_reports_sql():
    artifacts = _scan({
        "app/src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:postgresql://db/shop\n",
        "app/src/main/kotlin/shop/Users.kt": '''package shop
            import org.springframework.jdbc.core.JdbcTemplate
            @RestController class Users(private val jdbc: JdbcTemplate) {
                @GetMapping("/users") fun users(): String {
                    jdbc.queryForList("SELECT email FROM users", String::class.java)
                    return "ok"
                }
            }''',
    })
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["database"]["technology"] == "jdbc_template"
    assert edges[0]["database"]["tables"] == [{"name": "users"}]
    assert any(item["file"].endswith("Users.kt") and item["line"] == 5
               for item in edges[0]["evidence"])
