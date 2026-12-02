"""Kotlin declarations and calls must come from their original syntax tree."""

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.java_mapping import _parse_classes
from sade_code_worker.scan import scan_snapshot


def test_kotlin_class_keeps_original_source_and_native_function_body():
    path = "app/src/main/kotlin/shop/Orders.kt"
    source = '''package shop
@RestController class Orders(private val repository: OrderRepository) {
    @GetMapping("/orders")
    fun get(): String {
        owner.let { repository.save(it) }
        return "ok"
    }
}
'''
    classes, issues = _parse_classes(SourceSnapshot("shop/app", "https://example.test/shop/app", None, None,
                                                   {path: source}))
    assert not issues
    owner = classes[("app", "shop.Orders")]
    method = owner.methods["get"][0]
    assert owner.source == source.encode()
    assert owner.node.type == "class_declaration"
    assert method.node.type == "function_declaration"
    assert any(node.type == "call_expression" and source.encode()[node.start_byte:node.end_byte].startswith(b"repository.save")
               for node in _walk(method.node))


def test_kotlin_controller_annotations_survive_adjacent_constructor_classes():
    path = "app/src/main/kotlin/blog/HttpControllers.kt"
    source = '''package blog
@RestController
@RequestMapping("/api/article")
class ArticleController(private val articles: Articles) {
    @GetMapping("/") fun findAll() = articles.all()
    @GetMapping("/{slug}") fun findOne(slug: String) = articles.one(slug)
}
@RestController
@RequestMapping("/api/user")
class UserController(private val users: Users) {
    @GetMapping("/") fun findAll() = users.all()
}
'''
    artifacts = scan_snapshot(SourceSnapshot("blog/app", "https://example.test/blog/app", "a" * 40,
                                             None, {path: source}), "scan")
    assert {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]} == {
        ("GET", "/api/article/"), ("GET", "/api/article/{slug}"), ("GET", "/api/user/")}


def test_kotlin_mapping_arrayof_paths_are_read_from_string_arguments():
    path = "app/src/main/kotlin/forum/ForumRestController.kt"
    source = '''package forum
@RestController
@RequestMapping("/forum")
class ForumRestController {
    @PostMapping(path = arrayOf("/topics", "/posts")) fun create() = "ok"
    @PutMapping(path = arrayOf("/topics/{id}")) fun update() = "ok"
    @DeleteMapping(path = arrayOf("/topics/{id}")) fun delete() = "ok"
}
'''
    artifacts = scan_snapshot(SourceSnapshot("forum/app", "https://example.test/forum/app", "a" * 40,
                                             None, {path: source}), "scan")
    assert {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]} == {
        ("POST", "/forum/topics"), ("POST", "/forum/posts"),
        ("PUT", "/forum/topics/{id}"), ("DELETE", "/forum/topics/{id}")}


def test_kotlin_trailing_type_argument_commas_keep_controller_methods():
    path = "app/src/main/kotlin/demo/ClientSettingsController.kt"
    source = '''package demo
@RestController
@RequestMapping("/api/settings")
class ClientSettingsController {
    @GetMapping("/list") fun list(): String = "ok"
    @PatchMapping("/global")
    fun save(values: Map<
        @Pattern(regexp = KEY_REGEX)
        String,
        @NotNull @Valid
        Setting,
    >): String = "ok"
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")
    assert {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]} == {
        ("GET", "/api/settings/list"), ("PATCH", "/api/settings/global")}
    classes, issues = _parse_classes(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                                   None, {path: source}))
    assert not issues
    assert classes[("app", "demo.ClientSettingsController")].source == source.encode()


def test_kotlin_multidollar_value_annotation_does_not_hide_controller_methods():
    path = "app/src/main/kotlin/demo/SettingsController.kt"
    source = '''package demo
@RestController
@RequestMapping("/api/server-settings")
class SettingsController(
    @param:Value($$"${server.port:#{null}}") private val port: Int?,
) {
    @GetMapping fun get(): String = "ok"
    @PatchMapping fun update(): String = "ok"
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")
    assert {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]} == {
        ("GET", "/api/server-settings"), ("PATCH", "/api/server-settings")}
    classes, issues = _parse_classes(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                                   None, {path: source}))
    assert not issues
    assert classes[("app", "demo.SettingsController")].source == source.encode()


def _walk(node):
    yield node
    for child in node.named_children:
        yield from _walk(child)


def test_kotlin_let_keeps_personal_value_through_repository_and_log():
    files = {
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/shop/Users.kt": '''package shop
@RestController class Users(private val service: UserService) {
    @PostMapping("/users") fun save(@RequestParam email: String): String = service.save(email)
}
@Service class UserService(private val users: UserRepository) {
    private val log: org.slf4j.Logger = logger
    fun save(email: String): String {
        email.let { users.save(it) }
        log.info(email)
        return "ok"
    }
}
interface UserRepository : JpaRepository<User, Long>
@Entity @Table(name = "users") data class User(val id: Long)
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("shop/app", "https://example.test/shop/app", None, None, files), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert {finding["sink"]["kind"] for finding in findings} >= {"database", "log"}


def test_empty_kotlin_annotation_array_does_not_drop_controller():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@RestController
@RequestMapping(path = [])
class Controller { @GetMapping("/ready") fun ready(): String = "ok" }
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert [(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]] == [
        ("GET", "/ready")]


def test_kotlin_router_dsl_registers_handler_api():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import org.springframework.context.annotation.Bean
import org.springframework.web.reactive.function.server.router
@Configuration class Routes {
    @Bean fun routes(handler: Handler) = router {
        GET("/users", handler::get)
    }
}
class Handler { fun get(request: ServerRequest): ServerResponse = response }
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert [(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]] == [
        ("GET", "/users")]


def test_kotlin_co_router_wildcard_import_reads_nested_paths():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import org.springframework.web.reactive.function.server.*
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        "/posts".nest {
            GET("", handler::all)
            GET("/{id}", handler::get)
            POST("", handler::create)
            PUT("/{id}", handler::update)
            DELETE("/{id}", handler::delete)
        }
    }
}
class Handler {
    fun all(request: ServerRequest): ServerResponse = response
    fun get(request: ServerRequest): ServerResponse = response
    fun create(request: ServerRequest): ServerResponse = response
    fun update(request: ServerRequest): ServerResponse = response
    fun delete(request: ServerRequest): ServerResponse = response
}
'''
    inventory = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")["code_inventory.json"]
    assert {(api["method"], api["path"]) for api in inventory["apis"]} == {
        ("GET", "/posts"), ("GET", "/posts/{id}"), ("POST", "/posts"),
        ("PUT", "/posts/{id}"), ("DELETE", "/posts/{id}")}


def test_kotlin_router_nested_predicate_keeps_path_and_handler():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import org.springframework.web.reactive.function.server.router
class Routes(private val handler: Handler) {
    fun routes() = router {
        "/posts".nest {
            "{id}".nest {
                GET(accept(APPLICATION_JSON), handler::get)
                PUT(contentType(APPLICATION_JSON), handler::update)
            }
            POST(contentType(APPLICATION_JSON), handler::create)
        }
        accept(TEXT_HTML).nest {
            GET("/index", handler::index)
        }
    }
}
class Handler {
    fun get(request: ServerRequest): ServerResponse = response
    fun update(request: ServerRequest): ServerResponse = response
    fun create(request: ServerRequest): ServerResponse = response
    fun index(request: ServerRequest): ServerResponse = response
}
'''
    inventory = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")["code_inventory.json"]
    assert {(api["method"], api["path"]) for api in inventory["apis"]} == {
        ("GET", "/posts/{id}"), ("PUT", "/posts/{id}"),
        ("POST", "/posts"), ("GET", "/index")}


def test_kotlin_router_wildcard_does_not_override_explicit_other_import():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import other.router
import org.springframework.web.reactive.function.server.*
class Routes(private val handler: Handler) {
    fun routes() = router { GET("/other", handler::get) }
}
class Handler { fun get(request: ServerRequest): ServerResponse = response }
'''
    inventory = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")["code_inventory.json"]
    assert inventory["apis"] == []


def test_kotlin_co_router_alias_uses_imported_spring_function():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import org.springframework.web.reactive.function.server.coRouter as routes
class Routes(private val handler: Handler) {
    fun routes() = routes { "/posts".nest { GET("", handler::all) } }
}
class Handler { fun all(request: ServerRequest): ServerResponse = response }
'''
    inventory = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40,
                                             None, {path: source}), "scan")["code_inventory.json"]
    assert {(api["method"], api["path"]) for api in inventory["apis"]} == {("GET", "/posts")}


def test_kotlin_manually_registered_router_belongs_to_its_application():
    files = {
        "other/src/main/kotlin/other/Other.kt": "package other\n@SpringBootApplication class Other\n",
        "custom/src/main/kotlin/demo/Application.kt": '''package demo
import org.springframework.context.support.GenericApplicationContext
import org.springframework.web.server.adapter.WebHttpHandlerBuilder
class Application {
    fun start() {
        val context = GenericApplicationContext()
        context.register(beans())
        WebHttpHandlerBuilder.applicationContext(context)
    }
}
fun main() { Application().start() }
''',
        "custom/src/main/kotlin/demo/Beans.kt": '''package demo
fun beans() = BeanRegistrarDsl {
    registerBean { Routes(bean()) }
    registerBean<WebHandler> { bean<Routes>().router() }
}
''',
        "custom/src/main/kotlin/demo/Routes.kt": '''package demo
import org.springframework.web.reactive.function.server.router
class Routes(private val handler: Handler) {
    fun router() = router { GET("/custom", handler::get) }
}
class Handler { fun get(request: ServerRequest): ServerResponse = response }
''',
    }
    inventory = scan_snapshot(SourceSnapshot("demo/apps", "https://example.test/demo/apps", "a" * 40,
                                             None, files), "scan")["code_inventory.json"]
    assert [(api["method"], api["path"]) for api in inventory["apis"]
            if api["path"] == "/custom"] == [("GET", "/custom")]

    files["custom/src/main/kotlin/demo/Beans.kt"] = files["custom/src/main/kotlin/demo/Beans.kt"].replace(
        "registerBean<WebHandler> { bean<Routes>().router() }", "registerBean<WebHandler> { emptyHandler() }")
    inactive = scan_snapshot(SourceSnapshot("demo/apps", "https://example.test/demo/apps", "a" * 40,
                                            None, files), "scan")["code_inventory.json"]
    assert "/custom" not in {api["path"] for api in inactive["apis"]}


def test_kotlin_router_lambda_follows_captured_handler():
    files = {
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/demo/Routes.kt": '''package demo
import org.springframework.web.reactive.function.server.router
class Routes {
    fun routes(handler: Handler) = router {
        GET("/lambda") { handler.get() }
    }
}
class Handler(private val repository: UserRepository) {
    fun get(): String { repository.findAll(); return "ok" }
}
interface UserRepository : JpaRepository<User, Long>
@Entity @Table(name = "users") data class User(val id: Long)
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    assert any(api["path"] == "/lambda" for api in artifacts["code_inventory.json"]["apis"])
    assert any(edge["kind"] == "database_access" for edge in artifacts["code_flow.json"]["edges"])


def test_top_level_kotlin_router_function_registers_api():
    path = "app/src/main/kotlin/demo/Routes.kt"
    source = '''package demo
import org.springframework.web.reactive.function.server.router
fun routes(handler: Handler) = router {
    GET("/top", handler::get)
}
class Handler { fun get(request: ServerRequest): ServerResponse = response }
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert "/top" in {api["path"] for api in artifacts["code_inventory.json"]["apis"]}


def test_kotlin_extension_function_reaches_repository():
    files = {
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/demo/Users.kt": '''package demo
@RestController class Users(private val service: UserService) {
    @PostMapping("/save") fun save(): String = service.store()
}
class UserService(val repository: UserRepository)
fun UserService.store(): String {
    repository.save(User(1))
    return "ok"
}
interface UserRepository : JpaRepository<User, Long>
@Entity @Table(name = "users") data class User(val id: Long)
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    graph = artifacts["code_flow.json"]["call_graph"]
    assert any(function["function"].endswith("store") for function in graph["functions"])
    assert any(edge["kind"] == "database_access" for edge in artifacts["code_flow.json"]["edges"])


def test_suspend_flow_lambda_carries_personal_value_to_log():
    path = "app/src/main/kotlin/demo/Events.kt"
    source = '''package demo
@RestController class Events {
    private val log: org.slf4j.Logger = logger
    @GetMapping("/events") suspend fun events(@RequestParam email: String): String {
        flowOf(email).map { value -> value }.collect { log.info(it) }
        return "ok"
    }
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert any(item["sink"]["kind"] == "log" and item["source"]["field"] == "email"
               for item in findings)


def test_nullable_kotlin_service_call_reaches_repository():
    files = {
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/demo/Users.kt": '''package demo
@RestController class Users(private val service: UserService?) {
    @GetMapping("/nullable") fun get(): String {
        service?.load()
        return "ok"
    }
}
@Service class UserService(private val repository: UserRepository) {
    fun load(): String { repository.findAll(); return "ok" }
}
interface UserRepository : JpaRepository<User, Long>
@Entity @Table(name = "users") data class User(val id: Long)
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    assert any(edge["kind"] == "database_access" for edge in artifacts["code_flow.json"]["edges"])


def test_inferred_local_type_follows_unique_factory_return_to_http():
    path = "app/src/main/kotlin/demo/Notify.kt"
    source = '''package demo
@RestController class Notify(private val factory: Clients) {
    @PostMapping("/notify") fun notify(): String {
        val client = factory.create()
        client.send()
        return "ok"
    }
}
class Clients { fun create() = EmailClient() }
class EmailClient {
    private val rest: RestTemplate = RestTemplate()
    fun send() { rest.postForObject("http://mailer/send", "hello", String::class.java) }
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert any(edge["kind"] == "http_call" and edge.get("entry_api", {}).get("path") == "/notify"
               for edge in artifacts["code_flow.json"]["edges"])


def test_java_handler_traces_personal_value_into_kotlin_service():
    files = {
        "app/src/main/java/demo/Users.java": '''package demo;
@RestController class Users { private Service service;
    @PostMapping("/mixed") String save(@RequestParam String email) { return service.save(email); }
}''',
        "app/src/main/kotlin/demo/Service.kt": '''package demo
@Service class Service {
    private val log: org.slf4j.Logger = logger
    fun save(email: String): String { log.info(email); return "ok" }
}''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert any(item["sink"]["kind"] == "log" and item["sink"]["function"] == "Service.save"
               for item in findings)


def test_kotlin_handler_traces_personal_value_into_java_service():
    files = {
        "app/src/main/kotlin/demo/Users.kt": '''package demo
@RestController class Users(private val service: Service) {
    @PostMapping("/mixed") fun save(@RequestParam email: String): String = service.save(email)
}''',
        "app/src/main/java/demo/Service.java": '''package demo;
@Service class Service { private org.slf4j.Logger log;
    String save(String email) { log.info(email); return "ok"; }
}''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert any(item["sink"]["kind"] == "log" and item["sink"]["function"] == "Service.save"
               for item in findings)


def test_kotlin_named_arguments_bind_by_parameter_name_with_defaults():
    path = "app/src/main/kotlin/demo/Users.kt"
    source = '''package demo
@RestController class Users(private val service: Service) {
    @PostMapping("/named") fun save(@RequestParam email: String): String =
        service.save(note = "plain", email = email)
    @PostMapping("/default") fun saveDefault(@RequestParam email: String): String =
        service.save(email = email)
}
class Service {
    private val log: org.slf4j.Logger = logger
    fun save(email: String, note: String = "plain"): String { log.info(email); return note }
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    apis = artifacts["code_inventory.json"]["apis"]
    assert {api["path"] for api in apis} == {"/named", "/default"}
    assert all(any(finding["sink"]["kind"] == "log" and finding["source"]["field"] == "email"
                   for finding in api["code"]["privacy_taint"]["findings"])
               for api in apis)


def test_kotlin_object_call_accepts_default_argument():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
object Registry { fun read(id: String = "default"): String = id }
@RestController class Controller {
    @GetMapping("/object") fun get(): String = Registry.read()
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    functions = {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}
    assert "Registry.read" in functions


def test_kotlin_companion_function_is_followed():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
class Registry { companion object { fun read(): String = "ok" } }
@RestController class Controller {
    @GetMapping("/companion") fun get(): String = Registry.read()
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    functions = {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}
    assert "Registry.read" in functions


def test_kotlin_constructor_injection_selects_the_qualified_bean():
    path = "app/src/main/kotlin/demo/Greeting.kt"
    source = '''package demo
import org.springframework.stereotype.Service
import org.springframework.beans.factory.annotation.Qualifier
@RestController class Greeting(@Qualifier("fast") private val service: GreetingService) {
    @GetMapping("/greet") fun get(): String = service.greet()
}
interface GreetingService { fun greet(): String }
@Service("fast") class FastGreeting: GreetingService { override fun greet(): String = "fast" }
@Service("slow") class SlowGreeting: GreetingService { override fun greet(): String = "slow" }
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    functions = {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}
    assert "FastGreeting.greet" in functions
    assert "SlowGreeting.greet" not in functions


def test_kotlin_interface_bean_follows_only_the_active_profile():
    path = "app/src/main/kotlin/demo/Greeting.kt"
    source = '''package demo
import org.springframework.stereotype.Service
import org.springframework.context.annotation.Profile
@RestController class Greeting(private val service: GreetingService) {
    @GetMapping("/greet") fun get(): String = service.greet()
}
interface GreetingService { fun greet(): String }
@Profile("dev") @Service class DevGreeting: GreetingService { override fun greet(): String = "dev" }
@Profile("prod") @Service class ProdGreeting: GreetingService { override fun greet(): String = "prod" }
'''
    files = {path: source,
             "app/src/main/resources/application.properties": "spring.profiles.active=dev\n"}
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             files), "scan")
    functions = {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}
    assert "DevGreeting.greet" in functions
    assert "ProdGreeting.greet" not in functions
    unknown = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                           {path: source}), "scan")
    possible = {item["function"] for item in unknown["code_flow.json"]["call_graph"]["functions"]}
    assert {"DevGreeting.greet", "ProdGreeting.greet"} <= possible


def test_kotlin_conditional_primary_bean_uses_known_property():
    path = "app/src/main/kotlin/demo/Greeting.kt"
    source = '''package demo
import org.springframework.stereotype.Service
import org.springframework.context.annotation.Primary
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
@RestController class Greeting(private val service: GreetingService) {
    @GetMapping("/greet") fun get(): String = service.greet()
}
interface GreetingService { fun greet(): String }
@Service @Primary @ConditionalOnProperty(name = ["feature.fast"], havingValue = "true")
class FastGreeting: GreetingService { override fun greet(): String = "fast" }
@Service class SlowGreeting: GreetingService { override fun greet(): String = "slow" }
'''
    def functions(value):
        files = {path: source, "app/src/main/resources/application.properties": f"feature.fast={value}\n"}
        artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                                 files), "scan")
        return {item["function"] for item in artifacts["code_flow.json"]["call_graph"]["functions"]}

    assert "FastGreeting.greet" in functions("true")
    assert "SlowGreeting.greet" not in functions("true")
    assert "SlowGreeting.greet" in functions("false")
    assert "FastGreeting.greet" not in functions("false")


def test_kotlin_privacy_follows_the_profile_selected_bean():
    path = "app/src/main/kotlin/demo/Greeting.kt"
    source = '''package demo
import org.springframework.stereotype.Service
import org.springframework.context.annotation.Profile
@RestController class Greeting(private val service: GreetingService) {
    @PostMapping("/echo") fun echo(@RequestParam email: String): String = service.echo(email)
}
interface GreetingService { fun echo(email: String): String }
@Profile("dev") @Service class DevGreeting: GreetingService {
    private val log: org.slf4j.Logger = logger
    override fun echo(email: String): String { log.info(email); return "ok" }
}
@Profile("prod") @Service class ProdGreeting: GreetingService {
    private val log: org.slf4j.Logger = logger
    override fun echo(email: String): String { log.info(email); return "ok" }
}
'''
    files = {path: source, "app/src/main/resources/application.properties": "spring.profiles.active=dev\n"}
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             files), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    functions = {finding["sink"]["function"] for finding in findings if finding["sink"]["kind"] == "log"}
    assert functions == {"DevGreeting.echo"}


def test_kotlin_composed_mapping_annotation_is_discovered():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@GetMapping("/composed") annotation class ComposedGet
@RestController class Controller {
    @ComposedGet fun get(): String = "ok"
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert "/composed" in {api["path"] for api in artifacts["code_inventory.json"]["apis"]}


def test_kotlin_response_entity_status_is_read_from_native_call():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@RestController class Controller {
    @PostMapping("/created") fun create(): ResponseEntity<String> =
        ResponseEntity.status(HttpStatus.CREATED).body("ok")
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    api = artifacts["code_inventory.json"]["apis"][0]
    assert [item["status_code"] for item in api["fields"]["responses"]] == ["201"]


def test_kotlin_mapping_resolves_constant_paths_and_reports_unreadable_paths():
    files = {
        "app/src/main/kotlin/demo/routes/Paths.kt": '''package demo.routes
const val READ_PATH = "/read"

object Paths {
    const val OTHER = "/other" + "/item"
}
''',
        "app/src/main/kotlin/demo/Controller.kt": '''package demo
import demo.routes.READ_PATH as READ
import demo.routes.Paths

@RestController
@RequestMapping(Controller.BASE)
class Controller {
    companion object {
        const val BASE = "/base"
        const val LOCAL = "/local"
    }

    @GetMapping(path = [READ, LOCAL, Paths.OTHER])
    fun known(): String = "ok"

    @GetMapping(UNRESOLVED)
    fun unknown(): String = "ok"

    @GetMapping("$LOCAL/template")
    fun template(): String = "ok"
}
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             files), "scan")
    inventory = artifacts["code_inventory.json"]
    assert {api["path"] for api in inventory["apis"]} == {
        "/base/read", "/base/local", "/base/other/item", "/base/local/template", None,
    }
    assert any(issue["code"] == "API_MAPPING_UNRESOLVED" and issue["at"].endswith("/path")
               for issue in inventory["scan"]["issues"])


def test_kotlin_mapping_keeps_private_top_level_constants_in_their_file():
    files = {
        f"app/src/main/kotlin/demo/{name}.kt": f'''package demo
private const val PATH = "/{path}"

@RestController
class {name} {{
    @GetMapping(PATH)
    fun get(): String = "ok"
}}
'''
        for name, path in (("One", "one"), ("Two", "two"))
    }
    inventory = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             files), "scan")["code_inventory.json"]
    assert {api["path"] for api in inventory["apis"]} == {"/one", "/two"}


def test_kotlin_infers_expression_response_body_and_keeps_unknown_body_unresolved():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
data class ClaimStatus(val status: String)

@RestController
class Controller {
    @GetMapping("/claim")
    fun claim() = ClaimStatus("ready")

    @GetMapping("/unknown")
    fun unknown() = externalCall()

    @GetMapping("/empty")
    fun empty() {}
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    bodies = {api["path"]: api["fields"]["responses"][0]["body"]
              for api in artifacts["code_inventory.json"]["apis"]}
    assert "content" in bodies["/claim"]
    assert bodies["/unknown"] == {"state": "unresolved"}
    assert bodies["/empty"] == {"state": "absent"}


def test_kotlin_response_entity_build_applies_only_to_its_return():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@RestController
class Controller {
    @GetMapping("/redirect")
    fun redirect(found: Boolean): ResponseEntity<String> {
        if (found) return ResponseEntity.status(302).build()
        return ResponseEntity.status(404).body("Missing")
    }

    @GetMapping("/conditional")
    fun conditional(found: Boolean): ResponseEntity<String> =
        if (found) ResponseEntity.noContent().build() else ResponseEntity.ok("Found")
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    bodies = {api["path"]: {response["status_code"]: response["body"] for response in api["fields"]["responses"]}
              for api in artifacts["code_inventory.json"]["apis"]}
    assert bodies["/redirect"]["302"] == {"state": "absent"}
    assert "content" in bodies["/redirect"]["404"]
    assert bodies["/conditional"]["204"] == {"state": "absent"}
    assert "content" in bodies["/conditional"]["200"]


def test_kotlin_entity_manager_persist_reports_jpa_edge():
    files = {
        "app/src/main/resources/application.properties": "spring.datasource.url=jdbc:h2:mem:shop\n",
        "app/src/main/kotlin/demo/Controller.kt": '''package demo
import jakarta.persistence.EntityManager
@RestController class Controller(private val manager: EntityManager) {
    @PostMapping("/persist") fun persist(@RequestBody user: User): String {
        manager.persist(user)
        return "ok"
    }
}
@Entity @Table(name = "users") data class User(val id: Long)
''',
    }
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None, files), "scan")
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "database_access"]
    assert len(edges) == 1
    assert edges[0]["database"]["technology"] == "jpa"
    assert edges[0]["database"]["tables"] == [{"name": "users"}]


def test_kotlin_feign_client_call_reports_http_edge():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@FeignClient(name = "catalog", url = "https://catalog.example")
interface Catalog { @GetMapping("/items") fun items(): String }
@RestController class Controller(private val catalog: Catalog) {
    @GetMapping("/catalog") fun get(): String = catalog.items()
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    assert any(edge["kind"] == "http_call" for edge in artifacts["code_flow.json"]["edges"])


def test_kotlin_webclient_fluent_call_reports_http_edge():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
import org.springframework.web.reactive.function.client.WebClient
@RestController class Controller {
    @GetMapping("/proxy") fun proxy(): String {
        WebClient.create("https://catalog.example").get().uri("/items").retrieve()
        return "ok"
    }
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    edges = [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "http_call"]
    assert len(edges) == 1
    assert edges[0]["http_call"]["method"] == "GET"
    assert edges[0]["http_call"]["path"] == "/items"


def test_kotlin_webclient_body_carries_personal_value_to_http():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
import org.springframework.web.reactive.function.client.WebClient
@RestController class Controller {
    @PostMapping("/proxy") fun proxy(@RequestParam email: String): String {
        WebClient.create("https://catalog.example").post().uri("/items").bodyValue(email).retrieve()
        return "ok"
    }
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert any(item["sink"]["kind"] == "http" and item["source"]["field"] == "email"
               for item in findings)


def test_kotlin_string_operations_keep_personal_value_in_response():
    path = "app/src/main/kotlin/demo/Controller.kt"
    source = '''package demo
@RestController class Controller {
    @GetMapping("/normalize") fun normalize(@RequestParam email: String): String =
        email.trim().lowercase()
}
'''
    artifacts = scan_snapshot(SourceSnapshot("demo/app", "https://example.test/demo/app", None, None,
                                             {path: source}), "scan")
    findings = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]["findings"]
    assert any(item["sink"]["kind"] == "response" and item["source"]["field"] == "email"
               for item in findings)
