"""Kotlin router DSL (`router { }`, `coRouter { }`) shapes that used to lose routes.

Each shape is written twice where Java has the same route: once with the Kotlin DSL and once with
`RouterFunctions.route()`. Both must give the same method and path. A shape that still cannot be read must leave
a FUNCTIONAL_ROUTE_UNRESOLVED issue: a route is never dropped without a word."""

import textwrap

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

KOTLIN_HEAD = """package demo
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.MediaType.APPLICATION_JSON
import org.springframework.web.reactive.function.server.*
"""
KOTLIN_HANDLER = """
class Handler {
    suspend fun list(request: ServerRequest): ServerResponse = TODO()
    suspend fun read(request: ServerRequest): ServerResponse = TODO()
}
"""
JAVA_HEAD = """package demo;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.*;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;
"""
JAVA_HANDLER = """package demo;
import org.springframework.web.reactive.function.server.*;
import reactor.core.publisher.Mono;
class Handler {
    Mono<ServerResponse> list(ServerRequest request) { return null; }
    Mono<ServerResponse> read(ServerRequest request) { return null; }
}
"""


def scan(files):
    snapshot = SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40, None,
                              {path: textwrap.dedent(source) for path, source in files.items()})
    return scan_snapshot(snapshot, "scan")["code_inventory.json"]


def kotlin(body: str, extra: str = ""):
    return scan({"app/src/main/kotlin/demo/Routes.kt": KOTLIN_HEAD + body + KOTLIN_HANDLER + extra})


def java(body: str):
    return scan({"app/src/main/java/demo/Routes.java": JAVA_HEAD + body,
                 "app/src/main/java/demo/Handler.java": JAVA_HANDLER})


def routes(inventory):
    return {(api["method"], api["path"]) for api in inventory["apis"]}


def handlers(inventory):
    return {(api["method"], api["path"]): api["code"]["registration"]["handler"]["name"] for api in inventory["apis"]}


def unresolved(inventory):
    return [issue["detail"] for issue in inventory["scan"]["issues"] if issue["code"] == "FUNCTIONAL_ROUTE_UNRESOLVED"]


# A. a router held in a property -------------------------------------------------------------------------------------

def test_a_router_in_a_property_is_read_like_a_bean_function():
    found = kotlin("""
@Configuration
class Routes(private val handler: Handler) {
    val route = coRouter {
        GET("/items", handler::list)
        GET("/items/{id}", handler::read)
    }
    @Bean fun routes() = route
}
""")
    paired = java("""
@Configuration
class Routes {
    @Bean RouterFunction<ServerResponse> routes(Handler handler) {
        return RouterFunctions.route()
            .GET("/items", handler::list)
            .GET("/items/{id}", handler::read)
            .build();
    }
}
""")
    assert routes(found) == routes(paired) == {("GET", "/items"), ("GET", "/items/{id}")}
    assert handlers(found) == handlers(paired)
    assert unresolved(found) == []


def test_a_property_router_sees_plain_constructor_parameters_and_getters():
    found = kotlin("""
class Routes(handler: Handler) {
    val route = coRouter { GET("/plain", handler::list) }
    val other get() = router { GET("/getter") { ok().build() } }
}
""")
    assert routes(found) == {("GET", "/plain"), ("GET", "/getter")}
    assert handlers(found)[("GET", "/plain")] == "list"


def test_a_router_in_a_companion_property_is_read():
    found = kotlin("""
class Routes {
    companion object {
        val route = coRouter { GET("/companion") { ok().buildAndAwait() } }
    }
}
""")
    assert routes(found) == {("GET", "/companion")}


def test_a_router_that_is_not_in_a_function_or_property_is_reported():
    found = kotlin("""
class Routes(private val handler: Handler) {
    lateinit var route: RouterFunction<ServerResponse>
    init { route = coRouter { GET("/init", handler::list) } }
}
""")
    assert routes(found) == set()
    assert any("outside a function or property" in detail for detail in unresolved(found))


def test_a_top_level_router_property_is_read_on_the_file_class():
    with_function = kotlin("""
val topRoutes = coRouter { GET("/top") { ok().buildAndAwait() } }
fun helper() = 1
""")
    assert routes(with_function) == {("GET", "/top")}
    # no top-level function or const: the file class (RoutesKt) is still made for the router property, as the
    # compiler makes it, and the routes are read on it
    without_function = kotlin("""
val topRoutes = coRouter { GET("/top") { ok().buildAndAwait() } }
class Other
""")
    assert routes(without_function) == {("GET", "/top")}
    assert unresolved(without_function) == []
    snapshot = SourceSnapshot("demo/app", "https://example.test/demo/app", "a" * 40, None, {
        "app/src/main/kotlin/demo/Routes.kt": KOTLIN_HEAD + 'val topRoutes = coRouter { GET("/top") { ok().buildAndAwait() } }\n'})
    alone = scan_snapshot(snapshot, "scan")          # nothing else in the file: this used to give no route and no issue
    assert routes(alone["code_inventory.json"]) == {("GET", "/top")}
    assert [item["function"] for item in alone["code_flow.json"]["call_graph"]["functions"]] == ["RoutesKt.lambda@6"]


# B. a path from a constant ------------------------------------------------------------------------------------------

def test_b_constant_paths_are_resolved():
    found = kotlin("""
@Configuration
class Routes(private val handler: Handler) {
    @Bean fun routes() = coRouter {
        GET(ITEMS, handler::list)
        GET("$ITEMS/{id}", handler::read)
        GET(Paths.ADMIN, handler::list)
    }
    companion object { const val ITEMS = "/items" }
}
object Paths { const val ADMIN = "/admin" }
""")
    paired = java("""
@Configuration
class Routes {
    static final String ITEMS = "/items";
    @Bean RouterFunction<ServerResponse> routes(Handler handler) {
        return RouterFunctions.route()
            .GET(ITEMS, handler::list)
            .GET(ITEMS + "/{id}", handler::read)
            .GET(Paths.ADMIN, handler::list)
            .build();
    }
}
class Paths { static final String ADMIN = "/admin"; }
""")
    assert routes(found) == routes(paired) == {("GET", "/items"), ("GET", "/items/{id}"), ("GET", "/admin")}
    assert unresolved(found) == []


def test_b_path_that_is_not_a_constant_is_reported():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes(base: String) = coRouter { GET(base + "/x", handler::list) }
}
""")
    assert routes(found) == set()
    assert any("GET path is not a constant" in detail for detail in unresolved(found))


# C. a handler given as ::fn or this@Cls::fn -------------------------------------------------------------------------

def test_c_local_and_labelled_this_references_resolve_to_the_class_method():
    found = kotlin("""
@Configuration
class Routes {
    @Bean fun routes() = coRouter {
        GET("/local", ::local)
        GET("/this", this@Routes::other)
        GET("/plain-this", this::local)
        GET("/top", ::topLevel)
    }
    suspend fun local(request: ServerRequest): ServerResponse = TODO()
    suspend fun other(request: ServerRequest): ServerResponse = TODO()
}
suspend fun topLevel(request: ServerRequest): ServerResponse = TODO()
""")
    paired = java("""
@Configuration
class Routes {
    @Bean RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
            .GET("/local", this::local)
            .GET("/this", this::other)
            .GET("/plain-this", this::local)
            .build();
    }
    Mono<ServerResponse> local(ServerRequest request) { return null; }
    Mono<ServerResponse> other(ServerRequest request) { return null; }
}
""")
    assert routes(paired) | {("GET", "/top")} == routes(found)
    assert handlers(found) == {**handlers(paired), ("GET", "/top"): "topLevel"}
    assert unresolved(found) == []


def test_c_unknown_handler_reference_is_reported():
    found = kotlin("""
class Routes {
    fun routes(lookup: Map<String, Any>) = coRouter { GET("/missing", ::nowhere) }
}
""")
    assert routes(found) == set()
    assert any("handler `::nowhere` is not resolved" in detail for detail in unresolved(found))


# D. a nest on a predicate joined with a path ------------------------------------------------------------------------

def test_d_nest_on_predicate_and_path_keeps_prefix_and_condition():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        (accept(APPLICATION_JSON) and "/api").nest {
            "/admin".nest { GET("/users", handler::list) }
            GET("/items", handler::read)
        }
        ("/v2" and accept(APPLICATION_JSON)).nest { GET("/items", handler::read) }
    }
}
""")
    paired = java("""
class Routes {
    RouterFunction<ServerResponse> routes(Handler handler) {
        return RouterFunctions.route()
            .nest(accept(MediaType.APPLICATION_JSON).and(path("/api")), b -> b
                .nest(path("/admin"), a -> a.GET("/users", handler::list))
                .GET("/items", handler::read))
            .nest(path("/v2").and(accept(MediaType.APPLICATION_JSON)), b -> b.GET("/items", handler::read))
            .build();
    }
}
""")
    assert routes(found) == routes(paired) == {("GET", "/api/admin/users"), ("GET", "/api/items"), ("GET", "/v2/items")}
    api = next(api for api in found["apis"] if api["path"] == "/api/items")
    assert api["code"]["registration"]["conditions"] == ["accept(APPLICATION_JSON)"]
    assert unresolved(found) == []


def test_d_nest_on_an_unknown_predicate_is_reported():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes(custom: RequestPredicate) = coRouter { custom.nest { GET("/hidden", handler::list) } }
}
""")
    assert routes(found) == set()
    assert any("nest path or predicate `custom` is not known" in detail for detail in unresolved(found))


# E. a composite predicate invoked with a handler --------------------------------------------------------------------

def test_e_or_predicate_with_handler_registers_each_alternative_once():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        (GET("/a") or GET("/b") or POST("/c")) { ok().buildAndAwait() }
        (GET("") or GET("/")) { ok().buildAndAwait() }
        (GET("/d") and accept(APPLICATION_JSON))(handler::read)
    }
}
""")
    paired = java("""
class Routes {
    RouterFunction<ServerResponse> routes(Handler handler) {
        return RouterFunctions.route(GET("/a").or(GET("/b")).or(POST("/c")), request -> ServerResponse.ok().build())
            .andRoute(GET("/"), request -> ServerResponse.ok().build())
            .andRoute(GET("/d").and(accept(MediaType.APPLICATION_JSON)), handler::read);
    }
}
""")
    assert routes(found) == routes(paired) == {("GET", "/a"), ("GET", "/b"), ("POST", "/c"), ("GET", "/"), ("GET", "/d")}
    assert [api["path"] for api in found["apis"]].count("/") == 1
    assert unresolved(found) == []


def test_e_unknown_predicate_with_handler_is_reported():
    found = kotlin("""
class Routes {
    fun routes(custom: RequestPredicate) = coRouter { (GET("/x") or custom) { ok().buildAndAwait() } }
}
""")
    assert routes(found) == set()
    assert any("route predicate" in detail for detail in unresolved(found))


# F. a route registered inside if (..) -------------------------------------------------------------------------------

def test_f_conditional_routes_are_registered_with_their_condition():
    found = kotlin("""
class Routes(private val handler: Handler, private val beta: Boolean) {
    fun routes() = coRouter {
        if (!beta) {
            GET("/beta") { ok().buildAndAwait() }
        } else GET("/stable", handler::list)
        if (beta) GET("/single", handler::read)
    }
}
""")
    paired = java("""
class Routes {
    boolean beta;
    RouterFunction<ServerResponse> routes(Handler handler) {
        RouterFunctions.Builder builder = RouterFunctions.route();
        if (!beta) {
            builder.GET("/beta", request -> ServerResponse.ok().build());
        } else {
            builder.GET("/stable", handler::list);
        }
        if (beta) builder.GET("/single", handler::read);
        return builder.build();
    }
}
""")
    assert routes(found) == routes(paired) == {("GET", "/beta"), ("GET", "/stable"), ("GET", "/single")}
    conditions = {api["path"]: api["code"]["registration"]["conditions"] for api in found["apis"]}
    assert conditions == {"/beta": ["if (!beta)"], "/stable": ["if (!(!beta))"], "/single": ["if (beta)"]}
    assert unresolved(found) == []


def test_f_routes_in_a_when_are_registered_with_their_branch():
    found = kotlin("""
class Routes(private val handler: Handler, private val mode: Int) {
    fun routes() = coRouter {
        when (mode) {
            1, 2 -> GET("/one", handler::list)
            3 -> { GET("/three", handler::read) }
            else -> GET("/other", handler::list)
        }
        when { mode > 9 -> GET("/big", handler::read) }
    }
}
""")
    paired = java("""
class Routes {
    int mode;
    RouterFunction<ServerResponse> routes(Handler handler) {
        RouterFunctions.Builder builder = RouterFunctions.route();
        switch (mode) {
            case 1, 2 -> builder.GET("/one", handler::list);
            case 3 -> { builder.GET("/three", handler::read); }
            default -> builder.GET("/other", handler::list);
        }
        if (mode > 9) builder.GET("/big", handler::read);
        return builder.build();
    }
}
""")
    expected = {("GET", "/one"), ("GET", "/three"), ("GET", "/other"), ("GET", "/big")}
    assert routes(found) == routes(paired) == expected
    conditions = {api["path"]: api["code"]["registration"]["conditions"] for api in found["apis"]}
    assert conditions == {"/one": ["when (mode) 1, 2"], "/three": ["when (mode) 3"], "/other": ["when (mode) else"],
                          "/big": ["when mode > 9"]}
    assert unresolved(found) == []


def test_f_routes_in_a_loop_are_read_as_a_template():
    # the path is made from the loop value: read once with the loop variable as a path variable (see L below).
    # Java's for loop over builder.GET("/" + name, ..) is still reported, not read.
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        listOf("a", "b").forEach { name -> GET("/$name", handler::read) }
        logger.info("not a route")
    }
}
""")
    assert routes(found) == {("GET", "/{name}")}
    assert unresolved(found) == []


# other DSL forms read along the way ---------------------------------------------------------------------------------

def test_verb_with_path_predicate_and_handler_keeps_conditions():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        POST(ITEMS, contentType(APPLICATION_JSON) and accept(APPLICATION_JSON), handler::list)
        POST("/named", predicate = accept(APPLICATION_JSON), this@Routes::local)
        GET("/lambda", accept(APPLICATION_JSON)) { ok().buildAndAwait() }
    }
    suspend fun local(request: ServerRequest): ServerResponse = TODO()
    companion object { const val ITEMS = "/items" }
}
""")
    paired = java("""
class Routes {
    static final String ITEMS = "/items";
    RouterFunction<ServerResponse> routes(Handler handler) {
        return RouterFunctions.route()
            .POST(ITEMS, contentType(MediaType.APPLICATION_JSON).and(accept(MediaType.APPLICATION_JSON)), handler::list)
            .POST("/named", accept(MediaType.APPLICATION_JSON), this::local)
            .GET("/lambda", accept(MediaType.APPLICATION_JSON), request -> ServerResponse.ok().build())
            .build();
    }
    Mono<ServerResponse> local(ServerRequest request) { return null; }
}
""")
    assert routes(found) == routes(paired) == {("POST", "/items"), ("POST", "/named"), ("GET", "/lambda")}
    conditions = {api["path"]: api["code"]["registration"]["conditions"] for api in found["apis"]}
    assert conditions["/items"] == ["contentType(APPLICATION_JSON)", "accept(APPLICATION_JSON)"]
    assert conditions["/named"] == ["accept(APPLICATION_JSON)"]


def test_router_added_into_another_router_keeps_the_enclosing_prefix():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        "/outer".nest { add(coRouter { GET("/inner", handler::list) }) }
    }
}
""")
    assert routes(found) == {("GET", "/outer/inner")}


# L. routes registered in a loop -------------------------------------------------------------------------------------
# One route per iteration at runtime (/2019, /2020, ..): read once as a template, the loop variable a path variable.

def loops(inventory):
    return {(api["method"], api["path"]): [(item["variable"], item["over"]) for item in
                                           api["code"]["registration"].get("loops", [])] for api in inventory["apis"]}


def test_l_range_foreach_routes_are_one_template_with_the_loop_variable():
    found = kotlin("""
@Configuration
class Routes(private val handler: Handler) {
    @Bean fun routes() = coRouter {
        GET("/events", handler::list)
        "/api".nest {
            (2019..LAST_EVENT.toInt()).forEach { year ->
                GET("/$year", handler::list)
                GET("/$year/talks/{id}") { handler.read(it) }
            }
        }
    }
    companion object { const val LAST_EVENT = "2024" }
}
""")
    assert routes(found) == {("GET", "/events"), ("GET", "/api/{year}"), ("GET", "/api/{year}/talks/{id}")}
    found_loops = loops(found)
    assert found_loops[("GET", "/events")] == []
    assert found_loops[("GET", "/api/{year}")] == [("year", "(2019..LAST_EVENT.toInt())")]
    assert found_loops[("GET", "/api/{year}/talks/{id}")] == [("year", "(2019..LAST_EVENT.toInt())")]
    api = next(item for item in found["apis"] if item["path"] == "/api/{year}")
    assert api["code"]["registration"]["loops"][0]["line"] == api["code"]["line"] - 1
    assert unresolved(found) == []


def test_l_for_statements_and_template_calls_on_the_loop_variable():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        for (edition in 1..3) {
            GET("/editions/$edition", handler::list)
        }
        for (region in listOf("EU", "US")) POST("/shop/${region.lowercase()}/orders", handler::read)
    }
}
""")
    assert routes(found) == {("GET", "/editions/{edition}"), ("POST", "/shop/{region}/orders")}
    assert loops(found)[("POST", "/shop/{region}/orders")] == [("region", 'listOf("EU", "US")')]
    assert unresolved(found) == []


def test_l_enum_values_and_implicit_it_and_nested_loops_and_nest_inside_a_loop():
    found = kotlin("""
enum class Track { WEB, DATA }
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        Track.values().forEach { GET("/tracks/${it.name}", handler::list) }
        (2019..2024).forEach { year ->
            "/$year".nest {
                GET("/agenda", handler::list)
                Track.entries.map { it.name }.onEach { track -> GET("/$track/talks", handler::read) }
            }
        }
    }
}
""")
    assert routes(found) == {("GET", "/tracks/{it}"), ("GET", "/{year}/agenda"), ("GET", "/{year}/{track}/talks")}
    assert [name for name, _ in loops(found)[("GET", "/{year}/{track}/talks")]] == ["year", "track"]
    assert unresolved(found) == []


def test_l_loop_shapes_that_are_not_read_are_still_reported():
    found = kotlin("""
class Routes(private val handler: Handler) {
    fun routes() = coRouter {
        listOf("a", "b").forEachIndexed { index, name -> GET("/$name/$index", handler::list) }
        (1..3).forEach { page -> GET("/pages/${page + 1}", handler::list) }
    }
}
""")
    assert routes(found) == set()
    details = unresolved(found)
    assert any("call forEachIndexed is not read statically" in detail for detail in details)
    assert any("GET path is not a constant" in detail for detail in details)
