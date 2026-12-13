"""WebFlux functional routes: springdoc's SpringdocRouteBuilder (imported statically, with and without operation
consumers), nests whose routes come from a helper method."""
import textwrap

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

APP = "package com.x;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication public class App {}\n"
FLUX = 'dependencies { implementation("org.springframework.boot:spring-boot-starter-webflux") }\n'
HANDLER = """
    package com.x;
    import org.springframework.web.reactive.function.server.*;
    import reactor.core.publisher.Mono;
    @org.springframework.stereotype.Component
    public class ItemHandler {
      public Mono<ServerResponse> list(ServerRequest r) { return ServerResponse.ok().build(); }
      public Mono<ServerResponse> read(ServerRequest r) { return ServerResponse.ok().build(); }
      public Mono<ServerResponse> create(ServerRequest r) { return ServerResponse.ok().build(); }
      public Mono<ServerResponse> remove(ServerRequest r) { return ServerResponse.ok().build(); }
    }"""


def scan(files):
    files = {"build.gradle.kts": FLUX, "src/main/java/com/x/App.java": APP,
             "src/main/java/com/x/ItemHandler.java": HANDLER,
             **{path: textwrap.dedent(source) for path, source in files.items()}}
    files = {path: textwrap.dedent(source) for path, source in files.items()}
    snapshot = SourceSnapshot(repo="acme/demo", url="https://github.com/acme/demo", commit="a" * 40, scan_root=None, files=files)
    return scan_snapshot(snapshot, "scan-1")["code_inventory.json"]


def declared(inventory):
    return {(api["method"], api["path"]): api for api in inventory["apis"]
            if (api["code"].get("registration") or {}).get("kind") != "library-generated"}


def route_issues(inventory):
    return [issue["detail"] for issue in inventory["scan"]["issues"] if issue["code"] == "FUNCTIONAL_ROUTE_UNRESOLVED"]


def test_statically_imported_springdoc_builder_and_its_operation_consumers():
    inventory = scan({
        "src/main/java/com/x/ItemRoutes.java": """
            package com.x;
            import static org.springdoc.webflux.core.fn.SpringdocRouteBuilder.route;
            import static org.springframework.web.reactive.function.server.RequestPredicates.path;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            @Configuration
            public class ItemRoutes {
              @Bean RouterFunction<ServerResponse> items(ItemHandler handler) {
                return route()
                    .nest(path("/items"), () -> route()                         // springdoc 2.x: no consumer
                        .GET(handler::list, ops -> ops.operationId("listItems"))
                        .GET("/{id}", handler::read, ops -> ops.operationId("readItem"))
                        .build())
                    .nest(path("/archive"), () -> route()                       // springdoc 1.x: a consumer
                        .DELETE("/{id}", handler::remove, ops -> ops.operationId("removeArchived"))
                        .build(), ops -> ops.operationId("archive"))
                    .path("/admin", b -> b                                       // the consumer gets a plain builder
                        .POST("/items", handler::create)
                        .GET("/items/{id}", RequestPredicates.accept(org.springframework.http.MediaType.TEXT_HTML),
                             handler::read), ops -> ops.operationId("admin"))
                    .add(route().GET("/ping", handler::list, ops -> ops.operationId("ping")).build(),
                         ops -> ops.operationId("extra"))
                    .build();
              }
            }""",
    })
    found = declared(inventory)
    assert {("GET", "/items"), ("GET", "/items/{id}"), ("DELETE", "/archive/{id}"), ("POST", "/admin/items"),
            ("GET", "/admin/items/{id}"), ("GET", "/ping")} <= set(found)
    assert found[("DELETE", "/archive/{id}")]["code"]["registration"]["handler"]["name"] == "remove"
    assert found[("GET", "/admin/items/{id}")]["code"]["registration"]["conditions"]
    assert not route_issues(inventory)


def test_nest_reads_the_routes_a_helper_method_supplies_under_its_prefix():
    inventory = scan({
        "src/main/java/com/x/UserItems.java": """
            package com.x;
            import java.util.function.Supplier;
            import org.springdoc.webflux.core.fn.SpringdocRouteBuilder;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            @Configuration
            public class UserItems {
              private final ItemHandler handler;
              public UserItems(ItemHandler handler) { this.handler = handler; }
              @Bean RouterFunction<ServerResponse> userItems() {
                return SpringdocRouteBuilder.route()
                    .nest(RequestPredicates.path("/users/{user}"), scoped())
                    .build();
              }
              Supplier<RouterFunction<ServerResponse>> scoped() {
                return () -> SpringdocRouteBuilder.route()
                    .GET("/items", handler::list, ops -> ops.operationId("userItems"))
                    .build();
              }
            }""",
    })
    found = declared(inventory)
    assert ("GET", "/users/{user}/items") in found
    assert ("GET", "/items") not in found            # the helper is read under the nest, not on its own
    assert not route_issues(inventory)


def test_router_method_with_no_route_the_reader_knows_is_reported():
    # route() of a builder the reader does not know (here a project's own wrapper): no rows, so an issue says why
    inventory = scan({
        "src/main/java/com/x/Dynamic.java": """
            package com.x;
            import static com.x.routing.DocumentedRoutes.route;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            @Configuration
            public class Dynamic {
              @Bean RouterFunction<ServerResponse> generated(ItemHandler handler) {
                return route().GET("/items", handler::list, "List items").build();
              }
              @Bean RouterFunction<ServerResponse> combined(RouterFunction<ServerResponse> first,
                                                            RouterFunction<ServerResponse> second) {
                return first.and(second);              // routes read where they are built: nothing to report
              }
            }""",
    })
    issues = route_issues(inventory)
    assert any("Dynamic.generated()" in detail for detail in issues)
    assert not any("Dynamic.combined()" in detail for detail in issues)
