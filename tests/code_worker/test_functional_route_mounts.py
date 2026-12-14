"""WebFlux functional routes: springdoc's SpringdocRouteBuilder (imported statically, with and without operation
consumers), nests whose routes come from a helper method, and prefixes project code adds where it mounts the routers
of a family of beans (`nest(path("/base/" + e.key()), e.routes())`, directly or grouped in a Map)."""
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


MODULE = """
    package com.x.api;
    import org.springframework.web.reactive.function.server.*;
    public interface Module {
      RouterFunction<ServerResponse> routes();
      default Version version() { return Version.parse("core.example/v1"); }
    }"""
VERSION = """
    package com.x.api;
    import org.springframework.util.Assert;
    import org.springframework.util.StringUtils;
    public record Version(String group, String name) {
      @Override public String toString() { return StringUtils.hasText(group) ? group + "/" + name : name; }
      public static Version parse(String text) {
        Assert.hasText(text, "version must not be blank");
        var parts = text.split("/");
        return switch (parts.length) {
          case 1 -> new Version("", text);
          case 2 -> new Version(parts[0], parts[1]);
          default -> throw new IllegalArgumentException(text);
        };
      }
    }"""
NAMES = """
    package com.x.api;
    public enum Names {
      ;
      public static final String GROUP = "billing.example";
      public static final String VERSION = "v2";
    }"""
REGISTRY = """
    package com.x;
    import java.util.*;
    import org.springdoc.webflux.core.fn.SpringdocRouteBuilder;
    import org.springframework.web.reactive.function.server.*;
    import com.x.api.*;
    public class ModuleRegistry {
      private final Map<Version, List<RouterFunction<ServerResponse>>> groups = new HashMap<>();
      public ModuleRegistry add(Module module) {
        groups.computeIfAbsent(module.version(), v -> new LinkedList<>()).add(module.routes());
        return this;
      }
      public RouterFunction<ServerResponse> build() {
        SpringdocRouteBuilder builder = SpringdocRouteBuilder.route();
        groups.forEach((version, routers) -> builder.nest(
            RequestPredicates.path("/svc/" + version),
            () -> routers.stream().reduce(RouterFunction::and).orElse(null)));
        return builder.build();
      }
    }"""
WIRING = """
    package com.x;
    import org.springframework.context.ApplicationContext;
    import org.springframework.context.annotation.*;
    import org.springframework.web.reactive.function.server.*;
    import com.x.api.Module;
    @Configuration
    public class Wiring {
      @Bean RouterFunction<ServerResponse> modules(ApplicationContext context) {
        var registry = new ModuleRegistry();
        context.getBeansOfType(Module.class).values().forEach(registry::add);
        return registry.build();
      }
    }"""


def module(name, version_method, path, handler="list", imports=""):
    return f"""
        package com.x;
        import static org.springframework.web.reactive.function.server.RouterFunctions.route;
        import org.springframework.web.reactive.function.server.*;
        import com.x.api.*;
        {imports}
        @org.springframework.stereotype.Component
        public class {name} implements Module {{
          private final ItemHandler handler;
          public {name}(ItemHandler handler) {{ this.handler = handler; }}
          @Override public RouterFunction<ServerResponse> routes() {{
            return route().GET("{path}", handler::{handler}).build();
          }}
          {version_method}
        }}"""


def test_prefix_of_beans_grouped_and_mounted_by_a_registry():
    inventory = scan({
        "src/main/java/com/x/api/Module.java": MODULE,
        "src/main/java/com/x/api/Version.java": VERSION,
        "src/main/java/com/x/api/Names.java": NAMES,
        "src/main/java/com/x/ModuleRegistry.java": REGISTRY,
        "src/main/java/com/x/Wiring.java": WIRING,
        # the interface default
        "src/main/java/com/x/CoreModule.java": module("CoreModule", "", "/items"),
        # a value object built from literals, and one parsed from constants of an enum holder
        "src/main/java/com/x/BillingModule.java": module(
            "BillingModule", '@Override public Version version() { return new Version("billing.example", "v1"); }',
            "/invoices", "read"),
        "src/main/java/com/x/LedgerModule.java": module(
            "LedgerModule", '@Override public Version version() { return Version.parse(Names.GROUP + "/" + Names.VERSION); }',
            "/ledgers", "create", "import com.x.api.Names;"),
        # known only at run time: kept without the prefix and reported
        "src/main/java/com/x/PluginModule.java": module(
            "PluginModule", '@Override public Version version() { return Version.parse(System.getenv("PLUGIN_API")); }',
            "/plugins", "remove"),
    })
    found = declared(inventory)
    assert {("GET", "/svc/core.example/v1/items"), ("GET", "/svc/billing.example/v1/invoices"),
            ("GET", "/svc/billing.example/v2/ledgers"), ("GET", "/plugins")} <= set(found)
    assert not {("GET", "/items"), ("GET", "/invoices"), ("GET", "/ledgers")} & set(found)
    mount = found[("GET", "/svc/core.example/v1/items")]["code"]["registration"]["mount"]
    assert mount["prefix"] == "/svc/core.example/v1"
    assert mount["file"] == "src/main/java/com/x/ModuleRegistry.java" and mount["line"] == 15
    assert mount["collected"] == [{"file": "src/main/java/com/x/ModuleRegistry.java", "line": 10}]
    assert mount["value"] == {"method": "CoreModule.version", "file": "src/main/java/com/x/api/Module.java", "line": 6}
    assert found[("GET", "/svc/billing.example/v1/invoices")]["code"]["registration"]["mount"]["value"]["file"] == \
        "src/main/java/com/x/BillingModule.java"
    unresolved = found[("GET", "/plugins")]["code"]["registration"]["mount"]
    assert unresolved["prefix"] is None and "getenv" in unresolved["unresolved"]
    issues = route_issues(inventory)
    assert any("PluginModule.routes()" in detail and "PluginModule.version()" in detail for detail in issues)
    assert not any("ModuleRegistry.build()" in detail or "Wiring.modules()" in detail for detail in issues)


def test_prefix_of_beans_mounted_one_by_one():
    inventory = scan({
        "src/main/java/com/x/api/Feature.java": """
            package com.x.api;
            import org.springframework.web.reactive.function.server.*;
            public interface Feature {
              String BASE = "/features/";
              RouterFunction<ServerResponse> router();
              String slug();
            }""",
        "src/main/java/com/x/Mounting.java": """
            package com.x;
            import java.util.List;
            import org.springframework.context.annotation.*;
            import org.springframework.web.reactive.function.server.*;
            import com.x.api.Feature;
            @Configuration
            public class Mounting {
              @Bean RouterFunction<ServerResponse> features(List<Feature> features) {
                RouterFunction<ServerResponse> all = request -> reactor.core.publisher.Mono.empty();
                for (Feature feature : features) {
                  all = all.and(RouterFunctions.nest(RequestPredicates.path(Feature.BASE + feature.slug()),
                                                     feature.router()));
                }
                return all;
              }
            }""",
        "src/main/java/com/x/Search.java": """
            package com.x;
            import org.springframework.web.reactive.function.server.*;
            import com.x.api.Feature;
            @org.springframework.stereotype.Component
            public class Search implements Feature {
              private static final String SLUG = "search";
              private final ItemHandler handler;
              public Search(ItemHandler handler) { this.handler = handler; }
              public String slug() { return SLUG; }
              public RouterFunction<ServerResponse> router() {
                return RouterFunctions.route().GET("/query", handler::list).build();
              }
            }""",
    })
    found = declared(inventory)
    assert ("GET", "/features/search/query") in found and ("GET", "/query") not in found
    mount = found[("GET", "/features/search/query")]["code"]["registration"]["mount"]
    assert mount["prefix"] == "/features/search" and mount["expression"] == "Feature.BASE + feature.slug()"
    assert "collected" not in mount


def test_routes_not_mounted_by_project_code_keep_their_path():
    # an interface that hands out routes, with no code that mounts them under a prefix: nothing changes
    inventory = scan({
        "src/main/java/com/x/api/Module.java": MODULE,
        "src/main/java/com/x/api/Version.java": VERSION,
        "src/main/java/com/x/CoreModule.java": module("CoreModule", "", "/items"),
    })
    found = declared(inventory)
    assert ("GET", "/items") in found and "mount" not in found[("GET", "/items")]["code"]["registration"]
