"""Stage 4 of the shared-IR refactor: the fact ledger, the shared calculators and the shadow comparison.

The new path runs in shadow mode only: with SADE_IR_SHADOW on, every IR fixture's output stays byte for byte the
recorded snapshot and the comparison finds no difference; off, no adapter records anything.
"""

import pytest

from sade_code_worker.scan.ir import enabled, enabled_adapters, policy
from sade_code_worker.scan.ir.facts import (PARTIAL, RESOLVED, UNRESOLVED, Call, ConfigRef, EnvRef, Ledger, Literal,
                                            Location, Mount, Param, Route, Unknown)
from sade_code_worker.scan.ir.sinks import post_process
from sade_code_worker.scan.ir.links import Target, link_calls
from sade_code_worker.scan.ir.shadow import REPORTS, computed_apis
from sade_code_worker.scan.ir.values import resolve

from .ir_baseline_harness import BASELINE, files, scan

HERE = Location("app.js", 1)


# ---------- flag ----------

@pytest.mark.parametrize("value, expected", [
    ("", set()), ("express", {"express"}), ("node", {"express", "koa", "nestjs", "fastify", "nextjs"}),
    ("php", {"laravel", "symfony", "slim"}),
    ("all", {"express", "koa", "nestjs", "fastify", "nextjs", "spring", "laravel", "symfony", "slim"}),
    (" Spring , express ", {"spring", "express"}), ("python", set()),
])
def test_the_flag_turns_adapters_on_one_by_one(monkeypatch, value, expected):
    _outputs_off(monkeypatch)
    monkeypatch.setenv("SADE_IR_SHADOW", value)
    assert enabled_adapters() == expected
    assert enabled("spring") == ("spring" in expected)


def _outputs_off(monkeypatch) -> None:
    for language in ("node", "spring", "php"):
        monkeypatch.setenv(f"SADE_IR_OUTPUT_{language.upper()}", "0")


def test_an_output_flag_records_its_language_without_the_shadow_flag(monkeypatch):
    # stage 7: a switched language's adapters must record, or there is nothing to write
    from sade_code_worker.scan.ir import switched
    _outputs_off(monkeypatch)
    monkeypatch.delenv("SADE_IR_SHADOW", raising=False)
    monkeypatch.setenv("SADE_IR_OUTPUT_PHP", "on")
    assert enabled_adapters() == {"laravel", "symfony", "slim"}
    assert switched("php") and not switched("node")


# ---------- value calculator ----------

def test_a_deployment_value_wins_and_a_source_default_makes_the_value_partial():
    fragments = [EnvRef("API_PREFIX", "/v0"), Literal("/orders")]
    assert (resolve(fragments, {"env:API_PREFIX": "/v1"}).text, resolve(fragments, {"env:API_PREFIX": "/v1"}).state) \
        == ("/v1/orders", RESOLVED)
    fallback = resolve(fragments, {})
    assert (fallback.text, fallback.state) == ("/v0/orders", PARTIAL)


def test_a_declared_value_without_one_answer_or_an_unknown_part_leaves_the_value_unresolved():
    assert resolve([ConfigRef("feign.url")], {"feign.url": None}).state == UNRESOLVED
    assert resolve([ConfigRef("feign.url", "http://x")], {"feign.url": None}).text is None
    assert resolve([ConfigRef("missing")], {}).state == UNRESOLVED
    assert resolve([Literal("/a"), Unknown("computed")]).reasons == ["computed"]


def test_a_request_time_param_is_a_template_variable_only_once_the_url_path_has_begun():
    assert resolve([Literal("http://orders:8080/orders/"), Param("id")], url=True).text == \
        "http://orders:8080/orders/{id}"
    assert resolve([Param("host"), Literal("/orders")], url=True).state == UNRESOLVED
    assert resolve([Literal("/orders/"), Param("id")]).text == "/orders/{id}"


# ---------- path calculator ----------

def _express(ledger: Ledger, service="shop") -> None:
    ledger.frameworks.add("express")
    ledger.mount(Mount("root", service, None, "app", [], None, kind="root"))


def _route(ledger, router, method, path, line=1, syntax="express", framework="express"):
    return ledger.route(Route(f"{router}:{method}:{line}", framework, router, method, path, Location("app.js", line),
                              syntax=syntax))


def test_mounts_join_into_the_listed_path_and_an_env_prefix_resolves_from_config():
    ledger = Ledger()
    _express(ledger)
    ledger.mount(Mount("m", "shop", "app", "api", [EnvRef("PREFIX", "/api")], HERE, syntax="express"))
    _route(ledger, "api", "GET", [Literal("/orders/:id")])
    assert [(api["method"], api["path"]) for api in computed_apis(ledger)] == [("GET", "/api/orders/{id}")]
    ledger.config("shop", "env:PREFIX", "/v2")
    assert [api["path"] for api in computed_apis(ledger)] == ["/v2/orders/{id}"]


def test_a_context_path_joins_the_full_request_path_only():
    ledger = Ledger()
    ledger.frameworks.add("spring")
    ledger.mount(Mount("root", "member", None, "spring:member", [], None, kind="root"))
    ledger.mount(Mount("ctx", "member", None, "spring:member", [ConfigRef("server.context-path")], None,
                       kind="context-path"))
    ledger.config("member", "server.context-path", "/member")
    _route(ledger, "spring:member", "GET", [Literal("/api/members/{id}")], syntax="spring", framework="spring")
    api, = computed_apis(ledger)
    assert (api["path"], api["full_path"]) == ("/api/members/{id}", ["/member/api/members/{id}"])


def test_a_router_registered_as_a_route_handler_passes_on_only_matching_routes():
    ledger = Ledger()
    _express(ledger)
    ledger.mount(Mount("h", "shop", "app", "entries", [], HERE, kind="route-handler",
                       pattern={"path": "/entries*", "method": "get"}))
    _route(ledger, "entries", "GET", [Literal("/entries/:id")], line=1)
    _route(ledger, "entries", "POST", [Literal("/entries")], line=2)
    _route(ledger, "entries", "GET", [Literal("/other")], line=3)
    assert [(api["method"], api["path"]) for api in computed_apis(ledger)] == [("GET", "/entries/{id}")]


def test_an_unknown_mount_path_is_listed_only_by_a_framework_that_lists_unresolved_paths():
    for syntax, framework, listed in (("express", "express", []), ("spring", "spring", [None])):
        ledger = Ledger()
        ledger.mount(Mount("root", "svc", None, "app", [], None, kind="root"))
        ledger.mount(Mount("m", "svc", "app", "child", [Unknown("computed")], HERE, syntax=syntax))
        _route(ledger, "child", "GET", [Literal("/x")], syntax=syntax, framework=framework)
        assert [api["path"] for api in computed_apis(ledger)] == listed


def test_the_auth_judgement_is_carried_through_unchanged():
    ledger = Ledger()
    _express(ledger)
    route = _route(ledger, "app", "GET", [Literal("/me")])
    judgement = {"access": None, "auth_evidence": None}             # unknown stays unknown, never anonymous
    route.auth["app@"] = {"/me": judgement}
    api, = computed_apis(ledger)
    assert api["code"]["access"] is judgement


# ---------- link calculator ----------

def _call(service, url, method="GET", line=1):
    return Call(f"{service}:{line}", service, "node", Location("c.js", line), method, url)


def test_a_call_links_by_host_and_port_and_reaches_its_api():
    apis = [{"service": {"name": "orders"}, "method": "GET", "path": "/orders/{id}"}]
    targets = [Target("orders", {"orders"}, {8080}), Target("shop", {"shop"})]
    link, = link_calls([_call("shop", [Literal("http://orders:8080/orders/"), Param("id")])], targets, apis,
                       lambda _: {})
    assert (link.service, link.target_api) == ("orders", {"method": "GET", "path": "/orders/{id}"})
    wrong_port, = link_calls([_call("shop", [Literal("http://orders:9999/orders/1")])], targets, apis, lambda _: {})
    assert wrong_port.service is None


def test_a_call_to_its_own_service_is_dropped_only_when_another_candidate_remains_and_several_link_nothing():
    targets = [Target("a", {"api"}), Target("b", {"api"}), Target("c", {"api"})]
    own, = link_calls([_call("a", [Literal("http://api/x")])], targets[:2], [], lambda _: {})
    assert own.service == "b"
    several, = link_calls([_call("a", [Literal("http://api/x")])], targets, [], lambda _: {})
    assert several.service is None and several.ambiguous


# ---------- policy ----------

def test_the_wording_names_the_target_framework_and_keeps_the_spring_text():
    spring = [{"service": {"name": "s"}, "code": {}}]
    express = [{"service": {"name": "e"}, "code": {"framework": "express"}}]
    assert policy.wording(spring, "s").none == "No supported Spring MVC mapping matches the call"
    assert policy.wording(spring, "s").several == "Multiple Spring MVC mappings match the call"
    assert policy.wording(spring, "s").conditional == "Spring MVC mapping conditions cannot be confirmed from the call"
    assert policy.wording(express, "e").none == "No Express route matches the call"
    assert policy.wording(spring + [{"service": {"name": "s"}, "code": {"framework": "nestjs"}}], "s").several == \
        "Multiple API declarations match the call"
    assert policy.wording(express, "no-apis").none == "No API declaration matches the call"   # 결정 7: API 없는 서비스


def test_api_matching_reports_in_the_target_framework_words_and_keeps_its_issue_shape():
    from sade_code_worker.scan.api_matching import match_target_api
    slim = [{"service": {"name": "inventory"}, "method": "GET", "path": "/items/{id}", "code": {"framework": "slim"}}]
    spring = [{"service": {"name": "orders"}, "method": "GET", "path": "/orders", "code": {}}]
    assert match_target_api("POST", "/nowhere", slim, "inventory") == (None, "No Slim route matches the call")
    assert match_target_api("POST", "/nowhere", spring, "orders") ==         (None, "No supported Spring MVC mapping matches the call")
    assert match_target_api("GET", "/items/1", slim, "inventory") == ({"method": "GET", "path": "/items/{id}"}, None)


# ---------- shadow mode on the IR fixtures ----------

@pytest.mark.parametrize("name", ["express_shop", "nest_shop", "polyglot_shop", "spring_shop", "name_clash_shop",
                                  "link_rules_shop", "fastify_shop", "next_shop", "laravel_shop", "symfony_shop",
                                  "slim_shop"])
def test_shadow_mode_changes_no_output_and_finds_no_difference(monkeypatch, name):
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    import json
    text = json.dumps(scan(name), ensure_ascii=False, indent=1) + "\n"
    assert text == (BASELINE / "snapshots" / f"{name}.json").read_text(encoding="utf-8")
    assert REPORTS and all(report["diffs"] == [] for report in REPORTS)
    assert sum(report["routes"] for report in REPORTS) > 0


def test_a_call_the_existing_path_drops_is_kept_as_a_partial_fact(monkeypatch):
    monkeypatch.setenv("SADE_IR_SHADOW", "spring")
    REPORTS.clear()
    scan("spring_shop")
    report, = REPORTS
    assert report["kept_calls_the_existing_path_drops"]
    assert report["unresolved_calls"] >= len(report["kept_calls_the_existing_path_drops"])


def test_without_the_flag_no_adapter_records_anything(monkeypatch):
    monkeypatch.delenv("SADE_IR_SHADOW", raising=False)
    REPORTS.clear()
    scan("polyglot_shop")
    assert not REPORTS


# ---------- stage 5: link policies (decision 6) ----------

def test_the_target_rule_reads_the_port_a_spring_service_serves():
    spring = Target("orders", {"orders"}, framework="spring", config_ports={8080})   # server.port, no Compose port
    node = Target("users", {"users"}, framework="node")
    calls = [_call("shop", [Literal("http://orders/x")]), _call("shop", [Literal("http://orders:8080/x")], line=2),
             _call("shop", [Literal("http://users/x")], line=3)]
    assert [link.service for link in link_calls(calls, [spring, node], [], lambda _: {})] == [None, "orders", "users"]


def test_a_spring_target_is_matched_by_the_full_request_path_and_answers_with_its_own_path():
    apis = [{"service": {"name": "member"}, "method": "GET", "path": "/api/members/{id}",
             "full_path": ["/member/api/members/{id}"], "code": {}}]
    target = Target("member", {"member"}, {8081}, framework="spring")
    full, bare = link_calls([_call("shop", [Literal("http://member:8081/member/api/members/7")]),
                             _call("shop", [Literal("http://member:8081/api/members/7")], line=2)],
                            [target], apis, lambda _: {})
    assert full.target_api == {"method": "GET", "path": "/api/members/{id}"} and bare.target_api is None


def test_the_caller_rule_links_an_openfeign_name_without_an_api_and_a_property_key_only_through_one():
    def spring(url, hint=None, suffix="", key=None):
        return Call(f"shop:{url}", "shop", "spring", HERE, "GET", url, suffix=suffix, service_hint=hint,
                    property_key=key)
    apis = [{"service": {"name": "member-service"}, "method": "GET", "path": "/api/members/{id}", "code": {}}]
    target = Target("member-service", {"member-service"}, {8081}, framework="spring", compose="member")
    shop = Target("shop", {"shop"}, framework="spring", compose="shop")     # the caller Compose runs
    calls = [spring([ConfigRef("feign.url")], hint="member-service"),
             spring([ConfigRef("member.url")], suffix="/api/members/1", key="member.url"),
             spring([ConfigRef("member.url")], suffix="/nowhere", key="member.url")]
    # a caller Compose does not run reads no property key (the old Spring linker's _compose_for_module); the
    # OpenFeign name still links
    feign, by_key, _ = link_calls(calls, [target, Target("shop", {"shop"}, framework="spring")], apis, lambda _: {})
    assert feign.service == "member-service" and by_key.service is None
    feign, by_key, no_api = link_calls(calls, [target, shop], apis, lambda _: {})
    assert (feign.service, feign.basis, feign.target_api) == ("member-service", "service_name", None)
    assert (by_key.service, by_key.basis, by_key.target_api) == \
        ("member-service", "api_match", {"method": "GET", "path": "/api/members/{id}"})
    assert no_api.service is None


FEIGN_DEFAULT = '@FeignClient(name="target-service", url="${TARGET_URL:http://router:8765}")'
FEIGN_CONFIG_MISSING = ("  cloud:\n    openfeign:\n      client:\n        config:\n"
                        "          target-service:\n            url: ${MISSING_URL}\n")


@pytest.mark.parametrize("annotation, options, expected", [
    # X1: the placeholder default when the deployment does not set it, the Compose value when it does
    (FEIGN_DEFAULT, {}, "router"),
    (FEIGN_DEFAULT, {"compose_env": "    environment:\n      TARGET_URL: http://target:8081\n"}, "target"),
    # X2: a declared URL that does not resolve links nothing; the url placeholder is no property naming a service
    ('@FeignClient(name="target-service", url="${MISSING_URL}")', {}, None),
    ('@FeignClient(name="target-service")', {"caller_config": FEIGN_CONFIG_MISSING}, None),
])
def test_an_openfeign_declared_url_links_as_the_existing_output(monkeypatch, annotation, options, expected):
    from .test_scan_pipeline import _feign_url_flow
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    flow = _feign_url_flow(annotation, **options)
    edge = next(edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert (flow["nodes"][edge["to"]]["name"] if edge["to"] else None) == expected
    report, = REPORTS
    assert report["diffs"] == [] and report["stage5"]["links"] == []     # the new path links the same


def test_the_common_rule_reaches_only_names_of_the_callers_compose_networks(monkeypatch):
    # decision 6: the Spring rule for every framework. Existing output (linking.py, the Node rule) in the comments
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    scan("link_rules_shop")
    report, = REPORTS
    assert report["stage5"]["common"] == policy.COMMON_RULE == "spring"
    links = {row["call"]: (row["new"], row["reasons"]) for row in report["stage5"]["links"]}
    member = "members members/src/main/java/rules/members/MemberController.java"
    assert links == {
        # case 1 (alias order-api) links as the existing output does: not listed
        f"{member} 23 GET": ([("host", "order-svc", None)], []),           # OTel name, no address (existing: linked)
        "catalog catalog/src/app.js 9 GET": ([("ambiguous", "shop-api", None)], []),   # shared alias (existing: host)
        "reports reports/src/app.js 7 GET": ([("host", "orders", None)], []),           # other network (existing: linked)
        "batch batch/src/app.js 7 GET": ([("host", "members", None)], [                 # outside Compose (existing: linked)
            "the caller has no deployment information (not in Compose); services of that name: members"]),
    }


def test_stage5_links_a_call_the_existing_path_drops(monkeypatch):
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    scan("polyglot_shop")
    report, = REPORTS
    assert report["stage5"]["links"] == [{
        "call": "member-service member-service/src/main/java/poly/member/MemberController.java 17 GET",
        "existing": [], "new": [("service", "bff", "/api/carts/{id}")], "reasons": []}]


# ---------- stage 5: privacy sink post-processing ----------

_BEAN_CLIENTS = '''package x;
    import org.springframework.context.annotation.*;
    import org.springframework.web.client.RestClient;
    import org.springframework.boot.context.properties.ConfigurationProperties;
    @Configuration class Clients {
        @Bean RestClient catalogClient(RestClient.Builder builder, Settings settings) {
            return builder.baseUrl(settings.itemsUrl()).build();
        }
    }
    @ConfigurationProperties(prefix="target") record Settings(String itemsUrl) {}'''
_BEAN_CALLER = '''package x;
    import org.springframework.web.client.RestClient;
    @RestController class Caller {
        private final RestClient client;
        Caller(RestClient injected) { this.client = injected; }
        @GetMapping("/start/{id}") String start(@PathVariable String id) {
            return client.get().uri("/items/{id}", id).retrieve().body(String.class);
        }
    }'''
_PROXY_CLIENTS = '''package x;
    import org.springframework.context.annotation.*;
    import org.springframework.beans.factory.annotation.Value;
    import org.springframework.web.client.RestClient;
    import org.springframework.web.client.support.RestClientAdapter;
    import org.springframework.web.service.invoker.HttpServiceProxyFactory;
    @Configuration class Clients {
        @Bean Items items(@Value("${target.items-url}") String url) {
            RestClient client = RestClient.builder().baseUrl(url).build();
            var factory = HttpServiceProxyFactory.builderFor(RestClientAdapter.create(client)).build();
            return factory.createClient(Items.class);
        }
    }'''
_PROXY_CALLER = '''package x;
    import org.springframework.web.service.annotation.GetExchange;
    import org.springframework.web.bind.annotation.PathVariable;
    interface Items { @GetExchange("/items/{id}") String item(@PathVariable String id); }'''
_PROXY_USE = '''package x;
    @RestController class Use {
        private final Items items;
        Use(Items items) { this.items = items; }
        @GetMapping("/start/{id}") String start(@PathVariable String id) { return items.item(id); }
    }'''


@pytest.mark.parametrize("caller, extra, issue", [
    (_BEAN_CALLER, {"caller/src/main/java/x/Clients.java": _BEAN_CLIENTS}, "EDGE_UNRESOLVED"),
    (_PROXY_CALLER, {"caller/src/main/java/x/Clients.java": _PROXY_CLIENTS, "caller/src/main/java/x/Use.java": _PROXY_USE},
     "HTTP_CLIENT_UNRESOLVED"),
], ids=["restclient-bean", "http-service-proxy"])
def test_an_unresolved_base_of_a_client_bean_does_not_name_the_service_by_its_property_key(caller, extra, issue):
    """main (#142): a RestClient bean's or an HTTP service proxy's base read from a property (target.items-url) whose
    value is not known links to no service, though a word of the key (target) is a Compose service's name."""
    from .test_flow_target_matching import _scan, _services

    target = '''package x;
    @RestController class Target { @GetMapping("/items/{id}") String item(@PathVariable String id) { return id; } }'''
    files = _services(target, caller, {"caller/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
                                       "target/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
                                       **extra})
    files["caller/src/main/resources/application.properties"] += "target.items-url=${CATALOG_URL}\n"
    flow = _scan(files)["code_flow.json"]
    edge, = (edge for edge in flow["edges"] if edge["kind"] == "http_call")
    assert (edge["to"], edge["resolution"], edge.get("target_api")) == (None, "unresolved", None)
    assert [item["code"] for item in flow["scan"]["issues"]] == [issue]


def test_an_edge_the_ir_writes_keeps_nothing_of_its_old_link():
    """Review of #133: an address the IR writes drops the old target_candidates, a name or API match basis (code_flow:
    those are candidates) and the issues of the edge's old state, the analyzer's "destination unresolved" included."""
    from types import SimpleNamespace
    from sade_code_worker.scan.ir.links import Link
    from sade_code_worker.scan.ir.output import _rewrite

    call = Call("c1", "shop", "node", Location("a.js", 3, 10), "GET", [ConfigRef("ORDERS_URL")])
    edge = {"from": "service_shop", "to": "service_orders", "kind": "http_call", "resolution": "candidate",
            "basis": "service_name", "target_candidates": [{"to": "service_orders"}, {"to": "service_billing"}],
            "target_api": {"method": "GET", "path": "/x"}, "evidence": [{"file": "a.js", "line": 3}],
            "http_call": {"method": "GET", "path": "/orders/1"}}
    issues = [{"code": "HTTP_CLIENT_UNRESOLVED", "at": "/edges/0", "detail": "a"},
              {"code": "SERVICE_TARGET_AMBIGUOUS", "at": "/edges/0", "detail": "b"},
              {"code": "TARGET_API_UNRESOLVED", "at": "/edges/1/target_api", "detail": "another edge's"}]
    analysis = SimpleNamespace(nodes={"service_orders": {"kind": "service", "name": "orders"}}, flow_issues=issues)
    link = Link(call, "http://orders:8080/orders/1", "orders", 8080, "/orders/1",
                reasons=["the caller has no deployment information (not in Compose)"])
    assert _rewrite(analysis, 0, edge, link)
    assert "target_candidates" not in edge and "target_api" not in edge
    assert (edge["resolution"], edge["basis"]) == ("resolved", "configured_address")
    assert [issue["code"] for issue in issues] == ["TARGET_API_UNRESOLVED", "SERVICE_TARGET_UNVERIFIED"]


def test_a_sink_whose_target_the_ir_changes_does_not_keep_the_old_path():
    """Review of #133: a filled sink with no path of its own does not keep the old target's path."""
    from types import SimpleNamespace
    from sade_code_worker.scan.ir.links import Link
    from sade_code_worker.scan.ir.output import _sinks

    # the service is known, the request path is not (a path the analyzer could not read)
    call = Call("c1", "shop", "spring", Location("a.js", 1, 10), "POST", [ConfigRef("billing.url")])
    links = [Link(call, None, None, None, None, service="billing", basis="api_match")]
    sink = {"kind": "http", "file": "a.js", "line": 1, "target": "billing-host", "method": "POST", "path": "/old"}
    _sinks(SimpleNamespace(privacy_flows={"flows": [{"sink": sink}]}, apis=[]), links)
    assert sink["target"] == "billing" and "path" not in sink


def test_a_sink_is_filled_only_from_the_one_call_fact_on_its_line():
    def call(line, start, url):
        return Call(f"c{start}", "shop", "node", Location("a.js", line, start), "GET", [Literal(url)])
    targets = [Target("orders", {"orders"}), Target("one", {"api"}), Target("two", {"api"})]
    links = link_calls([call(1, 10, "http://orders/p"), call(2, 20, "http://orders/p"), call(2, 30, "http://orders/q"),
                        call(3, 40, "http://api/p")], targets, [], lambda _: {})
    sink = lambda line: {"sink": {"kind": "http", "file": "a.js", "line": line, "target": "orders-host",
                                  "method": "GET", "path": "/p"}}
    report = post_process([sink(1), sink(1), sink(2), sink(3), sink(4)], links)
    assert report.filled == [{"sink": "http a.js:1", "before": {"target": "orders-host", "method": "GET", "path": "/p"},
                              "after": {"target": "orders", "method": "GET", "path": "/p"}}]
    assert report.not_filled == [{"sink": "http a.js:3", "before": {"target": "orders-host", "method": "GET",
                                                                    "path": "/p"},
                                  "reason": "several services match the address"}]
    assert (report.kept_several_calls, report.kept_no_call, report.unchanged) == (1, 1, 0)


def test_a_node_sink_to_a_php_service_takes_the_linked_service_name(monkeypatch):
    # the PHP service is named by OTEL_SERVICE_NAME, the Node.js code calls its Compose key: the existing sink keeps the
    # host, the edge and the post-processed sink name the service
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    found = files("polyglot_shop")
    found["docker-compose.yml"] = found["docker-compose.yml"].replace(
        "  billing:\n    build: ./billing\n",
        "  billing:\n    build: ./billing\n    environment:\n      OTEL_SERVICE_NAME: billing-api\n")
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    scan_snapshot(SourceSnapshot("fixture/poly", "https://github.com/fixture/poly", "f" * 40, None, found,
                                 php_paths=frozenset(p for p in found if p.endswith((".php", "composer.json")))), "x")
    report, = REPORTS
    assert report["stage5"]["sinks"]["filled"] == [{
        "sink": "http bff/src/app.js:15", "before": {"target": "billing", "method": "POST", "path": "/api/invoices"},
        "after": {"target": "billing-api", "method": "POST", "path": "/api/invoices"}}]


@pytest.mark.parametrize("adapters, processed, no_call", [("all", 2, 0), ("express,koa,nestjs,spring", 1, 1)])
def test_a_php_sink_in_a_mixed_scan_is_post_processed_once_the_php_adapter_records_its_call(monkeypatch, adapters,
                                                                                              processed, no_call):
    # stage 6: the Laravel billing service calls the Node.js bff; without the PHP adapter its sink has no Call fact
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    found = files("polyglot_shop")
    key = "billing/app/Http/Controllers/InvoiceController.php"
    found[key] = found[key].replace(
        "use Illuminate\\Http\\Request;", "use Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Http;").replace(
        "        return ['email' => $request->input('email')];",
        "        $email = $request->input('email');\n"
        "        Http::post('http://bff:3000/api/checkout', ['email' => $email]);\n        return ['ok' => true];")
    monkeypatch.setenv("SADE_IR_SHADOW", adapters)
    _outputs_off(monkeypatch)
    REPORTS.clear()
    output = scan_snapshot(SourceSnapshot("fixture/poly", "https://github.com/fixture/poly", "f" * 40, None, found,
                                          php_paths=frozenset(p for p in found if p.endswith((".php", "composer.json")))),
                           "x")
    sinks = [flow["sink"] for flow in output["code_flow.json"]["privacy_flows"]["flows"]
             if flow["sink"].get("kind") == "http"]
    assert {"target": "bff", "method": "POST", "path": "/api/checkout", "file": key, "line": 17}.items() <= sinks[-1].items()
    report, = REPORTS
    assert report["diffs"] == []
    assert report["stage5"]["sinks"] == {"filled": [], "not_filled": [], "unchanged": processed,
                                         "kept_no_call": no_call, "kept_several_calls": 0}


def test_a_transcribed_row_without_a_path_is_listed_with_a_null_path(monkeypatch):
    # stage 6: an analyzer that lists a route it cannot compute (Laravel Route::get($uri, ...)) hands it over as it is
    from sade_code_worker.scan.ir.listed import record_listed_route
    monkeypatch.setenv("SADE_IR_SHADOW", "laravel")
    ledger = Ledger()
    for path in ("/orders/{id}", None):
        record_listed_route(ledger, {"service": {"name": "shop"}, "method": "GET", "path": path,
                                     "code": {"file": "routes/api.php", "line": 3, "framework": "laravel",
                                              "access": [], "auth_evidence": None}}, "listed")
    assert [(api["path"], api["code"]["access"]) for api in computed_apis(ledger)] == [
        ("/orders/{id}", {"access": [], "auth_evidence": None}), (None, {"access": [], "auth_evidence": None})]


def test_a_sink_to_a_spring_service_names_its_inventory_row_not_the_full_request_path(monkeypatch):
    # decision 6: matched by the full request path (context-path /member), shown as the service and its own path; the
    # existing sink shows the full request path, so this changes when the output switches (stage 7)
    monkeypatch.setenv("SADE_IR_SHADOW", "all")
    REPORTS.clear()
    scan("spring_shop")
    report, = REPORTS
    assert report["stage5"]["sinks"]["filled"] == [{
        "sink": "register order-service/src/main/java/shop/order/OrderController.java:24",
        "before": {"target": "member-service", "method": "POST", "path": "/member/api/members"},
        "after": {"target": "member-service", "method": "POST", "path": "/api/members"}}]


def test_shadow_mode_off_imports_no_ir_module(monkeypatch):
    # off, a scan pays nothing for the IR: only the flag reader and the wording policy (used by the output) load
    import subprocess
    import sys
    monkeypatch.delenv("SADE_IR_SHADOW", raising=False)
    code = ("import sys\nfrom code_worker.ir_baseline_harness import scan\n"
            "for name in ('spring_shop', 'express_shop', 'polyglot_shop'):\n    scan(name)\n"
            "print(sorted(m for m in sys.modules if m.startswith('sade_code_worker.scan.ir') or m.endswith('ir_facts')))")
    from pathlib import Path
    tests = Path(__file__).resolve().parents[1]
    import os
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(tests), *sys.path]),
           **{f"SADE_IR_OUTPUT_{language}": "0" for language in ("NODE", "SPRING", "PHP")}}
    out = subprocess.run([sys.executable, "-c", code], check=True, capture_output=True, text=True, env=env,
                         cwd=tests.parent).stdout
    assert out.strip() == "['sade_code_worker.scan.ir', 'sade_code_worker.scan.ir.policy']"


# ---------- stage 7: the output switch ----------

def _http_rows(name):
    flow = scan(name)["code_flow.json"]
    nodes = flow["nodes"]
    return {((nodes.get(edge["from"]) or {}).get("name"), edge["evidence"][0]["line"],
             (nodes.get(edge["to"]) or {}).get("kind"), (edge.get("target_api") or {}).get("path"))
            for edge in flow["edges"] if edge["kind"] == "http_call"}, flow["scan"]["issues"]


def test_the_node_switch_rewrites_only_the_listed_links(monkeypatch):
    # EXPECTED_CHANGES N1-N3 (link_rules_shop): Compose-less caller and OTel name lose the service link, the shared name
    # stays an address with SERVICE_TARGET_AMBIGUOUS; every other edge stays as it was
    from sade_code_worker.scan.ir.output import OUTPUT_REPORTS
    _outputs_off(monkeypatch)
    monkeypatch.delenv("SADE_IR_SHADOW", raising=False)
    before, old_issues = _http_rows("link_rules_shop")
    monkeypatch.setenv("SADE_IR_OUTPUT_NODE", "1")
    OUTPUT_REPORTS.clear()
    after, new_issues = _http_rows("link_rules_shop")
    assert before - after == {("batch", 7, "service", "/members/{id}"), ("reports", 7, "service", "/orders/{id}")}
    assert after - before == {("batch", 7, "http_endpoint", None), ("reports", 7, "http_endpoint", None)}
    added = [issue for issue in new_issues if issue not in old_issues]
    assert sorted((issue["code"], issue["detail"]) for issue in added) == [
        ("SERVICE_TARGET_AMBIGUOUS", "Multiple services match the HTTP address host shop-api"),
        # decision 5 (stage 7 review): the Compose-less caller keeps why the service of that name is not linked
        ("SERVICE_TARGET_UNVERIFIED",
         "the caller has no deployment information (not in Compose); services of that name: members")]
    report, = OUTPUT_REPORTS
    assert report["not_applied"] == [] and report["added"] == [] and len(report["rewritten"]) == 3


def test_a_rewritten_address_keeps_the_analyzers_node_id(monkeypatch):
    # http_<caller folder>_<scheme>_<host>_<port>, as node/edges.py, php and the Spring analyzer name it: one node per
    # caller folder and address, never merged across folders
    _outputs_off(monkeypatch)
    monkeypatch.setenv("SADE_IR_OUTPUT_NODE", "1")
    monkeypatch.setenv("SADE_IR_OUTPUT_SPRING", "1")
    flow = scan("link_rules_shop")["code_flow.json"]
    assert sorted(key for key, node in flow["nodes"].items() if node["kind"] == "http_endpoint") == [
        "http_batch_http_members_8081", "http_catalog_http_shop_api_3000", "http_members_http_order_svc_8080",
        "http_reports_http_orders_8080"]


def test_a_call_the_existing_spring_path_drops_gets_its_edge(monkeypatch):
    # EXPECTED_CHANGES S1/S2: a RestTemplate URL built from an @Value field; the edge starts at the caller's service
    # node and keeps the entry API the analyzer saw
    _outputs_off(monkeypatch)
    monkeypatch.setenv("SADE_IR_OUTPUT_SPRING", "1")
    flow = scan("polyglot_shop")["code_flow.json"]
    edge, = [edge for edge in flow["edges"] if edge["evidence"][0]["file"].endswith("MemberController.java")
             and edge["evidence"][0]["line"] == 17]
    assert flow["nodes"][edge["from"]]["name"] == "member-service"
    assert flow["nodes"][edge["to"]]["name"] == "bff" and edge["target_api"] == {"method": "GET", "path": "/api/carts/{id}"}
    assert edge["resolution"] == "resolved" and "entry_api" in edge
    flow = scan("spring_shop")["code_flow.json"]
    edge, = [edge for edge in flow["edges"] if edge["evidence"][0]["line"] == 25]
    assert edge["to"] == "http_order_service_https_pay_example_com" and edge["basis"] == "configured_address"
    assert edge["entry_api"] == {"method": "POST", "path": "/api/orders"} and edge["http_call"]["method"] == "POST"


MEMBER = "member-service/src/main/java/poly/member/MemberController.java"


def _member_variant(monkeypatch, body: str):
    """polyglot_shop with MemberController's handlers replaced; the Spring output switched, shadow on for the IR count."""
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    from sade_code_worker.scan.ir.output import OUTPUT_REPORTS
    found = files("polyglot_shop")
    source = found[MEMBER]
    found[MEMBER] = source[:source.index("    @GetMapping")] + body + "}\n"
    _outputs_off(monkeypatch)
    monkeypatch.setenv("SADE_IR_OUTPUT_SPRING", "1")
    monkeypatch.setenv("SADE_IR_SHADOW", "spring")
    REPORTS.clear()
    OUTPUT_REPORTS.clear()
    artifacts = scan_snapshot(SourceSnapshot("fixture/poly", "https://github.com/fixture/poly", "f" * 40, None, found,
                                             php_paths=frozenset(p for p in found if p.endswith((".php", "composer.json")))),
                              "x")
    return artifacts["code_flow.json"], REPORTS[-1], OUTPUT_REPORTS[-1]


def _member_edges(flow, line):
    return [edge for edge in flow["edges"] if edge["kind"] == "http_call" and edge["evidence"][0]["file"] == MEMBER
            and edge["evidence"][0]["line"] == line]


def test_a_dropped_helper_call_shared_by_two_apis_keeps_an_edge_for_each(monkeypatch):
    # review 1: /first and /second call one helper whose RestTemplate URL is not a literal; one Call per API reaches
    # the output, so neither API loses its edge
    flow, shadow, report = _member_variant(monkeypatch, (
        "    @GetMapping(\"/first\")\n"
        "    public String first() { return cart(); }\n\n"
        "    @GetMapping(\"/second\")\n"
        "    public String second() { return cart(); }\n\n"
        "    private String cart() {\n"
        "        return restTemplate.getForObject(bffUrl + \"/api/carts/1\", String.class);\n"
        "    }\n"))
    edges = _member_edges(flow, 22)
    assert sorted(edge["entry_api"]["path"] for edge in edges) == ["/members/first", "/members/second"]
    assert all(flow["nodes"][edge["to"]]["name"] == "bff"
               and edge["target_api"] == {"method": "GET", "path": "/api/carts/{id}"} for edge in edges)
    assert len(shadow["kept_calls_the_existing_path_drops"]) == 2 and len(report["added"]) == 2


def test_two_dropped_calls_on_one_line_are_each_written(monkeypatch):
    # review 2: two GETs on one line are two Calls (start byte) and two new edges, each with its API
    flow, shadow, report = _member_variant(monkeypatch, (
        "    @GetMapping(\"/{id}\")\n"
        "    public String get(@PathVariable Long id) {\n"
        "        return restTemplate.getForObject(bffUrl + \"/api/carts/\" + id, String.class) + "
        "restTemplate.getForObject(bffUrl + \"/api/carts/\" + id, String.class);\n"
        "    }\n"))
    edges = _member_edges(flow, 17)
    assert len(shadow["kept_calls_the_existing_path_drops"]) == 2
    assert len(edges) == 2 and len(report["added"]) == 2 and report["not_applied"] == []
    assert all(edge["entry_api"] == {"method": "GET", "path": "/members/{id}"} for edge in edges)


def test_a_failing_switch_keeps_the_existing_output(monkeypatch):
    from sade_code_worker.scan.ir import output
    _outputs_off(monkeypatch)
    expected, _ = _http_rows("link_rules_shop")
    monkeypatch.setenv("SADE_IR_OUTPUT_NODE", "1")
    monkeypatch.setattr(output, "_rewrite", lambda *args: 1 / 0)
    assert _http_rows("link_rules_shop")[0] == expected


def test_a_link_by_service_name_is_written_as_a_candidate():
    # docs/contracts/code_flow.json: basis api_match or service_name -> resolution candidate (OpenFeign name=, as the
    # Spring analyzer writes it)
    from types import SimpleNamespace
    from sade_code_worker.scan.ir.links import Link
    from sade_code_worker.scan.ir.output import _rewrite
    analysis = SimpleNamespace(nodes={"service_a": {"kind": "service", "name": "a"},
                                      "service_b": {"kind": "service", "name": "b"}}, flow_issues=[])
    edge = {"from": "service_a", "to": None, "kind": "http_call", "resolution": "unresolved",
            "http_call": {"method": "GET", "path": "/x"}}
    call = Call("a:A.java:3", "a", "spring", Location("A.java", 3), "GET", [Literal("/x")])
    for basis in ("service_name", "api_match", "configured_address"):
        link = Link(call, None, None, None, "/x", service="b", target_api={"method": "GET", "path": "/x"}, basis=basis)
        assert _rewrite(analysis, 0, edge, link)
        assert (edge["to"], edge["basis"], edge["resolution"]) == (
            "service_b", basis, "resolved" if basis == "configured_address" else "candidate")
