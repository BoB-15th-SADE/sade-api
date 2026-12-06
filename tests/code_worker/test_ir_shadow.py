"""Stage 4 of the shared-IR refactor: the fact ledger, the shared calculators and the shadow comparison.

The new path runs in shadow mode only: with SADE_IR_SHADOW on, every IR fixture's output stays byte for byte the
recorded snapshot and the comparison finds no difference; off, no adapter records anything.
"""

import pytest

from sade_code_worker.scan.ir import enabled, enabled_adapters, policy
from sade_code_worker.scan.ir.facts import (PARTIAL, RESOLVED, UNRESOLVED, Call, ConfigRef, EnvRef, Ledger, Literal,
                                            Location, Mount, Param, Route, Unknown)
from sade_code_worker.scan.ir.links import Target, link_calls
from sade_code_worker.scan.ir.shadow import REPORTS, computed_apis
from sade_code_worker.scan.ir.values import resolve

from .ir_baseline_harness import BASELINE, scan

HERE = Location("app.js", 1)


# ---------- flag ----------

@pytest.mark.parametrize("value, expected", [
    ("", set()), ("express", {"express"}), ("node", {"express", "koa", "nestjs"}),
    ("all", {"express", "koa", "nestjs", "spring"}), (" Spring , express ", {"spring", "express"}), ("php", set()),
])
def test_the_flag_turns_adapters_on_one_by_one(monkeypatch, value, expected):
    monkeypatch.setenv("SADE_IR_SHADOW", value)
    assert enabled_adapters() == expected
    assert enabled("spring") == ("spring" in expected)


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

@pytest.mark.parametrize("name", ["express_shop", "nest_shop", "polyglot_shop", "spring_shop", "name_clash_shop"])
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
