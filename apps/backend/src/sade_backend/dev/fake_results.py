"""Fake Mapper results for development. Never runs on its own.

    uv run python -m sade_backend.dev.fake_results              # uses SADE_DATABASE_URL
    uv run python -m sade_backend.dev.fake_results --database-url postgresql://...

Writes one completed run (default `fake-run-0001`): result_inventory.json rows (4 services, 22 APIs) and one
result_flow.json graph. Re-running replaces that run. The new run becomes the latest; other runs stay but lose
`is_latest`. The run records the current ops.settings version, so /status starts with fresh results.
"""

import argparse
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg

from sade_common import db

DEFAULT_RUN_ID = "fake-run-0001"
FINISHED_AT = datetime(2026, 11, 6, 0, 30, tzinfo=UTC)
_NOW = datetime(2026, 11, 6, 0, 0, tzinfo=UTC)

# hosts: server names from log_flow, no port (result_inventory.json sade.hosts, 11-06 v1.2).
SERVICES: dict[str, dict[str, Any]] = {
    "api-gateway": {"sources": {"code": True, "spec": False, "log": True}, "hosts": ["pc1"]},
    "user-service": {"sources": {"code": True, "spec": True, "log": True}, "hosts": ["pc2"]},
    "order-service": {"sources": {"code": True, "spec": False, "log": True}, "hosts": ["pc2", "pc3"]},
    "payment-service": {"sources": {"code": True, "spec": True, "log": False}, "hosts": []},
}

# External exposure (mapping_rules.md 11장) per service, before per-API overrides:
# - api-gateway routes /api/users/** to user-service and /api/payments/** to payment-service (code route edges).
# - Clients call api-gateway and, skipping it, order-service. Client IPs include public ones.
# - No per-API source IPs yet, so logged APIs take the service-level value (`log_service`).
_EXPOSURE = {
    "user-service": {"reachable": True, "gateway_bypass": False, "from": ["code_route"]},
    "order-service": {"reachable": False, "gateway_bypass": True, "from": []},
    "payment-service": {"reachable": True, "gateway_bypass": False, "from": ["code_route", "spec_servers"]},
}


# Base URLs (mapping_rules.md 12장, v1.6) per service, before per-API overrides:
# - user-service: two domains. The settings one is always there; the logged one only on called APIs.
# - order-service: Clients call it directly by IP, so no domain (`[]`).
# - payment-service: the gateway route's Host condition.
_BASE_URLS = {
    "user-service": [{"url": "https://api.shop.com", "from": "settings", "calls": None},
                     {"url": "api.shop.co.kr", "from": "log", "calls": "api"}],
    "order-service": [],
    "payment-service": [{"url": "https://pay.shop.com", "from": "code_route", "calls": None}],
}


def auth_summary_of(code: str, spec: str) -> str:
    """mapping_rules.md 7장 `access.auth_summary` (v1.6)."""
    known = {v for v in (code, spec) if v != "unknown"}
    if len(known) == 2:
        return "mismatch"
    return {"declared": "required", "not_declared": "none"}.get(next(iter(known), ""), "unknown")


def _base_urls(service: str, calls: int) -> list[dict[str, Any]]:
    out = []
    for entry in _BASE_URLS[service]:
        if entry["calls"] == "api":
            if calls:
                out.append({**entry, "calls": calls})
        else:
            out.append(dict(entry))
    return out


def external_of(exposure: str, reachable: bool | None) -> str:
    """mapping_rules.md 11장 `external` (v1.4)."""
    if exposure in ("public", "partner") or reachable is True:
        return "public"
    if exposure == "internal" and reachable is False:
        return "none"
    return "unknown"


def api_key(service: str, method: str, path: str) -> str:
    path_key = "".join("{}" if seg.startswith("{") else seg for seg in _split_path(path))
    return f"{service}:{method}:{path_key}"


def _sources(spec: str) -> dict[str, bool]:
    return {name: name in spec.split("+") for name in ("code", "spec", "log")}


def field(
    direction: str,
    part: str,
    path: list[str],
    type_: str,
    *,
    labels: tuple[str, ...] = (),
    seen_in: str = "code+spec",
    status_code: str | None = None,
) -> dict[str, Any]:
    name = ""
    for seg in path:
        name += "[]" if seg == "[]" else (f".{seg}" if name else seg)
    return {
        "direction": direction,
        "part": part,
        "field_path": path,
        "name": name,
        "type": type_,
        "status_code": status_code if direction == "response" else None,
        "mime_type": "application/json" if part == "body" else None,
        "sensitive": {"labels": list(labels), "field_matched": bool(labels), "value_matched": False},
        "in": _sources(seen_in),
        "sensitive_from": _sources("code" if labels else ""),
    }


def _code(service: str, handler: str, line: int, auth: str, db_table: str | None) -> dict[str, Any]:
    cls = handler.split(".")[0]
    file = f"{service}/src/main/java/com/example/{cls}.java"
    access = {
        "declared": [{"name": "PreAuthorize", "arguments": ["hasRole('USER')"], "source": {"file": file, "line": line - 1}}],
        "not_declared": [],
        "unknown": None,
    }[auth]
    db_access = []
    if db_table:
        db_access.append(
            {
                "database": f"db:{service.split('-')[0]}-db",
                "system": "postgresql",
                "operation": "read",
                "tables": [{"name": db_table, "schema": "public"}],
                "entity_type": db_table.rstrip("s").title(),
                "repository_call": {"type_name": f"{db_table.rstrip('s').title()}Repository", "method_name": "findAll"},
                "resolution": "resolved",
                "evidence": [{"file": file, "line": line + 3, "handler": handler}],
            }
        )
    return {
        "scan_id": "scan-fake-0001",
        "repo": "BoB-15th-SADE/fake-shop",
        "commit": "a1b2c3d4e5f6",
        "url": f"https://github.com/BoB-15th-SADE/fake-shop/blob/a1b2c3d4e5f6/{file}#L{line}",
        "file": file,
        "line": line,
        "handler": handler,
        "access": access,
        "db_access": db_access,
    }


def api(
    service: str,
    method: str,
    path: str,
    *,
    status: str,
    sources: str,
    calls: int = 0,
    minutes_ago: int | None = None,
    reason: str | None = None,
    labels: tuple[str, ...] = (),
    sensitive_state: str = "analyzed",
    auth_code: str = "unknown",
    auth_spec: str = "unknown",
    mismatch: list[dict[str, str]] | None = None,
    fields: list[dict[str, Any]] | None = None,
    handler: str | None = None,
    db_table: str | None = None,
    summary: str | None = None,
    status_counts: dict[str, int] | None = None,
    exposure: str | None = None,
    reachable: bool | None | str = "service",
    exposure_from: list[str] | None = None,
    base_urls: list[dict[str, Any]] | None = None,
    external_paths: list[dict[str, str]] = (),
) -> dict[str, Any]:
    """One `sade.apis` element (result_inventory.json names). Exposure defaults come from `_EXPOSURE`."""
    src = _sources(sources)
    if reason is None:
        reason = "ok" if calls else ("not_called" if SERVICES[service]["sources"]["log"] else "no_logs_for_service")
    last_seen = _NOW - timedelta(minutes=minutes_ago) if calls and minutes_ago is not None else None
    first_seen = last_seen - timedelta(days=6) if last_seen else None
    path_key = "".join("{}" if seg.startswith("{") else seg for seg in _split_path(path))
    rule = _EXPOSURE[service]
    if exposure is None:
        exposure = "public" if calls else "unknown"
    if exposure_from is None:
        exposure_from = (["log_service"] if calls else []) + rule["from"]
    if reachable == "service":
        reachable = rule["reachable"]
    auth = {"spec": auth_spec if src["spec"] else "unknown", "code": auth_code if src["code"] else "unknown", "log": "unknown"}
    return {
        "sade.api_key": api_key(service, method, path),
        "sade.service": service,
        "http.request.method": method,
        "sade.path_template": path,
        "sade.path_key": path_key,
        "sade.summary": summary,
        "sade.sources": src,
        "sade.status": status,
        "sade.hosts": SERVICES[service]["hosts"],
        "sade.external": external_of(exposure, reachable),
        "sade.exposure": exposure,
        "sade.reachable": reachable,
        "sade.gateway_bypass": rule["gateway_bypass"],
        "sade.exposure_from": exposure_from,
        "sade.base_urls": _base_urls(service, calls) if base_urls is None else base_urls,
        "sade.external_paths": list(external_paths),
        "sade.access": {"auth": auth, "auth_summary": auth_summary_of(auth["code"], auth["spec"]), "scope": None},
        "sade.mismatch": mismatch,
        "sade.sensitive_labels": sorted(set(labels)),
        "sade.sensitive_state": sensitive_state,
        "sade.fields": fields or [],
        "sade.code": _code(service, handler or "ApiController.handle", 40, auth_code, db_table) if src["code"] else None,
        "sade.usage": {
            "calls": calls,
            "first_seen": first_seen.isoformat() if first_seen else None,
            "last_seen": last_seen.isoformat() if last_seen else None,
            "status_counts": status_counts if status_counts is not None else ({"200": calls} if calls else {}),
            "reason": reason,
        },
    }


def _split_path(path: str) -> list[str]:
    out, buf = [], ""
    for ch in path:
        if ch == "{":
            out.append(buf)
            buf = "{"
        elif ch == "}":
            out.append(buf + "}")
            buf = ""
        else:
            buf += ch
    out.append(buf)
    return [s for s in out if s]


def fake_apis() -> list[dict[str, Any]]:
    """22 APIs covering every status, sensitive_state, usage.reason, auth value, mismatch [] / null / list and method *."""
    u, o, p = "user-service", "order-service", "payment-service"
    email = field("response", "body", ["email"], "str", labels=("email",), seen_in="code+spec+log")
    phone = field("response", "body", ["phone"], "str", labels=("phone",), seen_in="code+spec+log")
    return [
        # user-service: code, customer spec, logs
        api(u, "GET", "/api/users", status="documented", sources="code+spec+log", calls=1520, minutes_ago=2,
            auth_code="declared", auth_spec="declared", mismatch=[], handler="UserController.list", db_table="users",
            summary="List users", external_paths=[{"path": "/v1/users", "from": "code_route"}],
            fields=[field("request", "query", ["page"], "int", seen_in="code+spec+log"),
                    field("response", "body", ["items", "[]", "id"], "int", seen_in="code+spec+log", status_code="200")]),
        api(u, "GET", "/api/users/{userId}", status="documented", sources="code+spec+log", calls=980, minutes_ago=5,
            labels=("email", "phone"), auth_code="declared", auth_spec="declared", handler="UserController.get",
            db_table="users", summary="Get one user",
            external_paths=[{"path": "/v1/users/{}", "from": "log"}, {"path": "/v1/users/{userId}", "from": "code_route"}],
            mismatch=[{"direction": "response", "part": "body", "name": "phoneNumber", "field_path": ["phoneNumber"],
                       "status_code": "200", "mime_type": "application/json", "kind": "not_in_spec"}],
            fields=[field("request", "path", ["userId"], "int", seen_in="code+spec+log"), email, phone,
                    field("response", "body", ["phoneNumber"], "str", seen_in="code", status_code="200")]),
        api(u, "POST", "/api/users", status="documented", sources="code+spec+log", calls=120, minutes_ago=30,
            labels=("email", "password"), auth_code="not_declared", auth_spec="declared", mismatch=[],
            handler="UserController.create", summary="Create a user",
            fields=[field("request", "body", ["email"], "str", labels=("email",)),
                    field("request", "body", ["password"], "str", labels=("password",))]),
        api(u, "PUT", "/api/users/{userId}", status="documented", sources="code+spec+log", calls=120, minutes_ago=30,
            labels=("email",), auth_code="declared", auth_spec="declared", mismatch=[], handler="UserController.update",
            fields=[field("request", "body", ["email"], "str", labels=("email",))]),
        api(u, "DELETE", "/api/users/{userId}", status="documented", sources="code+spec", auth_code="declared",
            auth_spec="declared", mismatch=[], handler="UserController.delete", summary="Delete a user"),
        api(u, "GET", "/api/users/{userId}/addresses", status="not_in_spec", sources="code+log", calls=120,
            minutes_ago=45, labels=("address",), auth_code="declared", handler="AddressController.list",
            fields=[field("response", "body", ["[]", "street"], "str", labels=("address",), seen_in="code+log", status_code="200")]),
        api(u, "GET", "/api/users/search", status="not_in_spec", sources="code", auth_code="not_declared",
            handler="UserController.search",
            fields=[field("request", "query", ["name"], "str", seen_in="code")]),
        api(u, "POST", "/api/users/login", status="documented", sources="code+spec+log", calls=640, minutes_ago=1,
            labels=("password",), auth_code="not_declared", auth_spec="not_declared", mismatch=[],
            handler="AuthController.login", summary="Log in",
            fields=[field("request", "body", ["password"], "str", labels=("password",), seen_in="code+spec+log")]),
        # not under the gateway's /api/users/** route, and only internal callers in the logs
        api(u, "GET", "/internal/debug/users", status="shadow", sources="log", calls=45, minutes_ago=90,
            sensitive_state="value_unavailable", exposure="internal", reachable=False, exposure_from=["log_service"],
            base_urls=[]),
        api(u, "GET", "/api/users/export", status="shadow", sources="log", calls=12, minutes_ago=300,
            sensitive_state="value_unavailable", status_counts={"403": 12}),
        # order-service: code and logs, no customer spec
        api(o, "GET", "/api/orders", status="unknown", sources="code+log", calls=2300, minutes_ago=2,
            auth_code="declared", handler="OrderController.list", db_table="orders", summary="List orders (generated)"),
        api(o, "POST", "/api/orders", status="unknown", sources="code+log", calls=870, minutes_ago=3,
            labels=("card_number",), auth_code="declared", handler="OrderController.create", db_table="orders",
            fields=[field("request", "body", ["payment", "cardNumber"], "str", labels=("card_number",), seen_in="code+log")]),
        api(o, "GET", "/api/orders/{orderId}", status="unknown", sources="code+log", calls=120, minutes_ago=45,
            labels=("address", "phone"), auth_code="unknown", handler="OrderController.get", db_table="orders",
            fields=[field("response", "body", ["shipping", "address"], "str", labels=("address",), seen_in="code+log", status_code="200"),
                    field("response", "body", ["shipping", "phone"], "str", labels=("phone",), seen_in="code+log", status_code="200")]),
        api(o, "PATCH", "/api/orders/{orderId}/status", status="unknown", sources="code", auth_code="declared",
            handler="OrderController.updateStatus"),
        # called only from the partner range (per-API source IPs)
        api(o, "*", "/api/orders/webhook", status="unknown", sources="code+log", calls=58, minutes_ago=20,
            auth_code="not_declared", handler="WebhookController.receive", exposure="partner", exposure_from=["log_ip"],
            base_urls=[{"url": "https://partner-api.shop.com", "from": "log", "calls": 58}]),
        api(o, "GET", "/api/orders/legacy", status="shadow", sources="log", calls=33, minutes_ago=600,
            sensitive_state="value_unavailable"),
        api(o, "GET", "/api/orders/{}/receipt", status="shadow", sources="log", calls=120, minutes_ago=45,
            sensitive_state="value_unavailable"),
        api(o, "GET", "/wp-admin", status="unknown", sources="log", calls=7, minutes_ago=1200,
            sensitive_state="value_unavailable", status_counts={"404": 7}),
        # payment-service: code and customer spec, no logs; sensitive analysis not run yet
        api(p, "POST", "/api/payments", status="documented", sources="code+spec", sensitive_state="not_analyzed",
            auth_code="declared", auth_spec="declared", mismatch=None, handler="PaymentController.pay",
            summary="Pay for an order", external_paths=[{"path": "/pay/api/payments", "from": "settings_gateway"}]),
        api(p, "GET", "/api/payments/{paymentId}", status="documented", sources="code+spec",
            sensitive_state="not_analyzed", auth_code="declared", auth_spec="not_declared", handler="PaymentController.get"),
        api(p, "POST", "/api/payments/{paymentId}/refund", status="not_in_spec", sources="code",
            labels=("account_number",), auth_code="declared", handler="PaymentController.refund",
            fields=[field("request", "body", ["refundAccount"], "str", labels=("account_number",), seen_in="code")]),
        # `x-internal: true` in the customer spec, and outside the gateway route conditions
        api(p, "GET", "/api/payments/health", status="documented", sources="spec", sensitive_state="analyzed",
            auth_spec="not_declared", summary="Health check", reachable=False, exposure_from=["spec_x_internal"],
            base_urls=[]),
    ]


def fake_services() -> list[dict[str, Any]]:
    return [{"sade.service": name, "sources": s["sources"], "hosts": s["hosts"]} for name, s in SERVICES.items()]


def _node(id_: str, type_: str, label: str, sources: str, *, hosts=(), ips=(), system=None, sensitive=False,
          exposed=False, bypass=False):
    return {
        "id": id_, "type": type_, "label": label, "sources": _sources(sources), "hosts": list(hosts),
        "ips": list(ips), "system": system, "sensitive": sensitive, "exposed": exposed, "bypass": bypass,
    }


def _edge(
    source: str, target: str, kind: str, code: str | None, observed: bool, count: int = 0, *,
    apis: list[dict[str, Any]] = (), tables: list[dict[str, Any]] = (), labels: tuple[str, ...] = (),
) -> dict[str, Any]:
    assert code is not None or observed, "an edge needs code or log evidence"
    assert kind != "database" or not apis, "database edges carry tables, not apis"
    assert kind == "database" or not (tables or labels), "only database edges carry tables and labels"
    return {
        "id": f"{source}->{target}#{kind}", "source": source, "target": target, "kind": kind,
        "code": code, "observed": observed, "count": count if observed else 0,
        "apis": list(apis), "tables": list(tables), "labels": sorted(labels), "labels_estimated": kind == "database",
    }


def _call(from_api: str | None, to_api: str | None, request=(), response=(), *, estimated=False) -> dict[str, Any]:
    return {
        "from_api": from_api, "to_api": to_api, "request_labels": sorted(request),
        "response_labels": sorted(response), "estimated": estimated,
    }


def _table(name: str, operation: str | None, by_api: list[str], schema: str | None = "public") -> dict[str, Any]:
    return {"name": name, "schema": schema, "operation": operation, "by_api": by_api}


def fake_flow() -> dict[str, Any]:
    """result_flow.json for the fake run (mapping_rules.md 9장).

    Chain: client:clients -> order -> payment -> ext:api.pg-gateway.example:443 (3 steps; also via gateway, 3).
    Gateway: clients -> api-gateway -route-> user, payment. order-service is called by clients directly (bypass).
    Cycle: order -> payment -> order. Edges cover kind http, route, database; code resolved, candidate, null;
    observed true and false (never code null with observed false). All three layers are filled.
    `apis` cover a known caller, a route (no caller), an estimated external target and log-only edges ([]).
    """
    apis = fake_apis()
    sensitive = {a["sade.service"] for a in apis if a["sade.sensitive_labels"]}
    bypass = {a["sade.service"] for a in apis if a["sade.gateway_bypass"] is True}
    svc = {name: f"svc:{name}" for name in SERVICES}
    gw, u, o, p = svc["api-gateway"], svc["user-service"], svc["order-service"], svc["payment-service"]
    us, os_, ps = "user-service", "order-service", "payment-service"
    client = "client:clients"
    pg, geo = "ext:api.pg-gateway.example:443", "ext:geo.example.com"
    user_db, order_db = "db:postgresql/user-db:5432/users", "db:postgresql/order-db:5432/orders"
    pay_db, cache = "db:scan-fake-0001/n-payment-db", "db:log/order-service/redis/order-cache:6379"

    def src(name: str) -> str:
        return "+".join(k for k, v in SERVICES[name]["sources"].items() if v)

    nodes = [
        *(
            _node(svc[n], "service", n, src(n), hosts=SERVICES[n]["hosts"], sensitive=n in sensitive,
                  bypass=n in bypass)
            for n in SERVICES
        ),
        _node(client, "clients", "Clients", "log", ips=["203.0.113.10", "198.51.100.7", "10.0.3.21"]),
        _node(user_db, "database", "users", "code+log", system="postgresql"),
        _node(order_db, "database", "orders", "code+log", system="postgresql"),
        _node(pay_db, "database", "payment-db.internal", "code", system="postgresql"),
        _node(cache, "database", "order-cache:6379", "log", system="redis"),
        _node(pg, "external", "api.pg-gateway.example:443", "code"),
        _node(geo, "external", "geo.example.com", "log"),
    ]
    user_get = api_key(us, "GET", "/api/users/{userId}")
    order_get, order_post = api_key(os_, "GET", "/api/orders/{orderId}"), api_key(os_, "POST", "/api/orders")
    pay, refund = api_key(ps, "POST", "/api/payments"), api_key(ps, "POST", "/api/payments/{paymentId}/refund")
    edges = [
        _edge(client, gw, "http", None, True, 3200),
        _edge(client, o, "http", None, True, 2400),  # skips the gateway
        _edge(gw, u, "route", "resolved", True, 3200, apis=[
            _call(None, user_get, response=("email", "phone")),
            _call(None, api_key(us, "POST", "/api/users/login"), request=("password",)),
        ]),
        _edge(gw, p, "route", "candidate", False, apis=[_call(None, pay), _call(None, refund, request=("account_number",))]),
        _edge(u, o, "http", "resolved", True, 410, apis=[_call(user_get, order_get, response=("address", "phone"))]),
        _edge(o, p, "http", "candidate", True, 870, apis=[_call(order_post, pay)]),
        # payment callback: closes the cycle, payment has no logs
        _edge(p, o, "http", "resolved", False, apis=[_call(pay, api_key(os_, "PATCH", "/api/orders/{orderId}/status"))]),
        # external target: no fields known there, so the caller's request labels, estimated
        _edge(p, pg, "http", "resolved", False, apis=[_call(refund, None, request=("account_number",), estimated=True)]),
        _edge(u, user_db, "database", "resolved", True, 1500,
              tables=[_table("users", "read", [api_key(us, "GET", "/api/users"), user_get])], labels=("email", "phone")),
        _edge(o, order_db, "database", "resolved", True, 2300,
              tables=[_table("orders", "read_write", [api_key(os_, "GET", "/api/orders"), order_post, order_get])],
              labels=("address", "card_number", "phone")),
        _edge(p, pay_db, "database", "resolved", False),
        _edge(o, cache, "database", None, True, 640),
        _edge(o, geo, "http", None, True, 95),
    ]
    # exposed: an API with external = public, or an edge from Clients (mapping_rules.md 9장 끝)
    exposed = {svc[a["sade.service"]] for a in apis if a["sade.external"] == "public"}
    exposed |= {e["target"] for e in edges if e["source"] == client}
    for n in nodes:
        n["exposed"] = n["id"] in exposed
    layers: dict[str, dict[str, list[str]]] = {}
    for name, keep in (("code", lambda e: e["code"] is not None), ("log", lambda e: e["observed"])):
        chosen = [e for e in edges if keep(e)]
        ends = {i for e in chosen for i in (e["source"], e["target"])}
        layers[name] = {"nodes": [n["id"] for n in nodes if n["id"] in ends], "edges": [e["id"] for e in chosen]}
    layers["spec"] = {"nodes": [svc[n] for n in SERVICES if SERVICES[n]["sources"]["spec"]], "edges": []}
    return {
        "nodes": nodes,
        "edges": edges,
        "unresolved": [{"from": o, "kind": "http", "count": 2}, {"from": gw, "kind": "route", "count": 1}],
        "layers": layers,
    }


def inventory_row(run_id: str, payload: dict[str, Any]) -> tuple[Any, ...]:
    """result.inventory columns, copied out of the payload the way the Mapper does."""
    usage = payload["sade.usage"]
    return (
        run_id,
        payload["sade.api_key"],
        payload["sade.service"],
        payload["http.request.method"],
        payload["sade.path_template"],
        payload["sade.status"],
        bool(payload["sade.sensitive_labels"]),
        usage["calls"],
        usage["last_seen"],
        payload["sade.external"],
        payload["sade.exposure"],
        payload["sade.reachable"],
        payload["sade.gateway_bypass"],
        payload["sade.access"]["auth_summary"],
        len(payload["sade.sensitive_labels"]),
        payload["sade.base_urls"][0]["url"] if payload["sade.base_urls"] else None,
        json.dumps(payload),
    )


def insert_run(
    conn: psycopg.Connection,
    run_id: str,
    apis: list[dict[str, Any]],
    services: list[dict[str, Any]],
    *,
    latest: bool,
    finished_at: datetime = FINISHED_AT,
    flow: dict[str, Any] | None = None,
    settings_version: int | None = None,
) -> None:
    """Replace run `run_id` with these rows. Caller owns the transaction."""
    conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))
    if latest:
        conn.execute("UPDATE result.run SET is_latest = false WHERE is_latest")
    conn.execute(
        "INSERT INTO result.run (run_id, inputs, settings_version, status, is_latest, started_at, finished_at)"
        " VALUES (%s, '{}'::jsonb, %s, 'done', %s, %s, %s)",
        (
            run_id,
            str(settings_version) if settings_version is not None else None,
            latest,
            finished_at - timedelta(minutes=2),
            finished_at,
        ),
    )
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO result.inventory (run_id, api_key, service, method, path_template, status, has_sensitive,"
            " calls, last_seen, external, exposure, reachable, gateway_bypass, auth_summary, sensitive_count, base_url,"
            " payload)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
            [inventory_row(run_id, a) for a in apis],
        )
        cur.executemany(
            "INSERT INTO result.service (run_id, service, payload) VALUES (%s, %s, %s::jsonb)",
            [(run_id, s["sade.service"], json.dumps(s)) for s in services],
        )
    conn.execute(
        "INSERT INTO result.flow (run_id, payload) VALUES (%s, %s::jsonb)",
        (run_id, json.dumps({"sade.run_id": run_id, **(flow if flow is not None else fake_flow())})),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database-url", default=os.environ.get("SADE_DATABASE_URL"))
    parser.add_argument("--run-id", default=DEFAULT_RUN_ID)
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("set SADE_DATABASE_URL or pass --database-url")
    apis = fake_apis()
    flow = fake_flow()
    with db.connect(args.database_url) as conn, conn.transaction():
        has_settings = conn.execute("SELECT to_regclass('ops.settings')").fetchone()[0] is not None
        version = conn.execute("SELECT max(version) FROM ops.settings").fetchone()[0] if has_settings else None
        insert_run(conn, args.run_id, apis, fake_services(), latest=True, flow=flow, settings_version=version)
    print(
        f"run {args.run_id}: {len(SERVICES)} services, {len(apis)} APIs,"
        f" flow {len(flow['nodes'])} nodes / {len(flow['edges'])} edges (latest)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
