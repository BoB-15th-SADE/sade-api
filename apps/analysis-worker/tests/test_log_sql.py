"""log_analysis/run.py queries on a real ClickHouse (the rules live in SQL, so they are tested there).

Skipped unless SADE_TEST_CLICKHOUSE_URL is set, e.g. against a running stack:
  SADE_TEST_CLICKHOUSE_URL=http://clickhouse:8123 CLICKHOUSE_USER=sade CLICKHOUSE_PASSWORD=... uv run pytest tests/test_log_sql.py
A database sade_sqltest_<pid> is made from db/clickhouse/migrations and dropped afterwards. All values are made up.
"""
import dataclasses
import json
import os
import pathlib
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import pytest

from sade_common import clickhouse, settings
from sade_analysis_worker.log_analysis import access_observations, aggregate, run

URL = os.environ.get("SADE_TEST_CLICKHOUSE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="SADE_TEST_CLICKHOUSE_URL is not set")
MIGRATIONS = pathlib.Path(__file__).parents[3] / "db" / "clickhouse" / "migrations"
DB = f"sade_sqltest_{os.getpid()}_test"
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")


def _row(**fields) -> dict:
    return {"@timestamp": NOW, **fields}


ROWS = [
    # A. Istio: the ingress gateway and frontend's sidecar log the same span; the destination is the virtual host.
    _row(**{"service.name": "istio-ingressgateway", "network.direction": "ingress", "destination.address": "shop.example.com",
            "trace.id": "t1", "span.id": "s1", "http.request.method": "GET", "url.path": "/product/1",
            "network.forwarded_ip": "203.0.113.7", "client.ip": "10.0.0.1"}),
    _row(**{"service.name": "frontend", "network.direction": "ingress", "destination.address": "shop.example.com",
            "trace.id": "t1", "span.id": "s1", "http.request.method": "GET", "url.path": "/product/1", "client.ip": "10.0.0.1"}),
    _row(**{"service.name": "frontend", "network.direction": "egress", "destination.address": "catalog", "destination.port": 3550,
            "trace.id": "t1", "span.id": "c1", "parent.id": "s1", "http.request.method": "POST", "url.path": "/Catalog/Get"}),
    _row(**{"service.name": "catalog", "network.direction": "ingress", "destination.address": "catalog",
            "trace.id": "t1", "span.id": "c1", "parent.id": "s1", "http.request.method": "POST", "url.path": "/Catalog/Get",
            "client.ip": "10.0.0.2"}),
    # ... and a request frontend answered alone (no calls below the span): decided from the pair seen in t1.
    _row(**{"service.name": "istio-ingressgateway", "network.direction": "ingress", "destination.address": "shop.example.com",
            "trace.id": "t2", "span.id": "s2", "http.request.method": "GET", "url.path": "/about",
            "network.forwarded_ip": "198.51.100.9"}),
    _row(**{"service.name": "frontend", "network.direction": "ingress", "destination.address": "shop.example.com",
            "trace.id": "t2", "span.id": "s2", "http.request.method": "GET", "url.path": "/about"}),
    # B. nginx with no service.type in front of order, which logs too: the same request counted once, under order.
    _row(**{"service.name": "nginx", "network.direction": "ingress", "destination.address": "order:8080",
            "http.request.id": "r1", "http.request.method": "GET", "url.path": "/api/orders/5", "client.ip": "203.0.113.20"}),
    _row(**{"service.name": "order", "network.direction": "ingress", "http.request.id": "r1",
            "http.request.method": "GET", "url.path": "/orders/5", "client.ip": "10.0.0.3"}),
    # C. Database calls without a database port; an HTTP call to a payment gateway named pg-api is not one.
    _row(**{"service.name": "order", "network.direction": "egress", "destination.address": "cart-db"}),
    _row(**{"service.name": "order", "network.direction": "egress", "destination.address": "ledger",
            "event.category": "database", "http.request.method": "POST", "url.path": "/sql"}),
    _row(**{"service.name": "order", "network.direction": "egress", "destination.address": "pg-api",
            "http.request.method": "POST", "url.path": "/v1/payments"}),
    # E. An application log line of catalog that only carries the trace: not a request, so not a first request.
    _row(**{"service.name": "catalog", "trace.id": "t9", "span.id": "a9"}),
    # D. A worker that logs host.name only.
    _row(**{"host.name": "worker-1", "network.direction": "ingress", "http.request.method": "POST", "url.path": "/jobs",
            "client.ip": "10.0.0.4"}),
    # F. nginx named by its upstream's IP; the same request in cart's own log names that IP.
    _row(**{"service.name": "nginx-edge", "network.direction": "ingress", "destination.address": "10.0.3.7:8080",
            "http.request.id": "r2", "http.request.method": "GET", "url.path": "/api/carts/9", "client.ip": "198.51.100.30"}),
    _row(**{"service.name": "cart", "network.direction": "ingress", "http.request.id": "r2",
            "http.request.method": "GET", "url.path": "/carts/9", "client.ip": "10.0.0.6"}),
    # G. Two pods of one Deployment that log host.name only.
    _row(**{"host.name": "orders-7d9f8b6c4-x2kqp", "http.request.method": "GET", "url.path": "/orders/list"}),
    _row(**{"host.name": "orders-7d9f8b6c4-bm5zt", "http.request.method": "GET", "url.path": "/orders/list"}),
    # H. A scanner's probe nobody answered, a static file, a CONNECT; I. a short product id.
    _row(**{"service.name": "frontend", "http.request.method": "GET", "url.path": "/.env", "http.response.status_code": 404}),
    _row(**{"service.name": "frontend", "http.request.method": "GET", "url.path": "/static/app.js", "http.response.status_code": 200}),
    _row(**{"service.name": "frontend", "http.request.method": "CONNECT", "url.path": "shop.example.com:443"}),
    _row(**{"service.name": "frontend", "http.request.method": "GET", "url.path": "/product/0PUK6V6EV0",
            "http.response.status_code": 200}),
    # J. a legacy JSP login (POST → 302) and a download under /api/: APIs, not a probe or a file.
    _row(**{"service.name": "legacy", "http.request.method": "POST", "url.path": "/member/login.jsp",
            "http.response.status_code": 302}),
    _row(**{"service.name": "legacy", "http.request.method": "GET", "url.path": "/api/export/users.txt",
            "http.response.status_code": 200}),
    # L. Issue #169, rows as normalize writes them from traceparent. shop's parent span is a browser's that no log has;
    # media's parent span is shop's, and shop logged the call with the trace but no span.
    _row(**{"service.name": "shop", "network.direction": "ingress", "trace.id": "t20", "parent.id": "b20",
            "http.request.method": "GET", "url.path": "/home", "client.ip": "198.51.100.40"}),
    _row(**{"service.name": "shop", "network.direction": "egress", "destination.address": "media", "trace.id": "t20",
            "http.request.method": "GET", "url.path": "/media/1"}),
    _row(**{"service.name": "media", "network.direction": "ingress", "trace.id": "t20", "parent.id": "p20",
            "http.request.method": "GET", "url.path": "/media/1", "client.ip": "10.0.0.8"}),
] + [
    # K. 21 short customer IDs no ID pattern catches: one API by their number.
    _row(**{"service.name": "billing", "http.request.method": "GET", "url.path": f"/v1/customers/cus_Nffr{i:02d}eUfNVHib",
            "http.response.status_code": 200}) for i in range(21)
]


@pytest.fixture(scope="module")
def stack():
    if urlsplit(URL).hostname not in ("127.0.0.1", "localhost", "::1") or not re.fullmatch(r"sade_sqltest_\d+_test", DB):
        raise RuntimeError("Refusing non-loopback or non-test ClickHouse target")
    env = {"SADE_DATABASE_URL": "postgresql://unused@localhost/unused", "SADE_CLICKHOUSE_URL": URL, "CLICKHOUSE_DB": DB}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    server = dataclasses.replace(settings.load(), clickhouse_db="default")  # the test database does not exist yet
    clickhouse.execute(f"CREATE DATABASE IF NOT EXISTS {DB}", cfg=server)
    try:
        for path in sorted(MIGRATIONS.glob("*.sql")):
            text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("--"))
            for statement in re.sub(r"\bsade\.(log\w*)", rf"{DB}.\1", text).split(";"):
                if statement.strip():
                    clickhouse.execute(statement)
        lines = "\n".join(json.dumps({**r, "content_hash": str(i)}) for i, r in enumerate(ROWS))
        clickhouse.execute(f"INSERT INTO logs FORMAT JSONEachRow\n{lines}")
        run.refresh()
        yield
    finally:
        clickhouse.execute(f"DROP DATABASE IF EXISTS {DB}", cfg=server)
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _inventory():
    raw = clickhouse.query(run.INVENTORY)
    prefixes = aggregate.gateway_prefixes(clickhouse.query(run.PAIRS))
    kept = aggregate.choose_rows(raw, prefixes)
    rules = aggregate.learn_id_rules((r["service"], r["method"], aggregate.path_template(r["path"])) for r in kept)
    doc = aggregate.inventory("j", {"from": "", "to": ""}, kept, aggregate.label_rows(kept),
                              aggregate.client_ips(raw, prefixes, rules), rules)
    return {a["sade.api_key"]: a for a in doc["sade.apis"]}


def _flow():
    entries = clickhouse.query(run.ENTRIES)
    for row in entries:
        row["has_parent"], row["has_trace"] = bool(int(row["has_parent"])), bool(int(row["has_trace"]))
    doc = aggregate.flow("j", {"from": "", "to": ""}, clickhouse.query(run.HOSTS), clickhouse.query(run.EGRESS),
                         clickhouse.query(run.SPANS), entries, clickhouse.query(run.GATEWAY_LINES), clickhouse.query(run.SERVICE_TYPES))
    return doc, {(c["from"], c["to"]): c for c in doc["sade.calls"]}


def test_inventory_owners(stack):
    apis = _inventory()
    # Preserve probe and file requests for the mapper. CONNECT is excluded; the two pods share a service.
    assert set(apis) == {"frontend:GET:/product/{}", "frontend:GET:/about", "catalog:POST:/Catalog/Get",
                         "order:GET:/orders/{}", "worker-1:POST:/jobs", "pg-api:POST:/v1/payments",
                         "cart:GET:/carts/{}", "orders:GET:/orders/list", "legacy:POST:/member/login.jsp",
                         "legacy:GET:/api/export/users.txt", "billing:GET:/v1/customers/{}",
                         "shop:GET:/home", "media:GET:/media/{}", "frontend:GET:/.env", "frontend:GET:/static/app.js"}
    assert apis["frontend:GET:/.env"]["sade.status_counts"] == {"404": 1}
    assert apis["frontend:GET:/static/app.js"]["sade.status_counts"] == {"200": 1}
    assert apis["billing:GET:/v1/customers/{}"]["sade.calls"] == 21
    assert apis["billing:GET:/v1/customers/{}"]["sade.id_examples"] == [f"cus_Nffr{i:02d}eUfNVHib" for i in range(3)]
    assert apis["order:GET:/orders/{}"]["sade.calls"] == 1  # nginx's copy of r1 is the same request
    assert apis["cart:GET:/carts/{}"]["sade.calls"] == 1  # nginx-edge's copy, named by its upstream's IP
    # istio's copy of the span is the same request; /product/0PUK6V6EV0 is the same API as /product/1
    assert apis["frontend:GET:/product/{}"]["sade.calls"] == 2
    assert apis["orders:GET:/orders/list"]["sade.calls"] == 2


def test_ingress_checkpoint_matches_full_inventory_and_flow(stack):
    from sade_analysis_worker.log_analysis import incremental, priority_evidence

    clickhouse.execute("CREATE TABLE checkpoint_logs AS logs")

    def query(sql, params=None):
        return clickhouse.query(sql.replace("FROM logs ", "FROM checkpoint_logs "), params)

    def insert(i, **overrides):
        event = {"@timestamp": f"{NOW[:19]}.{i:03}", "content_hash": f"hash-{i}",
                 "service.name": "store", "service.type": "fastapi", "host.name": "host1",
                 "http.request.id": f"r{i}", "network.direction": "ingress", "http.request.method": "GET",
                 "url.path": f"/orders/{i}", "http.route": "/orders/{id}", "http.response.status_code": 200,
                 "client.ip": "192.0.2.5", "sade.detections": ["email"], "sade.auth": "credential",
                 "deployment.environment.name": "test", "service.version": "v2.3.0", "log.source": "csv", **overrides}
        clickhouse.execute("INSERT INTO checkpoint_logs FORMAT JSONEachRow\n" + json.dumps(event))

    def inventory(rows):
        ips = aggregate.client_ips(rows)
        doc = aggregate.inventory("job", window, rows, aggregate.label_rows(rows), ips)
        priority_evidence.attach(doc, rows, {}, set(), ips)
        return doc

    checkpoint = incremental.Checkpoint()
    insert(1)
    assert checkpoint.collect(query, run._INGRESS_GUARD, 1)
    insert(3)
    insert(4, **{"client.ip": "", "host.name": "host2", "http.response.status_code": 404})
    for count in (3, 4, 11):
        snapshot = checkpoint.collect(query, run._INGRESS_LARGE_GUARD, count)
        assert snapshot and snapshot.n == count
        bounds = query(run.WINDOW)[0]
        window = {"from": aggregate.iso_utc(bounds["first"]), "to": aggregate.iso_utc(bounds["last"])}
        full = query(run.inventory_sql(include_priority=True, routes=True, access=True, auth=True))
        assert inventory(snapshot.inventory_rows()) == inventory(full)
        assert snapshot.route_observations() == [
            {**r, "log_entries": int(r["log_entries"])} for r in query(run.ROUTE_OBSERVATIONS)]
        hosts, types, entries = snapshot.flow_rows()
        assert aggregate.flow("job", window, hosts, [], [], entries, [], types) == aggregate.flow(
            "job", window, query(run.HOSTS), [], [], query(run.ENTRIES), [], query(run.SERVICE_TYPES))
        if count == 3:
            insert(2)  # late arrival must invalidate the prefix
        elif count == 4:
            insert(5, **{"service.version": "v2.4.0"})
            insert(6, **{"service.name": "store-7d9f8b6c4-x2kqp"})
            insert(7, **{"service.version": "invalid version"})
            insert(8, **{"deployment.environment.name": "invalid environment"})
            insert(9, **{"http.route": "/orders/invalid!"})
            insert(10, **{"http.route": "", "url.path": "/orders/{id}"})
            insert(11, **{"http.response.status_code": 405})
    insert(12, **{"http.request.id": "r3"})
    assert checkpoint.collect(query, run._INGRESS_LARGE_GUARD, 12) is None
    assert checkpoint.collect(query, run._INGRESS_GUARD, 12) is None
    assert checkpoint.collect(clickhouse.query, run._INGRESS_GUARD, int(clickhouse.query(run.WINDOW)[0]["n"])) is None


def test_inventory_source_ips_include_what_the_proxy_saw(stack):
    apis = _inventory()
    assert apis["frontend:GET:/product/{}"]["sade.client_ips"]["ips"] == ["10.0.0.1", "203.0.113.7"]
    assert apis["cart:GET:/carts/{}"]["sade.client_ips"]["ips"] == ["10.0.0.6", "198.51.100.30"]
    assert apis["order:GET:/orders/{}"]["sade.client_ips"]["ips"] == ["10.0.0.3", "203.0.113.20"]
    assert apis["frontend:GET:/about"]["sade.client_ips"]["ips"] == ["198.51.100.9"]  # only the proxy saw it
    assert "sade.client_ips" not in apis["catalog:POST:/Catalog/Get"] or apis["catalog:POST:/Catalog/Get"]["sade.client_ips"]["ips"] == ["10.0.0.2"]


def test_flow_lines(stack):
    doc, calls = _flow()
    assert calls[("clients", "istio-ingressgateway")]["count"] == 2
    assert calls[("istio-ingressgateway", "frontend")]["count"] == 2
    assert ("frontend", "catalog") in calls
    assert ("istio-ingressgateway", "catalog") not in calls  # the proxy is not the parent of frontend's calls
    # Both traced proxy copies were paired. Four additional untraced requests remain, with unknown origin.
    assert calls[("clients", "frontend")]["count"] == 4
    client = next(row for row in doc["sade.clients"] if row["to"] == "frontend")
    assert client["estimated_count"] == 4 and client["ip_counts"] == []
    assert calls[("order", "cart-db")]["to_type"] == "database"
    assert calls[("order", "ledger")]["to_type"] == "database"
    assert calls[("order", "pg-api")]["to_type"] == "external"
    assert calls[("frontend", "catalog")]["count"] == 1  # caller's and callee's rows of one shared-span call
    assert ("clients", "catalog") not in calls
    services = [s["sade.service"] for s in doc["sade.services"]]
    assert "worker-1" in services and services.count("orders") == 1


def test_path_counts_count_an_api_collapsed_by_its_number_of_ids(stack):
    # The Mapper asks for /v1/customers/{} (fixed and parameter paths overlap): the 21 calls the Inventory shows.
    from sade_analysis_worker.log_analysis.path_counts import count_calls_by_path
    day = NOW[:10]
    counts = count_calls_by_path(service="billing", method="GET", path_key="/v1/customers/{}",
                                 exact_paths=["/v1/customers/cus_Nffr00eUfNVHib"],
                                 window={"from": f"{day}T00:00:00Z", "to": f"{day}T23:59:59Z"})
    assert counts["exact"]["/v1/customers/cus_Nffr00eUfNVHib"]["calls"] == 1
    assert counts["other"]["calls"] == 20


def test_flow_and_inventory_read_gateways_alike(stack):
    """nginx (no service.type) in front of order: the Inventory files the request under order, and Flow draws
    clients -> nginx -> order, not clients -> nginx next to clients -> order."""
    _, calls = _flow()
    assert calls[("clients", "nginx")]["count"] == 1
    assert calls[("nginx", "order")]["count"] == 1
    assert ("clients", "order") not in calls
    assert calls[("nginx-edge", "cart")]["count"] == 1  # the upstream's IP is named after the service
    assert ("clients", "cart") not in calls


def test_a_parent_span_nobody_logged_leaves_a_first_request(stack):
    """Issue #169: a browser that sends traceparent gives shop's request a parent span no log has; it is still a
    first request. media's parent is shop's call, logged without a span: not a first request, counted once."""
    _, calls = _flow()
    assert calls[("clients", "shop")]["count"] == 1
    assert ("clients", "media") not in calls
    assert calls[("shop", "media")]["count"] == 1
    apis = _inventory()
    media = [a for key, a in apis.items() if key.startswith("media:")]
    assert len(media) == 1 and media[0]["sade.calls"] == 1


def test_priority_metadata_final_counts_coverage_full_ips_and_no_cross_request_join(stack):
    from sade_analysis_worker.log_analysis import priority_evidence as pe

    def meta(sensitive, scheme):
        return json.dumps({"schema_version": pe.VERSION, "coverage": dict.fromkeys(pe.COVERAGE, "unknown"),
            "observations": [{"point_id": "test-edge", "point_kind": "external_http", "direction": "request",
                "scheme": scheme, "scheme_basis": "observed", "external": True,
                "sensitive": [{"type_id": "email", "location": "body", "detection": "value", "value_present": True,
                               "credential_kind": "not_credential", "context_confirmed": None}] if sensitive else []}]})

    # One API and window, with distinct physical events. Unknown or conflicting contexts
    # cannot borrow the environment of either positive event.
    service = "env-app"
    app = json.dumps({"environment": "prod", "service": service, "role": "app", "route_matched": True})
    wrong_service = json.dumps({"environment": "prod", "service": "other", "role": "app"})
    gateway = json.dumps({"environment": "prod", "service": service, "role": "gateway"})
    pod = service + "-7d9f8b6c4-x2kqp"
    pod_context = json.dumps({"environment": "prod", "service": pod, "role": "app"})
    contexts = [(service, "", app, "prod"), (service, "dev", "", "dev"), (service, "", "", None),
                (service, "dev", app, None), (service, "", wrong_service, None),
                (service, "prod", gateway, None), (service, "invalid / env", "", None),
                (pod, "dev", "", "dev"), (pod, "", app, "prod"), (pod, "", pod_context, "prod"),
                (pod, "prod", wrong_service, None)]
    env_rows, expected = [], {}
    for i, (writer, label, access, wanted) in enumerate(contexts):
        event_id = f"00000000-0000-0000-0000-{i+1:012d}"
        env_rows.append(_row(**{"service.name": writer, "http.request.method": "POST", "url.path": "/e",
            "event_id": event_id, "content_hash": f"env-{i}", "sade.priority_evidence": meta(True, "https"),
            "deployment.environment.name": label, "sade.access_event": access}))
        expected[event_id] = wanted
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(map(json.dumps, env_rows)))
    rows = [row for row in clickhouse.query(run.inventory_sql(include_priority=True, routes=True, access=True))
            if row["service"] == service]
    window = {"from": aggregate.iso_seconds(rows[0]["first_seen"]), "to": aggregate.iso_seconds(rows[0]["last_seen"])}
    inventory = aggregate.inventory("j-env", window, rows)
    pe.attach(inventory, rows, {}, set(), {})
    examples = inventory["sade.apis"][0]["sade.priority_evidence"]["examples"]
    assert {e["event_id"]: e.get("environment") for e in examples} == expected
    assert all("environment" not in e for e in examples if expected[e["event_id"]] is None)

    rows = [_row(**{"service.name": "prio-full", "http.request.method": "POST", "url.path": "/a",
                    "client.ip": f"198.18.{i//256}.{i%256}", "sade.priority_evidence": meta(True, "http"),
                    "content_hash": f"prio-{i}"}) for i in range(501)]
    rows += [_row(**{"service.name": "prio-unjoined", "http.request.method": "POST", "url.path": "/a",
                     "trace.id": "one-trace", "span.id": f"span-{i}", "sade.priority_evidence": meta(secret, scheme),
                     "content_hash": f"unjoined-{i}"}) for i, (secret, scheme) in enumerate([(True, "https"), (False, "http")])]
    # Same physical line is reuploaded with new metadata. Existing first-wins identity must remain legacy.
    duplicate = _row(**{"service.name": "prio-legacy", "http.request.method": "POST", "url.path": "/a", "content_hash": "same-line"})
    rows += [{**duplicate, "keep_rank": 9002}, {**duplicate, "keep_rank": 9001, "sade.priority_evidence": meta(True, "http")}]
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(json.dumps(r) for r in rows))
    migration = "ALTER TABLE logs ADD COLUMN IF NOT EXISTS `sade.priority_evidence` String DEFAULT ''"
    clickhouse.execute(migration)  # Reapplying the additive column is harmless.
    raw = clickhouse.query(run.INVENTORY)
    prefixes = aggregate.gateway_prefixes(clickhouse.query(run.PAIRS))
    selected = aggregate.choose_rows(raw, prefixes)
    rules = aggregate.learn_id_rules((r["service"], r["method"], aggregate.path_template(r["path"])) for r in selected)
    ips = aggregate.client_ips(raw, prefixes, rules)
    window = clickhouse.query(run.WINDOW)[0]
    window = {"from": aggregate.iso_seconds(window["first"]), "to": aggregate.iso_seconds(window["last"])}
    doc = aggregate.inventory("j", window, selected, aggregate.label_rows(selected), ips, rules)
    pe.attach(doc, raw, prefixes, rules, ips)
    apis = {a["sade.service"]: a for a in doc["sade.apis"] if a["sade.service"].startswith("prio-")}
    full = apis["prio-full"]
    assert full["sade.calls"] == 501
    assert full["sade.priority_evidence"]["event_count"] == 501
    assert full["sade.priority_evidence"]["facts"]["external_http_sensitive"]["true_count"] == 501
    assert full["sade.priority_evidence"]["facts"]["external_http"]["true_count"] == 501
    assert full["sade.priority_evidence"]["o_events"] == {"count": 501, "last_seen_at": aggregate.iso_utc(NOW)}
    assert len(full["sade.client_ips"]["ips"]) == 100 and len(full["sade.client_ips"]["all_ips"]) == 501
    assert full["sade.client_ips"]["all_ips_complete"] is True
    unjoined = apis["prio-unjoined"]["sade.priority_evidence"]
    assert unjoined["event_count"] == 2
    assert unjoined["facts"]["sensitive"]["true_count"] == 1
    assert unjoined["facts"]["observed_http"]["true_count"] == 1
    assert unjoined["facts"]["external_http_sensitive"]["true_count"] == 0
    legacy = apis["prio-legacy"]
    assert legacy["sade.calls"] == 1 and legacy["sade.priority_evidence"]["event_count"] == 1
    assert legacy["sade.priority_evidence"]["facts"]["sensitive"]["unknown_count"] == 1


def test_route_observations_group_server_templates_by_build_identity(stack):
    assert int(clickhouse.query(run.ROUTE_COLUMNS_READY)[0]["ready"]) == 1
    route = {"service.name": "spring-fixture", "network.direction": "ingress", "http.request.method": "GET",
             "http.route": "/library/{id}", "service.version": "fixture-1", "deployment.environment.name": "test",
             "http.response.status_code": 200}
    rows = [
        {**route, "url.path": "/library/one"},
        {**route, "url.path": "/library/two"},
        {**route, "url.path": "/library/sandbox", "deployment.environment.name": "sandbox"},
        {**route, "url.path": "/library/missing", "http.response.status_code": 404},
        {**route, "url.path": "/library/client", "network.direction": "egress"},
        {**route, "url.path": "/library/no-version", "service.version": ""},
        {**route, "url.path": "/library/no-route", "http.route": ""},
    ]
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(
        json.dumps(_row(**row, content_hash=f"route-observation-{i}")) for i, row in enumerate(rows)))
    observations = [row for row in clickhouse.query(run.ROUTE_OBSERVATIONS) if row["service"] == "spring-fixture"]
    assert {(row["environment"], row["path"], row["version"]): int(row["log_entries"]) for row in observations} == {
        ("test", "/library/{id}", "fixture-1"): 2,
        ("sandbox", "/library/{id}", "fixture-1"): 1,
    }


def test_own_route_is_the_path_and_gateway_answers_are_marked(stack):
    """A service's own http.route is its API path (not on a 404, not on the gateway's copy); an nginx row that went
    nowhere (no destination.address) is a request the gateway answered itself."""
    gw = {"service.name": "rt-www.example.com", "service.type": "gateway", "network.direction": "ingress"}
    app = {"service.name": "rt-news", "network.direction": "ingress", "http.request.method": "GET"}
    rows = [
        {**gw, "destination.address": "rt-news", "http.request.id": "rt1", "http.request.method": "GET",
         "url.path": "/api/news/hello", "http.response.status_code": 200},
        {**app, "http.request.id": "rt1", "url.path": "/api/news/hello", "http.route": "/api/news/{slug}",
         "http.response.status_code": 200},
        {**app, "http.request.id": "rt2", "url.path": "/api/news/world", "http.route": "/api/news/{slug}",
         "http.response.status_code": 200},
        {**app, "http.request.id": "rt3", "url.path": "/api/nope", "http.route": "/{wildcard}",
         "http.response.status_code": 404},
        {**app, "http.request.id": "rt4", "url.path": "/api/plain"},
        {**gw, "http.request.method": "GET", "url.path": "/", "http.response.status_code": 200},
        {**gw, "http.request.method": "GET", "url.path": "/.env", "http.response.status_code": 503},
    ]
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(
        json.dumps(_row(**row, content_hash=f"own-route-{i}")) for i, row in enumerate(rows)))
    run.refresh()
    got = {(r["service"], r["path"], int(r["observed"]), r["mode"], int(r["gateway_answered"])): int(r["calls"])
           for r in clickhouse.query(run.INVENTORY_ROUTES) if r["service"].startswith("rt-")}
    assert got == {
        ("rt-news", "/api/news/{slug}", 1, "count", 0): 2,
        ("rt-news", "/api/nope", 1, "count", 0): 1,  # a 404's route is the not-found handler's
        ("rt-news", "/api/plain", 1, "count", 0): 1,
        ("rt-news", "/api/news/hello", 2, "drop", 0): 1,  # nginx's copy: its path as seen, dropped as a duplicate
        ("rt-www.example.com", "/", 1, "count", 1): 1,
        ("rt-www.example.com", "/.env", 1, "count", 1): 1,
    }
    # Without the route column the path is url.path, as before.
    plain = {(r["service"], r["path"]) for r in clickhouse.query(run.INVENTORY) if r["service"] == "rt-news"}
    assert ("rt-news", "/api/news/world") in plain and ("rt-news", "/api/news/{slug}") not in plain


def test_a_request_counter_that_starts_again_does_not_merge_two_requests(stack):
    """Fastify numbers requests per process (req-1, req-2, ...): after a restart two requests share an ID. With the
    route as the path they are in one group, so the raw path tells them apart; a line logged twice still counts once."""
    app = {"service.name": "ctr-news", "network.direction": "ingress", "http.request.method": "GET",
           "http.route": "/api/news/{slug}", "http.response.status_code": 200, "http.request.id": "req-1"}
    rows = [{**app, "url.path": "/api/news/first"}, {**app, "url.path": "/api/news/second"},
            {**app, "url.path": "/api/news/second", "message": "the same request logged again"}]
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(
        json.dumps(_row(**row, content_hash=f"counter-{i}")) for i, row in enumerate(rows)))
    got = [(r["path"], int(r["calls"])) for r in clickhouse.query(run.INVENTORY_ROUTES) if r["service"] == "ctr-news"]
    assert got == [("/api/news/{slug}", 2)]


def test_a_gateway_line_counts_only_when_the_app_has_no_line_with_its_request_id(stack):
    """nginx forwarded three requests to the app. Two are in the app's log with the same request ID: counted once each.
    The third got a 502 and the app never logged it (it was restarting): a real request, counted once."""
    gw = {"service.name": "rid-www.example.com", "service.type": "gateway", "network.direction": "ingress",
          "destination.address": "rid-app", "http.request.method": "POST", "url.path": "/api/auth/code"}
    app = {"service.name": "rid-app", "network.direction": "ingress", "http.request.method": "POST",
           "url.path": "/api/auth/code", "http.route": "/api/auth/code", "http.response.status_code": 200}
    rows = [{**gw, "http.request.id": "a1", "http.response.status_code": 200}, {**app, "http.request.id": "a1"},
            {**gw, "http.request.id": "a2", "http.response.status_code": 200}, {**app, "http.request.id": "a2"},
            {**gw, "http.request.id": "a3", "http.response.status_code": 502}]
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(
        json.dumps(_row(**row, content_hash=f"rid-{i}")) for i, row in enumerate(rows)))
    for sql in (run.INVENTORY, run.INVENTORY_ROUTES):
        raw = [r for r in clickhouse.query(sql) if r["service"] == "rid-app"]
        counted = aggregate.choose_rows(raw)
        assert sum(int(r["calls"]) for r in counted) == 3
        assert {(r["status"], int(r["observed"]), r["mode"]): int(r["calls"]) for r in raw} == {
            ("200", 1, "count"): 2, ("200", 2, "drop"): 2, ("502", 2, "count"): 1}


def test_access_event_storage_preserves_real_app_response_and_gateway_denial(stack):
    path = "/v1/poc-items/32"
    request = {"http.request.method": "GET", "url.path": path, "http.response.status_code": 403}
    info = {"environment": "poc", "service": "access-test", "target": True, "target_conflict": False,
            "no_upstream": False, "upstream_status": None, "route_matched": None}
    edge = {**request, "service.name": "test-edge", "client.ip": "203.0.113.3", "http.request.id": "a" * 32,
            "content_hash": "access-edge", "sade.access_event": json.dumps({**info, "role": "gateway"})}
    app = {**request, "service.name": "access-test", "client.ip": "198.51.100.33", "http.request.id": "a" * 32,
           "content_hash": "access-app", "sade.access_event": json.dumps({**info, "role": "app", "route_matched": True})}
    blocked = {**edge, "content_hash": "access-block", "http.request.id": "b" * 32, "client.ip": "198.51.100.4",
               "http.response.status_code": 404, "sade.access_event": json.dumps(
                   {**info, "role": "gateway", "target": False, "no_upstream": True})}
    lines = "\n".join(json.dumps(_row(**record)) for record in (edge, app, blocked))
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + lines)
    assert bool(int(clickhouse.query(run.ACCESS_COLUMN_READY)[0]["ready"]))
    evidence_rows = [row for row in clickhouse.query(run.ACCESS_EVENTS) if row["path"] == path]
    assert len(evidence_rows) == 3
    record = {"sade.api_key": "access-test:GET:/v1/poc-items/{}", "sade.calls": 1}
    access_observations.attach({"sade.apis": [record]}, evidence_rows, set())
    assert record["sade.access_observations"] == [
        {"environment": "poc", "ip": "198.51.100.4", "outcome": "gateway_blocked", "response_from": "gateway", "status": 404},
        {"environment": "poc", "ip": "203.0.113.3", "outcome": "reached", "response_from": "app", "status": 403},
    ]


def test_access_rewrite_from_clickhouse_feeds_mapper_without_using_untrusted_peer(stack):
    from sade_analysis_worker.mapping import MappingInputs, build_results

    service = "access-rewrite"
    valid_path = "/v1/rewrite-items/37"
    unverified_path = "/v1/rewrite-private/42"
    events = []
    for name, app_path, original in [
        ("public", valid_path, "203.0.113.37"),
        ("partner", valid_path, "10.3.0.37"),
        ("unverified", unverified_path, None),
    ]:
        request_id = f"source:req+opaque/{name}="
        common = {"http.request.method": "GET", "http.response.status_code": 403, "http.request.id": request_id}
        event = {"environment": "poc", "service": service, "target": True, "target_conflict": False, "no_upstream": False}
        events.extend([
            _row(**common, **{"url.path": "/outside" + app_path, "service.name": "test-edge", "client.ip": "198.51.100.55",
                "content_hash": name + "-edge", "sade.access_event": json.dumps(
                    {**event, "role": "gateway", "source_ip": original, "allow_path_rewrite": True, "upstream_status": 403})}),
            _row(**common, **{"url.path": app_path, "service.name": service, "client.ip": "198.51.100.66",
                "content_hash": name + "-app", "sade.access_event": json.dumps(
                    {**event, "role": "app", "route_matched": True, "route": app_path.rsplit("/", 1)[0] + "/:id"})}),
        ])
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(json.dumps(event) for event in events))
    window = {"from": aggregate.iso_seconds(NOW), "to": aggregate.iso_seconds(NOW)}
    rows = [{"service": service, "method": "GET", "path": path, "calls": 1, "status": "403",
             "first_seen": NOW, "last_seen": NOW} for path in (valid_path, unverified_path)]
    inventory = aggregate.inventory("test-rewrite", window, rows)
    evidence = [item for item in clickhouse.query(run.ACCESS_EVENTS) if item["rid"].startswith("source:req+opaque/")]
    assert len(evidence) == len(events)
    access_observations.attach(inventory, evidence, set())
    valid, unverified = inventory["sade.apis"]
    assert {row["ip"] for row in valid["sade.access_observations"]} == {"203.0.113.37", "10.3.0.37"}
    assert unverified["sade.access_observations"][0]["ip"] is None
    result, _ = build_results(MappingInputs(
        "rewrite-map", log_inventory=inventory, settings_version=1,
        settings={"partner_ips": [{"cidr": "10.3.0.0/16", "name": "partner", "environment": "poc"}]},
    ))
    by_path = {row["sade.path_template"]: row for row in result["sade.apis"]}
    assert by_path["/v1/rewrite-items/{id}"]["sade.access_scope"] == "public"
    assert by_path["/v1/rewrite-items/{id}"]["sade.priority"]["signals"]["E"] is True
    assert by_path["/v1/rewrite-private/{id}"]["sade.access_scope"] == "unknown"
    assert by_path["/v1/rewrite-private/{id}"]["sade.priority"]["signals"]["E"] is None


def test_deployment_counts_deduplicate_requests_inside_their_own_environment(stack):
    request = {"service.name": "scope-ledger", "http.request.id": "request-1", "http.request.method": "GET",
               "url.path": "/v1/scope-records", "network.direction": "ingress", "http.response.status_code": 200}
    rows = [{**request, "deployment.environment.name": env, "content_hash": f"scope-records-{i}"}
            for i, env in enumerate(("north", "north", "south", ""))]
    rows.append({**request, "service.name": "", "url.path": "/v1/scope-orphan", "content_hash": "scope-orphan"})
    clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n" + "\n".join(json.dumps(_row(**r)) for r in rows))
    grouped = [r for r in clickhouse.query(run.inventory_sql(routes=True, include_priority=True, access=True))
               if r["service"] == "scope-ledger"]
    row, = aggregate.inventory("log", {}, aggregate.choose_rows(grouped))["sade.apis"]
    assert row["sade.calls"] == 3
    assert {env: value["calls"] for env, value in row["sade.environment_usage"].items()} == {"north": 1, "south": 1}
    assert {"method": "GET", "path": "/v1/scope-orphan"} in clickhouse.query(run.UNASSIGNED_ROUTES)
