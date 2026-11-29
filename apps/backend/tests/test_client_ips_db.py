"""Pinned SQL address pages; use only the disposable SADE_TEST_DATABASE_URL database."""

import ipaddress
import json
import os
import uuid
from contextlib import contextmanager

import psycopg
import pytest
from psycopg.rows import dict_row

from sade_backend import cursor, db
from sade_backend.dev.fake_results import insert_run
from sade_backend.services import client_ips, results, settings


pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="test DB not set")
NODE = "client:partner:opaque-A"
IPS = [str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("10.20.0.0")) + i)) for i in range(5001)]
IPS += ["::2", "::ffff:c000:201", "2001:db8::1", "2001:db8::a", "2001:db8:1::1"]
IPS = [str(ipaddress.ip_address(ip)) for ip in IPS]
IPS.sort(key=lambda ip: (ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip))))


def origin(scope="partner", snapshot=None):
    return {"scope": scope, "partner_name": "Partner A" if scope == "partner" else None,
            "partner_cidrs": ["10.20.0.0/16"] if scope == "partner" else [], "settings_version": 1,
            "ip_count": None, "ips_truncated": True, "complete": scope != "legacy",
            "reasons": ["legacy_input"] if scope == "legacy" else [], "ip_snapshot": snapshot}


def graph_node(node_id, metadata):
    node = {"id": node_id, "type": "clients", "label": "Historical Partner A",
            "sources": {"code": False, "spec": False, "log": True}, "hosts": [],
            "ips": IPS[:100], "system": None, "sensitive": False, "exposed": False, "bypass": False}
    if metadata is not None:
        node["client_origin"] = metadata
    return node


def snapshot(status, total, unattributed=0):
    return {"status": status, "total": total, "unattributed_count": unattributed,
            "reanalysis_required": status != "complete"}


def seed(conn, run_id, nodes, rows, *, version=1):
    counts = {node["id"]: ((node.get("client_origin") or {}).get("ip_snapshot") or {}).get("unattributed_count") or 0
              for node in nodes}
    for node_id, ip, count in rows:
        counts[node_id] += count
    edges = [{"id": f"{node['id']}->svc:a#http", "source": node["id"], "target": "svc:a", "kind": "http",
              "code": None, "observed": True, "count": counts[node["id"]], "apis": [], "tables": [],
              "labels": [], "labels_estimated": False} for node in nodes]
    service = {**graph_node("svc:a", None), "type": "service", "ips": []}
    graph = {"nodes": [*nodes, service], "edges": edges, "unresolved": [],
             "layers": {"log": {"nodes": [n["id"] for n in [*nodes, service]], "edges": [e["id"] for e in edges]}}}
    with conn.transaction():
        insert_run(conn, run_id, [], [], flow=graph, latest=False, settings_version=version)
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO result.flow_client_ip(run_id,node_id,ip,count) VALUES (%s,%s,%s::inet,%s)",
                            [(run_id, *row) for row in rows])
    return graph


@pytest.fixture(scope="module")
def data(conn):
    run_id = "ips-" + uuid.uuid4().hex
    nodes = [graph_node(NODE, origin(snapshot=snapshot("complete", len(IPS)))),
             graph_node("client:public", origin("public", snapshot("complete", 1))),
             graph_node("client:internal", origin("internal", snapshot("complete", 1))),
             graph_node("client:zero", origin("unknown", snapshot("complete", 0, 7))),
             graph_node("client:capped", origin("unknown", snapshot("capped", 2, 904))),
             graph_node("client:old-legacy", origin("legacy")), graph_node("client:no-metadata", None),
             graph_node("client:old-public", origin("public")),
             graph_node("client:unavailable", origin("unknown", {"status": "not_available", "total": None,
                                                                "unattributed_count": None, "reanalysis_required": None}))]
    rows = [(NODE, ip, i % 3 + 1) for i, ip in enumerate(IPS)]
    rows += [("client:public", "8.8.8.8", 9), ("client:internal", "10.0.0.1", 2),
             ("client:capped", "192.0.2.1", 2), ("client:capped", "192.0.2.2", 3)]
    graph = seed(conn, run_id, nodes, rows)
    yield {"run": run_id, "graph": graph, "counts": {ip: count for node_id, ip, count in rows if node_id == NODE}}
    conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))


def get(client, data, **params):
    return client.get("/api/v1/flow/client-ips", params={"run_id": data["run"], "node_id": NODE, **params})


def test_all_5006_addresses_native_order_across_251_pages(client, data):
    seen, token = [], None
    for _ in range(300):
        response = get(client, data, **({"cursor": token} if token else {}))
        assert response.status_code == 200, response.text
        assert response.headers["SADE-Run-Id"] == data["run"]
        page = response.json()
        assert page["snapshot"]["total"] == page["search_total"] == len(IPS)
        assert page["settings_version"] == 1 and len(page["items"]) <= 20
        seen.extend(page["items"])
        token = page["next_cursor"]
        if token is None:
            break
    else:
        pytest.fail("keyset pagination did not finish")
    assert [row["ip"] for row in seen] == IPS
    assert {row["ip"]: row["count"] for row in seen} == data["counts"]
    assert len({row["ip"] for row in seen}) == len(IPS)


@pytest.mark.parametrize("q", ["10.20.19.136", " 2001:0DB8:0000:0000:0000:0000:0000:000A ",
                               "10.20.1.7/24", "2001:DB8::1234/64", "2001:DB8", "10.20.1", "9.9.9.9",
                               "%", "_", "!", "%_!", "' OR 1=1 --"])
def test_exact_cidr_and_literal_substring_search(client, data, q):
    search = client_ips.normalize_query(q)
    if search.mode == "exact":
        expected = [ip for ip in IPS if ip == search.q]
    elif search.mode == "cidr":
        network = ipaddress.ip_network(search.q)
        expected = [ip for ip in IPS if ipaddress.ip_address(ip) in network]
    else:
        expected = [ip for ip in IPS if search.q in ip.lower()]
    seen, token = [], None
    while True:
        response = get(client, data, q=q, limit=100, **({"cursor": token} if token else {}))
        assert response.status_code == 200, response.text
        page = response.json()
        assert page["search_total"] == len(expected) and page["snapshot"]["total"] == len(IPS)
        seen.extend(row["ip"] for row in page["items"])
        token = page["next_cursor"]
        if token is None:
            break
    assert seen == expected


@pytest.mark.parametrize("node_id,status,total,search_total", [
    ("client:zero", "complete", 0, 0), ("client:capped", "capped", 2, 2),
    ("client:old-legacy", "legacy", None, None), ("client:no-metadata", "legacy", None, None),
    ("client:old-public", "not_available", None, None), ("client:unavailable", "not_available", None, None)])
def test_snapshot_coverage_states_are_explicit(client, data, node_id, status, total, search_total):
    response = get(client, data, node_id=node_id)
    assert response.status_code == 200, response.text
    page = response.json()
    assert page["snapshot"]["status"] == status
    assert page["snapshot"]["total"] == total and page["search_total"] == search_total
    if total is None:
        assert page["items"] == [] and page["next_cursor"] is None
    if node_id == "client:zero":
        assert page["snapshot"]["unattributed_count"] == 7 and page["snapshot"]["reanalysis_required"] is False
    if status == "capped":
        assert len(page["items"]) == 2 and page["snapshot"]["reanalysis_required"] is True


@pytest.mark.parametrize("change", [{"run_id": "another-run"}, {"node_id": "client:public"},
                                    {"q": "10.20."}, {"limit": 21}])
def test_cross_request_cursor_is_400(client, data, change):
    token = get(client, data).json()["next_cursor"]
    # Cursor binding is checked before run lookup, including a different missing run.
    response = get(client, data, cursor=token, **change)
    assert response.status_code == 400
    assert response.json()["errors"][0]["loc"] == ["query", "cursor"]


def test_cursor_rejects_version_sort_last_and_accepts_equivalent_cidr(client, data):
    first = get(client, data, q="10.20.0.0/16").json()
    token = first["next_cursor"]
    response = get(client, data, q="10.20.7.42/16", cursor=token)
    assert response.status_code == 200
    assert response.json()["items"][0]["ip"] == "10.20.0.20"
    for bad in ["not-a-cursor", cursor.encode(cursor.Cursor(data["run"], {}, "ip", ["10.0.0.1"]))]:
        assert get(client, data, cursor=bad).status_code == 400
    decoded = cursor.decode(token)
    for last in [[1], ["10.0.0.1/32"], ["fe80::1%eth0"], [], ["2001:0DB8::1"]]:
        bad = cursor.encode(cursor.Cursor(decoded.run_id, decoded.filters, decoded.sort, last))
        assert get(client, data, q="10.20.0.0/16", cursor=bad).status_code == 400
    bad_sort = cursor.encode(cursor.Cursor(decoded.run_id, decoded.filters, "-ip", decoded.last))
    assert get(client, data, q="10.20.0.0/16", cursor=bad_sort).status_code == 400
    raw = json.loads(__import__("base64").urlsafe_b64decode(token + "=" * (-len(token) % 4)))
    raw["v"] = 999
    bad_version = __import__("base64").urlsafe_b64encode(json.dumps(raw).encode()).rstrip(b"=").decode()
    assert get(client, data, q="10.20.0.0/16", cursor=bad_version).status_code == 400


def test_missing_non_done_and_non_client_are_404(client, conn, data):
    assert get(client, data, run_id="missing").status_code == 404
    assert get(client, data, node_id="missing").status_code == 404
    assert get(client, data, node_id="svc:a").status_code == 404
    run_id = "running-" + uuid.uuid4().hex
    conn.execute("INSERT INTO result.run(run_id,status) VALUES (%s,'running')", (run_id,))
    try:
        assert get(client, data, run_id=run_id).status_code == 404
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))


def test_pinned_partner_survives_new_settings_and_new_run(client, conn, data, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("IP reads must not fetch current settings, inputs, or ClickHouse")

    monkeypatch.setattr(settings, "current", forbidden)
    monkeypatch.setattr(settings, "current_version", forbidden)
    monkeypatch.setattr(results, "latest_inputs", forbidden)
    real_connection = db.connection

    class PinnedConnection:
        def __init__(self, connection):
            self.connection = connection

        def transaction(self):
            return self.connection.transaction()

        def execute(self, sql, params=None):
            assert "ops.settings" not in sql and "staging." not in sql
            return self.connection.execute(sql, params)

    @contextmanager
    def pinned_connection():
        with real_connection() as connection:
            yield PinnedConnection(connection)

    monkeypatch.setattr(db, "connection", pinned_connection)
    old_payload = conn.execute("SELECT payload::text FROM result.flow WHERE run_id=%s", (data["run"],)).fetchone()[0]
    next_version = conn.execute("SELECT max(version)+1 FROM ops.settings").fetchone()[0]
    current = conn.execute("SELECT payload FROM ops.settings ORDER BY version DESC LIMIT 1").fetchone()[0]
    renamed = {**current, "partner_ips": [{"name": "Partner B", "cidr": "0.0.0.0/0"}]}
    conn.execute("INSERT INTO ops.settings(version,payload) VALUES (%s,%s::jsonb)", (next_version, json.dumps(renamed)))
    newer = "newer-" + uuid.uuid4().hex
    new_origin = origin(snapshot=snapshot("complete", 1))
    new_origin.update(partner_name="Partner B", settings_version=next_version)
    seed(conn, newer, [graph_node(NODE, new_origin)], [(NODE, "203.0.113.250", 1)], version=next_version)
    try:
        page = get(client, data, q=IPS[-1]).json()
        assert page["settings_version"] == 1 and page["items"][0]["ip"] == IPS[-1]
        graph = client.get("/api/v1/flow", params={"run_id": data["run"]}).json()
        saved = next(n for n in graph["nodes"] if n["id"] == NODE)["client_origin"]
        assert saved["partner_name"] == "Partner A" and saved["settings_version"] == 1
        assert conn.execute("SELECT payload::text FROM result.flow WHERE run_id=%s", (data["run"],)).fetchone()[0] == old_payload
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (newer,))
        conn.execute("DELETE FROM ops.settings WHERE version=%s", (next_version,))


@pytest.mark.parametrize("node_id", ["client:clients", "client:legacy"])
@pytest.mark.parametrize("metadata", ["absent", "null", "legacy"])
def test_old_stored_node_ids_and_payloads_are_immutable(client, conn, node_id, metadata):
    run_id = "old-origin-" + uuid.uuid4().hex
    node = graph_node(node_id, None)
    node["label"] = "clients" if node_id == "client:clients" else "legacy"
    if metadata == "null":
        node["client_origin"] = None
    elif metadata == "legacy":
        node["client_origin"] = origin("legacy", snapshot("legacy", None, 13))
    seed(conn, run_id, [node], [], version=1 if metadata == "legacy" else None)
    before = conn.execute("SELECT payload::text FROM result.flow WHERE run_id=%s", (run_id,)).fetchone()[0]
    try:
        for path, extra in [("/api/v1/flow", {}), ("/api/v1/flow/explore", {"focus": node_id})]:
            response = client.get(path, params={"run_id": run_id, **extra})
            assert response.status_code == 200, response.text
            shown = response.json().get("graph", response.json())
            root = next(item for item in shown["nodes"] if item["type"] == "clients")
            assert root == {**node, "client_origin": node.get("client_origin")}
        page = client.get("/api/v1/flow/client-ips", params={"run_id": run_id, "node_id": node_id}).json()
        assert page["node_id"] == node_id and page["snapshot"]["status"] == "legacy"
        assert page["settings_version"] == (1 if metadata == "legacy" else None)
        assert page["search_total"] is None
        assert page["items"] == [] and page["next_cursor"] is None
        after = conn.execute("SELECT payload::text FROM result.flow WHERE run_id=%s", (run_id,)).fetchone()[0]
        assert after == before
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))


@pytest.mark.parametrize("change", ["total", "unattributed", "rows", "missing-manifest", "bad-status"])
def test_manifest_index_disagreement_is_409(client, conn, data, change):
    run_id = "broken-" + uuid.uuid4().hex
    node = graph_node(NODE, origin(snapshot=snapshot("complete", 1)))
    seed(conn, run_id, [node], [(NODE, "192.0.2.7", 1)])
    try:
        if change == "rows":
            conn.execute("DELETE FROM result.flow_client_ip WHERE run_id=%s", (run_id,))
        else:
            path, value = {"total": ("total", 2), "unattributed": ("unattributed_count", 9),
                           "bad-status": ("status", "invented"), "missing-manifest": (None, None)}[change]
            if path is None:
                conn.execute("UPDATE result.flow SET payload=jsonb_set(payload,'{nodes,0,client_origin,ip_snapshot}','null') WHERE run_id=%s", (run_id,))
            else:
                conn.execute("UPDATE result.flow SET payload=jsonb_set(payload,%s,%s::jsonb) WHERE run_id=%s",
                             (["nodes", "0", "client_origin", "ip_snapshot", path], json.dumps(value), run_id))
        assert get(client, data, run_id=run_id).status_code == 409
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))


def test_repeatable_read_survives_concurrent_retention_then_next_request_404(conn, data):
    run_id = "retained-" + uuid.uuid4().hex
    seed(conn, run_id, [graph_node(NODE, origin(snapshot=snapshot("complete", 1)))], [(NODE, "192.0.2.7", 4)])
    statements = []

    class RetentionConnection:
        def transaction(self):
            return conn.transaction()

        def execute(self, sql, params=None):
            statements.append(sql)
            if sql.startswith("SELECT count(*)"):
                with psycopg.connect(os.environ["SADE_TEST_DATABASE_URL"], autocommit=True) as other:
                    other.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))
            return conn.cursor(row_factory=dict_row).execute(sql, params)

    page = client_ips.read_page(RetentionConnection(), run_id, NODE, client_ips.normalize_query(""), 20, None)
    assert page.snapshot.total == 1 and page.items[0].ip == "192.0.2.7"
    assert statements[0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    assert not any("staging" in sql or "ops.settings" in sql for sql in statements)
    with pytest.raises(results.RunNotFound):
        client_ips.read_page(RetentionConnection(), run_id, NODE, client_ips.normalize_query(""), 20, None)


def test_missing_schema_is_operational_error_not_empty_success(client, conn, data):
    conn.execute("ALTER TABLE result.flow_client_ip RENAME TO flow_client_ip_offline")
    try:
        with pytest.raises(psycopg.errors.UndefinedTable):
            get(client, data, node_id="client:old-legacy")
    finally:
        conn.execute("ALTER TABLE result.flow_client_ip_offline RENAME TO flow_client_ip")


def test_graph_reads_do_not_touch_address_table(client, data, monkeypatch):
    real_connection = db.connection

    class GraphConnection:
        def __init__(self, conn):
            self.conn = conn

        def execute(self, sql, params=None):
            assert "flow_client_ip" not in sql
            return self.conn.execute(sql, params)

    @contextmanager
    def checked_connection():
        with real_connection() as conn:
            yield GraphConnection(conn)

    monkeypatch.setattr(db, "connection", checked_connection)
    for path, extra in [("/api/v1/flow", {}), ("/api/v1/flow/explore", {"focus": NODE})]:
        response = client.get(path, params={"run_id": data["run"], **extra})
        assert response.status_code == 200, response.text


def test_exact_and_cidr_plans_use_address_index(conn, data):
    for q in [IPS[4000], "10.20.1.0/24", "2001:db8"]:
        search = client_ips.normalize_query(q)
        plan = conn.execute("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT host(ip),count FROM result.flow_client_ip "
                            f"WHERE run_id=%s AND node_id=%s AND ({search.predicate}) ORDER BY ip LIMIT 21",
                            (data["run"], NODE, *search.params)).fetchone()[0]
        text = json.dumps(plan)
        if search.mode != "substring":
            assert "flow_client_ip_pkey" in text
        print(f"IP_QUERY_PLAN q={q} {text}")
