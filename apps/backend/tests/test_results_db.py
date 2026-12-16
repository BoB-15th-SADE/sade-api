"""Result APIs against PostgreSQL. Skipped unless SADE_TEST_DATABASE_URL is set.

The tests write their own runs (is_latest = false) and delete them afterwards. The database is rebuilt from
the migrations at the start of the session (conftest.py).
"""

import csv
import io
import os
import uuid
from collections import Counter
from datetime import datetime

import pytest

from sade_backend import api_ref, cursor
from sade_backend.dev.fake_results import api, fake_apis, fake_services, insert_run
from sade_backend.services import inventory_csv, inventory_xlsx
from sade_backend.services import results as results_service
from sade_backend.services.results import SORT_NAMES

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="SADE_TEST_DATABASE_URL is not set")


@pytest.fixture(scope="module")
def runs(conn):
    """Two completed runs: `main` with the fake data plus search cases, `other` with one API."""
    suffix = uuid.uuid4().hex[:8]
    main, other = f"test-main-{suffix}", f"test-other-{suffix}"
    extra = [
        api("user-service", "GET", "/api/promo/100%off", status="not_in_spec", sources="code"),
        api("user-service", "GET", "/api/promo/100xoff", status="not_in_spec", sources="code"),
        api("user-service", "GET", "/api/a_b", status="not_in_spec", sources="code"),
        api("user-service", "GET", "/api/axb", status="not_in_spec", sources="code"),
    ]
    with conn.transaction():
        insert_run(conn, main, fake_apis() + extra, fake_services(), latest=False)
        insert_run(conn, other, fake_apis()[:1], fake_services()[:1], latest=False)
    yield {"main": main, "other": other}
    conn.execute("DELETE FROM result.run WHERE run_id = ANY(%s)", ([main, other],))


def all_pages(client, run_id, **query):
    items, cursor, pages = [], None, 0
    while True:
        r = client.get("/api/v1/apis", params={**query, "run_id": run_id, **({"cursor": cursor} if cursor else {})})
        assert r.status_code == 200, r.text
        assert r.headers["SADE-Run-Id"] == run_id
        body = r.json()
        items += body["items"]
        pages += 1
        cursor = body["next_cursor"]
        if cursor is None:
            return items, pages


@pytest.fixture(scope="module")
def scope_run(conn):
    rows = []
    for path, scope, external in (
        ("public-a", "public", "none"), ("public-b", "public", "unknown"),
        ("partner", "partner", "none"), ("internal", "internal", "public"),
        ("legacy", None, "public"), ("unknown", "unknown", "unknown"), ("null", None, "none"),
    ):
        row = api("user-service", "GET", f"/scope/{path}", status="documented", sources="code")
        row["sade.external"] = external
        if path != "legacy":
            row["sade.access_scope"] = scope
        rows.append(row)
    run_id = f"test-scope-{uuid.uuid4().hex[:8]}"
    with conn.transaction():
        insert_run(conn, run_id, rows, fake_services(), latest=False)
    yield run_id
    conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))


# GET /status


def test_status_counts_for_run(client, runs):
    r = client.get("/api/v1/status", params={"run_id": runs["main"]})
    assert r.status_code == 200
    assert r.headers["SADE-Run-Id"] == runs["main"]
    body = r.json()
    assert body["run"]["run_id"] == runs["main"]
    counts = body["counts"]
    assert counts["apis"] == 26 and counts["services"] == 4
    assert sum(counts["by_status"].values()) == counts["apis"]
    assert counts["by_status"] == {"documented": 9, "not_in_spec": 7, "shadow": 4, "unknown": 6}
    assert counts["sensitive_apis"] == sum(1 for a in fake_apis() if a["sade.sensitive_labels"])
    # exposed_apis = external public; the 4 extra search APIs are reachable through the gateway route
    assert counts["exposed_apis"] == sum(1 for a in fake_apis() if a["sade.external"] == "public") + 4
    assert counts["bypass_apis"] == sum(1 for a in fake_apis() if a["sade.gateway_bypass"])
    assert 0 < counts["bypass_apis"] < counts["exposed_apis"] < counts["apis"]
    assert set(body["inputs"]) == {"code", "spec", "log"}
    assert isinstance(body["results_stale"], bool)


def test_status_without_inputs_is_not_connected(client, conn):
    if any(conn.execute("SELECT to_regclass(%s)", (t,)).fetchone()[0] for t in
           ("staging.code_inventory", "staging.openapi_spec", "staging.log_inventory")):
        pytest.skip("staging tables exist in this database")
    body = client.get("/api/v1/status").json()
    assert body["inputs"] == {s: {"connected": False, "updated_at": None} for s in ("code", "spec", "log")}
    assert body["results_stale"] is False


def test_status_default_run_is_latest_done(client, conn):
    row = conn.execute("SELECT run_id FROM result.run WHERE is_latest AND status = 'done'").fetchone()
    r = client.get("/api/v1/status")
    assert r.status_code == 200
    if row is None:
        assert r.json()["run"] is None and "SADE-Run-Id" not in r.headers
        assert r.json()["counts"]["apis"] == 0
    else:
        assert r.headers["SADE-Run-Id"] == row[0] == r.json()["run"]["run_id"]


def test_unknown_run_is_404(client):
    for path in ("/api/v1/status", "/api/v1/apis", f"/api/v1/apis/{api_ref.encode('x')}"):
        r = client.get(path, params={"run_id": "no-such-run"})
        assert r.status_code == 404
        assert r.headers["content-type"] == "application/problem+json"


# GET /apis


def test_list_shape_and_default_sort(client, runs, conn):
    items, _ = all_pages(client, runs["main"])
    assert len(items) == 26
    item = items[0]
    assert set(item) == {
        "api_ref", "api_key", "service", "method", "path_template", "summary", "sources", "status", "hosts",
        "access", "sensitive_labels", "sensitive_state", "usage", "external", "exposure", "reachable",
        "gateway_bypass", "base_urls", "sensitive_analysis", "external_target", "deprecated", "gateway_probe", "history", "priority",
        "access_scope", "access_scope_evidence", "external_access_unconfirmed", "auth_evidence", "state", "observation_reason",
    }
    assert item["external_target"] is False  # #154; rows written before read as false
    assert item["access_scope"] == "unknown" and item["access_scope_evidence"] == []
    assert item["external_access_unconfirmed"] is True and item["auth_evidence"] is None
    assert api_ref.decode(item["api_ref"]) == item["api_key"]
    assert item["sensitive_analysis"] == {}  # Historic completeness is unknown.
    db_order = conn.execute(
        "SELECT api_key FROM result.inventory WHERE run_id = %s ORDER BY api_key", (runs["main"],)
    ).fetchall()
    assert [i["api_key"] for i in items] == [r[0] for r in db_order]
    assert all(i["priority"]["grade"] is None and i["priority"]["status"] == "unassessed" for i in items)


@pytest.mark.parametrize(
    "query, expect",
    [
        ({"service": "payment-service"}, lambda a: a["service"] == "payment-service"),
        ({"service": "payment-service,order-service"}, lambda a: a["service"] in ("payment-service", "order-service")),
        ({"method": "post,DELETE"}, lambda a: a["method"] in ("POST", "DELETE")),
        ({"method": "*"}, lambda a: a["method"] == "*"),
        ({"status": "shadow"}, lambda a: a["status"] == "shadow"),
        ({"status": "documented,unknown"}, lambda a: a["status"] in ("documented", "unknown")),
        ({"sensitive": "true"}, lambda a: bool(a["sensitive_labels"])),
        # Historic fixtures have no completeness evidence, so none establishes
        # a confirmed negative even when its positive-label list is empty.
        ({"sensitive": "false"}, lambda a: False),
        ({"source": "spec"}, lambda a: a["sources"]["spec"]),
        ({"source": "spec,log"}, lambda a: a["sources"]["spec"] or a["sources"]["log"]),
        ({"q": "orders"}, lambda a: "orders" in a["path_template"]),
        ({"q": "PHONE"}, lambda a: "phone" in a["sensitive_labels"]),
        ({"q": "patch"}, lambda a: a["method"] == "PATCH"),
        ({"external": "public"}, lambda a: a["external"] == "public"),
        ({"external": "none"}, lambda a: a["external"] == "none"),
        ({"external": "none,unknown"}, lambda a: a["external"] in ("none", "unknown")),
        ({"exposure": "public"}, lambda a: a["exposure"] == "public"),
        ({"exposure": "partner,internal"}, lambda a: a["exposure"] in ("partner", "internal")),
        ({"exposure": "unknown"}, lambda a: a["exposure"] == "unknown"),
        ({"reachable": "true"}, lambda a: a["reachable"] is True),
        ({"reachable": "false"}, lambda a: a["reachable"] is False),
        ({"gateway_bypass": "true"}, lambda a: a["gateway_bypass"] is True),
        ({"exposure": "public", "gateway_bypass": "true"}, lambda a: a["exposure"] == "public" and a["gateway_bypass"]),
        ({"auth": "none,mismatch"}, lambda a: a["access"]["auth_summary"] in ("none", "mismatch")),
        ({"auth": "required"}, lambda a: a["access"]["auth_summary"] == "required"),
        ({"auth": "unknown"}, lambda a: a["access"]["auth_summary"] == "unknown"),
        ({"usage": "not_called"}, lambda a: a["usage"]["reason"] == "not_called"),
        ({"usage": "ok,no_logs_for_service"}, lambda a: a["usage"]["reason"] in ("ok", "no_logs_for_service")),
        ({"label": "phone"}, lambda a: "phone" in a["sensitive_labels"]),
        ({"label": "phone,email"}, lambda a: {"phone", "email"} & set(a["sensitive_labels"])),
        ({"q": "api.shop"}, lambda a: any("api.shop" in b["url"] for b in a["base_urls"])),
        ({"q": "PAY.SHOP.COM"}, lambda a: any("pay.shop.com" in b["url"] for b in a["base_urls"])),
    ],
)
def test_filters(client, runs, query, expect):
    everything, _ = all_pages(client, runs["main"])
    got, _ = all_pages(client, runs["main"], **query)
    want = [a["api_key"] for a in everything if expect(a)]
    if query.get("sensitive") != "false":
        assert want, "filter case should match something"
    assert sorted(a["api_key"] for a in got) == sorted(want)


def export_rows(client, run_id, lang="en", **query):
    r = client.get("/api/v1/apis/export", params={**query, "run_id": run_id, "lang": lang})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "text/csv; charset=utf-8"
    assert r.headers["SADE-Run-Id"] == run_id
    assert f"sade-inventory-{run_id}.csv" in r.headers["content-disposition"]
    text = r.content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text, newline="")))
    assert rows[0] == list(inventory_csv.HEADER[lang])
    return [dict(zip(rows[0], row, strict=True)) for row in rows[1:]]


@pytest.mark.parametrize(("sort", "classified"), [
    ("access_scope", ["public-a", "public-b", "partner", "internal"]),
    ("-access_scope", ["internal", "partner", "public-a", "public-b"]),
])
def test_access_scope_cursor_order_and_export_use_the_stored_scope(client, scope_run, sort, classified):
    items, pages = all_pages(client, scope_run, sort=sort, limit=2)
    expected_paths = [f"/scope/{name}" for name in [*classified, "legacy", "null", "unknown"]]
    assert pages == 4
    assert [a["path_template"] for a in items] == expected_paths
    assert [a["access_scope"] for a in items[-3:]] == ["unknown"] * 3
    assert items[-3]["external"] == "public"

    exported = export_rows(client, scope_run, sort=sort)
    assert [row["API"] for row in exported] == expected_paths
    words = {"public": "Public", "partner": "Partner", "internal": "Internal", "unknown": "—"}
    assert [row["Access Scope"] for row in exported] == [words[a["access_scope"]] for a in items]

    filtered, _ = all_pages(client, scope_run, sort=sort, limit=1, access_scope="partner,unknown")
    assert [a["path_template"] for a in filtered] == ["/scope/partner", *expected_paths[-3:]]


def test_scope_cursor_accepts_reordered_filters_and_rejects_a_changed_query(client, scope_run):
    path = "/api/v1/apis"
    query = {"run_id": scope_run, "sort": "-access_scope", "limit": 1, "access_scope": "public,partner"}
    first = client.get(path, params=query)
    assert first.status_code == 200
    token = first.json()["next_cursor"]
    assert token
    query["cursor"] = token
    next_page = client.get(path, params={**query, "access_scope": "partner,public"})
    assert next_page.status_code == 200
    assert next_page.json()["items"][0]["path_template"] == "/scope/public-a"
    assert client.get(path, params={**query, "access_scope": "public"}).status_code == 400
    assert client.get(path, params={**query, "sort": "external"}).status_code == 400


def test_legacy_external_sort_and_filter_keep_their_cursor_contract(client, scope_run):
    path = "/api/v1/apis"
    query = {"run_id": scope_run, "sort": "external", "limit": 1, "external": "public"}
    first = client.get(path, params=query)
    assert first.status_code == 200
    body = first.json()
    assert body["items"][0]["path_template"] == "/scope/internal"
    decoded = cursor.decode(body["next_cursor"])
    assert "access_scope" not in decoded.filters
    second = client.get(path, params={**query, "cursor": body["next_cursor"]})
    assert second.status_code == 200
    assert second.json()["items"][0]["path_template"] == "/scope/legacy"


@pytest.mark.parametrize(
    "query",
    [
        {},
        {"sort": "-calls"},
        {"status": "not_in_spec,unknown", "sort": "external"},
        {"source": "code"},
        {"service": "payment-service", "q": "pay", "sort": "last_seen"},
        {"sensitive": "true", "external": "public"},
        {"usage": "not_called,no_logs_for_service"},
    ],
)
def test_export_has_the_rows_of_the_list_with_a_check_per_source(client, runs, query):
    """Issue #119: the CSV has as many rows as the list with the same filters, in the same order, and each
    row checks the sources its API was found in."""
    listed, _ = all_pages(client, runs["main"], **query, limit=7)
    exported = export_rows(client, runs["main"], **query)
    assert len(exported) == len(listed) > 0
    assert [(r["Method"], r["API"], r["Service"]) for r in exported] == [
        (a["method"], a["path_template"], a["service"]) for a in listed
    ]
    for row, a in zip(exported, listed, strict=True):
        assert [row["Code"], row["Spec"], row["Log"]] == ["✓" if a["sources"][s] else "" for s in ("code", "spec", "log")]
        assert row["Sensitive Data"] == ", ".join(a["sensitive_labels"])
        assert row["Calls"] == str(a["usage"]["calls"] or 0)
        assert bool(row["Last Seen"]) == (a["usage"]["last_seen"] is not None)
        assert bool(row["Code Location"]) == a["sources"]["code"]
        # The list's other columns and the panel's details are there too.
        urls = [part.split(" (")[0] for part in row["Base URL"].split("; ")] if row["Base URL"] else []
        assert urls == [u["url"] for u in a["base_urls"]]
        assert row["Server"] == "; ".join(a["hosts"])
        assert row["Gateway"] in {"Via Gateway", "Bypasses Gateway", "—"}
        assert row["State"] == {"shadow": "Shadow", "zombie": "Zombie"}.get(a["state"]["value"], "—")


def test_export_in_korean_uses_the_screen_words(client, runs):
    rows = export_rows(client, runs["main"], lang="ko", status="not_in_spec")
    assert rows and {r["상태"] for r in rows} <= {"Shadow", "Zombie", "—"}
    assert {r["코드"] for r in rows} == {"✓"}


def test_export_as_excel_has_the_same_rows(client, runs):
    """format=xlsx: the same rows as the CSV, as a workbook file."""
    import zipfile

    query = {"run_id": runs["main"], "status": "not_in_spec,unknown", "lang": "ko"}
    r = client.get("/api/v1/apis/export", params={**query, "format": "xlsx"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == inventory_xlsx.MEDIA_TYPE
    assert f"sade-inventory-{runs['main']}.xlsx" in r.headers["content-disposition"]
    sheet = zipfile.ZipFile(io.BytesIO(r.content)).read("xl/worksheets/sheet1.xml").decode()
    listed, _ = all_pages(client, runs["main"], status="not_in_spec,unknown")
    assert sheet.count("<row ") == len(listed) + 1
    assert client.get("/api/v1/apis/export", params={**query, "format": "pdf"}).status_code == 422


def test_export_reads_past_one_page(client, runs, monkeypatch):
    monkeypatch.setattr(results_service, "EXPORT_PAGE", 4)
    everything, _ = all_pages(client, runs["main"])
    assert len(export_rows(client, runs["main"])) == len(everything) > 4


def test_export_of_unknown_run_is_404_and_bad_query_is_422(client, runs):
    assert client.get("/api/v1/apis/export", params={"run_id": "nope"}).status_code == 404
    bad = [{"status": "bogus"}, {"gateway_bypass": "false"}, {"lang": "fr"}, {"utc_offset": "900"}]
    for query in bad:
        assert client.get("/api/v1/apis/export", params={"run_id": runs["main"], **query}).status_code == 422, query


def test_facets_count_the_values_of_the_run(client, runs):
    everything, _ = all_pages(client, runs["main"])
    r = client.get("/api/v1/apis/facets", params={"run_id": runs["main"]})
    assert r.status_code == 200, r.text
    assert r.headers["SADE-Run-Id"] == runs["main"]
    body = r.json()

    def want(values):
        counts = Counter(v for v in values if v is not None)
        return sorted(({"value": v, "count": n} for v, n in counts.items()), key=lambda f: (-f["count"], f["value"]))

    assert body["labels"] == want(label for a in everything for label in a["sensitive_labels"])
    assert body["methods"] == want(a["method"] for a in everything)
    assert body["usage"] == want(a["usage"]["reason"] for a in everything)
    assert body["labels"] and body["methods"]


def test_facets_of_unknown_run_is_404(client):
    assert client.get("/api/v1/apis/facets", params={"run_id": "no-such-run"}).status_code == 404


# GET /sensitive/types, /sensitive/types/{label}


def _latest(apis):
    seen = [datetime.fromisoformat(a["usage"]["last_seen"]) for a in apis if a["usage"]["last_seen"]]
    return max(seen) if seen else None


def _when(value):
    return datetime.fromisoformat(value) if value else None


def test_sensitive_types_count_the_labels_of_the_run(client, runs):
    everything, _ = all_pages(client, runs["main"])
    by_label: dict[str, list] = {}
    for a in everything:
        for label in a["sensitive_labels"]:
            by_label.setdefault(label, []).append(a)
    r = client.get("/api/v1/sensitive/types", params={"run_id": runs["main"]})
    assert r.status_code == 200, r.text
    assert r.headers["SADE-Run-Id"] == runs["main"]
    items = r.json()["items"]
    assert [i["label"] for i in items] == sorted(by_label, key=lambda l: (-len(by_label[l]), l))
    for i in items:
        apis = by_label[i["label"]]
        assert i["apis"] == len(apis)
        assert i["services"] == len({a["service"] for a in apis})
        assert _when(i["last_seen"]) == _latest(apis)
    assert items


def test_sensitive_type_lists_its_apis_by_service(client, runs):
    everything, _ = all_pages(client, runs["main"])
    label = client.get("/api/v1/sensitive/types", params={"run_id": runs["main"]}).json()["items"][0]["label"]
    want = [a for a in everything if label in a["sensitive_labels"]]
    r = client.get(f"/api/v1/sensitive/types/{label}", params={"run_id": runs["main"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["label"] == label and body["apis"] == len(want)
    assert _when(body["last_seen"]) == _latest(want)
    names = [s["service"] for s in body["services"]]
    assert names == sorted(set(names))
    got = {(s["service"], x["api_ref"], x["method"], x["path_template"]) for s in body["services"] for x in s["apis"]}
    assert got == {(a["service"], a["api_ref"], a["method"], a["path_template"]) for a in want}
    for s in body["services"]:
        assert [x["path_template"] for x in s["apis"]] == sorted(x["path_template"] for x in s["apis"])


def test_sensitive_type_no_api_has_is_empty(client, runs):
    r = client.get("/api/v1/sensitive/types/NO_SUCH_LABEL", params={"run_id": runs["main"]})
    assert r.status_code == 200
    assert r.json() == {"label": "NO_SUCH_LABEL", "apis": 0, "last_seen": None, "services": []}


def test_sensitive_types_of_unknown_run_is_404(client):
    assert client.get("/api/v1/sensitive/types", params={"run_id": "no-such-run"}).status_code == 404
    assert client.get("/api/v1/sensitive/types/NAME", params={"run_id": "no-such-run"}).status_code == 404


def test_bad_usage_value_is_422(client, runs):
    assert client.get("/api/v1/apis", params={"run_id": runs["main"], "usage": "sometimes"}).status_code == 422


def test_scan_id_filters_to_one_codescan_and_cursor(client, conn):
    run_id = f"test-scan-{uuid.uuid4().hex[:8]}"
    apis = fake_apis()[:3]
    apis[0]["sade.code"] = {"scan_id": "scan-a"}
    apis[1]["sade.code"] = {"scan_id": "scan-a"}
    apis[2]["sade.code"] = {"scan_id": "scan-b"}
    with conn.transaction():
        insert_run(conn, run_id, apis, fake_services(), latest=False)
    try:
        first = client.get("/api/v1/apis", params={"run_id": run_id, "scan_id": "scan-a", "limit": 1}).json()
        assert len(first["items"]) == 1 and first["next_cursor"]
        second = client.get("/api/v1/apis", params={"run_id": run_id, "scan_id": "scan-a",
            "limit": 1, "cursor": first["next_cursor"]}).json()
        assert len(second["items"]) == 1 and second["next_cursor"] is None
        assert {item["api_key"] for item in first["items"] + second["items"]} == {
            apis[0]["sade.api_key"], apis[1]["sade.api_key"]}
        assert client.get("/api/v1/apis", params={"run_id": run_id, "scan_id": "missing"}).json()["items"] == []
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run_id,))


def test_added_scan_apis_filter_shows_only_new_code_apis(client, conn):
    current_run = f"test-added-current-{uuid.uuid4().hex[:8]}"
    previous_run = f"test-added-previous-{uuid.uuid4().hex[:8]}"
    current = fake_apis()[:3]
    current[0]["sade.code"] = {"scan_id": "current-scan"}
    current[1]["sade.code"] = {"scan_id": "current-scan"}
    current[2]["sade.code"] = {"scan_id": "another-scan"}
    previous = [fake_apis()[0]]
    previous[0]["sade.code"] = {"scan_id": "previous-scan"}
    with conn.transaction():
        insert_run(conn, previous_run, previous, fake_services(), latest=False)
        insert_run(conn, current_run, current, fake_services(), latest=False)
    try:
        query = {"run_id": current_run, "scan_id": "current-scan",
                 "added_since_run_id": previous_run, "added_since_scan_id": "previous-scan"}
        response = client.get("/api/v1/apis", params=query)
        assert response.status_code == 200
        assert response.json()["total"] == 1
        assert [item["api_key"] for item in response.json()["items"]] == [current[1]["sade.api_key"]]
        assert client.get("/api/v1/apis", params={"run_id": current_run,
            "added_since_run_id": previous_run}).status_code == 422
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id=ANY(%s)", ([current_run, previous_run],))


def test_exposure_public_lists_only_public_apis(client, runs):
    got, _ = all_pages(client, runs["main"], exposure="public")
    assert got and {a["exposure"] for a in got} == {"public"}
    want = {a["sade.api_key"] for a in fake_apis() if a["sade.exposure"] == "public"}
    assert {a["api_key"] for a in got} == want


def test_external_public_lists_only_external_apis(client, runs):
    got, _ = all_pages(client, runs["main"], external="public")
    assert got and {a["external"] for a in got} == {"public"}
    status = client.get("/api/v1/status", params={"run_id": runs["main"]}).json()
    assert len(got) == status["counts"]["exposed_apis"]


def test_reachable_null_matches_neither(client, runs, conn):
    run_id = f"test-null-{runs['main']}"
    with conn.transaction():
        insert_run(conn, run_id, [{**fake_apis()[0], "sade.reachable": None}], fake_services()[:1], latest=False)
    try:
        for value in ("true", "false"):
            body = client.get("/api/v1/apis", params={"run_id": run_id, "reachable": value}).json()
            assert body["items"] == [], value
        item = client.get("/api/v1/apis", params={"run_id": run_id}).json()["items"][0]
        assert item["reachable"] is None
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))


def test_gateway_bypass_false_is_422(client, runs):
    r = client.get("/api/v1/apis", params={"run_id": runs["main"], "gateway_bypass": "false"})
    assert r.status_code == 422
    assert r.json()["errors"][0]["loc"] == ["query", "gateway_bypass"]


def test_search_treats_like_wildcards_literally(client, runs):
    got, _ = all_pages(client, runs["main"], q="100%")
    assert [a["path_template"] for a in got] == ["/api/promo/100%off"]
    got, _ = all_pages(client, runs["main"], q="a_b")
    assert [a["path_template"] for a in got] == ["/api/a_b"]
    got, _ = all_pages(client, runs["main"], q="\\")
    assert got == []


def test_auth_filter_returns_only_those_values(client, runs):
    got, _ = all_pages(client, runs["main"], auth="none,mismatch")
    assert {a["access"]["auth_summary"] for a in got} == {"none", "mismatch"}


def test_search_finds_base_url_not_in_path(client, runs):
    got, _ = all_pages(client, runs["main"], q="api.shop")
    assert got and all("api.shop" not in a["path_template"] for a in got)
    assert all(any("api.shop" in b["url"] for b in a["base_urls"]) for a in got)


@pytest.mark.parametrize("sort", SORT_NAMES)
def test_paging_never_skips_or_repeats_ties(client, runs, sort):
    full, _ = all_pages(client, runs["main"], sort=sort, limit=500)
    paged, pages = all_pages(client, runs["main"], sort=sort, limit=2)
    assert pages == 13
    assert [a["api_key"] for a in paged] == [a["api_key"] for a in full]
    assert len({a["api_key"] for a in paged}) == 26


_RANKS = {
    "external": ("public", "unknown", "none"),
    "access_scope": ("public", "partner", "internal", "unknown"),
    "auth": ("none", "mismatch", "unknown", "required"),
    "status": ("shadow", "zombie", "none"),  # sorts by state.value (12-06)
}


def _expected_order(items, sort):
    """api.md 3장 v1.6 sort order, written out in Python: missing values last, api_key ascending on ties."""
    name, reverse = sort.removeprefix("-"), sort.startswith("-")
    if name == "priority":
        def value(a):
            return a["priority"]["grade"]
        def missing(a):
            return a["priority"]["grade"] is None
    elif name in _RANKS:
        def value(a):
            field = (a["access"]["auth_summary"] if name == "auth" else (a["state"]["value"] or "none") if name == "status"
                     else a[name])
            return _RANKS[name].index(field)
        def missing(a):
            return name == "access_scope" and a[name] == "unknown"
    elif name == "sensitive":
        def value(a):
            return -len(a["sensitive_labels"])  # most labels first
        def missing(a):
            return a["sensitive_state"] == "not_analyzed"
    elif name == "calls":
        def value(a):
            return a["usage"]["calls"]
        missing = lambda a: False  # noqa: E731
    else:  # last_seen
        def value(a):
            return a["usage"]["last_seen"]
        def missing(a):
            return a["usage"]["last_seen"] is None
    by_key = sorted(items, key=lambda a: a["api_key"])
    present = sorted((a for a in by_key if not missing(a)), key=value, reverse=reverse)  # stable: api_key order kept
    return [a["api_key"] for a in present + [a for a in by_key if missing(a)]]


@pytest.mark.parametrize("sort", [s for s in SORT_NAMES if s.removeprefix("-") not in ("path", "service", "base_url")])
def test_category_and_number_sorts_follow_the_contract(client, runs, sort):
    got, _ = all_pages(client, runs["main"], sort=sort, limit=3)
    assert [a["api_key"] for a in got] == _expected_order(got, sort)


@pytest.mark.parametrize(
    "sort, order_by",
    [
        ("service", "service, path_template, api_key"),
        ("-service", "service DESC, path_template DESC, api_key"),
        ("-path", "path_template DESC, api_key"),
        ("base_url", "base_url IS NULL, base_url, api_key"),
        ("-base_url", "base_url IS NULL, base_url DESC, api_key"),
    ],
)
def test_text_sorts_use_the_database_collation(client, runs, conn, sort, order_by):
    got, _ = all_pages(client, runs["main"], sort=sort, limit=4)
    db_order = conn.execute(
        f"SELECT api_key FROM result.inventory WHERE run_id = %s ORDER BY {order_by}", (runs["main"],)
    ).fetchall()
    assert [a["api_key"] for a in got] == [r[0] for r in db_order]


def test_sort_external_puts_public_first(client, runs):
    got, _ = all_pages(client, runs["main"], sort="external", limit=5)
    values = [a["external"] for a in got]
    assert values[0] == "public"
    assert values == sorted(values, key=("public", "unknown", "none").index)
    # an empty Base URL goes last in both directions
    for sort in ("base_url", "-base_url"):
        urls = [a["base_urls"] for a in all_pages(client, runs["main"], sort=sort, limit=5)[0]]
        assert urls[-1] == [] and urls[0] != []
        first = [u for u in urls if u]
        assert urls[len(first):] == [[]] * (len(urls) - len(first))


def test_sort_orders(client, runs):
    by_calls, _ = all_pages(client, runs["main"], sort="-calls")
    calls = [a["usage"]["calls"] for a in by_calls]
    assert calls == sorted(calls, reverse=True)
    assert calls.count(120) >= 5  # ties exist, so the api_key tiebreaker matters
    tied = [a["api_key"] for a in by_calls if a["usage"]["calls"] == 120]
    assert tied == sorted(tied)
    by_seen, _ = all_pages(client, runs["main"], sort="-last_seen")
    seen = [a["usage"]["last_seen"] for a in by_seen]
    present = [s for s in seen if s is not None]
    assert seen[: len(present)] == present  # nulls last
    assert present == sorted(present, reverse=True)


@pytest.mark.parametrize("sort", ["path", "-calls", "status"])
def test_offset_pages_match_the_full_list_and_carry_the_total(client, runs, sort):
    full, _ = all_pages(client, runs["main"], sort=sort, limit=500)
    keys = []
    for offset in range(0, 26, 4):
        body = client.get("/api/v1/apis", params={"run_id": runs["main"], "sort": sort, "limit": 4, "offset": offset}).json()
        assert body["total"] == 26
        keys += [a["api_key"] for a in body["items"]]
    assert keys == [a["api_key"] for a in full]


def test_total_counts_the_filtered_apis(client, runs):
    body = client.get("/api/v1/apis", params={"run_id": runs["main"], "method": "GET", "limit": 1}).json()
    got, _ = all_pages(client, runs["main"], method="GET")
    assert body["total"] == len(got) > 1


def test_offset_with_cursor_is_422(client, runs):
    first = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2}).json()
    r = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2, "offset": 2, "cursor": first["next_cursor"]})
    assert r.status_code == 422
    assert r.json()["errors"][0]["loc"] == ["query", "offset"]


def test_cursor_from_other_run_is_400(client, runs):
    first = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2}).json()
    r = client.get("/api/v1/apis", params={"run_id": runs["other"], "limit": 2, "cursor": first["next_cursor"]})
    assert r.status_code == 400
    assert r.headers["content-type"] == "application/problem+json"
    assert r.json()["errors"][0]["loc"] == ["query", "cursor"]


@pytest.mark.parametrize("change", [{"sort": "-calls"}, {"status": "shadow"}, {"q": "users"}])
def test_cursor_with_other_filter_or_sort_is_400(client, runs, change):
    first = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2}).json()
    r = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2, "cursor": first["next_cursor"], **change})
    assert r.status_code == 400


def test_cursor_keeps_working_with_reordered_filter_values(client, runs):
    first = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2, "method": "GET,POST"}).json()
    r = client.get("/api/v1/apis", params={"run_id": runs["main"], "limit": 2, "method": "POST,GET", "cursor": first["next_cursor"]})
    assert r.status_code == 200


# GET /apis/{api_ref}


def test_detail(client, runs):
    payload = fake_apis()[1]
    r = client.get(f"/api/v1/apis/{api_ref.encode(payload['sade.api_key'])}", params={"run_id": runs["main"]})
    assert r.status_code == 200
    assert r.headers["SADE-Run-Id"] == runs["main"]
    body = r.json()
    assert body["api_key"] == payload["sade.api_key"]
    assert body["path_key"] == payload["sade.path_key"]
    assert body["mismatch"] == payload["sade.mismatch"]
    assert body["fields"][0]["in"] == payload["sade.fields"][0]["in"]
    assert body["usage"]["status_counts"] == payload["sade.usage"]["status_counts"]


def test_detail_missing_api_is_404(client, runs):
    r = client.get(f"/api/v1/apis/{api_ref.encode('user-service:GET:/nope')}", params={"run_id": runs["main"]})
    assert r.status_code == 404
    assert r.headers["content-type"] == "application/problem+json"
    assert r.headers["SADE-Run-Id"] == runs["main"]


def test_detail_in_other_run_is_404(client, runs):
    payload = fake_apis()[1]
    r = client.get(f"/api/v1/apis/{api_ref.encode(payload['sade.api_key'])}", params={"run_id": runs["other"]})
    assert r.status_code == 404


def test_history_tells_called_not_called_and_unknown(client, conn):
    """#87: /apis and the detail carry ops.api_history. A call time from an earlier run stays after its logs are gone
    (called); a service with logs and no call of the API (not_called); a service without logs (unknown)."""
    run_id = f"test-history-{uuid.uuid4().hex[:8]}"
    apis = [
        api("user-service", "GET", "/api/history/old", status="documented", sources="code,log"),  # logs gone now
        api("user-service", "GET", "/api/history/never", status="documented", sources="code,log"),
        api("payment-service", "GET", "/api/history/nolog", status="documented", sources="code"),
        api("order-service", "GET", "/api/history/norow", status="documented", sources="code,log", calls=3, minutes_ago=5),
    ]
    keys = [a["sade.api_key"] for a in apis]
    with conn.transaction():
        insert_run(conn, run_id, apis, fake_services(), latest=False)
        conn.execute(
            "INSERT INTO ops.api_history (api_key, service, method, path_template, first_found_at, last_found_at,"
            " first_called_at, last_called_at, last_run_id) VALUES"
            " (%s, 'user-service', 'GET', '/api/history/old', '2026-09-01Z', '2026-11-11Z', '2026-09-02Z', '2026-09-30Z', %s),"
            " (%s, 'user-service', 'GET', '/api/history/never', '2026-10-01Z', '2026-11-11Z', NULL, NULL, %s),"
            " (%s, 'payment-service', 'GET', '/api/history/nolog', '2026-10-01Z', '2026-11-11Z', NULL, NULL, %s)",
            (keys[0], run_id, keys[1], run_id, keys[2], run_id),
        )
    try:
        items, _ = all_pages(client, run_id)
        history = {i["api_key"]: i["history"] for i in items}
        assert history[keys[0]]["last_call"] == "called"
        assert history[keys[0]]["last_called_at"].startswith("2026-09-30")
        assert history[keys[0]]["first_found_at"].startswith("2026-09-01")
        assert history[keys[1]]["last_call"] == "not_called" and history[keys[1]]["last_called_at"] is None
        assert history[keys[1]]["first_found_at"].startswith("2026-10-01")
        assert history[keys[2]]["last_call"] == "unknown" and history[keys[2]]["last_called_at"] is None
        # no history row (a run saved before the table): this run's calls, found times unknown
        assert history[keys[3]]["last_call"] == "called" and history[keys[3]]["first_found_at"] is None
        assert history[keys[3]]["last_called_at"] is not None
        detail = client.get(f"/api/v1/apis/{api_ref.encode(keys[0])}", params={"run_id": run_id}).json()
        assert detail["history"] == history[keys[0]]
    finally:
        with conn.transaction():
            conn.execute("DELETE FROM ops.api_history WHERE api_key = ANY(%s)", (keys,))
            conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))


def test_failed_spec_route_is_searchable_without_losing_attempts(client, conn):
    run_id = f"test-usage-{uuid.uuid4().hex[:8]}"
    row = api("user-service", "GET", "/retired", status="documented", sources="spec+log",
              calls=7, reason="route_not_found")
    row["sade.usage"]["status_counts"] = {"404": 7}
    with conn.transaction():
        insert_run(conn, run_id, [row], fake_services(), latest=False)
    try:
        assert all_pages(client, run_id, state="zombie", usage="route_not_found")[0] == []
        items, _ = all_pages(client, run_id, state="none", usage="route_not_found")
        item, = items
        assert item["usage"]["calls"] == 7 and item["state"]["value"] is None
        assert all_pages(client, run_id, usage="not_called")[0] == []
    finally:
        conn.execute("DELETE FROM result.run WHERE run_id = %s", (run_id,))
