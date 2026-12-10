"""Rows that are not APIs stay stored but leave the inventory list and its counts (mapping_rules.md 4장).

gateway_probe: a request the gateway answered itself for a path no code or spec declares.
external_target: a call our services made to a host outside them; Flow's External edge reads these rows.
Skipped unless SADE_TEST_DATABASE_URL is set.
"""

import csv
import io
import os
import uuid

import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_apis, fake_services, insert_run

pytestmark = pytest.mark.skipif(not os.environ.get("SADE_TEST_DATABASE_URL"), reason="SADE_TEST_DATABASE_URL is not set")

LISTED = len(fake_apis())


def _flag(row: dict, name: str) -> dict:
    return {**row, f"sade.{name}": True}


@pytest.fixture(scope="module")
def run_id(conn):
    run = f"test-hidden-{uuid.uuid4().hex[:8]}"
    probes = [
        # Methods no listed API has, so the method facet shows whether hidden rows leak into it.
        _flag(api("order-service", "PROPFIND", "/api/graphql", status="shadow", sources="log", calls=3), "gateway_probe"),
        _flag(api("order-service", "PROPFIND", "/graphql/api", status="shadow", sources="log", calls=1), "gateway_probe"),
    ]
    external = [_flag(api("user-service", "REPORT", "/api/v1/filescan", status="shadow", sources="log", calls=2,
                          labels=("hidden_label",)), "external_target")]
    observation = {**api("order-service", "PUT", "/unknown", status="unknown", sources="log", calls=2),
                   "sade.observation_reason": "only_404_405"}
    with conn.transaction():
        insert_run(conn, run, fake_apis() + probes + external + [observation], fake_services(), latest=False)
    yield run
    conn.execute("DELETE FROM result.run WHERE run_id = %s", (run,))


def _items(client, run, **query):
    out, cursor = [], None
    while True:
        r = client.get("/api/v1/apis", params={"run_id": run, "limit": 7, **query, **({"cursor": cursor} if cursor else {})})
        assert r.status_code == 200, r.text
        body = r.json()
        out += body["items"]
        cursor = body["next_cursor"]
        if cursor is None:
            return out, body["total"]


def test_default_list_leaves_hidden_rows_out(client, run_id):
    items, total = _items(client, run_id)
    assert total == len(items) == LISTED
    assert not any(i["gateway_probe"] or i["external_target"] for i in items)
    # kind=api is the default said out loud.
    assert _items(client, run_id, kind="api")[1] == LISTED


def test_kind_filter_shows_hidden_rows(client, run_id):
    probes, total = _items(client, run_id, kind="gateway_probe")
    assert total == 2 and {i["path_template"] for i in probes} == {"/api/graphql", "/graphql/api"}
    assert all(i["gateway_probe"] for i in probes)
    external, total = _items(client, run_id, kind="external_target")
    assert total == 1 and external[0]["external_target"] is True
    observations, total = _items(client, run_id, kind="observation")
    assert total == 1 and observations[0]["observation_reason"] == "only_404_405"
    both, total = _items(client, run_id, kind="external_target,gateway_probe")
    assert total == 3
    every, total = _items(client, run_id, kind="api,gateway_probe,external_target")
    assert total == len(every) == LISTED + 3


def test_kind_filter_is_checked(client, run_id):
    assert client.get("/api/v1/apis", params={"run_id": run_id, "kind": "probe"}).status_code == 422
    r = client.get("/api/v1/apis", params=[("run_id", run_id), ("kind", "api"), ("kind", "gateway_probe")])
    assert r.status_code == 422


def test_hidden_rows_keep_their_details(client, run_id):
    probe = _items(client, run_id, kind="gateway_probe")[0][0]
    r = client.get(f"/api/v1/apis/{probe['api_ref']}", params={"run_id": run_id})
    assert r.status_code == 200 and r.json()["gateway_probe"] is True
    assert api_ref.decode(probe["api_ref"]).startswith("order-service:PROPFIND:")


def test_status_counts_listed_apis_and_hidden_apart(client, run_id):
    counts = client.get("/api/v1/status", params={"run_id": run_id}).json()["counts"]
    assert counts["apis"] == LISTED
    assert counts["hidden"] == {"gateway_probe": 2, "external_target": 1, "observation": 1}
    assert sum(counts["by_status"].values()) == LISTED
    assert sum(counts["by_priority"].values()) == sum(counts["by_priority_status"].values()) == LISTED
    assert sum(counts["by_analysis"].values()) == LISTED
    assert counts["sensitive_apis"] == sum(1 for a in fake_apis() if a["sade.sensitive_labels"])


def test_facets_count_listed_apis_and_every_kind(client, run_id):
    facets = client.get("/api/v1/apis/facets", params={"run_id": run_id}).json()
    assert "PROPFIND" not in {f["value"] for f in facets["methods"]}
    assert "REPORT" not in {f["value"] for f in facets["methods"]}
    assert "hidden_label" not in {f["value"] for f in facets["labels"]}
    assert sum(f["count"] for f in facets["methods"]) == LISTED
    assert facets["observation_reasons"] == [{"value": "only_404_405", "count": 1}]
    assert facets["kinds"] == [{"value": "api", "count": LISTED}, {"value": "gateway_probe", "count": 2},
                               {"value": "external_target", "count": 1}, {"value": "observation", "count": 1}]


def test_overview_counts_leave_hidden_rows_out(client, run_id):
    body = client.get("/api/v1/overview/assets", params={"run_id": run_id}).json()
    assert body["counts"]["apis"] == LISTED and body["counts"]["hidden"]["gateway_probe"] == 2
    assert sum(body["exposure_counts"].values()) == LISTED
    assert sum(body["access_scope_counts"].values()) == LISTED
    assert body["source_counts"]["log"] == sum(1 for a in fake_apis() if a["sade.sources"]["log"])
    assert body["metric_history"][-1]["apis"] == LISTED


def test_services_and_sensitive_types_leave_hidden_rows_out(client, run_id):
    items = client.get("/api/v1/services", params={"run_id": run_id, "limit": 100}).json()["items"]
    by_name = {i["service"]: i["counts"]["apis"] for i in items}
    for name in ("order-service", "user-service"):
        assert by_name[name] == sum(1 for a in fake_apis() if a["sade.service"] == name)
    types = client.get("/api/v1/sensitive/types", params={"run_id": run_id}).json()["items"]
    assert "hidden_label" not in {t["label"] for t in types}


def test_export_follows_the_list(client, run_id):
    rows = list(csv.reader(io.StringIO(client.get("/api/v1/apis/export", params={"run_id": run_id}).text.lstrip("﻿"))))
    assert len(rows) - 1 == LISTED
    rows = list(csv.reader(io.StringIO(client.get(
        "/api/v1/apis/export", params={"run_id": run_id, "kind": "gateway_probe"}).text.lstrip("﻿"))))
    assert len(rows) - 1 == 2
