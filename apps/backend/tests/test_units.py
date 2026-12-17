"""Tests that need no database: problem+json, name mapping, cursors, api_ref."""

import base64

import pytest
from fastapi.testclient import TestClient

from sade_backend import api_ref, cursor
import typing

from sade_backend.dev.fake_results import auth_summary_of, external_of, fake_apis
from sade_backend.main import app
from sade_backend.models import ApiDetail, ApiListItem, ApiSort
from sade_backend.services.results import SORT_NAMES

client = TestClient(app)


# problem+json


def assert_problem(response, status):
    assert response.status_code == status
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["status"] == status
    assert isinstance(body["title"], str) and body["title"]
    return body


@pytest.mark.parametrize(
    "query, loc",
    [
        ("sort=size", ["query", "sort"]),
        ("sort=--path", ["query", "sort"]),
        ("auth=open", ["query", "auth"]),
        ("auth=none,,required", ["query", "auth"]),
        ("limit=0", ["query", "limit"]),
        ("limit=501", ["query", "limit"]),
        ("limit=ten", ["query", "limit"]),
        ("status=documented,bogus", ["query", "status"]),
        ("source=code,,log", ["query", "source"]),
        ("method=GET;DROP", ["query", "method"]),
        ("method=G*", ["query", "method"]),
        ("sensitive=maybe", ["query", "sensitive"]),
    ],
)
def test_bad_query_is_422_problem(query, loc):
    body = assert_problem(client.get(f"/api/v1/apis?{query}"), 422)
    assert body["instance"] == "/api/v1/apis"
    assert [e["loc"] for e in body["errors"]] == [loc]
    assert all(set(e) == {"loc", "msg"} for e in body["errors"])


def test_unreadable_cursor_is_400_problem():
    body = assert_problem(client.get("/api/v1/apis?cursor=not-a-cursor"), 400)
    assert body["errors"][0]["loc"] == ["query", "cursor"]


@pytest.mark.parametrize("ref", ["a", "abc=", "ab+c", "_w", base64.urlsafe_b64encode(b"\xff\xfe").decode().rstrip("=")])
def test_unreadable_api_ref_is_400_problem(ref):
    body = assert_problem(client.get(f"/api/v1/apis/{ref}"), 400)
    assert body["errors"][0]["loc"] == ["path", "api_ref"]


def test_unknown_path_is_404_problem():
    assert_problem(client.get("/api/v1/nope"), 404)


def test_wrong_method_is_405_problem():
    assert_problem(client.post("/api/v1/apis"), 405)


def test_openapi_lists_result_models():
    spec = client.get("/api/v1/openapi.json").json()
    assert {"/api/v1/status", "/api/v1/apis", "/api/v1/apis/{api_ref}"} <= set(spec["paths"])
    assert {"StatusResponse", "ApiPage", "ApiListItem", "ApiDetail", "Problem"} <= set(spec["components"]["schemas"])
    assert client.get("/api/v1/docs").status_code == 200


# name mapping (api.md 1-1)


def _keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from _keys(v)


def test_detail_uses_api_names():
    payload = fake_apis()[1]
    out = ApiDetail.model_validate({**payload, "api_ref": "x"}).model_dump(mode="json", by_alias=True)
    assert out["api_key"] == payload["sade.api_key"]
    assert out["method"] == payload["http.request.method"]
    assert out["path_template"] == payload["sade.path_template"]
    assert out["mismatch"] == payload["sade.mismatch"]
    assert out["fields"][0]["in"] == payload["sade.fields"][0]["in"]
    assert out["code"]["db_access"][0]["tables"][0]["schema"] == "public"
    assert not [k for k in _keys(out) if "." in k or k.startswith("sade")]
    assert set(out) == {
        "api_ref", "api_key", "service", "method", "path_template", "path_key", "summary", "sources", "status",
        "hosts", "access", "mismatch", "sensitive_labels", "sensitive_state", "fields", "code", "usage",
        "external", "exposure", "reachable", "gateway_bypass", "exposure_from", "base_urls", "external_paths", "sensitive_analysis",
        "log_via", "external_target", "deprecated", "gateway_probe", "history", "priority", "owner_assignment",
        "observation_reason", "deployment_evidence",
        "auth_evidence", "response_evidence", "access_scope", "access_scope_evidence", "external_access_unconfirmed", "state",
    }
    assert out["external_target"] is False  # rows written before #154 have none
    assert out["gateway_probe"] is False  # rows written before 11-27 have none
    assert out["log_via"] == []  # rows written before #155 have none
    assert out["access"]["auth_summary"] == "required"
    assert out["base_urls"][0] == {"url": "https://api.shop.com", "from": "settings", "calls": None}
    assert {"path": "/v1/users/{}", "from": "log"} in out["external_paths"]


def test_detail_includes_code_owner_candidates_and_api_changes():
    payload = fake_apis()[1].copy()
    payload["sade.code"] = {
        **payload["sade.code"],
        "owner_candidates": [{"handle": "@org/payments", "source_file": ".github/CODEOWNERS",
                              "pattern": "/payments/", "line": 4}],
        "first_change": {"author_login": "alice", "commit": "a" * 40, "at": "2024-01-01T00:00:00Z"},
        "last_change": {"author_login": None, "commit": "b" * 40, "at": "2024-02-01T00:00:00Z"},
    }
    code = ApiDetail.model_validate({**payload, "api_ref": "x"}).model_dump(mode="json")["code"]
    assert code["owner_candidates"] == payload["sade.code"]["owner_candidates"]
    assert code["first_change"] == payload["sade.code"]["first_change"]
    assert code["last_change"] == payload["sade.code"]["last_change"]


def test_rows_before_v1_6_read_with_empty_defaults():
    payload = fake_apis()[0]
    old = {k: v for k, v in payload.items() if k not in ("sade.base_urls", "sade.external_paths")}
    old["sade.access"] = {k: v for k, v in payload["sade.access"].items() if k != "auth_summary"}
    out = ApiDetail.model_validate({**old, "api_ref": "x"}).model_dump(mode="json", by_alias=True)
    assert out["base_urls"] == [] and out["external_paths"] == [] and out["access"]["auth_summary"] == "unknown"
    assert out["code"]["owner_candidates"] == []
    assert out["code"]["first_change"] is None and out["code"]["last_change"] is None


@pytest.mark.parametrize("source", ["spec_servers", "spec_x_internal"])
def test_legacy_spec_exposure_sources_still_read(source):
    payload = {**fake_apis()[0], "sade.exposure_from": [source]}
    out = ApiDetail.model_validate({**payload, "api_ref": "x"}).model_dump(mode="json", by_alias=True)
    assert out["exposure_from"] == [source]


def test_list_item_leaves_out_detail_fields():
    out = ApiListItem.model_validate({**fake_apis()[0], "api_ref": "x"}).model_dump(mode="json", by_alias=True)
    assert "fields" not in out and "code" not in out and "mismatch" not in out
    assert set(out["usage"]) == {"calls", "last_seen", "reason", "undetermined", "gateway_coverage"}
    assert out["usage"]["gateway_coverage"] is None
    assert {"external", "exposure", "reachable", "gateway_bypass", "base_urls"} <= set(out)
    assert "exposure_from" not in out and "external_paths" not in out
    assert "auth_summary" in out["access"]


def test_api_sort_names_match_the_sort_table():
    assert set(typing.get_args(ApiSort)) == set(SORT_NAMES)


def test_fake_apis_cover_the_v1_6_fields():
    apis = fake_apis()
    assert {a["sade.access"]["auth_summary"] for a in apis} == {"required", "none", "mismatch", "unknown"}
    lengths = {len(a["sade.base_urls"]) for a in apis}
    assert 0 in lengths and max(lengths) >= 2
    assert any(a["sade.external_paths"] for a in apis)
    for a in apis:
        assert a["sade.access"]["scope"] is None  # v1.6: not used
        for b in a["sade.base_urls"]:
            assert "/" not in b["url"].removeprefix("https://") and ":" not in b["url"].removeprefix("https://")


@pytest.mark.parametrize(
    "code, spec, summary",
    [
        ("declared", "declared", "required"),
        ("declared", "unknown", "required"),
        ("not_declared", "not_declared", "none"),
        ("unknown", "not_declared", "none"),
        ("not_declared", "declared", "mismatch"),
        ("declared", "not_declared", "mismatch"),
        ("unknown", "unknown", "unknown"),
    ],
)
def test_auth_summary_rule(code, spec, summary):
    assert auth_summary_of(code, spec) == summary


def test_fake_apis_cover_every_exposure_value():
    apis = fake_apis()
    assert {a["sade.external"] for a in apis} == {"public", "none", "unknown"}
    assert {a["sade.exposure"] for a in apis} == {"public", "partner", "internal", "unknown"}
    assert {a["sade.reachable"] for a in apis} == {True, False}
    assert {a["sade.gateway_bypass"] for a in apis} == {True, False}
    assert all(not {"spec_servers", "spec_x_internal"}.intersection(a["sade.exposure_from"]) for a in apis)
    for a in apis:
        assert a["sade.hosts"] == [] or all(":" not in h for h in a["sade.hosts"])  # server names, no port


@pytest.mark.parametrize(
    "exposure, reachable, external",
    [
        ("public", None, "public"),
        ("partner", False, "public"),
        ("unknown", True, "public"),  # never called but reachable: same attack surface
        ("internal", False, "none"),
        ("internal", None, "unknown"),  # `none` needs both kinds of evidence
        ("unknown", False, "unknown"),
        ("unknown", None, "unknown"),
    ],
)
def test_external_rule(exposure, reachable, external):
    assert external_of(exposure, reachable) == external


def test_mismatch_keeps_null_and_empty_apart():
    dumped = [
        ApiDetail.model_validate({**a, "api_ref": "x"}).model_dump(mode="json")["mismatch"] for a in fake_apis()
    ]
    assert None in dumped and [] in dumped
    assert any(m for m in dumped)


# cursor


def _cursor(**over):
    base = dict(run_id="run-1", filters={"method": ["GET"], "q": None}, sort="-calls", last=[120, "svc:GET:/a"])
    return cursor.Cursor(**{**base, **over})


def test_cursor_round_trip():
    c = _cursor()
    token = cursor.encode(c)
    assert "run-1" not in token  # opaque, not plain text
    assert cursor.decode(token) == c


def test_cursor_check_accepts_same_query():
    c = _cursor()
    cursor.check(c, run_id="run-1", filters={"method": ["GET"], "q": None}, sort="-calls")


@pytest.mark.parametrize(
    "run_id, filters, sort",
    [
        ("run-2", {"method": ["GET"], "q": None}, "-calls"),
        ("run-1", {"method": ["POST"], "q": None}, "-calls"),
        ("run-1", {"method": ["GET"], "q": None}, "path"),
    ],
)
def test_cursor_check_rejects_other_run_filter_or_sort(run_id, filters, sort):
    with pytest.raises(cursor.InvalidCursor):
        cursor.check(_cursor(), run_id=run_id, filters=filters, sort=sort)


@pytest.mark.parametrize(
    "token",
    ["", "!!!", base64.urlsafe_b64encode(b"[1,2]").decode(), base64.urlsafe_b64encode(b'{"v":2}').decode()],
)
def test_cursor_decode_rejects_garbage(token):
    with pytest.raises(cursor.InvalidCursor):
        cursor.decode(token)


# api_ref


@pytest.mark.parametrize("key", ["user-service:GET:/api/users/{}", "주문:POST:/주문/{}", "a"])
def test_api_ref_round_trip(key):
    ref = api_ref.encode(key)
    assert "=" not in ref and "+" not in ref and "/" not in ref
    assert api_ref.decode(ref) == key


def test_api_ref_matches_frontend_example():
    # base64url without padding, same as apps/frontend encodeApiRef
    assert api_ref.encode("svc:GET:/a") == "c3ZjOkdFVDovYQ"


@pytest.mark.parametrize("ref", ["", "a", "c3ZjOkdFVDovYQ==", "c3ZjOkdFVDovYR", "ab/c", "/w8"])
def test_api_ref_rejects_bad_refs(ref):
    with pytest.raises(ValueError):
        api_ref.decode(ref)


def test_models_accept_the_contract_nulls_and_database_unresolved():
    from sade_backend.models import ExploreGraph

    payload = fake_apis()[1]
    payload["sade.code"]["access"][0]["arguments"] = None
    payload["sade.code"]["db_access"][0].update(database=None, system=None, tables=None, resolution="unresolved")
    out = ApiDetail.model_validate({**payload, "api_ref": "x"}).model_dump(mode="json", by_alias=True)
    assert out["code"]["access"][0]["arguments"] is None
    assert out["code"]["db_access"][0]["database"] is None
    assert out["mismatch"][0]["field_path"] == ["phoneNumber"] and out["mismatch"][0]["status_code"] == "200"
    graph = ExploreGraph.model_validate(
        {"nodes": [], "edges": [], "truncated": False, "unresolved": [{"from": "svc:a", "kind": "database", "count": 1}]}
    )
    assert graph.model_dump(by_alias=True)["unresolved"][0]["kind"] == "database"


def test_spec_route_with_only_failed_attempts_requires_scoped_state():
    from sade_backend.models import api_state

    usage = {"reason": "route_not_found", "calls": 7, "status_counts": {"404": 7}}
    sources = {"spec": True, "code": False, "log": True}
    state = api_state({"sade.usage": usage, "sade.service_sources": {"code": True, "log": True}}, sources)
    assert state == {"value": None, "missing": ["code"], "days": None, "basis": True, "scope_status": "unconfirmed", "hold": None}
