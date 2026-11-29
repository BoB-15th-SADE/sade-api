import asyncio
from contextlib import nullcontext

import httpx
import pytest

from sade_backend.api import results as result_routes
from sade_backend.dev.fake_results import api
from sade_backend.main import app
from sade_backend.models import ApiDetail, ApiListItem, ApiPage
from sade_backend.services.results import _api_where


@pytest.mark.parametrize("source_present", [False, True])
def test_legacy_inventory_has_explicit_unknown_sources_and_access_scope(source_present):
    payload = api("user-service", "GET", "/items", status="documented", sources="c")
    payload["api_ref"] = "api-ref"
    payload.pop("sade.sources")
    if source_present:
        payload["sade.sources"] = None
    payload["sade.external"] = "public"
    item = ApiListItem.model_validate(payload)
    assert item.sources.model_dump() == {"code": False, "spec": False, "log": False}
    assert item.access_scope == "unknown"
    assert item.external_access_unconfirmed is True
    assert item.auth_evidence is None


def test_api_detail_serializes_auth_and_conditional_responses():
    payload = api("user-service", "GET", "/items", status="documented", sources="c")
    payload["api_ref"] = "api-ref"
    loc = {"file": "routes.ts", "line": 7}
    payload["sade.auth_evidence"] = {
        "mode": "optional", "conditions": ["credential_branch_skipped"],
        "declarations": [{"name": "mode", "values": ["guest"], "source": loc}],
        "checks": [{"kind": "credential_read", **loc}],
    }
    payload["sade.response_evidence"] = [{
        "basis": "conditional", "source": loc, "conditions": ["choice"],
        "responses": [{"status_code": "202", "headers": [
            {"name": "x-status", "schema": {"type": "string"}},
        ], "body": {"state": "absent"}}],
    }]
    payload["sade.access_scope_evidence"] = [
        {"scope": "internal", "environment": "test", "source": "code", "disposition": "overridden",
         "reason": "superseded", "state": "unresolved", "location": loc},
        {"scope": "public", "environment": "test", "source": "code", "disposition": "forward",
         "reason": "policy_verified", "state": "confirmed", "host_independent": True, "location": loc},
    ]
    response = ApiDetail.model_validate(payload).model_dump(by_alias=True)
    assert response["auth_evidence"] == payload["sade.auth_evidence"]
    assert response["response_evidence"] == payload["sade.response_evidence"]
    assert response["access_scope_evidence"][0]["disposition"] == "overridden"
    assert response["access_scope_evidence"][1]["host_independent"] is True


def test_access_scope_and_legacy_external_are_independent_http_filters(monkeypatch):
    def list_apis(_conn, _response, _run, filters, *_args):
        assert filters.access_scope == ("partner", "unknown")
        assert filters.external == ("public",)
        terms, params = _api_where("example", filters)
        assert any("payload->>'sade.access_scope'" in term and "ELSE 'unknown'" in term for term in terms)
        assert "external = ANY(%s)" in terms
        assert params == ["example", ["public"], ["partner", "unknown"]]
        return ApiPage(items=[], next_cursor=None, total=0)

    monkeypatch.setattr(result_routes.db, "connection", lambda: nullcontext())
    monkeypatch.setattr(result_routes, "_list", list_apis)

    async def requests():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            combined = await client.get("/api/v1/apis?access_scope=partner,unknown&external=public")
            invalid = await client.get("/api/v1/apis?access_scope=none")
        assert combined.status_code == 200
        assert invalid.status_code == 422

    asyncio.run(requests())
