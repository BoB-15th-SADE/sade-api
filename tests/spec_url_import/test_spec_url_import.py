"""Specifications URL import checks that do not require a live HTTP server."""

import json
import ipaddress
from contextlib import contextmanager

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sade_backend import code_sources
from sade_backend.main import app
from sade_backend.services import spec_fetch


URL = "http://orders:8080/v3/api-docs"
DOCUMENT = {"openapi": "3.1.0", "info": {"title": "Orders", "version": "1"}, "paths": {}}


def _transport(monkeypatch, handler):
    real_client = httpx.Client
    monkeypatch.setattr(spec_fetch, "_internal_address", lambda host, port: ipaddress.ip_address("172.18.0.2"))

    def client(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs["trust_env"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(spec_fetch.httpx, "Client", client)


def test_fetch_accepts_exact_approved_url(monkeypatch):
    raw = json.dumps(DOCUMENT).encode()
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_URLS", URL)
    def answer(request):
        assert request.url.host == "172.18.0.2"
        assert request.headers["host"] == "orders:8080"
        assert request.extensions["sni_hostname"] == "orders"
        return httpx.Response(200, content=raw)
    _transport(monkeypatch, answer)
    assert spec_fetch.fetch_spec(URL) == raw


def test_resolved_address_must_stay_on_internal_network(monkeypatch):
    def resolve(addresses):
        monkeypatch.setattr(spec_fetch.socket, "getaddrinfo", lambda *args, **kwargs:
            [(None, None, None, None, (address, 8080)) for address in addresses])
    resolve(["172.18.0.2"])
    assert str(spec_fetch._internal_address("orders", 8080)) == "172.18.0.2"
    resolve(["172.18.0.2", "169.254.169.254"])
    with pytest.raises(HTTPException) as error:
        spec_fetch._internal_address("orders", 8080)
    assert error.value.status_code == 403


@pytest.mark.parametrize("url", [
    "http://other:8080/v3/api-docs", "http://169.254.169.254/v3/api-docs",
    "http://localhost:8080/v3/api-docs", "http://orders:8080/v3/api-docs?token=secret",
    "http://user:secret@orders:8080/v3/api-docs",
    "http://[::ffff:169.254.169.254]/v3/api-docs",
])
def test_fetch_rejects_unapproved_or_unsafe_url(monkeypatch, url):
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_URLS", URL if "other:8080" in url else f"{URL},{url}")
    with pytest.raises(HTTPException) as error:
        spec_fetch.fetch_spec(url)
    assert error.value.status_code in {403, 422}


@pytest.mark.parametrize("response, status", [
    (httpx.Response(302, headers={"location": "http://elsewhere/v3/api-docs"}), 502),
    (httpx.Response(401), 422),
    (httpx.Response(200, content=b"x" * (spec_fetch.MAX_SPEC_BYTES + 1)), 413),
])
def test_fetch_rejects_redirect_and_oversize(monkeypatch, response, status):
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_URLS", URL)
    _transport(monkeypatch, lambda request: response)
    with pytest.raises(HTTPException) as error:
        spec_fetch.fetch_spec(URL)
    assert error.value.status_code == status


def test_route_uses_file_parser_and_staging(monkeypatch):
    raw = json.dumps(DOCUMENT).encode()
    recorded = {}
    monkeypatch.setattr(code_sources, "fetch_spec", lambda url: raw)

    def stage(raw_bytes, document, service, logical_id, **kwargs):
        recorded.update(raw=raw_bytes, document=document, service=service, logical_id=logical_id, kwargs=kwargs)
        return {"spec_id": "spec", "job_id": "job", "source": "upload"}

    monkeypatch.setattr(code_sources, "_stage_spec", stage)
    response = TestClient(app).post("/api/v1/specs/from-url", json={"service": "orders", "url": URL})
    assert response.status_code == 202
    assert recorded == {"raw": raw, "document": DOCUMENT, "service": "orders", "logical_id": None,
                        "kwargs": {"filename": "api-docs", "import_method": "url"}}


def test_route_rejects_invalid_document_before_staging(monkeypatch):
    monkeypatch.setattr(code_sources, "fetch_spec", lambda url: b"<html>Swagger UI</html>")
    response = TestClient(app).post("/api/v1/specs/from-url", json={"service": "orders", "url": URL})
    assert response.status_code == 422


def test_url_import_stages_original_and_conversion_job_without_storing_url(monkeypatch):
    calls = []

    class Connection:
        @contextmanager
        def transaction(self):
            yield

        def execute(self, query, parameters):
            calls.append((query, parameters))

    @contextmanager
    def connect():
        yield Connection()

    monkeypatch.setattr(code_sources.db, "connect", connect)
    monkeypatch.setattr(code_sources.jobs, "enqueue", lambda *args, **kwargs: "job")
    raw = json.dumps(DOCUMENT).encode()
    result = code_sources._stage_spec(raw, DOCUMENT, "orders", None, import_method="url")
    assert result["job_id"] == "job" and result["source"] == "upload"
    _, parameters = next(call for call in calls if "INSERT INTO staging.openapi_spec" in call[0])
    assert parameters[1].obj == {"upload_id": result["spec_id"], "import_method": "url"}
    assert parameters[5] == raw
    assert URL not in str(parameters)
