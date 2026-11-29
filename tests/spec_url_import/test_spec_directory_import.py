"""Discover OpenAPI JSON files from one approved directory listing."""

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sade_backend.main import app
from sade_backend.services import spec_fetch


DIRECTORY = "https://specs.example.com/spec/"


def test_single_spec_url_import_endpoint_is_removed():
    assert "/api/v1/specs/from-url" not in app.openapi()["paths"]
    response = TestClient(app).post("/api/v1/specs/from-url", json={
        "service": "orders", "url": "https://specs.example.com/spec/orders.json"})
    assert response.status_code in (404, 405)


def test_directory_fetch_rejects_mixed_internal_and_non_internal_dns(monkeypatch):
    monkeypatch.setattr(spec_fetch.socket, "getaddrinfo", lambda *args, **kwargs: [
        (None, None, None, None, (address, 8080))
        for address in ("172.18.0.2", "169.254.169.254")])
    with pytest.raises(HTTPException) as error:
        spec_fetch._internal_address("specs", 8080)
    assert error.value.status_code == 403


def _transport(monkeypatch, handler, address="93.184.216.34"):
    real_client = httpx.Client
    monkeypatch.setattr(spec_fetch.socket, "getaddrinfo", lambda *args, **kwargs:
        [(None, None, None, None, (address, 443))])

    def client(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs["trust_env"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(spec_fetch.httpx, "Client", client)


def test_discovers_only_direct_json_files_and_fetches_selected_file(monkeypatch):
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_PUBLIC_DIRECTORIES", DIRECTORY)
    listing = b'''<a href="../admin.json">parent</a><a href="cart.json">cart.json</a>
        <a href="customer.json">customer.json</a><a href="nested/hidden.json">nested</a>
        <a href="https://elsewhere.example/secret.json">other</a><a href="notes.txt">notes</a>
        <a href="%2e%2e%2fsecret.json">encoded</a>'''
    seen = []

    def answer(request):
        seen.append(str(request.url))
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "specs.example.com"
        assert request.extensions["sni_hostname"] == "specs.example.com"
        return httpx.Response(200, content=listing if request.url.path == "/spec/" else b'{"openapi":"3.1.0"}')

    _transport(monkeypatch, answer)
    assert spec_fetch.discover_spec_directory(DIRECTORY) == ["cart.json", "customer.json"]
    assert spec_fetch.fetch_directory_spec(DIRECTORY, "cart.json") == b'{"openapi":"3.1.0"}'
    assert seen == ["https://93.184.216.34/spec/", "https://93.184.216.34/spec/cart.json"]


def test_directory_requires_approval_and_public_https_address(monkeypatch):
    with pytest.raises(HTTPException) as error:
        spec_fetch.discover_spec_directory(DIRECTORY)
    assert error.value.status_code == 403
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_PUBLIC_DIRECTORIES", DIRECTORY)
    _transport(monkeypatch, lambda request: httpx.Response(200, text='<a href="cart.json">cart</a>'),
               address="127.0.0.1")
    with pytest.raises(HTTPException) as error:
        spec_fetch.discover_spec_directory(DIRECTORY)
    assert error.value.status_code == 403


@pytest.mark.parametrize("filename", ["../secret.json", "nested/cart.json", "%2e%2e.json", "cart.json?key=x"])
def test_cannot_fetch_outside_approved_directory(monkeypatch, filename):
    monkeypatch.setenv("SADE_SPEC_FETCH_ALLOWED_PUBLIC_DIRECTORIES", DIRECTORY)
    with pytest.raises(HTTPException) as error:
        spec_fetch.fetch_directory_spec(DIRECTORY, filename)
    assert error.value.status_code == 422
