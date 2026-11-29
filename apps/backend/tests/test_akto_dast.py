"""Exercise bundled YAML through a real loopback QA server (synthetic responses only)."""

from uuid import uuid4

import httpx
import pytest

from sade_backend.problems import ProblemException
from sade_backend.services import akto_dast, red_checks


@pytest.fixture
def qa_server(monkeypatch):
    paths = []
    state = {"cors": "*", "redis": True, "body": b'{"fixture_id":"sample-order-a"}',
             "root": b"not Django", "nginx": b"missing", "rails": b"missing"}

    def handle(request: httpx.Request):
        assert request.url.host == "127.0.0.1"
        assert request.method == "GET"
        paths.append(request.url.path)
        if request.url.path == "/internal/red-fixture/orders/sample":
            return httpx.Response(200, headers={"Content-Type": "application/json",
                "Access-Control-Allow-Origin": state["cors"]},
                stream=httpx.ByteStream(state["body"]))
        if request.url.path == "/":
            return httpx.Response(200, stream=httpx.ByteStream(state["root"]))
        if request.url.path.endswith("/nginx_status"):
            return httpx.Response(200, stream=httpx.ByteStream(state["nginx"]))
        if request.url.path.endswith("/cy8Ku20LH6V6Yc0q0pJX"):
            return httpx.Response(200, stream=httpx.ByteStream(state["rails"]))
        if request.url.path == "/internal/red-fixture/orders/sample/redis.conf" and state["redis"]:
            return httpx.Response(200, headers={"Content-Type": "application/octet-stream"},
                stream=httpx.ByteStream(b"bind 127.0.0.1\nprotected-mode yes\nport 6379\n"))
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": "https://example.invalid/"})
        return httpx.Response(404, headers={"Content-Type": "text/plain"}, stream=httpx.ByteStream(b"missing"))

    client_class = httpx.Client
    monkeypatch.setattr(akto_dast.httpx, "Client", lambda **kwargs: client_class(
        transport=httpx.MockTransport(handle), **kwargs))
    yield red_checks.DEMO, paths, state


def _execute(env, name):
    return akto_dast.execute(env, red_checks.DEMO_API, red_checks._MEMBER_A, akto_dast.TEMPLATES[name])


def test_get_and_full_template_validation(qa_server):
    env, paths, state = qa_server
    assert len(akto_dast.catalog()["templates"]) == 48
    assert sum(t["executable"] for t in akto_dast.catalog()["templates"]) == 39

    exposed = _execute(env, "REDIS_CONFIG")
    assert exposed["verdict"] == "fail"
    assert exposed["requests"] == [{"path": "/internal/red-fixture/orders/sample/redis.conf", "status_code": 200, "outcome": "fail"}]
    assert paths == ["/internal/red-fixture/orders/sample", "/internal/red-fixture/orders/sample/redis.conf"]
    assert "protected-mode" not in str(exposed)  # response body is never persisted

    state["redis"] = False
    assert _execute(env, "REDIS_CONFIG")["verdict"] == "pass"
    state["cors"] = "*"
    cors = _execute(env, "CORS_MISCONFIGURATION_ALL_ORIGIN")
    assert cors["verdict"] == "fail" and cors["checked"] == 1
    state["cors"] = "https://app.example.test"
    assert _execute(env, "CORS_MISCONFIGURATION_ALL_ORIGIN")["verdict"] == "not_applicable"


def test_absolute_template_paths_are_rooted_at_qa_origin(qa_server):
    env, paths, _ = qa_server
    result = _execute(env, "APACHE_SERVER_FILES_EXPOSED")
    assert result["verdict"] == "pass"
    assert result["requests"][0]["path"].startswith("/")
    assert all(not path.startswith(red_checks.DEMO_API.request_path + "/") for path in paths[1:])
    assert paths[1:] == akto_dast.TEMPLATES["APACHE_SERVER_FILES_EXPOSED"].paths


def test_live_response_body_probes(qa_server):
    env, paths, state = qa_server
    state["root"] = b"The install worked successfully!"
    assert _execute(env, "DJANGO_DEFAULT_HOMEPAGE_ENABLED")["verdict"] == "fail"
    assert paths[-1] == "/"
    state["body"] = b"<!doctype html>"
    state["nginx"] = b"Active connections: 1"
    assert _execute(env, "NGINX_STATUS_VISIBLE")["verdict"] == "fail"
    state["rails"] = b"Rails.root /app Trace"
    assert _execute(env, "RAILS_DEBUG_MODE_ENABLED")["verdict"] == "fail"


def test_unsupported_templates_and_unregistered_credentials_rejected(qa_server, monkeypatch):
    env, paths, _ = qa_server
    with pytest.raises(ProblemException):
        _execute(env, "MISCONFIGURED_HSTS_HEADER")
    role = red_checks.Role(id="qa", label="QA", access="allow", token_env="SADE_RED_QA_TEST")
    monkeypatch.delenv("SADE_RED_QA_TEST", raising=False)
    configured = env.model_copy(update={"id": "qa"})
    with pytest.raises(ProblemException):
        akto_dast.execute(configured, red_checks.DEMO_API, role, akto_dast.TEMPLATES["REDIS_CONFIG"])
    assert not paths


@pytest.mark.parametrize("template_id", [t.id for t in akto_dast.TEMPLATES.values()
                                         if not akto_dast.unsupported_reason(t)])
def test_every_executable_template_returns_a_verdict(qa_server, template_id):
    env, paths, _ = qa_server
    result = _execute(env, template_id)
    # Count the HTTP requests observed by the transport, not just the verdict object.
    assert paths and paths[0] == red_checks.DEMO_API.request_path
    assert len(paths) == result["checked"]
    assert result["verdict"] in {"pass", "fail", "inconclusive", "not_applicable"}
    assert result["checked"] <= akto_dast.MAX_REQUESTS + 1
    if result["verdict"] in {"pass", "fail"}:
        assert len(result["requests"]) == len(paths) - (akto_dast.TEMPLATES[template_id].kind != "passive")
    assert all("response_payload" not in check for check in result["requests"])


def test_run_is_idempotent_and_keeps_evidence_only(client, monkeypatch):
    monkeypatch.setattr(akto_dast, "execute", lambda *_: {
        "verdict": "pass", "observation": "Template validation did not match.", "requests": [], "checked": 1})
    body = {"environment_id": red_checks.DEMO_ID, "api_id": "get-order", "role_id": "member-a",
            "template_id": "REDIS_CONFIG", "request_id": str(uuid4())}
    url = "/api/v1/red-checks/akto/runs"
    first = client.post(url, json=body)
    assert first.status_code == 200, first.text
    assert client.post(url, json=body).json() == first.json()
    assert client.get(url + "/" + body["request_id"]).json() == first.json()
    assert first.json() in client.get(url).json()["items"]
    assert client.post(url, json={**body, "template_id": "MSMTP_CONFIG"}).status_code == 409
    assert client.post(url, json={**body, "template_id": "MISCONFIGURED_HSTS_HEADER",
                                  "request_id": str(uuid4())}).status_code == 422
