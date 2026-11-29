import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from psycopg.types.json import Jsonb

from sade_backend.api import red_checks as routes
from sade_backend.services import red_checks as red


@pytest.mark.parametrize(("role_id", "expected_status", "observation"), [
    ("guest", 401, "login_required"),
    ("member-a", 200, "fixture_returned"),
    ("member-b", 403, "forbidden"),
])
def test_sample_policies(role_id, expected_status, observation):
    app = FastAPI()
    app.include_router(routes.fixture)
    headers = {} if role_id == "guest" else {"Authorization": "Bearer " + red.demo_token(role_id)}
    with TestClient(app) as client:
        reply = client.get("/internal/red-fixture/orders/sample", headers=headers)
    assert reply.status_code == expected_status
    assert red.observe(red.DEMO_API, reply.status_code, reply.content) == observation


@pytest.mark.parametrize(("status", "content", "access", "verdict"), [
    (200, b'{"fixture_id":"sample-order-a"}', "allow", "match"),
    (200, b'{"fixture_id":"sample-order-a"}', "forbidden", "mismatch"),
    (200, b'{"error":"login_required"}', "allow", "inconclusive"),
    (403, b'{"fixture_id":"sample-order-a","error":"forbidden"}', "forbidden", "mismatch"),
    (403, b'{"error":"forbidden","data":{"fixture_id":"sample-order-a"}}', "forbidden", "inconclusive"),
    (403, b'{"error":"forbidden"}', "allow", "mismatch"),
    (401, b'{"error":"login_required"}', "forbidden", "inconclusive"),
    (403, b'<html>Upstream failure</html>', "forbidden", "inconclusive"),
    (502, b'{}', "allow", "inconclusive"),
])
def test_interpret_status_and_fixture_body(status, content, access, verdict):
    observation = red.observe(red.DEMO_API, status, content)
    assert red.finish({"expected_access": access}, status, observation)["verdict"] == verdict


def test_catalog_hides_internal_data_and_rejects_url_overrides(monkeypatch, tmp_path):
    monkeypatch.setattr(red, "CATALOG_FILE", tmp_path / "missing.json")
    catalog = red.catalog()["environments"]
    public_json = json.dumps(catalog)
    for private in ("origin", "token_env", "fixture_id", "sample-order-a", "127.0.0.1"):
        assert private not in public_json
    assert catalog[0]["apis"][0]["scenarios"][0]["roles"][0]["expected_en"]
    with pytest.raises(ValidationError):
        red.RunInput(environment_id=red.DEMO_ID, api_id="get-order", scenario_id="login", role_id="guest",
                     url="http://example.invalid/")
    env = red.DEMO.model_dump()
    env["origin"] = "https://example.invalid:443"
    with pytest.raises(ValidationError):
        red.Environment.model_validate(env)


def test_configured_local_qa_get_is_sent_once_and_never_follows_redirect(monkeypatch, tmp_path):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, self.headers.get("Authorization")))
            self.send_response(302)
            self.send_header("Location", "/different-fixture")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = red.DEMO.model_dump()
        env.update(id="qa", origin=f"http://127.0.0.1:{server.server_port}")
        api = env["apis"][0]
        api["request_path"] = "/qa/orders/sample"
        api["scenarios"][1]["roles"][0]["token_env"] = "SADE_RED_QA_ORDER_OWNER"
        monkeypatch.setattr(red, "CATALOG_FILE", tmp_path / "red-checks.json")
        red.CATALOG_FILE.write_text(json.dumps({"environments": [env]}), encoding="utf-8")
        env = red.environments()[1]
        api = env.apis[0]
        role = api.scenarios[1].roles[0]
        monkeypatch.delenv("SADE_RED_QA_ORDER_OWNER", raising=False)
        assert red.read_once(env, api, role) == (None, "credential_unavailable")
        assert not calls
        monkeypatch.setenv("SADE_RED_QA_ORDER_OWNER", "dedicated-fixture-test")
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        assert red.read_once(env, api, role) == (302, "unknown_response")
        assert calls == [("/qa/orders/sample", "Bearer dedicated-fixture-test")]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_duplicate_run_returns_stored_result_without_another_request(client, monkeypatch):
    calls = []

    def fetch(*args):
        calls.append(True)
        return 401, "login_required"

    monkeypatch.setattr(red, "read_once", fetch)
    run = {"environment_id": red.DEMO_ID, "api_id": "get-order", "scenario_id": "login",
           "role_id": "guest", "request_id": str(uuid4())}
    first = client.post("/api/v1/red-checks/runs", json=run)
    assert first.status_code == 200, first.text
    assert first.json()["verdict"] == "match"
    assert client.post("/api/v1/red-checks/runs", json=run).json() == first.json()
    assert client.get("/api/v1/red-checks/runs/" + run["request_id"]).json() == first.json()
    assert client.post("/api/v1/red-checks/runs", json={**run, "role_id": "member-a"}).status_code == 409
    assert len(calls) == 1


def test_results_history_includes_interrupted_checks_and_preserves_total_on_empty_pages(client, conn, monkeypatch):
    url = "/api/v1/red-checks/runs"
    monkeypatch.setattr(red, "read_once", lambda *_: (403, "forbidden"))
    # A denied owner gives a deterministic mismatch without contacting a server.
    request_id = str(uuid4())
    response = client.post(url, json={"environment_id": red.DEMO_ID, "api_id": "get-order",
                                      "scenario_id": "ownership", "role_id": "member-a", "request_id": request_id})
    assert response.status_code == 200
    result = response.json()
    stale_id, active_id = str(uuid4()), str(uuid4())
    for run_id, age in [(stale_id, 3), (active_id, 0)]:
        selection = {**result, "id": run_id}
        conn.execute("INSERT INTO ops.red_check_run(id, selection, created_at) VALUES (%s,%s,now() - %s * interval '1 minute')",
                     (run_id, Jsonb(selection), age))
    rows = client.get(url).json()["items"]
    ids = [row["id"] for row in rows]
    assert active_id not in ids
    assert ids.index(request_id) < ids.index(stale_id)
    scope = {"service": red.DEMO_API.service, "method": "GET", "path": red.DEMO_API.path}
    same_api = client.get(url, params=scope).json()["items"]
    assert request_id in [row["id"] for row in same_api]
    assert all(all(row[key] == value for key, value in scope.items()) for row in same_api)
    for different in [{"service": "another-service"}, {"method": "POST"}, {"path": "/orders/other"}]:
        assert client.get(url, params={**scope, **different}).json() == {"items": [], "total": 0}
    assert client.get(url, params={"verdict": "inconclusive"}).json()["items"][-1]["observation"] == "interrupted"
    mismatch = client.get(url, params={"verdict": "mismatch", "limit": 1}).json()
    assert mismatch["items"] == [result]
    assert client.get(url, params={"verdict": "mismatch", "offset": mismatch["total"]}).json() == {
        "items": [], "total": mismatch["total"]}
    assert client.get(url, params={"limit": 101}).status_code == 422


def test_rate_limit_preserves_existing_result_and_rolls_back_excess_request(client, conn, monkeypatch):
    env = red.DEMO.model_copy(update={"id": "limit-test"})
    monkeypatch.setattr(red, "environments", lambda: [env])
    monkeypatch.setattr(red, "RUNS_PER_MINUTE", 1)
    sent = []
    def reply(*args):
        sent.append(1)
        return 401, "login_required"
    monkeypatch.setattr(red, "read_once", reply)
    url = "/api/v1/red-checks/runs"
    request = {"environment_id": env.id, "api_id": "get-order", "scenario_id": "login",
               "role_id": "guest", "request_id": str(uuid4())}
    saved = client.post(url, json=request)
    assert saved.status_code == 200
    assert client.post(url, json=request).json() == saved.json()
    rejected = str(uuid4())
    assert client.post(url, json={**request, "request_id": rejected}).status_code == 429
    assert not conn.execute("SELECT 1 FROM ops.red_check_run WHERE id=%s", (rejected,)).fetchone()
    assert len(sent) == 1
