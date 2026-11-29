"""Test runs over many inventory APIs: once-per-run checks, per-API checks and the code-based auth checks."""

from uuid import uuid4

import httpx
import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis, fake_services, insert_run
from sade_backend.services import akto_dast, dast_batch

ORIGIN = "http://qa.test:8080"
TOKEN = "Bearer qa-only-token"


@pytest.fixture
def qa(monkeypatch):
    """QA server: /api/users opens without sign-in (a finding), /api/users/1 asks for it, /redis.conf is exposed."""
    sent: list[httpx.Request] = []

    def handle(request: httpx.Request):
        sent.append(request)
        signed_in = request.headers.get("Authorization") == TOKEN
        path = request.url.path
        json_ = {"Content-Type": "application/json"}
        if path == "/redis.conf":
            return httpx.Response(200, headers={"Content-Type": "application/octet-stream"},
                                  stream=httpx.ByteStream(b"bind 0.0.0.0\nprotected-mode no\nport 6379\n"))
        if path == "/api/users":
            return httpx.Response(200, headers=json_, stream=httpx.ByteStream(b"[]"))
        if path == "/api/users/1":
            if not signed_in:
                return httpx.Response(401, stream=httpx.ByteStream(b""))
            return httpx.Response(200, headers=json_, stream=httpx.ByteStream(b'{"id": 1, "email": "a@test"}'))
        if path == "/api/open":
            return httpx.Response(200, headers=json_, stream=httpx.ByteStream(b'{"items": [{"phone": "010"}]}'))
        return httpx.Response(404, stream=httpx.ByteStream(b"missing"))

    real = httpx.Client
    monkeypatch.setattr(dast_batch.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handle), **kw))
    monkeypatch.setattr(dast_batch, "REQUESTS_PER_SECOND", 10_000)
    monkeypatch.setenv(dast_batch.TARGETS_ENV, f"api.shop.com={ORIGIN}, broken, pay.shop.com=ftp://x")
    monkeypatch.setenv(akto_dast.AUTHORIZATION_ENV, TOKEN)
    return sent


def _api(path, code, sensitive=()):
    return {"api_ref": "ref", "service": "user-service", "path_template": path, "path": path, "priority_grade": "P1",
            "code": code, "sensitive": list(sensitive), "hosts": ["api.shop.com"]}


def _send():
    return dast_batch._Sender(httpx.Client(follow_redirects=False, trust_env=False), 1e12)


def _ids(found):
    return {f["check_id"]: f for f in found}


def test_the_check_list_holds_runnable_templates_and_code_checks():
    scopes = {c.id: c.scope for c in dast_batch.checks()}
    assert len(scopes) == 41 and scopes[dast_batch.CODE_AUTH] == "code"
    assert "OPEN_REDIRECT_IN_PATH" not in scopes  # follows redirects: not runnable


def test_targets_map_hosts_to_qa_addresses_and_widen_single_runs(qa):
    assert dast_batch.qa_targets() == {"api.shop.com": ORIGIN}
    assert ORIGIN in akto_dast.allowed_origins()


def test_code_auth_reports_an_api_open_without_sign_in(qa):
    send = _send()
    opened = dast_batch._test_api(send, ORIGIN, _api("/api/users", [dast_batch.CODE_AUTH]), [])
    guarded = dast_batch._test_api(send, ORIGIN, _api("/api/users/1", [dast_batch.CODE_AUTH]), [])
    assert _ids(opened["findings"])[dast_batch.CODE_AUTH]["note"] == "HTTP 200 without credentials."
    assert guarded["findings"] == [] and guarded["base_status"] == 200
    assert [r.headers.get("Authorization") for r in qa] == [TOKEN, None, TOKEN, None]
    assert "qa-only-token" not in repr([opened, guarded]) and "a@test" not in repr(guarded)


def test_code_anon_compares_sensitive_field_names_only(qa):
    out = dast_batch._test_api(_send(), ORIGIN, _api("/api/open", [dast_batch.CODE_ANON], ["phone", "email"]), [])
    finding = _ids(out["findings"])[dast_batch.CODE_ANON]
    assert finding["verdict"] == "fail" and finding["note"] == "phone" and "010" not in repr(out)


def test_checks_that_request_paths_run_once_at_the_qa_root(qa):
    plans = [p for p in akto_dast.PLANS.values() if p.scope in ("host", "api_probe")]
    found = _ids(dast_batch._test_host(_send(), ORIGIN, plans))
    assert found["REDIS_CONFIG"]["verdict"] == "fail" and found["REDIS_CONFIG"]["requests"][0]["path"] == "/redis.conf"
    urls = [str(r.url) for r in qa]
    assert len(urls) == len(set(urls)) == len({dast_batch._host_path(t) for p in plans for t in p.targets})


def test_auth_verdicts():
    assert dast_batch._auth_verdict(403, {})[0] == "pass"
    assert dast_batch._auth_verdict(302, {"location": "/login"})[0] == "pass"
    assert dast_batch._auth_verdict(404, {})[0] == "inconclusive"
    assert dast_batch._auth_verdict(None, None)[0] == "inconclusive"
    assert dast_batch._auth_verdict(204, {})[0] == "fail"


def test_a_test_run_from_the_inventory(conn, client, qa, monkeypatch):
    run = "dast-test-" + uuid4().hex
    apis = fake_apis()
    insert_run(conn, run, apis, fake_services(), latest=False)
    monkeypatch.setattr(dast_batch, "_spawn", lambda fn, *args: fn(*args))  # run it inside the request
    checks = [dast_batch.CODE_AUTH, "REDIS_CONFIG", "UNWANTED_RESPONSE_HEADERS"]
    try:
        started = client.post("/api/v1/dast/tests", json={"run_id": run, "name": "users", "check_ids": checks,
                                                          "filters": {"auth": "required", "service": "user-service"}})
        assert started.status_code == 202, started.text
        test = client.get("/api/v1/dast/tests/" + started.json()["id"]).json()
        assert test["state"] == "done" and test["origin"] == ORIGIN and test["checks"] == 3
        assert test["endpoints"] == test["done"] == 3 and test["skipped"] == 2  # two POST APIs
        users = next(a for a in test["apis"] if a["path"] == "/api/users")
        assert _ids(users["findings"])[dast_batch.CODE_AUTH]["verdict"] == "fail"
        assert _ids(test["host_findings"])["REDIS_CONFIG"]["verdict"] == "fail"
        listed = client.get("/api/v1/dast/tests").json()
        assert listed["items"][0]["id"] == test["id"] and listed["items"][0]["apis"] == []
        assert listed["items"][0]["issues"] == test["issues"] >= 2

        posts = [api_ref.encode(a["sade.api_key"]) for a in apis if a["http.request.method"] == "POST"]
        def status(**body):
            return client.post("/api/v1/dast/tests", json={"run_id": run, "name": "x", "check_ids": checks, **body}).status_code
        assert status(api_refs=posts) == 422                                   # no GET API
        assert status(api_refs=posts[:1], check_ids=["NO_SUCH"]) == 422
        assert status(filters={"service": "payment-service"}) == 422          # pay.shop.com has no QA address
        assert status(filters={"service": "payment-service"}, origin="http://prod.test") == 422
    finally:
        conn.execute("DELETE FROM ops.dast_campaign")
        conn.execute("DELETE FROM result.inventory WHERE run_id=%s", (run,))
        conn.execute("DELETE FROM result.service WHERE run_id=%s", (run,))
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run,))
