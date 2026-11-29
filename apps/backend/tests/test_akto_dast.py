"""DAST runs the bundled Akto templates on one inventory API at an allowed QA address (synthetic responses only)."""

import gzip
import json
from uuid import uuid4

import httpx
import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, insert_run
from sade_backend.problems import ProblemException
from sade_backend.services import akto_dast

ORIGIN = "http://qa.test:8080/shop"
ORDER = "/orders/42"


@pytest.fixture
def qa(monkeypatch):
    """A QA server behind ORIGIN: GET /shop/orders/42 answers, everything else is 404 unless a test sets it."""
    sent: list[httpx.Request] = []
    pages: dict[str, httpx.Response] = {}

    def handle(request: httpx.Request):
        assert request.method == "GET"
        sent.append(request)
        if request.url.path in pages:
            page = pages[request.url.path]
            if isinstance(page, tuple):
                status, headers, raw = page
                return httpx.Response(status, headers=headers, stream=httpx.ByteStream(raw))
            return httpx.Response(page.status_code, headers=page.headers, stream=httpx.ByteStream(page.content))
        if request.url.path == "/shop" + ORDER:
            return httpx.Response(200, headers={"Content-Type": "application/json", "Server": "nginx"},
                                  stream=httpx.ByteStream(b'{"id": 42}'))
        return httpx.Response(404, stream=httpx.ByteStream(b"missing"))

    real = httpx.Client
    monkeypatch.setattr(akto_dast.httpx, "Client",
                        lambda **kw: real(transport=httpx.MockTransport(handle), **kw))
    monkeypatch.setenv(akto_dast.ORIGINS_ENV, ORIGIN + "/, not a url, ftp://qa.test")
    monkeypatch.delenv(akto_dast.AUTHORIZATION_ENV, raising=False)
    return sent, pages


def _run(*ids):
    return akto_dast.execute(ORIGIN, ORDER, [akto_dast.PLANS[i] for i in ids])


def test_the_catalog_is_decided_by_rules_not_by_template_names():
    items = akto_dast.templates()
    assert len(items) == 48 and sum(t.executable for t in items) == 39
    reasons = {t.id: t.reason for t in items if not t.executable}
    assert reasons["OPEN_REDIRECT_IN_PATH"] == "follows redirects; DAST runs do not"
    assert reasons["MISCONFIGURED_HSTS_HEADER"] == "operator percentage_match"
    # Body-only probes and the site root run live (the static judge cannot read bodies).
    assert akto_dast.PLANS["DJANGO_DEFAULT_HOMEPAGE_ENABLED"].targets == (("/", True),)
    every = [akto_dast.PLANS[t.id] for t in items if t.executable]
    assert 1 + sum(len(p.targets) for p in every) <= akto_dast.MAX_REQUESTS


def test_only_listed_origins_are_allowed(qa):
    assert akto_dast.allowed_origins() == [ORIGIN]
    assert akto_dast.origins().model_dump() == {"origins": [ORIGIN], "authorization": False}


def test_a_suffix_probe_fails_on_the_exposed_file_and_keeps_no_body(qa):
    sent, pages = qa
    pages["/shop/orders/42/redis.conf"] = httpx.Response(200, headers={"Content-Type": "application/octet-stream"}, content=b"bind 127.0.0.1\nprotected-mode yes\nport 6379\n")
    out = _run("REDIS_CONFIG")
    assert out["base_status"] == 200 and out["requests"] == 2
    assert out["results"][0]["verdict"] == "fail"
    assert out["results"][0]["requests"] == [{"path": "/orders/42/redis.conf", "status_code": 200, "outcome": "fail"}]
    assert "protected-mode" not in repr(out)
    del pages["/shop/orders/42/redis.conf"]
    assert _run("REDIS_CONFIG")["results"][0]["verdict"] == "pass"


def test_passive_templates_read_the_api_response_once(qa):
    sent, _ = qa
    out = _run("UNWANTED_RESPONSE_HEADERS", "CORS_MISCONFIGURATION_ALL_ORIGIN")
    assert [r["verdict"] for r in out["results"]] == ["fail", "not_applicable"]  # Server header; no CORS header
    assert [r.url.path for r in sent] == ["/shop" + ORDER]


def test_root_paths_go_to_the_host_root_and_bodies_are_judged(qa):
    sent, pages = qa
    pages["/"] = httpx.Response(200, content=b"<h1>The install worked successfully!</h1>")
    out = _run("DJANGO_DEFAULT_HOMEPAGE_ENABLED", "APACHE_SERVER_FILES_EXPOSED")
    assert out["results"][0]["verdict"] == "fail"
    assert out["results"][0]["requests"] == [{"path": "/", "status_code": 200, "outcome": "fail"}]
    apache = akto_dast.PLANS["APACHE_SERVER_FILES_EXPOSED"].targets
    assert all(rooted for _, rooted in apache)
    assert {r.url.path for r in sent[1:]} == {"/"} | {p for p, _ in apache}  # not under /shop


def test_a_path_is_requested_once_per_run(qa):
    sent, _ = qa
    out = _run(*[t.id for t in akto_dast.templates() if t.executable])
    urls = [str(r.url) for r in sent]
    assert len(urls) == len(set(urls)) == out["requests"] <= akto_dast.MAX_REQUESTS


def test_the_credential_is_sent_but_never_returned_and_redirects_are_not_followed(qa, monkeypatch):
    sent, pages = qa
    monkeypatch.setenv(akto_dast.AUTHORIZATION_ENV, "Bearer qa-only-token")
    pages["/shop" + ORDER] = httpx.Response(302, headers={"Location": "https://elsewhere.test/"})
    out = _run("UNWANTED_RESPONSE_HEADERS")
    assert sent[0].headers["Authorization"] == "Bearer qa-only-token"
    assert out["base_status"] == 302 and len(sent) == 1
    assert "qa-only-token" not in repr(out)


@pytest.mark.parametrize("template_id", [t.id for t in akto_dast.templates() if t.executable])
def test_every_executable_template_gives_a_verdict(qa, template_id):
    result = _run(template_id)["results"][0]
    assert result["verdict"] in {"fail", "pass", "not_applicable", "inconclusive"}


def test_path_parameters_fill_one_segment_each():
    assert akto_dast._fill("/orders/{id}/items/{item}", {"id": "42", "item": "a-1"}) == "/orders/42/items/a-1"
    for bad in ({}, {"id": ".."}, {"id": "a/b"}, {"id": "1", "other": "2"}):
        with pytest.raises(ProblemException) as e:
            akto_dast._fill("/orders/{id}", bad)
        assert e.value.status_code == 422


def _inventory(conn):
    run = "dast-test-" + uuid4().hex
    apis = [api("order-service", "GET", "/orders/{id}", status="documented", sources="code"),
            api("order-service", "POST", "/orders", status="documented", sources="code")]
    insert_run(conn, run, apis, [], latest=False)
    return run, {a["http.request.method"]: api_ref.encode(a["sade.api_key"]) for a in apis}


def test_a_run_through_the_api_is_saved_and_idempotent(conn, client, qa):
    run, refs = _inventory(conn)
    body = {"run_id": run, "api_ref": refs["GET"], "origin": ORIGIN, "path_params": {"id": "42"},
            "template_ids": ["UNWANTED_RESPONSE_HEADERS", "REDIS_CONFIG"], "request_id": str(uuid4())}
    try:
        first = client.post("/api/v1/dast/runs", json=body)
        assert first.status_code == 200, first.text
        saved = first.json()
        assert saved["state"] == "done" and saved["path"] == ORDER and saved["service"] == "order-service"
        assert saved["summary"] == {"fail": 1, "pass": 1, "not_applicable": 0, "inconclusive": 0}
        assert client.post("/api/v1/dast/runs", json=body).json() == saved
        assert client.get("/api/v1/dast/runs/" + body["request_id"]).json() == saved
        assert client.get("/api/v1/dast/runs", params={"api_ref": refs["GET"]}).json()["items"] == [saved]

        def status(**change):
            return client.post("/api/v1/dast/runs", json={**body, "request_id": str(uuid4()), **change}).status_code
        assert status(origin="http://prod.test") == 422
        assert status(api_ref=refs["POST"], path_params={}) == 422
        assert status(template_ids=["OPEN_REDIRECT_IN_PATH"]) == 422
        assert status(path_params={}) == 422
        assert status(api_ref=api_ref.encode("order-service:GET:/nope")) == 404
    finally:
        conn.execute("DELETE FROM ops.dast_run WHERE selection->>'api_ref' = ANY(%s)", (list(refs.values()),))
        conn.execute("DELETE FROM result.inventory WHERE run_id=%s", (run,))
        conn.execute("DELETE FROM result.run WHERE run_id=%s", (run,))


def test_catalog_exposes_scopes_severities_and_remediation():
    items = akto_dast.templates()
    executable = [t for t in items if t.executable]
    assert sum(t.scope == "passive" for t in executable) == 12
    assert sum(t.scope == "api_probe" for t in executable) == 20
    assert sum(t.scope == "host" for t in executable) == 7
    assert all(t.scope is None for t in items if not t.executable)
    assert all(t.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} for t in executable)
    assert all(t.description for t in executable)
    assert any(t.remediation for t in executable)


def test_gzip_response_and_oversized_body_preserve_header_checks(qa):
    _, pages = qa
    pages["/shop" + ORDER] = (
        200,
        {"Content-Type": "application/json", "Content-Encoding": "gzip", "Server": "nginx"},
        gzip.compress(json.dumps({"id": 42, "email": "alice@example.com"}).encode("utf-8")),
    )
    out = _run("UNWANTED_RESPONSE_HEADERS")
    assert out["results"][0]["verdict"] == "fail"
    assert out["observation"]["observed_field_count"] == 2
    assert out["observation"]["sensitive_types_observed"] == ["email"]
    assert "alice@example.com" not in repr(out)

    # Oversized compressed bomb stops safely at MAX_BODY while preserving header checks.
    pages["/shop" + ORDER] = (
        200,
        {"Content-Type": "application/json", "Content-Encoding": "gzip", "Server": "nginx"},
        gzip.compress(b"A" * (akto_dast.MAX_BODY + 16_384)),
    )
    oversized_gz = _run("UNWANTED_RESPONSE_HEADERS", "GOOGLE_API_KEY_DISCLOSURE")
    verdicts = {r["template_id"]: r for r in oversized_gz["results"]}
    assert verdicts["UNWANTED_RESPONSE_HEADERS"]["verdict"] == "fail"
    assert verdicts["GOOGLE_API_KEY_DISCLOSURE"]["verdict"] == "inconclusive"
    assert verdicts["GOOGLE_API_KEY_DISCLOSURE"]["note"] == akto_dast._BODY_NOTES["body_truncated"]
    assert oversized_gz["observation"]["body_truncated"] is True

    # Plain oversized body also preserves header checks.
    pages["/shop" + ORDER] = httpx.Response(
        200,
        headers={"Content-Type": "application/json", "Server": "nginx"},
        content=b"B" * (akto_dast.MAX_BODY + 512),
    )
    oversized_plain = _run("UNWANTED_RESPONSE_HEADERS", "GOOGLE_API_KEY_DISCLOSURE")
    verdicts_plain = {r["template_id"]: r for r in oversized_plain["results"]}
    assert verdicts_plain["UNWANTED_RESPONSE_HEADERS"]["verdict"] == "fail"
    assert verdicts_plain["GOOGLE_API_KEY_DISCLOSURE"]["verdict"] == "inconclusive"
    assert oversized_plain["observation"]["body_truncated"] is True


def test_live_response_observation_detects_drift_and_drops_dynamic_keys(qa):
    _, pages = qa
    pages["/shop" + ORDER] = httpx.Response(
        200,
        headers={"Content-Type": "application/json", "Server": "nginx"},
        content=json.dumps({
            "id": 42,
            "email": "alice@example.com",
            "secretNote": "internal-only",
            "alice@example.com": "dynamic-pii-key",
        }).encode("utf-8"),
    )
    sample_api = {
        "sade.api_key": "order-service:GET:/orders/{id}",
        "sade.service": "order-service",
        "sade.path_template": "/orders/{id}",
        "sade.sensitive_labels": [],
        "sade.fields": [
            {"direction": "response", "part": "body", "field_path": ["id"], "name": "id"},
        ],
    }
    out = akto_dast.execute(ORIGIN, ORDER, [akto_dast.PLANS["UNWANTED_RESPONSE_HEADERS"]], api=sample_api)
    obs = out["observation"]
    assert obs["undocumented_fields"] == ["email", "secretNote"]
    assert obs["sensitive_types_observed"] == ["email"]
    assert obs["undeclared_sensitive_types"] == ["email"]
    assert "alice@example.com" not in repr(out)
    assert "internal-only" not in repr(out)


def test_execute_failure_marks_run_interrupted_instead_of_locking_origin(monkeypatch):
    updates = []

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql, params=None):
            if "INSERT INTO ops.dast_run" in sql:
                return type("R", (), {"fetchone": staticmethod(lambda: {"id": "run-1"})})()
            if "count(*)" in sql:
                return type("R", (), {"fetchone": staticmethod(lambda: {"active": 1, "recent": 1})})()
            if "UPDATE ops.dast_run" in sql:
                updates.append((sql, params))
            return type("R", (), {"fetchone": staticmethod(lambda: None)})()

    monkeypatch.setattr(akto_dast.db, "connection", lambda: FakeConn())
    monkeypatch.setenv(akto_dast.ORIGINS_ENV, ORIGIN)
    monkeypatch.setattr(akto_dast, "_api", lambda conn, run_id, api_ref_val: {
        "sade.api_key": "order-service:GET:/orders/{id}",
        "sade.service": "order-service",
        "http.request.method": "GET",
        "sade.path_template": "/orders/{id}",
    })
    monkeypatch.setattr(akto_dast, "execute", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("qa boom")))

    body = akto_dast.DastRunInput(
        api_ref=api_ref.encode("order-service:GET:/orders/{id}"),
        origin=ORIGIN,
        path_params={"id": "42"},
        template_ids=["UNWANTED_RESPONSE_HEADERS"],
    )
    with pytest.raises(RuntimeError, match="qa boom"):
        akto_dast.run(body)

    assert len(updates) == 1
    assert updates[0][1][0].obj["interrupted"] is True
