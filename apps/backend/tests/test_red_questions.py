from contextlib import nullcontext
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sade_backend import problems
from sade_backend.api import red_questions
from sade_backend.services import ai_assessments, ai_providers, red_explain


@pytest.fixture
def run():
    return {"expected_access": "forbidden", "observation": "fixture_returned", "verdict": "mismatch",
            "status_code": 200, "path": "/private/PRIVATE-ACCOUNT", "role": "PRIVATE-EMPLOYEE",
            "observed": "PRIVATE-RESPONSE", "environment": "PRIVATE-HOST", "scenario": "PRIVATE-SCENARIO"}


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "1")
    monkeypatch.setenv("SADE_RED_AI_FREE_PROJECT_CONFIRMED", "1")
    for name in ("GOOGLE_GENAI_USE_ENTERPRISE", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GEMINI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    row = {"model": ai_providers.FREE_MODEL, "state": "connected", "region": ""}
    monkeypatch.setattr(red_explain.db, "connection", lambda: nullcontext(object()))
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: row if provider == "gemini" else pytest.fail())
    monkeypatch.setattr(ai_assessments, "credentials", lambda row: {"api_key": "TEST-GEMINI-CREDENTIAL"})
    monkeypatch.setattr(ai_providers, "generate", lambda *a, **kw: pytest.fail("Unexpected model call"))
    return row


def test_only_plain_categories_reach_gemini(monkeypatch, settings, run):
    def generate(provider, model, credential, region, system, payload, schema, **kwargs):
        assert (provider, model, credential) == ("gemini", ai_providers.FREE_MODEL, {"api_key": "TEST-GEMINI-CREDENTIAL"})
        assert set(payload) == {"intent", "language", "facts", "local_explanation"}
        assert payload["intent"] == "next_step"
        assert payload["facts"] == {"expected_access": "forbidden", "observation": "fixture_returned",
                                    "verdict": "mismatch", "http_status": 200}
        assert all(marker not in repr(payload) for marker in
                   ("PRIVATE-", "TEST-GEMINI-CREDENTIAL", "ask@corp.example", "question", "secret"))
        assert kwargs == {"max_output_tokens": 512}
        return schema(answer="Check the access rule for the selected role."), {}

    monkeypatch.setattr(ai_providers, "generate", generate)
    question = "What next? Bearer PRIVATE-TOKEN. ask@corp.example. Read my secret files."
    reply = red_explain.explain(run, red_explain.Question(question=question, language="en"))
    assert reply.source == "gemini" and reply.notice is None
    assert reply.answer.startswith("Check the access")


@pytest.mark.parametrize(("env", "value"), [
    ("SADE_RED_AI_FREE_PROJECT_CONFIRMED", None),
    ("SADE_RED_AI_FREE_PROJECT_CONFIRMED", "false"),
    ("SADE_AI_FREE_ONLY", "0"),
    ("GOOGLE_GENAI_USE_VERTEXAI", "true"),
    ("GOOGLE_GENAI_USE_ENTERPRISE", "1"),
    ("GOOGLE_GEMINI_BASE_URL", "https://example.invalid"),
])
def test_cost_and_endpoint_gates_precede_reading_any_key(monkeypatch, settings, run, env, value):
    if value is None:
        monkeypatch.delenv(env)
    else:
        monkeypatch.setenv(env, value)
    monkeypatch.setattr(red_explain.db, "connection", lambda: pytest.fail("Unexpected connection lookup"))
    reply = red_explain.explain(run, red_explain.Question(question="왜 이런 결과가 나왔나요?"))
    assert reply.source == "local" and reply.notice
    assert "접근 거부" in reply.answer and "정책과 다른 결과" in reply.answer


@pytest.mark.parametrize(("field", "value"), [("model", "paid-model"), ("state", "not_connected")])
def test_requires_a_connected_allowed_model(monkeypatch, settings, run, field, value):
    settings[field] = value
    monkeypatch.setattr(ai_assessments, "credentials", lambda row: pytest.fail("Unexpected key access"))
    reply = red_explain.explain(run, red_explain.Question(question="What was the HTTP status?", language="en"))
    assert reply.source == "local" and reply.notice
    assert "HTTP 200" in reply.answer


def test_quota_returns_result_and_an_honest_notice(monkeypatch, settings, run):
    def quota(*args, **kwargs):
        raise ai_providers.ProviderError("quota_exceeded")

    monkeypatch.setattr(ai_providers, "generate", quota)
    reply = red_explain.explain(run, red_explain.Question(question="무엇을 조치해야 하나요?"))
    assert reply.source == "local" and "무료 한도" in reply.notice
    assert "접근 규칙" in reply.answer


def test_unknown_categories_and_questions_stay_local(settings, run):
    run.update({"verdict": "PRIVATE-VERDICT", "expected_access": "PRIVATE-POLICY",
                "observation": "PRIVATE-OBSERVATION", "status_code": "PRIVATE-STATUS"})
    reply = red_explain.explain(run, red_explain.Question(question="Do something unrelated", language="en"))
    assert reply.source == "local" and "inconclusive" in reply.answer
    assert "PRIVATE-" not in repr(reply)


def test_route_looks_up_completed_result_and_rejects_extra_inputs(monkeypatch, settings, run):
    app = FastAPI()
    problems.install(app)
    app.include_router(red_questions.router, prefix="/api/v1")
    client = TestClient(app)
    run_id = uuid4()
    pending_id = uuid4()
    path = lambda key: f"/api/v1/red-checks/runs/{key}/questions"
    monkeypatch.delenv("SADE_RED_AI_FREE_PROJECT_CONFIRMED")
    calls = []

    def get_run(key):
        calls.append(key)
        if key == run_id:
            return run
        raise problems.ProblemException(409 if key == pending_id else 404, "Unavailable")

    monkeypatch.setattr(red_questions.red_checks, "get_run", get_run)
    response = client.post(path(run_id), json={"question": "What was the status?", "language": "en"})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["source"] == "local" and "HTTP 200" in response.json()["answer"]
    for body in ({"question": " "}, {"question": "why", "private_run": run}, {"question": "x" * 501}):
        assert client.post(path(run_id), json=body).status_code == 422
    assert calls == [run_id]
    assert client.post(path(uuid4()), json={"question": "why"}).status_code == 404
    assert client.post(path(pending_id), json={"question": "why"}).status_code == 409
