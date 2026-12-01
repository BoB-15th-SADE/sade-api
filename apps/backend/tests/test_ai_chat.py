"""The chat uses the chosen connected model and sends only the bounded evidence projection."""

from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, field
from sade_backend.models import ApiDetail
from sade_backend.problems import ProblemException
from sade_backend.services import ai_assessments, ai_chat, ai_models as m, ai_providers, framework_checks


@pytest.fixture
def no_run_evidence(monkeypatch):
    monkeypatch.setattr(framework_checks, "load_run_evidence", lambda conn, run_id: {})


def test_chat_uses_the_chosen_model_and_keeps_raw_inputs_out(monkeypatch, no_run_evidence):
    raw = api("user-service", "GET", "/addresses/{id}", sources="log", status="shadow")
    ref = api_ref.encode(raw["sade.api_key"])
    record = ApiDetail.model_validate({
        **raw, "api_ref": ref, "raw_body": "RAW-RESPONSE-MARKER",
        "owner_assignment": {"owners": ["PRIVATE-OWNER"], "source": "manual", "version": 1, "updated_at": None},
    })
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "1")
    monkeypatch.setattr(ai_chat.db, "connection", lambda: nullcontext(object()))
    settings = {"model": ai_providers.FREE_MODEL, "state": "connected", "region": "us-east-1", "base_url": "",
                "auth_method": "aws_keys"}
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, name: {"provider": name, **settings})
    monkeypatch.setattr(ai_assessments, "context", lambda conn: {"active_provider": "gemini", "business_context": "",
                                                                 "infrastructure_md": ""})
    monkeypatch.setattr(ai_chat, "_save_turn", lambda body, run_id, row, answer, links: "chat-" + "0" * 32)
    monkeypatch.setattr(ai_assessments, "credentials", lambda row: {"api_key": "TEST-KEY"})
    monkeypatch.setattr(ai_assessments, "run_or_error", lambda conn, run: SimpleNamespace(run_id=run))
    monkeypatch.setattr(framework_checks, "load_apis", lambda conn, run_id: [record])
    monkeypatch.setattr(ai_chat.results, "get_flow", lambda conn, run_id: {"nodes": [], "edges": []})

    def generate(provider, model, credential, region, system, payload, schema, **options):
        assert (provider, model, credential) == ("gemini", settings["model"], {"api_key": "TEST-KEY"})
        assert options == {"base_url": "", "auth_method": "aws_keys", "max_output_tokens": 2048}
        assert payload["inventory"]["total"] == 1
        assert payload["inventory"]["shown_apis"][0]["path"] == "/addresses/{id}"
        assert payload["inventory"]["shown_apis"][0]["selected_in_dashboard"]
        assert payload["framework"]["status_counts"]["manual"] > 0
        assert all(value not in str(payload) for value in ("PRIVATE-OWNER", "RAW-RESPONSE-MARKER", "TEST-KEY", "HIDDEN-VALUE"))
        return schema(answer="GET /addresses/{id}입니다. 비교 경로는 /unknown입니다."), {}

    monkeypatch.setattr(ai_providers, "generate", generate)
    body = m.AssessmentChatInput(run_id="run-1", question="What about it? Bearer HIDDEN-VALUE", api_refs=[ref])
    reply = ai_chat.reply(body)
    assert reply.answer == "GET /addresses/{id}입니다. 비교 경로는 /unknown입니다."
    assert (reply.chat_id, reply.provider) == ("chat-" + "0" * 32, "gemini")
    assert [(reply.answer[link.start:link.end], link.api_ref) for link in reply.api_links] == [("/addresses/{id}", ref)]

    other = record.model_copy(update={"method": "POST", "api_ref": "other"})
    text = "/addresses/{id} 및 GET /addresses/{id}입니다. GET /addresses/{id}/child, https://example.com/addresses/{id}"
    links = ai_chat._inventory_links(text, [record, other])
    assert len(links) == 1
    assert links[0].api_ref == ref
    assert links[0].start == text.index("GET ") + len("GET ")
    settings["model"] = "another-configured-model"
    with pytest.raises(ProblemException) as error:
        ai_chat.reply(body)
    assert error.value.status_code == 409

    monkeypatch.setenv("SADE_AI_FREE_ONLY", "0")
    assert ai_chat.reply(body).model == settings["model"]

    def quota(*args, **kwargs):
        raise ai_providers.ProviderError("quota_exceeded")

    monkeypatch.setattr(ai_providers, "generate", quota)
    with pytest.raises(ProblemException) as error:
        ai_chat.reply(body)
    assert error.value.status_code == 429


def test_chat_rejects_blank_questions():
    with pytest.raises(ValidationError):
        m.AssessmentChatInput(run_id="run-1", question="  ")


def test_chat_sends_the_whole_framework_outline_in_dashboard_numbers(monkeypatch, no_run_evidence):
    raw = api("user-service", "GET", "/addresses/{id}", sources="log", status="shadow")
    record = ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})
    monkeypatch.setattr(framework_checks, "load_apis", lambda conn, run_id: [record])
    monkeypatch.setattr(ai_assessments, "context", lambda conn: {"business_context": "주문 서비스", "infrastructure_md": ""})
    body = m.AssessmentChatInput(run_id="run-1", question="프레임워크 4.3과 4.1.1에 대해 설명해줘")
    payload, _ = ai_chat._context_payload(object(), "run-1", body, [])
    assert payload["company"] == {"business_context": "주문 서비스", "infrastructure_md": None}
    framework = payload["framework"]
    # Every area and item, numbered as on screen (3.4 shows as 4), with the totals stated.
    assert framework["totals"] == {"areas": 6, "items": 41, "checks": 103}
    assert [area["area"] for area in framework["outline"]] == ["1", "2", "3", "4", "5", "6"]
    assert sum(len(area["items"]) for area in framework["outline"]) == 41
    assert all(not item["item"].startswith("3.") or area["area"] == "3"
               for area in framework["outline"] for item in area["items"])
    # The checks the question names come first, in dashboard numbers.
    shown = [check["id"] for check in framework["shown_checks"]]
    assert shown[0] == "4.1-1"
    assert any(check_id.startswith("4.3-") for check_id in shown)
    assert all(not check_id.startswith("3.") or check_id.split(".")[0] == "3" for check_id in shown)


def test_asked_numbers_reads_items_and_checks():
    assert ai_chat._asked_numbers("4.3 그리고 4.1.1, 2.5-2") == {"4.3", "4.1", "4.1-1", "2.5", "2.5-2"}
    assert ai_chat._asked_numbers("버전 10.24.3, 확률 0.5") == {"0.5"}


def test_the_api_on_screen_goes_with_its_fields_and_call_relations(monkeypatch, no_run_evidence):
    raw = api("order-service", "POST", "/orders", sources="code", status="documented")
    raw["sade.fields"] = [{"direction": "request", "part": "body", "field_path": ["buyer", "phone"], "name": "phone",
                           "type": "str", "status_code": None, "mime_type": "application/json",
                           "sensitive": {"labels": ["phone"], "field_matched": True, "value_matched": False},
                           "in": {"code": True, "spec": False, "log": False},
                           "sensitive_from": {"code": True, "spec": False, "log": False}}]
    record = ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})
    monkeypatch.setattr(framework_checks, "load_apis", lambda conn, run_id: [record])
    monkeypatch.setattr(ai_assessments, "context", lambda conn: {"business_context": "", "infrastructure_md": ""})
    monkeypatch.setattr(ai_chat.results, "get_flow", lambda conn, run_id: {"nodes": [], "edges": []})
    body = m.AssessmentChatInput(run_id="run-1", question="이 API 위험해?", api_refs=[record.api_ref])
    payload, _ = ai_chat._context_payload(object(), "run-1", body, [])
    current = payload["current_apis"][0]
    assert (current["method"], current["path"]) == ("POST", "/orders")
    assert current["fields"][0] == {"direction": "request", "part": "body", "name": "buyer.phone", "type": "str",
                                    "status_code": None, "sensitive_labels": ["phone"]}
    assert current["calls"] == [] and current["flow_available"] is False
    assert "current_apis" not in ai_chat._context_payload(object(), "run-1", body.model_copy(update={"api_refs": []}), [])[0]


def _record(service, method, path, fields=()):
    raw = api(service, method, path, sources="code", status="documented",
              fields=[field("request", "body", [name], "str") for name in fields])
    return ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})


def _current(monkeypatch, apis, question, history=()):
    monkeypatch.setattr(framework_checks, "load_apis", lambda conn, run_id: apis)
    monkeypatch.setattr(ai_assessments, "context", lambda conn: {"business_context": "", "infrastructure_md": ""})
    monkeypatch.setattr(ai_chat.results, "get_flow", lambda conn, run_id: {"nodes": [], "edges": []})
    body = m.AssessmentChatInput(run_id="run-1", question=question)
    payload, _ = ai_chat._context_payload(object(), "run-1", body, [{"question": q, "answer": ""} for q in history])
    return payload.get("current_apis", [])


def test_a_path_in_the_question_sends_that_api_fields_without_selecting_it(monkeypatch, no_run_evidence):
    apis = [_record("user-service", "POST", "/login.php", ["username", "password"]),
            _record("user-service", "GET", "/login.php?redirect={url}", ["redirect"]),
            _record("user-service", "GET", "/"),
            _record("user-service", "GET", "/login", ["next"]),
            _record("user-service", "POST", "/admin/login.php", ["otp"])]
    current = _current(monkeypatch, apis, "/login.php 파라미터 뭐야")
    assert [(api["method"], api["path"]) for api in current] == [("GET", "/login.php"), ("POST", "/login.php")]
    assert [f["name"] for f in current[1]["fields"]] == ["username", "password"]
    assert set(current[1]["fields"][0]) == {"direction", "part", "name", "type", "status_code", "sensitive_labels"}
    # A full URL and an earlier turn name the route too.
    assert len(_current(monkeypatch, apis, "필드 알려줘", ["https://shop.example/login.php?x=1 이건?"])) == 2


def test_short_or_partial_routes_in_the_question_do_not_match(monkeypatch, no_run_evidence):
    apis = [_record("user-service", "GET", "/"), _record("user-service", "GET", "/a"),
            _record("user-service", "GET", "/login", ["next"])]
    assert _current(monkeypatch, apis, "/ 와 /a 경로, /login.php, /admin/login, /login/reset 필드는?") == []
    assert [api["path"] for api in _current(monkeypatch, apis, "/login의 필드는?")] == ["/login"]


def test_a_named_service_picks_its_copy_of_a_shared_route(monkeypatch, no_run_evidence):
    apis = [_record("order-service", "GET", "/health"), _record("user-service", "GET", "/health"),
            _record("user-service", "GET", "/profile")]
    assert [api["service"] for api in _current(monkeypatch, apis, "/health 필드")] == ["order-service", "user-service"]
    current = _current(monkeypatch, apis, "order-service의 /health 와 /profile 필드")
    assert [(api["service"], api["path"]) for api in current] == [("order-service", "/health"), ("user-service", "/profile")]


def test_the_open_page_says_what_it_shows_and_unknown_pages_are_ignored(monkeypatch):
    monkeypatch.setattr(ai_assessments, "context", lambda conn: {"business_context": "", "infrastructure_md": "",
                                                                 "active_provider": "gemini"})
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, name: {"provider": name, "model": "m-" + name,
                                                                            "state": "not_connected", "credential": b"secret"})
    page = ai_chat._page(object(), "/ai-configuration")
    assert "model providers" in page["shows"] and "does not set API owners" in page["shows"]
    assert page["settings"]["selected_provider"] == "gemini"
    assert {"provider": "gemini", "models": ["m-gemini"], "connection": "not_connected"} in page["settings"]["providers"]
    assert "secret" not in str(page)
    assert ai_chat._page(object(), "/apis/abc")["route"] == "/apis"
    assert ai_chat._page(object(), "/unknown") is None and ai_chat._page(object(), None) is None
    with pytest.raises(ValidationError):
        m.AssessmentChatInput(run_id="run-1", question="q", page="https://evil.example")


def test_the_chat_answers_with_another_registered_model_of_the_provider_only(monkeypatch):
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "0")
    row = {"provider": "openai", "model": "gpt-4.1-mini", "extra_models": ["gpt-4.1"], "state": "connected",
           "credential": b"x", "base_url": "", "auth_method": "aws_keys"}
    monkeypatch.setattr(ai_assessments, "credentials", lambda row: {"api_key": "k"})
    ai_assessments.can_execute(row, "gpt-4.1")
    ai_assessments.can_execute(row, None)
    with pytest.raises(ProblemException) as error:
        ai_assessments.can_execute(row, "gpt-5-unlisted")
    assert error.value.status_code == 422
    # Free-only mode still runs only the free Gemini model, even if another Gemini model is registered.
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "1")
    gemini = {**row, "provider": "gemini", "model": ai_providers.FREE_MODEL, "extra_models": ["gemini-3.5-pro"]}
    with pytest.raises(ProblemException) as error:
        ai_assessments.can_execute(gemini, "gemini-3.5-pro")
    assert error.value.status_code == 409
