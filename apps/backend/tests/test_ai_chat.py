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
    monkeypatch.setattr(ai_chat, "_save_turn", lambda body, *args: "chat-" + "0" * 32)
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
    assert payload["company"] == {"business_context": "주문 서비스", "infrastructure_evidence": []}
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

def test_recalled_api_yields_to_current_question_and_method():
    post = _record("payment-service", "POST", "/payments")
    get = _record("payment-service", "GET", "/payments")
    current = _record("order-service", "GET", "/other")
    apis = [post, get, current]
    body = m.AssessmentChatInput(run_id="latest", question="지난번에 본 API, 뭐가 달라졌어?")
    assert ai_chat._focused_apis(body, apis, post.api_key, []) == [post]
    named = body.model_copy(update={"question": "GET /payments는 최신 분석에서 뭐가 달라졌어?"})
    assert ai_chat._focused_apis(named, apis, post.api_key, []) == [get]
    unrelated = body.model_copy(update={"question": "전체 API 우선순위 알려줘"})
    assert ai_chat._focused_apis(unrelated, apis, post.api_key, []) == []


def test_document_retrieval_quotes_only_relevant_sections():
    document = "## 배포\n운영에는 두 서버가 있어요.\n\n## 좀비 API 기준\n30일간 호출이 없으면 확인해요."
    assert ai_chat.ai_chat_evidence.find_document_evidence("좀비 API 기준이 뭐야?", document) == [
        {"section": "좀비 API 기준", "excerpt": "30일간 호출이 없으면 확인해요."}]


def test_comparison_does_not_report_missing_logs_as_zero(monkeypatch):
    from datetime import UTC, datetime

    when = datetime(2026, 12, 13, tzinfo=UTC)
    run = ai_chat.results.Run("new", when, {"input_scope": "team-a"}, "1", "5", None, "2")
    conn = SimpleNamespace(execute=lambda sql, params: SimpleNamespace(
        fetchone=lambda: {"run_id": "old", "finished_at": when, "log_window": None}))
    current = api("payment-service", "POST", "/payments", sources="code+log", status="documented", calls=0)
    current["sade.usage"]["reason"] = "not_called"
    previous = api("payment-service", "POST", "/payments", sources="code", status="documented")
    previous["sade.usage"]["reason"] = "no_logs_for_service"
    monkeypatch.setattr(ai_chat.results, "get_api", lambda conn, run_id, key, listed_only=False: previous)
    record = ApiDetail.model_validate({**current, "api_ref": api_ref.encode(current["sade.api_key"])})
    text = ai_chat.ai_chat_evidence.compare_api(conn, run, record, "ko")
    assert "서비스 로그 없음 → 0건" in text
    assert ai_chat._inventory_links(text, [record])[0].api_ref == record.api_ref

def test_short_auth_question_sends_only_auth_evidence_and_suggests_usage():
    record = _record("order-service", "POST", "/orders")
    record.usage.calls = 12
    record.usage.reason = "ok"
    body = m.AssessmentChatInput(run_id="current", question="POST /orders는 인증이 필요해?")
    payload, _ = ai_chat._context_payload(object(), body.run_id, body, [], apis=[record])
    assert set(payload) == {"language", "latest_question", "current_apis"}
    assert "authentication_by_source" in payload["current_apis"][0]
    assert "usage" not in payload["current_apis"][0]
    assert "code_location" not in payload["current_apis"][0]
    evidence = ai_chat.ai_chat_evidence
    offer = evidence.suggest_follow_up(record, body.question, "ko", [])
    history = [{"question": body.question, "answer": "네, 인증이 필요해요.\n\n" + offer}]
    assert evidence.accepted_follow_up("ㅇㅇ", history) == "usage"
    assert evidence.suggest_follow_up(record, body.question, "ko", history) is None


def test_plain_chat_formats_lists_and_follow_up_as_separate_paragraphs():
    answer = "인증이 필요해요.\n* 코드에 선언돼 있어요.\n\n\n사용량도 궁금하세요?"
    assert ai_chat._tidy(answer) == "인증이 필요해요.\n\n- 코드에 선언돼 있어요.\n\n사용량도 궁금하세요?"
    assert ai_chat._tidy("안녕하세요. 인증이 필요해요.", answer_question=True) == "인증이 필요해요."

def test_missing_fields_include_the_spec_upload_and_a_separate_sample_value_step():
    record = _record("payment-service", "POST", "/api/payments")
    guidance = ai_chat.ai_chat_evidence.field_guidance
    answer = guidance(record, "이거 필드값도 볼 수 있나?", "ko")
    assert "POST /api/payments" in answer
    assert "연동 → API 명세" in answer and "OpenAPI JSON" in answer and "requestBody 또는 parameters" in answer
    assert "가상 데이터" in answer and "API 클라이언트" in answer
    assert len(answer.split("\n\n")) == 3
    assert "responses" in guidance(record, "응답 필드도 확인할 수 있어?", "ko")
    assert "가상 데이터" not in guidance(record, "요청 필드 이름과 타입은?", "ko")


def test_field_guidance_defers_available_schema_to_the_normal_answer():
    record = _record("payment-service", "POST", "/api/payments", ["order_id"])
    guidance = ai_chat.ai_chat_evidence.field_guidance
    assert guidance(record, "요청 필드 이름은 뭐야?", "ko") is None
    assert guidance(record, "이 API 인증이 필요해?", "ko") is None
    assert "API 상세의 필드 탭" in guidance(record, "실제 요청값 볼 수 있어?", "ko")


def test_short_acceptance_lists_response_fields_for_the_api_from_the_offer(monkeypatch):
    raw = api("user-service", "POST", "/verifications", sources="code", status="not_in_spec", fields=[
        field("request", "body", ["verificationRef"], "str"),
        field("response", "body", ["status"], "str"),
        field("response", "body", ["verificationId"], "str"),
    ])
    record = ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"])})
    other = _record("order-service", "GET", "/orders")
    question = "POST /verifications 필드가 뭔데?"
    history = [{"question": question, "answer": "요청 필드는 verificationRef예요.\n\n"
                                               "추가로 응답 필드나 다른 정보도 확인해 드릴까요?"}]
    evidence = ai_chat.ai_chat_evidence
    assert evidence.accepted_follow_up("어어", history) == "response_fields"
    assert evidence.accepted_follow_up("어어", [{**history[0], "answer": "응답 필드도 있어요."}]) is None
    assert evidence.suggest_follow_up(record, question, "ko", []) == "응답 필드도 보여드릴까요?"
    assert evidence.suggest_follow_up(other, question, "ko", []) is None
    first = m.AssessmentChatInput(run_id="run", question=question)
    payload, _ = ai_chat._context_payload(object(), "run", first, [], apis=[record, other])
    assert [field["name"] for field in payload["current_apis"][0]["fields"]] == ["verificationRef"]
    conn = SimpleNamespace(execute=lambda *args: SimpleNamespace(fetchall=lambda: history))
    monkeypatch.setattr(ai_chat.db, "connection", lambda: nullcontext(conn))
    monkeypatch.setattr(ai_assessments, "run_or_error", lambda conn, run: SimpleNamespace(run_id=run))
    monkeypatch.setattr(ai_chat, "_chat_row", lambda *args: {"run_id": "run"})
    monkeypatch.setattr(ai_chat, "_remembered_api", lambda *args: record.api_key)
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: {"provider": provider, "model": "model"})
    monkeypatch.setattr(framework_checks, "load_apis", lambda *args: [record, other])
    monkeypatch.setattr(ai_chat, "_save_turn", lambda body, *args: body.chat_id)
    monkeypatch.setattr(ai_providers, "generate", lambda *args, **kwargs: pytest.fail("The response schema is available."))

    body = m.AssessmentChatInput(run_id="run", chat_id="chat-" + "0" * 32, provider="gemini",
                                 question="어어", api_refs=[other.api_ref])
    result = ai_chat.reply(body)
    assert "status" in result.answer and "verificationId" in result.answer
    assert "verificationRef" not in result.answer
    assert [link.api_ref for link in result.api_links] == [record.api_ref]


def test_review_reason_uses_the_api_link_from_the_prior_recommendation(monkeypatch):
    record = _record("user-service", "POST", "/verifications")
    record.priority = record.priority.model_copy(update={
        "grade": "P1", "matched_rules": ["P1_EXTERNAL_HTTP_SENSITIVE"],
    })
    other = _record("order-service", "GET", "/orders")
    turns = [{
        "question": "가장 먼저 조치해야하는 api는 머야?", "answer": "POST /verifications부터 확인해 보세요.",
        "api_links": [{"api_ref": record.api_ref}],
    }, {
        "question": "이유도 간단히 설명 ㄱ", "answer": "어떤 내용의 이유인지 알려 주세요.", "api_links": [],
    }]
    conn = SimpleNamespace(execute=lambda *args: SimpleNamespace(fetchall=lambda: turns))
    monkeypatch.setattr(ai_chat.db, "connection", lambda: nullcontext(conn))
    monkeypatch.setattr(ai_assessments, "run_or_error", lambda conn, run: SimpleNamespace(run_id=run))
    monkeypatch.setattr(ai_chat, "_chat_row", lambda *args: {"run_id": "run"})
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: {"provider": provider, "model": "model"})
    monkeypatch.setattr(framework_checks, "load_apis", lambda *args: [record, other])
    monkeypatch.setattr(ai_chat, "_save_turn", lambda body, *args: body.chat_id)
    monkeypatch.setattr(ai_providers, "generate", lambda *args, **kwargs: pytest.fail("The priority rule is available."))

    body = m.AssessmentChatInput(run_id="run", chat_id="chat-" + "0" * 32, provider="gemini",
                                 question="조치해야하는 이유가 머냐고", api_refs=[other.api_ref])
    result = ai_chat.reply(body)
    assert "P1" in result.answer and "외부 HTTP" in result.answer and "암호화 없이" in result.answer
    assert "OpenAPI" not in result.answer
    assert [link.api_ref for link in result.api_links] == [record.api_ref]

def test_small_talk_on_an_api_page_uses_only_conversation_evidence(monkeypatch):
    monkeypatch.setattr(ai_chat.db, "connection", lambda: nullcontext(object()))
    monkeypatch.setattr(ai_assessments, "run_or_error", lambda conn, run: SimpleNamespace(run_id=run))
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: {
        "provider": provider, "model": ai_providers.FREE_MODEL, "region": "us-east-1",
        "base_url": "", "auth_method": "aws_keys",
    })
    monkeypatch.setattr(ai_assessments, "can_execute", lambda *_: None)
    monkeypatch.setattr(ai_assessments, "credentials", lambda _: {"api_key": "TEST-KEY"})
    monkeypatch.setattr(ai_chat, "_save_turn", lambda *args: "chat-" + "1" * 32)
    monkeypatch.setattr(framework_checks, "load_apis", lambda *_: pytest.fail("Small talk loaded the inventory."))

    def generate(provider, model, credential, region, system, payload, schema, **options):
        assert model == ai_providers.FREE_MODEL
        assert system == ai_chat.ai_chat_conversation.SYSTEM
        assert payload == {"language": "ko", "latest_question": "내가 누구게?", "previous_turns": []}
        return schema(answer="힌트 하나만 주세요!"), {}

    monkeypatch.setattr(ai_providers, "generate", generate)
    body = m.AssessmentChatInput(run_id="run", api_refs=["selected"], provider="gemini", question="내가 누구게?")
    assert ai_chat.reply(body).answer == "힌트 하나만 주세요!"


def test_casual_correction_and_dashboard_followups_keep_their_context():
    conversation = ai_chat.ai_chat_conversation
    saved = [{"question": "이 API 인증이 필요해?", "answer": "POST /orders는 인증이 필요해요."},
             {"question": "저는 도토리라고 불러 주세요.", "answer": "반가워요, 도토리님!"}]
    assert not conversation.uses_dashboard("아니 너 말고 나", saved, focused=True)
    assert conversation.conversation_payload("아니 너 말고 나", "ko", saved)["previous_turns"] == saved[1:]
    assert not conversation.uses_dashboard("오늘 좀 지쳤어", saved, focused=True)
    assert conversation.uses_dashboard("안녕, 이 API에 인증 필요해?", saved)
    assert conversation.uses_dashboard("왜 그런 거야?", saved[:1])
