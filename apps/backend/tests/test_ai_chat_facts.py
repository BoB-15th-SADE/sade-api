import pytest

from sade_backend.services.ai_chat import _answer_from_facts


def test_uncertain_checks_do_not_turn_failed_checks_into_unknown():
    payload = {
        "language": "ko",
        "latest_question": "'확인 필요'가 가장 많은 점검은 무엇인가요?",
        "framework": {"most_unknown_by_api": [], "status_counts": {"fail": 7}},
    }
    assert _answer_from_facts(payload) == "이번 분석에서 ‘확인 필요’로 집계된 자동 점검은 없어요."


def test_uncertain_checks_name_the_control_and_followup():
    payload = {
        "language": "ko",
        "latest_question": "확인 필요가 가장 많은 점검은 무엇인가요?",
        "framework": {"most_unknown_by_api": [{
            "id": "3.4.3-1", "question": "서버가 권한을 확인하는가?",
            "counts": {"unknown": 3, "fail": 10}, "action": "API 구현 근거를 확인합니다.",
        }]},
    }
    answer = _answer_from_facts(payload)
    assert "3.4.3-1" in answer and "3개" in answer and "10개" not in answer
    assert "API 구현 근거" in answer


def test_no_sensitive_response_match_is_limited_to_collected_fields():
    payload = {
        "language": "ko",
        "latest_question": "주민번호나 카드번호를 응답으로 내보내는 API는?",
        "inventory": {"run_facts": {"response_sensitive_fields": {"count": 0}}},
    }
    assert "현재 수집된 응답 필드" in _answer_from_facts(payload)


def test_public_zero_calls_does_not_count_missing_logs():
    payload = {
        "language": "ko",
        "latest_question": "외부에 열려있는데 호출이 0건인 api가 있나?",
        "inventory": {"run_facts": {"public_zero_calls": {
            "not_called": {"count": 0, "examples": []},
            "no_logs_for_service": 2,
        }}},
    }
    answer = _answer_from_facts(payload)
    assert "호출이 0건으로 확인된 API는 없어요" in answer
    assert "2개는 서비스 로그가 없어" in answer


def test_public_zero_calls_lists_only_observed_zero_call_examples():
    payload = {
        "language": "ko",
        "latest_question": "외부에 열려 있는데 호출이 0건인 API가 있나?",
        "inventory": {"run_facts": {"public_zero_calls": {
            "not_called": {"count": 4, "examples": [{"method": "GET", "path": "/orders"}]},
            "no_logs_for_service": 0,
        }}},
    }
    answer = _answer_from_facts(payload)
    assert "4개" in answer
    assert answer.splitlines()[1:] == ["- GET /orders"]


@pytest.mark.parametrize(("question", "language"), [
    ("지금 가장 먼저 고쳐야 할 API 3개와 이유는?", "ko"),
    ("지금 가장 먼저 고쳐야할 API 3개와 그 이유?", "en"),
])
def test_top_review_uses_the_same_three_api_lines(question, language):
    payload = {
        "language": language,
        "latest_question": question,
        "current_apis": [{"method": "GET", "path": "/accounts"}],
        "inventory": {"run_facts": {"top_review_candidates": [
            {"method": "GET", "path": "/priority", "grade": "P2", "review_reason": "외부 접근 및 민감 필드"},
            {"method": "POST", "path": "/orders", "grade": "P3", "review_reason": "외부 접근 기록"},
            {"method": "GET", "path": "/accounts", "grade": "P3", "review_reason": "인증 선언 불일치"},
        ]}},
    }
    assert _answer_from_facts(payload).splitlines() == [
        "GET /priority (P2, 외부 접근 및 민감 필드)",
        "POST /orders (P3, 외부 접근 기록)",
        "GET /accounts (P3, 인증 선언 불일치)",
    ]


def test_top_review_handles_no_ranked_apis():
    payload = {
        "language": "ko",
        "latest_question": "지금 가장 먼저 고쳐야 할 API 3개와 이유는?",
        "inventory": {"run_facts": {"top_review_candidates": []}},
    }
    assert _answer_from_facts(payload) == "이 분석에서는 관리 우선순위가 평가된 API가 없어요."

@pytest.mark.parametrize("question", [
    "가장 조치해야하는 API가 머야?",
    "제일 먼저 고쳐야 할 API는?",
    "지금 바로 조치해야 할 API를 알려줘.",
])
def test_review_question_picks_one_ranked_api_and_its_evidence(question):
    payload = {
        "language": "ko", "latest_question": question,
        "inventory": {"run_facts": {"top_review_candidates": [
            {"method": "GET", "path": "/priority", "service": "orders", "grade": "P1",
             "review_reason": "인증 선언 불일치"},
            {"method": "POST", "path": "/second", "service": "orders", "grade": "P2",
             "review_reason": "관리 우선순위 평가 결과"},
        ]}},
    }
    text = _answer_from_facts(payload)
    assert "GET /priority (orders)" in text and "P1" in text and "인증 선언 불일치" in text
    assert "/second" not in text


def test_one_suggestion_inherits_the_previous_api_priority_question():
    from sade_backend.services import ai_chat_conversation

    history = [{"question": "가장 조치해야하는 API가 머야?", "answer": "API를 검토해요."}]
    question = "아니 없어 너가 하나 말해줘"
    assert ai_chat_conversation.uses_dashboard("API가 몇 개야?", [])
    assert ai_chat_conversation.uses_dashboard(question, history)
    assert not ai_chat_conversation.uses_dashboard("농담 하나 말해줘", history)
    text = _answer_from_facts({
        "language": "ko", "latest_question": question, "previous_turns": history,
        "inventory": {"run_facts": {"top_review_candidates": [], "auth_review_example": {
            "method": "GET", "path": "/payments", "service": "payment-service",
        }}},
    })
    assert "관리 우선순위가 평가된 API가 없어요" in text
    assert "GET /payments" in text and "코드와 명세의 인증 선언" in text


def test_short_reason_questions_stay_with_the_previous_priority_recommendation():
    from sade_backend.services import ai_chat_conversation

    review = {"question": "가장 먼저 조치해야하는 api는 머야?", "answer": "POST /verifications부터 확인해 보세요."}
    why = {"question": "이유도 간단히 설명 ㄱ", "answer": "어떤 내용에 대한 이유인지 알려 주세요."}
    assert ai_chat_conversation.review_reason_index(why["question"], [review]) == 0
    assert ai_chat_conversation.review_reason_index("조치해야하는 이유가 머냐고", [review, why]) == 0
    assert ai_chat_conversation.review_reason_index("왜 먼저 봐야 해?", [review]) == 0
    assert ai_chat_conversation.review_reason_index("비가 오는 이유도 알려줘", [review]) is None
    assert ai_chat_conversation.review_reason_index("왜?", [review, {"question": "재밌는 얘기 해줘"}]) is None
