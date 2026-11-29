import pytest

from sade_backend.services.ai_chat import _answer_from_facts


def test_uncertain_checks_do_not_turn_failed_checks_into_unknown():
    payload = {
        "language": "ko",
        "latest_question": "'확인 필요'가 가장 많은 점검은 무엇인가요?",
        "framework": {"most_unknown_by_api": [], "status_counts": {"fail": 7}},
    }
    assert _answer_from_facts(payload) == "이번 분석에서 ‘확인 필요’로 집계된 자동 점검은 없습니다."


def test_uncertain_checks_name_the_control_and_followup():
    payload = {
        "language": "ko",
        "latest_question": "확인 필요가 가장 많은 점검은 무엇인가요?",
        "framework": {"most_unknown_by_api": [{
            "id": "4.3-1", "question": "서버가 권한을 확인하는가?",
            "counts": {"unknown": 3, "fail": 10}, "action": "API 구현 근거를 확인합니다.",
        }]},
    }
    answer = _answer_from_facts(payload)
    assert "4.3-1" in answer and "3개" in answer and "10개" not in answer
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
    assert "호출이 0건으로 확인된 API는 없습니다" in answer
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
    assert _answer_from_facts(payload) == "이 분석에서 관리 우선순위가 평가된 API가 없습니다."
