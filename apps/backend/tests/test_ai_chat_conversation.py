"""Route assistant feedback separately from requests for dashboard evidence."""

import pytest

from sade_backend.services import ai_chat_conversation as conversation
from sade_backend.services import ai_chat_evidence as evidence
from sade_backend.services import framework_checks


@pytest.mark.parametrize(("message", "expected"), [
    ("넌뭐야", "SADE AI"),
    ("너는 누구야?", "API 보안"),
    ("친근한 대화 상대?", "API 보안"),
    ("뭔 친구여; 장난하나 API 보안 해야지", "API 보안"),
    ("안물어봤는데 왜 대답해?", "질문하신 내용"),
    ("ㅎㅇ", "안녕하세요"),
])
def test_social_feedback_is_brief_and_does_not_trigger_api_analysis(message, expected):
    history = [{"question": "P1 API는?", "answer": "POST /verifications"}]
    answer = conversation.role_answer(message, "ko", history)
    assert expected in answer
    assert all(word not in answer for word in ("친구", "P1", "/verifications"))
    assert not conversation.uses_dashboard(message, history, focused=True, check=True)


@pytest.mark.parametrize("message", [
    "안녕, 이메일이 들어간 API는 몇 개야?",
    "지금 이 화면 봐",
    "뒤질래? 25개 있잖아",
    "What is on this screen?",
])
def test_dashboard_tasks_and_count_corrections_keep_their_context(message):
    history = [{"question": "이메일을 포함한 API가 몇 개야", "answer": "없어요."}]
    assert conversation.role_answer(message, "ko", history) is None
    assert conversation.uses_dashboard(message, history)


def test_social_messages_never_reuse_unrelated_dashboard_answers():
    history = [{"question": "지금 이 화면 봐", "answer": "25개예요."}]
    assert conversation.conversation_payload("hi", "en", history)["previous_turns"] == []
    assert "API security" in conversation.role_answer("Who are you?", "en", history)
    assert conversation.role_answer("내가 누구게?", "ko", history) is None
    assert not conversation.uses_dashboard("25개 있잖아", [])


@pytest.mark.parametrize("question", [" 어어 ", "네, 알려줘요.", "YES, please!"])
def test_acceptance_requires_an_offer_to_become_a_follow_up(question):
    history = [{"question": "요청 필드는?", "answer": "응답 필드도 보여드릴까요?"}]
    assert evidence.is_acceptance(question)
    assert evidence.accepted_follow_up(question, history) == "response_fields"
    assert evidence.accepted_follow_up(question, []) is None
    assert not evidence.is_acceptance("네, 그보다 보안 점검 기준 알려줘")


@pytest.mark.parametrize(("question", "check_id"), [
    ("섀도 API는 어떻게 조치해?", "3.2.5-1"),
    ("How should we handle Shadow APIs?", "3.2.5-1"),
    ("좀비 API 조치 기준", "3.2.9-2"),
    ("Zombie API checklist", "3.2.9-2"),
    ("인증 방식은 어떻게 정해?", "3.4.1-1"),
    ("접속 기록 보존 기간은?", "3.6.1-2"),
    ("Log retention", "3.6.1-2"),
])
def test_framework_topic_retrieves_matching_check_from_catalog(question, check_id):
    checks = [check for area in framework_checks.evaluate([])["areas"]
              for item in area["items"] for check in item["checks"]]
    best = max(checks, key=lambda check: evidence.check_relevance(question, check))
    assert best["id"] == check_id
    assert evidence.check_relevance(question, best) > 0


def test_framework_retrieval_ignores_routes_and_generic_words():
    check = {"question": "API 보안 점검", "action": "인증 방식을 명세에 적는다."}
    assert evidence.check_relevance("/auth API 보안 조치 방법", check) == 0
    assert evidence.check_relevance("authentication", check) > 0


def test_remediation_keeps_the_prior_check_or_api_in_scope():
    history = [{"question": "4.1-1 왜 문제야?", "answer": "GET /test 를 먼저 확인하세요."}]
    assert conversation.uses_dashboard("어떻게 고쳐?", history)
    assert conversation.uses_dashboard("조치 방안은?", [], check=True)
    assert not conversation.uses_dashboard("어떻게 고쳐?", [])
