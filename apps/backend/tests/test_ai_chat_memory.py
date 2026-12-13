"""Check continuity with the same linked rows returned by the dashboard."""
import pytest

from sade_backend.services import ai_chat_memory as memory, ai_chat_details, ai_chat_evidence


def turn(topic=None, *refs, view=None, pending=None):
    return {"question": "question", "answer": "answer", "dialog_state": {"topic": topic, "pending": pending},
            "api_links": [{"api_ref": ref} for ref in refs], "inventory_context": view}


@pytest.mark.parametrize("yes", ["ㄱㄱ", "ㅇㅇ 보여줘봐", "넵", "응", "어어", "오케이", "go ahead"])
def test_action_is_bound_to_last_offer_not_history_text(yes):
    offered = turn("request_fields", "identity", pending="response_fields")
    assert memory.offered_detail(yes, [offered]) == "response_fields"
    assert memory.offered_detail(yes, [offered, turn("usage")]) is None
    assert memory.offered_detail(yes, [offered, turn(view={"offer": True})]) is None


@pytest.mark.parametrize("question", ["ㅇㅇ 말고 담당자 알려줘", "ㄱㄱ 아니고", "고마워", "그 API 다시 봐줘"])
def test_unrelated_questions_never_accept(question):
    assert not ai_chat_evidence.is_acceptance(question)


@pytest.mark.parametrize(("q", "ref", "topic"), [
    ("두 번째는 누가 맡고 있어?", "second", "owner"),
    ("그중 첫 번째 담당자는?", "first", "owner"),
    ("첫 번째 API의 요청 필드는 뭐야?", "first", "request_fields"),
    ("두 번째는?", "second", "usage"),
    ("방금 그 API의 요청 필드는?", "new", "request_fields"),
    ("아까 추천한 본인확인 API의 담당자는?", "recommendation", "owner"),
])
def test_list_rank_or_previous_recommendation_after_topic_change(q, ref, topic):
    turns = [turn("review", "recommendation"), turn(None, "first", "second", view={"page_start": 0}),
             turn("usage", "new")]
    assert memory.referenced_api(q, turns) == (ref, False)
    assert ai_chat_details.topic(memory.follow_up_topic(q, turns)) == topic


def test_second_page_and_handoff():
    items = [turn(None, "a", "b", view={"page_start": 10}), turn("owner", "b")]
    assert memory.referenced_api("11번째는?", items) == ("a", False)
    assert memory.referenced_api("두 번째는?", items) == ("b", False)
    assert memory.referenced_api("13번째는?", items) == (None, True)
    assert memory.referenced_api("그 사람에게 뭐라고 설명하면 돼?", items) == ("b", False)
    for question in ["한 번 더 설명해 줘", "로그 API", "몇 번 호출됐어?", "누가 GET /v1/profile 담당해?"]:
        assert memory.referenced_api(question, items) == (None, False)


def test_external_model_sees_no_owner_turn_or_stored_metadata():
    turns = [turn("link", "old")] * 5 + [turn("owner", "ref"), turn("usage", "ref")]
    turns[-2]["answer"] = "@team"
    assert memory.model_history(turns) == [{"question": "question", "answer": "answer"}] * 3


def test_explicit_api_in_another_panel_does_not_hijack_the_next_selection():
    old = turn("owner", "discussed")
    old["dialog_state"]["screen"] = "open"
    assert memory.implicit_focus("호출 수는?", ["open"], [old]) == "discussed"
    assert memory.implicit_focus("호출 수는?", ["different"], [old]) is None
    assert memory.implicit_focus("지금 화면의 이 API 담당자는?", ["open"], [old]) is None
    assert ai_chat_details.topic("지금 화면의 이 API 담당자는?") == "owner"
    assert memory.implicit_focus("GET /other 담당자", ["open"], [old]) is None
