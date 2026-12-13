"""Verify the ordered state comparison and follow-ups against the dashboard count filters."""
from types import SimpleNamespace

import pytest

from sade_backend.dev.fake_results import api
from sade_backend.services import ai_chat_inventory as inventory, ai_models, results

RUN = SimpleNamespace(run_id="selected", priority_rule_version=None)


def ask(question, previous=None, *, review_count=None, **kwargs):
    body = ai_models.AssessmentChatInput(run_id=RUN.run_id, question=question, **kwargs)
    turns = [{"question": "previous", "inventory_context": previous.context}] if previous else []
    return inventory.answer(None, RUN, body, turns, review_count)


@pytest.fixture
def counts(monkeypatch):
    calls = []

    def count(conn, run_id, filters):
        assert run_id == RUN.run_id
        calls.append(filters)
        return {("shadow",): 35, ("zombie",): 272}.get(filters.state, 1054)

    monkeypatch.setattr(results, "count_apis", count)
    return calls


@pytest.mark.parametrize(("language", "question", "followup"), [
    ("ko", "Shadow API와 Zombie API가 어떻게 다른지 한 줄로 알려줘.", "우리 대시보드에서 둘은 각각 몇개야?"),
    ("ko", "섀도 API랑 좀비 API 차이가 뭐야?", "둘 중에 어떤 게 더 많아?"),
    ("en", "How do Shadow APIs and Zombie APIs differ?", "How many of each?"),
    ("en", "Define Shadow/Zombie APIs", "Which of the two has more?"),
])
def test_state_definitions_then_actual_counts(counts, language, question, followup):
    definition = ask(question, language=language)
    assert "Shadow" in definition.text and "Zombie" in definition.text
    assert ("공식 명세" if language == "ko" else "official specification") in definition.text
    assert ("호출이 없" if language == "ko" else "no calls") in definition.text
    assert not counts
    answer = ask(followup, definition, language=language)
    assert "35" in answer.text and "272" in answer.text and "1,054" not in answer.text
    assert counts == [results.ApiFilters(state=(s,)) for s in ("shadow", "zombie")]
    if "더 많" in followup or "more" in followup:
        assert "Zombie" in answer.text.split(". ")[-1]


def test_filtered_pair_uses_each_state_in_selected_run_without_persisting_search(counts):
    scope = {"page": "/inventory", "inventory_filters": {"q": "internal-search", "method": "POST"}}
    response = ask("Shadow와 Zombie API 각각 몇 개야?", **scope)
    assert "현재 화면" in response.text and "internal-search" not in repr(response)
    assert counts == [results.ApiFilters(q="internal-search", method=("POST",), state=(s,))
                      for s in ("shadow", "zombie")]
    assert "바뀌었어요" in ask("둘은 각각 몇개야?", response, page="/inventory").text
    assert len(counts) == 2


def test_pair_never_widens_the_selected_state(counts):
    response = ask("Shadow API와 Zombie API 각각 몇 개야?", page="/inventory", inventory_filters={"state": "shadow"})
    assert "Shadow API 35개" in response.text and "Zombie API 0개" in response.text
    assert counts == [results.ApiFilters(state=("shadow",))]


@pytest.mark.parametrize("question", ["우리 대시보드에서 둘은 각각 몇개야?", "How many APIs of each on this screen?"])
def test_unknown_pair_does_not_answer_with_an_inventory_total(counts, question):
    response = ask(question, page="/overview")
    assert "?" in response.text
    assert not counts


def test_grade_count_beats_review_and_yes_lists_then_stops_at_last_page(monkeypatch):
    calls = []

    def count(conn, run_id, filters):
        assert filters == results.ApiFilters(priority_grade=("P2",))
        return 1

    def page(conn, run_id, filters, sort, limit, after, offset, priority_version):
        calls.append((filters, limit, offset))
        payload = api("user-service", "GET", "/profile", sources="log", status="shadow", labels=("email",))
        return [{"payload": payload, "api_key": payload["sade.api_key"], "history": None, "service_sources": None}], None

    monkeypatch.setattr(results, "count_apis", count)
    monkeypatch.setattr(results, "list_apis", page)
    count_answer = ask("P2 우선순위 API가 몇 개야?", review_count=1)
    assert "1개" in count_answer.text and count_answer.context["offer"] and not calls
    listing = ask("넵", count_answer, review_count=1)
    assert "/profile" in listing.text and not listing.context["offer"]
    assert "마지막" in ask("ㄱㄱ", listing).text
    assert "last page" in ask("yes", listing, language="en").text
    assert calls == [(results.ApiFilters(priority_grade=("P2",)), inventory.PAGE_SIZE, 0)]
    body = ai_models.AssessmentChatInput(run_id=RUN.run_id, question="ㄱㄱ")
    turns = [{"inventory_context": listing.context, "dialog_state": {"pending": "response_fields"}}]
    assert inventory.answer(None, RUN, body, turns) is None
