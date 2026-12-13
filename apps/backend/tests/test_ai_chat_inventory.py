"""The assistant uses the dashboard's queries and preserves provenance through follow-ups."""
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from sade_backend import api_ref
from sade_backend.dev.fake_results import api
from sade_backend.services import ai_assessments, ai_chat, ai_chat_inventory as inventory, ai_models, results


RUN = SimpleNamespace(run_id="selected", priority_rule_version=None)


def ask(question, prev=None, **kwargs):
    body = ai_models.AssessmentChatInput(run_id=RUN.run_id, question=question, **kwargs)
    turns = [{"question": "previous question", "inventory_context": prev.context}] if prev else []
    return inventory.answer(None, RUN, body, turns)


@pytest.fixture
def queries(monkeypatch):
    calls = []

    def count(conn, run_id, filters):
        assert run_id == RUN.run_id
        calls.append(filters)
        return 7 if filters.access_scope else 37

    monkeypatch.setattr(results, "count_apis", count)
    return calls


def test_recheck_and_subset_do_not_trust_user_numbers(queries):
    result = ask("이메일을 포함한 API가 몇 개야")
    assert queries[-1] == results.ApiFilters(label=("email",))
    correction = ask("아니 25개 있잖아", result)
    assert "37개" in correction.text and "25개" not in correction.text
    subset = ask("그중 외부에 노출된 API는 몇 개야?", correction)
    assert "7개" in subset.text
    assert queries[-1] == results.ApiFilters(label=("email",), access_scope=("public",))
    assert "교집합" in ask("그중 주민번호도 있는 API 몇 개야?", result).text
    assert len(queries) == 3


def test_screen_scope_and_search_are_not_replayed_on_another_view(queries):
    screen = {"page": "/inventory", "inventory_filters": {"q": "private-query", "access_scope": "internal"}}
    result = ask("여기서 이메일 API 몇 개야?", **screen)
    assert queries == [results.ApiFilters(q="private-query", access_scope=("internal",), label=("email",))]
    assert "private-query" not in repr(result)
    assert "바뀌었어요" in ask("어어", result, page="/inventory").text
    assert "확인할 수 없어요" in ask("이 화면에 API 몇 개?", page="/inventory", inventory_filters_incomplete=True).text
    assert len(queries) == 1
    ask("전체 기준으로 외부 접근 API 몇 개야?", **screen)
    assert queries[-1] == results.ApiFilters(access_scope=("partner", "public"))


def test_same_route_on_two_services_links_every_page_after_redaction(queries, monkeypatch):
    def page(conn, run_id, filters, sort, limit, after, offset, priority_version):
        assert filters.label == ("email",) and sort == "priority"
        rows = []
        for n in range(offset, offset + limit):
            raw = api("user-service", "GET", "/profile", sources="log", status="shadow", labels=("email",))
            raw.update({"sade.service": f"s{n}", "sade.api_key": f"s{n}:GET:/profile"})
            rows.append({"payload": raw, "api_key": raw["sade.api_key"], "history": None, "service_sources": None})
        return rows, None

    monkeypatch.setattr(results, "list_apis", page)
    first = ask("어어", ask("이메일 API 몇 개야?"))
    second = ask("다음", first)
    for result, offset in ((first, 0), (second, inventory.PAGE_SIZE)):
        text = ai_assessments.clean(ai_chat._tidy(result.text))
        links = result.links(text)
        assert [text[t.start:t.end] for t in links] == ["/profile"] * inventory.PAGE_SIZE
        assert [t.api_ref for t in links] == [
            api_ref.encode(f"s{n}:GET:/profile") for n in range(offset, offset + inventory.PAGE_SIZE)
        ]


def test_rrn_short_acceptance_resumes_exactly_the_remaining_two(monkeypatch):
    def page(conn, run_id, filters, sort, limit, after, offset, priority_version):
        assert set(filters.label) == {"resident_no", "rrn"} and sort == "priority"
        rows = []
        for n in range(offset, min(12, offset + limit)):
            raw = api("user-service", "POST", f"/v1/checks/{n}", sources="log", status="shadow", labels=("rrn",))
            rows.append({"payload": raw, "api_key": raw["sade.api_key"], "history": None, "service_sources": None})
        return rows, None

    monkeypatch.setattr(results, "count_apis", lambda *_: 12)
    monkeypatch.setattr(results, "list_apis", page)
    count = ask("주민등록번호가 포함된 API는 몇개야?")
    first = ask("ㅇㅇ 보여줘봐", count)
    last = ask("ㄱㄱ", first)
    assert "1~10" in first.text and "11~12" in last.text
    assert len(first.items) == 10 and len(last.items) == 2
    assert len({x.api_key for x in first.items + last.items}) == 12
    assert not last.context["offer"]
    assert "마지막" in ask("다음 목록", last).text


def test_top_review_uses_the_subset_not_the_global_top(queries, monkeypatch):
    def page(conn, run_id, filters, sort, limit, after, offset, priority_version):
        assert filters == results.ApiFilters(label=("email",), access_scope=("public",))
        assert limit == 1 and offset == 0 and sort == "priority"
        raw = api("user-service", "GET", "/profile", sources="log", status="shadow", labels=("email",))
        return [{"payload": raw, "api_key": raw["sade.api_key"], "history": None, "service_sources": None}], None

    monkeypatch.setattr(results, "list_apis", page)
    result = ask("그중 외부에 노출된 건 몇 개야?", ask("이메일 API 몇 개야?"))
    review = ask("그중 가장 먼저 조치해야 하는 API는 뭐야?", result)
    assert "7개" in review.text
    assert review.context["review"] and review.context["filters"] == {"label": "email", "access_scope": "public"}


def test_flows_label_scopes_current_screen(queries):
    result = ask("지금 이 화면 봐", page="/flows", inventory_filters={"label": "email"})
    assert queries == [results.ApiFilters(label=("email",))]
    assert "이메일" in result.text and "37개" in result.text


@pytest.mark.parametrize("filters", [{"source": "not_a_source"}, {"state": "invalid"}, {"kind": "sql"},
                                     {"q": "x" * 513}, {"sensitive": "false,true"}, {"model": "other"}])
def test_bad_browser_filters_are_rejected(filters):
    with pytest.raises(ValidationError):
        ask("지금 화면 봐", page="/inventory", inventory_filters=filters)


@pytest.mark.parametrize("question", ["내가 누구게?", "인증 이슈 어떻게 조치해?", "GET /v1/profile의 필드가 몇 개야?",
                                      "응답으로 주민등록번호가 나가는 API가 몇 개야?", "전체 API를 비교해 줘",
                                      "외부에 열려 있는데 호출이 0건인 API가 있나?", "Shadow API 조치 방안"])
def test_do_not_apply_a_broader_count_than_requested(question, queries):
    assert ask(question) is None
    assert not queries
