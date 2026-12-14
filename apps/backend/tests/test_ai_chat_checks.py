from types import SimpleNamespace

import pytest

from sade_backend.services import ai_chat_checks as checks


def ask(q, **fields):
    return SimpleNamespace(question=q, page=fields.get("page", "/assessments"),
                           check_id=fields.get("check"), api_refs=fields.get("refs", []))


def test_count_matches_assessment_cards_and_not_number_of_apis():
    assert checks.overview(ask("현재 이 화면에서 총 몇 개 항목을 점검하고 그중 몇 개가 취약이야?"))
    assert not checks.overview(ask("이메일 포함 API는 몇개야?"))
    assert not checks.overview(ask("2.1-1 점검 항목에서 몇 개가 취약이야?"))
    result = {"summary": {"fail": 3, "pass": 5, "unknown": 1, "manual": 2, "not_applicable": 2}}
    answer = checks.summary(result, True)
    assert "13개" in answer and "취약 판정은 3개" in answer


def test_check_number_and_remediation_are_bound_to_same_turn():
    turns = [{"dialog_state": {"check_id": "3.2.1-1"}}]
    assert checks.follow_up(ask("그 항목 어떻게 조치하면 될까?"), turns, set(), "3.4.1-1") == "3.2.1-1"
    assert checks.follow_up(ask("3.4.2-1은 왜?"), turns, {"3.4.2-1", "3.4.2"}, None) == "3.4.2-1"
    assert checks.follow_up(ask("이 API는 어떻게 조치해?", refs=["new"]), turns, set(), None) is None
    assert checks.follow_up(ask("다른 항목 왜?"), turns, set(), None) is None
    assert checks.follow_up(ask("어떻게 고쳐?"), [*turns, {"dialog_state": {}}], set(), "3.4.1-1") is None


@pytest.mark.parametrize("q, phrase", [("왜 미충족이야?", "미충족 2개"), ("그 항목 어떻게 조치하면 될까?", "경로와 메서드")])
def test_check_fact_and_action(q, phrase):
    item = {"id": "3.2.1-1", "question": "명세가 있는가?", "action": "경로와 메서드를 적는다.",
            "status": "fail", "counts": {"targets": 3, "fail": 2, "pass": 1, "unknown": 0}}
    answer = checks.direct_answer(item, q)
    assert "3.2.1-1" in answer and phrase in answer
    assert checks.direct_answer(item, "담당자에게 보낼 메일 작성해줘") is None
