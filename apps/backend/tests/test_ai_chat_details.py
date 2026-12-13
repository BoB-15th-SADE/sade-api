"""Direct questions must agree with the selected API's dashboard fields."""

from datetime import datetime, timezone

import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import api, field
from sade_backend.models import ApiDetail
from sade_backend.services import ai_chat_details as details


@pytest.fixture
def record():
    raw = api("user-service", "POST", "/owners", sources="code+log", status="not_in_spec",
              auth_code="declared", calls=12, fields=[
                  field("request", "body", ["items", "[]", "itemId"], "str"),
                  field("request", "query", ["format"], "str"),
                  field("response", "body", ["status"], "str", status_code="200"),
                  field("response", "body", ["status"], "str", status_code="400"),
              ])
    raw["sade.usage"]["last_seen"] = datetime(2026, 11, 23, 10, 0, 12, tzinfo=timezone.utc)
    return ApiDetail.model_validate({
        **raw, "api_ref": api_ref.encode(raw["sade.api_key"]),
        "owner_assignment": {"owners": ["@org/example-team", "@org/user"], "source": "manual",
                             "version": 2, "updated_at": None},
    })


@pytest.mark.parametrize("question", [
    "담당자는?", "누가 관리해?", "담당자도 알려줘", "담당 팀은?", "이 API의 담당자는 누구야?",
    "담당자 다시 알려줘", "지금 선택한 API 담당자는?", "관련된 담당자도 알려줘",
    "이 API의 담당자는 누구인가요?", "누가 맡고 있어?", "담당자 좀 알려줘", "담당자도 다시 좀 알려줘",
    "POST /owners의 담당자 알려 줘", "/owners담당자는?", "user-service의 POST /owners 담당 팀은?",
    "Who owns this API?", "Who is the owner of POST /owners?", "Who is responsible for this API?",
])
def test_owner_handles_match_dashboard_without_guessing_team_membership(record, question):
    assert details.topic(question) == "owner"
    text = details.answer(None, "run", record, question, "ko")
    assert "POST /owners" in text
    assert "직접 지정" in text
    assert text.splitlines()[-2:] == ["- @org/example-team", "- @org/user"]


def test_flow_targets_never_infer_no_storage_from_absence_of_linked_tables():
    assert details.topic("여기서 어떤 DB 테이블에 저장하는지 알려줘.") == "tables"
    assert details.topic("이 API가 호출하는 서비스나 DB는 어디야?") == "destinations"
    data = {"tables": [], "downstream": [{"node": "partner", "depth": 1}, {"node": "indirect", "depth": 2}]}
    text = details._flow_targets(data, True, True)
    assert "partner" in text and "indirect" not in text
    assert "판단할 수 없어요" in text and "저장하지 않" not in text
    data["tables"] = [{"table": "test", "operation": "select", "depth": 2}]
    assert "test select (다른 API 경유)" in details._flow_targets(data, False, True)


def test_missing_and_automatic_owner_assignments(record):
    record.owner_assignment.source = "last_editor"
    assert "최근 수정자 기준 자동 지정" in details.answer(None, "run", record, "담당자", "ko")
    record.owner_assignment.source = "codeowners"
    assert "CODEOWNERS" in details.answer(None, "run", record, "owner", "en")
    record.owner_assignment.owners = []
    assert "지정된 담당자가 없어요" in details.answer(None, "run", record, "담당자", "ko")


@pytest.mark.parametrize("question", [
    "GET /owners", "POST /owners/auth", "https://example.test/usage?owner=me",
    "호출한 API는 뭐야?", "인증 우선순위 비교해줘", "담당자를 바꿔줘", "담당자와 호출 수", "인증이 왜 필요해?",
    "응답에 민감한 필드가 있어?", "요청 필드값을 보여줘", "지난달 호출 횟수는?", "이 API를 누가 호출했지?",
    "요청", "요청은?", "요청도 알려줘", "request", "인증 방식을 어떻게 바꿔야 해?",
    "How should I fix authentication?", "What changed in the response fields?",
])
def test_no_accidental_intents_from_routes_or_complex_questions(record, question):
    assert details.topic(question) is None
    assert details.answer(None, "run", record, question, "ko") is None


@pytest.mark.parametrize(("question", "topic", "expected", "exclude"), [
    ("POST /owners는 인증이 필요해?", "authentication", "코드에 인증", "명세"),
    ("인증은?", "authentication", "실제 적용 여부는 확인되지", "호출"),
    ("그 API의 호출 횟수를 알려줘.", "usage", "12건", "시각"),
    ("지금 API는 몇 번 호출됐어?", "usage", "12건", "KST"),
    ("이 API는 몇 회 호출됐어?", "usage", "12건", "KST"),
    ("그 API 얼마나 호출됐어?", "usage", "12건", "KST"),
    ("호출은?", "usage", "12건", "명세"),
    ("마지막 호출은 언제?", "usage", "2026-11-23 19:00:12 KST", "12건"),
    ("코드 위치는?", "location", "ApiController.java:40", "12건"),
    ("요청 필드는?", "request_fields", "items[].itemId, format", "status"),
    ("그 API의 요청 필드도 알려줘", "request_fields", "items[].itemId, format", "status"),
    ("그 API의 응답 필드를 알려줘.", "response_fields", "status", "itemId"),
    ("응답도 알려줘", "response_fields", "status", "itemId"),
    ("쿼리 파라미터는?", "request_fields", "format", "itemId"),
    ("명세 등록 여부는?", "status", "명세에 이 API가 빠져", "담당"),
    ("응답 코드는?", "status_codes", "HTTP 200 12건", "인증"),
    ("우선순위는?", "priority", "아직 평가되지", "P1"),
])
def test_only_the_requested_fact_is_shown(record, question, topic, expected, exclude):
    assert details.topic(question) == topic
    text = details.answer(None, "run", record, question, "ko")
    assert expected in text and exclude not in text
    assert "@org" not in text


@pytest.mark.parametrize("reason", ["no_logs_for_service", "undetermined", "gateway_scope_incomplete", "gateway_not_called"])
def test_missing_usage_or_incomplete_coverage_is_not_zero(record, reason):
    record.usage.calls = 0
    record.usage.reason = reason
    answer = details.answer(None, "run", record, "호출 횟수는?", "ko")
    assert "0건" not in answer and "KST" not in answer


def test_distinguishes_404_405_only_from_no_calls(record):
    record.usage.reason = "route_not_found"
    text = details.answer(None, "run", record, "호출은?", "ko")
    assert "12건" in text and "404" in text and "405" in text
    record.usage.reason = "not_called"
    record.usage.calls = 0
    assert "0건" in details.answer(None, "run", record, "호출은?", "ko")


def test_missing_field_and_location_answers_suggest_the_right_next_step(record):
    record.fields = []
    record.code = None
    assert "requestBody" in details.answer(None, "run", record, "파라미터는?", "ko")
    assert "responses" in details.answer(None, "run", record, "Response fields?", "en")
    assert "저장소" in details.answer(None, "run", record, "코드 위치", "ko")


def test_auth_requirement_does_not_imply_a_specific_protocol(record):
    question = "이 API의 인증 방식은?"
    assert details.topic(question) == "authentication"
    assert "PreAuthorize" in details.answer(None, "run", record, question, "ko")
    record.code.access = []
    text = details.answer(None, "run", record, question, "ko")
    assert "확인되지 않았어요" in text and "securitySchemes" in text
    assert "JWT" not in text and "Bearer" not in text
