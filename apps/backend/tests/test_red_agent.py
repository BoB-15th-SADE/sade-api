"""Red Agent: model proposals are kept only when they point at real fields, types and flow places."""

import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis, fake_flow
from sade_backend.models import ApiDetail
from sade_backend.problems import ProblemException
from sade_backend.services import ai_providers, flow as flows, red_agent

HISTORY = {"first_found_at": None, "last_found_at": None, "first_called_at": None, "last_called_at": None,
           "last_call": "not_called"}
ROW = {"provider": "gemini", "model": "m", "region": "", "base_url": "", "auth_method": "aws_keys"}


def _apis() -> list[ApiDetail]:
    return [ApiDetail.model_validate({**raw, "api_ref": api_ref.encode(raw["sade.api_key"]), "history": HISTORY})
            for raw in fake_apis()]


@pytest.fixture
def model(monkeypatch):
    sent = {}

    def use(answer):
        def generate(provider, model, credential, region, system, payload, schema, **kw):
            sent["system"], sent["payload"] = system, payload
            return schema.model_validate(answer(payload)), {}
        monkeypatch.setattr(ai_providers, "generate", generate)
        return sent

    monkeypatch.setattr(red_agent, "_model", lambda conn: (ROW, {"api_key": "k"}))
    return use


def test_missed_fields_sends_only_unmarked_field_names_and_keeps_real_picks(model):
    apis = _apis()

    def answer(payload):
        first = payload["fields"][0]["id"]
        return {"picks": [
            {"id": first, "label": "name", "reason": "이름 필드"},
            {"id": first, "label": "not_a_type", "reason": "x"},
            {"id": 99999, "label": "email", "reason": "x"},
        ]}

    sent = model(answer)
    result = red_agent.missed_fields(None, apis)

    fields = sent["payload"]["fields"]
    marked = {(a.service, ".".join(f.field_path) or f.name) for a in apis for f in a.fields if f.sensitive.labels}
    assert fields and not any((f["service"], f["field"]) in marked for f in fields)
    assert all(set(f) == {"id", "service", "api", "direction", "part", "field", "type", "same_api"} for f in fields)
    # Only the pick on a real field with a known type survives.
    assert [(m.field, m.label, m.reason) for m in result.items] == [(fields[0]["field"], "name", "이름 필드")]
    assert result.items[0].name == result.items[0].field.split(".")[-1]
    assert result.checked == len(fields) and result.truncated is False


def test_review_keeps_findings_that_point_at_the_type_rows(model):
    def answer(payload):
        n = len(payload["places"])
        return {"findings": [
            {"headline": "카드번호 원문 전달", "risk": "결제 서비스로 원문이 넘어감", "fix": "토큰화", "places": [0, n + 5]},
            {"headline": "없는 곳", "risk": "x", "fix": "x", "places": [n + 1]},
        ]}

    sent = model(answer)
    result = red_agent.review(None, flows.Graph.from_payload(fake_flow()), _apis(), "card_number")

    assert sent["payload"]["data_type"] == "card_number"
    assert {"index", "kind", "certain", "service", "api", "field", "direction", "target", "code"} == set(sent["payload"]["places"][0])
    assert [(f.title, f.places) for f in result.findings] == [("카드번호 원문 전달", [0])]


def test_review_of_a_type_not_in_the_run_is_404(model):
    model(lambda payload: {"findings": []})
    with pytest.raises(ProblemException) as err:
        red_agent.review(None, flows.Graph.from_payload(fake_flow()), _apis(), "passport")
    assert err.value.status_code == 404


def test_a_provider_error_becomes_a_problem(monkeypatch):
    monkeypatch.setattr(red_agent, "_model", lambda conn: (ROW, {"api_key": "k"}))

    def quota(*a, **k):
        raise ai_providers.ProviderError("quota_exceeded")
    monkeypatch.setattr(ai_providers, "generate", quota)
    with pytest.raises(ProblemException) as err:
        red_agent.missed_fields(None, _apis())
    assert err.value.status_code == 429
