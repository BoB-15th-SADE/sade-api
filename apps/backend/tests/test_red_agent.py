"""Red Agent: model proposals are kept only when they point at real fields, types and flow places."""

import pytest

from sade_backend import api_ref
from sade_backend.dev.fake_results import fake_apis
from sade_backend.models import ApiDetail
from sade_backend.problems import ProblemException
from sade_backend.services import ai_providers, red_agent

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


def test_missed_fields_sends_each_unmarked_field_path_once_and_keeps_real_picks(model, monkeypatch):
    apis = _apis()
    monkeypatch.setattr(red_agent, "BATCH", 5)  # several calls: every field is still checked
    calls = []

    def answer(payload):
        calls.append(payload["fields"])
        if len(calls) > 1:
            return {"picks": []}
        first = payload["fields"][0]["id"]
        return {"picks": [
            {"id": first, "label": "name", "reason": "이름 필드"},
            {"id": first, "label": "not_a_type", "reason": "x"},
            {"id": 99999, "label": "email", "reason": "x"},
        ]}

    model(answer)
    result = red_agent.missed_fields(None, apis)

    sent = [f for batch in calls for f in batch]
    unmarked = {(".".join(f.field_path) or f.name, f.part, red_agent._resource(a.path_template))
                for a in apis for f in a.fields if not f.sensitive.labels}
    # Each (field, part, resource) once, all of them.
    assert len(sent) == len(unmarked) and {f["field"] for f in sent} == {k[0] for k in unmarked}
    assert len(calls) == -(-len(unmarked) // 5)
    assert all(set(f) == {"id", "field", "part", "type", "apis", "same_api"} for f in sent)
    # Only the pick on a real field with a known type survives, with every API of that field in that resource.
    picked = calls[0][0]
    assert [(m.field, m.part, m.label, m.reason) for m in result.items] == [(picked["field"], picked["part"], "name", "이름 필드")]
    in_apis = sorted((a.service, a.path_template) for a in apis for f in a.fields
                     if (".".join(f.field_path) or f.name) == picked["field"] and f.part == picked["part"]
                     and red_agent._resource(a.path_template) == result.items[0].resource and not f.sensitive.labels)
    assert sorted((a.service, a.path) for a in result.items[0].apis) == in_apis
    assert result.checked == len(unmarked) and result.truncated is False


def test_the_resource_of_an_api_drops_parameters_and_common_prefixes():
    assert red_agent._resource("/api/admin/tenants/{uid}/admins") == "tenants/admins"
    assert red_agent._resource("/api/v2/inquiries") == "inquiries"
    assert red_agent._resource("/uploads/news/{name}") == "uploads/news"


@pytest.mark.parametrize("code, status", [("quota_exceeded", 429), ("authentication_failed", 400), ("invalid_output", 503)])
def test_a_provider_error_becomes_a_problem(monkeypatch, code, status):
    monkeypatch.setattr(red_agent, "_model", lambda conn: (ROW, {"api_key": "k"}))

    def failing(*a, **k):
        raise ai_providers.ProviderError(code)
    monkeypatch.setattr(ai_providers, "generate", failing)
    with pytest.raises(ProblemException) as err:
        red_agent.missed_fields(None, _apis())
    assert err.value.status_code == status
