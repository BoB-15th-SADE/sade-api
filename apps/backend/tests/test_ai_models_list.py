"""Listing a provider's models with the typed or saved credential, and marking what free-only mode blocks."""

import pytest

from sade_backend.problems import ProblemException
from sade_backend.services import ai_assessments, ai_models as m, ai_providers

SAVED = {"provider": "gemini", "model": "gemini-3.5-flash-lite", "region": "us-east-1", "base_url": "",
         "auth_method": "aws_keys", "credential": None}


@pytest.fixture
def listing(monkeypatch):
    seen = {}

    def list_models(provider, credential, region, base_url, auth_method):
        seen.update(provider=provider, credential=credential)
        return ["gemini-3.5-flash-lite", "gemini-3.8-flash"]

    monkeypatch.setattr(ai_providers, "list_models", list_models)
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: dict(SAVED))
    monkeypatch.setattr(ai_assessments, "credentials", lambda row: {"api_key": "saved-key"})
    return seen


def test_typed_key_is_used_for_the_list_and_free_only_marks_paid_models(listing, monkeypatch):
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "1")
    out = ai_assessments.list_provider_models(None, "gemini", m.ModelsInput(api_key="typed-key"))
    assert listing["credential"] == {"api_key": "typed-key"}
    assert out == {"free_only": True, "models": [{"id": "gemini-3.5-flash-lite", "allowed": True},
                                                 {"id": "gemini-3.8-flash", "allowed": False}]}


def test_saved_key_is_used_when_nothing_is_typed_and_every_model_runs_when_free_only_is_off(listing, monkeypatch):
    monkeypatch.setenv("SADE_AI_FREE_ONLY", "0")
    out = ai_assessments.list_provider_models(None, "gemini", m.ModelsInput())
    assert listing["credential"] == {"api_key": "saved-key"}
    assert all(x["allowed"] for x in out["models"]) and out["free_only"] is False


def test_the_saved_key_never_goes_to_a_new_address(listing, monkeypatch):
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: {
        **SAVED, "provider": "openai_compatible", "base_url": "http://llm.internal:8000/v1"})
    ai_assessments.list_provider_models(None, "openai_compatible", m.ModelsInput(base_url="http://other.example/v1"))
    assert listing["credential"] == {}
    ai_assessments.list_provider_models(None, "openai_compatible", m.ModelsInput())
    assert listing["credential"] == {"api_key": "saved-key"}


def test_a_key_of_another_auth_method_is_refused(listing):
    with pytest.raises(ProblemException) as err:
        ai_assessments.list_provider_models(None, "gemini", m.ModelsInput(access_key_id="AKIA"))
    assert err.value.status_code == 422


def test_a_rejected_key_is_a_problem_without_the_provider_message(monkeypatch):
    monkeypatch.setattr(ai_assessments, "provider_row", lambda conn, provider: dict(SAVED))

    def denied(*a, **k):
        raise ai_providers.ProviderError("authentication_failed")
    monkeypatch.setattr(ai_providers, "list_models", denied)
    with pytest.raises(ProblemException) as err:
        ai_assessments.list_provider_models(None, "gemini", m.ModelsInput(api_key="bad"))
    assert err.value.status_code == 400 and err.value.detail == ai_providers.ERRORS["authentication_failed"]
