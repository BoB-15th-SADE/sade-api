"""The OpenAPI document the app serves must equal apps/backend/openapi.json (api.md v1.6.3)."""

from types import SimpleNamespace

import pytest

from sade_backend import openapi_snapshot, problems

REBUILD = "uv run python -m sade_backend.openapi_snapshot"


def test_openapi_matches_the_snapshot():
    assert openapi_snapshot.SNAPSHOT.exists(), f"{openapi_snapshot.SNAPSHOT} is missing. Create it: {REBUILD}"
    saved = openapi_snapshot.SNAPSHOT.read_text(encoding="utf-8")
    assert openapi_snapshot.current() == saved, (
        "The response models no longer match apps/backend/openapi.json. If the change is intended, rebuild the "
        f"snapshot ({REBUILD}) and update api.md and the result contracts in the same PR."
    )


@pytest.mark.parametrize(("status", "phrase", "expected"), [
    (413, "Request Entity Too Large", "Request Entity Too Large"),
    (413, "Content Too Large", "Request Entity Too Large"),
    (422, "Unprocessable Entity", "Unprocessable Content"),
    (422, "Unprocessable Content", "Unprocessable Content"),
])
def test_description_is_stable_across_python_status_names(monkeypatch, status, phrase, expected):
    original = problems.HTTPStatus
    monkeypatch.setattr(problems, "HTTPStatus", lambda code: SimpleNamespace(phrase=phrase) if code == status else original(code))

    responses = problems.responses(400, status)

    assert responses[status]["description"] == expected
    assert responses[400]["description"] == "Bad Request"
    assert responses[status]["content"] == {problems.MEDIA_TYPE: {}}
