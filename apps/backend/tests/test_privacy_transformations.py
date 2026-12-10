"""Stored API taint metadata must survive its response model unchanged."""

from sade_backend.models import PrivacyTaint


def test_transformation_events_and_uncertain_findings_survive_response_roundtrip():
    source = {"field": "password", "file": "app.js", "line": 4, "types": ["password"]}
    event = {"source": source, "operation": {"kind": "hash", "library": "bcrypt", "call": "hash", "file": "hash.js", "line": 2},
             "via": [{"file": "app.js", "line": 6, "handler": "digest"}], "fragment": True, "uncertain": True}
    raw = {"status": "partial", "unresolved": [], "transformations": [event], "findings": [
        {"source": source, "sink": {"kind": "response", "file": "app.js", "line": 9}, "via": [], "uncertain": True}]}
    dumped = PrivacyTaint.model_validate(raw).model_dump(exclude_none=True, exclude_unset=True)
    assert dumped == raw
    old = {"status": "complete", "findings": [], "unresolved": []}
    assert PrivacyTaint.model_validate(old).model_dump(exclude_none=True, exclude_unset=True) == old
