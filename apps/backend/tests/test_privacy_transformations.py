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


def test_jwt_transform_steps_and_events_survive_response_roundtrip():
    source = {"field": "email", "file": "app.js", "line": 4, "types": ["email"]}
    step = {"kind": "token_sign", "library": "jsonwebtoken", "call": "sign", "file": "token.js", "line": 2}
    raw = {"status": "complete", "unresolved": [], "transformations": [{"source": source, "operation": step, "via": []}],
           "findings": [{"source": source, "sink": {"kind": "response", "file": "app.js", "line": 6}, "via": [],
                         "transformations": [step]}]}
    assert PrivacyTaint.model_validate(raw).model_dump(exclude_none=True, exclude_unset=True) == raw


def test_database_origin_provenance_survives_findings_and_transformation_roundtrip():
    source = {'field':'email', 'file':'repository.js', 'line':8, 'types':['email'], 'kind':'database_document',
              'model':'Customer', 'schema_field':{'file':'model.js', 'line':3}}
    step = {'kind':'token_sign', 'library':'jsonwebtoken', 'call':'sign', 'file':'token.js', 'line':2}
    raw = {'status':'complete', 'unresolved':[], 'transformations':[{'source':source, 'operation':step, 'via':[]}],
           'findings':[{'source':source, 'sink':{'kind':'response', 'file':'app.js', 'line':6}, 'via':[]}]}
    assert PrivacyTaint.model_validate(raw).model_dump(exclude_none=True, exclude_unset=True) == raw
