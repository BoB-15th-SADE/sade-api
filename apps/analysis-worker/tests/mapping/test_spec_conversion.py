import hashlib
from uuid import uuid4

import pytest

from sade_analysis_worker.mapping.spec_conversion import convert_uploaded_spec
from sade_code_worker.analysis.sensitive.validation import validate_uploaded_spec


def test_converts_3_0_schema_and_keeps_uploaded_identity():
    logical_id = str(uuid4())
    original = {
        "openapi": "3.0.3",
        "info": {"title": "Payments API", "version": "2"},
        "paths": {"/payments": {"get": {"responses": {"200": {
            "description": "OK", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"amount": {
                    "type": "integer", "nullable": True, "minimum": 0,
                    "exclusiveMinimum": True, "example": 5,
                }},
            }}}},
        }}}},
        "x-company": {"example": {"nullable": True}},
    }
    raw = b'{ "original" : "bytes" }\n'
    sha = hashlib.sha256(raw).hexdigest()

    converted = convert_uploaded_spec(original, logical_id, sha)

    assert converted["openapi"] == "3.1.0"
    assert converted["info"] == original["info"]
    assert converted["x-company"] == original["x-company"]
    assert converted["x-sade"] == {"schema_version": "1.0.0", "source_type": "spec",
        "spec": {"id": logical_id, "sha256": sha}}
    validate_uploaded_spec(converted, logical_id, raw)
    schema = converted["paths"]["/payments"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema["properties"]["amount"] == {
        "type": ["integer", "null"], "exclusiveMinimum": 0, "examples": [5]}
    assert original["paths"]["/payments"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["amount"]["nullable"] is True


def test_3_1_copy_preserves_title_and_rejects_spoofed_sade_metadata():
    source = {"openapi": "3.1.1", "info": {"title": "Not the service", "version": "1"}, "paths": {}}
    logical_id = str(uuid4())
    converted = convert_uploaded_spec(source, logical_id, "a" * 64)
    assert converted["openapi"] == "3.1.0"
    assert converted["info"]["title"] == "Not the service"
    assert "x-sade" not in source
    with pytest.raises(ValueError, match="x-sade"):
        convert_uploaded_spec({**source, "x-sade": {"source_type": "code"}}, logical_id, "a" * 64)
