import hashlib
from uuid import uuid4

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_uploaded_spec


def test_uploaded_spec_uses_original_bytes_and_ignores_title_service_match():
    logical_id = str(uuid4())
    raw = b'{ "openapi": "3.1.0" }\n'
    doc = {"openapi": "3.1.0", "info": {"title": "Payments API", "version": "1"},
           "paths": {}, "x-sade": {"schema_version": "1.0.0", "source_type": "spec",
           "spec": {"id": logical_id, "sha256": hashlib.sha256(raw).hexdigest()}}}

    validate_uploaded_spec(doc, logical_id, raw)
    with pytest.raises(ValueError, match="SHA-256"):
        validate_uploaded_spec(doc, logical_id, raw + b" ")
    with pytest.raises(ValueError):
        validate_uploaded_spec({**doc, "x-sade": {**doc["x-sade"], "scan": {}}}, logical_id, raw)
