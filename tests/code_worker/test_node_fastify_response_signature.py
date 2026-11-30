from pathlib import Path

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


@pytest.fixture(scope="module")
def documents():
    root = Path(__file__).parent / "fixtures" / "fastify_response_signature"
    files = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
             for p in root.rglob("*") if p.is_file()}
    snapshot = SourceSnapshot("acme/documents", "https://github.com/acme/documents", "a" * 40, None, files)
    result = scan_snapshot(snapshot, "fastify-response-signature")
    spec = result["OpenAPI/documents.json"]
    inventory = result["code_inventory.json"]
    validate_bundle({"inventory": inventory, "openapi": {"documents": spec}, "flow": result["code_flow.json"]})
    return {a["path"]: (i, a) for i, a in enumerate(inventory["apis"])}, inventory["scan"]["issues"], spec


@pytest.mark.parametrize(("route", "branches"), [
    ("media-two", {"req.query.scalable": "image/svg+xml", "!(req.query.scalable)": "image/png"}),
    ("media-partial", {"req.query.print": "application/pdf", "!(req.query.print)": None}),
    ("media-static", {"": "text/plain"}),
    ("media-dead-dynamic", {"": "application/pdf"}),
])
def test_conditional_mime_stays_with_its_response(documents, route, branches):
    apis, issues, spec = documents
    path = "/qa/" + route
    index, api = apis[path]
    handler = [e for e in api["fields"]["response_evidence"] if e["basis"] == "handler"]
    actual = [(tuple(e.get("conditions", [])), c["media_type"]) for e in handler
              for r in e["responses"] if r["status_code"] == "200" for c in r["body"]["content"]]
    if "" in branches:
        assert [mime for _, mime in actual] == [branches[""]]
    else:
        assert sorted(actual) == sorted(((condition,), mime) for condition, mime in branches.items())
    assert set(spec["paths"][path]["get"]["responses"]["200"]["content"]) == set(branches.values()) - {None}
    unresolved = any(i["code"] == "MEDIA_TYPE_UNRESOLVED" and i["at"].startswith(f"/apis/{index}/fields/")
                     for i in issues)
    assert unresolved == (None in branches.values())


@pytest.mark.parametrize(("route", "status"), [
    ("signed-download/{id}", "403"), ("signed-webhook", "401"), ("signature-scoped", "403"),
])
def test_signature_requires_verified_rejection(documents, route, status):
    apis, _, _ = documents
    evidence = apis["/qa/" + route][1]["code"]["auth_evidence"]
    assert evidence["mode"] == "required"
    assert "request_signature" in evidence["conditions"]
    assert {"credential_check", status} <= {check["kind"] for check in evidence["checks"]}


@pytest.mark.parametrize("route", ["same-name/{id}", "signature-audit-only", "signature-neighbor"])
def test_signature_name_log_or_sibling_hook_does_not_require_auth(documents, route):
    apis, _, spec = documents
    path = "/qa/" + route
    api = apis[path][1]
    evidence = api["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"
    assert "request_signature" not in evidence["conditions"]
    assert not spec["paths"][path][api["method"].lower()].get("security")
