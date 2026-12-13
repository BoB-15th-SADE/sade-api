"""Captured request aliases cannot disappear at a local business-helper boundary."""

import pytest

from .test_node_express_auth import rows
from .test_node_express_business_errors import business


@pytest.mark.parametrize("declarations,read", [
    ("const incoming=req;", "incoming.headers.authorization"),
    ("const renamed=req;", "renamed.headers.authorization"),
    ("const first=req;const incoming=first;", "incoming.headers.authorization"),
    ("const incoming=req;", "incoming.get('Authorization')"),
    ("const incoming=req;", "incoming.headers['authorization']"),
    ("", "req.headers.authorization"),
    ("let incoming=req;incoming={};", "incoming.headers.authorization"),
])
def test_captured_request_dependency_does_not_claim_anonymous(declarations, read):
    artifact = business(declarations + "const read=async value=>" + read + ";"
                        "try{res.json(await read(req.body.email))}catch(err){next(err)}")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["post"].get("security") != []


@pytest.mark.parametrize("declarations,helper,argument", [
    ("const incoming={headers:{authorization:'business'}};",
     "async value=>incoming.headers.authorization", "req.body.email"),
    ("const incoming=req;",
     "async incoming=>incoming.headers.authorization", "{headers:{authorization:'business'}}"),
    ("const incoming=req;",
     "async value=>{const incoming={headers:{authorization:'business'}};return incoming.headers.authorization}",
     "req.body.email"),
])
def test_nonrequest_or_shadowed_closure_does_not_invent_a_credential(declarations, helper, argument):
    artifact = business(declarations + "const read=" + helper + ";"
                        "try{res.json(await read(" + argument + "))}catch(err){next(err)}")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "anonymous"
    assert not any(check["kind"] == "credential_read" for check in evidence["checks"])


@pytest.mark.parametrize("async_prefix", ["", "async "])
@pytest.mark.parametrize("read", ["incoming.get('content-type')", "incoming.header('host')",
                                  "incoming.get('Content-Type')", "incoming.headers.host"])
def test_captured_plain_header_call_without_a_catch_remains_anonymous(async_prefix, read):
    artifact = business("const incoming=req;const read=" + async_prefix + "value=>" + read + ";"
                        "res.json(await read(req.body.email))")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "anonymous"
    assert not any(check["kind"] == "credential_read" for check in evidence["checks"])


@pytest.mark.parametrize("read", ["incoming.get('Authorization')", "incoming.header(value)", "incoming.get"])
def test_captured_credential_dynamic_or_detached_header_access_stays_unknown(read):
    artifact = business("const incoming=req;const read=async value=>" + read + ";"
                        "res.json(await read(req.body.email))")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
