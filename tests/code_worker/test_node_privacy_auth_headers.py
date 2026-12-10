"""Authorization is a credential source only at a proven request header read."""

import json

import pytest

from sade_code_worker.scan.node.privacy import NodePrivacy

from .test_node_express_helper_auth import GATE, HELPER
from .test_privacy_flows import scan


def scanned_header(read="incoming.get('Authorization')", *, helper=HELPER, handler="", rules=None):
    helper = helper.replace("incoming.get('Authorization')", read).replace(
        "  if(signature){", "  console.log(signature);\n  if(signature){")
    return scan({
        "package.json": json.dumps({"name": "api", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9"}}),
        "app.js": "const express=require('express');const app=express();\n"
                  "const {check}=require('./verify');\nasync function gate(req,res,next){" + GATE + "}\n"
                  "app.get('/items',gate,(req,res)=>{" + handler + "res.json({ok:true});});\napp.listen(3000);",
        "verify.js": helper,
    }, rules)


def privacy(artifacts):
    return artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]


@pytest.mark.parametrize("read", ["incoming.get('Authorization')", "incoming.header('Authorization')",
                                  "incoming.headers.authorization", "incoming.headers['authorization']"])
def test_verified_actual_request_header_reaches_the_helper_log(read):
    artifacts = scanned_header(read)
    code = artifacts["code_inventory.json"]["apis"][0]["code"]
    assert code["auth_evidence"]["mode"] == "required"
    findings = privacy(artifacts)["findings"]
    assert len(findings) == 1
    assert findings[0]["source"] == {"field": "Authorization" if "('Authorization')" in read else "authorization",
                                      "types": ["access_token"], "file": "verify.js", "line": 3}
    assert findings[0]["sink"]["kind"] == "log"
    assert findings[0]["sink"]["file"] == "verify.js" and findings[0]["sink"]["line"] == 4
    assert artifacts["code_flow.json"]["privacy_flows"]["flows"][0]["source"] == findings[0]["source"]
    # Splitting on a space does not prove a Bearer prefix.
    schemes = artifacts["OpenAPI/api.json"]["components"]["securitySchemes"]
    assert all(s.get("scheme") != "bearer" for s in schemes.values())


@pytest.mark.parametrize("rules", [
    {"enabled_types": ["email"]},
    {"builtin_overrides": {"builtin:access_token:field": {"enabled": False}}},
])
def test_disabled_access_token_rules_are_not_restored_by_authentication(rules):
    assert privacy(scanned_header(rules=rules))["findings"] == []


def test_body_authorization_and_fake_get_receiver_are_not_header_sources():
    result = privacy(scanned_header(handler="const fake={get:()=> 'internal'};"
                                  "console.log(fake.get('Authorization'),req.body.authorization);"))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["source"]["file"] == "verify.js"


def test_unverified_actual_authorization_stays_explicitly_partial():
    helper = HELPER.replace("await jwt.verify(signature.split(' ')[1],'fixture-key')", "jwt.decode(signature)")
    result = privacy(scanned_header(helper=helper))
    assert result["status"] == "partial"
    assert "request_fields_partial" in result["unresolved"]
    assert result["findings"] == []


@pytest.mark.parametrize("change", ["file", "line", "mode", "condition"])
def test_credential_read_site_and_authentication_conditions_must_match(monkeypatch, change):
    original = NodePrivacy.run

    def altered(self, entry, handler, api, path=((), ())):
        evidence = api["code"]["auth_evidence"]
        if change == "mode":
            evidence["mode"] = "unknown"
        elif change == "condition":
            evidence["conditions"].remove("token_verification")
        else:
            for check in evidence["checks"]:
                if check["kind"] == "credential_read":
                    check[change] = "another.js" if change == "file" else check["line"] + 1
        return original(self, entry, handler, api, path)

    monkeypatch.setattr(NodePrivacy, "run", altered)
    result = privacy(scanned_header())
    assert result["status"] == "partial"
    assert "request_fields_partial" in result["unresolved"]
    assert result["findings"] == []


def test_optional_verified_header_uses_the_same_read_site_proof(monkeypatch):
    original = NodePrivacy.run

    def optional(self, entry, handler, api, path=((), ())):
        api["code"]["auth_evidence"]["mode"] = "optional"
        return original(self, entry, handler, api, path)

    monkeypatch.setattr(NodePrivacy, "run", optional)
    assert privacy(scanned_header())["findings"][0]["source"]["types"] == ["access_token"]
