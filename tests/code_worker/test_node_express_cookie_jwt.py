"""JWT transport is established only by a pure named request-cookie extractor."""

import pytest

from .test_node_express_auth import rows, scan


@pytest.mark.parametrize("extractor", [
    "req=>req.cookies.access_token",
    "request=>request.cookies?.access_token",
    "function(request) { return request.cookies['access_token']; }",
    "req=>req.signedCookies.access_token",
])
@pytest.mark.parametrize("required", [True, False])
def test_pure_cookie_extractors_keep_jwt_policy_and_cookie_openapi(extractor, required):
    artifact = scan("const {expressjwt:jwt}=require('express-jwt');\n"
                    "app.get('/items',jwt({credentialsRequired:" + str(required).lower() + ",getToken:" + extractor +
                    "}),(req,res)=>res.json({ok:true}));")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == ("required" if required else "optional")
    assert len(code["access"]) == int(required)
    doc = artifact["OpenAPI/api.json"]
    assert doc["components"]["securitySchemes"] == {
        "CookieAuth1": {"type": "apiKey", "in": "cookie", "name": "access_token"},
    }
    assert doc["paths"]["/items"]["get"]["security"] == ([{"CookieAuth1": []}] if required else [{}, {"CookieAuth1": []}])


def test_cookie_extractor_can_be_imported_from_source():
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
const {token}=require('./extract');
app.get('/items',jwt({getToken:token}),(req,res)=>res.json({ok:true}));
""", {"extract.js": "exports.token = req => req.cookies.session_token;"})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    assert artifact["OpenAPI/api.json"]["components"]["securitySchemes"]["CookieAuth1"]["name"] == "session_token"


@pytest.mark.parametrize("extractor", [
    "req=>req.cookies.token || 'fallback'",
    "req=>readCookie(req)",
    "req=>req.cookies[key]",
    "req=>config.cookies.token",
    "req=>{ log(req); return req.cookies.token; }",
    "req=>{ req.cookies.token='fixed'; return req.cookies.token; }",
    "({cookies})=>cookies.token",
    "(req, unused=(req.cookies.token='fixed'))=>req.cookies.token",
    "(req, unused=sideEffect())=>req.cookies.token",
    "function*(req) { return req.cookies.token; }",
])
def test_unproven_cookie_extraction_stays_unknown(extractor):
    artifact = scan("const {expressjwt:jwt}=require('express-jwt');\n"
                    "app.get('/items',jwt({getToken:" + extractor + "}),(req,res)=>res.json({ok:true}));")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
