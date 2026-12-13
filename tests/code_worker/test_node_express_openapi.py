"""Express authentication policy must survive conversion to OpenAPI security."""

import pytest

from .test_node_express_auth import rows, scan


def test_openapi_express_required_optional_anonymous_and_unknown():
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
const other=require('other-middleware');
app.get('/required',jwt({}),(req,res)=>res.json({ok:true}));
app.get('/optional',jwt({credentialsRequired:false}),(req,res)=>res.json({ok:true}));
app.get('/public',(req,res)=>res.json({ok:true}));
app.get('/unknown',other(),(req,res)=>res.json({ok:true}));
""")
    doc = artifact["OpenAPI/api.json"]
    assert doc["paths"]["/required"]["get"]["security"] == [{"BearerAuth": []}]
    assert doc["paths"]["/optional"]["get"]["security"] == [{}, {"BearerAuth": []}]
    assert doc["paths"]["/public"]["get"]["security"] == []
    assert doc["components"]["securitySchemes"] == {"BearerAuth": {"type": "http", "scheme": "bearer"}}
    assert "security" not in doc["paths"]["/unknown"]["get"]
    assert any(issue["code"] == "SECURITY_UNRESOLVED" and issue["at"] == "/paths/~1unknown/get"
               for issue in doc["x-sade"]["scan"]["issues"])


@pytest.mark.parametrize(("middleware", "expected"), [
    ("jwt({}),passport.authenticate('basic')", [{"BearerAuth": [], "BasicAuth": []}]),
    ("jwt({credentialsRequired:false}),passport.authenticate('basic')",
     [{"BasicAuth": []}, {"BearerAuth": [], "BasicAuth": []}]),
    ("jwt({}),jwt({credentialsRequired:false})", [{"BearerAuth": []}]),
])
def test_openapi_keeps_combined_middleware_requirements(middleware, expected):
    artifact = scan("const {expressjwt:jwt}=require('express-jwt'); const passport=require('passport');\n"
                    "app.get('/items'," + middleware + ",(req,res)=>res.json({ok:true}));")
    doc = artifact["OpenAPI/api.json"]
    assert doc["paths"]["/items"]["get"]["security"] == expected
    assert all(key in doc["components"]["securitySchemes"] for group in expected for key in group)


def test_raw_header_guard_does_not_claim_a_bearer_authentication_scheme():
    artifact = scan("""
app.get('/items',(req,res)=>{
  if (!req.headers.authorization) return res.status(401).end();
  res.json({ok:true});
});
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["x-sade-authentication"] == "required"
    assert "security" not in operation


def test_custom_cookie_token_extraction_uses_cookie_security_instead_of_bearer():
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
app.get('/items',jwt({getToken:req=>req.cookies.token}),(req,res)=>res.json({ok:true}));
""")
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["security"] == [{"CookieAuth1": []}]
    assert artifact["OpenAPI/api.json"]["components"]["securitySchemes"] == {
        "CookieAuth1": {"type": "apiKey", "in": "cookie", "name": "token"},
    }


@pytest.mark.parametrize("chain", ["other(),jwt({})", "jwt({}),other()"])
def test_unknown_middleware_keeps_openapi_requirements_unresolved(chain):
    artifact = scan("const {expressjwt:jwt}=require('express-jwt'); const other=require('other-middleware');\n"
                    "app.get('/items'," + chain + ",(req,res)=>res.json({ok:true}));")
    doc = artifact["OpenAPI/api.json"]
    assert "security" not in doc["paths"]["/items"]["get"]
    assert any(issue["code"] == "SECURITY_UNRESOLVED" for issue in doc["x-sade"]["scan"]["issues"])


def test_an_additional_unmodelled_handler_check_does_not_publish_incomplete_security():
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
app.get('/items',jwt({}),(req,res)=>{
  if (!req.get('x-api-key')) return res.status(401).end();
  res.json({ok:true});
});
""")
    doc = artifact["OpenAPI/api.json"]
    assert "security" not in doc["paths"]["/items"]["get"]
    assert doc["paths"]["/items"]["get"]["x-sade-authentication"] == "required"


def test_registered_default_passport_jwt_strategy_uses_its_cookie_extractor():
    artifact = scan("""
const passport=require('passport');
const {Strategy:JwtStrategy}=require('passport-jwt');
passport.use(new JwtStrategy({jwtFromRequest:req=>req.cookies.token,secretOrKey:'fixture'},(payload,done)=>done(null,payload)));
app.get('/items',passport.authenticate('jwt'),(req,res)=>res.json({ok:true}));
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["security"] == [{"CookieAuth1": []}]
    assert artifact["OpenAPI/api.json"]["components"]["securitySchemes"]["CookieAuth1"]["name"] == "token"
