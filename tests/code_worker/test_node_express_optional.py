"""Optional authentication must not become a confirmed mandatory access control."""

import pytest

from .test_node_express_auth import rows, scan


@pytest.mark.parametrize("options", ["{credentialsRequired:false}", "options"])
@pytest.mark.parametrize("required_first", [False, True])
def test_optional_jwt_stays_declared_without_becoming_mandatory_access(options, required_first):
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
const options={credentialsRequired:false};
app.get('/items', PREFIX jwt(OPTIONS), (req,res)=>res.json({ok:true}));
""".replace("PREFIX", "jwt({})," if required_first else "").replace("OPTIONS", options))
    code = rows(artifact)["/items"]["code"]
    assert len(code["access"]) == int(required_first)
    assert len(code["access_declarations"]["items"]) == 1 + int(required_first)
    assert code["auth_evidence"]["mode"] == ("required" if required_first else "optional")


def test_source_behavior_overrides_an_optional_sounding_name():
    artifact = scan("""
function optionalAuth(req,res,next) {
  if (!req.headers.authorization) return res.status(401).end();
  next();
}
function observeAuth(req,res,next) { const token=req.headers.authorization; next(); }
app.get('/required',optionalAuth,(req,res)=>res.json({ok:true}));
app.get('/optional',observeAuth,(req,res)=>res.json({ok:true}));
""")
    apis = rows(artifact)
    assert len(apis["/required"]["code"]["access"]) == 1
    assert apis["/optional"]["code"]["access"] == []
    assert len(apis["/optional"]["code"]["access_declarations"]["items"]) == 1


def test_unknown_library_policy_is_not_confirmed_as_mandatory_access():
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
app.get('/items',jwt({credentialsRequired:flag}),(req,res)=>res.json({ok:true}));
""")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == "unknown"
    assert code["access"] == []
    assert len(code["access_declarations"]["items"]) == 1


def test_passport_local_callback_remains_a_declaration_without_confirmed_access():
    artifact = scan("""
const passport=require('passport');
app.get('/items',passport.authenticate('local',(err,user)=>{}),(req,res)=>res.json({ok:true}));
""")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == "unknown"
    assert code["access"] == []
    assert len(code["access_declarations"]["items"]) == 1
