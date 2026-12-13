"""Express authentication evidence through the public scan and artifact contracts."""

import json

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def scan(source, extra=None):
    files = {
        "package.json": json.dumps({"name": "api", "dependencies": {
            "express": "4", "express-jwt": "8", "passport": "0.7", "cors": "2", "other-middleware": "1",
        }}),
        "app.js": "const express = require('express'); const app = express();\n" + source + "\napp.listen(3000);",
        **(extra or {}),
    }
    artifacts = scan_snapshot(SourceSnapshot("local/auth", "https://github.com/local/auth", "a" * 40, None, files), "auth")
    validate_bundle({"inventory": artifacts["code_inventory.json"], "flow": artifacts["code_flow.json"],
                     "openapi": {"api": artifacts["OpenAPI/api.json"]}})
    return artifacts


def rows(artifacts):
    return {api["path"]: api for api in artifacts["code_inventory.json"]["apis"]}


@pytest.mark.parametrize(("setup", "middleware", "expected"), [
    ("", "", "anonymous"),
    ("const {expressjwt: jwt} = require('express-jwt');", "jwt({algorithms:['HS256']}),", "required"),
    ("const {expressjwt: jwt} = require('express-jwt');", "jwt({credentialsRequired:false}),", "optional"),
    ("const {expressjwt: jwt} = require('express-jwt'); const options={credentialsRequired:false};",
     "jwt(options),", "optional"),
    ("const {expressjwt: jwt} = require('express-jwt');", "jwt({credentialsRequired:runtimeFlag}),", "unknown"),
    ("const passport=require('passport');", "passport.authenticate('jwt'),", "required"),
    ("const passport=require('passport');", "passport.authenticate(['jwt','anonymous']),", "optional"),
    ("const passport=require('passport');", "passport.authenticate('jwt', (err,user)=>{}),", "unknown"),
    ("const passport=require('passport');", "passport.initialize(),", "anonymous"),
    ("const other=require('other-middleware');", "other(),", "unknown"),
    ("const cors=require('cors');", "cors((req,done)=>done(null,{})),", "unknown"),
    ("", "express.json({verify(req,res,buf){if(!req.headers.authorization) throw Error('missing');}}),", "unknown"),
    ("function requireAdmin(req,res,next) { next(); }", "requireAdmin,", "anonymous"),
])
def test_express_records_library_and_source_auth_modes(setup, middleware, expected):
    artifact = scan(setup + "\napp.get('/items', " + middleware + "(req,res)=>res.json({ok:true}));")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == expected
    assert set(evidence) == {"mode", "conditions", "declarations", "checks"}
    if expected == "required":
        assert any(check["kind"] in {"401", "403"} for check in evidence["checks"])
    if expected == "optional":
        assert "credential_branch_skipped" in evidence["conditions"]
        assert evidence["declarations"]


@pytest.mark.parametrize("strategy", ["'anonymous'", "['anonymous']"])
def test_passport_anonymous_only_is_anonymous_in_inventory_and_openapi(strategy):
    artifact = scan("const passport=require('passport');\n"
                    "app.get('/items',passport.authenticate(" + strategy + "),(req,res)=>res.json({ok:true}));")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"] == {"mode": "anonymous", "conditions": [], "declarations": [], "checks": []}
    assert code["access"] == []
    assert len(code["access_declarations"]["items"]) == 1
    doc = artifact["OpenAPI/api.json"]
    assert doc["paths"]["/items"]["get"]["security"] == []
    assert not doc.get("components", {}).get("securitySchemes")


def test_passport_anonymous_does_not_override_a_custom_callback_or_a_later_guard():
    artifact = scan("""
const passport=require('passport');
app.get('/callback',passport.authenticate('anonymous',(err,user)=>{}),(req,res)=>res.json({ok:true}));
app.get('/guarded',passport.authenticate('anonymous'),(req,res)=>{
  if (!req.headers.authorization) return res.status(401).end();
  res.json({ok:true});
});
""")
    apis = rows(artifact)
    assert apis["/callback"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert apis["/guarded"]["code"]["auth_evidence"]["mode"] == "required"


@pytest.mark.parametrize(("body", "expected"), [
    ("if (!req.headers.authorization) return res.status(401).end(); next();", "required"),
    ("const token=req.headers['authorization']; if (!token) return res.sendStatus(401); next();", "required"),
    ("if (!req.get('Authorization')) return res.status(403).json({error:'missing'}); next();", "required"),
    ("if (!req.session.user) return res.status(401).end(); next();", "required"),
    ("const token=req.headers.authorization; next();", "optional"),
    ("next(); if (!req.headers.authorization) return res.status(401).end();", "unknown"),
    ("const done=next; done(); if (!req.headers.authorization) return res.status(401).end();", "unknown"),
    ("function forward(req,res,next){next();} forward(req,res,next); if (!req.headers.authorization) return res.status(401).end();", "unknown"),
    ("if (preview) return next(); if (!req.headers.authorization) return res.status(401).end(); next();", "unknown"),
    ("if (enabled) { if (!req.headers.authorization) return res.status(401).end(); } next();", "unknown"),
    ("if (!req.headers.authorization) return res.status(401); next();", "unknown"),
    ("if (!req.headers.authorization) { res.status(401).end(); return; } next();", "required"),
    ("if (!req.headers.authorization) { next(); return res.status(401).end(); } next();", "unknown"),
    ("if (!req.headers.authorization) { const done=next; done(); return res.sendStatus(401); } next();", "unknown"),
])
def test_express_source_guards_require_a_rejection_before_next(body, expected):
    artifact = scan("function gate(req,res,next) { " + body + " }\n"
                    "app.get('/items', gate, (req,res)=>res.json({ok:true}));")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == expected
    assert evidence["declarations"][0]["name"] == "gate"


def test_express_mounts_keep_auth_evidence_scoped_to_their_routes():
    artifact = scan("""
const {expressjwt: jwt}=require('express-jwt');
const router=express.Router();
router.get('/items',(req,res)=>res.json({ok:true}));
app.use('/private',jwt({}),router);
app.use('/public',router);
app.get('/inline',(req,res)=>{
  if (!req.headers.authorization) return res.status(401).end();
  res.json({ok:true});
});
""")
    apis = rows(artifact)
    assert {path: api["code"]["auth_evidence"]["mode"] for path, api in apis.items()} == {
        "/private/items": "required", "/public/items": "anonymous", "/inline": "required",
    }
    assert apis["/inline"]["code"]["auth_evidence"]["checks"]


def test_express_follows_a_returned_source_guard_and_keeps_unread_helpers_unknown():
    artifact = scan("""
const {guard} = require('./guard');
const other = require('other-middleware');
function gate(req,res,next) { return guard(req,res,next); }
function unread(req,res,next) { other(req); const token=req.headers.authorization; next(); }
app.get('/protected',gate,(req,res)=>res.json({ok:true}));
app.get('/unknown',unread,(req,res)=>res.json({ok:true}));
""", {"guard.js": "exports.guard=(req,res,next)=>{if (!req.headers.authorization) return res.status(401).end(); next();};"})
    apis = rows(artifact)
    assert apis["/protected"]["code"]["auth_evidence"]["mode"] == "required"
    assert any(c["file"] == "guard.js" for c in apis["/protected"]["code"]["auth_evidence"]["checks"])
    assert apis["/unknown"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("response", ["res.json({ok:true})", "respond(req,res)"])
def test_earlier_middleware_can_answer_before_a_later_authentication_gate(response):
    artifact = scan("""
const {expressjwt:jwt}=require('express-jwt');
function respond(req,res) { return res.json({ok:true}); }
function cached(req,res,next) { if(cacheHit) return RESPONSE; next(); }
app.get('/items',cached,jwt({}),(req,res)=>res.json({ok:true}));
""".replace("RESPONSE", response))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
