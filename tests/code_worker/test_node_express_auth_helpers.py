"""Source predicate helpers used as Passport callback guards."""

import pytest

from .test_node_express_auth import rows, scan


def helper_scan(setup, body, *, async_callback=False, extra=None):
    return scan("const passport=require('passport');\n" + setup + "\n"
                "function gate(req,res,next){return passport.authenticate('jwt'," +
                ("async " if async_callback else "") + "(err,user)=>{\n" +
                body + "\n})(req,res,next);}\napp.get('/items',gate,(req,res)=>res.end());", extra)


def mode(artifact):
    return rows(artifact)["/items"]["code"]["auth_evidence"]["mode"]


def test_returned_predicate_uses_the_imported_helpers_source_and_argument_order():
    artifact = helper_scan("import {invalid as denied} from './guards.js';\nconst present=()=>false;",
                           "if(denied(err,user)) return res.sendStatus(401); next();",
                           extra={"guards.js": "const present=x=>!!x;\n"
                                               "export function invalid(failure,u){return failure || !present(u);}"})
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "required"
    assert {"file": "app.js", "line": 6, "kind": "401"} in evidence["checks"]
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["x-sade-authentication"] == "required"
    assert "security" not in operation


LOGIN = "return req.login(user,e=>{if(e) return next(e); next();});"


@pytest.mark.parametrize(("on_missing", "expected"), [("res.sendStatus(401)", "required"), ("next()", "optional")])
def test_explicitly_awaited_source_predicate_guards_login(on_missing, expected):
    artifact = helper_scan("async function hasUser(principal){return !!principal;}",
                           "if(err) return next(err); if(!(await hasUser(user))) return " +
                           on_missing + "; " + LOGIN, async_callback=True)
    assert mode(artifact) == expected
    code = rows(artifact)["/items"]["code"]
    assert bool(code["access"]) == (expected == "required")
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert "security" not in operation
    assert operation["x-sade-authentication"] == expected


@pytest.mark.parametrize(("setup", "predicate"), [
    ("async function hasUser(u){return !!u}", "hasUser(user)"),
    ("const hasUser=require('other-middleware');", "await hasUser(user)"),
    ("async function hasUser(u){try{return await inspect(u)}catch{return true}}", "await hasUser(user)"),
    ("async function hasUser(u){audit(u);return !!u}", "await hasUser(user)"),
    ("function hasUser(u){return hasUser(u)}", "hasUser(user)"),
    ("function hasUser(u=inspect()){return !!u}", "hasUser(user)"),
    ("function hasUser(...u){return !!u}", "hasUser(user)"),
    ("function* hasUser(u){return !!u}", "hasUser(user)"),
    ("const hasUser=(u=>!!u).bind(null,true);", "hasUser(user)"),
    ("function hasUser(u){return !!u} hasUser=u=>true;", "hasUser(user)"),
    ("const obj={hasUser:u=>!!u}; const hasUser=obj.hasUser;", "hasUser(user)"),
])
def test_unproven_predicate_stays_unknown(setup, predicate):
    artifact = helper_scan(setup, "if(err) return next(err); if(!(" + predicate +
                           ")) return res.sendStatus(401); " + LOGIN, async_callback=True)
    assert mode(artifact) == "unknown"


def test_reassigned_imported_predicate_stays_unknown():
    artifact = helper_scan("import {available as present} from './guards.js';",
                           "if(err || !present(user)) return res.sendStatus(401); next();",
                           extra={"guards.js": "export function available(u){return !!u} available=()=>true;"})
    assert mode(artifact) == "unknown"


@pytest.mark.parametrize("shadow", ["if(false){var denied}", "function next(){}", "const res=other;"])
def test_hoisted_or_shadowed_callback_names_cannot_prove_predicate_guards(shadow):
    artifact = helper_scan("function denied(e,u){return e || !u}",
                           "if(denied(err,user)) return res.sendStatus(401); return next(); " + shadow)
    assert mode(artifact) == "unknown"


@pytest.mark.parametrize("registration", ["gate=pass; app.get('/items',gate,pass);",
                                          "app.get('/items',gate.bind(null,{}),pass);"])
def test_predicate_proof_requires_the_registered_source_wrapper(registration):
    artifact = scan("const passport=require('passport'); const invalid=(e,u)=>e||!u;\n"
                    "function gate(req,res,next){return passport.authenticate('jwt',(err,user)=>{"
                    "if(invalid(err,user)) return res.sendStatus(401); next();})(req,res,next);}\n"
                    "function pass(req,res,next){next();}\n" + registration)
    assert mode(artifact) == "unknown"


@pytest.mark.parametrize("later", [
    "exports.disable=function(){hasUser=()=>true;}",
    "setTimeout(()=>{hasUser=()=>true;},0)",
    "function hasUser(u){return true;}",
])
def test_deferred_assignment_or_redeclaration_invalidates_source_function(later):
    artifact = helper_scan("function hasUser(u){return !!u} " + later,
                           "if(err || !hasUser(user)) return res.sendStatus(401); next();")
    assert mode(artifact) == "unknown"
