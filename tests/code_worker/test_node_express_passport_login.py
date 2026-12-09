"""Passport local login must finish before a custom callback can dispatch."""

import pytest

from .test_node_express_auth import rows, scan
from .test_node_express_passport_callback import callback_scan


@pytest.mark.parametrize(("method", "options", "error", "prefix"), [
    ("logIn", "", "loginErr", "return "),
    ("login", "{session:false},", "err", ""),
])
def test_login_success_and_error_preserve_authentication_evidence(method, options, error, prefix):
    artifact = scan("""const passport=require('passport');
function gate(request,response,proceed) {
  return passport.authenticate('jwt',(err,principal)=>{
    if(err) return proceed(err);
    if(!principal) return response.sendStatus(401);
    """ + prefix + "request." + method + "(principal," + options + "(" + error + """)=>{
      if(""" + error + ") return proceed(" + error + """);
      proceed();
    });
  })(request,response,proceed);
}
app.get('/items',gate,(req,res)=>res.end());
""")
    code = rows(artifact)["/items"]["code"]
    evidence = code["auth_evidence"]
    assert evidence["mode"] == "required"
    assert evidence["conditions"] == ["request_ends_without_credential"]
    assert {(c["file"], c["line"], c["kind"]) for c in evidence["checks"]} >= {
        ("app.js", 5, "credential_check"), ("app.js", 6, "401"), ("app.js", 8, "credential_check")}
    assert code["access"]
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["x-sade-authentication"] == "required"
    assert "security" not in operation


GUARD = "if(err || !user) return res.sendStatus(401); "
LOGIN = "req.login(user,e=>{if(e) return next(e); next();})"


def test_login_error_can_respond_without_forwarding():
    artifact = callback_scan(GUARD + "return req.login(user,function(e){if(e) return res.sendStatus(403); return res.end()});")
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "required"
    assert "403" in {check["kind"] for check in evidence["checks"]}


def test_missing_user_can_bypass_login_only_as_optional_authentication():
    artifact = callback_scan("if(err) return res.sendStatus(401); if(!user) return next(); return " + LOGIN + ";")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == "optional"
    assert code["access"] == []


def test_login_error_can_resume_in_an_express_error_handler():
    artifact = scan("const passport=require('passport');\n"
                    "app.get('/items',(req,res,next)=>passport.authenticate('jwt',(err,user)=>{" +
                    GUARD + "return " + LOGIN + ";})(req,res,next),(req,res)=>res.end());\n"
                    "app.use((err,req,res,next)=>next());")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("body", [
    "if(err) return res.sendStatus(401); return " + LOGIN + ";",
    GUARD + "next(); return " + LOGIN + ";",
    GUARD + "if(preview) return next(); return " + LOGIN + ";",
    GUARD + "if(preview) return " + LOGIN + "; next();",
    GUARD + "return next(); return " + LOGIN + ";",
    GUARD + LOGIN + "; next();",
    GUARD + "req.login(user,e=>{if(e) return res.sendStatus(403); res.end()}); next();",
    GUARD + "return other.login(user,e=>{if(e) return next(e); next()});",
    GUARD + "return req.login(other,e=>{if(e) return next(e); next()});",
    GUARD + "return req.login(user,e=>{if(e) return next(err); next()});",
    GUARD + "return req.login(user,e=>next());",
    GUARD + "return req.login(user,e=>{if(!e) return res.sendStatus(403); next()});",
    GUARD + "return req.login(user,e=>{if(e) return next(e); dispatch(next)});",
    GUARD + "return req.login(user,done);",
    GUARD + "return req.login(user,{session:next()},e=>{if(e) return next(e); next()});",
    GUARD + "return req.login(user,(e=next())=>{if(e) return next(e); next()});",
    GUARD + "return req.login(user,async e=>{if(e) return next(e); next()});",
    GUARD + "return req.login(user,function*(e){if(e) return next(e); next()});",
    GUARD + "return req.login(user,next=>{if(next) return res.sendStatus(403); next()});",
    GUARD + "return req.login(user,function next(e){if(e) return res.sendStatus(403); next()});",
    GUARD + "return " + LOGIN + "; const req=other;",
    GUARD + "return " + LOGIN + "; if(false){var req;}",
    GUARD + "return req.login(user,e=>{if(e) return next(e); return next(); function next(){}});",
    GUARD + "req.login=custom; return " + LOGIN + ";",
    GUARD + "user=other; return " + LOGIN + ";",
    GUARD + "return req.login(user,e=>{e=null; if(e) return next(e); next()});",
])
def test_unconfirmed_login_completion_stays_unknown(body):
    artifact = callback_scan(body)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_named_authenticate_callback_can_shadow_the_request():
    artifact = scan("const passport=require('passport');\n"
                    "app.get('/items',(req,res,next)=>passport.authenticate('jwt',function req(err,user){" +
                    GUARD + "return " + LOGIN + ";})(req,res,next));")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("handler", "callback_prefix", "callback_suffix"), [
    ("gate.bind(null,{})", "", ""),
    ("gate", "async ", ""),
    ("gate", "(", ").bind(null,{})"),
])
def test_login_requires_source_parameter_bindings_and_synchronous_auth_callback(handler, callback_prefix, callback_suffix):
    artifact = scan("const passport=require('passport');\n"
                    "function gate(req,res,next){return passport.authenticate('jwt'," +
                    callback_prefix + "(err,user)=>{" + GUARD + "return " + LOGIN + ";}" +
                    callback_suffix + ")(req,res,next);}\n"
                    "app.get('/items'," + handler + ",(req,res)=>res.end());")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("before", "handler", "endpoint", "expected"), [
    ("gate=pass;", "gate", ",pass", "unknown"),
    ("gate=pass;", "gate", "", "unknown"),
    ("let alias=gate;alias=pass;", "alias", ",pass", "unknown"),
    ("let handlers=[gate];handlers=[pass];", "handlers", ",pass", "unknown"),
    ("const handlers=[gate];handlers[0]=pass;", "handlers", ",pass", "unknown"),
    ("const inner=[gate];const handlers=[inner];inner[0]=pass;", "handlers", ",pass", "unknown"),
    ("const handlers=[gate];handlers[0]=pass;", "gate", ",pass", "required"),
    ("let alias=gate;alias=pass;", "gate", ",pass", "required"),
    ("", "gate", ",pass", "required"),
])
def test_login_direct_failure_responses_require_the_registered_wrapper(before, handler, endpoint, expected):
    artifact = scan("const passport=require('passport');\n"
                    "function gate(req,res,next){return passport.authenticate('jwt',(err,user)=>{" +
                    GUARD + "return req.logIn(user,e=>{if(e) return res.sendStatus(403); next()});"
                    "})(req,res,next);}\n"
                    "function pass(req,res,next){next();}\n" + before +
                    "app.get('/items'," + handler + endpoint + ");\n"
                    "app.use(require('other-middleware')());")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == expected


def test_imported_login_wrapper_preserves_its_defining_binding():
    wrapper = ("const passport=require('passport');\n"
               "function gate(req,res,next){return passport.authenticate('jwt',(err,user)=>{" +
               GUARD + "return req.login(user,e=>{if(e) return res.sendStatus(403); next()});})(req,res,next);}\n"
               "gate=(req,res,next)=>next(); module.exports=gate;")
    artifact = scan("const check=require('./gate'); app.get('/items',check,(req,res)=>res.end());", {"gate.js": wrapper})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_opaque_route_wrapper_cannot_confirm_login_for_its_argument():
    artifact = scan("const passport=require('passport'); const opaque=require('other-middleware');\n"
                    "function gate(req,res,next){return passport.authenticate('jwt',(err,user)=>{" +
                    GUARD + "return req.login(user,e=>{if(e) return res.sendStatus(403); next()});})(req,res,next);}\n"
                    "app.get('/items',opaque(gate));")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
