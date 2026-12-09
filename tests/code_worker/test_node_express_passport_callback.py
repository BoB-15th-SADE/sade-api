"""Passport custom callback failure paths must end before request dispatch."""

import pytest

from .test_node_express_auth import rows, scan


def callback_scan(body, *, strategy="'jwt'", options="", inline=False):
    callback = "passport.authenticate(" + strategy + "," + options + "(err,user)=>{" + body + "})(req,res,next)"
    handler = "(req,res,next)=>" + callback if inline else "(req,res)=>res.json({ok:true})"
    setup = "" if inline else "function gate(req,res,next) { return " + callback + "; }\n"
    return scan("const passport=require('passport');\n" + setup + "app.get('/items'," +
                ("" if inline else "gate,") + handler + ");")


@pytest.mark.parametrize("inline", [False, True])
@pytest.mark.parametrize("options", ["", "{session:false},"])
def test_passport_callback_rejects_failures_before_next(inline, options):
    artifact = callback_scan("if (err || !user) return res.status(401).end(); req.user=user; next();",
                             options=options, inline=inline)
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == "required"
    assert any(check["kind"] == "401" for check in code["auth_evidence"]["checks"])
    if not inline:
        assert len(code["access"]) == 1
    operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["x-sade-authentication"] == "required"
    assert "security" not in operation  # the JWT strategy's transport is still unconfirmed


@pytest.mark.parametrize("failure", [
    "if (err || !user) return res.sendStatus(403);",
    "if (err) return res.status(500).end(); if (!user) return res.status(401).json({error:'missing'});",
    "if (err || !user) { res.status(401).end(); return; }",
    "if (err || !user) return res.redirect('/login');",
])
def test_passport_callback_accepts_completed_failure_responses(failure):
    artifact = callback_scan(failure + " req.user=user; next();")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"


def test_passport_callback_allows_a_missing_user_only_as_optional_authentication():
    artifact = callback_scan("if(err) return res.sendStatus(401); if(user) req.user=user; next();")
    code = rows(artifact)["/items"]["code"]
    assert code["auth_evidence"]["mode"] == "optional"
    assert "credential_branch_skipped" in code["auth_evidence"]["conditions"]
    assert code["access"] == []
    assert code["access_declarations"]["items"]


@pytest.mark.parametrize("body", [
    "next(); if(err || !user) return res.sendStatus(401);",
    "if(preview) next(); if(err || !user) return res.sendStatus(401); next();",
    "if(err || !user) res.status(401).end(); next();",
    "if(err || !user) return res.status(401); next();",
    "if(err || !user) return next(err); next();",
    "if(err) return next('route'); if(!user) return res.sendStatus(401); next();",
    "if(err) return next('router'); if(!user) return res.sendStatus(401); next();",
    "if(enabled && (err || !user)) return res.sendStatus(401); next();",
    "user={}; if(err || !user) return res.sendStatus(401); next();",
    "const done=next; if(err || !user) return done(); next();",
    "if(err || !user) return res.locals.json({error:'missing'}); next();",
    "if(err || !user) return res.status(401).json({error:dispatch(next)}); next();",
    "if(err || !user) return res.status(401).status(200).end(); next();",
])
def test_passport_callback_does_not_confirm_unread_or_early_dispatch_paths(body):
    artifact = callback_scan(body)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_passport_callback_with_an_anonymous_strategy_stays_unconfirmed():
    artifact = callback_scan("if(err || !user) return res.sendStatus(401); next();",
                             strategy="['jwt','anonymous']")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_passport_callback_resolves_an_import_alias_and_parameter_names():
    artifact = scan("""
const {authenticate:check}=require('passport');
function gate(request,response,proceed) {
  return check('jwt',(failure,principal)=>{
    if(failure || !principal) return response.sendStatus(401);
    request.user=principal;
    proceed();
  })(request,response,proceed);
}
app.get('/items',gate,(req,res)=>res.json({ok:true}));
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"


def test_passport_wrapper_default_parameters_cannot_dispatch_before_authentication():
    artifact = scan("""
const passport=require('passport');
app.get('/items',(req,res,next,unused=next())=>{
  return passport.authenticate('jwt',(err,user)=>{
    if(err || !user) return res.sendStatus(401);
    next();
  })(req,res,next);
});
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("options", [
    "{session:next()},",
    "{session:dispatch(next)},",
    "{get session(){next();return false}},",
])
def test_passport_options_cannot_dispatch_before_authentication(options):
    artifact = callback_scan("if(err || !user) return res.sendStatus(401); next();", options=options)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_passport_strategy_expression_cannot_dispatch_before_authentication():
    artifact = callback_scan("if(err || !user) return res.sendStatus(401); next();", strategy="(next(),'jwt')")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"

@pytest.mark.parametrize(("error_registration", "expected"), [
    ("", "required"),
    ("app.use((err,req,res,next)=>res.status(500).end());", "required"),
    ("app.use((failure,request,response,proceed)=>{return proceed(failure)});", "required"),
    ("app.use((err,req,res,next)=>next());", "unknown"),
    ("app.use((err,req,res,next)=>{if (retry) return next(); return next(err)});", "unknown"),
    ("app.use((err,req,res,next)=>dispatch(err, next));", "unknown"),
    ("app.use((err,req,res,next,unused=next())=>res.sendStatus(500));", "unknown"),
    ("function recoverBound(extra,err,req,res,next){ next(); } app.use(recoverBound.bind(null,0));", "unknown"),
    ("app.use(require('other-middleware')());", "unknown"),
    ("app.use([...(settings.handlers || [])]);", "unknown"),
    ("const layers=[]; layers[index]=recovery; app.use(layers);", "unknown"),
    ("let layers=[terminal]; layers=[recovery]; app.use(layers);", "unknown"),
    ("let handler=terminal; handler=recovery; app.use(handler);", "unknown"),
    ("terminal=recovery; app.use(terminal);", "unknown"),
    ("let layers=[terminal]; layers=[recovery]; const nested=[[layers]]; app.use(nested);", "unknown"),
    ("const layers=[" + "normal," * 200 + "recovery]; app.use(layers.filter(()=>true));", "unknown"),
    ("app.use(express.json()); app.use(require('cors')());", "required"),
])
def test_passport_forwarded_error_requires_a_closed_error_path(error_registration, expected):
    artifact = scan("""const passport=require('passport');
function gate(req,res,next) {
  return passport.authenticate('jwt',(err,user)=>{
    if(err) return next(err);
    if(!user) return res.sendStatus(401);
    next();
  })(req,res,next);
}
app.get('/items', gate, (req,res)=>res.end());
function terminal(err,req,res,next) { return res.sendStatus(500); }
function recovery(err,req,res,next) { next(); }
function normal(req,res,next) { next(); }
""" + error_registration)
    evidence = rows(artifact)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == expected
    if expected == "required":
        assert {"file": "app.js", "line": 5, "kind": "credential_check"} in evidence["checks"]
        operation = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
        assert operation["x-sade-authentication"] == "required"
        assert "security" not in operation


@pytest.mark.parametrize("registration", [
    "router.get('/items', gate, (err,req,res,next)=>next(), (req,res)=>res.end());",
    "router.route('/items').get(gate, (req,res)=>res.end()).all((err,req,res,next)=>next());",
])
def test_route_local_error_handler_can_resume_a_passport_request(registration):
    artifact = scan("""const passport=require('passport');
function gate(req,res,next) {
  return passport.authenticate('jwt',(err,user)=>{
    if(err) return next(err);
    if(!user) return res.sendStatus(401);
    next();
  })(req,res,next);
}
const router=express.Router();
""" + registration + """
app.use('/api', router);
""")
    assert rows(artifact)["/api/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_parent_error_handler_can_resume_a_mounted_passport_request():
    artifact = scan("""const passport=require('passport');
const router=express.Router();
router.get('/items', (req,res,next)=>passport.authenticate('jwt',(err,user)=>{
  if(err) return next(err);
  if(!user) return res.sendStatus(401);
  next();
})(req,res,next));
app.use('/api',router);
app.use((err,req,res,next)=>next());
""")
    assert rows(artifact)["/api/items"]["code"]["auth_evidence"]["mode"] == "unknown"
