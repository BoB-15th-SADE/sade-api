"""Passport strategies link a source-proven extractor to the matching authenticator."""

import json

import pytest

from .test_node_express_auth import rows, scan


SETUP = """
const passport = require('passport');
const {Strategy: JWT, ExtractJwt: extract} = require('passport-jwt');
const options = {jwtFromRequest:extract.fromAuthHeaderAsBearerToken(),secretOrKey:'fixture-private-key'};
const verify = (payload,done)=>done(null,payload);
"""
ROUTE = "app.get('/items',passport.authenticate('tenant'),(req,res)=>res.json({ok:true}));"


def test_named_strategy_from_imported_options_and_aliased_constructor():
    artifact = scan(SETUP + """
const {opts}=require('./config');
passport.use('tenant',new JWT(opts,verify));
""" + ROUTE, {"config.js": "const {ExtractJwt:E}=require('passport-jwt');"
                           "exports.opts={jwtFromRequest:E.fromAuthHeaderAsBearerToken(),secretOrKey:'fixture-private-key'};"})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]["security"] == [{"BearerAuth": []}]
    assert "fixture-private-key" not in json.dumps(artifact)


@pytest.mark.parametrize("anonymous", [False, True])
def test_extractor_alternatives_can_combine_with_later_basic_middleware(anonymous):
    strategy = "['tenant','anonymous']" if anonymous else "'tenant'"
    artifact = scan(SETUP + """
const readers = [req=>req.cookies.session, extract.fromAuthHeaderAsBearerToken()];
passport.use('tenant',new JWT({jwtFromRequest:extract.fromExtractors(readers),secretOrKey:'fixture-private-key'},verify));
app.get('/items',passport.authenticate(STRATEGY,{session:false}),passport.authenticate('basic'),(req,res)=>res.end());
""".replace("STRATEGY", strategy))
    doc = artifact["OpenAPI/api.json"]
    requirements = doc["paths"]["/items"]["get"]["security"]
    schemes = doc["components"]["securitySchemes"]
    assert [{key for key in group} for group in requirements] == (
        [{"BasicAuth"}] if anonymous else []) + [
            {next(key for key, value in schemes.items() if value.get("name") == "session"), "BasicAuth"},
            {"BearerAuth", "BasicAuth"}]


def test_anonymous_alternative_is_optional_and_keeps_every_extractor():
    artifact = scan(SETUP + "passport.use('tenant',new JWT(options,verify));" +
                    ROUTE.replace("'tenant'", "['tenant','anonymous']"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "optional"
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]["security"] == [{}, {"BearerAuth": []}]


@pytest.mark.parametrize(("registration", "name"), [
    ("passport.use('basic',new (require('other').Strategy)(options,verify));", "basic"),
    ("passport.use('anonymous',new (require('other').Strategy)(options,verify));", "anonymous"),
    ("passport.use('jwt',new (require('other').Strategy)(options,verify));", "jwt"),
    ("if (enabled) passport.use('basic',new JWT(options,verify));", "basic"),
    ("enabled && passport.use('basic',new JWT(options,verify));", "basic"),
    ("passport.use('basic',new JWT(options,verify)); passport.use('basic',new JWT(options,verify));", "basic"),
    ("passport.use('basic',new JWT(options,verify)); passport.unuse('basic');", "basic"),
    ("passport.use(dynamicName,new JWT(options,verify));", "basic"),
    ("passport.use('tenant',new JWT({jwtFromRequest:extract.fromExtractors([req=>req.cookies.a,opaque])},verify));", "tenant"),
    ("passport.use('tenant',new JWT({jwtFromRequest:require('other').ExtractJwt.fromAuthHeaderAsBearerToken()},verify));", "tenant"),
])
def test_uncertain_or_replaced_strategies_do_not_inherit_name_based_security(registration, name):
    artifact = scan(SETUP + registration + ROUTE.replace("'tenant'", repr(name)))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


@pytest.mark.parametrize("options", ["{failWithError:true}", "{...dynamic}", "runtimeOptions"])
def test_unread_failure_continuation_keeps_custom_strategy_unknown(options):
    artifact = scan(SETUP + "passport.use('tenant',new JWT(options,verify));" +
                    ROUTE.replace("'tenant')", "'tenant'," + options + ")"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_registration_does_not_cross_instances_or_packages():
    artifact = scan(SETUP + "const other=new passport.Passport(); other.use('tenant',new JWT(options,verify));" + ROUTE,
                    {"other/package.json": '{"name":"other","main":"index.js","dependencies":{"express":"4"}}',
                     "other/index.js": SETUP + "passport.use('tenant',new JWT(options,verify));"})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


def test_unregistered_jwt_has_no_confirmed_transport():
    artifact = scan(SETUP + ROUTE.replace("'tenant'", "'jwt'"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


def test_an_ambiguous_external_constructor_does_not_establish_transport():
    artifact = scan(SETUP + """
const Ctor=flag ? JWT : require('other').Strategy;
passport.use('tenant',new Ctor(options,verify));
""" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("load", "expected"), [
    ("require('./setup');", "required"),
    ("if(enabled) require('./setup');", "unknown"),
    ("", "unknown"),
])
def test_registration_module_must_be_loaded_unconditionally(load, expected):
    artifact = scan(SETUP + load + ROUTE, {
        "package.json": '{"name":"api","main":"app.js","dependencies":{"express":"4","passport":"0.7"}}',
        "setup.js": SETUP + "passport.use('tenant',new JWT(options,verify));",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == expected


def test_a_foreign_package_passport_alias_is_not_the_local_singleton():
    artifact = scan(SETUP + """
const foreign=require('./other/pass').auth;
foreign.use('tenant',new JWT(options,verify));
""" + ROUTE, {"other/pass.js": "exports.auth=require('passport');", "other/package.json": '{"name":"other"}'})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_an_opaque_override_invalidates_a_callback_strategy_assumption():
    artifact = scan(SETUP + """
passport.use('basic',new (require('other').Strategy)(options,verify));
function gate(req,res,next) {
  return passport.authenticate('basic',(err,user)=>{
    if(err || !user) return res.status(401).end();
    next();
  })(req,res,next);
}
app.get('/items',gate,(req,res)=>res.end());
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("binding", "expected"), [
    ("read.bind(null,{cookies:{token:'fixture'}})", "unknown"),
    ("read", "required"),
])
def test_cookie_extractor_reads_the_current_request(binding, expected):
    artifact = scan(SETUP + "const read=req=>req.cookies.token; const extractor=" + binding + ";"
                    "passport.use('tenant',new JWT({jwtFromRequest:extractor,secretOrKey:'fixture'},verify));" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == expected
    op = artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert op.get("security") == ([{"CookieAuth1": []}] if expected == "required" else None)


@pytest.mark.parametrize("mutation", [
    "const p=passport; p.authenticate=(name)=>(req,res,next)=>next();",
    "passport['use']=function(){};",
    "passport.unuse=function(){};",
    "const copy=strategy; copy.authenticate=req=>{};",
    "strategy['_jwtFromRequest']=req=>'fixture';",
])
def test_replacing_a_passport_or_strategy_method_invalidates_its_library_contract(mutation):
    artifact = scan(SETUP + "const strategy=new JWT(options,verify);" + mutation +
                    "passport.use(strategy);" + ROUTE.replace("'tenant'", "'jwt'"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


def test_a_late_strategy_override_invalidates_an_earlier_registration():
    artifact = scan(SETUP + "const strategy=new JWT(options,verify); passport.use('tenant',strategy);"
                    "strategy.authenticate=arbitrary;" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("opts", [
    "{jwtFromRequest:async req=>req.cookies.token}",
    "{set jwtFromRequest(req) { return req.cookies.token; }}",
])
def test_only_synchronous_extractor_values_are_passport_jwt_readers(opts):
    artifact = scan(SETUP + "passport.use('tenant',new JWT(" + opts + ",verify));" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("setup", "names"), [
    ("const readers=[extract.fromAuthHeaderAsBearerToken()]; readers.unshift(opaque);", "'tenant'"),
    ("const readers=[,extract.fromAuthHeaderAsBearerToken()];", "'tenant'"),
    ("const readers=[extract.fromAuthHeaderAsBearerToken()]; const names=['tenant']; names.unshift(opaque);", "names"),
    ("const readers=[extract.fromAuthHeaderAsBearerToken()]; const names=[,'tenant'];", "names"),
])
def test_unknown_array_members_prevent_an_exhaustive_strategy_or_extractor_list(setup, names):
    artifact = scan(SETUP + setup + "passport.use('tenant',new JWT({jwtFromRequest:extract.fromExtractors(readers)},verify));"
                    + ROUTE.replace("'tenant'", names))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize(("config", "expected"), [
    ("const cfg={}; cfg.jwtFromRequest=req=>req.cookies.before; const strategy=new JWT(cfg,verify);", "before"),
    ("const cfg=options; if(enabled) cfg.jwtFromRequest=req=>req.cookies.conditional; const strategy=new JWT(cfg,verify);", None),
    ("const cfg=options; const strategy=new JWT(cfg,verify); cfg.jwtFromRequest=req=>req.cookies.after;", "bearer"),
])
def test_jwt_options_are_read_at_construction(config, expected):
    artifact = scan(SETUP + config + "passport.use('tenant',strategy);" + ROUTE)
    doc = artifact["OpenAPI/api.json"]
    if expected is None:
        assert "security" not in doc["paths"]["/items"]["get"]
    else:
        key = next(iter(doc["paths"]["/items"]["get"]["security"][0]))
        scheme = doc["components"]["securitySchemes"][key]
        assert scheme.get("scheme", scheme.get("name")) == expected


def test_replaced_jwt_constructor_has_no_package_contract():
    artifact = scan(SETUP + "const lib=require('passport-jwt'); lib.Strategy=Other;"
                    "passport.use('tenant',new lib.Strategy(options,verify));" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("cfg", [
    "const cfg={}; cfg.failWithError=true;", "const cfg={}; cfg.failWithError=runtime;",
    "const cfg={__proto__:{failWithError:true}};",
])
def test_effective_authentication_options_include_later_writes_and_prototypes(cfg):
    artifact = scan(SETUP + cfg + "passport.use('tenant',new JWT(options,verify));"
                    + ROUTE.replace("'tenant')", "'tenant',cfg)"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_missing_jwt_transport_does_not_invalidate_a_proven_terminal_callback():
    artifact = scan(SETUP + """
passport.use(new JWT({jwtFromRequest:req=>opaque(req),secretOrKey:'fixture'},verify));
function gate(req,res,next) {
  return passport.authenticate('jwt',(err,user)=>{
    if(err || !user) return res.status(401).end();
    next();
  })(req,res,next);
}
app.get('/items',gate,(req,res)=>res.end());
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


@pytest.mark.parametrize(("install", "authenticate", "expected"), [
    ("const {use}=passport; use('tenant',new JWT(options,verify));", "passport.authenticate", "unknown"),
    ("passport.use('tenant',new JWT(options,verify)); const {authenticate}=passport;", "authenticate", "unknown"),
    ("const auth=passport; auth['use']('tenant',new JWT(options,verify));", "auth['authenticate']", "required"),
])
def test_registration_linkage_requires_the_passport_receiver(install, authenticate, expected):
    artifact = scan(SETUP + install + ROUTE.replace("passport.authenticate", authenticate))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == expected
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["get"].get("security") == (
        [{"BearerAuth": []}] if expected == "required" else None)


@pytest.mark.parametrize(("change", "reader", "expected"), [
    ("extract.fromAuthHeaderAsBearerToken=()=>req=>req.query.token;", "extract.fromAuthHeaderAsBearerToken()", "unknown"),
    ("extract.fromExtractors=()=>req=>req.query.token;", "extract.fromExtractors([req=>req.cookies.token])", "unknown"),
    ("const lib=require('passport-jwt'); lib.ExtractJwt=custom;", "lib.ExtractJwt.fromAuthHeaderAsBearerToken()", "unknown"),
    ("", "extract.fromAuthHeaderAsBearerToken()", "required"),
])
def test_reassigned_extractor_factories_lose_their_library_transport(change, reader, expected):
    artifact = scan(SETUP + change + "passport.use('tenant',new JWT({jwtFromRequest:" + reader +
                    ",secretOrKey:'fixture'},verify));" + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == expected
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["get"].get("security") == (
        [{"BearerAuth": []}] if expected == "required" else None)


@pytest.mark.parametrize("install", [
    "let Ctor=JWT; Ctor=custom; passport.use('tenant',new Ctor(options,verify));",
    "let read=extract.fromAuthHeaderAsBearerToken(); read=custom;"
    "passport.use('tenant',new JWT({jwtFromRequest:read},verify));",
    "let read=extract.fromAuthHeaderAsBearerToken(); read=custom; const cfg={}; cfg.jwtFromRequest=read;"
    "passport.use('tenant',new JWT(cfg,verify));",
    "let item=new JWT(options,verify); item=custom; passport.use('tenant',item);",
])
def test_reassigned_bindings_do_not_keep_their_original_strategy_or_extractor(install):
    artifact = scan(SETUP + install + ROUTE)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("copy", ["values.concat([])", "[].concat(values)", "values.map(v=>v)",
                                  "values.flatMap(v=>v)", "values.filter(v=>true)", "[...values]", "((...args)=>args)(...values)"])
@pytest.mark.parametrize("strategy_list", [True, False])
def test_copies_of_changed_arrays_do_not_restore_known_membership(copy, strategy_list):
    if strategy_list:
        config = ("passport.use('tenant',new JWT(options,verify));"
                  "const values=['tenant']; values.unshift('anonymous'); const copied=" + copy + ";")
        route = ROUTE.replace("'tenant'", "copied")
    else:
        config = ("const values=[extract.fromAuthHeaderAsBearerToken()]; values.unshift(opaque); const copied=" + copy +
                  "; passport.use('tenant',new JWT({jwtFromRequest:extract.fromExtractors(copied)},verify));")
        route = ROUTE
    artifact = scan(SETUP + config + route)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]


def test_truncated_filtered_strategy_list_cannot_hide_an_anonymous_alternative():
    config = ("passport.use('tenant',new JWT(options,verify));"
              "const names=['tenant'," + "'skip'," * 199 + "'anonymous'].filter(n=>n!=='skip');")
    artifact = scan(SETUP + config + ROUTE.replace("'tenant'", "names"))
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["get"]
