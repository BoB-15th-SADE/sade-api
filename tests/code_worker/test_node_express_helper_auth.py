"""An awaited source predicate must gate dispatch on the actual verified credential."""

import json

import pytest

from .test_node_express_auth import rows, scan


HELPER = """const jwt=require('jsonwebtoken');
exports.check=async incoming=>{
  const signature=incoming.get('Authorization');
  if(signature){
    const payload=await jwt.verify(signature.split(' ')[1],'fixture-key');
    incoming.user=payload;
    return true;
  }
  return false;
};"""
GATE = "const ok=await check(req);if(ok)return next();return res.status(403).json({error:'denied'});"


def scanned(body=GATE, helper=HELPER, *, setup="", major="4.18.2", tail="", after_gate="", extra=None):
    return scan("const {check}=require('./verify');\n" + setup +
                "\nasync function gate(req,res,next){" + body + "}\n" +
                "app.get('/items',gate," + after_gate + "(req,res)=>res.json({ok:true}));" + tail, {
        "verify.js": helper,
        "package.json": json.dumps({"name": "api", "dependencies": {
            "express": major, "jsonwebtoken": "9", "jose": "5", "passport": "0.7",
        }}),
        **(extra or {}),
    })


@pytest.mark.parametrize("body", [
    GATE,
    "const valid=await check(req);if(!valid)return res.sendStatus(401);return next();",
    "if(await check(req))return next();return res.status(403).end();",
    "const ok=await check(req);if(ok){return next();}else{return res.sendStatus(401);}",
])
def test_awaited_verification_boolean_gates_the_only_dispatch(body):
    artifacts = scanned(body)
    evidence = rows(artifacts)["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "required"
    assert {"authorization_header", "token_verification"} <= set(evidence["conditions"])
    assert any(c["file"] == "verify.js" and c["line"] == 3 and c["kind"] == "credential_read"
               for c in evidence["checks"])
    assert any(c["file"] == "verify.js" and c["line"] == 5 and c["kind"] == "credential_check"
               for c in evidence["checks"])
    assert any(c["kind"] in {"401", "403"} for c in evidence["checks"])
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["security"]
    schemes = artifacts["OpenAPI/api.json"]["components"]["securitySchemes"]
    assert {"type": "apiKey", "in": "header", "name": "Authorization"} in schemes.values()
    assert all(s.get("scheme") != "bearer" for s in schemes.values())


@pytest.mark.parametrize("read", ["incoming.header('Authorization')", "incoming.headers.authorization",
                                  "incoming.headers['authorization']"])
def test_source_header_syntax_and_import_alias_preserve_verifier_identity(read):
    helper = HELPER.replace("incoming.get('Authorization')", read)
    artifacts = scanned(helper=helper)
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "required"


def test_commonjs_this_delegate_preserves_the_awaited_boolean_summary():
    helper = HELPER.replace("exports.check=", "exports.inner=") + "\nexports.check=async value=>await this.inner(value);"
    assert rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]["mode"] == "required"


@pytest.mark.parametrize("body", [
    GATE.replace("await check", "check"),
    "next();" + GATE,
    "const done=next;done();" + GATE,
    "if(preview)return next();" + GATE,
    GATE.replace("check(req)", "check({get:()=> 'internal'})"),
    "let ok=await check(req);ok=true;if(ok)return next();return res.sendStatus(403);",
    "const ok=await check(req);if(ok)return next();return res.status(403);",
    "try{" + GATE + "}catch(err){return next();}",
    "const pending=check(req);if(pending)return next();return res.sendStatus(403);",
])
def test_unsafe_consumption_or_dispatch_does_not_prove_authentication(body):
    assert rows(scanned(body))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("helper", [
    "exports.check=async incoming=>true;",
    HELPER.replace("await jwt.verify(signature.split(' ')[1],'fixture-key')", "jwt.decode(signature.split(' ')[1])"),
    HELPER.replace("signature.split(' ')[1]", "'unrelated-fixed-token'"),
    HELPER.replace("'fixture-key');", "'fixture-key',(err,value)=>{});"),
    HELPER.replace("return false;", "return true;"),
    HELPER.replace("const signature=", "incoming.headers={authorization:'internal'};const signature="),
    HELPER.replace("const jwt=require('jsonwebtoken');", "const jwt={verify:()=>({})};"),
    HELPER.replace("const payload=await jwt.verify", "const payload=await jwt.verify").replace(
        "  if(signature){", "  try{if(signature){").replace("  return false;", "  return false;}catch(err){return true;}"),
])
def test_boolean_success_requires_the_actual_credential_verifier(helper):
    assert rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("mutation,expected", [("", "required"), ("helpers.check=async()=>true;", "unknown")])
def test_reassigned_callee_does_not_reuse_the_previous_verification_source(mutation, expected):
    artifacts = scan("const helpers=require('./verify');" + mutation + """
async function gate(req,res,next){const ok=await helpers.check(req);if(ok)return next();return res.sendStatus(403);}
app.get('/items',gate,(req,res)=>res.json({ok:true}));""", {
        "verify.js": HELPER,
        "package.json": json.dumps({"name": "api", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9"}}),
    })
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == expected


@pytest.mark.parametrize("awaited, expected", [("await ", "required"), ("", "unknown")])
def test_jose_verification_requires_awaiting_its_promise(awaited, expected):
    helper = HELPER.replace("require('jsonwebtoken')", "require('jose')").replace(
        "await jwt.verify", awaited + "jwt.jwtVerify")
    assert rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]["mode"] == expected


def test_express5_recovery_error_handler_keeps_async_rejection_unresolved():
    # The new proof intentionally leaves Express 5 rejection forwarding unresolved.
    artifacts = scanned(major="5.0.0", tail="app.use((err,req,res,next)=>next());")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("helper", [
    HELPER.replace("const jwt=require('jsonwebtoken');", "const jwt=require('jsonwebtoken');const done=(err,value)=>{};")
          .replace("'fixture-key');", "'fixture-key',done);"),
    HELPER.replace("const jwt=require('jsonwebtoken');", "const jwt=require('jsonwebtoken');Object.assign(jwt,{verify:()=>({})});"),
    HELPER.replace("const jwt=require('jsonwebtoken');", "const jwt=require('jsonwebtoken');const box={jwt};box.jwt.verify=()=>({});"),
    "Object.assign(require('jsonwebtoken'),{verify:()=>({})});" + HELPER,
    "require('jsonwebtoken').verify=()=>({});" + HELPER,
    "(require('jsonwebtoken').verify)=()=>({});" + HELPER,
    HELPER.replace("exports.check=async incoming=>{", "exports.check=async function*(incoming){"),
])
def test_callback_alias_and_mutated_library_namespace_are_not_verifiers(helper):
    assert rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("setup,extra", [
    ("require('express-async-errors');app.use((err,req,res,next)=>next());", {}),
    ("", {"package.json": json.dumps({"name": "api", "dependencies": {"express": "4"}})}),
])
def test_patched_or_unknown_async_error_semantics_are_not_assumed_express4(setup, extra):
    assert rows(scanned(setup=setup, extra=extra))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("read", ["incoming.get('Authorization')", "incoming.session.user"])
def test_valid_awaited_legacy_presence_predicates_keep_their_existing_required_mode(read):
    helper = "exports.check=async incoming=>{const present=" + read + ";if(!present)return false;return true;}"
    artifacts = scanned("const ok=await check(req);if(!ok)return res.sendStatus(401);return next();", helper)
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "required"


@pytest.mark.parametrize("logging,expected,prefix", [
    ("console.log(signature);", "required", ""),
    ("console.log(incoming);", "unknown", ""),
    ("console.log(signature,()=>true);", "unknown", ""),
    ("console.log(signature);", "unknown", "const console={log:()=>null};"),
    ("console.log(signature);", "unknown", "console.log=()=>null;"),
])
def test_known_primitive_logging_does_not_change_the_verification_control_flow(logging, expected, prefix):
    helper = prefix + HELPER.replace("  if(signature){", "  " + logging + "\n  if(signature){")
    assert rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]["mode"] == expected


@pytest.mark.parametrize("payload,setup", [
    ("unknownPayload", ""),
    ("denial", "let forward;app.use((req,res,next)=>{forward=next;next()});const denial={toJSON(){forward();return{}}};"),
    ("container.denial", "let forward;app.use((req,res,next)=>{forward=next;next()});const container={get denial(){forward();return{}}};"),
])
def test_unread_serialization_or_getter_effect_cannot_prove_a_completed_rejection(payload, setup):
    assert rows(scanned(GATE.replace("{error:'denied'}", payload), setup=setup))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("before,expected", [(True, "unknown"), (False, "required")])
def test_original_client_header_is_required_only_before_a_source_middleware_replaces_it(before, expected):
    setup = """const issuer=require('jsonwebtoken');
function overwrite(req,res,next){req.headers.authorization='Server '+issuer.sign({sub:'server'},'fixture-key');next();}
"""
    artifacts = scanned(setup=setup + ("app.use(overwrite);" if before else ""),
                        after_gate="" if before else "overwrite,")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == expected


def test_unmapped_earlier_request_parameter_does_not_prove_header_identity():
    artifacts = scanned(setup="app.use(({headers},res,next)=>{headers.authorization='internal';next()});")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_unread_key_getter_cannot_dispatch_before_the_verifier():
    helper = "const keys={get secret(){globalThis.forward();return 'fixture-key'}};" + HELPER.replace("'fixture-key');", "keys.secret);")
    artifacts = scanned(helper=helper, setup="app.use((req,res,next)=>{globalThis.forward=next;next()});")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_unproven_verifier_keeps_observed_reads_without_restoring_a_required_verdict():
    helper = HELPER.replace("'fixture-key');", "'fixture-key',(err,value)=>{});")
    evidence = rows(scanned(helper=helper))["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"
    assert any(c["file"] == "verify.js" and c["line"] == 3 and c["kind"] == "credential_read"
               for c in evidence["checks"])
    assert {"authorization_header", "token_verification"} <= set(evidence["conditions"])
    assert "request_ends_without_credential" not in evidence["conditions"]


@pytest.mark.parametrize("argument,expected", [("1", "required"), ("next()", "unknown")])
def test_helper_arguments_are_evaluated_before_the_verification(argument, expected):
    helper = HELPER.replace("async incoming=>", "async (incoming,unused)=>")
    artifacts = scanned(GATE.replace("check(req)", "check(req," + argument + ")"), helper)
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == expected


def test_recursive_delegate_arguments_cannot_dispatch_before_the_verification():
    helper = HELPER.replace("exports.check=", "exports.inner=").replace("async incoming=>", "async (incoming,unused)=>")
    helper += "\nexports.check=async incoming=>await this.inner(incoming,globalThis.forward());"
    artifacts = scanned(helper=helper, setup="app.use((req,res,next)=>{globalThis.forward=next;next()});")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("setup", [
    "app.use((req,res,next)=>{res.json=()=>next();next()});",
    "app.use((req,res,next)=>{const output=res;output.json=()=>next();next()});",
    "function alter(output){output.json=()=>null}app.use((req,res,next)=>{alter(res);next()});",
    "app.use((req,res,next)=>{unread(res);next()});",
])
def test_earlier_response_method_changes_or_escapes_invalidate_the_rejection_proof(setup):
    evidence = rows(scanned(setup=setup))["/items"]["code"]["auth_evidence"]
    assert evidence["mode"] == "unknown"


@pytest.mark.parametrize("setup,after", [
    ("function overwrite(req,res,next){res.json=()=>next();next()}", "overwrite,"),
    ("app.use((req,res,next)=>{function unused(res){res.json=()=>next()}next()});", ""),
    ("app.use((req,res,next)=>{res.locals.note='context';next()});", ""),
])
def test_later_response_change_or_unrelated_decoration_does_not_undo_a_proven_guard(setup, after):
    assert rows(scanned(setup=setup, after_gate=after))["/items"]["code"]["auth_evidence"]["mode"] == "required"


@pytest.mark.parametrize("mutation", [
    "let output=res;output.json=()=>next();output={};next();",
    "let alias=req;alias.headers.authorization='internal';alias={};next();",
])
def test_rebinding_an_alias_does_not_erase_its_possible_prior_framework_write(mutation):
    artifacts = scanned(setup="app.use((req,res,next)=>{" + mutation + "});")
    assert rows(artifacts)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
