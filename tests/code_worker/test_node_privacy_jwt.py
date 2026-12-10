"""JWT output follows public encoded data roles, never signing or verification keys."""

import copy

import pytest

from sade_code_worker.analysis.sensitive.validation import InputContractError, validate
from sade_code_worker.scan.node import privacy

from .test_node_privacy import TYPED, _express, _taint
from .test_privacy_flows import SIGNUP, scan


def jwt(body, setup="import jwt from 'jsonwebtoken';", deps=None):
    return _taint(_express(TYPED + setup + "\napp.post('/x',(req: {body: Signup},res)=>{\n" +
                           body + "\n});\n", {"jsonwebtoken": "9", **(deps or {})}))


def fields(taint):
    return sorted(f["source"]["field"] for f in taint["findings"])


def test_sign_keeps_payload_and_evidence_but_never_key_or_control_options():
    taints, flow = jwt("res.json(jwt.sign({contact:req.body.email},req.body.password,{expiresIn:req.body.password}));")
    taint = taints[("POST", "/x")]
    assert fields(taint) == ["email"]
    finding, = taint["findings"]
    step, = finding["transformations"]
    assert step == {"kind": "token_sign", "library": "jsonwebtoken", "call": "sign", "file": "src/app.ts", "line": 6}
    assert flow["privacy_flows"]["flows"][0]["transformations"] == [step]
    assert taint["transformations"][0]["operation"] == step
    assert "password" not in str(taint["transformations"])
    empty, _ = jwt("res.json(jwt.sign({ok:true},req.body.password,{algorithm:req.body.email,expiresIn:req.body.password}));")
    assert fields(empty[("POST", "/x")]) == []


@pytest.mark.parametrize("option", ["subject", "issuer", "audience", "jwtid", "header"])
def test_known_public_claim_and_header_options_are_encoded_data(option):
    value = "{contact:req.body.email}" if option == "header" else "req.body.email"
    taints, _ = jwt("const opts={" + option + ":" + value + "};res.json(jwt.sign({},'key',opts));")
    taint = taints[("POST", "/x")]
    assert fields(taint) == ["email"]
    assert taint["findings"][0]["transformations"][0]["kind"] == "token_sign"


@pytest.mark.parametrize(("call", "kind"), [
    ("jwt.verify(req.body.email,req.body.password,{audience:req.body.password})", "token_verify"),
    ("jwt.decode(req.body.email,{json:req.body.password})", "token_decode"),
])
def test_verify_and_decode_keep_token_zero_only(call, kind):
    taints, _ = jwt("res.json(" + call + ");")
    taint = taints[("POST", "/x")]
    assert fields(taint) == ["email"]
    assert taint["findings"][0]["transformations"][0]["kind"] == kind


def test_transform_steps_survive_helpers_cached_calls_and_string_derivation():
    taints, _ = jwt("const email=req.body.email;\nres.json(issue(email).trim());\nres.json(issue(email));",
                    "const {sign:encode,decode}=require('jsonwebtoken');\n"
                    "function issue(v){return decode(encode({email:v},'key'));}")
    taint = taints[("POST", "/x")]
    assert fields(taint) == ["email", "email"]
    for finding in taint["findings"]:
        assert [step["kind"] for step in finding["transformations"]] == ["token_sign", "token_decode"]
    events = taint["transformations"]
    assert len(events) == 4 and events[0]["via"][0]["line"] + 1 == events[2]["via"][0]["line"]


@pytest.mark.parametrize("call", ["jwt().sign({email:req.body.email},'key')", "jwt.sign()(req.body.email)",
                                  "jwt.encode(req.body.email,'key')"])
def test_fake_library_call_shapes_do_not_claim_jwt_evidence(call):
    taints, _ = jwt("res.json(" + call + ");")
    taint = taints[("POST", "/x")]
    assert taint["status"] == "partial" and fields(taint) == []
    assert not taint.get("transformations")


def test_unmodelled_subpaths_and_own_sign_functions_are_not_token_transforms():
    taints, _ = jwt("res.json(other(req.body.email,'key'));",
                    "import {sign as other} from 'jsonwebtoken/unknown';")
    assert fields(taints[("POST", "/x")]) == [] and taints[("POST", "/x")]["status"] == "partial"
    taints, _ = jwt("res.json(sign(req.body.email));", "function sign(value){return value.trim();}")
    finding, = taints[("POST", "/x")]["findings"]
    assert "transformations" not in finding


@pytest.mark.parametrize("method", ["sign", "verify"])
@pytest.mark.parametrize("with_options", [False, True])
def test_callback_forms_do_not_return_a_synchronous_token_or_payload(method, with_options):
    opts = "{}," if with_options else ""
    taints, _ = jwt("const value=jwt." + method + "(req.body.email,'key'," + opts +
                    "(err,token)=>{});res.json(value);")
    taint = taints[("POST", "/x")]
    assert fields(taint) == [] and taint["status"] == "partial"
    assert "jwt_callback_unresolved" in taint["unresolved"]


@pytest.mark.parametrize("options", ["req.body.options", "{...req.body.options}", "{[req.query.key]:req.body.email}"])
def test_unknown_option_roles_remain_partial(options):
    taints, _ = jwt("res.json(jwt.sign({contact:req.body.email},'key'," + options + "));")
    taint = taints[("POST", "/x")]
    assert taint["status"] == "partial" and "jwt_options_unresolved" in taint["unresolved"]


def test_steps_are_bounded_and_raw_and_transformed_paths_are_not_collapsed(monkeypatch):
    monkeypatch.setattr(privacy, "MAX_TRACE_TRANSFORMATIONS", 1)
    taints, _ = jwt("res.json(jwt.decode(jwt.sign({email:req.body.email},'key')));")
    taint = taints[("POST", "/x")]
    assert taint["status"] == "partial" and "transformation_step_limit" in taint["unresolved"]
    assert len(taint["findings"][0]["transformations"]) == 1
    taints, _ = jwt("const email=req.body.email;res.json({raw:email,token:jwt.sign({email},'key')});")
    findings = taints[("POST", "/x")]["findings"]
    assert len(findings) == 2 and sorted(len(f.get("transformations", [])) for f in findings) == [0, 1]


@pytest.mark.parametrize(("payload", "options", "expected"), [
    ("{owner:doc}", "", ["email"]),
    ("doc.password", "", ["password"]), ("{}", ",{header:{owner:doc}}", ["email"]),
    ("doc.toObject()", "", ["email", "password"]),
])
def test_sign_reuses_document_json_masks_without_masking_raw_scalars(payload, options, expected):
    setup = "import jwt from 'jsonwebtoken';import mongoose from 'mongoose';\n"
    setup += "const schema=new mongoose.Schema({email:String,password:String},{toJSON:{transform(doc,ret){delete ret.password;}}});\n"
    setup += "const Record=mongoose.model('Record',schema);\n"
    taints, _ = jwt("const doc=new Record({email:req.body.email,password:req.body.password});\n"
                    "res.json(jwt.sign(" + payload + ",'key'" + options + "));", setup, {"mongoose": "8"})
    taint = taints[("POST", "/x")]
    assert fields(taint) == expected
    assert all(f["transformations"][0]["kind"] == "token_sign" for f in taint["findings"])
    assert "document_tag" not in str(taint)


def test_unread_document_serializer_does_not_reintroduce_raw_token_claims():
    setup = "import jwt from 'jsonwebtoken';import mongoose from 'mongoose';\n"
    setup += "const schema=new mongoose.Schema({email:String,password:String},{toJSON:{transform(doc,ret){if(ret.email)delete ret.password;}}});\n"
    setup += "const Record=mongoose.model('Record',schema);\n"
    taints, _ = jwt("const doc=new Record({email:req.body.email,password:req.body.password});res.json(jwt.sign({doc},'key'));", setup,
                    {"mongoose": "8"})
    taint = taints[("POST", "/x")]
    assert fields(taint) == [] and taint["status"] == "partial"
    assert "mongoose_serialization_unresolved" in taint["unresolved"]


def test_mixed_artifacts_validate_jwt_events_and_strict_step_metadata():
    node = _express(TYPED + "import jwt from 'jsonwebtoken';\n"
                    "app.post('/x',(req: {body: Signup},res)=>res.json(jwt.sign({email:req.body.email},'key')));\n",
                    {"jsonwebtoken": "9"})
    artifacts = scan({**SIGNUP, **{"node/" + path: value for path, value in node.items()}})
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    assert flow["privacy_flows"]["transformations"][0]["operation"]["kind"] == "token_sign"
    validate("inventory", inventory)
    validate("flow", flow)
    for kind, document in [("inventory", inventory), ("flow", flow)]:
        bad = copy.deepcopy(document)
        finding = next(api["code"]["privacy_taint"]["findings"][0] for api in bad["apis"] if api["path"] == "/x") \
            if kind == "inventory" else next(f for f in bad["privacy_flows"]["flows"] if f["entry_api"]["path"] == "/x")
        finding["transformations"][0]["key_value"] = "must not be accepted"
        with pytest.raises(InputContractError):
            validate(kind, bad)


@pytest.mark.parametrize("mutate", ["true", "req.query.mutate"])
def test_payload_mutation_side_effects_are_not_claimed_complete(mutate):
    taints, _ = jwt("const payload={};jwt.sign(payload,'key',{subject:req.body.email,mutatePayload:" + mutate + "});res.json(payload);")
    taint = taints[("POST", "/x")]
    assert taint["status"] == "partial" and "jwt_payload_mutation_unresolved" in taint["unresolved"]


def test_unsupported_source_bearing_public_header_keyid_is_partial_not_silent():
    taints, _ = jwt("res.json(jwt.sign({},'key',{keyid:req.body.email}));")
    taint = taints[("POST", "/x")]
    assert fields(taint) == [] and taint["status"] == "partial"
    assert "jwt_options_unresolved" in taint["unresolved"]


@pytest.mark.parametrize(("payload", "options"), [("doc", ""), ("{}", ",{header:doc}")])
def test_root_mongoose_documents_are_not_valid_plain_jwt_payloads_or_headers(payload, options):
    setup = "import jwt from 'jsonwebtoken';import mongoose from 'mongoose';\n"
    setup += "const schema=new mongoose.Schema({email:String,password:String},{toJSON:{transform(doc,ret){delete ret.password;}}});\n"
    setup += "const Record=mongoose.model('Record',schema);\n"
    taints, _ = jwt("const doc=new Record({email:req.body.email,password:req.body.password});res.json(jwt.sign(" + payload + ",'key'" + options + "));", setup,
                    {"mongoose": "8"})
    taint = taints[("POST", "/x")]
    assert fields(taint) == [] and taint["status"] == "partial"
    assert "jwt_document_input_unresolved" in taint["unresolved"]


def test_unknown_constant_sign_option_does_not_claim_a_returned_token():
    taints, _ = jwt("res.json(jwt.sign({email:req.body.email},'key',{something:'value'}));")
    taint = taints[("POST", "/x")]
    assert fields(taint) == [] and taint["status"] == "partial"
    assert "jwt_options_unresolved" in taint["unresolved"]
    assert not taint.get("transformations")


@pytest.mark.parametrize("option", ["keyid:'key-1'", "encoding:'utf8'"])
def test_known_constant_keyid_and_encoding_options_keep_valid_payload_evidence(option):
    taints, _ = jwt("res.json(jwt.sign({email:req.body.email},'key',{" + option + "}));")
    taint = taints[("POST", "/x")]
    assert fields(taint) == ["email"] and taint["status"] == "complete"
    assert taint["findings"][0]["transformations"][0]["kind"] == "token_sign"
