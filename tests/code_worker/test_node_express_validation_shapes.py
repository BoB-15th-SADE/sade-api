"""Express validation schemas and their request locations through the public scan."""

import pytest

from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter

from .test_node_express_auth import rows, scan


def body_schemas(shape, modifier, setup=""):
    artifacts = scan("const {z}=require('zod');\n" + setup + "\n"
                     "const schema=z.object(" + shape + ")." + modifier + ";\n"
                     "app.post('/items',(req,res)=>{schema.parse(req.body);res.json({ok:true});});")
    inventory = rows(artifacts)["/items"]["fields"]["request"]["body"]["content"][0]["schema"]
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    return inventory, operation["requestBody"]["content"]["application/json"]["schema"]


@pytest.mark.parametrize(("shape", "modifier", "required"), [
    ("{id:z.string(),email:z.string()}", "partial({email:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({['email']:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({id:false,email:true})", {"id"}),
    ("{id:z.string(),email:z.string()}", "partial({email:false})", {"id", "email"}),
    ("{id:z.string(),email:z.string()}", "partial({})", {"id", "email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({email:true})", {"email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({['email']:true})", {"email"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({id:false,email:true})", {"email"}),
    ("{id:z.string(),email:z.string().optional()}", "required({id:false})", {"id"}),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({})", set()),
    ("{id:z.string(),email:z.string()}", "partial()", set()),
    ("{id:z.string().optional(),email:z.string().optional()}", "required()", {"id", "email"}),
])
def test_zod_masks_change_only_selected_top_level_requirements(shape, modifier, required):
    inventory, openapi = body_schemas(shape, modifier)
    for schema in (inventory, openapi):
        assert set(schema["properties"]) == {"id", "email"}
        assert schema["properties"]["email"]["type"] == "string"
    assert set(openapi.get("required", [])) == required


@pytest.mark.parametrize(("modifier", "required"), [
    ("partial({profile:true})", {"id"}),
    ("partial({profile:false})", {"id", "profile"}),
    ("partial().required({profile:true})", {"profile"}),
])
def test_zod_masks_preserve_nested_shape_and_requirements(modifier, required):
    shape = "{id:z.string(),profile:z.object({email:z.string(),nickname:z.string().optional()})}"
    inventory, openapi = body_schemas(shape, modifier)
    for schema in (inventory, openapi):
        profile = schema["properties"]["profile"]
        assert set(profile["properties"]) == {"email", "nickname"}
    assert set(openapi.get("required", [])) == required
    assert openapi["properties"]["profile"]["required"] == ["email"]


@pytest.mark.parametrize("mask", [
    "runtimeMask", "{email:runtimeFlag}", "{email:true,...runtimeMask}",
    "{email:true,[runtimeKey]:true}", "{email:true,missing:true}", "{email:'yes'}",
])
@pytest.mark.parametrize("method", ["partial", "required"])
def test_unresolved_zod_masks_do_not_invent_requirements(mask, method):
    shape = "{id:z.string(),email:z.string().optional()}"
    inventory, openapi = body_schemas(shape, method + "(" + mask + ")")
    assert inventory["state"] == "unresolved"
    assert openapi["x-sade-unknown"]
    assert "required" not in openapi


@pytest.mark.parametrize(("shape", "modifier", "required"), [
    ("{id:z.string(),email:z.string()}", "partial(mask)", ["id"]),
    ("{id:z.string(),email:z.string()}", "partial({[key]:true})", ["id"]),
    ("{id:z.string().optional(),email:z.string().optional()}", "required(mask)", ["email"]),
    ("{id:z.string().optional(),email:z.string().optional()}", "required({[key]:true})", ["email"]),
])
def test_zod_mask_aliases_use_their_declaration_context(shape, modifier, required):
    inventory, openapi = body_schemas(shape, modifier,
                                     "const selected=true;const key='email';const mask={id:false,email:selected};")
    assert set(inventory["properties"]) == {"id", "email"}
    assert openapi["required"] == required


def test_source_helper_binds_an_inline_zod_schema_to_the_body():
    artifacts = scan("""const {z}=require('zod');
function parseData(schema, data) { return schema.parse(data); }
app.post('/items',(req,res)=>res.json(parseData(z.object({id:z.string()}),req.body)));""")
    api = rows(artifacts)["/items"]
    assert (api["code"]["file"], api["code"]["line"]) == ("app.js", 4)
    request = api["fields"]["request"]
    schema = {"type": "object", "properties": {"id": {"type": "string"}}}
    assert request["body"]["content"][0]["schema"] == schema
    assert request["parameters"] == []
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"] == {**schema, "required": ["id"]}


def test_imported_helper_forwards_query_to_a_joi_validator(tmp_path):
    app = """const Joi=require('joi');
const {forward}=require('./validation');
const paging=Joi.object({limit:Joi.number().integer().required()});
app.post('/items',(req,res)=>{forward(req.query,paging);res.json({ok:true});});"""
    validation = """function check(schema, input) {
    return schema.validate(input);
}
exports.forward = (input, schema) => check(schema, input);
"""
    artifacts = scan(app, {"validation.js": validation})
    api = rows(artifacts)["/items"]
    assert (api["code"]["file"], api["code"]["line"]) == ("app.js", 5)
    parameter = {"in": "query", "name": "limit", "schema": {"type": "integer"}}
    assert api["fields"]["request"] == {"body": {"state": "absent"}, "parameters": [parameter]}
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["parameters"] == [{**parameter, "required": True}]
    assert "requestBody" not in operation

    (tmp_path / "app.js").write_text("const express=require('express');const app=express();\n" + app + "\napp.listen(3000);")
    (tmp_path / "validation.js").write_text(validation)
    report = NodeAdapter(tmp_path).scan()
    evidence = report["operations"][0]["parameters"][0]["x-sade-evidence"]
    assert evidence == [{"file": "validation.js", "line": 2, "rule": "validation-joi"}]


def test_returned_middleware_uses_its_source_query_validation_location():
    artifacts = scan("""const {z}=require('zod');
function check(schema, data) { return schema.parse(data); }
function validateBody(schema) { return (req,res,next)=>{check(schema,req.query);next();}; }
app.post('/items',validateBody(z.object({limit:z.number()})),(req,res)=>res.json({limit:req.query.limit}));""")
    request = rows(artifacts)["/items"]["fields"]["request"]
    parameter = {"in": "query", "name": "limit", "schema": {"type": "number"}}
    assert request == {"body": {"state": "absent"}, "parameters": [parameter]}
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["parameters"] == [{**parameter, "required": True}]
    assert "requestBody" not in operation


@pytest.mark.parametrize("helper", [
    "const check = require('other-middleware');",
    "function check(schema, data) { return check(schema, data); }",
    "function check(schema, data) { return schema.validate(data); }",
    "function check(schema, data) { data = {}; return schema.parse(data); }",
    "function check(schema, data) { schema = other; return schema.parse(data); }",
    "function check(schema, data) { schema.parse = stub; return schema.parse(data); }",
    "function check(schema, data) { { const data = {}; schema.parse(data); } }",
    "function check(schema, data) { { const schema = other; schema.parse(data); } }",
    "function check(schema, data) { return () => schema.parse(data); }",
    "function check(schema, data) { return schema.parse(data.payload); }",
    "function check(schema, data) { return schema.parse(...data); }",
    "function check(schema, data) { return schema.parse({...data, id:'generated'}); }",
])
def test_unproven_helper_validation_leaves_the_body_unresolved(helper):
    artifacts = scan("const {z}=require('zod');\n" + helper + "\n"
                     "const schema=z.object({id:z.string()});\n"
                     "app.post('/items',(req,res)=>{check(schema,req.body);res.json({ok:true});});")
    request = rows(artifacts)["/items"]["fields"]["request"]
    assert request["body"]["content"][0]["schema"]["state"] == "unresolved"
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"]["x-sade-unknown"]


def test_helper_uses_an_omitted_schema_default_without_replacing_a_supplied_request():
    artifacts = scan("""const {z}=require('zod');
function check(input = {}, schema = z.object({id:z.string()})) { return schema.safeParse(input); }
app.post('/items',(req,res)=>{check(req.body);res.json({ok:true});});""")
    request = rows(artifacts)["/items"]["fields"]["request"]
    assert request["body"]["content"][0]["schema"]["properties"] == {"id": {"type": "string"}}


def test_response_helper_does_not_validate_in_an_uncalled_callback():
    artifacts = scan("""const {z}=require('zod');
function check(schema, data, out) { return () => schema.parse(data); }
const schema=z.object({id:z.string()});
app.post('/items',(req,res)=>{check(schema,req.body,res);res.json({ok:true});});""")
    request = rows(artifacts)["/items"]["fields"]["request"]
    assert request["body"]["content"][0]["schema"]["state"] == "unresolved"


def test_response_helper_does_not_bind_validation_arguments_by_position_after_a_spread():
    artifacts = scan("""const {z}=require('zod');
function check(prefix, schema, data, out) { return schema.parse(data); }
const schema=z.object({id:z.string()});
app.post('/items',(req,res)=>{check(...[1,2],schema,req.body,res);res.json({ok:true});});""")
    request = rows(artifacts)["/items"]["fields"]["request"]
    assert request["body"]["content"][0]["schema"]["state"] == "unresolved"


@pytest.mark.parametrize("suffix", ["", ",res"])
@pytest.mark.parametrize("binding", ["null,1,2", "...[null,1,2]"])
def test_bound_helpers_with_preset_arguments_do_not_confirm_request_validation(suffix, binding):
    artifacts = scan("const {z}=require('zod');\n"
                     "const schema=z.object({id:z.string()});\n"
                     "function check(schema,data,out) { return schema.parse(data); }\n"
                     "const bound=check.bind(" + binding + ");\n"
                     "app.post('/bound',(req,res)=>{bound(schema,req.body" + suffix + ");res.json({ok:true});});\n"
                     "app.post('/unbound',(req,res)=>{check(schema,req.body);res.json({ok:true});});")
    apis = rows(artifacts)
    bound_body = apis["/bound"]["fields"]["request"]["body"]["content"][0]["schema"]
    assert bound_body["state"] == "unresolved"
    unbound_body = apis["/unbound"]["fields"]["request"]["body"]["content"][0]["schema"]
    assert unbound_body["properties"] == {"id": {"type": "string"}}


def test_destructured_legacy_joi_validation_still_types_the_body():
    artifacts = scan("""const {object,string,validate}=require('joi');
const schema=object({id:string().required()});
app.post('/items',(req,res)=>{validate(req.body,schema);res.json({ok:true});});""")
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["properties"] == {"id": {"type": "string"}}
    assert schema["required"] == ["id"]


def test_schema_constructor_name_alone_does_not_validate_a_helper_argument():
    artifacts = scan("""function check(schema, input) { return schema.parse(input); }
const schema=z.object({id:z.string()});
app.post('/items',(req,res)=>{check(schema,req.body);res.json({ok:true});});""")
    request = rows(artifacts)["/items"]["fields"]["request"]
    assert request["body"]["content"][0]["schema"]["state"] == "unresolved"
