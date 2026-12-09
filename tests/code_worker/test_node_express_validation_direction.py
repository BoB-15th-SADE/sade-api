"""Zod contracts distinguish the wire input from the value returned by parsing."""

import pytest

from .test_node_express_auth import rows, scan


def schemas(artifacts):
    fields = rows(artifacts)["/items"]["fields"]
    request = fields["request"]["body"]["content"][0]["schema"]
    response = fields["responses"][0]["body"]["content"][0]["schema"]
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert fields["response_evidence"][0]["responses"] == fields["responses"]
    if response.get("state") == "unresolved":
        assert operation["responses"]["200"]["content"]["application/json"]["schema"]["x-sade-unknown"]
    return request, response


@pytest.mark.parametrize("result", ["schema.parse(req.body)", "check(schema,req.body)", "await schema.parseAsync(req.body)"])
def test_imported_nested_transform_preserves_input_and_returns_parsed_output(result):
    artifacts = scan("const {schema}=require('./schema');\n"
                     "function check(schema,data){return schema.parse(data);}\n"
                     "app.post('/items',async(req,res)=>res.json(" + result + "));",
                     {"schema.js": "const {z}=require('zod');exports.schema=z.object({"
                                   "names:z.array(z.string().transform(v=>v.length))});"})
    request, response = schemas(artifacts)
    assert request["properties"]["names"]["items"] == {"type": "string"}
    assert response["properties"]["names"]["items"] == {"type": "integer"}
    api = artifacts["OpenAPI/api.json"]["paths"]["/items"]["post"]
    assert api["requestBody"]["content"]["application/json"]["schema"] == {**request, "required": ["names"]}
    assert api["responses"]["200"]["content"]["application/json"]["schema"] == response


@pytest.mark.parametrize(("expression", "expected"), [
    ("z.string().transform(v=>v)", "string"),
    ("z.string().transform(v=>42)", "integer"),
    ("z.string().transform(v=>Number(v))", "number"),
    ("z.string().pipe(z.coerce.number().int())", "integer"),
    ("z.pipe(z.string(),z.coerce.number())", "number"),
    ("z.string().transform(fn)", None),
    ("z.string().transform(async v=>v.length)", None),
    ("z.string().transform(v=>{log(v);return v.length;})", None),
    ("z.string().transform(v=>{v=other;return v.length;})", None),
    ("z.string().transform(v=>v.mystery())", None),
])
def test_only_source_proven_outputs_are_concrete(expression, expected):
    artifacts = scan("const {z}=require('zod');const schema=z.object({value:" + expression + "});"
                     "app.post('/items',(req,res)=>res.json(schema.parse(req.body)));")
    request, response = schemas(artifacts)
    assert request["properties"]["value"] == {"type": "string"}
    actual = response["properties"]["value"]
    if expected:
        assert actual["type"] == expected
    else:
        assert actual["state"] == "unresolved"
        assert "type" not in actual


def test_coerced_input_and_shadowed_conversion_are_unknown():
    artifacts = scan("const {z}=require('zod');const Number=external;const schema=z.object({"
                     "coerced:z.coerce.number(), converted:z.string().transform(v=>Number(v))});"
                     "app.post('/items',(req,res)=>res.json(schema.parse(req.body)));")
    request, response = schemas(artifacts)
    assert request["properties"]["coerced"]["state"] == "unresolved"
    assert response["properties"]["coerced"] == {"type": "number"}
    assert response["properties"]["converted"]["state"] == "unresolved"


@pytest.mark.parametrize("result", [
    "bound(schema,req.body)",
    "helper(...[schema,req.body])",
    "schema.parseAsync(req.body)",
])
def test_unproven_helper_or_unawaited_promise_is_not_a_parsed_payload(result):
    artifacts = scan("const {z}=require('zod');const schema=z.object({v:z.string()});"
                     "function helper(s,d){return s.parse(d);}const bound=helper.bind(null,123);"
                     "app.post('/items',(req,res)=>res.json(" + result + "));")
    assert schemas(artifacts)[1]["state"] == "unresolved"


def test_returned_helper_with_mutated_schema_does_not_use_initial_argument():
    artifacts = scan("const {z}=require('zod');const schema=z.object({v:z.string()});"
                     "function check(s,d){s.parse=external;return s.parse(d);}"
                     "app.post('/items',(req,res)=>res.json(check(schema,req.body)));")
    assert schemas(artifacts)[1]["state"] == "unresolved"


@pytest.mark.parametrize("output", ["output", "infer"])
def test_zod_type_queries_use_declared_direction(output):
    artifacts = scan("require('./typed');", {"typed.ts": """
import express, {Request,Response} from 'express';
import {z} from 'zod';
const schema=z.object({name:z.string().transform(v=>v.length)});
const app=express();
app.post('/items',(req:Request<{}, {}, z.input<typeof schema>>, res:Response<z.OUTPUT<typeof schema>>)=>{});
app.listen(3001);""".replace("OUTPUT", output)})
    request, response = schemas(artifacts)
    assert request["properties"]["name"] == {"type": "string"}
    assert response["properties"]["name"] == {"type": "integer"}


@pytest.mark.parametrize("setup", ["let s=z.string();s=external;", "const s=z.string();s.parse=stub;"])
def test_reassigned_local_receiver_does_not_confirm_parsed_output(setup):
    artifacts = scan("const {z}=require('zod');app.post('/items',(req,res)=>{"
                     + setup + "res.json(s.parse(req.body));});")
    assert schemas(artifacts)[1]["state"] == "unresolved"


def test_async_helper_result_needs_await_before_serialization():
    artifacts = scan("const {z}=require('zod');const schema=z.object({v:z.string()});"
                     "async function parse(s,d){return s.parse(d);}"
                     "app.post('/items',(req,res)=>res.json(parse(schema,req.body)));")
    assert schemas(artifacts)[1]["state"] == "unresolved"


def test_opaque_pipe_target_is_not_a_zod_schema_from_its_method_name():
    artifacts = scan("const {z}=require('zod');const other=require('other');"
                     "const schema=z.object({x:z.string().pipe(other.number())});"
                     "app.post('/items',(req,res)=>res.json(schema.parse(req.body)));")
    request, response = schemas(artifacts)
    assert request["properties"]["x"] == {"type": "string"}
    assert response["properties"]["x"]["state"] == "unresolved"


@pytest.mark.parametrize("field", [
    "z.string().catch(dynamic)",
    "z.string().or(z.number())",
    "z.date().transform(v=>v.length)",
])
def test_unmodeled_zod_output_cannot_confirm_the_initial_type(field):
    artifacts = scan("const {z}=require('zod');const schema=z.object({v:" + field + "});"
                     "app.post('/items',(req,res)=>res.json(schema.parse(req.body)));")
    assert schemas(artifacts)[1]["properties"]["v"]["state"] == "unresolved"


@pytest.mark.parametrize(("setup", "result"), [
    ("async function pass(data){return data;}", "pass(schema.parse(req.body))"),
    ("function pass(data,next){return data;}const bound=pass.bind(null,external);", "bound(schema.parse(req.body))"),
    ("const alias=schema;alias.parse=stub;", "schema.parse(req.body)"),
    ("", "(()=>{let result=schema.parse(req.body);result=external;return result;})()"),
])
def test_uncertain_bindings_do_not_propagate_a_parsed_payload(setup, result):
    artifacts = scan("const {z}=require('zod');const schema=z.string();" + setup +
                     "app.post('/items',(req,res)=>res.json(" + result + "));")
    assert schemas(artifacts)[1]["state"] == "unresolved"


def test_namespaced_import_does_not_confirm_overwritten_schema_method():
    artifacts = scan("const schemas=require('./schema');app.post('/items',(req,res)=>res.json(schemas.s.parse(req.body)));",
                     {"schema.js": "const {z}=require('zod');const s=z.string();const alias=s;alias['parse']=stub;exports.s=s;"})
    assert schemas(artifacts)[1]["state"] == "unresolved"


def test_unawaited_async_helper_cannot_confirm_payload_from_return_annotation():
    artifacts = scan("require('./typed');", {"typed.ts": """
import express from 'express';import {z} from 'zod';const app=express();const schema=z.string();
async function helper(v:unknown):Promise<z.output<typeof schema>>{return schema.parse(v);}
app.post('/items',(req,res)=>res.json(helper(req.body)));app.listen(3001);"""})
    assert schemas(artifacts)[1]["state"] == "unresolved"


@pytest.mark.parametrize(("result", "expected"), [
    ("NonNamespace.output<typeof s>", None), ("z.output<typeof joiSchema>", None),
    ("Out<typeof s>", "integer"),
])
def test_zod_type_utility_requires_correct_import_and_operand(result, expected):
    artifacts = scan("require('./typed');", {"typed.ts": """
import express, {Request,Response} from 'express';
import {z, ZodError as NonNamespace, type output as Out} from 'zod';import Joi from 'joi';
const app=express();const s=z.string().transform(v=>v.length);const joiSchema=Joi.string();
app.post('/items',(req:Request<{}, {}, string>,res:Response<RESULT>)=>{});app.listen(3001);
""".replace("RESULT", result)})
    response = schemas(artifacts)[1]
    if expected:
        assert response == {"type": expected}
    else:
        assert response["state"] == "unresolved"


@pytest.mark.parametrize("expression", ["z.string().pipe({v:z.string()})", "z.toJSONSchema(z.string()).array()",
                                          "z.string().transform(()=>1n)"])
def test_non_schema_receivers_operands_and_bigint_cannot_confirm_a_json_type(expression):
    artifacts = scan("const {z}=require('zod');const schema=" + expression + ";"
                     "app.post('/items',(req,res)=>res.json(schema.parse(req.body)));")
    assert schemas(artifacts)[1] == {"state": "unresolved"}


def test_parenthesized_immediate_await_preserves_output():
    artifacts = scan("const {z}=require('zod');const s=z.string().transform(v=>v.length);"
                     "app.post('/items',async(req,res)=>res.json(await (s.parseAsync(req.body))));")
    assert schemas(artifacts)[1] == {"type": "integer"}


@pytest.mark.parametrize(("setup", "expression"), [
    ("const alias=schema;alias.parse=stub;", "schema.parse(req.body)"),
    ("const alias=schema;schema.parse=stub;", "alias.parse(req.body)"),
    ("let p=(schema.parse(req.body));p=external;", "p"),
    ("const s=z.ZodError.string();", "s.parse(req.body)"),
])
def test_handler_local_writes_and_non_namespace_members_are_not_zod_outputs(setup, expression):
    artifacts = scan("const {z}=require('zod');const schema=z.string();app.post('/items',(req,res)=>{" +
                     setup + "res.json(" + expression + ");});")
    assert schemas(artifacts)[1] == {"state": "unresolved"}


@pytest.mark.parametrize(("declarations", "prelude", "result"), [
    ("function helper(v:unknown):Promise<z.output<typeof s>>{return s.parseAsync(v);}", "", "helper(req.body)"),
    ("", "const pending:Promise<z.output<typeof s>>=s.parseAsync(req.body);", "pending"),
    ("", "", "Promise.resolve(s.parse(req.body))"),
])
@pytest.mark.parametrize("wait", [False, True])
def test_only_awaited_promise_values_can_confirm_the_serialized_type(declarations, prelude, result, wait):
    source = """
import express from 'express';import {z} from 'zod';const app=express();const s=z.string().transform(v=>v.length);
DECLARATIONS
app.post('/items',async(req,res)=>{PRELUDE res.json(RESULT);});app.listen(3001);
""".replace("DECLARATIONS", declarations).replace("PRELUDE", prelude).replace("RESULT", ("await " if wait else "") + result)
    assert schemas(scan("require('./typed');", {"typed.ts": source}))[1] == (
        {"type": "integer"} if wait else {"state": "unresolved"})


@pytest.mark.parametrize(("setup", "write", "receiver"), [
    ("const s=z.string();", "s.parse=stub;", "(s)"),
    ("const schemas=require('./schema');", "schemas.s.parse=stub;", "schemas.s"),
    ("const s=z.string();async function factory(){return s;}", "", "factory()"),
    ("const s=z.string();async function factory(){return s;}const pending=factory();", "", "pending"),
])
def test_receiver_must_be_a_live_unmodified_schema(setup, write, receiver):
    artifacts = scan("const {z}=require('zod');" + setup + "app.post('/items',(req,res)=>{" +
                     write + "res.json(" + receiver + ".parse(req.body));});",
                     {"schema.js": "const {z}=require('zod');exports.s=z.string();"})
    assert schemas(artifacts)[1] == {"state": "unresolved"}


@pytest.mark.parametrize(("item", "expected"), [("value()", "string"), ("s.parseAsync(req.body)", "integer")])
def test_awaited_promise_all_consumes_each_item(item, expected):
    source = """
import express from 'express';import {z} from 'zod';const app=express();const s=z.string().transform(v=>v.length);
async function value():Promise<string>{return "ok";}
app.post('/items',async(req,res)=>{s.parse(req.body);res.json(await Promise.all([ITEM]));});app.listen(3001);
""".replace("ITEM", item)
    response = schemas(scan("require('./typed');", {"typed.ts": source}))[1]
    assert response == {"type": "array", "items": {"type": expected}}


def test_await_consumes_both_ternary_result_branches():
    artifacts = scan("const {z}=require('zod');const s=z.string().transform(v=>v.length);"
                     "app.post('/items',async(req,res)=>res.json(await (flag ? s.parseAsync(req.body) : s.parseAsync(req.body))));")
    assert schemas(artifacts)[1] == {"type": "integer"}


def test_shadowed_promise_constructor_does_not_confirm_array_elements():
    artifacts = scan("const {z}=require('zod');const s=z.string();const Promise={all(values){return 'different';}};"
                     "app.post('/items',async(req,res)=>res.json(await Promise.all([s.parse(req.body)])));")
    response = schemas(artifacts)[1]
    assert response in ({"type": "string"}, {"state": "unresolved"})
