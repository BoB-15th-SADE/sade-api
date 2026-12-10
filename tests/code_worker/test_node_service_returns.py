"""Source service responses retain the caller's object argument context."""

import pytest

from .test_node_express_auth import rows, scan


def response(service, *, body="const {data}=await svc.load(); res.json(data)"):
    artifacts = scan("const svc=require('./service');"
                     "app.get('/items',async(req,res)=>{" + body + "});",
                     {"service.js": service})
    return rows(artifacts)["/items"]["fields"]["responses"][0]["body"]["content"][0]["schema"]


def test_source_object_wrapper_preserves_actual_argument_type():
    schema = response("function wrap(data){return {data}}"
                      "exports.load=async()=>wrap({count:1});")
    assert schema == {"type": "object", "properties": {"count": {"type": "integer"}}}


@pytest.mark.parametrize("wrapper", [
    "function wrap(data){{const data=opaque();return {data}}}",
    "function wrap(data){data=opaque();return {data}}",
    "function wrap(data){data.count=opaque();return {data}}",
])
def test_changed_or_shadowed_parameter_does_not_borrow_actual_argument_type(wrapper):
    schema = response(wrapper + "exports.load=async()=>wrap({count:1});")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


def test_object_argument_does_not_implicitly_await_its_properties():
    schema = response("async function value(){return 1}"
                      "function wrap(data){return {data}}"
                      "exports.load=async()=>wrap({count:value()});")
    assert schema == {"type": "object", "properties": {"count": {"state": "unresolved"}}}


def test_opaque_actual_argument_remains_unresolved():
    assert response("function wrap(data){return {data}}"
                    "exports.load=async()=>wrap(opaque());") == {"state": "unresolved"}


def test_request_body_argument_does_not_invent_field_types():
    schema = response("exports.wrap=(data)=>({data});",
                      body="const {data}=svc.wrap(req.body);res.json(data)")
    assert schema == {"state": "unresolved"}


def test_recursive_wrapper_remains_bounded():
    assert response("function wrap(data){return wrap(data)}"
                    "exports.load=async()=>wrap({count:1});") == {"state": "unresolved"}


def test_argument_passed_to_unresolved_effect_does_not_keep_original_shape():
    schema = response("function wrap(data){opaque(data);return {data}}"
                      "exports.load=async()=>wrap({count:1});")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


def test_modified_caller_argument_does_not_keep_original_shape():
    schema = response("function wrap(data){return {data}}"
                      "exports.load=async()=>{const data={count:1};data.count=opaque();return wrap(data)};")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


def test_caught_throw_effect_does_not_keep_original_argument_shape():
    schema = response("function wrap(data){try{throw opaque(data)}catch(e){}return {data}}"
                      "exports.load=async()=>wrap({count:1});")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


def test_caller_argument_escape_does_not_keep_original_shape():
    schema = response("function wrap(data){return {data}}"
                      "exports.load=async()=>{const data={count:1};opaque(data);return wrap(data)};")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


@pytest.mark.parametrize(("value", "expected"), [
    ("1", {"type": "integer"}),
    ("{count:1}", {"type": "object", "properties": {"count": {"type": "integer"}}}),
])
def test_enclosing_response_call_does_not_invalidate_identity_argument(value, expected):
    schema = response("exports.id=data=>data;",
                      body="const input=" + value + ";res.json(svc.id(input))")
    assert schema == expected


def test_assignment_through_wrapper_container_does_not_keep_original_shape():
    schema = response("function wrap(data){const container={data};container.data.count='str';return {data}}"
                      "exports.load=async()=>wrap({count:1});")
    assert schema.get("properties", {}).get("count", {}).get("type") is None


def test_opaque_return_alternative_does_not_confirm_known_response_shape():
    schema = response("exports.load=async flag=>{if(flag)return {count:1};return opaque()};",
                      body="res.json(await svc.load(req.query.mode))")
    assert schema == {"state": "unresolved"}


def test_known_return_alternatives_preserve_existing_union():
    schema = response("exports.load=async flag=>{if(flag)return {count:1};return {label:'x'}};",
                      body="res.json(await svc.load(req.query.mode))")
    alternatives = schema["anyOf"]
    assert {"type": "object", "properties": {"count": {"type": "integer"}}} in alternatives
    assert {"type": "object", "properties": {"label": {"type": "string"}}} in alternatives
    assert len(alternatives) == 2


def test_return_analysis_budget_does_not_silently_drop_alternatives():
    branches = "".join("if(flag===" + str(i) + ")return {count:1};" for i in range(6))
    schema = response("exports.load=async flag=>{" + branches + "return opaque()};",
                      body="res.json(await svc.load(req.query.mode))")
    assert schema == {"state": "unresolved"}


@pytest.mark.parametrize(('method', 'argument'), [
    ('get', ''), ('filter', ''), ('sort', ''), ('toString', ''), ('map', 'x=>x'), ('includes', ''),
])
def test_source_method_body_precedes_name_based_library_inference(method, argument):
    schema = response('module.exports={' + method + '(){return {count:1}}};',
                      body='res.json(svc.' + method + '(' + argument + '))')
    assert schema == {"type": "object", "properties": {"count": {"type": "integer"}}}


def test_source_async_method_is_not_implicitly_awaited_by_its_name():
    assert response('exports.includes=async()=>({count:1});',
                    body='res.json(svc.includes())') == {"state": "unresolved"}


def test_replaced_source_method_does_not_borrow_its_original_body():
    assert response('exports.get=()=>({count:1});',
                    body="svc.get=require('vendor');res.json(svc.get())") == {"state": "unresolved"}


def test_real_array_and_request_methods_keep_existing_shapes():
    assert response('', body='res.json([1,2].filter(value=>value>1))') == {
        "type": "array", "items": {"type": "integer"}}
    assert response('', body="res.json(req.get('X-Request-Id'))") == {"type": "string"}


def test_unrelated_export_writes_preserve_the_called_source_method():
    schema = response('exports.load=()=>({count:1});exports.unused=0;',
                      body='const alias=svc;alias.unused=2;res.json(svc.load())')
    assert schema == {"type": "object", "properties": {"count": {"type": "integer"}}}


def test_nested_sibling_writes_preserve_the_called_source_method():
    schema = response('exports.repo={load:()=>({count:1}),unused:0};',
                      body='svc.repo.unused=2;res.json(svc.repo.load())')
    assert schema == {"type": "object", "properties": {"count": {"type": "integer"}}}
    assert response('exports.repo={load:()=>({count:1})};',
                    body="svc.repo.load=require('vendor');res.json(svc.repo.load())") == {"state": "unresolved"}


def test_reassigning_original_function_does_not_change_a_captured_arrow():
    schema = response('exports.load=()=>({count:1});',
                      body="let fn=svc.load;const captured=fn;fn=require('vendor');res.json(captured())")
    assert schema == {"type": "object", "properties": {"count": {"type": "integer"}}}


@pytest.mark.parametrize('effect', [
    "Object.assign(svc,{get:require('vendor')});",
    "require('vendor')(svc);",
])
def test_unread_namespace_effects_do_not_borrow_the_original_source_method(effect):
    assert response('exports.get=()=>({count:1});',
                    body=effect+'res.json(svc.get())') == {"state": "unresolved"}


def test_object_assign_to_an_unrelated_export_keeps_the_source_method():
    assert response('exports.get=()=>({count:1});exports.unused=0;',
                    body='Object.assign(svc,{unused:2});res.json(svc.get())') == {
        "type": "object", "properties": {"count": {"type": "integer"}}}
