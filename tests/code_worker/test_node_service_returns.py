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
