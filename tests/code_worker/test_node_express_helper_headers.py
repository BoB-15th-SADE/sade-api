"""Request ownership survives bounded source helper calls without inventing validation."""

import pytest

from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter

from .test_node_express_auth import rows, scan


def request_headers(artifacts):
    return [p for p in rows(artifacts)["/items"]["fields"]["request"]["parameters"] if p["in"] == "header"]


@pytest.mark.parametrize("read", [
    "incoming.get('Authorization')", "incoming.header('AUTHORIZATION')",
    "incoming.headers.authorization", "incoming.headers['authorization']",
    "(() => 0)(), incoming.get('Authorization')",
])
def test_imported_async_helper_reads_the_actual_request_header(read):
    artifacts = scan("""const {check:read}=require('./helpers');
async function gate(req,res,next){await read(req);next();}
app.get('/items',gate,(req,res)=>res.json({ok:true}));""", {
        "helpers.js": "exports.check=async incoming=>{const value=(" + read + ");incoming.user={};return !!value;};",
    })
    assert request_headers(artifacts) == [{"in": "header", "name": "authorization", "schema": {"type": "string"}}]
    operation = artifacts["OpenAPI/api.json"]["paths"]["/items"]["get"]
    assert operation["parameters"] == [{**request_headers(artifacts)[0], "required": False}]
    assert rows(artifacts)["/items"]["fields"]["request"]["body"] == {"state": "absent"}


@pytest.mark.parametrize("setup,argument,helper", [
    ("const incoming=req;", "incoming", "function read(value){return value.get('Authorization')}"),
    ("const headers=req.headers;", "headers", "function read(value){return value.authorization}"),
    ("const {headers:bag}=req;", "bag", "function read(value){return value['authorization']}"),
    ("", "req", "function read(value){const copy=value;return copy.header('Authorization')}"),
    ("", "req", "function read(value){const {headers}=value;return headers.authorization}"),
    ("", "req", "function second(value){return value.get('Authorization')}function read(value){return second(value)}"),
    ("", "req.headers", "function second(value){return value.authorization}function read(value){return second(value)}"),
])
def test_helpers_follow_request_and_header_aliases(setup, argument, helper):
    artifacts = scan(helper + "\napp.get('/items',(req,res)=>{" + setup + "read(" + argument + ");res.json({ok:true})});")
    assert [p["name"] for p in request_headers(artifacts)] == ["authorization"]


def test_commonjs_member_this_forwards_the_actual_request():
    artifacts = scan("const helpers=require('./helpers');app.get('/items',(req,res)=>{helpers.read(req);res.json({ok:true})});", {
        "helpers.js": "exports.inner=value=>value.get('Authorization');exports.read=function(value){return this.inner(value)};",
    })
    assert [p["name"] for p in request_headers(artifacts)] == ["authorization"]


def test_header_evidence_names_the_helper_read_not_its_call_site(tmp_path):
    (tmp_path / "app.js").write_text("""const express=require('express');const app=express();
const {read}=require('./headers');
app.get('/items',(req,res)=>{read(req);res.json({ok:true})});app.listen(3000);""")
    (tmp_path / "headers.js").write_text("""exports.read=async incoming=>{
    const token=incoming.get('Authorization');
    incoming.user={};
    return !!token;
};""")
    report = NodeAdapter(tmp_path).scan()
    assert report["operations"][0]["parameters"][0]["x-sade-evidence"] == [
        {"file": "headers.js", "line": 2, "rule": "req.get"},
    ]


@pytest.mark.parametrize("name", ["Authorization", "Cookie"])
def test_explicit_credentials_read_in_middleware_remain_request_parameters(name):
    artifacts = scan("function gate(req,res,next){req.get('" + name + "');next();}\n"
                     "app.get('/items',gate,(req,res)=>res.json({ok:true}));")
    assert [p["name"] for p in request_headers(artifacts)] == [name.lower()]


def test_unrelated_request_decoration_does_not_invalidate_header_aliases():
    artifacts = scan("""function read(value){
    let unrelated=value;unrelated={};
    function nested(value){value={}}
    value.user={};return value.get('Authorization');
}
app.get('/items',(req,res)=>{read(req);res.json({ok:true})});""")
    assert [p["name"] for p in request_headers(artifacts)] == ["authorization"]


@pytest.mark.parametrize("setup,call,helper", [
    ("", "read({headers:{authorization:'other'}})", "function read(value){return value.headers.authorization}"),
    ("", "read({get:()=>''})", "function read(value){return value.get('Authorization')}"),
    ("", "read(req)", "function read(value){value={headers:{}};return value.headers.authorization}"),
    ("", "read(req)", "function read(value){let copy=value;copy={};return copy.headers.authorization}"),
    ("req={headers:{}};", "read(req)", "function read(value){return value.headers.authorization}"),
    ("", "read(req)", "function read(value){value.headers={};return value.headers.authorization}"),
    ("", "read(req)", "function read(value){const h=value.headers;h.authorization='other';return value.get('Authorization')}"),
    ("replace(req);", "read(req)", "function replace(value){value.headers={authorization:'internal'}}function read(value){return value.headers.authorization}"),
    ("", "read(req)", "function replace(value){value.headers={authorization:'internal'}}function read(value){replace(value);return value.get('Authorization')}"),
    ("replace(req);", "read(req)", "function replace({headers}){headers.authorization='internal'}function read(value){return value.get('Authorization')}"),
    ("replace(req);", "read(req)", "function replace(value){({headers:value.headers}={headers:{authorization:'internal'}})}function read(value){return value.get('Authorization')}"),
    ("const replace=()=>{req.headers={authorization:'internal'}};replace();", "read(req)", "function read(value){return value.get('Authorization')}"),
    ("", "read(req)", "function original(value){return value.get('Authorization')}let read=original;read=()=>null;"),
    ("helper.read=()=>null;", "helper.read(req)", "const helper={read(value){return value.get('Authorization')}};"),
    ("", "read(req)", "function read(value){function nested(value){return value.headers.authorization}return 0}"),
    ("", "read(req)", "function read(value){const later=()=>value.get('Authorization');return 0}"),
    ("", "read(req)", "function read(value){return false;value.get('Authorization')}"),
    ("", "read(req)", "function read(value){throw new Error('stop');value.get('Authorization')}"),
    ("", "read(req)", "function read(value){return value.headers.hasOwnProperty('authorization')}"),
    ("", "Promise.resolve({}).then(req=>read(req))", "function read(value){return value.get('Authorization')}"),
    ("", "(()=>read(req))", "function read(value){return value.get('Authorization')}"),
    ("", "read(req)", "const read=require('other-middleware');"),
    ("", "read(req)", "function read(value){return read(value)}"),
    ("", "read(req)", "function read(value){return second(value)}function second(value){return third(value)}function third(value){return fourth(value)}function fourth(value){return value.get('Authorization')}"),
])
def test_unrelated_rebound_or_unexecuted_requests_do_not_add_headers(setup, call, helper):
    artifacts = scan(helper + "\napp.get('/items',(req,res)=>{" + setup + call + ";res.json({ok:true})});")
    assert request_headers(artifacts) == []


def test_header_helper_does_not_treat_unexecuted_validation_or_response_as_evidence():
    artifacts = scan("""const {z}=require('zod');
function read(incoming){
    incoming.get('Authorization');
    const later=()=>{z.object({email:z.string()}).parse(incoming.body);res.status(418).json({wrong:true})};
}
app.get('/items',(req,res)=>{read(req);res.json({ok:true})});""")
    api = rows(artifacts)["/items"]
    assert [p["name"] for p in request_headers(artifacts)] == ["authorization"]
    assert api["fields"]["request"]["body"] == {"state": "absent"}
    assert [r["status_code"] for r in api["fields"]["responses"]] == ["200"]
