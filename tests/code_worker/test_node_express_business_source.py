"""Source-resolved business arguments retain their effect boundary across helpers."""

import pytest

from .test_node_express_auth import rows
from .test_node_express_business_errors import business


@pytest.mark.parametrize("method", ["lookup", "renamedOperation"])
def test_class_repository_receives_request_data_without_becoming_an_auth_guard(method):
    artifact = business("try{return res.json(await service." + method + "(req.body.email))}catch(error){next(error)}",
                        setup="const Service=require('./service');const service=new Service();", extra={
        "service.js": "const mongoose=require('mongoose');"
                      "const Record=mongoose.model('record',new mongoose.Schema({email:String}));"
                      "class Store{async read(value){return await Record.findOne({email:value})}}"
                      "module.exports=class Service{constructor(){this.store=new Store()}"
                      "async " + method + "(value){return await this.store.read(value)}}",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


def test_commonjs_business_delegate_uses_the_actual_receiver_and_argument():
    artifact = business("try{return res.json({hash:await helpers.outer(req.body.password)})}catch(error){next(error)}",
                        setup="const helpers=require('./service');", extra={
        "service.js": "const bcrypt=require('bcrypt');"
                      "exports.inner=async value=>await bcrypt.hash(value,10);"
                      "exports.outer=async function(value){return await this.inner(value)};",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


@pytest.mark.parametrize("service,body", [
    ("module.exports=class{async read(data){return require('vendor').execute(data)}}",
     "return res.json(await service.read(req.body))"),
    ("const Fake={findOne:require('vendor').execute};module.exports=class{async read(data){return Fake.findOne({email:data})}}",
     "return res.json(await service.read(req.body.email))"),
    ("module.exports=class{async read(box){return box.incoming.headers.authorization}}",
     "return res.json(await service.read({incoming:req}))"),
    ("module.exports=class{async read(box){return box.incoming.get('Authorization')}}",
     "return res.json(await service.read({incoming:req}))"),
    ("module.exports=class{async read(callback){return callback()}}",
     "return res.json(await service.read(()=>req.headers.authorization))"),
    ("const jwt=require('jsonwebtoken');module.exports=class{async read(data){return jwt.verify(data,'fixture-key')}}",
     "return res.json({pending:service.read(req.body.token)})"),
])
def test_unread_nested_credential_or_callback_is_not_business_data(service, body):
    artifact = business("try{" + body + "}catch(error){next(error)}",
                        setup="const Service=require('./service');const service=new Service();",
                        extra={"service.js": service})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_source_method_with_business_looking_name_still_reads_actual_authentication():
    artifact = business("try{return res.json(await service.save(req))}catch(error){next(error)}",
                        setup="const Service=require('./service');const service=new Service();", extra={
        "service.js": "module.exports=class{async save(incoming){return incoming.headers.authorization}}",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_undefined_catch_identifier_does_not_become_closed_error_forwarding():
    artifact = business("try{return res.json(await helpers.read(req.body))}catch(error){next(err)}",
                        setup="const helpers=require('./service');", extra={
        "service.js": "exports.read=async value=>({email:value.email});",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_request_saved_on_the_receiver_is_not_an_ordinary_business_value():
    artifact = business("try{service.incoming=req;return res.json(await service.read())}catch(error){next(error)}",
                        setup="const Service=require('./service');const service=new Service();", extra={
        "service.js": "module.exports=class{async read(){return this.incoming.headers.authorization}}",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_nested_closure_captured_request_keeps_the_authentication_dependency():
    artifact = business("try{const invoke=()=>req.headers.authorization;return res.json(await helpers.read(invoke))}catch(error){next(error)}",
                        setup="const helpers=require('./service');", extra={
        "service.js": "exports.read=async callback=>callback();",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("read", [
    "const email=req.body.email;return await helpers.hash(email)",
    "const {email}=req.body;return await helpers.hash(email)",
    "const email=req.body.email;return await helpers.hash({email})",
])
def test_unchanged_request_data_aliases_preserve_the_business_argument_proof(read):
    artifact = business("try{" + read + "}catch(error){next(error)}",
                        setup="const helpers=require('./service');", extra={
        "service.js": "const bcrypt=require('bcrypt');exports.hash=async data=>await bcrypt.hash(data,10);",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


@pytest.mark.parametrize("read", [
    "let value=req.body.email;value=require('vendor').execute;return await helpers.hash(value)",
    "const {value=require('vendor').execute}=req.body;return await helpers.hash(value)",
    "return await helpers.hash(()=>req.headers.authorization)",
    "return await helpers.hash({get value(){return req.headers.authorization}})",
])
def test_callable_or_reassigned_alias_is_not_promoted_to_business_data(read):
    artifact = business("try{" + read + "}catch(error){next(error)}",
                        setup="const helpers=require('./service');", extra={
        "service.js": "const bcrypt=require('bcrypt');exports.hash=async data=>await bcrypt.hash(data,10);",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("parameter", ["value=()=>req.headers.authorization", "...value", "{value=()=>req.headers.authorization}"])
def test_default_or_rest_arguments_do_not_claim_a_closed_business_function(parameter):
    artifact = business("try{return await helper(req.body)}catch(error){next(error)}",
                        setup="function helper(" + parameter + "){return value}")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_same_class_method_with_another_receiver_does_not_reuse_a_business_summary():
    artifact = business("try{await safe.read(req.body.token);return res.json(await guarded.read(req.body.token))}catch(error){next(error)}",
                        setup="const {safe,guarded}=require('./service');", extra={
        "service.js": "const jwt=require('jsonwebtoken');"
                      "class Service{constructor(run){this.run=run}async read(value){return await this.run(value)}}"
                      "exports.safe=new Service(value=>({value}));"
                      "exports.guarded=new Service(value=>jwt.verify(value,'fixture-key'));",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"
