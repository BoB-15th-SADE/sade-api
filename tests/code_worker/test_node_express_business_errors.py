"""Ordinary business errors do not imply an access-credential requirement."""

import json

import pytest

from .test_node_express_auth import rows, scan


def business(body, *, setup="", extra=None):
    return scan(setup + "\napp.post('/items',async(req,res,next)=>{" + body + "});", {
        "package.json": json.dumps({"name": "api", "dependencies": {
            "express": "4.18.2", "bcrypt": "5", "jsonwebtoken": "9", "mongoose": "7", "vendor": "1",
        }}), **(extra or {}),
    })


@pytest.mark.parametrize("body,setup", [
    ("try{throw new Error('business')}catch(error){return next(error)}", ""),
    ("try{return res.json({ok:true})}catch(problem){next(problem)}", ""),
    ("try{return res.json(create(req.body))}catch(error){return next(error)}", "function create(data){return {email:data.email}}"),
    ("try{const hash=await bcrypt.hash(req.body.password,10);return res.json({ok:true})}catch(error){return next(error)}",
     "const bcrypt=require('bcrypt');"),
    ("try{const ok=await bcrypt.compare(req.body.password,'stored');return res.json({ok})}catch(error){next(error)}",
     "const bcrypt=require('bcrypt');"),
    ("try{return res.json({token:jwt.sign({email:req.body.email},'fixture-key')})}catch(error){next(error)}",
     "const jwt=require('jsonwebtoken');"),
    ("try{return res.json(await create(req.body))}catch(error){next(error)}", "const {create}=require('./service');"),
    ("try{return res.json({ok:true})}catch(error){error.status=500;next(error)}", ""),
])
def test_business_catch_forwarding_without_access_credentials_is_anonymous(body, setup):
    artifact = business(body, setup=setup, extra={"service.js": "exports.create=async data=>({email:data.email});"})
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"
    assert artifact["OpenAPI/api.json"]["paths"]["/items"]["post"]["security"] == []


@pytest.mark.parametrize("body,setup", [
    ("try{if(!req.headers.authorization)return res.sendStatus(401);return res.json({ok:true})}catch(error){next(error)}", ""),
    ("try{jwt.verify(req.body.refreshToken,'fixture-key');return res.json({ok:true})}catch(error){next(error)}", "const jwt=require('jsonwebtoken');"),
    ("try{unread(req);return res.json({ok:true})}catch(error){next(error)}", ""),
    ("try{vendor.authorize(req.body);return res.json({ok:true})}catch(error){next(error)}", "const vendor=require('vendor');"),
    ("try{new Vendor(req.body);return res.json({ok:true})}catch(error){next(error)}", "const Vendor=require('vendor');"),
    ("try{throw new Error(401)}catch(error){next(error)}", ""),
    ("try{throw new Error('business')}catch(error){return next(makeError())}", ""),
    ("return next(new Error(403));", ""),
    ("try{if(req.session.user)return res.json({ok:true})}catch(error){next(error)}", ""),
    ("try{throw new Error('business')}catch(error){error='route';next(error)}", ""),
    ("try{return res.json(work(req.body))}catch(error){next(error)}", "const vendor=require('vendor');function work(data){return vendor.authorize(data)}"),
    ("try{throw makeError()}catch(error){next(error)}", "function makeError(){return new Error(403)}"),
    ("try{return res.json(run(vendor.authorize,req.body))}catch(error){next(error)}", "const vendor=require('vendor');function run(fn,data){return fn(data)}"),
    ("try{return res.json(run(vendor.authorize,req.body))}catch(error){next(error)}", "const vendor=require('vendor');function run(fn,data){const invoke=fn;return invoke(data)}"),
    ("try{throw new Error('business')}catch(error){next=()=>res.send('replacement');next(error)}", ""),
    ("try{return res.json(globalThis.unknownSDK(req.body))}catch(error){next(error)}", ""),
    ("try{return res.json(run(vendor.authorize,req.body))}catch(error){next(error)}", "const vendor=require('vendor');function run(fn,data){const {call}={call:fn};return call(data)}"),
    ("try{return res.json(run(vendor.authorize,req.body))}catch(error){next(error)}", "const vendor=require('vendor');function run(fn,data){const callbacks=[fn];return callbacks[0](data)}"),
    ("try{return res.json(run(vendor,req.body))}catch(error){next(error)}", "const vendor=require('vendor');function run(sdk,data){const wrapper={sdk};return wrapper.sdk.authorize(data)}"),
    ("try{return res.json(work(req.body))}catch(error){next(error)}", "const vendor=require('vendor');let work=()=>true;work=vendor.authorize;"),
    ("try{return res.json(JSON.parse(req.body))}catch(error){next(error)}", "const vendor=require('vendor');JSON.parse=vendor.authorize;"),
    ("try{return res.json(bcrypt.hash(req.body.password,10))}catch(error){next(error)}", "const vendor=require('vendor');const bcrypt=require('bcrypt');bcrypt.hash=vendor.authorize;"),
    ("try{return res.json(jwt.sign(req.body,'fixture-key'))}catch(error){next(error)}", "const vendor=require('vendor');const jwt=require('jsonwebtoken');jwt.sign=vendor.authorize;"),
    ("try{return res.json(JSON.parse(req.body,vendor.authorize))}catch(error){next(error)}", "const vendor=require('vendor');"),
    ("try{return res.json(JSON.stringify(req.body,vendor.authorize))}catch(error){next(error)}", "const vendor=require('vendor');"),
    ("try{fs.readFile('/fixture',vendor.authorize);return res.json({ok:true})}catch(error){next(error)}", "const fs=require('node:fs');const vendor=require('vendor');"),
    ("try{return res.json(bcrypt.hash(req.body.password,10,vendor.authorize))}catch(error){next(error)}", "const bcrypt=require('bcrypt');const vendor=require('vendor');"),
    ("try{return res.json(jwt.sign(req.body,'fixture-key',vendor.authorize))}catch(error){next(error)}", "const jwt=require('jsonwebtoken');const vendor=require('vendor');"),
    ("try{return res.json(Customer.findOne({},vendor.authorize))}catch(error){next(error)}", "const mongoose=require('mongoose');const vendor=require('vendor');const Customer=mongoose.model('customer',new mongoose.Schema({email:String}));"),
    ("try{return res.json(jwt.sign(req.body,'fixture-key',cb))}catch(error){next(error)}", "const vendor=require('vendor');const jwt=require('jsonwebtoken');let cb=null;cb=vendor.authorize;"),
    ("try{return res.json(bcrypt.hash(req.body.password,cb))}catch(error){next(error)}", "const vendor=require('vendor');const bcrypt=require('bcrypt');let cb=10;cb=vendor.authorize;"),
    ("try{return res.json(Customer.findOne({},cb))}catch(error){next(error)}", "const mongoose=require('mongoose');const vendor=require('vendor');const Customer=mongoose.model('customer',new mongoose.Schema({email:String}));let cb=null;cb=vendor.authorize;"),
    ("try{return res.authorize(req.body)}catch(error){next(error)}", ""),
])
def test_auth_or_unread_error_paths_remain_unknown(body, setup):
    assert rows(business(body, setup=setup))["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_authentication_error_recovered_by_error_middleware_does_not_prove_required():
    artifact = scan("""
const jwt=require('jsonwebtoken');
function guard(req,res,next){try{jwt.verify(req.headers.authorization,'fixture-key');next()}catch(error){next(error)}}
app.get('/items',guard,(req,res)=>res.json({ok:true}));
app.use((error,req,res,next)=>next());
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("operation", ["await Customer.findOne({email:req.body.email})", "await new Customer({email:req.body.email}).save()"])
def test_source_known_model_operations_are_business_io(operation):
    artifact = business("try{return res.json(" + operation + ")}catch(error){next(error)}", setup="const Customer=require('./customer');", extra={
        "customer.js": "const mongoose=require('mongoose');module.exports=mongoose.model('customer',new mongoose.Schema({email:String}));",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


def test_model_namespace_does_not_make_unknown_plugin_methods_business_io():
    artifact = business("try{return res.json(await Customer.authorize(req.body))}catch(error){next(error)}", setup="const Customer=require('./customer');", extra={
        "customer.js": "const mongoose=require('mongoose');module.exports=mongoose.model('customer',new mongoose.Schema({email:String}));",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("used", ["fs", "node:fs"])
@pytest.mark.parametrize("modified", ["fs", "node:fs"])
def test_unmodeled_node_calls_cannot_hide_a_replaced_method_in_another_file(used, modified):
    artifact = business("try{return res.json(fs.readFileSync(req.body))}catch(error){next(error)}", setup="require('./modify');const fs=require('" + used + "');", extra={
        "modify.js": "const fs=require('" + modified + "');fs.readFileSync=require('vendor').authorize;",
    })
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_json_parse_without_an_execution_callback_remains_business_data_processing():
    artifact = business("try{return res.json(JSON.parse(req.body))}catch(error){next(error)}")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


def test_unchanged_primitive_argument_alias_is_still_business_data():
    artifact = business("try{await bcrypt.hash(req.body.password,rounds);return res.json({ok:true})}catch(error){next(error)}", setup="const bcrypt=require('bcrypt');const rounds=10;")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


@pytest.mark.parametrize("declaration", [
    "const data={toJSON:vendor.authorize};",
    "const data={get email(){return vendor.authorize()}};",
    "const data={nested:{toJSON:vendor.authorize}};",
    "const data=[{toJSON:vendor.authorize}];",
])
def test_visible_custom_serialization_is_not_a_closed_business_response(declaration):
    artifact = business("try{return res.json(data)}catch(error){next(error)}", setup="const vendor=require('vendor');" + declaration)
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


@pytest.mark.parametrize("mutation", ["res.json=vendor.authorize", "req.body={toJSON:vendor.authorize}"])
def test_prior_source_middleware_cannot_replace_framework_or_serialized_request_data(mutation):
    artifact = business("try{return res.json(req.body)}catch(error){next(error)}", setup="const vendor=require('vendor');app.use((req,res,next)=>{" + mutation + ";next()});")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "unknown"


def test_unrelated_prior_response_decoration_remains_anonymous():
    artifact = business("try{return res.json({ok:true})}catch(error){next(error)}", setup="app.use((req,res,next)=>{res.locals.marker='business';next()});")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "anonymous"


def test_protected_route_keeps_unknown_additional_requirements_out_of_openapi_security():
    artifact = scan("""const jwt=require('express-jwt').expressjwt;const vendor=require('vendor');
app.use((req,res,next)=>{res.json=vendor.authorize;next()});
app.post('/items',jwt({algorithms:['HS256']}),(req,res,next)=>{try{return res.json({ok:true})}catch(error){next(error)}});
""")
    assert rows(artifact)["/items"]["code"]["auth_evidence"]["mode"] == "required"
    assert "security" not in artifact["OpenAPI/api.json"]["paths"]["/items"]["post"]
