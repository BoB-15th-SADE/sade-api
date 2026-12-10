"""Only consumed, source-backed Mongoose results supply response schemas."""

import json

import pytest

from .test_node_scan import _scan


def scan(body, *, model=None, helpers=''):
    return _scan({
        'package.json': json.dumps({'name':'records', 'scripts':{'start':'node app.js'},
                                   'dependencies':{'express':'4', 'mongoose':'8'}}),
        'model.js': model or """
const db = require('mongoose');
const {Schema: Shape, model: compile} = db;
module.exports = compile('Record', new Shape({email:{type:String,required:true}, score:Number}));
""",
        'app.js': "const app=require('express')();const Entry=require('./model');" + helpers
                  + "app.post('/records',async(req,res)=>{" + body + "});app.listen(3000);",
    })


def response(artifacts):
    api, = artifacts['code_inventory.json']['apis']
    def resolve(schema):
        if isinstance(schema, dict):
            if '$ref' in schema:
                return resolve(artifacts['code_inventory.json']['$defs'][schema['$ref'].rsplit('/', 1)[-1]])
            return {key:resolve(value) for key,value in schema.items()}
        if isinstance(schema, list): return [resolve(value) for value in schema]
        return schema
    return resolve(api['fields']['responses'][0]['body']['content'][0]['schema'])


def document(schema):
    assert schema['type'] == 'object'
    assert schema['properties']['email']['type'] == 'string'
    assert schema['properties']['score']['type'] == 'number'


@pytest.mark.parametrize('expression', ['await Entry.find({})', 'await Entry.find({}).exec()'])
def test_aliased_mongoose_factory_and_imported_model_find_return_arrays(expression):
    schema = response(scan('res.json(' + expression + ');'))
    assert schema['type'] == 'array'
    document(schema['items'])


@pytest.mark.parametrize('method', ['findOne', 'findById'])
def test_consumed_single_query_keeps_null_alternative(method):
    schema = response(scan('const value=await Entry.' + method + '(req.body.id);res.json(value);'))
    alternatives = schema['anyOf']
    assert {'type':'null'} in alternatives
    document(next(s for s in alternatives if s.get('type') != 'null'))


@pytest.mark.parametrize('initial', ['new Entry(req.body)', 'await Entry.findOne({})'])
def test_actual_document_save_returns_its_model_without_typing_raw_input(initial):
    artifacts = scan('const value=' + initial + ';res.json(await value.save());')
    document(response(artifacts))
    api, = artifacts['code_inventory.json']['apis']
    for request in api['fields'].get('request', {}).get('body', {}).get('content', []):
        assert 'properties' not in request['schema']


def test_constructed_document_can_be_saved_without_an_intermediate_binding():
    document(response(scan('res.json(await new Entry(req.body).save());')))


def test_dynamic_model_name_does_not_borrow_a_static_model_schema():
    artifacts = scan("const db=require('mongoose');const Dynamic=db.model(req.body.name,new db.Schema({email:String}));"
                     "res.json(await Dynamic.findOne({}));")
    assert response(artifacts) == {'state':'unresolved'}


def test_source_helper_adopts_query_and_raw_input_field_stays_unknown():
    schema = response(scan('res.json(await load());', helpers='async function load(){return Entry.findOne({})}'))
    assert {'type':'null'} in schema['anyOf']
    document(next(value for value in schema['anyOf'] if value.get('type') != 'null'))
    artifacts = scan('const {email}=req.body;const value=new Entry({email});res.json(await value.save());')
    api, = artifacts['code_inventory.json']['apis']
    request, = api['fields']['request']['body']['content']
    assert request['schema']['properties']['email'] == {'state':'unresolved'}


@pytest.mark.parametrize('body', [
    'res.json(Entry.find({}));',
    'res.json(Entry.findOne({}).exec());',
    'const value=new Entry(req.body);res.json(value.save());',
    'res.json(await arbitrary.Record.findOne({}));',
    "res.json(await arbitrary.model('Record',{}).findOne({}));",
    'res.json(await Entry[req.body.method]({}));',
])
def test_queries_without_consumption_or_model_identity_remain_unknown(body):
    assert response(scan(body)) == {'state':'unresolved'}


def test_unrelated_same_name_source_method_keeps_its_actual_return():
    schema = response(scan('res.json(await fake.findOne({}));',
                           helpers='const fake={findOne(){return {count:1}}};'))
    assert schema == {'type':'object', 'properties':{'count':{'type':'integer'}}}


@pytest.mark.parametrize('body', [
    'const value=make();res.json(await value.save());',
    'const value=await Entry.findOne({}).lean();res.json(await value.save());',
    'const value=new Entry({});res.json(await value.save().arbitrary());',
    'res.json(await Entry.findOne({}).arbitrary());',
])
def test_promises_plain_objects_and_unknown_chains_do_not_become_documents(body):
    assert response(scan(body, helpers='async function make(){return new Entry({})}')) == {'state':'unresolved'}


def test_awaited_source_factory_still_returns_an_actual_document():
    artifacts = scan('const value=await make();res.json(await value.save());',
                     helpers='async function make(){return new Entry({})}')
    document(response(artifacts))
