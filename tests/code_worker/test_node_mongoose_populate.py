"""Populate changes consumed query shapes only with source-backed ref evidence."""

import pytest

from .test_node_mongoose_results import response, scan
from .test_node_scan import _scan


MODELS = """
const db = require('mongoose');
const {Schema: Shape, model: compile} = db;
const Place = compile('Address', new Shape({city:String, zip:Number}));
module.exports = compile('Record', new Shape({
  email:String,
  address:[{type:Shape.Types.ObjectId,ref:'Address'}],
  primary:{type:Shape.Types.ObjectId,ref:'Address'},
  untouched:{type:Shape.Types.ObjectId,ref:'Address'}
}));
"""


def nonnull(schema):
    if 'anyOf' in schema:
        assert {'type':'null'} in schema['anyOf']
        return next(item for item in schema['anyOf'] if item.get('type') != 'null')
    assert 'null' in schema['type']
    return {**schema, 'type':next(t for t in schema['type'] if t != 'null')}


def address(schema):
    assert schema['type'] == 'object'
    assert schema['properties']['city']['type'] == 'string'
    assert schema['properties']['zip']['type'] == 'number'


def test_populate_array_preserves_cardinality_and_leaves_raw_component_ids_unchanged():
    schema = response(scan("const filled=await Entry.find({}).populate('address').exec();"
                           "const raw=await Entry.find({});res.json({filled,raw});", model=MODELS))
    filled, raw = (schema['properties'][key]['items']['properties'] for key in ('filled', 'raw'))
    assert filled['address']['type'] == 'array'
    address(filled['address']['items'])
    assert filled['untouched']['type'] == 'string'
    assert raw['address']['items']['type'] == 'string'


@pytest.mark.parametrize('method', ['findOne', 'findById'])
def test_populate_single_ref_preserves_parent_and_foreign_nullability(method):
    schema = response(scan("res.json(await Entry." + method + "({}).populate('primary'));", model=MODELS))
    document = nonnull(schema)
    address(nonnull(document['properties']['primary']))
    assert document['properties']['address']['items']['type'] == 'string'


@pytest.mark.parametrize('path', ['primary', 'address'])
def test_repeated_literal_populate_uses_the_original_ref_declaration(path):
    schema = nonnull(response(scan("res.json(await Entry.findOne({}).populate('" + path
                                   + "').populate('" + path + "'));", model=MODELS)))
    field = schema['properties'][path]
    if path == 'address':
        assert field['type'] == 'array'
        address(field['items'])
    else:
        address(nonnull(field))


@pytest.mark.parametrize('declaration', [
    "{type:Shape.Types.ObjectId,refPath:'kind'}",
    "{type:Shape.Types.ObjectId,ref:'Address',refPath:'kind'}",
    "{type:Shape.Types.ObjectId,ref:'Absent'}",
])
def test_missing_or_polymorphic_ref_is_unknown_without_losing_known_siblings(declaration):
    models = MODELS.replace("primary:{type:Shape.Types.ObjectId,ref:'Address'}", 'primary:' + declaration)
    schema = nonnull(response(scan("res.json(await Entry.findOne({}).populate('primary'));", model=models)))
    assert schema['properties']['primary'] == {'state':'unresolved'}
    assert schema['properties']['email']['type'] == 'string'


def test_dynamic_populate_path_does_not_expose_a_fully_known_response():
    assert response(scan('res.json(await Entry.find({}).populate(req.body.path));', model=MODELS)) == {'state':'unresolved'}


@pytest.mark.parametrize('arguments', ["'address','city'", "{path:'address',select:'city'}"])
def test_unsupported_populate_projection_does_not_invent_exposed_fields(arguments):
    assert response(scan('res.json(await Entry.find({}).populate(' + arguments + '));', model=MODELS)) == {'state':'unresolved'}


@pytest.mark.parametrize('query', ["find({},'email')", "find({}).select('email')", "find({}).setOptions({sanitizeProjection:true})"])
def test_populated_queries_with_unsupported_query_projection_or_options_remain_unknown(query):
    assert response(scan("res.json(await Entry." + query + ".populate('address'));", model=MODELS)) == {'state':'unresolved'}


def test_ambiguous_actual_model_declarations_do_not_pick_the_first_schema():
    models = MODELS.replace('module.exports =', "const Other=compile('Address',new Shape({secret:String}));module.exports =")
    schema = nonnull(response(scan("res.json(await Entry.findOne({}).populate('primary'));", model=models)))
    assert schema['properties']['primary'] == {'state':'unresolved'}


def test_ref_model_from_an_independent_service_cannot_supply_the_response_shape():
    artifacts = _scan({
        'records/package.json':'{"name":"records","scripts":{"start":"node app.js"},"dependencies":{"express":"4","mongoose":"8"}}',
        'records/model.js':MODELS.replace("const Place = compile('Address', new Shape({city:String, zip:Number}));", ''),
        'records/app.js':"const app=require('express')();const Entry=require('./model');"
                         "app.get('/records',async(req,res)=>res.json(await Entry.findOne({}).populate('primary')));app.listen(3000);",
        'other/package.json':'{"name":"other","dependencies":{"mongoose":"8"}}',
        'other/model.js':"const db=require('mongoose');module.exports=db.model('Address',new db.Schema({secret:String}));",
    })
    assert nonnull(response(artifacts))['properties']['primary'] == {'state':'unresolved'}


def test_unrelated_same_named_populate_method_keeps_its_source_return():
    schema = response(scan("res.json(await fake.find().populate('primary'));", model=MODELS,
                           helpers='const fake={find(){return {populate(){return {count:1}}}}};'))
    assert schema == {'type':'object','properties':{'count':{'type':'integer'}}}
