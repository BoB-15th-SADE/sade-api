"""Passing a proven JS primitive field cannot mutate its owning Mongoose document."""

import json

import pytest

from .test_node_mongoose_results import response, scan
from .test_node_mongoose_serialization import MODEL, nonnull
from .test_node_scan import _scan


@pytest.mark.parametrize('returned', ['await Record.findOne({})', 'Record.findOne({})',
                                      'await Record.find({})', 'Record.find({})'])
def test_imported_async_query_keeps_shape_after_scalar_field_handoff(returned):
    many = '.find(' in returned
    artifacts = _scan({
        'package.json': json.dumps({'name': 'records', 'scripts': {'start': 'node app.js'},
                                   'dependencies': {'express': '4', 'mongoose': '8'}}),
        'repository.js': """const db=require('mongoose');
const Team=db.model('Team',new db.Schema({name:String,secret:String},{
  toJSON:{transform(doc,ret){delete ret.secret;}}
}));
const Record=db.model('Record',new db.Schema({email:String,password:String,
  team:{type:db.Schema.Types.ObjectId,ref:'Team'}},{
  toJSON:{transform(doc,ret){delete ret.password;}}
}));
exports.load=async()=>RETURNED.populate('team');
exports.consumeString=value=>typeof value;
""".replace('RETURNED', returned),
        'app.js': "const app=require('express')();"
                  "const {load,consumeString}=require('./repository');"
                  "app.get('/records',async(req,res)=>{const person=await load();"
                  + ('consumeString(person[0].email);' if many else 'consumeString(person.email);')
                  + 'res.json({person});});app.listen(3000);',
    })
    shape = response(artifacts)['properties']['person']
    if many:
        assert shape.get('type') == 'array'
        person = shape['items']
    else:
        assert 'null' in shape.get('type', []) or {'type': 'null'} in shape.get('anyOf', [])
        person = nonnull(shape)
    assert person['properties']['email'] == {'type': 'string'}
    assert 'password' not in person['properties']
    team = nonnull(person['properties']['team'])['properties']
    assert team['name'] == {'type': 'string'}
    assert 'secret' not in team


@pytest.mark.parametrize('field_type', ['String', 'Number', 'Boolean'])
@pytest.mark.parametrize('handoff', ['consume(doc.email);', 'const value=doc.email;consume(value);',
                                   'consume({value:doc.email});', 'consume([doc.email]);'])
def test_proven_primitive_fields_do_not_invalidate_document(field_type, handoff):
    props = response(scan('const doc=new Entry({});' + handoff + 'res.json(doc);',
                          model=MODEL.replace('email:String', 'email:' + field_type)))['properties']
    assert 'email' in props
    assert 'password' not in props


@pytest.mark.parametrize('field_type', ['Date', 'Buffer', 'db.Schema.Types.ObjectId',
                                      'db.Schema.Types.Decimal128', '[String]', '{city:String}',
                                      'Object', 'db.Schema.Types.Mixed',
                                      '{type:String,get:vendor.read}', '{type:String,cast:vendor.cast}'])
def test_nonprimitive_or_custom_field_access_keeps_document_effect_guard(field_type):
    assert response(scan('const doc=new Entry({});consume(doc.email);res.json(doc);',
                         model=MODEL.replace('email:String', 'email:' + field_type))) == {'state': 'unresolved'}


@pytest.mark.parametrize('handoff', ['consume(doc);', 'consume(doc.address);',
                                   'const alias=doc.address;consume(alias);'])
def test_document_and_nested_object_handoffs_remain_conservative(handoff):
    model = MODEL.replace('email:String', 'email:String,address:{city:String}')
    assert response(scan('const doc=new Entry({});' + handoff + 'res.json(doc);',model=model)) == {'state':'unresolved'}


def test_scalar_argument_does_not_hide_source_helper_capture_mutation():
    assert response(scan('const doc=new Entry({});'
                         'function consume(value){doc.toJSON=vendor.serialize;}'
                         'consume(doc.email);res.json(doc);',model=MODEL)) == {'state':'unresolved'}


@pytest.mark.parametrize('query', [
    'Entry.findOne({}).select({email:{$literal:{city:"x"}}})',
    'Entry.findOne({}, {email:{$literal:{city:"x"}}})',
    'Entry.findOne({}).select(projection)',
    'Entry.findOne({}).setOptions({projection:{email:{$literal:{city:"x"}}}})',
    'Entry.findOne({}).exec(callback)',
])
def test_unproved_query_changes_do_not_exempt_member_handoffs(query):
    assert response(scan('const doc=await ' + query + ';consume(doc.email);res.json(doc);',
                         model=MODEL)) == {'state': 'unresolved'}


@pytest.mark.parametrize('query', [
    'Entry.findOne({}).exec()', 'Entry.findOne({}).lean(false)',
    'Entry.findOne({}).select("email")', 'Entry.findOne({}).select({email:1})',
    'Entry.findOne({}, {password:0})',
])
def test_known_query_chains_keep_primitive_field_handoffs(query):
    props = nonnull(response(scan('const doc=await ' + query + ';consume(doc.email);res.json(doc);',
                                  model=MODEL)))['properties']
    assert props['email'] == {'type': 'string'}
    assert 'password' not in props


@pytest.mark.parametrize('mutation', ['query.transform(doc=>({email:{owner:doc}}));',
                                     'query._transforms.push(doc=>({email:{owner:doc}}));'])
def test_query_alias_transform_cannot_bypass_primitive_field_proof(mutation):
    assert response(scan('const query=Entry.findOne({});'
                         + mutation +
                         'const doc=await query;consume(doc.email);res.json(doc);',
                         model=MODEL)) == {'state': 'unresolved'}


def test_unmodified_query_alias_keeps_primitive_field_proof():
    props = nonnull(response(scan('const query=Entry.findOne({});const alias=query;'
                                  'const doc=await alias;consume(doc.email);res.json(doc);',
                                  model=MODEL)))['properties']
    assert props['email'] == {'type': 'string'}
    assert 'password' not in props
