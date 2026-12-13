"""Source-backed serializers apply to document values, never the shared raw model."""

import pytest

from .test_node_mongoose_results import response, scan


MODEL = """
const db=require('mongoose');
const schema=new db.Schema({email:String,password:String,salt:String,__v:Number},{
  toJSON:{transform(doc,ret){delete ret.password;delete ret.salt;delete ret.__v;ret.kind='public';}},
  toObject:{transform(doc,ret){delete ret.email;}}
});
module.exports=db.model('Record',schema);
"""


def nonnull(schema):
    if 'anyOf' in schema:
        return next(item for item in schema['anyOf'] if item.get('type') != 'null')
    return schema


@pytest.mark.parametrize('expression', ['new Entry({})', 'await Entry.findOne({})',
                                        'await new Entry({}).save()'])
def test_actual_document_json_transform_removes_fields_and_updates_object(expression):
    artifacts=scan('res.json(' + expression + ');',model=MODEL)
    props=nonnull(response(artifacts))['properties']
    assert set(props)=={'email','_id','kind'}
    assert props['kind']=={'type':'string'}
    raw=artifacts['code_inventory.json']['$defs']['Record']['properties']
    assert {'password','salt','__v'}.issubset(raw)


@pytest.mark.parametrize('method,removed,present', [('toJSON','password','email'), ('toObject','email','password')])
def test_explicit_serializer_uses_its_own_option_and_result_is_plain(method,removed,present):
    props=response(scan('const doc=new Entry({});res.json(doc.' + method + '());',model=MODEL))['properties']
    assert removed not in props
    assert present in props


def test_raw_scalar_and_lean_remain_known_while_document_spread_is_unknown():
    props=response(scan('const doc=new Entry({});const lean=await Entry.find({}).lean();'
                        'res.json({password:doc.password,plain:{...doc},lean});',model=MODEL))['properties']
    assert props['password']=={'type':'string'}
    assert props['plain']=={'state':'unresolved'}
    assert 'password' in props['lean']['items']['properties']


def test_nested_helper_and_array_document_values_are_serialized():
    props=response(scan('res.json({values:[await load()]});',model=MODEL,
                        helpers='async function load(){return new Entry({})}'))['properties']
    assert 'password' not in props['values']['items']['properties']


@pytest.mark.parametrize('transform', [
    'transform(doc,ret){if(doc.email)delete ret.password;}',
    'async transform(doc,ret){delete ret.password;}',
    'transform(doc,ret){vendor.change(ret);delete ret.password;}',
    'transform(doc,ret){delete ret[doc.email];}',
])
def test_unknown_transform_does_not_claim_exposure_or_removal(transform):
    model=MODEL.replace("transform(doc,ret){delete ret.password;delete ret.salt;delete ret.__v;ret.kind='public';}",transform)
    assert response(scan('res.json(new Entry({}));',model=model))=={'state':'unresolved'}


@pytest.mark.parametrize('mutation', [
    "schema.set('toJSON',vendor.options);",
    'schema.methods.toJSON=vendor.serialize;',
    'schema.plugin(vendor.plugin);',
    'vendor.change(schema);',
])
def test_schema_mutations_invalidate_constructor_serialization_claim(mutation):
    model=MODEL.replace('module.exports=',mutation+'module.exports=')
    assert response(scan('res.json(new Entry({}));',model=model))=={'state':'unresolved'}


def test_instance_serializer_override_does_not_reuse_schema_transform():
    assert response(scan('const doc=new Entry({});doc.toJSON=vendor.serialize;res.json(doc);',model=MODEL))=={'state':'unresolved'}


def test_populated_model_uses_its_own_json_transform_at_response_boundary():
    model=MODEL.replace("module.exports=db.model('Record',schema);", """
db.model('Address',new db.Schema({city:String,secret:String},{toJSON:{transform(doc,ret){delete ret.secret;}}}));
module.exports=db.model('Record',new db.Schema({address:{type:db.Schema.Types.ObjectId,ref:'Address'}}));
""")
    props=nonnull(response(scan("res.json(await Entry.findOne({}).populate('address'));",model=model)))['properties']
    assert 'city' in nonnull(props['address'])['properties']
    assert 'secret' not in nonnull(props['address'])['properties']


def test_unrelated_plain_serializer_keeps_actual_source_return():
    assert response(scan('res.json(plain.toJSON());',model=MODEL,
                         helpers='const plain={toJSON(){return {password:"plain"}}};'))=={
        'type':'object','properties':{'password':{'type':'string'}}}


@pytest.mark.parametrize('flag,removed', [('false',True), ('true',False)])
def test_literal_lean_flag_controls_whether_results_are_documents(flag,removed):
    props=nonnull(response(scan('res.json(await Entry.findOne({}).lean(' + flag + '));',model=MODEL)))['properties']
    assert ('password' not in props) is removed


def test_dynamic_lean_flag_cannot_guarantee_a_serialized_document_shape():
    assert response(scan('res.json(await Entry.findOne({}).lean(req.body.flag));',model=MODEL))=={'state':'unresolved'}


@pytest.mark.parametrize('mutation', [
    "const alias=schema.options.toJSON;alias.transform=vendor.serialize;",
    'module.exports.prototype.toJSON=vendor.serialize;',
])
def test_constructor_option_or_model_prototype_alias_override_is_unknown(mutation):
    model=MODEL+mutation
    assert response(scan('res.json(new Entry({}));',model=model))=={'state':'unresolved'}


def test_nested_document_serializer_override_invalidates_the_container_shape():
    assert response(scan('const body={doc:new Entry({})};body.doc.toJSON=vendor.serialize;res.json(body);',
                         model=MODEL))=={'state':'unresolved'}


def test_plain_object_with_nested_document_keeps_its_own_explicit_serializer():
    schema=response(scan('res.json(plain.toJSON());',model=MODEL,
                         helpers='const plain={doc:new Entry({}),toJSON(){return {count:1}}};'))
    assert schema=={'type':'object','properties':{'count':{'type':'integer'}}}


def test_constructor_options_mutation_through_an_object_wrapper_is_unknown():
    model="""
const db=require('mongoose');
const opts={toJSON:{transform(doc,ret){delete ret.password;}}};
const schema=new db.Schema({password:String,email:String},opts);
const box={opts};box.opts.toJSON.transform=vendor.serialize;
module.exports=db.model('Record',schema);
"""
    assert response(scan('res.json(new Entry({}));',model=model))=={'state':'unresolved'}


@pytest.mark.parametrize('body', [
    'const box={doc:new Entry({})};const alias=box.doc;alias.toJSON=vendor.serialize;res.json(box);',
    'const doc=new Entry({});const box={doc};const alias=box.doc;alias.toJSON=vendor.serialize;res.json(doc);',
    'const doc=new Entry({});replace(doc);res.json(doc);',
])
def test_member_alias_or_helper_override_cannot_preserve_stale_serializer_deletions(body):
    assert response(scan(body,model=MODEL,
                         helpers='function replace(doc){doc.toJSON=vendor.serialize;}'))=={'state':'unresolved'}


def test_changing_a_separate_document_does_not_invalidate_the_response_document():
    props=response(scan('const doc=new Entry({});const other=new Entry({});'
                        'const box={other};const alias=box.other;alias.toJSON=vendor.serialize;res.json(doc);',
                        model=MODEL))['properties']
    assert 'password' not in props


@pytest.mark.parametrize('helper', [
    'function replace(other=doc){other.toJSON=vendor.serialize;}',
    'function replace(){doc.toJSON=vendor.serialize;}',
])
def test_source_helper_default_or_capture_cannot_hide_a_serializer_override(helper):
    assert response(scan('const doc=new Entry({});' + helper + 'replace();res.json(doc);',
                         model=MODEL))=={'state':'unresolved'}


def test_no_argument_closure_member_alias_serializer_override_is_unknown():
    assert response(scan('const box={doc:new Entry({})};'
                         'function mutate(){const alias=box.doc;alias.toJSON=vendor.serialize;}'
                         'mutate();res.json(box);',model=MODEL))=={'state':'unresolved'}


def test_explicit_to_object_spread_preserves_plain_object_fields():
    props=response(scan('const doc=new Entry({});res.json({...doc.toObject()});',model=MODEL))['properties']
    assert 'password' in props
    assert 'email' not in props


@pytest.mark.parametrize('read', ['!doc', 'typeof doc'])
def test_unary_reads_do_not_invalidate_document_or_schema_serialization(read):
    model=MODEL.replace('module.exports=', 'const schemaKind=typeof schema;module.exports=')
    props=response(scan('const doc=new Entry({});const observed=' + read + ';res.json(doc);',model=model))['properties']
    assert 'password' not in props
    assert 'email' in props


def test_unregistered_mongoose_model_is_unknown_without_losing_the_handler():
    artifacts=scan('res.json(new Entry({}));',
                   model="const db=require('mongoose');module.exports=db.model('Missing');")
    assert response(artifacts)=={'state':'unresolved'}
