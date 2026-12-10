"""Populated documents keep field-model provenance, use ownership and their own serializers."""

import json

import pytest

from .test_node_database_origin_taint import database_findings
from .test_node_scan import _scan


MODELS = """
const db=require('mongoose');
const Address=db.model('Address',new db.Schema({street:String,postalCode:String,city:String,country:String,email:String,password:String,phone:String},{
  toJSON:{transform(doc,ret){ret.alias=ret.phone;delete ret.phone;delete ret.password;ret.email='hidden';}},
  toObject:{transform(doc,ret){delete ret.email;}}
}));
const fields={email:String,address:{type:db.Schema.Types.ObjectId,ref:'Address'},addresses:[{type:db.Schema.Types.ObjectId,ref:'Address'}],product:{name:String}};
const Customer=db.model('Customer',new db.Schema(fields,{toJSON:{transform(doc,ret){delete ret.email;delete ret.addresses;}}}));
const Product=db.model('Product',new db.Schema(fields));
const Warehouse=db.model('Warehouse',new db.Schema(fields));
module.exports={Address,Customer,Product,Warehouse};
"""


def scanned(body, *, owner='Customer', models=MODELS, rules=None):
    artifacts = _scan({
        'package.json':json.dumps({'name':'records','scripts':{'start':'node app.js'},
                                  'dependencies':{'express':'4','mongoose':'8','bcrypt':'5','jsonwebtoken':'9'}}),
        'models.js':models,
        'app.js':"const app=require('express')();const models=require('./models');const Entry=models." + owner + ";\n"
                 "const Product=models.Product;const bcrypt=require('bcrypt');const jwt=require('jsonwebtoken');\n"
                 "app.get('/records',async(req,res)=>{\n" + body + "\n});app.listen(3000);",
    }, sensitive_rules=rules)
    api, = artifacts['code_inventory.json']['apis']
    return api['code']['privacy_taint'], artifacts


def fields(result, kind='response'):
    return {finding['source']['field'] for finding in database_findings(result, kind)}


POSTAL = {'street','postalCode','city','country'}


def test_populated_parent_json_uses_parent_and_child_schema_callbacks():
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address').populate('addresses');res.json(doc);")
    assert fields(result) == {'address.' + name for name in POSTAL | {'phone'}}
    assert result['status'] == 'complete'
    assert {finding['source']['model'] for finding in database_findings(result)} == {'Address'}
    assert all(finding['source']['schema_field']['file'] == 'models.js' for finding in database_findings(result))


def test_unsupported_child_serializer_makes_the_parent_mask_explicitly_partial():
    models = MODELS.replace("ret.alias=ret.phone;delete ret.phone;delete ret.password;ret.email='hidden';",
                            'if(ret.phone)delete ret.password;')
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');res.json(doc);", models=models)
    assert not fields(result)
    assert result['status'] == 'partial'
    assert 'mongoose_serialization_unresolved' in result['unresolved']


@pytest.mark.parametrize('expression', ['doc.address','doc.addresses','doc.addresses[0]'])
def test_selected_child_document_or_array_runs_its_own_json_callback(expression):
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address').populate('addresses');res.json(" + expression + ');')
    prefix = 'addresses.' if 'addresses' in expression else 'address.'
    assert fields(result) == {prefix + name for name in POSTAL | {'phone'}}
    assert result['status'] == 'complete'


@pytest.mark.parametrize('method,expected', [('toJSON',POSTAL | {'phone'}),('toObject',POSTAL | {'password','phone'})])
def test_explicit_child_serializer_returns_its_selected_plain_shape(method, expected):
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');const plain=doc.address." + method + '();res.json(plain);')
    assert fields(result) == {'address.' + name for name in expected}


def test_child_raw_scalar_log_is_not_removed_by_its_json_callback():
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');console.log(doc.address.password);res.json(doc.address);")
    assert fields(result,'log') == {'address.password'}
    assert 'address.password' not in fields(result)


def test_query_and_native_array_indices_preserve_the_selected_child_document():
    result, _ = scanned("const rows=await Entry.find({}).populate('address').populate('addresses');"
                         'const wrapped=[rows];res.json(wrapped[0][0].addresses[0]);')
    assert fields(result) == {'addresses.' + name for name in POSTAL | {'phone'}}
    assert result['status'] == 'complete'


def test_source_helper_adoption_keeps_the_child_document_mask():
    helper = "async function load(){return Entry.findOne({}).populate('address')}"
    result, _ = scanned(helper + 'const doc=await load();const child=doc.address;res.json(child);')
    assert fields(result) == {'address.' + name for name in POSTAL | {'phone'}}
    pending, _ = scanned(helper + 'const doc=load();res.json(doc.address);')
    assert not fields(pending) and pending['status'] == 'partial'


@pytest.mark.parametrize('expression,exposed', [('plain.alias.email',False), ('plain.alias[0].email.trim()',True)])
def test_child_serializer_renamed_array_preserves_collection_and_scalar_boundaries(expression, exposed):
    models = MODELS.replace('street:String,', 'contacts:[{email:String}],street:String,').replace(
        'ret.alias=ret.phone;', 'ret.alias=ret.contacts;delete ret.contacts;')
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');const plain=doc.address.toJSON();res.json(" + expression + ');', models=models)
    assert ('address.contacts.email' in fields(result)) is exposed
    assert result['status'] == ('complete' if exposed else 'partial')


def test_raw_populated_scalar_string_method_keeps_its_source_type_and_model():
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');console.log(doc.address.password.trim());res.json(doc.address);")
    assert fields(result,'log') == {'address.password'}
    assert {finding['source']['model'] for finding in database_findings(result,'log')} == {'Address'}


def test_source_leaf_string_evidence_does_not_override_a_known_numeric_conversion():
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');const numeric=Number(doc.address.phone);"
                         'res.json(numeric.toUpperCase());')
    assert not fields(result)


def test_unpopulated_reference_id_is_not_a_postal_address_value():
    result, _ = scanned('const doc=await Entry.findOne({});res.json(doc.address);')
    assert not fields(result)


@pytest.mark.parametrize('owner', ['Product','Warehouse','Address'])
def test_postal_peers_without_a_person_owned_address_use_are_not_personal(owner):
    body = "const doc=await Entry.findOne({}).populate('address');res.json(doc.address);" if owner != 'Address' else 'res.json(await Entry.findOne({}));'
    result, _ = scanned(body, owner=owner)
    assert not any('address' in finding['source']['types'] for finding in database_findings(result))


def test_same_reference_model_does_not_share_personal_context_between_uses():
    result, _ = scanned("const person=await Entry.findOne({}).populate('address');\n"
                         "const product=await Product.findOne({}).populate('address');\n"
                         'res.json({personal:person.address,stock:product.address});')
    postal = [finding for finding in database_findings(result) if 'address' in finding['source']['types']]
    assert {finding['source']['field'] for finding in postal} == {'address.' + name for name in POSTAL}
    assert len(postal) == 4
    assert {finding['source']['line'] for finding in postal} == {4}


@pytest.mark.parametrize('rules', [{'enabled_types':['email','password','phone']},
                                 {'builtin_overrides':{'builtin:address:field':{'enabled':False}}}])
def test_postal_context_respects_enabled_types_and_field_rules(rules):
    result, _ = scanned("res.json(await Entry.findOne({}).populate('address'));", rules=rules)
    assert not any('address' in finding['source']['types'] for finding in database_findings(result))


def test_unknown_populate_path_or_reference_is_partial():
    for call in ("populate(req.query.path)", "populate('missing')", "populate({path:'address',select:'city'})"):
        result, _ = scanned('res.json(await Entry.findOne({}).' + call + ');')
        assert not fields(result) and result['status'] == 'partial'


@pytest.mark.parametrize('models', [MODELS.replace("ref:'Address'", "ref:'Missing'"),
                                  MODELS.replace("ref:'Address'", "refPath:'kind'"),
                                  MODELS.replace('module.exports=', "db.model('Address',new db.Schema({email:String}));module.exports=")])
def test_missing_polymorphic_and_ambiguous_ref_models_are_partial(models):
    result, _ = scanned("res.json(await Entry.findOne({}).populate('address'));", models=models)
    assert not fields(result) and result['status'] == 'partial'


def test_city_country_without_postal_line_peers_are_not_inferred_as_addresses():
    result, _ = scanned("res.json(await Entry.findOne({}).populate('address'));",
                         models=MODELS.replace('street:String,postalCode:String,',''))
    assert not any('address' in finding['source']['types'] for finding in database_findings(result))


def test_populated_provenance_survives_hash_and_jwt_events():
    result, _ = scanned("const doc=await Entry.findOne({}).populate('address');await bcrypt.hash(doc.address.password,10);"
                         "res.json(jwt.sign({city:doc.address.city},'key'));")
    assert {event['source']['model'] for event in result['transformations']} == {'Address'}
    assert {event['operation']['kind'] for event in result['transformations']} == {'hash','token_sign'}
    assert fields(result) == {'address.city'}


def test_query_shapes_do_not_mutate_shared_models_or_export_private_context():
    result, artifacts = scanned("const first=await Entry.findOne({}).populate('address');const second=await Entry.findOne({});"
                                'res.json({first,second});')
    raw = artifacts['code_inventory.json']['$defs']['Address']['properties']
    assert {'email','password','phone'}.issubset(raw)
    customer = artifacts['code_inventory.json']['$defs']['Customer']['properties']
    assert customer['address']['type'] == 'string'
    text = json.dumps(artifacts)
    assert 'x-sade-mongoose-document' not in text and 'x-sade-mongoose-taint-origin' not in text
    assert 'product.name' not in fields(result)
