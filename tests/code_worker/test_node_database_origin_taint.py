"""Consumed source-backed Mongoose reads have their own origin, never the lookup predicate's."""

import pytest
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from sade_code_worker.scan.languages import _merge_privacy

from .test_node_mongoose_results import scan
from .test_node_mongoose_serialization_taint import scan as request_document_scan, sources as request_sources


MODEL = """
const db=require('mongoose');
module.exports=db.model('Customer',new db.Schema({email:String,password:String,phone:String,name:String,score:Number}));
"""


def taint(body, *, model=MODEL, helpers=''):
    artifacts = scan(body, model=model, helpers=helpers)
    api, = artifacts['code_inventory.json']['apis']
    return api['code']['privacy_taint'], artifacts['code_flow.json']['privacy_flows']


def database_findings(result, kind=None):
    return [finding for finding in result['findings'] if finding['source'].get('kind') == 'database_document'
            and (kind is None or finding['sink']['kind'] == kind)]


@pytest.mark.parametrize('expression', ['await Entry.findOne({})', 'await Entry.findById("1").exec()'])
def test_consumed_read_has_schema_and_query_provenance(expression):
    result, flow = taint('const doc=' + expression + ';console.log(doc.email);res.json(doc.email);')
    findings = database_findings(result)
    assert {finding['sink']['kind'] for finding in findings} == {'log', 'response'}
    for finding in findings:
        assert finding['source']['model'] == 'Customer'
        assert finding['source']['field'] == 'email'
        assert finding['source']['file'] == 'app.js'
        assert finding['source']['schema_field']['file'] == 'model.js'
        assert finding['source']['schema_field']['line'] == 3
    assert 'database' in flow['scope'].lower()


def test_lookup_request_and_returned_document_are_separate_origins():
    result, _ = taint('const doc=await Entry.findOne({email:req.body.email});res.json(doc.email);')
    request = [finding for finding in result['findings'] if not finding['source'].get('kind')]
    assert [(finding['source']['field'], finding['sink']['kind']) for finding in request] == [('email', 'database')]
    assert len(database_findings(result, 'response')) == 1


@pytest.mark.parametrize('helper', ['async function load(){return Entry.findOne({})}',
                                    'function load(){return Entry.findOne({}).exec()}',
                                    'async function load(){return await Entry.findOne({})}'])
def test_source_helper_return_is_adopted_only_when_consumed(helper):
    result, _ = taint('const doc=await load();res.json(doc.email);', helpers=helper)
    assert len(database_findings(result, 'response')) == 1


@pytest.mark.parametrize('call', ['invoke(async()=>await Entry.findOne({}))',
                                 '(async()=>await Entry.findOne({}))()'])
def test_known_async_callback_and_direct_closure_return_wait_for_consumption(call):
    helper = 'function invoke(cb){return cb()}'
    pending, _ = taint('const value=' + call + ';res.json(value.email);', helpers=helper)
    assert not database_findings(pending, 'response')
    assert pending['status'] == 'partial'
    consumed, _ = taint('const value=await (' + call + ');res.json(value.email);', helpers=helper)
    assert len(database_findings(consumed, 'response')) == 1


def test_async_callback_side_effects_are_followed_while_its_return_is_pending():
    result, _ = taint('const value=invoke(async()=>{const doc=await Entry.findOne({});'
                      'console.log(doc.email);return doc;});res.json(value.email);',
                      helpers='function invoke(cb){return cb()}')
    assert len(database_findings(result, 'log')) == 1
    assert not database_findings(result, 'response')
    assert result['status'] == 'partial'


@pytest.mark.parametrize('body', [
    'res.json(Entry.findOne({}));',
    'const doc=load();res.json(doc.email);',
    'const wrapper=await {doc:Entry.findOne({})};res.json(wrapper.doc.email);',
    'const wrapper=await [Entry.findOne({})];res.json(wrapper[0].email);',
])
def test_unconsumed_query_and_awaited_wrapper_are_partial_without_document_sources(body):
    result, _ = taint(body, helpers='async function load(){return Entry.findOne({})}')
    assert not database_findings(result)
    assert result['status'] == 'partial'


@pytest.mark.parametrize('expression', ['await Entry.findOne({},"email")', 'await Entry.findOne({}).select("email")',
                                        'await Entry.findOne({}).setOptions({})',
                                        'await Entry.findOne({}).populate("address")'])
def test_unsupported_query_shape_is_partial(expression):
    result, _ = taint('res.json(' + expression + ');')
    assert not database_findings(result)
    assert result['status'] == 'partial'


@pytest.mark.parametrize('expression', ['new Entry({})', 'await Entry.create({})', 'await Entry.countDocuments({})',
                                        'await fake.findOne({})'])
def test_non_read_or_unrelated_model_never_seeds_database_sources(expression):
    result, _ = taint('const doc=' + expression + ';res.json(doc);',
                      helpers='const fake={findOne(){return {email:"fixed"}}};')
    assert not database_findings(result)


def test_known_non_personal_model_read_is_reviewed_complete_including_helper_replay():
    result, _ = taint('await load();res.json(await load());',
                      model=MODEL.replace("'Customer'", "'Product'").replace(
                          'email:String,password:String,phone:String,name:String,score:Number', 'name:String,score:Number'),
                      helpers='async function load(){return Entry.findOne({})}')
    assert result == {'status':'complete', 'findings':[], 'unresolved':[]}


def test_person_owner_does_not_classify_a_nested_product_name_as_personal():
    result, _ = taint('const doc=await Entry.findOne({});res.json({product:doc.product.name,person:doc.name});',
                      model=MODEL.replace('score:Number', 'score:Number,product:{name:String}'))
    assert [finding['source']['field'] for finding in database_findings(result, 'response')] == ['name']


@pytest.mark.parametrize('expression', ['rows.email', 'rows[0].email', 'rows'])
def test_find_array_boundary_distinguishes_invalid_members_from_whole_and_index_reads(expression):
    result, _ = taint('const rows=await Entry.find({});res.json(' + expression + ');')
    if expression == 'rows.email':
        assert not database_findings(result)
        assert result['status'] == 'partial'
    else:
        assert database_findings(result, 'response')
        assert result['status'] == 'complete'


@pytest.mark.parametrize('expression', ['doc.contacts.email', 'doc.contacts[0].email', 'doc.contacts'])
def test_document_array_field_keeps_its_item_boundary(expression):
    result, _ = taint('const doc=await Entry.findOne({});res.json(' + expression + ');',
                      model=MODEL.replace('score:Number', 'score:Number,contacts:[{email:String}]'))
    if expression == 'doc.contacts.email':
        assert not database_findings(result)
        assert result['status'] == 'partial'
    else:
        assert {finding['source']['field'] for finding in database_findings(result, 'response')} == {'contacts.email'}
        assert result['status'] == 'complete'


@pytest.mark.parametrize('expression,expected', [
    ('doc', ['email','phone']),
    ('doc.toObject()', ['email','password','phone']),
    ('req.body', ['email']),
])
def test_async_source_helper_defers_request_document_plain_and_bag_until_await(expression, expected):
    helper = 'async function make(){return ' + expression + ';}'
    pending, _ = request_document_scan(helper + 'const promise=make();res.json(promise);')
    assert not request_sources(pending)
    assert pending['status'] == 'partial'
    response = 'value.email' if expression == 'req.body' else 'value'
    consumed, _ = request_document_scan(helper + 'const value=await make();res.json(' + response + ');')
    assert request_sources(consumed) == expected


@pytest.mark.parametrize('field', ['db.Schema.Types.Mixed', 'Object', '{type:String,cast:vendor.cast}',
                                 '{type:String,get:vendor.get}', 'vendor.Custom'])
def test_unknown_or_custom_cast_field_is_not_a_confirmed_source(field):
    result, _ = taint('const doc=await Entry.findOne({});res.json(doc.email);',
                      model=MODEL.replace('email:String', 'email:' + field))
    assert not database_findings(result)
    assert result['status'] == 'partial'


def test_save_does_not_report_unchanged_read_fields_as_writes_but_keeps_return_value():
    result, _ = taint('const doc=await Entry.findOne({});doc.phone=req.body.phone;res.json(await doc.save());')
    assert not database_findings(result, 'database')
    assert {'email', 'password'}.issubset({finding['source']['field'] for finding in database_findings(result, 'response')})
    assert any(finding['source']['field'] == 'phone' and not finding['source'].get('kind')
               and finding['sink']['kind'] == 'database' for finding in result['findings'])


def test_unawaited_save_return_does_not_expose_database_document_fields():
    result, _ = taint('const doc=await Entry.findOne({});res.json(doc.save());')
    assert not database_findings(result, 'response')
    assert result['status'] == 'partial'


def test_unawaited_save_keeps_request_write_but_does_not_respond_with_a_promise_field():
    result, _ = taint('const doc=new Entry({email:req.body.email});const saved=doc.save();res.json(saved);')
    assert [(finding['source']['field'], finding['sink']['kind']) for finding in result['findings']] == [('email','database')]
    assert result['status'] == 'partial'


def test_database_scalar_copied_into_new_document_is_a_proven_write():
    result, _ = taint('const doc=await Entry.findOne({});await new Entry({email:doc.email}).save();res.end();')
    assert [finding['source']['field'] for finding in database_findings(result, 'database')] == ['email']


def test_explicit_assignment_of_transformed_original_field_is_a_write():
    result, _ = taint('const doc=await Entry.findOne({});doc.email=doc.email.trim();'
                      'await doc.save();res.json(doc.email);')
    assert [finding['source']['field'] for finding in database_findings(result, 'database')] == ['email']
    assert len(database_findings(result, 'response')) == 1


def test_query_variable_can_be_consumed_by_exec_and_await():
    result, _ = taint('const query=Entry.findOne({});const doc=await query.exec();res.json(doc.email);')
    assert len(database_findings(result, 'response')) == 1


def test_awaited_query_alias_save_is_partial_if_the_static_document_link_is_unproved():
    result, _ = taint('const query=Entry.findOne({});const doc=await query;'
                      'doc.phone=req.body.phone;res.json(await doc.save());')
    assert result['status'] == 'partial'
    assert 'mongoose_value_flow_unresolved' in result['unresolved']


def test_awaiting_a_generator_does_not_execute_its_returned_query():
    result, _ = taint('const doc=await load();res.json(doc.email);',
                      helpers='function* load(){return Entry.findOne({})}')
    assert not database_findings(result)
    assert result['status'] == 'partial'


def test_cached_helper_return_rebases_database_source_call_path():
    result, _ = taint('const first=await load();console.log(first.email);\n'
                      'const second=await load();res.json(second.email);',
                      helpers='async function load(){return Entry.findOne({})}')
    logged, = database_findings(result, 'log')
    responded, = database_findings(result, 'response')
    assert logged['via'][0]['line'] != responded['via'][0]['line']


def test_json_transform_deletes_fields_without_hiding_raw_scalar_logs():
    model = MODEL.replace('score:Number}', 'score:Number},{toJSON:{transform(doc,ret){delete ret.password;ret.email="hidden";}}}')
    result, _ = taint('const doc=await Entry.findOne({});console.log(doc.password);res.json(doc);', model=model)
    assert [finding['source']['field'] for finding in database_findings(result, 'log')] == ['password']
    exposed = {finding['source']['field'] for finding in database_findings(result, 'response')}
    assert 'password' not in exposed and 'email' not in exposed
    assert 'phone' in exposed


def test_database_origin_survives_hash_events_and_jwt_steps():
    result, flow = taint('const doc=await Entry.findOne({});await bcrypt.hash(doc.password,10);'
                         'res.json(jwt.sign({email:doc.email},"key"));',
                         helpers='const bcrypt=require("bcrypt");const jwt=require("jsonwebtoken");')
    events = result['transformations']
    assert {event['source']['kind'] for event in events} == {'database_document'}
    assert {event['operation']['kind'] for event in events} == {'hash', 'token_sign'}
    signed, = database_findings(result, 'response')
    assert signed['source']['field'] == 'email'
    assert signed['transformations'][0]['kind'] == 'token_sign'
    assert all(event['source']['kind'] == 'database_document' for event in flow['transformations'])


def test_database_source_contract_accepts_provenance_and_keeps_legacy_sources_valid():
    root = Path(__file__).resolve().parents[2] / 'apps/code-worker/src/sade_code_worker/analysis/sensitive/contracts'
    source = {'field':'email','file':'app.js','line':1,'types':['email'],'kind':'database_document',
              'model':'Customer','schema_field':{'file':'model.js','line':3}}
    for name in ('code_inventory', 'code_flow'):
        contract = json.loads((root / (name + '.schema.json')).read_text())
        validator = Draft202012Validator({'$defs':contract['$defs'], '$ref':'#/$defs/privacy_source'})
        validator.validate(source)
        validator.validate({key:value for key,value in source.items() if key not in {'kind','model','schema_field'}})


def test_mixed_language_scope_preserves_database_document_analysis():
    _, node = taint('res.json(await Entry.findOne({}));')
    merged = _merge_privacy({'scope':'Personal request values of Spring handlers.', 'flows':[]}, node)
    assert 'Mongoose database documents' in merged['scope']
