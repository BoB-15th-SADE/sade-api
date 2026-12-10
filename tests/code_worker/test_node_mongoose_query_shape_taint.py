"""Query-result arrays retain their actual container and serialization boundaries."""

import json

import pytest

from .test_node_database_origin_taint import MODEL, database_findings, taint
from .test_node_mongoose_results import scan


def response_fields(result):
    return {finding['source']['field'] for finding in database_findings(result, 'response')}


@pytest.mark.parametrize('expression', ['rows', 'rows[0]', 'rows[0].email'])
def test_find_results_support_whole_arrays_and_indexed_elements(expression):
    result, _ = taint('const rows=await Entry.find({}).exec();res.json(' + expression + ');')
    assert 'email' in response_fields(result)
    assert result['status'] == 'complete'


@pytest.mark.parametrize('expression', ['rows.email', 'rows[0].contacts.email'])
def test_array_property_does_not_select_its_elements(expression):
    result, _ = taint('const rows=await Entry.find({});res.json(' + expression + ');',
                      model=MODEL.replace('score:Number', 'score:Number,contacts:[{email:String}]'))
    assert not response_fields(result)


@pytest.mark.parametrize('expression', ['doc.contacts', 'doc.contacts[0]', 'doc.contacts[0].email'])
def test_embedded_array_whole_and_element_fields_keep_schema_sources(expression):
    result, _ = taint('const doc=await Entry.findOne({});res.json(' + expression + ');',
                      model=MODEL.replace('score:Number', 'score:Number,contacts:[{email:String}]'))
    assert response_fields(result) == {'contacts.email'}
    assert result['status'] == 'complete'


def test_array_wrapper_and_source_helper_preserve_the_collection_boundary():
    helper = 'async function load(){return Entry.find({})}function wrap(rows){return {rows}}'
    good, _ = taint('const box=wrap(await load());res.json(box.rows[0].email);', helpers=helper)
    bad, _ = taint('const box=wrap(await load());res.json(box.rows.email);', helpers=helper)
    assert response_fields(good) == {'email'}
    assert not response_fields(bad)


def test_literal_array_indices_do_not_borrow_other_elements_fields():
    good, _ = taint('const doc=await Entry.findOne({});const rows=[doc,{email:"fixed"}];res.json(rows[0].email);')
    bad, _ = taint('const doc=await Entry.findOne({});const rows=[doc,{email:"fixed"}];res.json(rows[1].email);')
    assert response_fields(good) == {'email'}
    assert not response_fields(bad)


def test_query_array_boundary_also_guards_request_values_added_to_that_array():
    result, _ = taint('const doc=await Entry.findOne({});doc.contacts.push({email:req.body.email});'
                      'res.json(doc.contacts.email);',
                      model=MODEL.replace('score:Number', 'score:Number,contacts:[{email:String}]'))
    assert not any(finding['sink']['kind'] == 'response' for finding in result['findings'])


def test_mixed_literal_array_indices_keep_query_and_request_origins_separate():
    result, _ = taint('const doc=await Entry.findOne({});const rows=[doc,{email:req.body.email}];res.json(rows[0].email);')
    assert response_fields(result) == {'email'}
    assert not any(finding['sink']['kind'] == 'response' and not finding['source'].get('kind') for finding in result['findings'])


def test_literal_map_does_not_merge_distinct_indices_into_a_homogeneous_result():
    mapped, _ = taint('const doc=await Entry.findOne({});const rows=[doc,{email:req.body.email}];'
                      'res.json(rows.map(row=>{console.log(row.email);return row;})[0].email);')
    assert not any(finding['sink']['kind'] == 'response' for finding in mapped['findings'])
    assert mapped['status'] == 'partial'
    assert len([finding for finding in mapped['findings'] if finding['sink']['kind'] == 'log']) == 2
    direct, _ = taint('const doc=await Entry.findOne({});const rows=[doc,{email:req.body.email}];res.json(rows[0].email);')
    query, _ = taint('const rows=await Entry.find({});res.json(rows.map(row=>row)[0].email);')
    assert response_fields(direct) == response_fields(query) == {'email'}
    assert not any(finding['sink']['kind'] == 'response' and not finding['source'].get('kind') for finding in direct['findings'])


@pytest.mark.parametrize('expression', ['rows.map(row=>row)', 'rows.map(row=>row.email)',
                                        'rows.filter(row=>row.email)', 'rows.find(row=>row.email).email'])
def test_sync_callbacks_select_elements_and_keep_returned_array_boundaries(expression):
    result, _ = taint('const rows=await Entry.find({});res.json(' + expression + ');')
    assert 'email' in response_fields(result)


@pytest.mark.parametrize('consume', ['', 'await '])
def test_map_result_is_still_an_array_and_async_map_does_not_consume_promises(consume):
    bad, _ = taint('const rows=await Entry.find({});res.json(rows.map(row=>row).email);')
    pending, _ = taint('const rows=await Entry.find({});const mapped=' + consume +
                       'rows.map(async row=>{console.log(row.email);return row.email;});res.json(mapped);')
    assert not response_fields(bad)
    assert not response_fields(pending) and pending['status'] == 'partial'
    assert len(database_findings(pending, 'log')) == 1


def test_actual_query_array_json_masks_run_on_its_document_items_only():
    model = MODEL.replace('score:Number}', 'score:Number},{toJSON:{transform(doc,ret){ret.alias=ret.phone;'
                          'delete ret.phone;delete ret.password;ret.email="masked";}}}')
    result, _ = taint('const rows=await Entry.find({});console.log(rows[0].password);res.json(rows);', model=model)
    assert response_fields(result) == {'phone','name'}
    assert {finding['source']['field'] for finding in database_findings(result, 'log')} == {'password'}


@pytest.mark.parametrize('expression,exposed', [('plain.alias.email',False), ('plain.alias[0].email',True)])
def test_serializer_renames_array_boundaries_together_with_the_field_path(expression, exposed):
    model = MODEL.replace('score:Number}', 'score:Number,contacts:[{email:String}]},'
                          '{toJSON:{transform(doc,ret){ret.alias=ret.contacts;delete ret.contacts;}}}')
    result, _ = taint('const doc=await Entry.findOne({});const plain=doc.toJSON();res.json(' + expression + ');', model=model)
    assert ('contacts.email' in response_fields(result)) is exposed
    assert result['status'] == ('complete' if exposed else 'partial')


def test_stringified_query_array_becomes_a_scalar_for_following_string_methods():
    plain, _ = taint('const rows=await Entry.find({});res.json(JSON.stringify(rows));')
    upper, _ = taint('const rows=await Entry.find({});res.json(JSON.stringify(rows).toUpperCase());')
    assert response_fields(plain) == response_fields(upper) == {'email','password','phone','name'}
    assert plain['status'] == upper['status'] == 'complete'


@pytest.mark.parametrize('body,field', [
    ('const rows=await Entry.find({});res.json(rows[0].email.toUpperCase());','email'),
    ('const rows=await Entry.find({});const email=rows[0].email;res.json(email.toUpperCase());','email'),
    ('const rows=await Entry.find({});res.json(rows.map(row=>row.email)[0].trim());','email'),
    ('const doc=await Entry.findOne({});res.json(doc.contacts[0].email.trim());','contacts.email'),
])
def test_schema_proven_indexed_string_methods_keep_the_scalar_source(body, field):
    result, _ = taint(body, model=MODEL.replace('score:Number', 'score:Number,contacts:[{email:String}]'))
    assert response_fields(result) == {field}
    assert result['status'] == 'complete'


def test_query_shape_masks_do_not_mutate_components_or_export_private_tags():
    artifacts = scan('res.json(await Entry.find({}));', model=MODEL)
    raw = artifacts['code_inventory.json']['$defs']['Customer']['properties']
    assert {'email','password','phone'}.issubset(raw)
    serialized = json.dumps(artifacts)
    assert 'x-sade-mongoose-document' not in serialized
    assert 'x-sade-mongoose-taint-origin' not in serialized


def test_selected_embedded_array_does_not_run_the_parent_document_json_mask():
    model = MODEL.replace('score:Number}', 'score:Number,contacts:[{email:String}]},'
                          '{toJSON:{transform(doc,ret){delete ret.contacts;}}}')
    whole, _ = taint('const doc=await Entry.findOne({});res.json(doc);', model=model)
    child, _ = taint('const doc=await Entry.findOne({});res.json(doc.contacts);', model=model)
    assert 'contacts.email' not in response_fields(whole)
    assert response_fields(child) == {'contacts.email'}


def test_unknown_spread_length_does_not_invent_a_later_literal_index():
    result, _ = taint('const doc=await Entry.findOne({});const rows=[...req.body.items,doc];res.json(rows[1].email);')
    assert not response_fields(result)
    assert result['status'] == 'partial'
