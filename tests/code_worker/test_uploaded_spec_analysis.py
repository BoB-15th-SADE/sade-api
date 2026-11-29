import copy
import hashlib
import json
from uuid import uuid4

import pytest

from sade_analysis_worker.mapping.spec_conversion import convert_uploaded_spec
from sade_code_worker.analysis.sensitive.uploaded import analyze_uploaded_spec
from sade_code_worker.analysis.sensitive.extraction import extract


def document(version='3.0.3'):
    return {'openapi': version, 'info': {'title': 'Customer API Title', 'version': '1'},
        'paths': {'/people': {'post': {
            'parameters': [{'in': 'header', 'name': 'X-Email', 'schema': {'type': 'string', 'format': 'email'}}],
            'requestBody': {'$ref': '#/components/requestBodies/Profile'},
            'responses': {'200': {'description': 'OK', 'content': {'application/json': {
                'schema': {'$ref': '#/components/schemas/Profile'}}}}}}}},
        'components': {'requestBodies': {'Profile': {'content': {'application/json': {
            'schema': {'$ref': '#/components/schemas/Profile'}}}}},
            'schemas': {'Profile': {'type': 'object', 'properties': {
                'email': {'type': 'string'}, 'password': {'type': 'string'}, 'publicTitle': {'type': 'string'}}}}}}


def inputs(doc=None, *, legacy=False):
    original = doc or document()
    raw = (json.dumps(original, indent=2) + '\n').encode()
    logical = str(uuid4())
    return dict(service='actual-service', document=original if legacy else convert_uploaded_spec(
        original, logical, hashlib.sha256(raw).hexdigest()), logical_id=None if legacy else logical,
        original_bytes=None if legacy else raw)


@pytest.mark.parametrize('version', ['3.0.3', '3.1.1'])
def test_uploaded_fields_use_real_paths_service_and_spec_evidence(version):
    source = inputs(document(version))
    source['document']['paths']['/people']['post']['x-sade-inventory-path'] = '/not-an-upload-path'
    original = copy.deepcopy(source)
    report, cfg, payload = analyze_uploaded_spec(source, {}, '2026-11-09T00:00:00Z')
    assert source == original
    assert report['source'] == 'spec' and report['coverage']['apis_processed'] == 1
    assert report['coverage']['apis_unprocessed'] == 0
    assert len(cfg['enabled_types']) == 19
    assert {row['service'] for row in payload} == {'actual-service'}
    assert {row['path'] for row in payload} == {'/people'}
    assert any(row['direction'] == 'request' and row['field_path'] == ['email'] and row['labels'] == ['email'] for row in payload)
    assert any(row['direction'] == 'response' and row['status_code'] == '200' and row['labels'] == ['password'] for row in payload)
    assert any(row['part'] == 'header' and row['field_path'] == ['x-email'] and row['labels'] == ['email'] for row in payload)
    for field in report['fields']:
        assert field['target']['api']['service'] == 'actual-service'
        assert 'inventory_at' not in field['target']
        assert field['target']['operation_at'] == '/paths/~1people/post'
        assert all(s['artifact'] == 'OpenAPI/actual-service.json' for s in field['sources'])
    assert any(s['at'].startswith('/components/schemas/Profile') and s['via']
        for field in report['fields'] for s in field['sources'])


def test_legacy_upload_and_rule_configuration_use_same_classifier():
    report, _, payload = analyze_uploaded_spec(inputs(legacy=True), {'enabled_types': ['email']}, '2026-11-09T00:00:00Z')
    assert report['status'] == 'completed'
    assert {label for row in payload for label in row['labels']} == {'email'}


def test_recursive_model_is_partial_without_skipping_other_apis():
    doc = document('3.1.0')
    doc['components']['schemas']['Profile']['properties']['children'] = {
        'type': 'array', 'items': {'$ref': '#/components/schemas/Profile'}}
    doc['paths']['/phones'] = {'get': {'responses': {'200': {'description': 'OK',
        'content': {'application/json': {'schema': {'type': 'object', 'properties': {'phone': {'type': 'string'}}}}}}}}}
    report, _, payload = analyze_uploaded_spec(inputs(doc), {}, '2026-11-09T00:00:00Z')
    assert report['status'] == 'partial'
    assert report['coverage']['apis_total'] == report['coverage']['apis_processed'] == 2
    assert any(i['code'] == 'RECURSIVE_REFERENCE' for i in report['issues'])
    assert any(row['path'] == '/phones' and row['labels'] == ['phone'] for row in payload)


def test_bad_original_hash_and_remote_reference_are_rejected_without_results():
    source = inputs()
    source['original_bytes'] += b' '
    with pytest.raises(ValueError, match='SHA-256'):
        analyze_uploaded_spec(source, {}, '2026-11-09T00:00:00Z')
    source = inputs(legacy=True)
    source['document']['paths']['/people']['post']['requestBody'] = {'$ref': 'https://example.test/body.json'}
    with pytest.raises(ValueError):
        analyze_uploaded_spec(source, {}, '2026-11-09T00:00:00Z')


def test_root_format_and_literal_array_path_do_not_lose_or_borrow_labels():
    doc = document('3.1.0')
    doc['paths']['/root'] = {'get': {'responses': {'200': {'description': 'OK',
        'content': {'application/json': {'schema': {'type': 'string', 'format': 'email'}}}}}}}
    doc['paths']['/ambiguous'] = {'post': {'requestBody': {'content': {'application/json': {'schema': {
        'oneOf': [
            {'type': 'object', 'properties': {'values': {'type': 'array', 'items': {'type': 'string', 'format': 'email'}}}},
            {'type': 'object', 'properties': {'values': {'type': 'object', 'properties': {'[]': {'type': 'string'}}}}}
        ]}}}}, 'responses': {'204': {'description': 'No content'}}}}
    report, _, payload = analyze_uploaded_spec(inputs(doc), {}, '2026-11-09T00:00:00Z')
    assert any(row['path'] == '/root' and row['field_path'] == [] and row['labels'] == ['email'] for row in payload)
    assert all(not row['labels'] for row in payload if row['path'] == '/ambiguous')
    assert report['status'] == 'partial'
    assert any(i['code'] == 'MAPPING_FIELD_UNRESOLVED' for i in report['issues'])


def test_spec_traversal_does_not_relax_code_bundle_inputs():
    with pytest.raises(KeyError):
        extract({'openapi': {}})


@pytest.mark.parametrize('name,expected_code', [
    ('token', 'FIELD_CONTEXT_UNRESOLVED'),
    ('x' * 257, 'FIELD_NAME_UNSUPPORTED'),
])
def test_unresolved_role_is_distinct_from_an_unsupported_name(monkeypatch, name, expected_code):
    from sade_code_worker.analysis.sensitive import uploaded
    classify = uploaded.classify

    def unresolved_role(declaration, *args):
        result = classify(declaration, *args)
        # Exercise the shared classifier's semantic-unresolved contract even
        # before PR #57 adds that decision to the default rules.
        if declaration.tokens == ('token',):
            result.update(state='unresolved', matches=[])
        return result

    monkeypatch.setattr(uploaded, 'classify', unresolved_role)
    doc = document('3.1.0')
    doc['components']['schemas']['Profile']['properties'] = {
        name: {'type': 'string'}, 'email': {'type': 'string'}}
    source = inputs(doc)
    before = copy.deepcopy(source)
    report, _, payload = analyze_uploaded_spec(source, {}, '2026-11-09T00:00:00Z')
    assert source == before
    assert report['status'] == 'partial'
    assert report['coverage']['issue_codes'] == [expected_code]
    assert any(row['field_path'] == ['email'] and row['labels'] == ['email'] for row in payload)


@pytest.mark.parametrize('shared', [False, True])
def test_shared_path_item_counts_unresolved_fields_per_api(shared):
    item = {method: {'responses': {'200': {'description': 'OK', 'content': {
        'application/json': {'schema': {'$ref': '#/components/schemas/Node'}}}}}}
        for method in ('get', 'post')}
    doc = {'openapi': '3.1.0', 'info': {'title': 'Shared declaration', 'version': '1'},
        'components': {'schemas': {'Node': {'type': 'object', 'properties': {
            'email': {'type': 'string'}, 'next': {'$ref': '#/components/schemas/Node'}}}},
            'pathItems': {'Shared': item}},
        'paths': {path: {'$ref': '#/components/pathItems/Shared'} if shared else copy.deepcopy(item)
                  for path in ('/one', '/two')}}
    source = inputs(doc)
    before = copy.deepcopy(source)
    report, _, payload = analyze_uploaded_spec(source, {}, '2026-11-09T00:00:00Z')
    assert source == before
    assert report['coverage']['apis_processed'] == 4
    assert report['coverage']['unresolved_declarations'] == 4
    for api in report['api_coverage']:
        fields = [f for f in report['fields'] if f['target']['api'] == api['api'] and f['state'] == 'unresolved']
        assert api['unresolved_declarations'] == len(fields) == 1
    assert {(row['method'], row['path']) for row in payload if row['labels'] == ['email']} == {
        (method, path) for method in ('GET', 'POST') for path in ('/one', '/two')}
