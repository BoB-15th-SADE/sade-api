"""Generated OAS conformance and classification safety are separate boundaries."""
import copy

import pytest

from .test_sensitive_boundaries import sample_bundle
from sade_code_worker.analysis.sensitive.pipeline import analyze, _for_storage
from sade_code_worker.analysis.sensitive.validation import validate_bundle


def template_bundle():
    bundle = sample_bundle()
    inv = bundle['inventory']
    original = inv['apis'][0]
    inv['apis'] = []
    paths = {}
    for method, name, hint in [('GET', 'id', 'email'), ('PUT', 'recordId', 'password')]:
        path = '/records/{' + name + '}'
        api = copy.deepcopy(original)
        api.update(method=method, path=path)
        api['code']['handler'] = method.lower()
        schema = {'type': 'object', 'properties': {'opaque': {'type': 'string'}}}
        api['fields'] = {'request': {'parameters': [{'in': 'path', 'name': name,
            'schema': {'type': 'string'}}], 'body': {'state': 'absent'}},
            'responses': [{'status_code': '200', 'headers': [], 'body': {'content': [
                {'media_type': 'application/json', 'schema': copy.deepcopy(schema)}]}}]}
        inv['apis'].append(api)
        schema['properties']['opaque']['format'] = hint
        paths[path] = {method.lower(): {'operationId': method.lower() + 'Record',
            'parameters': [{'in': 'path', 'name': name, 'required': True, 'schema': {'type': 'string'}}],
            'responses': {'200': {'description': 'Result', 'content': {
                'application/json': {'schema': schema}}}}}}
    spec = {'openapi': '3.1.0', 'info': {'title': original['service']['name'],
        'version': inv['scan']['id']}, 'paths': paths, 'security': [],
        'servers': [{'url': 'https://example.test'}], 'x-sade': {'schema_version': '1.0.0',
            'repo': copy.deepcopy(inv['repo']), 'scan': {'id': inv['scan']['id'],
                'status': 'completed', 'issues': []}}}
    bundle['openapi'] = {original['service']['name']: spec}
    return bundle


def test_disjoint_methods_continue_partial_without_rewriting_paths_or_hints():
    bundle = template_bundle()
    original = copy.deepcopy(bundle)
    with pytest.raises(ValueError, match='duplicate templated paths'):
        validate_bundle(bundle)  # Still invalid as a standard OAS document.
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert report['status'] == 'partial'
    assert report['coverage']['apis_processed'] == 2
    assert report['coverage']['apis_unprocessed'] == 0
    assert all(c['generated_operation_processed'] for c in report['api_coverage'])
    assert any(i['code'] == 'GENERATED_PATH_TEMPLATE_DUPLICATE' for i in report['issues'])
    fields = [f for f in report['fields'] if f['target']['location'] == 'response.body'
              and f['target']['path'] == [{'property': 'opaque'}]]
    assert {f['target']['api']['method']: f['schema'].get('format') for f in fields} == {
        'GET': 'email', 'PUT': 'password'}
    assert {f['target']['api']['method']: f['target']['path'] for f in report['fields']
            if f['target']['location'] == 'request.path'} == {
        'GET': [{'property': 'id'}], 'PUT': [{'property': 'recordId'}]}
    assert {p['method']: p['labels'] for p in payload if p['field_path'] == ['opaque']} == {
        'GET': ['email'], 'PUT': ['password']}
    assert bundle == original


def test_same_method_template_collision_still_rejects():
    bundle = template_bundle()
    spec = next(iter(bundle['openapi'].values()))
    other = spec['paths']['/records/{recordId}']
    other['get'] = other.pop('put')
    bundle['inventory']['apis'][1]['method'] = 'GET'
    with pytest.raises(ValueError, match='duplicate templated paths'):
        analyze(bundle, {}, '2026-11-09T00:00:00Z')


def test_later_path_cannot_overlap_a_previously_accepted_method():
    bundle = template_bundle()
    spec = next(iter(bundle['openapi'].values()))
    operation = copy.deepcopy(spec['paths']['/records/{id}']['get'])
    operation['operationId'] = 'anotherGet'
    operation['parameters'][0]['name'] = 'thirdId'
    spec['paths']['/records/{thirdId}'] = {'get': operation}
    api = copy.deepcopy(bundle['inventory']['apis'][0])
    api['path'] = '/records/{thirdId}'
    api['fields']['request']['parameters'][0]['name'] = 'thirdId'
    bundle['inventory']['apis'].append(api)
    with pytest.raises(ValueError, match='duplicate templated paths'):
        analyze(bundle, {}, '2026-11-09T00:00:00Z')


@pytest.mark.parametrize('defect', ['reference', 'scan', 'inventory'])
def test_disjoint_methods_do_not_hide_other_integrity_errors(defect):
    bundle = template_bundle()
    spec = next(iter(bundle['openapi'].values()))
    if defect == 'reference':
        spec['paths']['/records/{id}']['get']['responses']['200']['content']['application/json']['schema'] = {
            '$ref': '#/components/schemas/Missing'}
    elif defect == 'scan':
        spec['x-sade']['scan']['id'] = 'other-scan'
    else:
        bundle['inventory']['apis'].pop()
    with pytest.raises(ValueError):
        analyze(bundle, {}, '2026-11-09T00:00:00Z')
