"""P0 input isolation: preserve provenance and reject broken core references."""
import copy

import pytest

from .test_sensitive_boundaries import sample_bundle
from sade_code_worker.analysis.sensitive.pipeline import analyze, _for_storage
from sade_code_worker.analysis.sensitive.validation import pointer, validate_bundle
from sade_code_worker.analysis.sensitive.worker import failure_detail
from .test_sensitive_context import decision, labels


def database_bundle():
    bundle = sample_bundle()
    flow = bundle['flow']
    source = next(k for k, n in flow['nodes'].items() if n['kind'] == 'service')
    flow['edges'] = [{'from': source, 'to': None, 'kind': 'database_access',
        'resolution': 'unresolved', 'evidence': [{'file': 'R.java', 'line': 1}],
        'database': {'operation': 'read', 'tables': []}}]
    flow['scan']['status'] = 'partial'
    flow['scan']['issues'] = [
        {'code': 'EDGE_UNRESOLVED', 'at': '/edges/0', 'detail': 'Destination is unknown.'},
        {'code': 'QUERY_UNRESOLVED', 'at': '/edges/0/database/query', 'detail': 'Query is unknown.'}]
    bundle['inventory']['apis'][0]['fields']['responses'][0]['body'] = {
        'content': [{'media_type': 'application/json', 'schema': {'type': 'object',
            'properties': {'email': {'type': 'string'}}}}]}
    return bundle


def test_optional_flow_diagnostic_does_not_discard_field_results_or_change_input():
    bundle = database_bundle()
    original = copy.deepcopy(bundle)
    with pytest.raises(ValueError, match='JSON Pointer'):
        validate_bundle(bundle)  # The producer contract remains invalid.
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert report['status'] == 'partial'
    assert report['coverage']['apis_processed'] == 1
    assert report['coverage']['apis_unprocessed'] == 0
    # the scan's flow gaps make the whole result partial, but this API's own fields were all classified
    assert report['coverage']['classified_apis'] == ['/apis/0']
    assert any(p['labels'] for p in payload)
    assert any(i['code'] == 'INPUT_DIAGNOSTIC_LOCATION_INVALID' for i in report['issues'])
    assert bundle == original


def test_an_api_whose_schema_leaves_fields_unread_is_not_listed_as_classified():
    # dynamic property names are never enumerated, so "no sensitive field" cannot be said for this API
    bundle = database_bundle()
    bundle['inventory']['apis'][0]['fields']['responses'][0]['body']['content'][0]['schema'] = {
        'type': 'object', 'properties': {'id': {'type': 'string'}}, 'additionalProperties': True}
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    _for_storage(bundle, report)
    assert report['coverage']['unresolved_declarations'] == 0
    assert report['coverage']['classified_apis'] == []


@pytest.mark.parametrize('issue, classified', [
    ({'code': 'COMMIT_UNKNOWN', 'at': '/repo/commit'}, ['/apis/0']),
    ({'code': 'JS_PARSE', 'at': '/apis'}, []),                              # the file may hold an inherited type
    # a response helper or wrapper the scan could not read: the fields it sends are not declared at all
    ({'code': 'TYPE_UNRESOLVED', 'at': '/apis/0'}, []),
    ({'code': 'PARAMETERS_PARTIAL', 'at': '/apis/0/fields/request/parameters'}, []),
    ({'code': 'TYPE_UNRESOLVED', 'at': '/apis'}, []),                       # a global response interceptor
    ({'code': 'TYPE_UNRESOLVED', 'at': '/$defs/Other/properties/x'}, ['/apis/0']),   # a type this API does not use
])
def test_a_scan_issue_on_an_api_keeps_it_out_of_the_classified_list(issue, classified):
    bundle = database_bundle()
    bundle['inventory'].setdefault('$defs', {})['Other'] = {'type': 'object', 'properties': {'x': {'type': 'string'}}}
    bundle['inventory']['scan']['issues'] = [{**issue, 'detail': 'probe'}]
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    _for_storage(bundle, report)
    assert report['coverage']['classified_apis'] == classified


def test_an_api_without_a_concrete_method_is_not_listed_as_classified():
    # app.all / Route::any: its labels cannot be stored for one method, so "nothing sensitive" is never said
    bundle = database_bundle()
    bundle['inventory']['apis'][0]['method'] = '*'
    bundle['openapi'] = {service: {**doc, 'paths': {}} for service, doc in bundle['openapi'].items()}
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    _for_storage(bundle, report)
    assert report['coverage']['classified_apis'] == []


def test_a_wrapper_issue_shared_by_several_apis_counts_for_each_of_them():
    from sade_code_worker.analysis.sensitive.pipeline import _apis_with_issues
    shared = {'code': 'TYPE_UNRESOLVED', 'at': '/apis/2/fields/responses',
              'detail': 'routes.ts:3: wrapper (applies to 3 APIs: /apis/2, /apis/5, /apis/7)'}
    assert _apis_with_issues([shared], 10) == {'/apis/2', '/apis/5', '/apis/7'}
    cut = {**shared, 'detail': 'routes.ts:3: wrapper (applies to 30 APIs: /apis/2, /apis/5, …)'}
    assert _apis_with_issues([cut], 10) == {f'/apis/{i}' for i in range(10)}


def test_a_path_another_spring_profile_sets_differently_leaves_the_fields_classified():
    from sade_code_worker.analysis.sensitive.pipeline import _apis_with_issues
    marked = {'code': 'MAPPING_PROFILE_DEPENDENT', 'at': '/apis/1/path', 'detail': '/api/v1/items uses ...'}
    assert _apis_with_issues([marked], 3) == set()
    assert _apis_with_issues([{**marked, 'code': 'MAPPING_CONFIG_UNRESOLVED'}], 3) == {'/apis/1'}


def test_an_api_with_a_field_of_unknown_type_is_not_listed_as_classified():
    bundle = database_bundle()
    bundle['inventory']['apis'][0]['fields']['responses'][0]['body']['content'][0]['schema']['properties']['email'] = {'state': 'unresolved'}
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    _for_storage(bundle, report)
    assert report['coverage']['unresolved_declarations'] >= 1
    assert report['coverage']['classified_apis'] == []


def test_orphaned_generated_spec_issue_keeps_other_api_fields():
    bundle = database_bundle()
    # Keep the existing optional flow diagnostic, then add the issue shape that
    # occurred when a generated operation was omitted from Immich's OpenAPI.
    spec = next(iter(bundle['openapi'].values()))
    missing = '/paths/~1api~1admin~1database-backups~1upload/post/requestBody'
    spec['x-sade']['scan']['issues'].append({
        'code': 'REQUIRED_UNRESOLVED', 'at': missing, 'detail': 'The request body is unresolved.'})
    original = copy.deepcopy(bundle)
    with pytest.raises(ValueError, match='JSON Pointer'):
        validate_bundle(bundle)
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert report['status'] == 'partial'
    assert report['coverage']['apis_processed'] == 1
    assert any(row['labels'] for row in payload)
    assert any(i['code'] == 'INPUT_DIAGNOSTIC_LOCATION_INVALID'
               and i['artifact'].startswith('OpenAPI/') and i['target_pointer'] == missing
               and i['function'] == 'issue_locations' for i in report['issues'])
    assert bundle == original


@pytest.mark.parametrize('field,expected', [
    ('receiverPhone', {'phone'}), ('returnPhone', {'phone'}),
    ('receiverName', {'name'}), ('receiverDetailAddress', {'address'}),
    ('detailAddress', {'address'}), ('username', set()),
])
def test_reviewed_field_names(field, expected):
    assert labels(decision((field,))) == expected


def test_failure_detail_keeps_function_without_exception_value():
    try:
        pointer({}, '/private-source-value')
    except ValueError as error:
        detail = failure_detail(error)
    assert detail == 'ValueError: classification failed in pointer'
    assert 'private-source-value' not in detail


def http_bundle(target_api=None):
    """A linked HTTP call whose target API was not matched: linking.py and the Spring analyzer point
    TARGET_API_UNRESOLVED at /edges/N/target_api, which the edge does not carry."""
    bundle = database_bundle()
    flow = bundle['flow']
    edge = {**flow['edges'][0], 'kind': 'http_call', 'http_call': {'method': 'GET', 'path': '/items/1'}}
    del edge['database']
    if target_api:
        edge['target_api'] = target_api
    flow['edges'] = [edge]
    flow['scan']['issues'][1] = {'code': 'TARGET_API_UNRESOLVED', 'at': '/edges/0/target_api',
                                 'detail': 'No Slim route matches the call'}
    return bundle


def test_an_unmatched_target_api_diagnostic_does_not_fail_classification():
    # issue #138: the PHP linker's TARGET_API_UNRESOLVED made every classification of that scan fail in pointer
    bundle = http_bundle()
    original = copy.deepcopy(bundle)
    with pytest.raises(ValueError, match='JSON Pointer'):
        validate_bundle(bundle)  # The producer contract remains invalid.
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert report['coverage']['classified_apis'] == ['/apis/0'] and any(p['labels'] for p in payload)
    assert any(i['code'] == 'INPUT_DIAGNOSTIC_LOCATION_INVALID' and 'target API' in i['detail']
               for i in report['issues'])
    assert bundle == original


def route_bundle():
    """A Spring Cloud Gateway route edge whose target API was not matched: the Spring analyzer also points
    TARGET_API_UNRESOLVED at /edges/N/target_api of route edges, which do not carry the key either."""
    bundle = http_bundle()
    edge = bundle['flow']['edges'][0]
    del edge['http_call']
    edge.update(kind='route', route={'match': {'kind': 'prefix', 'path': '/items', 'methods': None}, 'rewrite': None,
                                     'payload_passthrough': None})
    return bundle


def test_an_unmatched_target_api_of_a_gateway_route_does_not_fail_classification():
    bundle = route_bundle()
    original = copy.deepcopy(bundle)
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert report['coverage']['classified_apis'] == ['/apis/0'] and any(p['labels'] for p in payload)
    assert any(i['code'] == 'INPUT_DIAGNOSTIC_LOCATION_INVALID' and 'target API' in i['detail']
               for i in report['issues'])
    assert bundle == original


@pytest.mark.parametrize('change', ['other_code', 'not_http', 'edge_missing'])
def test_a_target_api_location_is_only_excused_for_its_own_diagnostic(change):
    bundle = http_bundle()
    issue, edge = bundle['flow']['scan']['issues'][1], bundle['flow']['edges'][0]
    if change == 'other_code':
        issue['code'] = 'EDGE_UNRESOLVED'
    elif change == 'not_http':
        edge['kind'] = 'database_access'
    else:
        issue['at'] = '/edges/9/target_api'
    with pytest.raises(ValueError):
        analyze(bundle, {}, '2026-11-09T00:00:00Z')


@pytest.mark.parametrize('at', ['/edges/99/database/query', '/nodes/missing',
    '/edges/0/entry_api/path', '/edges/0/database/query/statement', '/edges/0/target_api/path'])
def test_other_invalid_diagnostic_locations_still_reject(at):
    bundle = database_bundle()
    bundle['flow']['scan']['issues'][1]['at'] = at
    with pytest.raises(ValueError):
        analyze(bundle, {}, '2026-11-09T00:00:00Z')


@pytest.mark.parametrize('defect', ['scan', 'repo', 'node', 'schema', 'rules'])
def test_optional_diagnostic_never_hides_integrity_errors(defect):
    bundle = database_bundle()
    rules = {}
    if defect == 'scan':
        bundle['flow']['scan']['id'] = 'different'
    elif defect == 'repo':
        bundle['flow']['repo']['commit'] = 'b' * 40
    elif defect == 'node':
        bundle['flow']['edges'][0]['from'] = 'missing'
    elif defect == 'schema':
        bundle['inventory']['apis'][0]['fields']['responses'][0]['body']['content'][0]['schema'] = {'$ref': '#/$defs/Missing'}
    else:
        rules = {'enabled_types': ['not_a_type']}
    with pytest.raises(ValueError):
        analyze(bundle, rules, '2026-11-09T00:00:00Z')


def unresolved_http_bundle():
    bundle = database_bundle()
    flow = bundle['flow']
    flow['edges'][0].update(kind='http_call', http_call={'method': 'GET', 'path': '${backend.url}/items'})
    del flow['edges'][0]['database']
    flow['scan']['issues'] = flow['scan']['issues'][:1]
    return bundle


def test_unresolved_http_setting_preserves_original_and_classifies_all_apis():
    bundle = unresolved_http_bundle()
    original = copy.deepcopy(bundle)
    with pytest.raises(ValueError, match='flow contract'):
        validate_bundle(bundle)
    report, _ = analyze(bundle, {}, '2026-11-09T00:00:00Z')
    payload = _for_storage(bundle, report)
    assert bundle == original
    assert report['status'] == 'partial'
    assert report['coverage']['apis_unprocessed'] == 0
    assert any(row['labels'] for row in payload)
    assert any(i['code'] == 'HTTP_PATH_SETTING_UNRESOLVED' for i in report['issues'])


@pytest.mark.parametrize('defect', ['plain_path', 'resolved', 'node', 'scan', 'schema', 'rules'])
def test_http_setting_exception_keeps_core_validation(defect):
    bundle = unresolved_http_bundle()
    rules = {}
    if defect == 'plain_path':
        bundle['flow']['edges'][0]['http_call']['path'] = 'items'
    elif defect == 'resolved':
        bundle['flow']['edges'][0]['resolution'] = 'resolved'
    elif defect == 'node':
        bundle['flow']['edges'][0]['from'] = 'missing'
    elif defect == 'scan':
        bundle['flow']['scan']['id'] = 'another'
    elif defect == 'schema':
        bundle['inventory']['apis'][0]['fields']['request']['body'] = {'content': [
            {'media_type': 'application/json', 'schema': {'$ref': '#/$defs/Missing'}}]}
    else:
        rules = {'enabled_types': ['invalid']}
    with pytest.raises(ValueError):
        analyze(bundle, rules, '2026-11-09T00:00:00Z')


def test_contract_error_has_safe_location_without_source_value():
    from sade_code_worker.analysis.sensitive.validation import validate
    bundle = unresolved_http_bundle()
    bundle['flow']['edges'][0]['http_call']['path'] = 'private-value-do-not-log'
    with pytest.raises(ValueError) as caught:
        validate('flow', bundle['flow'])
    assert caught.value.code == 'INPUT_CONTRACT_INVALID'
    assert caught.value.artifact == 'code_flow.json'
    assert caught.value.at == '/edges/0/http_call/path'
    assert 'private-value-do-not-log' not in str(caught.value)
