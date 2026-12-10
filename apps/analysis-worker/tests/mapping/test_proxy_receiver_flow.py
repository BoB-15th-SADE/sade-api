"""Logical receivers stay separate from transport edges and observed physical calls."""

import copy

from sade_analysis_worker.mapping import MappingInputs, build_results
from .test_rules import edge_by_id, link_inputs, run


def proxy_edge():
    return {'from': 'a', 'to': 'gateway', 'kind': 'http_call', 'resolution': 'resolved',
        'entry_api': {'method': 'POST', 'path': '/in'}, 'evidence': [{'file': 'app.js', 'line': 1}],
        'http_call': {'method': 'GET', 'path': '/edge/items/1',
            'transport': {'scheme': 'http', 'host': 'gateway', 'port': 8000},
            'forwarding': {'resolution': 'resolved', 'service': 'b', 'path': '/items/1',
                'receiver': {'method': 'GET', 'path': '/items/{id}'}, 'conditions': [],
                'hops': [{'gateway': 'gateway', 'target': 'b', 'path': '/edge/items/1',
                    'forwarded_path': '/items/1', 'resolution': 'resolved',
                    'evidence': [{'file': 'proxy.js', 'line': 1}]}],
                'evidence': [{'file': 'proxy.js', 'line': 1}]}}}


def inputs(edges):
    return link_inputs(edges, {'gateway': {'kind': 'http_endpoint', 'scheme': 'http',
        'host': 'gateway', 'port': 8000}})


def test_confirmed_receiver_adds_a_separate_api_connection_without_mutating_transport():
    source = inputs([proxy_edge()])
    original = copy.deepcopy(source['code_flow'])
    _, flow = run(**source)
    logical, = [e for e in flow['edges'] if e.get('stage') == 'logical_receiver']
    assert logical['source'] == 'svc:a' and logical['target'] == 'svc:b'
    assert logical['apis'][0]['to_api'] == 'b:GET:/items/{}'
    assert not logical['observed'] and logical['count'] == 0
    physical, = [e for e in flow['edges'] if not e.get('stage')]
    assert physical['target'].startswith('ext:')
    assert source['code_flow'] == original


def test_candidate_and_unresolved_transport_hosts_are_not_guessed_as_services():
    for resolution in ('candidate', 'unresolved'):
        edge = proxy_edge()
        forwarding = edge['http_call']['forwarding']
        forwarding.update(resolution=resolution, conditions=['network_unverified'])
        receiver = forwarding.pop('receiver')
        if resolution == 'candidate':
            forwarding['receiver_candidate'] = receiver
        source = inputs([edge])
        source['code_flow']['nodes']['gateway']['host'] = 'b'
        _, flow = run(**source)
        assert not any(e.get('stage') for e in flow['edges'])
        physical, = flow['edges']
        assert physical['target'].startswith('ext:')
        route = {'from': 'a', 'to': 'gateway', 'kind': 'route', 'resolution': 'resolved',
            'route': {'match': None, 'rewrite': None, 'payload_passthrough': True,
                'service_target': {'resolution': resolution, 'service': 'b'}}}
        routed = inputs([route])
        routed['code_flow']['nodes']['gateway']['host'] = 'b'
        _, route_flow = run(**routed)
        assert route_flow['edges'][0]['target'].startswith('ext:')


def test_direct_observed_http_and_logical_receiver_do_not_merge():
    direct = {'from': 'a', 'to': 'b', 'kind': 'http_call', 'resolution': 'resolved',
        'entry_api': {'method': 'POST', 'path': '/in'},
        'target_api': {'method': 'GET', 'path': '/items/{id}'},
        'http_call': {'method': 'GET', 'path': '/items/1'}}
    _, flow = run(**inputs([proxy_edge(), direct]), log_flow={'sade.services': [],
        'sade.calls': [{'from': 'a', 'to': 'b', 'to_type': 'service', 'count': 17}]})
    physical = edge_by_id(flow, 'svc:a->svc:b#http')
    logical, = [e for e in flow['edges'] if e.get('stage') == 'logical_receiver']
    assert physical['observed'] and physical['count'] == 17
    assert not logical['observed'] and logical['count'] == 0
    assert logical['id'] != physical['id']
    assert logical['id'] not in flow['layers']['log']['edges']


def test_logical_receiver_references_follow_multiscan_service_scopes():
    bundles = []
    for number in range(2):
        source = inputs([proxy_edge()])
        source['code_inventory']['scan']['id'] = f'scan-{number}'
        source['code_inventory']['repo']['name'] = f'repo-{number}'
        source['code_flow']['scan']['id'] = f'scan-{number}'
        bundles.append(MappingInputs(f'run-{number}', **source))
    _, flow = build_results(MappingInputs('combined', code_bundles=tuple(bundles)))
    logical = [e for e in flow['edges'] if e.get('stage') == 'logical_receiver']
    assert len(logical) == 2
    assert len({e['target'] for e in logical}) == 2
    assert all(e['apis'][0]['to_api'] for e in logical)


def test_explicit_address_mapping_remains_physical_evidence_without_promoting_a_candidate():
    edge = proxy_edge()
    forwarding = edge['http_call']['forwarding']
    forwarding.update(resolution='candidate', conditions=['network_unverified'])
    forwarding['receiver_candidate'] = forwarding.pop('receiver')
    for address in ('gateway', 'gateway:8000'):
        _, flow = run(**inputs([edge]), settings={'address_services': [{'address': address, 'service': 'b'}]})
        assert not any(e.get('stage') for e in flow['edges'])
        assert flow['edges'][0]['target'] == 'svc:b'


def test_proxy_metadata_does_not_change_an_ordinary_call_sharing_its_address_node():
    ordinary = {'from': 'a', 'to': 'gateway', 'kind': 'http_call', 'resolution': 'resolved',
        'entry_api': {'method': 'POST', 'path': '/in'}, 'http_call': {'method': 'GET', 'path': '/plain'}}
    proxy = proxy_edge()
    forwarding = proxy['http_call']['forwarding']
    forwarding.update(resolution='candidate', conditions=['network_unverified'])
    forwarding['receiver_candidate'] = forwarding.pop('receiver')
    source = inputs([ordinary])
    source['code_flow']['nodes']['gateway']['host'] = 'b'
    _, baseline = run(**source)
    assert baseline['edges'][0]['target'] == 'svc:b'
    source['code_flow']['edges'].append(proxy)
    _, combined = run(**source)
    assert edge_by_id(combined, 'svc:a->svc:b#http')['target'] == 'svc:b'
    assert any(e['target'].startswith('ext:') for e in combined['edges'])
