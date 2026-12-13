"""Proxy transport addresses survive the complete static scan without service guesses."""

import json

import pytest

from .test_node_scan import _scan


def proxy_scan(targets, options=None):
    registrations = '\n'.join(
        f"app.use('/p{i}', proxy({json.dumps(target)}{", " + options if options is not None else ""}));" for i, target in enumerate(targets)
    )
    return _scan({
        'package.json': json.dumps({'name': 'gateway', 'dependencies': {'express': '4', 'express-http-proxy': '2'}}),
        'app.js': "const app=require('express')();const proxy=require('express-http-proxy');\n"
                  + registrations + "\napp.get('/health',(req,res)=>res.json({ok:true}));app.listen(3000);",
    })['code_flow.json']


def routes(flow):
    return sorted((e for e in flow['edges'] if e['kind'] == 'route'),
                  key=lambda e: e['route']['match']['path'])


def test_proxy_endpoints_preserve_addresses_and_ignore_ehp_target_base():
    flow = proxy_scan(['http://localhost:8001', 'http://localhost:8002',
                       'https://orders.example.com:8443/base', 'http://orders.other.com:8443'])
    edges = routes(flow)
    assert len({e['to'] for e in edges}) == 4
    assert [(flow['nodes'][e['to']]['scheme'], flow['nodes'][e['to']]['host'], flow['nodes'][e['to']]['port'])
            for e in edges] == [('http', 'localhost', 8001), ('http', 'localhost', 8002),
                               ('https', 'orders.example.com', 8443), ('http', 'orders.other.com', 8443)]
    assert edges[2]['route']['rewrite'] == {'kind': 'replace_prefix', 'from': '/p2', 'to': ''}


def test_proxy_ipv6_and_scheme_defaults_have_distinct_stable_identities():
    flow = proxy_scan(['http://[::1]:8001', 'http://[::1]:8002', 'https://host', 'https://host:443', 'http://host'])
    edges = routes(flow)
    assert edges[0]['to'] != edges[1]['to']
    assert edges[2]['to'] == edges[3]['to']
    assert edges[2]['to'] != edges[4]['to']
    assert flow['nodes'][edges[0]['to']]['host'] == '::1'
    assert flow['nodes'][edges[2]['to']]['port'] == 443


def test_proxy_url_credentials_are_not_emitted_in_routing_output():
    flow = proxy_scan(['https://secretuser:secretpass@backend:8443/base'])
    edge, = routes(flow)
    assert flow['nodes'][edge['to']]['host'] == 'backend'
    assert 'secretuser' not in json.dumps(flow['routing'])
    assert 'secretpass' not in json.dumps(flow['nodes'])


@pytest.mark.parametrize('target', ['http://secretuser:secretpass@host:invalid',
                                     'http://[::1', 'http://host:0', 'ftp://secretuser:secretpass@host:21'])
def test_invalid_proxy_addresses_are_skipped_without_credentials_or_crashes(target):
    flow = proxy_scan([target])
    assert not routes(flow)
    assert flow['routing']['skipped']
    assert 'secretuser' not in json.dumps(flow['routing'])
    assert 'secretpass' not in json.dumps(flow['routing'])


def test_proxy_https_option_selects_https_and_preserves_explicit_port():
    flow = proxy_scan(['orders.example', 'http://orders.example:8443'], '{https:true}')
    assert [(flow['nodes'][e['to']]['scheme'], flow['nodes'][e['to']]['port']) for e in routes(flow)] == [
        ('https', 443), ('https', 8443)]


def test_proxy_https_url_is_not_downgraded_by_false_or_unknown_option():
    for options in ('{https:false}', '{https:process.env.PROXY_TLS}'):
        flow = proxy_scan(['https://orders.example'], options)
        edge, = routes(flow)
        assert flow['nodes'][edge['to']]['scheme'] == 'https'
        assert flow['nodes'][edge['to']]['port'] == 443


def test_proxy_unknown_https_option_keeps_http_transport_unresolved():
    flow = proxy_scan(['orders.example'], '{https:process.env.PROXY_TLS}')
    assert not routes(flow)
    assert flow['routing']['skipped']


def test_proxy_incomplete_https_options_do_not_guess_http():
    for options in ('{...{https:true}}', '{https:false,...{https:true}}', '{...runtimeOptions}'):
        flow = proxy_scan(['orders.example'], options)
        assert not routes(flow)
        assert flow['routing']['skipped']


def test_selected_proxy_hostname_does_not_establish_a_logical_service_or_exposure():
    artifacts = _scan({
        'gateway/package.json': json.dumps({'name':'gateway','scripts':{'start':'node app.js'},
                                           'dependencies':{'express':'4','express-http-proxy':'2'}}),
        'gateway/app.js': "const app=require('express')();const proxy=require('express-http-proxy');"
                          "app.use('/api',proxy('http://orders:8080'));app.listen(3000);",
        'orders/package.json': json.dumps({'name':'orders','scripts':{'start':'node app.js'},'dependencies':{'express':'4'}}),
        'orders/app.js': "const app=require('express')();app.get('/items',(req,res)=>res.end());app.listen(8080);",
        'docker-compose.yml': "services:\n  gateway:\n    build: ./gateway\n    ports: ['80:3000']\n  orders:\n    build: ./orders\n",
    })
    edge, = routes(artifacts['code_flow.json'])
    assert artifacts['code_flow.json']['nodes'][edge['to']]['kind'] == 'http_endpoint'
    api, = artifacts['code_inventory.json']['apis']
    assert api['exposure']['status'] == 'UNKNOWN'
