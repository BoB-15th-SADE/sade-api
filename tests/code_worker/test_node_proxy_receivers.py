"""Concrete HTTP calls retain transport and separately identify proxy receivers."""

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle
from .test_node_scan import _scan
from .test_node_proxy_services import application


def receiver_scan(*, compose=True, path='/edge/app-events', method='post', backend=None, gateway=None, extra=None):
    host = 'gateway' if compose else 'localhost'
    target = 'backend' if compose else 'localhost'
    files = {
        **application('sender', "const axios=require('axios');app.get('/send',async(q,s)=>{await axios."
                      + method + "('http://" + host + ":8000" + path + "');s.json({ok:true})});app.listen(7000);"),
        **application('gateway', gateway or "app.use('/edge',require('express-http-proxy')('http://" + target
                      + ":8001'));app.get('/health',(q,s)=>s.json({}));app.listen(8000);"),
        **application('backend', backend or "app.use('/app-events',(q,s)=>s.json({ok:true}));app.listen(8001);"),
        **(extra or {}),
    }
    if compose:
        files['compose.yml'] = 'services:\n  sender:\n    build: ./sender\n  gateway:\n    build: ./gateway\n  backend:\n    build: ./backend\n'
    a = _scan(files)
    validate_bundle({'inventory': a['code_inventory.json'], 'flow': a['code_flow.json'],
                     'openapi': {n[8:-5]: d for n,d in a.items() if n.startswith('OpenAPI/')}}, diagnostics=[])
    e, = [e for e in a['code_flow.json']['edges'] if e['kind']=='http_call']
    return a, e


def test_confirmed_proxy_receiver_preserves_the_physical_request():
    artifacts, edge = receiver_scan(path='/edge/app-events/child')
    out = edge['http_call']['forwarding']
    assert out['resolution']=='resolved'
    assert out['service']=='backend'
    assert out['receiver']=={'method':'*','path':'/app-events'}
    assert out['path']=='/app-events/child'
    assert edge['http_call']['path']=='/edge/app-events/child'
    assert edge['http_call']['transport']=={'scheme':'http','host':'gateway','port':8000}
    assert 'target_api' not in edge
    out['receiver']['path']='/missing'
    with pytest.raises(ValueError, match='Logical receiver API reference'):
        validate_bundle({'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
                         'openapi': {n[8:-5]: d for n,d in artifacts.items() if n.startswith('OpenAPI/')}}, diagnostics=[])


def test_proxy_receiver_diagnostics_have_locations_accepted_by_strict_consumers():
    artifacts, edge = receiver_scan(path='/edge/app-events/child')
    bundle = {'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
              'openapi': {n[8:-5]: d for n,d in artifacts.items() if n.startswith('OpenAPI/')}}
    validate_bundle(bundle)
    issue, = [issue for issue in bundle['flow']['scan']['issues'] if issue['code'] == 'TARGET_API_UNRESOLVED']
    assert issue['at'] == '/edges/' + str(bundle['flow']['edges'].index(edge)) + '/http_call/forwarding'
    assert 'target_api' not in edge
    assert edge['http_call']['forwarding']['resolution'] == 'resolved'


def test_localhost_receiver_remains_an_explicit_network_candidate():
    _, edge = receiver_scan(compose=False)
    out=edge['http_call']['forwarding']
    assert out['resolution']=='candidate'
    assert out['receiver_candidate']=={'method':'*','path':'/app-events'}
    assert 'receiver' not in out
    assert out['conditions']


def test_receiver_prefix_boundary_and_method_are_not_guessed():
    for path, backend in [('/edge/app-events-extra',None),
                          ('/edge/app-events',"app.get('/app-events',(q,s)=>s.json({}));app.listen(8001);")]:
        _, edge=receiver_scan(path=path,backend=backend)
        assert edge['http_call']['forwarding']['resolution']=='unresolved'


def test_proxy_cycle_does_not_select_a_receiver():
    _, edge=receiver_scan(gateway="app.use('/',require('express-http-proxy')('http://gateway:8000'));app.listen(8000);",
                         path='/edge')
    assert edge['http_call']['forwarding']['resolution']=='unresolved'


def test_other_app_on_a_different_port_cannot_supply_the_receiver():
    for port in ('8002', 'process.env.UNKNOWN'):
        _, edge=receiver_scan(backend="const other=require('express')();other.use('/app-events',(q,s)=>s.json({}));"
                             + f"other.listen({port});app.use('/safe',(q,s)=>s.json({{}}));app.listen(8001);")
        assert edge['http_call']['forwarding']['resolution']=='unresolved'


def test_preceding_business_route_does_not_become_a_backend_receiver():
    _, edge=receiver_scan(gateway="app.post('/edge/app-events',(q,s)=>s.json({}));"
                         "app.use('/edge',require('express-http-proxy')('http://backend:8001'));app.listen(8000);")
    assert edge['http_call']['forwarding']['resolution']=='unresolved'


def test_ambiguous_local_gateway_port_has_no_final_receiver():
    _, edge=receiver_scan(compose=False,extra=application('other',"app.get('/health',(q,s)=>s.json({}));app.listen(8000);"))
    assert edge['http_call']['forwarding']['resolution']=='unresolved'


def test_replaced_receiver_registration_does_not_define_an_endpoint():
    for registration in ('use', 'post'):
        _, edge = receiver_scan(backend=f"app.{registration}=()=>{{}};"
            f"app.{registration}('/app-events',(q,s)=>s.json({{}}));app.listen(8001);")
        assert edge['http_call']['forwarding']['resolution'] == 'unresolved'


def test_opaque_preceding_receiver_middleware_is_not_assumed_to_continue():
    _, edge = receiver_scan(backend="app.use((q,s,n)=>{});"
        "app.use('/app-events',(q,s)=>s.json({ok:true}));app.listen(8001);")
    assert edge['http_call']['forwarding']['resolution'] == 'unresolved'


def test_casefold_overlapping_receivers_are_not_dispatched_by_exact_case():
    for registration in ('post', 'use'):
        _, edge = receiver_scan(backend="app.post('/APP-EVENTS',(q,s)=>s.json({first:true}));"
            f"app.{registration}('/app-events',(q,s)=>s.json({{second:true}}));app.listen(8001);")
        assert edge['http_call']['forwarding']['resolution'] == 'unresolved'
