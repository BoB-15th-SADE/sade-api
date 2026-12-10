"""Listen declarations suggest a local proxy target without proving a shared runtime."""

import json

import pytest

from sade_code_worker.analysis.sensitive.validation import validate_bundle

from .test_node_scan import _scan


def application(name, source, *, manifest=None):
    return {f'{name}/package.json': json.dumps(manifest or {
        'name': name, 'scripts': {'start': 'node app.js'},
        'dependencies': {'express': '4', 'express-http-proxy': '2', 'dotenv': '16'},
    }), f'{name}/app.js': "const app=require('express')();" + source}


def proxy_services(listener='app.listen(8001);', *, target='http://localhost:8001', extra=None, **kwargs):
    files = {
        **application('gateway', "const proxy=require('express-http-proxy');"
                      f"app.use('/backend',proxy({json.dumps(target)}));"
                      "app.get('/health',(req,res)=>res.json({ok:true}));app.listen(8000);"),
        **application('backend', "app.get('/items',(req,res)=>res.json({ok:true}));" + listener),
        **(extra or {}),
    }
    artifacts = _scan(files, **kwargs)
    validate_bundle({'inventory': artifacts['code_inventory.json'], 'flow': artifacts['code_flow.json'],
                     'openapi': {name[8:-5]: doc for name, doc in artifacts.items() if name.startswith('OpenAPI/')}})
    flow = artifacts['code_flow.json']
    edge, = [e for e in flow['edges'] if e['kind'] == 'route']
    return artifacts, edge


def test_local_listen_port_is_a_conditional_service_candidate_not_a_transport_rewrite():
    artifacts, edge = proxy_services()
    target = edge['route']['service_target']
    assert target['resolution'] == 'candidate'
    assert target['service'] == 'backend'
    assert target['basis'] == 'listen_port'
    assert target['conditions'] == ['shared_runtime_network_unverified']
    assert {'file': 'backend/app.js', 'line': 1} in target['evidence']
    assert artifacts['code_flow.json']['nodes'][edge['to']]['host'] == 'localhost'
    assert 'target_api' not in edge
    _, bound = proxy_services("app.listen(8001,'127.0.0.1',()=>{});", target='http://127.0.0.1:8001')
    assert bound['route']['service_target']['service'] == 'backend'


@pytest.mark.parametrize('listener', [
    'app.listen(process.env.UNKNOWN_PORT);',
    'app.listen(8001,process.env.UNKNOWN_HOST);',
    'if(runtimeFlag){app.listen(8001);}',
    "const fake={listen(){}};fake.listen(8001);",
    "app.listen=require('vendor').start;app.listen(8001);",
])
def test_unproven_listener_does_not_select_a_service(listener):
    _, edge = proxy_services(listener)
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']


def test_duplicate_local_ports_preserve_ambiguity():
    _, edge = proxy_services(extra=application('other',
        "app.get('/other',(req,res)=>res.json({ok:true}));app.listen(8001);"))
    target = edge['route']['service_target']
    assert target['resolution'] == 'unresolved'
    assert target['candidates'] == ['backend', 'other']
    assert 'service' not in target


def test_selected_dev_startup_supplies_port_without_using_the_unused_entry():
    extra = application('backend', 'app.listen(9999);', manifest={
        'name': 'backend', 'main': 'app.js',
        'scripts': {'start': 'node app.js', 'dev': 'NODE_ENV=dev node src/server.js'},
        'dependencies': {'express': '4', 'dotenv': '16'},
    })
    extra.update({'backend/src/server.js': "require('dotenv').config({path:'.env.dev'});"
                  "const app=require('express')();app.get('/items',(req,res)=>res.json({ok:true}));"
                  "app.listen(process.env.PORT);", 'backend/.env.dev': 'PORT=8001\n'})
    _, edge = proxy_services(extra=extra, profiles={'backend': ['dev']})
    assert edge['route']['service_target']['service'] == 'backend'
    assert edge['route']['service_target']['evidence'] == [{'file': 'backend/src/server.js', 'line': 1}]
    _, wrong = proxy_services(target='http://localhost:9999', extra=extra, profiles={'backend': ['dev']})
    assert wrong['route']['service_target']['resolution'] == 'unresolved'


def test_compose_containers_do_not_share_localhost():
    _, edge = proxy_services(extra={'compose.yml': '''services:
  gateway:
    build: ./gateway
  backend:
    build: ./backend
    ports: ["8001:8001"]
'''})
    assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_named_host_is_not_a_service_or_exposure_proof():
    artifacts, edge = proxy_services(target='http://backend:8001')
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']
    api, = [api for api in artifacts['code_inventory.json']['apis'] if api['service']['name'] == 'backend']
    assert not api.get('exposure', {}).get('urls')


def test_only_explicit_top_level_straight_line_listen_is_a_candidate():
    for listener in ('runtimeFlag && app.listen(8001);',
                     'runtimeFlag ? app.listen(8001) : null;',
                     'while(runtimeFlag){app.listen(8001);break;}',
                     'function start(){if(runtimeFlag)return;app.listen(8001);}start();',
                     "if(runtimeFlag){throw Error('stop');}app.listen(8001);"):
        _, edge = proxy_services(listener)
        assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_object_assign_listen_replacement_is_not_a_native_listener():
    _, edge = proxy_services('Object.assign(app,{listen:()=>{}});app.listen(8001);')
    assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_explicit_star_hostname_does_not_mean_the_default_bind():
    _, edge = proxy_services("app.listen(8001,'*');")
    assert edge['route']['service_target']['resolution'] == 'unresolved'


def test_oversized_numeric_port_string_does_not_abort_the_scan():
    _, edge = proxy_services('app.listen(' + json.dumps('9' * 5000) + ');')
    assert edge['route']['service_target']['resolution'] == 'unresolved'
