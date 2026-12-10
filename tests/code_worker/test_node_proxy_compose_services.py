"""A proxy service is confirmed only by a shared Compose network and actual listen evidence."""

import yaml

from .test_node_proxy_services import application, proxy_services


def deployment(*, gateway_network='shared', backend_network='shared', alias=None):
    backend = {'build': './backend', 'environment': {'OTEL_SERVICE_NAME': 'records'},
               'networks': {backend_network: {'aliases': [alias]} if alias else {}}}
    return {'compose.yml': yaml.safe_dump({'services': {
        'edge': {'build': './gateway', 'networks': [gateway_network]},
        'backend-host': backend,
    }, 'networks': {gateway_network: {}, backend_network: {}}}, sort_keys=False)}


def test_shared_compose_network_and_unpublished_listener_confirm_the_logical_service():
    extra = deployment()
    extra['other/compose.yml'] = 'services:\n  unrelated:\n    extends: {file: base.yml, service: base}\n'
    artifacts, edge = proxy_services(target='http://backend-host:8001', extra=extra)
    target = edge['route']['service_target']
    assert target['resolution'] == 'resolved'
    assert target['service'] == 'records'
    assert target['basis'] == 'compose_network'
    assert not target.get('conditions')
    assert {'compose.yml', 'backend/app.js'} <= {e['file'] for e in target['evidence']}
    endpoint = artifacts['code_flow.json']['nodes'][edge['to']]
    assert (endpoint['kind'], endpoint['host'], endpoint['port']) == ('http_endpoint', 'backend-host', 8001)
    assert 'target_api' not in edge


def test_full_network_alias_is_resolved_to_the_actual_service_name():
    _, edge = proxy_services(target='http://records.internal:8001',
                             extra=deployment(alias='records.internal'))
    assert edge['route']['service_target']['resolution'] == 'resolved'
    assert edge['route']['service_target']['service'] == 'records'


def test_disconnected_compose_networks_do_not_confirm_a_matching_host_and_port():
    _, edge = proxy_services(target='http://backend-host:8001',
                             extra=deployment(gateway_network='front', backend_network='back'))
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']


def test_compose_port_hints_do_not_replace_actual_compatible_listen_evidence():
    extra = deployment()
    doc = yaml.safe_load(extra['compose.yml'])
    doc['services']['backend-host']['ports'] = ['8001:8001']
    extra['compose.yml'] = yaml.safe_dump(doc, sort_keys=False)
    for listener in ('app.listen(9000);', 'app.listen(process.env.UNKNOWN_PORT);',
                     "app.listen(8001,'127.0.0.1');"):
        _, edge = proxy_services(listener, target='http://backend-host:8001', extra=extra)
        assert edge['route']['service_target']['resolution'] == 'unresolved'
        assert 'service' not in edge['route']['service_target']
    _, secure = proxy_services(target='https://backend-host:8001', extra=extra)
    assert secure['route']['service_target']['resolution'] == 'unresolved'


def test_duplicate_compose_network_aliases_preserve_destination_ambiguity():
    extra = deployment(alias='shared-backend')
    doc = yaml.safe_load(extra['compose.yml'])
    doc['services']['other-host'] = {'build': './other', 'networks': {'shared': {'aliases': ['shared-backend']}}}
    extra['compose.yml'] = yaml.safe_dump(doc, sort_keys=False)
    extra.update(application('other', 'app.get("/health",(req,res)=>res.json({ok:true}));app.listen(8001);'))
    _, edge = proxy_services(target='http://shared-backend:8001', extra=extra)
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']


def test_identically_named_networks_in_separate_compose_files_do_not_link():
    extra = {
        'a/compose.yml': 'services:\n  edge:\n    build: ../gateway\n    networks: [shared]\nnetworks:\n  shared: {}\n',
        'b/compose.yml': 'services:\n  backend-host:\n    build: ../backend\n    networks: [shared]\nnetworks:\n  shared: {}\n',
    }
    _, edge = proxy_services(target='http://backend-host:8001', extra=extra)
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']


def test_unmodelled_compose_network_declarations_do_not_prove_dns_reachability():
    for setting in ({'network_mode': 'host'}, {'network_mode': 'none'},
                    {'extends': {'file': 'base.yml', 'service': 'base'}}):
        extra = deployment()
        doc = yaml.safe_load(extra['compose.yml'])
        for service in doc['services'].values():
            service.pop('networks')
            service.update(setting)
        extra['compose.yml'] = yaml.safe_dump(doc, sort_keys=False)
        _, edge = proxy_services(target='http://backend-host:8001', extra=extra)
        assert edge['route']['service_target']['resolution'] == 'unresolved'
        assert 'service' not in edge['route']['service_target']


def test_compose_aliases_do_not_override_localhost_or_literal_ip_destinations():
    for host in ('localhost', 'localhost.', '192.0.2.7'):
        _, edge = proxy_services(target=f'http://{host}:8001', extra=deployment(alias=host))
        assert edge['route']['service_target']['resolution'] == 'unresolved'
        assert 'service' not in edge['route']['service_target']


def test_caller_extra_hosts_override_only_blocks_the_affected_proxy_host():
    for hosts, resolution in ((['other-host:192.0.2.77'], 'resolved'),
                              (['backend-host:192.0.2.77'], 'unresolved'),
                              ({'backend-host': '192.0.2.77'}, 'unresolved')):
        extra = deployment()
        doc = yaml.safe_load(extra['compose.yml'])
        doc['services']['edge']['extra_hosts'] = hosts
        extra['compose.yml'] = yaml.safe_dump(doc, sort_keys=False)
        _, edge = proxy_services(target='http://backend-host:8001', extra=extra)
        assert edge['route']['service_target']['resolution'] == resolution


def test_deployment_startup_overrides_do_not_borrow_package_startup():
    extra = deployment()
    extra['backend/Dockerfile'] = 'FROM node:20\nCMD ["node","sleep.js"]\n'
    extra['backend/sleep.js'] = 'setInterval(()=>{},1000);'
    _, edge = proxy_services(target='http://backend-host:8001', extra=extra)
    assert edge['route']['service_target']['resolution'] == 'unresolved'
    assert 'service' not in edge['route']['service_target']
    for service, key in (('backend-host', 'command'), ('backend-host', 'entrypoint'), ('edge', 'command')):
        extra = deployment()
        doc = yaml.safe_load(extra['compose.yml'])
        doc['services'][service][key] = ['node', 'sleep.js']
        extra['compose.yml'] = yaml.safe_dump(doc, sort_keys=False)
        extra['backend/sleep.js'] = 'setInterval(()=>{},1000);'
        extra['gateway/sleep.js'] = 'setInterval(()=>{},1000);'
        _, edge = proxy_services(target='http://backend-host:8001', extra=extra)
        assert edge['route']['service_target']['resolution'] == 'unresolved'
        assert 'service' not in edge['route']['service_target']
