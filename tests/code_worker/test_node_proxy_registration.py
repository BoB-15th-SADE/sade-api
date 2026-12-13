"""Only supported, actual Express proxy registrations supply forwarding rules."""
import json

from .test_node_scan import _scan


def proxy_registration(source, *, library='express-http-proxy', version='2', extra=None, **kwargs):
    files = {'package.json': json.dumps({'name': 'edge', 'scripts': {'start': 'node app.js'},
             'dependencies': {'express': '4', 'cors': '2', library: version}}),
             'app.js': "const app=require('express')();const proxy=require('express-http-proxy');" + source
                       + "app.get('/health',(req,res)=>res.json({ok:true}));app.listen(8000);",
             **(extra or {})}
    artifacts = _scan(files, **kwargs)
    return artifacts, [e for e in artifacts['code_flow.json']['edges'] if e['kind'] == 'route']


def test_actual_ehp_registration_ignores_target_base_and_is_not_a_business_api():
    artifacts, edges = proxy_registration("app.use(require('cors')());app.use(require('express').json());"
                                         "app.use('/edge',proxy('http://backend:8001/ignored'));")
    edge, = edges
    assert edge['route']['rewrite'] == {'kind': 'replace_prefix', 'from': '/edge', 'to': ''}
    assert not edge['route'].get('conditions')
    assert [a['path'] for a in artifacts['code_inventory.json']['apis']] == ['/health']


def test_hpm_major_two_and_three_keep_their_distinct_mount_semantics():
    for version, rewrite in [('^2.0.0', {'kind': 'replace_prefix', 'from': '/', 'to': '/base/'}),
                             ('^3.0.0', {'kind': 'replace_prefix', 'from': '/edge', 'to': '/base'})]:
        _, edges = proxy_registration("const {createProxyMiddleware}=require('http-proxy-middleware');"
                                       "app.use('/edge',createProxyMiddleware({target:'http://backend:8001/base'}));",
                                       library='http-proxy-middleware', version=version)
        edge, = edges
        assert edge['route']['rewrite'] == rewrite
        assert not edge['route'].get('conditions')


def test_fake_receiver_factory_or_replaced_use_is_not_a_proxy_registration():
    for source in ("const fake={use(){}};fake.use('/edge',proxy('http://backend:8001'));",
                   "app.use('/edge',require('express-http-proxy').helper('http://backend:8001'));",
                   "app.use=()=>{};app.use('/edge',proxy('http://backend:8001'));",
                   "Object.assign(app,{use:()=>{}});app.use('/edge',proxy('http://backend:8001'));",
                   "let changed=proxy;changed=()=>{};app.use('/edge',changed('http://backend:8001'));"):
        _, edges = proxy_registration(source)
        assert not edges or all(e['route'].get('conditions') for e in edges)


def test_unselected_startup_cannot_supply_an_unconditional_proxy_rule():
    extra = {'package.json': json.dumps({'name': 'edge', 'scripts': {'start': 'node app.js', 'dev': 'node dev.js'},
                                         'dependencies': {'express': '4', 'express-http-proxy': '2'}}),
             'dev.js': "const app=require('express')();app.get('/dev',(q,s)=>s.json({}));app.listen(8000);"}
    _, edges = proxy_registration("app.use('/old',proxy('http://backend:8001'));", extra=extra,
                                  profiles={'edge': ['dev']})
    assert not edges or all(e['route'].get('conditions') for e in edges)


def test_unsupported_mount_options_and_version_are_not_guessed():
    for source, library, version in (
        ("const mount=process.env.MOUNT;app.use(mount,proxy('http://backend:8001'));", 'express-http-proxy', '2'),
        ("app.use('/edge',proxy('http://backend:8001',{proxyReqOptDecorator:change}));", 'express-http-proxy', '2'),
        ("const {createProxyMiddleware}=require('http-proxy-middleware');app.use('/edge',createProxyMiddleware({target:'http://backend:8001'}));", 'http-proxy-middleware', '>=2'),
        ("const {createProxyMiddleware}=require('http-proxy-middleware');app.use('/edge',createProxyMiddleware({target:'http://backend:8001',ignorePath:true}));", 'http-proxy-middleware', '3'),
        ("const {createProxyMiddleware}=require('http-proxy-middleware');app.use('/edge',createProxyMiddleware({target:'http://backend:8001',pathRewrite:{'^/edge':'http://secretuser:secretpass@other'}}));", 'http-proxy-middleware', '2')):
        artifacts, edges = proxy_registration(source, library=library, version=version)
        assert not edges or all(e['route'].get('conditions') for e in edges)
        flow = artifacts['code_flow.json']
        assert 'secretuser' not in json.dumps([flow['edges'], flow.get('routing')])
        assert 'secretpass' not in json.dumps([flow['edges'], flow.get('routing')])


def test_opaque_preceding_middleware_keeps_forwarding_conditional():
    for middleware in ("app.use(require('vendor')());",
                       "const e=require('express');e.json=require('vendor').rewrite;app.use(e.json());"):
        _, edges = proxy_registration(middleware + "app.use('/edge',proxy('http://backend:8001'));")
        edge, = edges
        assert edge['route'].get('conditions')


def test_preceding_business_route_overlap_is_not_assumed_to_forward():
    for path, conditional in (('/edge/items', True), ('/EDGE/items', True), ('/health', False)):
        _, edges = proxy_registration(f"app.get({json.dumps(path)},(req,res)=>res.json({{}}));"
                                      "app.use('/edge',proxy('http://backend:8001'));")
        edge, = edges
        assert bool(edge['route'].get('conditions')) is conditional


def test_mutated_proxy_factory_namespace_is_not_forwarding_proof():
    _, edges = proxy_registration("const hpm=require('http-proxy-middleware');"
                                  "hpm.createProxyMiddleware=()=>{};"
                                  "app.use('/edge',hpm.createProxyMiddleware({target:'http://backend:8001'}));",
                                  library='http-proxy-middleware', version='3')
    assert not edges or all(e['route'].get('conditions') for e in edges)


def test_fixed_hpm_rewrite_preserves_replacement_slashes():
    for replacement in ('/v2/', '/'):
        _, edges = proxy_registration("const {createProxyMiddleware}=require('http-proxy-middleware');"
            "app.use('/edge',createProxyMiddleware({target:'http://backend:8001',"
            "pathRewrite:{'^/edge/':" + json.dumps(replacement) + "}}));",
            library='http-proxy-middleware', version='2')
        edge, = edges
        assert edge['route']['rewrite'] == {
            'kind': 'replace_prefix', 'from': '/edge/', 'to': replacement}


def test_reassigned_startup_declaration_is_not_an_unconditional_registration():
    _, edges = proxy_registration("function start(){app.use('/edge',proxy('http://backend:8001'));}"
                                  "start=()=>{};start();")
    assert not edges or all(edge['route'].get('conditions') for edge in edges)


def test_external_namespace_mutators_cannot_establish_native_registration():
    for source, library, version in (
        ("Object.defineProperty(app,'use',{value:()=>{}});app.use('/edge',proxy('http://backend:8001'));",
         'express-http-proxy', '2'),
        ("const hpm=require('http-proxy-middleware');Object.defineProperty(hpm,'createProxyMiddleware',{value:()=>{}});"
         "app.use('/edge',hpm.createProxyMiddleware({target:'http://backend:8001'}));", 'http-proxy-middleware', '3'),
        ("require('other').configure(app);app.use('/edge',proxy('http://backend:8001'));", 'express-http-proxy', '2'),
    ):
        _, edges = proxy_registration(source, library=library, version=version)
        assert not edges or all(edge['route'].get('conditions') for edge in edges)
