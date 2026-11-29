"""QA 2026-10-19 Node.js findings (N4-N20, C15, source encoding): synthetic regression fixtures only."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter  # noqa: E402
from cli_helpers.export import export_services  # noqa: E402
from cli_helpers.complete import complete_spec  # noqa: E402
from openapi_spec_validator import validate  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'v073' / 'node'
_CACHE = {}


def scan(name, config=None):
    key = (name, repr(sorted((config or {}).items())))
    if key not in _CACHE:
        _CACHE[key] = NodeAdapter(FIXTURES / name, config).scan()
    return _CACHE[key]


def ops(report):
    return {(o['method'], o['path']): o for o in report['operations']}


def codes(items):
    return {d['code'] for d in items}


def resolve(report, schema):
    seen = 0
    while isinstance(schema, dict) and '$ref' in schema and seen < 10:
        schema = report['components'][schema['$ref'].rsplit('/', 1)[-1]]
        seen += 1
    return schema


def analysis_errors(report):
    found = [d for d in report['diagnostics'] if d['code'] in ('ANALYSIS_ERROR', 'ANALYSIS_RECURSION_LIMIT', 'ANALYSIS_BUDGET_EXCEEDED')]
    return found + [d for o in report['operations'] for d in o['diagnostics'] if d['code'].startswith('ANALYSIS_')]


class Fixtures(unittest.TestCase):
    def test_every_fixture_exports_valid_openapi_without_analysis_errors(self):
        for name in sorted(p.name for p in FIXTURES.iterdir() if p.is_dir()):
            with self.subTest(fixture=name):
                report = scan(name)
                self.assertEqual(analysis_errors(report), [])
                for spec in export_services(report).values():
                    validate(spec)
                    validate(complete_spec(spec))


class SourceEncoding(unittest.TestCase):
    def test_cp949_source_is_converted_and_reported(self):
        report = scan('encoding_cp949')
        self.assertIn(('GET', '/회원/목록'), ops(report))
        diag = [d for d in report['diagnostics'] if d['code'] == 'SOURCE_ENCODING_CONVERTED']
        self.assertEqual([(d['file'], d['encoding']) for d in diag], [('src/app.js', 'cp949')])

    def test_manifest_hashes_the_original_bytes(self):
        report = scan('encoding_cp949')
        raw = (FIXTURES / 'encoding_cp949' / 'src' / 'app.js').read_bytes()
        self.assertEqual(report['input_manifest']['src/app.js'], hashlib.sha256(raw).hexdigest())

    def test_forced_source_encoding(self):
        report = scan('encoding_cp949', {'source_encoding': 'cp949'})
        self.assertIn(('GET', '/회원/목록'), ops(report))
        self.assertNotIn('SOURCE_ENCODING_UNKNOWN', codes(report['diagnostics']))


class NestInheritance(unittest.TestCase):          # N4
    def setUp(self):
        self.report = scan('nest_inherit')
        self.ops = ops(self.report)

    def test_generic_base_routes_are_inherited(self):
        for key in (('GET', '/tags'), ('GET', '/tags/{id}'), ('DELETE', '/tags/{id}'), ('GET', '/tags/popular')):
            self.assertIn(key, self.ops)
        op = self.ops[('GET', '/tags')]
        self.assertEqual(op['nest']['inherited_from'], 'BaseCrudController')
        self.assertEqual(op['source']['file'], 'src/common/base.controller.ts')
        self.assertIn('NEST_INHERITED_ROUTE', codes(op['diagnostics']))
        self.assertEqual(op['handler'], 'src/tags/tags.controller.TagsController.findAll')

    def test_generic_type_argument_binds_t(self):
        schema = self.ops[('GET', '/tags')]['responses']['200'][0]['schema']
        self.assertEqual(schema, {'type': 'array', 'items': {'$ref': '#/components/schemas/Tag'}})
        self.assertEqual(self.ops[('GET', '/tags/{id}')]['responses']['200'][0]['schema'], {'$ref': '#/components/schemas/Tag'})

    def test_plain_extends_and_override_without_decorator_hides_route(self):
        self.assertIn(('GET', '/x/ping'), self.ops)
        self.assertIn(('GET', '/x/own'), self.ops)
        self.assertNotIn(('GET', '/x/hidden'), self.ops)

    def test_mixin_factories(self):
        self.assertIn(('POST', '/labels'), self.ops)
        self.assertIn(('GET', '/labels/count'), self.ops)
        for key in (('GET', '/clock/time'), ('GET', '/clock/ping'), ('GET', '/clock/hidden')):
            self.assertIn(key, self.ops)

    def test_unresolvable_base_is_reported(self):
        self.assertIn(('GET', '/ext/mine'), self.ops)
        reasons = [u['reason'] for u in self.report['unresolved_routes']]
        self.assertTrue(any('ExternalBase' in r and 'some-shared-lib' in r for r in reasons), reasons)
        self.assertEqual(self.report['coverage']['status'], 'incomplete')


class NestComposedDecorators(unittest.TestCase):    # N5
    def setUp(self):
        self.report = scan('nest_composed')
        self.ops = ops(self.report)

    def test_apply_decorators_routes(self):
        self.assertEqual(set(self.ops), {('GET', '/notes/custom'), ('GET', '/notes'), ('POST', '/notes/{id}/archive'), ('GET', '/notes/secret')})
        op = self.ops[('GET', '/notes/custom')]
        self.assertEqual(op['nest']['composed_decorator'], 'GetList')
        self.assertIn('NEST_COMPOSED_DECORATOR', codes(op['diagnostics']))

    def test_composed_http_code_and_guards(self):
        self.assertEqual(set(self.ops[('POST', '/notes/{id}/archive')]['responses']), {'202'})
        secret = self.ops[('GET', '/notes/secret')]
        self.assertTrue(secret['access']['authentication_declared'])
        self.assertEqual(secret['security_requirements'], ['bearerAuth'])


class NestMappedTypeAlias(unittest.TestCase):       # N14, N20 (@Header media)
    def test_renamed_mapped_type_helpers(self):
        report = scan('nest_mapped_alias')
        body = resolve(report, ops(report)[('PATCH', '/users')]['request_schema'])
        self.assertEqual(sorted(body['properties']), ['email', 'name'])
        self.assertFalse(body.get('required'))

    def test_explicit_content_type_kept_for_binary_response(self):
        report = scan('nest_mapped_alias')
        self.assertEqual([i['media_type'] for i in ops(report)[('GET', '/files/report')]['responses']['200']], ['application/pdf'])


class NextAppRouter(unittest.TestCase):             # N6, N8, N10, N16
    def setUp(self):
        self.report = scan('next_app')
        self.ops = ops(self.report)

    def test_base_path_prefixes_every_route(self):
        self.assertTrue(all(p.startswith('/shop/') for _, p in self.ops))
        op = self.ops[('GET', '/shop/api/{team-slug}/members')]
        self.assertEqual(op['next_base_path']['value'], '/shop')
        self.assertEqual(op['raw_path'], '/shop/api/[team-slug]/members')

    def test_library_handlers_are_listed_with_unknown_body(self):
        for key in (('GET', '/shop/api/auth/{nextauth}'), ('POST', '/shop/api/auth/{nextauth}'), ('GET', '/shop/api/w3'), ('POST', '/shop/api/w3')):
            op = self.ops[key]
            self.assertIn('NEXT_HANDLER_OPAQUE', codes(op['diagnostics']))
            self.assertEqual(op['responses'], {})
        self.assertIn('next-auth', [d for d in self.ops[('GET', '/shop/api/auth/{nextauth}')]['diagnostics']
                                    if d['code'] == 'NEXT_HANDLER_OPAQUE'][0]['message'])

    def test_wrapped_handlers(self):
        w2 = self.ops[('POST', '/shop/api/w2')]
        self.assertEqual(set(w2['responses']), {'201'})
        self.assertTrue(w2['access']['authentication_declared'])
        w1 = self.ops[('GET', '/shop/api/w1')]
        self.assertEqual(set(w1['responses']), {'200', '401'})
        self.assertEqual(w1['responses']['401'][0].get('reachability'), 'possible')
        self.assertEqual(w1['handler_wrappers'], ['withAuth (wrapper closure)'])

    def test_hyphenated_dynamic_segment(self):
        op = self.ops[('GET', '/shop/api/{team-slug}/members')]
        self.assertEqual([(p['in'], p['name']) for p in op['parameters']], [('path', 'team-slug')])

    def test_request_bodies(self):
        upload = self.ops[('POST', '/shop/api/upload')]['request_bodies']['multipart/form-data']
        self.assertEqual(upload['properties']['file']['format'], 'binary')
        self.assertEqual(upload['properties']['note']['type'], 'string')
        put = self.ops[('PUT', '/shop/api/items')]['request_bodies']['application/json']
        self.assertEqual(put['required'], ['name'])
        self.assertEqual(put['properties']['price']['type'], 'number')
        post = self.ops[('POST', '/shop/api/items')]['request_bodies']['application/json']
        self.assertEqual(sorted(post['properties']), ['body', 'title'])


class NextBasePathConfig(unittest.TestCase):       # N8
    def test_environment_default(self):
        report = scan('next_env_base')
        self.assertEqual({p for _, p in ops(report)}, {'/docs/api/ping'})
        self.assertIn('NEXT_BASE_PATH_FROM_ENV_DEFAULT', codes(report['diagnostics']))
        self.assertIn('next.config.js', report['input_manifest'])

    def test_dynamic_base_path_is_reported(self):
        report = scan('next_dyn_base')
        self.assertEqual({p for _, p in ops(report)}, {'/api/ping'})
        self.assertIn('NEXT_BASE_PATH_DYNAMIC', codes(report['diagnostics']))


class NextPagesApi(unittest.TestCase):              # N7, N10, N18, N6 (pages)
    def setUp(self):
        self.report = scan('next_pages')
        self.ops = ops(self.report)

    def test_if_else_on_method(self):
        get, post = self.ops[('GET', '/api/hello')], self.ops[('POST', '/api/hello')]
        self.assertIn('METHOD_FROM_ELSE_BRANCH', codes(get['diagnostics']))
        self.assertEqual(get['request_bodies'], {})
        self.assertIn('application/json', post['request_bodies'])
        self.assertNotIn('SHARED_HANDLER_BODY', codes(get['diagnostics']) | codes(post['diagnostics']))

    def test_code_after_returning_method_branch_serves_other_methods(self):
        get, post = self.ops[('GET', '/api/implicit')], self.ops[('POST', '/api/implicit')]
        self.assertIn('METHOD_FROM_ELSE_BRANCH', codes(get['diagnostics']))
        self.assertEqual((set(get['responses']), set(post['responses'])), ({'200'}, {'201'}))
        self.assertEqual(get['request_bodies'], {})

    def test_switch_on_destructured_method(self):
        self.assertEqual({k for k in self.ops if k[1] == '/api/posts'}, {('GET', '/api/posts'), ('POST', '/api/posts'), ('PUT', '/api/posts')})
        get = self.ops[('GET', '/api/posts')]
        self.assertEqual(set(get['responses']), {'200'})
        self.assertEqual([p['name'] for p in get['parameters']], ['page'])
        self.assertEqual(set(self.ops[('PUT', '/api/posts')]['responses']), {'201', '422'})

    def test_includes_guard_and_path_param_not_repeated_in_query(self):
        for m in ('GET', 'HEAD'):
            op = self.ops[(m, '/api/posts/{pid}/comments')]
            self.assertEqual([(p['in'], p['name']) for p in op['parameters']], [('path', 'pid')])
        self.assertEqual([(p['in'], p['name']) for p in self.ops[('GET', '/api/{user-id}')]['parameters']], [('path', 'user-id')])

    def test_library_and_next_connect_handlers(self):
        auth = self.ops[('*', '/api/auth/{nextauth}')]
        self.assertIn('NEXT_HANDLER_OPAQUE', codes(auth['diagnostics']))
        self.assertIn(('GET', '/api/v2/items'), self.ops)
        self.assertEqual(set(self.ops[('POST', '/api/v2/items')]['responses']), {'201'})
        self.assertEqual(self.report['unresolved_routes'], [])

    def test_underscore_files(self):
        self.assertFalse(any('_middleware' in p for _, p in self.ops))
        self.assertIn('NEXT_UNDERSCORE_FILE', codes(self.ops[('*', '/api/old/_utils')]['diagnostics']))


class ExpressFixes(unittest.TestCase):
    def setUp(self):
        self.report = scan('express_misc')
        self.ops = ops(self.report)

    def test_cjs_exports_default_router(self):                      # N9
        self.assertIn(('GET', '/r2/two'), self.ops)
        self.assertIn(('GET', '/r3/two'), self.ops)
        self.assertNotIn(('GET', '/two'), self.ops)

    def test_middleware_array_keeps_role_and_names(self):          # N12
        op = self.ops[('POST', '/combo')]
        self.assertEqual(op['access']['requirements'], ['editor'])
        self.assertTrue(op['access']['authorization_declared'])
        names = [w['name'] for w in op['access']['wrappers']]
        self.assertEqual(names, ['verifyToken', "requireRole('editor')"])

    def test_session_login_is_cookie_auth(self):                  # N13
        op = self.ops[('GET', '/account')]
        self.assertEqual(op['security_requirements'], ['sessionCookie'])
        self.assertEqual(self.report['security_schemes']['express-misc']['sessionCookie']['in'], 'cookie')

    def test_error_status_getter(self):                           # N15
        self.assertEqual(set(self.ops[('POST', '/bad')]['responses']), {'422'})

    def test_plain_to_instance_body(self):                        # N17
        self.assertEqual(self.ops[('POST', '/signup')]['request_schema'], {'$ref': '#/components/schemas/SignupDto'})

    def test_response_and_request_media_types(self):              # N19
        self.assertEqual([i['media_type'] for i in self.ops[('GET', '/csv')]['responses']['200']], ['text/csv'])
        manual = self.ops[('GET', '/manual')]['responses']['200']
        self.assertEqual([i['media_type'] for i in manual], ['application/json'])
        self.assertEqual(sorted(manual[0]['schema']['properties']), ['m'])
        self.assertEqual(list(self.ops[('PUT', '/raw')]['request_bodies']), ['text/plain'])

    def test_nested_body_fields(self):                            # N20
        user = self.ops[('POST', '/profiles')]['request_schema']['properties']['user']
        self.assertEqual(sorted(user['properties']), ['address', 'name'])
        self.assertEqual(sorted(user['properties']['address']['properties']), ['city'])

    def test_spa_fallback_is_not_an_api(self):                    # C15
        self.assertFalse(any('{' in p and 'wildcard' in p for _, p in self.ops))
        diag = [d for d in self.report['diagnostics'] if d['code'] == 'SPA_FALLBACK_ROUTE']
        self.assertEqual([(d['file'], d['path']) for d in diag], [('src/app.js', '/*')])

    def test_next_custom_server_fallback(self):                   # C15 (custom server)
        report = scan('next_custom_server')
        self.assertEqual(set(ops(report)), {('GET', '/healthz'), ('GET', '/api/me')})
        self.assertIn('NEXT_CUSTOM_SERVER_FALLBACK', codes(report['diagnostics']))


class RoutingControllers(unittest.TestCase):       # N11
    def test_plain_routes_listed_controllers_warned(self):
        report = scan('routing_controllers')
        self.assertEqual(set(ops(report)), {('GET', '/plain')})
        diag = [d for d in report['diagnostics'] if d['code'] == 'FRAMEWORK_NOT_MODELLED']
        self.assertEqual([d['framework'] for d in diag], ['routing-controllers'])
        self.assertIn('createExpressServer', diag[0]['message'])
        self.assertEqual(report['coverage']['status'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
