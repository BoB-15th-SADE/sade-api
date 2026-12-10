"""v0.7 Node.js adapter (Express / NestJS / Next.js, JavaScript + TypeScript) on synthetic sources only."""
import hashlib
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter  # noqa: E402
from sade_code_worker.scan.node.engine.node_express import express_path, join_path, optional_variants  # noqa: E402
from cli_helpers.export import export_services  # noqa: E402
from cli_helpers.complete import complete_spec  # noqa: E402
from openapi_spec_validator import validate  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'v07' / 'node'
_CACHE = {}


def scan_fixture(name):
    if name not in _CACHE:
        _CACHE[name] = NodeAdapter(FIXTURES / name).scan()
    return _CACHE[name]


def ops_by_key(report):
    return {(o['method'], o['path']): o for o in report['operations']}


def statuses(op):
    return set(op['responses'])


def schema_at(report, schema):
    """Follow a $ref into report components."""
    seen = 0
    while isinstance(schema, dict) and '$ref' in schema and seen < 10:
        schema = report['components'][schema['$ref'].rsplit('/', 1)[-1]]
        seen += 1
    return schema


def first_schema(op, status, media='application/json'):
    items = op['responses'].get(status) or []
    for i in items:
        if i['media_type'] == media and i['schema'] is not None:
            return i['schema']
    return None


def analysis_errors(report):
    found = [d for d in report['diagnostics'] if d['code'] in ('ANALYSIS_ERROR', 'ANALYSIS_RECURSION_LIMIT', 'ANALYSIS_BUDGET_EXCEEDED')]
    return found + [d for o in report['operations'] for d in o['diagnostics'] if d['code'].startswith('ANALYSIS_')]


def validated_specs(report):
    specs = export_services(report)
    out = {}
    for service, spec in specs.items():
        validate(spec)
        full = complete_spec(spec)
        validate(full)
        out[service] = (spec, full)
    return out


class TempRepo(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()

    def write(self, rel, source):
        f = self.repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(textwrap.dedent(source).lstrip('\n'), encoding='utf-8')

    def pkg(self, rel='package.json', name='svc', deps=('express',)):
        self.write(rel, json.dumps({'name': name, 'dependencies': {d: '*' for d in deps}}))

    def scan(self, config=None):
        report = NodeAdapter(self.repo, config).scan()
        validated_specs(report)
        self.assertEqual(analysis_errors(report), [])
        return report

    def routes(self, report, service=None):
        return {(o['method'], o['path']) for o in report['operations'] if service is None or o['service'] == service}


# ---------------------------------------------------------------- Express, JavaScript (CommonJS)
class ExpressCommonJsFixture(unittest.TestCase):
    def setUp(self):
        self.r = scan_fixture('express_shop')
        self.ops = ops_by_key(self.r)

    def test_nested_routers_across_files_with_env_default_prefix(self):
        self.assertEqual(set(self.ops), {
            ('GET', '/api/v1/health'), ('GET', '/api/v1/users'), ('POST', '/api/v1/users'), ('GET', '/api/v1/users/{id}'),
            ('DELETE', '/api/v1/users/{id}'), ('GET', '/api/v1/products'), ('POST', '/api/v1/products'),
            ('GET', '/api/v1/products/{productId}'), ('POST', '/api/v1/products/{productId}/image'),
            ('GET', '/api/v1/products/{productId}/manual')})
        self.assertEqual(self.r['unresolved_routes'], [])
        self.assertEqual({o['service'] for o in self.r['operations']}, {'shop-api'})
        self.assertTrue(all(o['framework'] == 'express' for o in self.r['operations']))

    def test_operation_contract_fields(self):
        for op in self.r['operations']:
            for key in ('id', 'service', 'method', 'path', 'source', 'handler', 'operation_name', 'framework', 'tags', 'tag_origin',
                        'documentation', 'parameters', 'request_bodies', 'request_schema', 'responses', 'diagnostics', 'access', 'scope'):
                self.assertIn(key, op)
            expected = hashlib.sha256(f"{op['service']}|{op['method']}|{op['path']}|{op['handler']}".encode()).hexdigest()[:20]
            self.assertEqual(op['id'], expected)
            self.assertEqual(set(op['source']), {'file', 'line', 'rule'})
            for p in op['parameters']:
                self.assertTrue(p['x-sade-evidence'] and p['x-sade-binding'])
        self.assertEqual(self.r['language'], 'node')
        self.assertFalse(self.r['analysis']['target_executed'])
        self.assertFalse(self.r['analysis']['network_used'])

    def test_express_validator_chains_become_body_schema(self):
        body = self.ops[('POST', '/api/v1/users')]['request_bodies']['application/json']
        self.assertEqual(body['properties']['email']['format'], 'email')
        self.assertEqual(body['properties']['password']['minLength'], 8)
        self.assertEqual(body['properties']['password']['maxLength'], 64)
        self.assertEqual(body['properties']['role']['enum'], ['user', 'admin'])
        self.assertEqual(sorted(body['required']), ['email', 'password'])

    def test_express_validator_param_and_query(self):
        get_user = self.ops[('GET', '/api/v1/users/{id}')]
        idp = next(p for p in get_user['parameters'] if p['name'] == 'id')
        self.assertEqual(idp['schema']['pattern'], '^[0-9a-fA-F]{24}$')
        page = next(p for p in self.ops[('GET', '/api/v1/users')]['parameters'] if p['name'] == 'page')
        self.assertEqual((page['in'], page['required'], page['schema']['type'], page['schema']['minimum']), ('query', False, 'integer', 1))

    def test_joi_segment_validation_middleware(self):
        create = self.ops[('POST', '/api/v1/products')]
        body = create['request_bodies']['application/json']
        self.assertEqual(sorted(body['required']), ['price', 'title'])
        self.assertEqual(body['properties']['category']['enum'], ['book', 'music', 'game'])
        self.assertEqual(body['properties']['tags'], {'type': 'array', 'items': {'type': 'string'}, 'x-sade-evidence': body['properties']['tags']['x-sade-evidence']})
        query = {p['name']: p for p in self.ops[('GET', '/api/v1/products')]['parameters']}
        self.assertEqual(query['limit']['schema']['type'], 'integer')
        self.assertEqual(query['limit']['schema']['maximum'], 100)
        self.assertEqual(query['sort']['schema']['enum'], ['price', 'title'])

    def test_mongoose_models_become_components_with_inferred_confidence(self):
        user = self.r['components']['User']
        self.assertEqual(user['properties']['role']['enum'], ['user', 'admin'])
        self.assertTrue(user['properties']['password']['writeOnly'])
        self.assertIn('createdAt', user['properties'])
        self.assertEqual(sorted(user['required']), ['email', 'password'])
        self.assertEqual(user['properties']['addresses']['items']['properties']['city'], {'type': 'string', 'x-sade-evidence': user['properties']['addresses']['items']['properties']['city']['x-sade-evidence']})
        resp = first_schema(self.ops[('GET', '/api/v1/users/{id}')], '200')
        self.assertEqual(resp['anyOf'], [{'$ref': '#/components/schemas/User'}, {'type': 'null'}])
        self.assertEqual(resp['x-sade-confidence'], 'inferred-from-model-call')
        listing = first_schema(self.ops[('GET', '/api/v1/users')], '200')
        self.assertEqual(listing['properties']['users']['type'], 'array')
        self.assertEqual(listing['properties']['page']['type'], 'integer')

    def test_object_literal_response_uses_model_field_types(self):
        created = first_schema(self.ops[('POST', '/api/v1/users')], '201')
        self.assertEqual(set(created['properties']), {'id', 'email', 'createdAt'})
        self.assertEqual(created['properties']['createdAt']['format'], 'date-time')

    def test_errors_from_http_errors_custom_classes_and_error_middleware(self):
        self.assertIn('409', statuses(self.ops[('POST', '/api/v1/users')]))
        self.assertIn('404', statuses(self.ops[('GET', '/api/v1/users/{id}')]))
        get_product = self.ops[('GET', '/api/v1/products/{productId}')]
        self.assertIn('404', statuses(get_product))           # throw new ApiError(404, ...)
        err = first_schema(get_product, '404')
        self.assertEqual(set(err['properties']), {'message', 'code'})   # body from error middleware
        five = get_product['responses']['500'][0]
        self.assertEqual(five['reachability'], 'possible')

    def test_middleware_access_and_responses(self):
        delete = self.ops[('DELETE', '/api/v1/users/{id}')]
        self.assertTrue(delete['access']['authentication_declared'])
        self.assertTrue(delete['access']['authorization_declared'])
        self.assertEqual(delete['access']['requirements'], ['admin'])
        self.assertTrue(delete['access']['rate_limited'])
        self.assertEqual(delete['security_requirements'], ['bearerAuth'])
        self.assertEqual(statuses(delete) >= {'204', '401', '403'}, True)
        self.assertEqual(self.r['security_schemes']['shop-api']['bearerAuth']['scheme'], 'bearer')
        create_user = self.ops[('POST', '/api/v1/users')]
        self.assertFalse(create_user['access']['authentication_declared'])
        self.assertNotIn('security_requirements', create_user)
        self.assertIn('422', statuses(create_user))          # validate middleware
        kinds = {w['name']: w['kind'] for w in delete['access']['wrappers']}
        self.assertNotIn('express.json()', kinds)                  # body parsers are infrastructure, not access wrappers
        self.assertEqual(kinds['apiLimiter'], 'rate_limit')

    def test_uploads_downloads_and_header_reads(self):
        upload = self.ops[('POST', '/api/v1/products/{productId}/image')]
        mp = upload['request_bodies']['multipart/form-data']
        self.assertEqual(mp['properties']['image']['format'], 'binary')
        self.assertIn(('header', 'x-tenant-id'), {(p['in'], p['name']) for p in upload['parameters']})
        resp = first_schema(upload, '201')
        self.assertEqual(resp['properties']['filename']['type'], 'string')
        manual = self.ops[('GET', '/api/v1/products/{productId}/manual')]
        self.assertEqual(manual['responses']['200'][0]['media_type'], 'application/octet-stream')
        self.assertEqual(self.ops[('DELETE', '/api/v1/users/{id}')]['responses']['204'][0]['media_type'], None)

    def test_path_regex_constraint_and_jsdoc(self):
        op = self.ops[('GET', '/api/v1/products/{productId}')]
        self.assertEqual(op['path_patterns'], {'productId': '\\d+'})
        self.assertEqual(op['raw_path'], '/api/v1/products/:productId(\\d+)')
        doc = self.ops[('POST', '/api/v1/users')]['documentation']
        self.assertEqual((doc['summary'], doc['x-sade-origin']), ('Register a new user account', 'jsdoc'))
        self.assertEqual(self.ops[('GET', '/api/v1/health')]['documentation']['summary'], 'Health check')

    def test_blind_spot_diagnostics(self):
        codes = {d['code'] for d in self.r['diagnostics']}
        self.assertIn('STATIC_FILES', codes)
        self.assertIn('DOCUMENTATION_ENDPOINTS', codes)

    def test_manifest_and_openapi(self):
        manifest = self.r['input_manifest']
        self.assertIn('src/app.js', manifest)
        self.assertIn('package.json', manifest)
        data = (FIXTURES / 'express_shop' / 'src' / 'app.js').read_bytes()
        self.assertEqual(manifest['src/app.js'], hashlib.sha256(data).hexdigest())
        self.assertTrue(all('\\' not in k for k in manifest))
        specs = validated_specs(self.r)
        spec, full = specs['shop-api']
        self.assertIn('/api/v1/users/{id}', spec['paths'])
        self.assertGreater(full['info']['x-sade-completeness']['from_code'], 30)


# ---------------------------------------------------------------- Express, TypeScript
class ExpressTypeScriptFixture(unittest.TestCase):
    def setUp(self):
        self.r = scan_fixture('express_ts')
        self.ops = ops_by_key(self.r)

    def test_class_based_routes_tsconfig_paths_and_static_route_table(self):
        self.assertEqual(set(self.ops), {
            ('GET', '/api/invoices'), ('POST', '/api/invoices'), ('GET', '/api/invoices/{id}'), ('PATCH', '/api/invoices/{id}'),
            ('DELETE', '/api/invoices/{id}'), ('GET', '/api/health'), ('GET', '/api/ping'), ('POST', '/api/echo'),
            ('GET', '/api/customers'), ('GET', '/api/customers/{customerId}')})
        self.assertEqual(len(self.r['unresolved_routes']), 1)
        self.assertIn('not a static string', self.r['unresolved_routes'][0]['reason'])
        self.assertIn('DYNAMIC_ROUTE', {d['code'] for d in self.r['diagnostics']})
        self.assertEqual(self.r['coverage']['status'], 'incomplete')

    def test_typed_request_generics_and_response_generic(self):
        op = self.ops[('GET', '/api/invoices')]
        params = {p['name']: p for p in op['parameters']}
        self.assertEqual(params['status']['schema']['enum'], ['DRAFT', 'PAID', 'VOID'])
        self.assertFalse(params['page']['required'])
        self.assertEqual(params['page']['description'], 'page number')
        self.assertEqual(op['request_bodies'], {})                      # Request<{}, {}, {}, Query>: no body
        resp = first_schema(op, '200')
        self.assertEqual(resp, {'type': 'array', 'items': {'$ref': '#/components/schemas/InvoiceDto'}})
        dto = self.r['components']['InvoiceDto']
        self.assertEqual(dto['properties']['number']['description'], 'Human readable invoice number')
        self.assertEqual(dto['properties']['note']['type'], ['string', 'null'])
        self.assertNotIn('note', dto['required'])
        self.assertEqual(dto['description'], 'Invoice as returned by the API.')

    def test_zod_segment_middleware_and_parse(self):
        create = self.ops[('POST', '/api/invoices')]
        body = create['request_bodies']['application/json']
        self.assertEqual(sorted(body['required']), ['amount', 'customerId', 'number'])
        self.assertEqual(body['properties']['amount']['exclusiveMinimum'], 0)
        self.assertEqual(body['properties']['customerId']['type'], 'integer')
        update = self.ops[('PATCH', '/api/invoices/{id}')]
        ub = update['request_bodies']['application/json']
        self.assertEqual(ub['properties']['note']['type'], ['string', 'null'])
        self.assertNotIn('required', ub)
        self.assertIn(('header', 'x-tenant'), {(p['in'], p['name']) for p in update['parameters']})

    def test_prisma_results_and_service_return_types(self):
        get = first_schema(self.ops[('GET', '/api/invoices/{id}')], '200')
        data = get['properties']['data']
        self.assertIn('customer', data['properties'])                   # include: { customer: true }
        self.assertEqual(data['properties']['amount']['format'], 'decimal')
        created = first_schema(self.ops[('POST', '/api/invoices')], '201')
        self.assertEqual(created['$ref'], '#/components/schemas/Invoice')
        invoice = self.r['components']['Invoice']
        self.assertNotIn('customer', invoice['properties'])              # relations only with include/select
        self.assertEqual(invoice['properties']['status']['enum'], ['DRAFT', 'PAID', 'VOID'])

    def test_sequelize_model_init(self):
        listing = first_schema(self.ops[('GET', '/api/customers')], '200')
        comp = schema_at(self.r, listing['items'])
        self.assertEqual(comp['properties']['tier']['enum'], ['free', 'pro'])
        self.assertEqual(comp['properties']['email']['format'], 'email')
        self.assertEqual(comp['properties']['name']['maxLength'], 120)
        self.assertIn('name', comp['required'])
        self.assertEqual(self.ops[('GET', '/api/customers')]['documentation']['summary'], 'List customers ordered by name')

    def test_middleware_errors_and_custom_exception_status(self):
        create = self.ops[('POST', '/api/invoices')]
        self.assertIn('401', statuses(create))                          # next(new HttpException(401, ...)) in auth middleware
        self.assertEqual(create['security_requirements'], ['bearerAuth'])
        remove = self.ops[('DELETE', '/api/invoices/{id}')]
        self.assertIn('403', statuses(remove))
        self.assertIn('204', statuses(remove))
        self.assertIn('404', statuses(self.ops[('GET', '/api/invoices/{id}')]))
        self.assertEqual(first_schema(self.ops[('GET', '/api/invoices/{id}')], '404')['properties']['message']['type'], 'string')

    def test_tags_handlers_and_inline_names(self):
        op = self.ops[('GET', '/api/invoices')]
        self.assertEqual(op['handler'], 'src/controllers/invoice.controller.InvoiceController.list')
        self.assertEqual((op['tags'], op['tag_origin']), (['Invoice'], 'class-name'))
        ping = self.ops[('GET', '/api/ping')]
        self.assertEqual(ping['handler'], 'src/routes/health.routes.ping')
        self.assertEqual(first_schema(self.ops[('POST', '/api/echo')], '202')['properties']['received']['type'], 'string')
        health = self.ops[('GET', '/api/health')]
        self.assertEqual(health['responses']['200'][0]['media_type'], 'text/html')
        validated_specs(self.r)


# ---------------------------------------------------------------- NestJS
class NestFixture(unittest.TestCase):
    def setUp(self):
        self.r = scan_fixture('nest_catalog')
        self.ops = ops_by_key(self.r)

    def test_prefix_exclude_versioning_and_router_module(self):
        self.assertEqual(set(self.ops), {
            ('GET', '/health'), ('GET', '/api/v1/products'), ('POST', '/api/v1/products'), ('GET', '/api/v1/products/{id}'),
            ('PATCH', '/api/v1/products/{id}'), ('DELETE', '/api/v1/products/{id}'), ('POST', '/api/v1/products/{id}/image'),
            ('GET', '/api/v2/products/{id}/reviews'), ('GET', '/api/v1/products/export/csv'), ('GET', '/api/v1/admin/users'),
            ('DELETE', '/api/v1/admin/users/{id}'), ('GET', '/api/v2/cats'), ('POST', '/api/v2/cats')})
        self.assertTrue(all(o['framework'] == 'nestjs' for o in self.r['operations']))
        self.assertEqual(self.ops[('GET', '/api/v1/products')].get('raw_path', '/api/v1/products'), '/api/v1/products')
        self.assertEqual(self.ops[('GET', '/api/v1/products/{id}')]['raw_path'], '/api/v1/products/:id')

    def test_dto_class_validator_schema(self):
        create = self.ops[('POST', '/api/v1/products')]
        self.assertEqual(create['request_bodies']['application/json'], {'$ref': '#/components/schemas/CreateProductDto'})
        self.assertTrue(create['request_body_required'])
        dto = self.r['components']['CreateProductDto']
        props = dto['properties']
        self.assertEqual((props['name']['minLength'], props['name']['maxLength']), (3, 80))
        self.assertEqual(props['name']['description'], 'Product name')
        self.assertEqual(props['name']['x-sade-description-origin'], 'openapi-annotation')
        self.assertEqual(props['name']['example'], 'Desk lamp')
        self.assertEqual(props['price']['minimum'], 0)
        self.assertEqual(props['category']['enum'], ['book', 'game'])
        self.assertEqual(props['tags']['items'], {'type': 'string'})
        self.assertEqual(props['tags']['description'], 'Free-form labels')
        self.assertEqual(props['dimensions'], {'$ref': '#/components/schemas/DimensionsDto'})
        self.assertEqual(props['contactEmail']['format'], 'email')
        self.assertIn('sku_code', props)                                  # @Expose({ name })
        self.assertNotIn('sku', props)
        self.assertEqual(sorted(dto['required']), ['category', 'dimensions', 'name', 'price', 'sku_code'])

    def test_mapped_types_and_exclude(self):
        upd = self.r['components']['UpdateProductDto']
        self.assertNotIn('required', upd)
        self.assertNotIn('sku_code', upd['properties'])
        self.assertIn('name', upd['properties'])
        self.assertNotIn('internalCode', self.r['components']['ProductDto']['properties'])

    def test_parameters_pipes_and_query_dto(self):
        find_one = self.ops[('GET', '/api/v1/products/{id}')]
        self.assertEqual(find_one['parameters'][0]['schema'], {'type': 'integer'})
        upd = self.ops[('PATCH', '/api/v1/products/{id}')]
        self.assertEqual(upd['parameters'][0]['schema']['format'], 'uuid')
        q = {p['name']: p for p in self.ops[('GET', '/api/v1/products')]['parameters']}
        self.assertEqual(q['page']['schema'], {'type': 'integer', 'minimum': 1})
        self.assertEqual(q['order']['schema']['enum'], ['asc', 'desc'])
        rev = {(p['in'], p['name']): p for p in self.ops[('GET', '/api/v2/products/{id}/reviews')]['parameters']}
        self.assertEqual(rev[('query', 'limit')]['schema'], {'type': 'integer', 'default': 10})
        self.assertFalse(rev[('query', 'limit')]['required'])
        self.assertEqual(rev[('query', 'limit')]['description'], 'Maximum number of reviews')
        self.assertIn(('header', 'x-locale'), rev)

    def test_responses_status_and_return_types(self):
        self.assertEqual(first_schema(self.ops[('GET', '/api/v1/products')], '200'),
                         {'type': 'array', 'items': {'$ref': '#/components/schemas/ProductDto'}})
        self.assertEqual(self.ops[('GET', '/api/v1/products')]['responses']['200'][0]['documented_description'], 'Products page')
        self.assertIn('201', statuses(self.ops[('POST', '/api/v1/products')]))
        delete = self.ops[('DELETE', '/api/v1/products/{id}')]
        self.assertEqual(delete['responses']['204'][0]['schema'], None)
        self.assertNotIn('200', statuses(delete))
        self.assertEqual(first_schema(self.ops[('GET', '/api/v2/products/{id}/reviews')], '200')['items'], {'$ref': '#/components/schemas/ReviewDto'})
        csv = self.ops[('GET', '/api/v1/products/export/csv')]
        self.assertEqual(csv['responses']['200'][0]['media_type'], 'text/csv')
        health = first_schema(self.ops[('GET', '/health')], '200')
        self.assertEqual(health['properties']['checkedAt']['format'], 'date-time')

    def test_service_inference_with_typeorm_and_mongoose(self):
        one = first_schema(self.ops[('GET', '/api/v1/products/{id}')], '200')
        self.assertEqual(one['$ref'], '#/components/schemas/Product')
        product = self.r['components']['Product']
        self.assertEqual({k: v for k, v in product['properties']['id'].items() if k != 'x-sade-evidence'},
                         {'type': 'string', 'format': 'uuid', 'readOnly': True})
        self.assertEqual(product['properties']['description']['type'], ['string', 'null'])
        self.assertNotIn('description', product['required'])
        self.assertEqual(product['properties']['name']['maxLength'], 80)
        cats = first_schema(self.ops[('GET', '/api/v2/cats')], '200')
        self.assertEqual(cats['items'], {'$ref': '#/components/schemas/Cat'})
        cat = self.r['components']['Cat']
        self.assertEqual(cat['required'], ['name'])
        self.assertIn('updatedAt', cat['properties'])
        post_cat = self.ops[('POST', '/api/v2/cats')]
        self.assertEqual(sorted(post_cat['request_bodies']['application/json']['properties']), ['age', 'name'])
        self.assertEqual(first_schema(post_cat, '201')['$ref'], '#/components/schemas/Cat')

    def test_exceptions_in_handler_and_service(self):
        one = self.ops[('GET', '/api/v1/products/{id}')]
        self.assertIn('404', statuses(one))
        self.assertEqual(one['responses']['404'][0]['documented_description'], 'No such product')
        self.assertIn('409', statuses(self.ops[('POST', '/api/v1/products')]))
        self.assertIn('403', statuses(self.ops[('DELETE', '/api/v1/admin/users/{id}')]))
        self.assertIn('400', statuses(self.ops[('POST', '/api/v1/products')]))       # global ValidationPipe

    def test_guards_roles_public_and_bearer(self):
        create = self.ops[('POST', '/api/v1/products')]
        self.assertTrue(create['access']['authentication_declared'])
        self.assertTrue(create['access']['authorization_declared'])
        self.assertEqual(create['access']['requirements'], ['admin'])
        self.assertEqual(create['security_requirements'], ['bearerAuth'])
        admin = self.ops[('GET', '/api/v1/admin/users')]
        self.assertEqual(admin['access']['requirements'], ['admin'])
        for key in (('GET', '/health'), ('GET', '/api/v1/products/export/csv')):
            self.assertFalse(self.ops[key]['access']['authentication_declared'], key)
            self.assertNotIn('security_requirements', self.ops[key])
        self.assertEqual(self.r['security_schemes']['catalog-api']['bearerAuth']['type'], 'http')

    def test_uploads_and_docs(self):
        up = self.ops[('POST', '/api/v1/products/{id}/image')]
        self.assertEqual(up['request_bodies']['multipart/form-data']['properties']['image']['format'], 'binary')
        self.assertEqual(first_schema(up, '201')['properties']['size']['type'], 'integer')
        doc = self.ops[('GET', '/api/v1/products')]['documentation']
        self.assertEqual(doc, {'summary': 'List products', 'description': 'Paged list of products.', 'x-sade-origin': 'openapi-annotation'})
        self.assertEqual(self.ops[('GET', '/api/v1/products/{id}')]['documentation']['x-sade-origin'], 'jsdoc')
        self.assertEqual(self.ops[('GET', '/api/v1/products/{id}')]['parameters'][0]['description'], 'numeric product id')
        self.assertEqual(self.ops[('GET', '/api/v1/products')]['tags'], ['products'])
        self.assertEqual(self.ops[('GET', '/api/v2/cats')]['tags'], ['Cats'])
        self.assertIn('DOCUMENTATION_ENDPOINTS', {d['code'] for d in self.r['diagnostics']})
        validated_specs(self.r)


# ---------------------------------------------------------------- focused synthetic cases
class ExpressPathSyntax(unittest.TestCase):
    def test_express4_and_5_patterns(self):
        self.assertEqual(express_path('/users/:id')[0], '/users/{id}')
        path, patterns, optional, wildcard, reason = express_path('/users/:id(\\d+)/:tab?')
        self.assertEqual((path, patterns, optional, reason), ('/users/{id}/{tab}', {'id': '\\d+'}, ['tab'], None))
        path, _, _, wildcard, _ = express_path('/files/*')
        self.assertEqual((path, wildcard['parameter']), ('/files/{wildcard}', 'wildcard'))
        path, _, optional, wildcard, _ = express_path('/files{/:name}/*rest')
        self.assertEqual((path, optional, wildcard['parameter']), ('/files/{name}/{rest}', ['name'], 'rest'))
        self.assertIsNotNone(express_path('/ab?cd')[4])
        self.assertEqual(join_path('/api/', '/'), '/api/')
        self.assertEqual(join_path('/api', 'users'), '/api/users')
        self.assertEqual([p for p, _, _ in optional_variants('/echo/{a}/{b}/{c}', ['b', 'c'])],
                         ['/echo/{a}/{b}/{c}', '/echo/{a}/{b}', '/echo/{a}'])


class ExpressRegistrationPatterns(TempRepo):
    def test_route_chain_esm_default_export_and_namespace_controller(self):
        self.pkg()
        self.write('src/server.mjs', """
            import express from 'express';
            import items from './items.routes.mjs';
            const app = express();
            app.use(['/v1', '/v2'], items);
            app.listen(3000);
        """)
        self.write('src/items.routes.mjs', """
            import { Router } from 'express';
            import * as ctrl from './items.controller.mjs';
            const router = Router();
            router.route('/items').get(ctrl.list).post(ctrl.create);
            router.route('/items/:itemId').put(ctrl.replace).all(ctrl.any);
            export default router;
        """)
        self.write('src/items.controller.mjs', """
            export function list(req, res) { res.json([{ id: 1, name: 'x' }]); }
            export async function create(req, res) { const { name, qty = 1 } = req.body; res.status(201).json({ name, qty }); }
            export const replace = (req, res) => res.sendStatus(204);
            export function any(req, res) { res.end(); }
        """)
        r = self.scan()
        routes = self.routes(r)
        for prefix in ('/v1', '/v2'):
            self.assertTrue({('GET', prefix + '/items'), ('POST', prefix + '/items'), ('PUT', prefix + '/items/{itemId}'),
                             ('*', prefix + '/items/{itemId}')} <= routes)
        ops = ops_by_key(r)
        body = ops[('POST', '/v1/items')]['request_bodies']['application/json']
        self.assertEqual(set(body['properties']), {'name', 'qty'})
        self.assertEqual(body['properties']['qty'], {'type': 'integer', 'default': 1, 'x-sade-evidence': body['properties']['qty']['x-sade-evidence']})
        self.assertEqual(first_schema(ops[('GET', '/v1/items')], '200')['items']['properties']['name']['type'], 'string')
        specs = validated_specs(r)
        self.assertIn('x-sade-catch-all-routes', specs['svc'][0])

    def test_function_receiving_app_and_require_call(self):
        self.pkg()
        self.write('index.js', """
            const express = require('express');
            const app = express();
            require('./routes/api')(app, '/api');
            module.exports = app;
        """)
        self.write('routes/api.js', """
            module.exports = function (app, base) {
              app.get(base + '/status', (req, res) => res.json({ ok: true }));
              app.post(`${base}/login`, (req, res) => res.json({ token: 'x' }));
            };
        """)
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/api/status'), ('POST', '/api/login')})

    def test_uncalled_registration_function_is_assumed_app(self):
        self.pkg()
        self.write('routes.js', """
            module.exports = (app) => {
              app.get('/a', (req, res) => res.send('a'));
            };
        """)
        r = self.scan()
        op = r['operations'][0]
        self.assertEqual((op['method'], op['path']), ('GET', '/a'))
        self.assertIn('APP_BINDING_ASSUMED', {d['code'] for d in op['diagnostics']})

    def test_unmounted_router_keeps_relative_paths_with_diagnostic(self):
        self.pkg()
        self.write('orphan.js', """
            const router = require('express').Router();
            router.get('/x', (req, res) => res.json({}));
            module.exports = router;
        """)
        r = self.scan()
        op = r['operations'][0]
        self.assertEqual(op['path'], '/x')
        self.assertIn('ROUTER_MOUNT_NOT_FOUND', {d['code'] for d in op['diagnostics']})

    def test_dynamic_paths_are_reported_not_invented(self):
        self.pkg()
        self.write('app.js', """
            const express = require('express');
            const app = express();
            const sub = express.Router();
            sub.get('/inner', (req, res) => res.json({}));
            app.use(getPrefix(), sub);
            app.get(/^\\/regex\\/(\\d+)$/, (req, res) => res.end());
            app.get('/ab+cd', (req, res) => res.end());
            for (const r of config.routes) app.get(r.path, r.handler);
        """)
        r = self.scan()
        self.assertEqual(r['operations'], [])
        reasons = ' | '.join(u['reason'] for u in r['unresolved_routes'])
        self.assertEqual(len(r['unresolved_routes']), 4)
        self.assertIn('regular-expression', reasons)
        self.assertIn('router mounted at a path not known statically', reasons)
        self.assertEqual(r['coverage'], {'status': 'incomplete', 'unresolved_routes': 4})
        self.assertEqual(sum(d['code'] == 'DYNAMIC_ROUTE' for d in r['diagnostics']), 4)

    def test_static_route_maps_and_json_constants(self):
        self.pkg()
        self.write('paths.json', json.dumps({'users': '/users', 'orders': '/orders'}))
        self.write('app.js', """
            const express = require('express');
            const paths = require('./paths.json');
            const app = express();
            const handlers = { users: (req, res) => res.json([]), orders: (req, res) => res.json([]) };
            Object.keys(handlers).forEach((name) => app.get(paths[name], handlers[name]));
            const methods = ['put', 'patch'];
            methods.forEach(m => app[m]('/items/:id', (req, res) => res.sendStatus(204)));
        """)
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/users'), ('GET', '/orders'), ('PUT', '/items/{id}'), ('PATCH', '/items/{id}')})
        self.assertIn('paths.json', r['input_manifest'])

    def test_router_used_as_route_handler_keeps_full_paths(self):
        self.pkg()
        self.write('app.js', """
            const express = require('express');
            const api = express();
            const entries = express.Router();
            entries.get('/entries/:spec?', (req, res) => res.json([]));
            entries.post('/entries', (req, res) => res.json([]));
            entries.get('/other', (req, res) => res.json([]));
            api.all('/entries*', entries);
            const app = express();
            app.use('/api/v1', api);
        """)
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/api/v1/entries/{spec}'), ('GET', '/api/v1/entries'), ('POST', '/api/v1/entries')})

    def test_express_promise_router_and_async_wrappers(self):
        self.pkg(deps=('express', 'express-promise-router'))
        self.write('app.js', """
            const express = require('express');
            const Router = require('express-promise-router');
            const catchAsync = (fn) => (req, res, next) => fn(req, res, next).catch(next);
            const router = Router();
            async function getThing(req, res) { res.status(200).json({ id: req.params.id }); }
            router.get('/things/:id', catchAsync(getThing));
            const app = express();
            app.use('/', router);
        """)
        r = self.scan()
        op = r['operations'][0]
        self.assertEqual(op['handler'], 'app.getThing')
        self.assertEqual(op['handler_wrappers'], ['catchAsync'])
        self.assertEqual(first_schema(op, '200')['properties']['id']['type'], 'string')


class ExpressResponsesAndErrors(TempRepo):
    def test_response_shapes(self):
        self.pkg(deps=('express', 'http-status', 'http-status-codes', '@hapi/boom'))
        self.write('app.js', """
            const express = require('express');
            const httpStatus = require('http-status');
            const { StatusCodes } = require('http-status-codes');
            const Boom = require('@hapi/boom');
            const app = express();
            function sendResponse(res, code, data, message = 'ok') {
              return res.status(code).json({ success: true, message, data });
            }
            app.get('/page', (req, res) => res.render('home', { title: 'x' }));
            app.get('/old', (req, res) => res.redirect(301, '/new'));
            app.get('/file', (req, res) => res.sendFile('/tmp/a.pdf'));
            app.get('/text', (req, res) => res.send('hello'));
            app.post('/created', (req, res) => res.status(httpStatus.CREATED).json({ id: 1 }));
            app.post('/accepted', (req, res) => res.status(StatusCodes.ACCEPTED).send({ queued: true }));
            app.get('/helper', (req, res) => sendResponse(res, 201, { name: 'n' }));
            app.get('/boom', (req, res) => { throw Boom.notFound('missing'); });
            app.get('/dyn', (req, res) => res.status(req.query.code).json({}));
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertEqual(ops[('GET', '/page')]['responses']['200'][0]['media_type'], 'text/html')
        self.assertIn('301', statuses(ops[('GET', '/old')]))
        self.assertEqual(ops[('GET', '/file')]['responses']['200'][0]['media_type'], 'application/octet-stream')
        self.assertEqual(ops[('GET', '/text')]['responses']['200'][0]['media_type'], 'text/html')
        self.assertEqual(statuses(ops[('POST', '/created')]), {'201'})
        self.assertEqual(statuses(ops[('POST', '/accepted')]), {'202'})
        helper = first_schema(ops[('GET', '/helper')], '201')
        self.assertEqual(set(helper['properties']), {'success', 'message', 'data'})
        self.assertEqual(helper['properties']['data']['properties']['name']['type'], 'string')
        self.assertIn('404', statuses(ops[('GET', '/boom')]))
        self.assertEqual(statuses(ops[('GET', '/dyn')]), {'default'})
        self.assertIn('DYNAMIC_STATUS', {d['code'] for d in ops[('GET', '/dyn')]['diagnostics']})

    def test_error_classes_with_super_status_chains(self):
        self.pkg()
        self.write('errors.js', """
            class AppError extends Error {
              constructor(message, statusCode = 500) { super(message); this.statusCode = statusCode; }
            }
            class NotFoundError extends AppError { constructor(what) { super(what + ' not found', 404); } }
            class ConflictError extends AppError { statusCode = 409; }
            module.exports = { AppError, NotFoundError, ConflictError };
        """)
        self.write('app.js', """
            const express = require('express');
            const { AppError, NotFoundError, ConflictError } = require('./errors');
            const app = express();
            app.get('/a', (req, res, next) => next(new NotFoundError('thing')));
            app.get('/b', (req, res) => { throw new AppError('bad', 422); });
            app.get('/c', (req, res) => { throw new ConflictError('dup'); });
            app.get('/d', (req, res) => { throw new Error('boom'); });
            app.use((err, req, res, next) => res.status(err.statusCode || 500).json({ error: err.message }));
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertIn('404', statuses(ops[('GET', '/a')]))
        self.assertIn('422', statuses(ops[('GET', '/b')]))
        self.assertIn('409', statuses(ops[('GET', '/c')]))
        self.assertEqual(ops[('GET', '/d')]['responses']['500'][0]['reachability'], 'possible')
        self.assertEqual(first_schema(ops[('GET', '/a')], '404')['properties']['error']['type'], 'string')


class ExpressAccessAndValidation(TempRepo):
    def test_passport_express_jwt_api_key_and_rate_limit(self):
        self.pkg(deps=('express', 'passport', 'express-jwt', 'express-rate-limit'))
        self.write('app.js', """
            const express = require('express');
            const passport = require('passport');
            const { expressjwt: jwt } = require('express-jwt');
            const rateLimit = require('express-rate-limit');
            const app = express();
            const limiter = rateLimit({ max: 10 });
            function apiKey(req, res, next) {
              if (req.header('x-api-key') !== process.env.KEY) return res.status(401).json({ error: 'bad key' });
              next();
            }
            app.post('/login', passport.authenticate('local', { session: false }), (req, res) => res.json({ token: 't' }));
            app.get('/me', passport.authenticate('jwt', { session: false }), (req, res) => res.json(req.user));
            app.get('/jwt', jwt({ secret: 's', algorithms: ['HS256'] }), (req, res) => res.json({}));
            app.get('/keyed', limiter, apiKey, (req, res) => res.json({}));
            app.get('/admin', isAdmin, (req, res) => res.json({}));
            function isAdmin(req, res, next) { if (!req.user || !req.user.admin) return res.sendStatus(403); next(); }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertNotIn('security_requirements', ops[('POST', '/login')])
        self.assertEqual(ops[('GET', '/me')]['security_requirements'], ['bearerAuth'])
        self.assertEqual(ops[('GET', '/jwt')]['security_requirements'], ['bearerAuth'])
        keyed = ops[('GET', '/keyed')]
        self.assertTrue(keyed['access']['rate_limited'])
        self.assertEqual(keyed['security_requirements'], ['apiKey_x_api_key'])
        self.assertEqual(r['security_schemes']['svc']['apiKey_x_api_key'], {**r['security_schemes']['svc']['apiKey_x_api_key'], 'type': 'apiKey', 'in': 'header', 'name': 'x-api-key'})
        self.assertIn('401', statuses(keyed))
        admin = ops[('GET', '/admin')]
        self.assertTrue(admin['access']['authorization_declared'])
        self.assertIn('403', statuses(admin))

    def test_celebrate_check_schema_yup_and_class_validator_middleware(self):
        self.pkg(deps=('express', 'celebrate', 'express-validator', 'yup'))
        self.write('app.js', """
            const express = require('express');
            const { celebrate, Joi, Segments } = require('celebrate');
            const { checkSchema } = require('express-validator');
            const yup = require('yup');
            const app = express();
            const signup = yup.object({ email: yup.string().email().required(), age: yup.number().min(18) });
            app.post('/c', celebrate({ [Segments.BODY]: Joi.object({ a: Joi.string().required() }), [Segments.QUERY]: { q: Joi.string() } }), (req, res) => res.json({}));
            app.post('/s', checkSchema({ email: { in: ['body'], isEmail: true }, page: { in: ['query'], isInt: true, optional: true } }), (req, res) => res.json({}));
            app.post('/y', async (req, res) => { const data = await signup.validate(req.body); res.json(data); });
        """)
        r = self.scan()
        ops = ops_by_key(r)
        c = ops[('POST', '/c')]
        self.assertEqual(c['request_bodies']['application/json']['required'], ['a'])
        self.assertIn(('query', 'q'), {(p['in'], p['name']) for p in c['parameters']})
        s = ops[('POST', '/s')]
        self.assertEqual(s['request_bodies']['application/json']['properties']['email']['format'], 'email')
        self.assertEqual(next(p for p in s['parameters'] if p['name'] == 'page')['schema']['type'], 'integer')
        y = ops[('POST', '/y')]['request_bodies']['application/json']
        self.assertEqual((y['properties']['email']['format'], y['properties']['age']['minimum'], y['required']), ('email', 18, ['email']))


class TypeScriptSchemas(TempRepo):
    def test_utility_types_generics_enums_and_zod_infer(self):
        self.pkg(deps=('express', 'zod'))
        self.write('tsconfig.json', '{"compilerOptions": {"strict": true}}')
        self.write('src/types.ts', """
            import { z } from 'zod';
            export enum Level { Low = 1, High }
            export interface Base { id: string; createdAt: Date }
            export interface User extends Base { name: string; level: Level; tags: Array<string>; meta: Record<string, number> }
            export type PublicUser = Omit<User, 'createdAt'>;
            export type Patch = Partial<Pick<User, 'name' | 'level'>>;
            export interface Page<T> { items: T[]; total: number }
            export const NoteSchema = z.object({ text: z.string().min(1), pinned: z.boolean().default(false) });
            export type NoteInput = z.input<typeof NoteSchema>;
            export type Note = z.infer<typeof NoteSchema>;
        """)
        self.write('src/app.ts', """
            import express, { Request, Response } from 'express';
            import { PublicUser, Patch, Page, NoteInput, Note } from './types';
            const app = express();
            app.get('/users', (req: Request, res: Response<Page<PublicUser>>) => { res.json(load()); });
            app.patch('/users/:id', (req: Request<{ id: string }, PublicUser, Patch>, res: Response) => { res.json(req.body); });
            app.post('/notes', (req: Request<{}, Note, NoteInput>, res: Response<Note>) => {
                res.status(201).json(createNote(req.body));
            });
            declare function createNote(input: NoteInput): Note;
            declare function load(): any;
        """)
        r = self.scan()
        ops = ops_by_key(r)
        page = first_schema(ops[('GET', '/users')], '200')
        self.assertEqual(set(page['properties']), {'items', 'total'})
        item = page['properties']['items']['items']
        self.assertEqual(set(item['properties']), {'id', 'name', 'level', 'tags', 'meta'})
        self.assertEqual(item['properties']['level']['enum'], [1, 2])
        self.assertEqual(item['properties']['meta']['additionalProperties'], {'type': 'number'})
        patch = ops[('PATCH', '/users/{id}')]['request_bodies']['application/json']
        self.assertEqual(set(patch['properties']), {'name', 'level'})
        self.assertNotIn('required', patch)
        note_op = ops[('POST', '/notes')]
        note = note_op['request_bodies']['application/json']
        self.assertEqual(note['properties']['text']['minLength'], 1)
        self.assertEqual(note['properties']['pinned']['default'], False)
        self.assertEqual(note['required'], ['text'])
        self.assertCountEqual(first_schema(note_op, '201')['required'], ['text', 'pinned'])


class NestFocused(TempRepo):
    def nest_pkg(self, name='nest-svc'):
        self.pkg(name=name, deps=('@nestjs/common', '@nestjs/core', '@nestjs/swagger', 'class-validator', '@prisma/client', '@nestjs/throttler'))

    def test_res_library_mode_body_fields_param_dto_and_custom_exception(self):
        self.nest_pkg()
        self.write('src/orders.controller.ts', """
            import { Body, Controller, Get, HttpException, HttpStatus, Param, Post, Res, Sse, Redirect } from '@nestjs/common';
            import { Response } from 'express';
            import { IsUUID } from 'class-validator';
            class OrderParams { @IsUUID() orderId: string; }
            export class OrderLockedException extends HttpException {
              constructor() { super('Order locked', HttpStatus.LOCKED); }
            }
            @Controller()
            export class OrdersController {
              @Get(['orders/:orderId', 'legacy/orders/:orderId'])
              get(@Param() params: OrderParams, @Res() res: Response) {
                if (!params) throw new OrderLockedException();
                return res.status(200).json({ id: params.orderId });
              }
              @Post('orders')
              create(@Body('sku') sku: string, @Body('qty') qty: number) { return { sku, qty }; }
              @Sse('events')
              events() { return null; }
              @Get('docs')
              @Redirect('https://docs.example.com', 301)
              docs() {}
            }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertEqual(set(ops), {('GET', '/orders/{orderId}'), ('GET', '/legacy/orders/{orderId}'), ('POST', '/orders'),
                                    ('GET', '/events'), ('GET', '/docs')})
        get = ops[('GET', '/orders/{orderId}')]
        self.assertEqual(get['parameters'][0]['schema']['format'], 'uuid')
        self.assertEqual(first_schema(get, '200')['properties']['id']['type'], 'string')
        self.assertIn('423', statuses(get))
        body = ops[('POST', '/orders')]['request_bodies']['application/json']
        self.assertEqual((body['properties']['qty']['type'], sorted(body['required'])), ('number', ['qty', 'sku']))
        self.assertEqual(ops[('GET', '/events')]['responses']['200'][0]['media_type'], 'text/event-stream')
        self.assertIn('301', statuses(ops[('GET', '/docs')]))

    def test_prisma_service_global_guards_throttler_and_dynamic_controller_path(self):
        self.nest_pkg()
        self.write('prisma/schema.prisma', """
            model Post {
              id        String   @id @default(uuid())
              title     String
              published Boolean  @default(false)
              views     Int?
            }
        """)
        self.write('src/prisma.service.ts', """
            import { Injectable } from '@nestjs/common';
            import { PrismaClient } from '@prisma/client';
            @Injectable()
            export class PrismaService extends PrismaClient {}
        """)
        self.write('src/posts.controller.ts', """
            import { Controller, Get, Param, UseGuards } from '@nestjs/common';
            import { ThrottlerGuard } from '@nestjs/throttler';
            import { PrismaService } from './prisma.service';
            @Controller('posts')
            @UseGuards(ThrottlerGuard)
            export class PostsController {
              constructor(private readonly prisma: PrismaService) {}
              @Get()
              list() { return this.prisma.post.findMany({ select: { id: true, title: true } }); }
              @Get(':id')
              one(@Param('id') id: string) { return this.prisma.post.findUnique({ where: { id } }); }
            }
            @Controller(process.env.BASE_PATH)
            export class DynamicController { @Get('x') x() { return 1; } }
        """)
        self.write('src/main.ts', """
            import { NestFactory } from '@nestjs/core';
            import { ApiKeyGuard } from './api-key.guard';
            async function bootstrap() {
              const app = await NestFactory.create({} as any);
              app.useGlobalGuards(new ApiKeyGuard());
              await app.listen(3000);
            }
        """)
        self.write('src/api-key.guard.ts', """
            import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
            @Injectable()
            export class ApiKeyGuard implements CanActivate {
              canActivate(context: ExecutionContext) {
                const req = context.switchToHttp().getRequest();
                return req.headers['x-api-key'] === process.env.API_KEY;
              }
            }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertEqual(set(ops), {('GET', '/posts'), ('GET', '/posts/{id}')})
        self.assertEqual(len(r['unresolved_routes']), 1)
        listing = first_schema(ops[('GET', '/posts')], '200')
        self.assertEqual(set(listing['items']['properties']), {'id', 'title'})
        one = first_schema(ops[('GET', '/posts/{id}')], '200')
        self.assertEqual(one['anyOf'][0]['$ref'], '#/components/schemas/Post')
        self.assertEqual(r['components']['Post']['properties']['views']['type'], ['integer', 'null'])
        self.assertTrue(ops[('GET', '/posts')]['access']['rate_limited'])
        self.assertEqual(ops[('GET', '/posts')]['security_requirements'], ['apiKey_x_api_key'])


class MoreExpressPatterns(TempRepo):
    def test_static_getter_routes_nested_params_typeorm_and_swagger_jsdoc(self):
        self.pkg(deps=('express', 'typeorm'))
        self.write('src/app.ts', """
            import express from 'express';
            import { UserRoutes } from './user.routes';
            import { DataSource, Entity, PrimaryGeneratedColumn, Column } from 'typeorm';
            @Entity()
            export class Post { @PrimaryGeneratedColumn() id: number; @Column() title: string; }
            export const AppDataSource = new DataSource({ type: 'postgres' });
            const app = express();
            app.use('/users', UserRoutes.routes);
            const postsRouter = express.Router({ mergeParams: true });
            postsRouter.get('/', async (req, res) => {
              const posts = await AppDataSource.getRepository(Post).find({ where: { userId: req.params.userId } });
              res.json(posts);
            });
            app.use('/users/:userId/posts', postsRouter);
            /**
             * @swagger
             * /users/{id}:
             *   get:
             *     summary: Fetch a user by id
             *     tags: [Users]
             *     parameters:
             *       - in: path
             *         name: id
             *         description: The user id
             *     responses:
             *       200:
             *         description: The user
             */
            export default app;
        """)
        self.write('src/user.routes.ts', """
            import { Router } from 'express';
            import { UserController } from './user.controller';
            export class UserRoutes {
              static get routes(): Router {
                const router = Router();
                router.get('/:id', UserController.getOne);
                router.get('/', UserController.list);
                return router;
              }
            }
        """)
        self.write('src/user.controller.ts', """
            import { Request, Response } from 'express';
            interface UserView { id: string; name: string }
            export class UserController {
              static async getOne(req: Request, res: Response) { const u: UserView = { id: req.params.id, name: 'x' }; return res.json(u); }
              static list = async (req: Request, res: Response) => { res.json([] as UserView[]); };
            }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertEqual(set(ops), {('GET', '/users/{id}'), ('GET', '/users'), ('GET', '/users/{userId}/posts')})
        one = ops[('GET', '/users/{id}')]
        self.assertEqual((one['documentation']['summary'], one['documentation']['x-sade-origin']), ('Fetch a user by id', 'openapi-annotation'))
        self.assertEqual(one['tags'], ['Users'])
        self.assertEqual(one['parameters'][0]['description'], 'The user id')
        self.assertEqual(one['responses']['200'][0]['documented_description'], 'The user')
        self.assertEqual(first_schema(one, '200'), {'$ref': '#/components/schemas/UserView'})
        self.assertEqual(ops[('GET', '/users')]['handler'], 'src/user.controller.UserController.list')
        posts = first_schema(ops[('GET', '/users/{userId}/posts')], '200')
        self.assertEqual(posts['items'], {'$ref': '#/components/schemas/Post'})

    def test_request_sources_casts_and_handler_validation(self):
        self.pkg(deps=('express', 'multer', 'joi', 'cookie-parser', 'express-validator'))
        self.write('src/app.ts', """
            import express, { Request, Response } from 'express';
            import multer from 'multer';
            import Joi from 'joi';
            import { check } from 'express-validator';
            interface CreateDoc { title: string; pages?: number }
            const upload = multer();
            const filterSchema = Joi.object({ from: Joi.date().required(), to: Joi.date() });
            const app = express();
            app.post('/docs', (req: Request, res: Response) => {
              const doc = req.body as CreateDoc;
              const session = req.cookies.sessionId;
              res.status(201).json({ title: doc.title });
            });
            app.post('/gallery', upload.array('photos', 5), (req, res) => res.json({ count: req.files.length }));
            app.post('/profile', upload.fields([{ name: 'avatar', maxCount: 1 }, { name: 'docs', maxCount: 3 }]), (req, res) => res.sendStatus(204));
            app.get('/reports', (req, res) => {
              const { error, value } = filterSchema.validate(req.query);
              res.json(value);
            });
            app.get('/items/:id', check('id').isInt(), check('lang').isIn(['en', 'ko']), (req, res) => res.json({}));
        """)
        r = self.scan()
        ops = ops_by_key(r)
        docs = ops[('POST', '/docs')]
        self.assertEqual(docs['request_bodies']['application/json'], {'$ref': '#/components/schemas/CreateDoc'})
        self.assertIn(('cookie', 'sessionId'), {(p['in'], p['name']) for p in docs['parameters']})
        self.assertEqual(first_schema(docs, '201')['properties']['title']['type'], 'string')
        gallery = ops[('POST', '/gallery')]['request_bodies']['multipart/form-data']['properties']['photos']
        self.assertEqual((gallery['type'], gallery['maxItems']), ('array', 5))
        profile = ops[('POST', '/profile')]['request_bodies']['multipart/form-data']['properties']
        self.assertEqual((profile['avatar']['format'], profile['docs']['type']), ('binary', 'array'))
        reports = {p['name']: p for p in ops[('GET', '/reports')]['parameters']}
        self.assertEqual((reports['from']['required'], reports['from']['schema']['format']), (True, 'date-time'))
        items = {(p['in'], p['name']): p for p in ops[('GET', '/items/{id}')]['parameters']}
        self.assertEqual(items[('path', 'id')]['schema']['type'], 'integer')
        self.assertEqual(items[('query', 'lang')]['schema']['enum'], ['en', 'ko'])


class NestMappedTypesAndDocs(TempRepo):
    def test_intersection_pick_files_interceptor_and_api_docs(self):
        self.pkg(name='nest-docs', deps=('@nestjs/common', '@nestjs/swagger', 'class-validator', '@nestjs/platform-express'))
        self.write('src/dto.ts', """
            import { ApiProperty, IntersectionType, PickType } from '@nestjs/swagger';
            import { IsDateString, IsUUID, IsOptional, IsString } from 'class-validator';
            export class A { @IsUUID() ownerId: string; @IsString() title: string; }
            export class B { @IsDateString() dueAt: string; @IsOptional() @IsString() note?: string; }
            export class CreateTaskDto extends IntersectionType(A, B) {}
            export class RenameTaskDto extends PickType(A, ['title'] as const) {}
            export class TaskDto extends CreateTaskDto { @ApiProperty({ description: 'Task id', example: 't-1' }) id: string; }
        """)
        self.write('src/tasks.controller.ts', """
            import { Body, Controller, Param, Patch, Post, UploadedFiles, UseInterceptors } from '@nestjs/common';
            import { FilesInterceptor } from '@nestjs/platform-express';
            import { ApiBody, ApiParam, ApiTags } from '@nestjs/swagger';
            import { CreateTaskDto, RenameTaskDto, TaskDto } from './dto';
            @ApiTags('tasks')
            @Controller('tasks')
            export class TasksController {
              @Post()
              async create(@Body() dto: CreateTaskDto): Promise<TaskDto> { return null as any; }
              @Patch(':id')
              @ApiParam({ name: 'id', description: 'Task identifier' })
              rename(@Param('id') id: string, @Body() dto: RenameTaskDto): TaskDto { return null as any; }
              @Post(':id/files')
              @UseInterceptors(FilesInterceptor('files', 4))
              @ApiBody({ description: 'Attachments' })
              attach(@Param('id') id: string, @UploadedFiles() files: Array<Express.Multer.File>) { return { stored: files.length }; }
            }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        create = schema_at(r, ops[('POST', '/tasks')]['request_bodies']['application/json'])
        self.assertEqual(set(create['properties']), {'ownerId', 'title', 'dueAt', 'note'})
        self.assertEqual(create['properties']['ownerId']['format'], 'uuid')
        self.assertEqual(create['properties']['dueAt']['format'], 'date-time')
        self.assertEqual(sorted(create['required']), ['dueAt', 'ownerId', 'title'])
        rename = schema_at(r, ops[('PATCH', '/tasks/{id}')]['request_bodies']['application/json'])
        self.assertEqual(set(rename['properties']), {'title'})
        self.assertEqual(ops[('PATCH', '/tasks/{id}')]['parameters'][0]['description'], 'Task identifier')
        task = schema_at(r, first_schema(ops[('POST', '/tasks')], '201'))
        self.assertEqual(task['properties']['id']['example'], 't-1')
        self.assertIn('dueAt', task['properties'])
        files = ops[('POST', '/tasks/{id}/files')]['request_bodies']['multipart/form-data']['properties']['files']
        self.assertEqual((files['type'], files['maxItems'], files['items']['format']), ('array', 4, 'binary'))
        self.assertEqual(first_schema(ops[('POST', '/tasks/{id}/files')], '201')['properties']['stored']['type'], 'integer')


class ContextSensitiveHelpers(TempRepo):
    """v0.7.1: a router-building helper evaluated once per call site; values never merged across call sites."""

    def table_module(self, rel, prefix, routes):
        rows = ',\n'.join(f"    {{ method: '{m}', path: '{p}', handler: '{h}'{extra} }}" for m, p, h, extra in routes)
        self.write(rel, f"export const {prefix}Table = {{\n  routes: [\n{rows}\n  ],\n}};\n")

    def test_helper_called_with_different_tables_yields_exactly_the_sum(self):
        self.pkg(deps=('express',))
        tables = {
            'alpha': [('get', '/', 'list', ''), ('post', '/', 'create', ", secure: true"), ('get', '/:id', 'get', '')],
            'beta': [('get', '/', 'list', ''), ('delete', '/:id', 'remove', ", secure: true")],
            'gamma': [('put', '/:id', 'replace', ''), ('get', '/:id/history', 'history', ''), ('patch', '/:id', 'patch', ''),
                      ('get', '/count', 'count', '')],
            'delta': [('get', '/stats', 'stats', '')],
            'epsilon': [('post', '/run', 'run', ''), ('get', '/run/:runId', 'status', '')],
        }
        for name, routes in tables.items():
            self.table_module(f'src/tables/{name}.ts', name, routes)
        self.write('src/build.ts', """
            import { Router, RequestHandler } from 'express';
            export const buildRouter = (table: any, controller: any, guard: RequestHandler): Router => {
              const router = Router();
              for (const r of table.routes) {
                router[r.method](r.path, ...(r.secure ? [guard] : []), controller[r.handler]);
              }
              return router;
            };
            export function buildWithForEach(table: any) {
              const r = Router();
              table.routes.forEach((x: any) => r[x.method](x.path, (req: any, res: any) => res.json({ ok: true })));
              return r;
            }
        """)
        self.write('src/controllers.ts', """
            const handler = (req: any, res: any) => res.json({ ok: true });
            export const controller = { list: handler, create: handler, get: handler, remove: handler, replace: handler,
                                        history: handler, patch: handler, count: handler, stats: handler, run: handler, status: handler };
        """)
        self.write('src/app.ts', """
            import express from 'express';
            import { buildRouter, buildWithForEach } from './build';
            import { controller } from './controllers';
            import { alphaTable } from './tables/alpha';
            import { betaTable } from './tables/beta';
            import { gammaTable } from './tables/gamma';
            import { deltaTable } from './tables/delta';
            import { epsilonTable } from './tables/epsilon';
            const guard = (req: any, res: any, next: any) => (req.headers.authorization ? next() : res.status(401).end());
            const app = express();
            app.use('/alpha', buildRouter(alphaTable, controller, guard));
            app.use('/beta', buildRouter(betaTable, controller, guard));
            app.use('/gamma', buildRouter(gammaTable, controller, guard));
            for (const m of [{ prefix: '/delta', table: deltaTable }, { prefix: '/epsilon', table: epsilonTable }]) {
              app.use(m.prefix, buildRouter(m.table, controller, guard));
            }
            app.use('/f1', buildWithForEach(alphaTable));
            app.use('/f2', buildWithForEach(deltaTable));
            app.use('/dyn', buildRouter(loadTable(), controller, guard));
            declare function loadTable(): any;
        """)
        r = self.scan()
        expected = set()
        for prefix, name in (('/alpha', 'alpha'), ('/beta', 'beta'), ('/gamma', 'gamma'), ('/delta', 'delta'), ('/epsilon', 'epsilon'),
                             ('/f1', 'alpha'), ('/f2', 'delta')):
            for m, p, _, _ in tables[name]:
                expected.add((m.upper(), (prefix + p.replace(':id', '{id}').replace(':runId', '{runId}')).rstrip('/')))
        self.assertEqual(self.routes(r), expected)
        self.assertEqual(len(r['operations']), sum(len(tables[n]) for n in tables) + len(tables['alpha']) + len(tables['delta']))
        self.assertEqual(len(r['unresolved_routes']), 1)                 # the table that is not known statically
        self.assertIn('not a static value', r['unresolved_routes'][0]['reason'])
        ops = ops_by_key(r)
        self.assertTrue(ops[('POST', '/alpha')]['access']['authentication_declared'])
        self.assertFalse(ops[('GET', '/alpha')]['access']['authentication_declared'])
        self.assertTrue(ops[('DELETE', '/beta/{id}')]['access']['authentication_declared'])

    def test_same_helper_with_same_literal_in_a_loop_is_not_merged(self):
        self.pkg()
        self.write('app.js', """
            const express = require('express');
            function make(paths) {
              const router = express.Router();
              paths.forEach((p) => router.get(p, (req, res) => res.json({ p })));
              return router;
            }
            const app = express();
            for (const [prefix, paths] of [['/one', ['/a']], ['/two', ['/b', '/c']]]) {
              app.use(prefix, make(paths));
            }
        """)
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/one/a'), ('GET', '/two/b'), ('GET', '/two/c')})

    def test_generic_call_registration_in_uncalled_register_function(self):
        self.pkg()
        self.write('src/utils.ts', """
            import { Router } from 'express';
            export function route<P>(router: Router, method: 'get' | 'post', path: string, handler: any) {
              router[method](path, handler);
            }
        """)
        self.write('src/notes.ts', """
            import type { Router } from 'express';
            import { route } from './utils';
            export function register(router: Router) {
              route<{ noteId: string }>(router, 'get', '/notes/:noteId', (req: any, res: any) => res.json({ id: req.params.noteId }));
            }
        """)
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/notes/{noteId}')})


class FailureIsolation(TempRepo):
    """v0.7.1: an exception while analysing one file / router / route becomes a diagnostic, never an aborted scan."""

    def write_app(self):
        self.pkg()
        self.write('app.js', """
            const express = require('express');
            const app = express();
            app.get('/fine', (req, res) => res.json({ ok: true }));
            app.get('/boom', function boom(req, res) { res.json({ ok: false }); });
            app.use((err, req, res, next) => res.status(500).json({ error: err.message }));
        """)
        self.write('other.js', """
            const express = require('express');
            const other = express();
            other.get('/other', (req, res) => res.send('x'));
        """)

    def test_error_middleware_failure_is_reported_and_routes_kept(self):
        from unittest import mock
        from sade_code_worker.scan.node.engine.node_express import ExpressBuilder
        self.write_app()
        with mock.patch.object(ExpressBuilder, 'error_handler_info', side_effect=TypeError('can only concatenate list (not "X") to list')):
            r = NodeAdapter(self.repo).scan()
        self.assertEqual(self.routes(r), {('GET', '/fine'), ('GET', '/boom'), ('GET', '/other')})
        errs = [d for d in r['diagnostics'] if d['code'] == 'ANALYSIS_ERROR']
        self.assertEqual(len(errs), 1)
        self.assertEqual((errs[0]['file'], errs[0]['line']), ('app.js', 5))
        validated_specs(r)

    def test_handler_and_walk_failures_are_isolated(self):
        from unittest import mock
        from sade_code_worker.scan.node.engine.node_handler import HandlerAnalyzer
        from sade_code_worker.scan.node.engine.node_express import ExpressBuilder
        self.write_app()
        real = HandlerAnalyzer.analyze
        def flaky(self, fv, facts=None, label=''):
            if fv.name == 'boom': raise KeyError('unexpected node')
            return real(self, fv, facts, label)
        with mock.patch.object(HandlerAnalyzer, 'analyze', flaky):
            r = NodeAdapter(self.repo).scan()
        ops = ops_by_key(r)
        self.assertEqual(set(ops), {('GET', '/fine'), ('GET', '/boom'), ('GET', '/other')})
        self.assertIn('ANALYSIS_ERROR', {d['code'] for d in ops[('GET', '/boom')]['diagnostics']})
        self.assertNotIn('ANALYSIS_ERROR', {d['code'] for d in ops[('GET', '/fine')]['diagnostics']})
        validated_specs(r)
        real_route_ops = ExpressBuilder.route_ops
        def broken(self, router, e, *args, **kw):
            if e['file'].rel == 'other.js': raise ValueError('broken registration')
            return real_route_ops(self, router, e, *args, **kw)
        with mock.patch.object(ExpressBuilder, 'route_ops', broken):
            r = NodeAdapter(self.repo).scan()
        self.assertEqual(self.routes(r), {('GET', '/fine'), ('GET', '/boom')})
        errs = [d for d in r['diagnostics'] if d['code'] == 'ANALYSIS_ERROR']
        self.assertEqual([(d['file'], d['line']) for d in errs], [('other.js', 3)])

    def test_evaluator_and_nest_failures_are_isolated(self):
        from unittest import mock
        from sade_code_worker.scan.node.engine.node_eval import Evaluator
        from sade_code_worker.scan.node.engine.node_nest import NestBuilder
        self.write_app()
        self.write('src/cats.controller.ts', """
            import { Controller, Get } from '@nestjs/common';
            @Controller('cats')
            export class CatsController { @Get() list(): string[] { return []; } }
        """)
        real = Evaluator.run_stmt
        def flaky(self, s, ctx, rets):
            if ctx.file.rel == 'other.js' and s.type == 'lexical_declaration' and b'other =' in ctx.file.src[s.start_byte:s.end_byte]:
                raise AttributeError('unmodelled syntax')
            return real(self, s, ctx, rets)
        with mock.patch.object(Evaluator, 'run_stmt', flaky), mock.patch.object(NestBuilder, 'responses', side_effect=TypeError('bad')):
            r = NodeAdapter(self.repo).scan()
        self.assertTrue({('GET', '/fine'), ('GET', '/boom'), ('GET', '/cats')} <= self.routes(r))
        self.assertIn(('other.js', 2), {(d.get('file'), d.get('line')) for d in r['diagnostics'] if d['code'] == 'ANALYSIS_ERROR'})
        cats = ops_by_key(r)[('GET', '/cats')]
        self.assertIn('ANALYSIS_ERROR', {d['code'] for d in cats['diagnostics']})
        validated_specs(r)


class ServicesAndDiscovery(TempRepo):
    def test_workspaces_and_service_root_override(self):
        self.write('package.json', json.dumps({'name': 'mono', 'private': True, 'workspaces': ['apps/*', 'packages/*']}))
        self.pkg('apps/api/package.json', name='@acme/api')
        self.pkg('apps/admin/package.json', name='@acme/admin')
        self.write('packages/shared/package.json', json.dumps({'name': '@acme/shared', 'main': 'dist/index.js'}))
        self.write('packages/shared/src/index.js', """
            exports.ok = (req, res) => res.json({ ok: true });
        """)
        for app in ('api', 'admin'):
            self.write(f'apps/{app}/src/index.js', f"""
                const express = require('express');
                const {{ ok }} = require('@acme/shared');
                const app = express();
                app.get('/{app}/health', ok);
            """)
        r = self.scan()
        self.assertEqual(self.routes(r, '@acme/api'), {('GET', '/api/health')})
        self.assertEqual(self.routes(r, '@acme/admin'), {('GET', '/admin/health')})
        op = next(o for o in r['operations'] if o['service'] == '@acme/api')
        self.assertEqual(op['handler'], 'packages/shared/src/index.ok')
        self.assertEqual(first_schema(op, '200')['properties']['ok']['type'], 'boolean')
        r2 = NodeAdapter(self.repo, {'service_roots': {'apps/admin': 'backoffice'}}).scan()
        self.assertEqual({o['service'] for o in r2['operations']}, {'@acme/api', 'backoffice'})

    def test_nest_monorepo_projects(self):
        self.write('package.json', json.dumps({'name': 'platform', 'dependencies': {'@nestjs/common': '*'}}))
        self.write('nest-cli.json', json.dumps({'monorepo': True, 'projects': {
            'gateway': {'type': 'application', 'root': 'apps/gateway', 'sourceRoot': 'apps/gateway/src'},
            'billing': {'type': 'application', 'root': 'apps/billing', 'sourceRoot': 'apps/billing/src'},
            'common': {'type': 'library', 'root': 'libs/common'}}}))
        for app, prefix in (('gateway', 'gw'), ('billing', 'billing')):
            self.write(f'apps/{app}/src/main.ts', f"""
                import {{ NestFactory }} from '@nestjs/core';
                async function bootstrap() {{ const app = await NestFactory.create(null as any); app.setGlobalPrefix('{prefix}'); }}
            """)
            self.write(f'apps/{app}/src/app.controller.ts', """
                import { Controller, Get } from '@nestjs/common';
                @Controller('ping')
                export class AppController { @Get() ping(): string { return 'pong'; } }
            """)
        r = self.scan()
        self.assertEqual(self.routes(r, 'gateway'), {('GET', '/gw/ping')})
        self.assertEqual(self.routes(r, 'billing'), {('GET', '/billing/ping')})

    def test_nx_projects_global_prefix_constant_and_neutral_versions(self):
        self.write('package.json', json.dumps({'name': 'nx-ws', 'dependencies': {'@nestjs/common': '*'}}))
        for app, prefix in (('api', 'api'), ('admin-api', 'admin')):
            self.write(f'apps/{app}/project.json', json.dumps({'name': app, 'projectType': 'application', 'sourceRoot': f'apps/{app}/src'}))
            self.write(f'apps/{app}/src/main.ts', f"""
                import {{ VERSION_NEUTRAL, VersioningType }} from '@nestjs/common';
                const globalPrefix = '{prefix}';
                async function bootstrap() {{
                  const app = await NestFactory.create(AppModule);
                  app.setGlobalPrefix(globalPrefix);
                  app.enableVersioning({{ type: VersioningType.URI, defaultVersion: [VERSION_NEUTRAL, '1'] }});
                  app.useGlobalInterceptors(new TransformInterceptor());
                }}
            """)
            self.write(f'apps/{app}/src/app.controller.ts', """
                import { Controller, Get } from '@nestjs/common';
                @Controller()
                export class AppController { @Get('hello') hello() { return { message: 'hi' }; } }
            """)
        r = self.scan()
        self.assertEqual(self.routes(r, 'api'), {('GET', '/api/hello'), ('GET', '/api/v1/hello')})
        self.assertEqual(self.routes(r, 'admin-api'), {('GET', '/admin/hello'), ('GET', '/admin/v1/hello')})
        self.assertIn('RESPONSE_INTERCEPTOR', {d['code'] for d in r['diagnostics']})

    def test_tests_build_outputs_and_dependencies_are_excluded(self):
        self.pkg()
        app = """
            const express = require('express');
            const app = express();
            app.get('/{name}', (req, res) => res.json({{}}));
        """
        self.write('src/app.js', app.format(name='real'))
        self.write('src/app.test.js', app.format(name='from-test'))
        self.write('src/__tests__/x.js', app.format(name='from-tests-dir'))
        self.write('dist/app.js', app.format(name='from-dist'))
        self.write('node_modules/lib/index.js', app.format(name='from-deps'))
        self.write('test/e2e.js', app.format(name='from-test-dir'))
        r = self.scan()
        self.assertEqual(self.routes(r), {('GET', '/real')})
        self.assertEqual(sorted(k for k in r['input_manifest'] if k.endswith('.js')), ['src/app.js'])
        r2 = NodeAdapter(self.repo, {'include_tests': True}).scan()
        self.assertIn(('GET', '/from-test'), {(o['method'], o['path']) for o in r2['operations']})

    def test_fixtures_scan_without_internal_errors(self):
        for name in ('express_shop', 'express_ts', 'nest_catalog'):
            self.assertEqual(analysis_errors(scan_fixture(name)), [], name)

    def test_deterministic_output(self):
        a = json.dumps(scan_fixture('express_ts'), sort_keys=True)
        b = json.dumps(NodeAdapter(FIXTURES / 'express_ts').scan(), sort_keys=True)
        self.assertEqual(a, b)


class NextJsAndBlindSpots(TempRepo):
    def test_nextjs_pages_and_app_router(self):
        self.pkg(deps=('next', 'react', 'zod'))
        self.write('pages/api/users/[id].ts', """
            import type { NextApiRequest, NextApiResponse } from 'next';
            export default function handler(req: NextApiRequest, res: NextApiResponse) {
              if (req.method === 'GET') return res.status(200).json({ id: req.query.id });
              if (req.method === 'DELETE') return res.status(204).end();
              res.status(405).end();
            }
        """)
        self.write('app/api/(shop)/orders/[...slug]/route.ts', """
            import { NextResponse } from 'next/server';
            import { z } from 'zod';
            const Order = z.object({ item: z.string() });
            export async function POST(request: Request) {
              const body = Order.parse(await request.json());
              return NextResponse.json({ ok: true, item: body.item }, { status: 201 });
            }
            export async function GET(request: Request) {
              const { searchParams } = new URL(request.url);
              const q = searchParams.get('q');
              return NextResponse.json([{ q }]);
            }
        """)
        r = self.scan()
        ops = ops_by_key(r)
        self.assertEqual(set(ops), {('GET', '/api/users/{id}'), ('DELETE', '/api/users/{id}'), ('POST', '/api/orders/{slug}'),
                                    ('GET', '/api/orders/{slug}')})
        post = ops[('POST', '/api/orders/{slug}')]
        self.assertEqual(post['framework'], 'nextjs')
        self.assertEqual(post['request_bodies']['application/json']['required'], ['item'])
        self.assertIn('201', statuses(post))
        self.assertEqual(post['wildcard']['parameter'], 'slug')
        self.assertIn(('query', 'q'), {(p['in'], p['name']) for p in ops[('GET', '/api/orders/{slug}')]['parameters']})

    def test_blind_spot_diagnostics(self):
        self.pkg(deps=('koa', 'socket.io', 'apollo-server-express'))
        self.write('koa.js', "const Koa = require('koa'); const app = new Koa();")
        self.write('ws.js', "const { Server } = require('socket.io'); const io = new Server(3000);")
        self.write('gql.js', "const { ApolloServer } = require('apollo-server-express'); const typeDefs = 'type Query { a: Int }';")
        self.write('lambda.js', "exports.handler = async (event, context) => ({ statusCode: 200 });")
        self.write('loader.js', """
            const fs = require('fs');
            fs.readdirSync(__dirname + '/routes').forEach((f) => require('./routes/' + f)(router));
        """)
        r = self.scan()
        codes = {d['code'] for d in r['diagnostics']}
        self.assertTrue({'FRAMEWORK_NOT_MODELLED', 'WEBSOCKET_ENDPOINT', 'GRAPHQL_ENDPOINT', 'SERVERLESS_HANDLER',
                         'DYNAMIC_ROUTE_LOADING', 'DYNAMIC_MODULE_LOADING', 'NO_NODE_ROUTES'} <= codes, codes)
        self.assertEqual(r['operations'], [])
        validated_specs(r)


if __name__ == '__main__':
    unittest.main()
