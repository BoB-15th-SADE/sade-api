"""Gateway configuration -> route-map rules (ported from the retired sade-codescan CLI)."""
import json
import re
import textwrap
import unittest
from functools import partial

from sade_code_worker.scan.routing import gateway_routes
from sade_code_worker.scan.routing.gateway_routes import ant_matcher, nginx_parse
from sade_code_worker.scan.spring_boot.gateway_dsl import read_gateway_routes

# the scan hands the Spring adapter's RouteLocatorBuilder reader to the route map; so do these tests
extract_route_map = partial(gateway_routes.extract_route_map, code_routes=read_gateway_routes)
def write(base, files):
    """The scan reads a source snapshot (path -> text), not a folder."""
    for rel, text in files.items():
        base[rel] = textwrap.dedent(text).lstrip()


# Same semantics as the dashboard (apps/dashboard/backend/code_evidence.py matches / target_path).
def matches(rule, method, path):
    m = rule['match']
    if m.get('methods') and method not in m['methods']: return False
    if 'exact' in m: return path == m['exact']
    if 'prefix' in m: return path.startswith(m['prefix'])
    if 'segment_prefix' in m:
        prefix = m['segment_prefix'].rstrip('/')
        return path == prefix or path.startswith(prefix + '/')
    pattern = re.sub(r'\\\{[^{}]+\\\}', r'[^/]+', re.escape(m['template']))
    return bool(re.fullmatch(pattern + ('.*' if m.get('tail') else ''), path))


def target_path(rule, path):
    rewrite = rule.get('rewrite', {})
    if 'path' in rewrite: return rewrite['path']
    if 'replace_prefix' in rewrite:
        prefix = rewrite['replace_prefix']
        return rewrite['with'] + path[len(prefix):] if path.startswith(prefix) else None
    return path


def route(doc, gateway, method, path):
    """First matching rule of that gateway -> (target service, path at the target)."""
    for rule in doc['rules']:
        if rule['from_service'] == gateway and matches(rule, method, path):
            return rule['target_service'], target_path(rule, path)
    return None


def ops(*pairs):
    return {'operations': [{'service': s, 'source': {'file': f, 'line': 1}, 'method': 'GET', 'path': '/x'} for s, f in pairs]}


class AntPatterns(unittest.TestCase):
    def test_patterns(self):
        self.assertEqual(ant_matcher('/api/orders/**')[0], {'segment_prefix': '/api/orders'})
        self.assertEqual(ant_matcher('/api/orders/{id:[0-9]+}')[0], {'template': '/api/orders/{id}'})
        self.assertEqual(ant_matcher('/api/*/items/**')[0], {'template': '/api/{p1}/items', 'tail': True})
        self.assertEqual(ant_matcher('/health')[0], {'exact': '/health'})
        self.assertEqual(ant_matcher('/**')[0], {'prefix': '/'})
        self.assertEqual(ant_matcher('/api/{*rest}')[0], {'segment_prefix': '/api'})
        self.assertIsNone(ant_matcher('/api/**/x')[0])
        self.assertIsNone(ant_matcher('/api/v*')[0])


class SpringCloudGateway(unittest.TestCase):
    def setUp(self):
        self.base = {}
        write(self.base, {
            'gateway/src/main/resources/application.yml': """
                spring:
                  application:
                    name: api-gateway
                  cloud:
                    gateway:
                      default-filters:
                        - AddResponseHeader=X-Gw, 1
                      routes:
                        - id: orders
                          uri: lb://order-service
                          predicates:
                            - Path=/api/orders/**,/api/carts/**
                          filters:
                            - StripPrefix=1
                        - id: users
                          uri: http://localhost:8082
                          predicates:
                            - name: Path
                              args:
                                patterns: /api/v1/users/**
                            - Method=GET,POST
                          filters:
                            - RewritePath=/api/v1/users/(?<segment>.*), /users/$\\{segment}
                        - id: pay
                          uri: ${PAY_URL:http://payment:8080}
                          predicates:
                            - Path=/pay/{id}
                          filters:
                            - PrefixPath=/internal
                            - name: ModifyRequestBody
                        - id: host-only
                          uri: lb://legacy
                          predicates:
                            - Host=**.legacy.com
                        - id: secret
                          uri: ${SECRET_URL}
                          predicates:
                            - Path=/secret/**
                        - id: odd
                          uri: lb://odd
                          predicates:
                            - Path=/odd/**/deep
            """,
            'user-service/src/main/resources/application.properties': 'spring.application.name=user-service\nserver.port=8082\n',
            'gateway/src/main/resources/application-dev.yml': """
                spring:
                  cloud.gateway.routes:
                    - id: orders
                      uri: lb://order-service
                      predicates: [ "Path=/api/orders/**" ]
                      filters: [ "StripPrefix=1" ]
            """,
        })

    def test_rules(self):
        doc = extract_route_map(self.base, ops(('user-service', 'user-service/src/main/java/U.java')))
        self.assertEqual(doc['version'], 1)
        self.assertEqual(route(doc, 'api-gateway', 'GET', '/api/orders/7'), ('order-service', '/orders/7'))
        self.assertEqual(route(doc, 'api-gateway', 'GET', '/api/carts'), ('order-service', '/carts'))
        self.assertEqual(route(doc, 'api-gateway', 'POST', '/api/v1/users/9/roles'), ('user-service', '/users/9/roles'))
        self.assertIsNone(route(doc, 'api-gateway', 'DELETE', '/api/v1/users/9'))     # Method=GET,POST
        self.assertEqual(route(doc, 'api-gateway', 'GET', '/pay/3'), ('payment', '/internal/pay/3'))
        pay = next(r for r in doc['rules'] if r['target_service'] == 'payment')
        self.assertFalse(pay['payload_passthrough'])                                   # ModifyRequestBody
        self.assertTrue(all(r['payload_passthrough'] for r in doc['rules'] if r is not pay))
        self.assertEqual(pay['evidence'][0]['file'], 'gateway/src/main/resources/application.yml')
        self.assertGreater(pay['evidence'][0]['line'], 20)
        reasons = ' | '.join(s['reason'] for s in doc['skipped'])
        self.assertIn('no Path predicate', reasons)
        self.assertIn('environment variable', reasons)
        self.assertIn('"**" in the middle', reasons)
        # application-dev.yml repeats the orders route: one rule, both files as evidence.
        orders = [r for r in doc['rules'] if r['match'] == {'segment_prefix': '/api/orders'}]
        self.assertEqual(len(orders), 1)
        self.assertEqual(len(orders[0]['evidence']), 2)
        self.assertEqual([g['name'] for g in doc['gateways']], ['api-gateway'])

    def test_unknown_local_port_is_skipped(self):
        doc = extract_route_map(self.base, {'operations': []})
        self.assertIsNone(route(doc, 'api-gateway', 'GET', '/api/v1/users/1'))
        self.assertTrue(any('port 8082' in s['reason'] for s in doc['skipped']))

    def test_optional_slash_rewrite(self):
        snapshot = {}
        write(snapshot, {'gateway/src/main/resources/application.yml': r'''
            spring:
              application.name: api-gateway
              cloud.gateway.default-filters:
                - DedupeResponseHeader=X-Origin RETAIN_FIRST
              cloud.gateway.routes:
                - id: catalog
                  uri: lb://catalog-service
                  predicates: [Path=/catalog/**, Method=GET]
                  filters:
                    - RewritePath=/catalog/?(?<segment>.*), /${segment}
                - id: orders
                  uri: lb://order-service
                  predicates: [Path=/orders/**]
                  filters:
                    - name: RewritePath
                      args:
                        replacement: /internal/$\{segment}
                        regexp: ^/orders/?(?<segment>.*)$
                - id: openapi
                  uri: lb://docs-service
                  predicates: [Path=/v3/api-docs/**]
                  filters:
                    - RewritePath=/v3/api-docs/?(?<segment>.*), /${segment}/v3/api-docs
                - id: chained
                  uri: lb://catalog-service
                  predicates: [Path=/chained/**]
                  filters:
                    - RewritePath=/chained/?(?<segment>.*), /${segment}
                    - PrefixPath=/internal
        '''})
        doc = extract_route_map(snapshot, {'operations': []})
        for path, target_path in [('/catalog', '/'), ('/catalog/', '/'),
                                  ('/catalog/api/products', '/api/products'), ('/catalog//api', '//api')]:
            self.assertEqual(route(doc, 'api-gateway', 'GET', path), ('catalog-service', target_path))
        self.assertEqual(route(doc, 'api-gateway', 'GET', '/orders'), ('order-service', '/internal/'))
        self.assertEqual(route(doc, 'api-gateway', 'GET', '/orders/42'), ('order-service', '/internal/42'))
        self.assertIsNone(route(doc, 'api-gateway', 'GET', '/catalogue'))
        self.assertIsNone(route(doc, 'api-gateway', 'POST', '/catalog/api/products'))
        self.assertIsNone(route(doc, 'api-gateway', 'GET', '/chained/api'))
        self.assertEqual(len(doc['skipped']), 2)
        self.assertIn('/v3/api-docs/**', doc['skipped'][0]['reason'])


class OtherGateways(unittest.TestCase):
    def setUp(self):
        self.base = {}

    def test_java_dsl(self):
        write(self.base, {'gw/src/main/java/gw/Routes.java': """
            import org.springframework.cloud.gateway.route.RouteLocator;
            import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
            class Routes {
              RouteLocator routes(RouteLocatorBuilder b) {
                return b.routes()
                  .route("orders", r -> r.path("/api/orders/**").filters(f -> f.stripPrefix(1)).uri("lb://order-service"))
                  .route("items", r -> r.path("/shop/items/**").and().method(HttpMethod.GET)
                      .filters(f -> f.rewritePath("/shop/(?<rest>.*)", "/${rest}")).uri("http://item-service:8080"))
                  .route("dyn", r -> r.path("/dyn/**").uri(props.getUrl()))
                  .build();
              }
            }
        """, 'gw/src/main/resources/application.yml': 'spring:\n  application:\n    name: edge\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'edge', 'GET', '/api/orders/1'), ('order-service', '/orders/1'))
        self.assertEqual(route(doc, 'edge', 'GET', '/shop/items/2'), ('item-service', '/items/2'))
        self.assertIsNone(route(doc, 'edge', 'POST', '/shop/items/2'))
        self.assertTrue(any('not a fixed string' in s['reason'] for s in doc['skipped']))
        self.assertEqual(doc['rules'][0]['evidence'][0]['line'], 6)

    def test_kotlin_route_lambda(self):
        write(self.base, {'gw/src/main/kotlin/gw/Routes.kt': '''
            class Routes {
              fun routes(builder: RouteLocatorBuilder) = builder.routes()
                .route { r -> r.path("/api/orders/**").uri("lb://order-service") }
                .build()
            }
        ''', 'gw/src/main/resources/application.yml': 'spring:\n  application:\n    name: edge\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'edge', 'GET', '/api/orders/1'), ('order-service', '/api/orders/1'))

    def test_zuul(self):
        write(self.base, {'zuul/src/main/resources/application.yml': """
            spring:
              application:
                name: zuul-gw
            zuul:
              prefix: /api
              routes:
                orders:
                  path: /orders/**
                  serviceId: order-service
                users:
                  path: /users/**
                  url: http://user-service:8080
                  strip-prefix: false
                stock: /stock/**
        """})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'zuul-gw', 'GET', '/api/orders/1'), ('order-service', '/1'))
        self.assertEqual(route(doc, 'zuul-gw', 'GET', '/api/users/1'), ('user-service', '/users/1'))
        self.assertEqual(route(doc, 'zuul-gw', 'GET', '/api/stock/5'), ('stock', '/5'))

    def test_nginx(self):
        write(self.base, {
            'proxy/nginx.conf': """
                upstream users { server user-svc:8080; }
                upstream pool { server 10.0.0.1:80; server 10.0.0.2:80; }
                server {
                  listen 80;
                  location = /health { return 200; }
                  location /api/orders/ { proxy_pass http://order-service:8080/orders/; }
                  location /api/users { proxy_pass http://users; }
                  location /api/ { rewrite ^/api/(.*)$ /$1 break; proxy_pass http://backend:9000; }
                  location ~ ^/img/(.*)$ { proxy_pass http://img/$1; }
                  location /pool { proxy_pass http://pool; }
                  location /v { proxy_pass $target; }  # comment
                }
            """,
            'docker-compose.yml': """
                services:
                  edge:
                    image: nginx
                    volumes:
                      - ./proxy/nginx.conf:/etc/nginx/nginx.conf:ro
            """})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'edge', 'GET', '/api/orders/3'), ('order-service', '/orders/3'))
        self.assertEqual(route(doc, 'edge', 'GET', '/api/users/3'), ('user-svc', '/api/users/3'))
        self.assertEqual(route(doc, 'edge', 'GET', '/api/things/3'), ('backend', '/things/3'))
        self.assertEqual(route(doc, 'edge', 'GET', '/pool/1'), ('pool', '/pool/1'))
        reasons = ' | '.join(s['reason'] for s in doc['skipped'])
        self.assertIn('regular-expression location', reasons)
        self.assertIn('variable', reasons)
        self.assertEqual(doc['rules'][0]['match'], {'prefix': '/api/orders/'})    # longest prefix first

    def test_nginx_parse_errors_are_reported(self):
        write(self.base, {'n/site.conf': 'server { location / { proxy_pass http://a; }\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(doc['rules'], [])
        self.assertIn('could not be parsed', doc['skipped'][0]['reason'])
        self.assertEqual(nginx_parse('a "b c" ${x};')[0]['args'], ['b c', '${x}'])

    def test_kong(self):
        write(self.base, {'kong/kong.yml': """
            _format_version: "3.0"
            services:
              - name: orders
                url: http://order-service:8080/orders
                routes:
                  - name: orders-route
                    paths: [/api/orders]
                    methods: [GET]
              - name: users
                host: user-service
                port: 8080
                routes:
                  - paths: [/api/users]
                    strip_path: false
                  - paths: ["~/api/v\\\\d+/users"]
        """})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'kong', 'GET', '/api/orders/5'), ('order-service', '/orders/5'))
        self.assertIsNone(route(doc, 'kong', 'POST', '/api/orders/5'))
        self.assertEqual(route(doc, 'kong', 'GET', '/api/users/5'), ('user-service', '/api/users/5'))
        self.assertTrue(any('regular expression' in s['reason'] for s in doc['skipped']))

    def test_ingress_and_httproute(self):
        write(self.base, {
            'k8s/ingress.yaml': """
                apiVersion: networking.k8s.io/v1
                kind: Ingress
                metadata:
                  name: public
                spec:
                  rules:
                    - http:
                        paths:
                          - path: /orders
                            pathType: Prefix
                            backend: {service: {name: order-service, port: {number: 80}}}
                          - path: /status
                            pathType: Exact
                            backend: {service: {name: status, port: {number: 80}}}
                ---
                apiVersion: networking.k8s.io/v1
                kind: Ingress
                metadata:
                  name: rewrite
                  annotations:
                    nginx.ingress.kubernetes.io/rewrite-target: /$2
                spec:
                  rules:
                    - http:
                        paths:
                          - path: /api(/|$)(.*)
                            pathType: ImplementationSpecific
                            backend: {service: {name: api-svc.prod.svc.cluster.local, port: {number: 80}}}
            """,
            'k8s/route.yaml': """
                apiVersion: gateway.networking.k8s.io/v1
                kind: HTTPRoute
                metadata: {name: r1}
                spec:
                  parentRefs: [{name: main-gw}]
                  rules:
                    - matches: [{path: {type: PathPrefix, value: /shop}}]
                      filters:
                        - type: URLRewrite
                          urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: /}}
                      backendRefs: [{name: shop, port: 80}]
                    - matches: [{path: {type: PathPrefix, value: /split}}]
                      backendRefs: [{name: a, port: 80}, {name: b, port: 80}]
            """,
            'chart/templates/ingress.yaml': 'kind: Ingress\nmetadata:\n  name: {{ .Values.name }}\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'public', 'GET', '/orders/1'), ('order-service', '/orders/1'))
        self.assertIsNone(route(doc, 'public', 'GET', '/ordersX'))
        self.assertEqual(route(doc, 'public', 'GET', '/status'), ('status', '/status'))
        self.assertEqual(route(doc, 'rewrite', 'GET', '/api/items/2'), ('api-svc', '/items/2'))
        self.assertEqual(route(doc, 'main-gw', 'GET', '/shop/cart'), ('shop', '/cart'))
        reasons = ' | '.join(s['reason'] for s in doc['skipped'])
        self.assertIn('several backends', reasons)
        self.assertIn('Helm', reasons)

    def test_compose_aliases_and_ports(self):
        write(self.base, {
            'docker-compose.yml': """
                services:
                  order-api:
                    build: ./order
                    container_name: orders-1
                    ports: ["8091:8080"]
            """,
            'gw/src/main/resources/application.yml': """
                spring:
                  application: {name: gw}
                  cloud:
                    gateway:
                      routes:
                        - id: o
                          uri: http://127.0.0.1:8091
                          predicates: [Path=/o/**]
            """})
        doc = extract_route_map(self.base, ops(('orders', 'order/app.py')))
        self.assertEqual(doc['service_aliases'], {'orders': ['order-api', 'orders-1']})
        self.assertEqual(route(doc, 'gw', 'GET', '/o/1'), ('orders', '/o/1'))

    def test_spring_cloud_config_files(self):
        config = textwrap.dedent('''
            spring:
              cloud:
                gateway:
                  routes:
                  - id: emp
                    uri: lb://employee-service
                    predicates:
                    - Path=/employee/**
                    filters:
                    - RewritePath=/employee/(?<path>.*), /$\\{path}
        ''')
        write(self.base, {'config-service/src/main/resources/config/gateway-service.yml': config,
                          'config-service/src/main/resources/config/gateway-service-docker.yml': config,
                          'config-service/src/main/resources/config/employee-service.yml': 'server:\n  port: 8090\n',
                          'gateway-service/src/test/resources/application.yml': config.replace('employee-service', 'mock')})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual([(r['from_service'], r['target_service']) for r in doc['rules']], [('gateway-service', 'employee-service')])
        self.assertEqual(len(doc['rules'][0]['evidence']), 2)
        self.assertEqual(route(doc, 'gateway-service', 'GET', '/employee/1'), ('employee-service', '/1'))

    def test_nginx_rewrite_flags_and_double_slash(self):
        write(self.base, {'gw/nginx.conf': """
            server {
              location /r/ { rewrite ^/r/(.*)$ /s/$1; proxy_pass http://c; }
              location /l/ { rewrite ^/l/(.*)$ /s/$1 last; proxy_pass http://c; }
              location /b/ { rewrite ^/b/(.*)$ /s/$1 break; proxy_pass http://c; }
              location /api { proxy_pass http://api:8080/; }
            }
        """})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertIsNone(route(doc, 'gw', 'GET', '/r/1'))                     # no flag: location search starts again
        self.assertIsNone(route(doc, 'gw', 'GET', '/l/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/b/1'), ('c', '/s/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/api/owners'), ('api', '/owners'))   # not //owners
        self.assertEqual(sum('without "break"' in s['reason'] for s in doc['skipped']), 2)

    def test_longest_path_wins_across_files(self):
        write(self.base, {'gw/a.conf': 'server { location / { proxy_pass http://web; } }\n',
                          'gw/b.conf': 'server { location /api/ { proxy_pass http://api; } }\n',
                          'kong/kong.yml': '_format_version: "3.0"\nservices:\n  - name: s1\n    url: http://one\n    routes: [{paths: [/]}]\n'
                                        '  - name: s2\n    url: http://two\n    routes: [{paths: [/v1/x]}]\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'gw', 'GET', '/api/owners'), ('api', '/api/owners'))
        self.assertEqual(route(doc, 'gw', 'GET', '/home'), ('web', '/home'))
        self.assertEqual(route(doc, 'kong', 'GET', '/v1/x/2')[0], 'two')

    def test_prefix_path_then_rewrite_path(self):
        write(self.base, {'gw/src/main/resources/application.yml': """
            spring:
              application: {name: gw}
              cloud:
                gateway:
                  routes:
                    - id: a
                      uri: lb://svc
                      predicates: [Path=/foo/**]
                      filters: [PrefixPath=/internal, "RewritePath=/internal/(?<s>.*), /x/${s}"]
        """})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'gw', 'GET', '/foo/1'), ('svc', '/x/foo/1'))

    def test_numbers_and_broken_files_do_not_lose_other_rules(self):
        write(self.base, {
            'z/src/main/resources/application.yml': 'spring:\n  application: {name: z}\nzuul:\n  routes:\n    a:\n      path: /a/**\n      url: 8080\n',
            'kong/kong.yml': '_format_version: "3.0"\nservices:\n  - name: s\n    host: 1234\n    routes: [{paths: [/k]}]\n',
            'n/good.conf': 'server { location /ok/ { proxy_pass http://ok; } }\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual(route(doc, 'n', 'GET', '/ok/1'), ('ok', '/ok/1'))
        self.assertEqual(route(doc, 'z', 'GET', '/a/1'), ('8080', '/1'))       # a bare number is a host name to Zuul
        self.assertEqual(route(doc, 'kong', 'GET', '/k/1'), ('1234', '/1'))

    def test_nothing_found(self):
        write(self.base, {'app.py': 'print(1)\n', 'config/application.yml': 'server:\n  port: 1\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual((doc['rules'], doc['skipped'], doc['notes']), ([], [], []))


if __name__ == '__main__':
    unittest.main()
