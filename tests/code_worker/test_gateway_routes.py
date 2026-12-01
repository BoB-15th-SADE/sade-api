"""Gateway configuration -> route-map rules (ported from the retired sade-codescan CLI)."""
import json
import re
import textwrap
import unittest

from sade_code_worker.scan.routing.gateway_routes import extract_route_map, ant_matcher, nginx_parse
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


def rules_of(doc, path=None, host=None):
    """Rules whose match path (exact or prefix) is `path` and whose entry host is `host` (None: any)."""
    out = []
    for r in doc['rules']:
        e = r['evidence'][0]
        if path is not None and (r['match'].get('exact') or r['match'].get('prefix')) != path: continue
        if host is not None and (e.get('host') or e.get('host_pattern')) != host: continue
        out.append(r)
    return out


def stops(rule):
    """(path, status, overridden) of what a rule does not take (shadowed), without file and line."""
    return {(e.get('prefix') or e.get('exact'), e.get('status'), e.get('overridden', False)) for e in rule.get('shadowed') or []}


def controls(rule):
    return [(c['directive'], c.get('value')) for c in rule['evidence'][0]['access_controls']]


class Caddy(unittest.TestCase):
    """Caddyfile and Caddy JSON -> rules in the shape of the nginx rules (one test per row of the shape table)."""

    def setUp(self):
        self.base = {}

    def scan(self, files, report=None):
        write(self.base, files)
        return extract_route_map(self.base, report or {'operations': []})

    def test_site_addresses_global_options_and_compose_gateway_name(self):
        doc = self.scan({
            'edge/Caddyfile': """
                {
                    email ops@example.com
                    http_port 8000
                }

                shop.example.com {
                    reverse_proxy app:8080
                }

                http://a.example.com, b.example.com:8443 {
                    reverse_proxy app:8080
                }

                :9000 {
                    reverse_proxy app:8080
                }
            """,
            'docker-compose.yml': """
                services:
                  proxy:
                    image: caddy:2
                    volumes:
                      - ./edge/Caddyfile:/etc/caddy/Caddyfile:ro
            """})
        self.assertEqual({r['from_service'] for r in doc['rules']}, {'proxy'})
        self.assertEqual(route(doc, 'proxy', 'GET', '/orders/1'), ('app', '/orders/1'))
        entry = {(e.get('host'), tuple(e['listen']), e['tls']) for r in doc['rules'] for e in r['evidence']}
        self.assertEqual(entry, {('shop.example.com', (443,), True), ('a.example.com', (8000,), False),
                                 ('b.example.com', (8443,), True), (None, (9000,), False)})
        first = doc['rules'][0]['evidence'][0]
        self.assertEqual((first['kind'], first['upstream'], first['access_controls'], first['unrestricted'], first['denied']),
                         ('caddy', {'host': 'app', 'port': 8080}, [], True, False))
        self.assertFalse(any(e['host_independent'] for r in doc['rules'] for e in r['evidence']))   # several sites
        self.assertEqual(doc['gateways'][0]['kind'], 'caddy')

    def test_one_site_without_braces_and_auto_https_off(self):
        doc = self.scan({'site/Caddyfile': 'example.com\n\nreverse_proxy app:80\n',
                         'plain/Caddyfile.prod': '{\n  auto_https off\n}\n:8080 {\n  reverse_proxy web:3000\n}\n'
                                                 'example.org {\n  reverse_proxy web:3000\n}\n'})
        site = rules_of(doc, '/', 'example.com')[0]['evidence'][0]
        self.assertEqual((site['listen'], site['tls'], site['host_independent']), ([443], True, False))
        plain = {(e.get('host'), tuple(e['listen']), e['tls'], e.get('env')) for r in doc['rules'] for e in r['evidence']
                 if r['target_service'] == 'web'}
        self.assertEqual(plain, {(None, (8080,), False, 'prod'), ('example.org', (80,), False, 'prod')})
        self.base = {}
        solo = self.scan({'solo/Caddyfile': ':8080\nreverse_proxy app:80\n'})
        self.assertTrue(rules_of(solo, '/')[0]['evidence'][0]['host_independent'])

    def test_inline_path_matcher_upstream_forms_and_handle_blocks(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                reverse_proxy web:80
                reverse_proxy /api/* api:3000
                reverse_proxy /lb/* app1:80 app2:80
                reverse_proxy /same/* app:80 app:81
                reverse_proxy /billing/* https://billing.example.net
                reverse_proxy /orders/* {
                    to http://orders:8080
                }
                reverse_proxy /local/* :9000
            }
            static.example.com {
                handle /api/* {
                    reverse_proxy api:3000
                }
                handle {
                    root * /srv
                    file_server
                }
            }
        """, 'docker-compose.yml': 'services:\n  local:\n    build: ./local\n    ports: ["9000:9000"]\n'},
            report={'operations': [{'service': 'local-svc', 'file': 'local/app.py', 'source': {'file': 'local/app.py', 'line': 1},
                                    'method': 'GET', 'path': '/x'}]})
        self.assertEqual(route(doc, 'gw', 'GET', '/api/x'), ('api', '/api/x'))
        self.assertEqual(route(doc, 'gw', 'GET', '/about'), ('web', '/about'))
        self.assertEqual(route(doc, 'gw', 'GET', '/same/1'), ('app', '/same/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/billing/1'), ('billing.example.net', '/billing/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/orders/1'), ('orders', '/orders/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/local/1'), ('local-svc', '/local/1'))   # :9000 is this machine
        self.assertEqual(rules_of(doc, '/orders/')[0]['evidence'][0]['upstream'], {'host': 'orders', 'port': 8080})
        self.assertIn('upstreams of different hosts', ' | '.join(s['reason'] for s in doc['skipped']))
        web = rules_of(doc, '/', 'example.com')[0]
        # /lb/ is skipped (two different hosts) but still takes its paths before web
        self.assertEqual(stops(web), {(p, None, True) for p in ('/api/', '/lb/', '/same/', '/billing/', '/orders/', '/local/')})
        self.assertEqual(doc['rules'][0]['match'], {'prefix': '/billing/'})     # longest prefix first, as nginx
        static = rules_of(doc, host='static.example.com')
        self.assertEqual([(r['match'], r['target_service']) for r in static], [({'prefix': '/api/'}, 'api')])

    def test_handle_path_strip_prefix_rewrite_route_and_nesting(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                handle_path /assets/* {
                    reverse_proxy cdn:80
                }
                route /v1/* {
                    uri strip_prefix /v1
                    reverse_proxy legacy:8080
                }
                handle /v3/* {
                    rewrite * /next{uri}
                    reverse_proxy next:80
                }
                handle /health {
                    rewrite * /actuator/health
                    reverse_proxy app:80
                }
                handle /re/* {
                    uri path_regexp ^/re/(.*) /$1
                    reverse_proxy re:80
                }
                handle_path /api/* {
                    handle /v2/* {
                        reverse_proxy v2:80
                    }
                    handle {
                        reverse_proxy v1:80
                    }
                }
            }
        """})
        self.assertEqual(rules_of(doc, '/assets/')[0]['rewrite'], {'replace_prefix': '/assets', 'with': ''})
        self.assertEqual(route(doc, 'gw', 'GET', '/assets/img/a.png'), ('cdn', '/img/a.png'))
        self.assertEqual(route(doc, 'gw', 'GET', '/v1/items'), ('legacy', '/items'))
        self.assertEqual(route(doc, 'gw', 'GET', '/v3/items'), ('next', '/next/v3/items'))
        self.assertEqual(route(doc, 'gw', 'GET', '/health'), ('app', '/actuator/health'))
        self.assertEqual(route(doc, 'gw', 'GET', '/api/v2/orders'), ('v2', '/v2/orders'))
        self.assertEqual(route(doc, 'gw', 'GET', '/api/orders'), ('v1', '/orders'))
        self.assertEqual(stops(rules_of(doc, '/api/')[0]), {('/api/v2/', None, True)})
        self.assertIsNone(route(doc, 'gw', 'GET', '/re/x'))
        self.assertIn('uri path_regexp is not modelled', ' | '.join(s['reason'] for s in doc['skipped']))

    def test_named_matchers_methods_and_host_matcher(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                @api path /api/* /graphql
                reverse_proxy @api api:80
                @writes {
                    method POST PUT
                    path /orders/*
                }
                reverse_proxy @writes orders:80
                reverse_proxy web:80
            }
            *.example.com {
                @shop host shop.example.com
                handle @shop {
                    reverse_proxy shop:80
                }
            }
        """})
        self.assertEqual(route(doc, 'gw', 'GET', '/graphql'), ('api', '/graphql'))
        self.assertEqual(rules_of(doc, '/graphql')[0]['match'], {'exact': '/graphql'})
        self.assertEqual(route(doc, 'gw', 'POST', '/orders/1'), ('orders', '/orders/1'))
        self.assertEqual(route(doc, 'gw', 'GET', '/orders/1'), ('web', '/orders/1'))     # other methods stay with web
        web_orders = [r for r in rules_of(doc, '/orders/') if r['target_service'] == 'web'][0]
        self.assertNotIn('POST', web_orders['match']['methods'])
        self.assertNotIn('conditions', web_orders)
        web = rules_of(doc, '/', 'example.com')[0]
        self.assertEqual(stops(web), {('/api/', None, True), ('/graphql', None, True), ('/orders/', None, True)})
        shop = [r for r in doc['rules'] if r['target_service'] == 'shop'][0]['evidence'][0]
        self.assertEqual((shop.get('host'), shop.get('host_pattern')), ('shop.example.com', None))

    def test_respond_abort_and_error_answer_at_the_gateway(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                reverse_proxy app:80
                respond /admin/* 403
                abort /internal/*
                error /debug/* "nope" 404
                handle /old/* {
                    respond "gone" 410
                }
                handle /closed/* {
                    respond 403
                    reverse_proxy app:80
                }
            }
        """})
        app = rules_of(doc, '/')[0]
        self.assertEqual(stops(app), {('/admin/', 403, False), ('/internal/', None, False), ('/debug/', 404, False),
                                      ('/old/', None, False), ('/closed/', 403, False)})
        closed = rules_of(doc, '/closed/')[0]['evidence'][0]
        self.assertEqual((closed['local_response'], [c['directive'] for c in closed['access_controls']]), ('403', ['respond']))
        self.assertFalse(closed['unrestricted'])

    def test_remote_ip_allow_and_deny(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                @outside {
                    not remote_ip 10.0.0.0/8 192.168.0.0/16
                    path /admin/*
                }
                respond @outside 403
                reverse_proxy app:80
            }
            admin.example.com {
                @internal remote_ip 10.0.0.0/8
                handle @internal {
                    reverse_proxy admin:80
                }
                handle {
                    respond 403
                }
            }
            ops.example.com {
                @outside not remote_ip private_ranges
                reverse_proxy @outside ops:80
            }
        """})
        admin_path = rules_of(doc, '/admin/', 'example.com')[0]
        self.assertEqual(admin_path['conditions'], ['remoteaddr'])
        self.assertEqual(controls(admin_path), [('allow', '10.0.0.0/8'), ('allow', '192.168.0.0/16'), ('deny', 'all')])
        self.assertFalse(admin_path['evidence'][0]['unrestricted'])
        rest = rules_of(doc, '/', 'example.com')[0]
        self.assertEqual((stops(rest), rest.get('conditions'), rest['evidence'][0]['unrestricted']),
                         ({('/admin/', None, True)}, None, True))
        internal = rules_of(doc, host='admin.example.com')[0]
        self.assertEqual((internal['conditions'], controls(internal)), (['remoteaddr'], [('allow', '10.0.0.0/8')]))
        ops = rules_of(doc, host='ops.example.com')[0]
        self.assertEqual((ops['conditions'], controls(ops)), (['remoteaddr'], [('deny', 'private_ranges')]))

    def test_basic_auth_and_forward_auth_are_the_nginx_auth_controls(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                basicauth /admin/* {
                    admin $2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG
                }
                reverse_proxy app:80
            }
            app.example.com {
                forward_auth authelia:9091 {
                    uri /api/authz/forward-auth
                    copy_headers Remote-User Remote-Groups
                }
                reverse_proxy app:80
            }
            auth.example.com {
                reverse_proxy authelia:9091
            }
        """})
        admin = rules_of(doc, '/admin/', 'example.com')[0]
        self.assertEqual((controls(admin), admin['evidence'][0]['unrestricted']), ([('auth_basic', None)], False))
        rest = rules_of(doc, '/', 'example.com')[0]
        self.assertEqual((stops(rest), controls(rest)), ({('/admin/', None, True)}, []))
        app = rules_of(doc, '/', 'app.example.com')[0]
        self.assertEqual(controls(app), [('auth_request', None)])
        portal = rules_of(doc, '/', 'auth.example.com')[0]
        self.assertEqual((portal['target_service'], controls(portal)), ('authelia', []))

    def test_environment_placeholders(self):
        doc = self.scan({
            'proxy/Caddyfile': """
                {$APP_DOMAIN} {
                    reverse_proxy {$UPSTREAM:app:8080}
                }
                {$OTHER_DOMAIN} {
                    reverse_proxy other:80
                }
                {$THIRD:api.example.com} {
                    reverse_proxy {env.API_HOST}:9000
                    reverse_proxy /x/* {$MISSING_UPSTREAM}
                }
            """,
            'docker-compose.yml': """
                services:
                  proxy:
                    image: caddy:2
                    environment:
                      APP_DOMAIN: shop.example.com
                      API_HOST: api
                    volumes:
                      - ./proxy/Caddyfile:/etc/caddy/Caddyfile
            """})
        self.assertEqual(rules_of(doc, '/', 'shop.example.com')[0]['target_service'], 'app')
        other = [r for r in doc['rules'] if r['target_service'] == 'other'][0]['evidence'][0]
        self.assertEqual((other.get('host'), other['host_unresolved']), (None, '{$OTHER_DOMAIN}'))
        self.assertEqual(rules_of(doc, '/', 'api.example.com')[0]['target_service'], 'api')
        self.assertIn('target address is set by an environment variable', [s['reason'] for s in doc['skipped']])

    def test_snippets_file_imports_and_tokens(self):
        doc = self.scan({
            'Caddyfile': """
                (proxy) {
                    reverse_proxy {args[0]}:{args[1]}
                }
                (secure) {
                    basic_auth {
                        admin $2a$14$hash
                    }
                }
                import sites/*.caddy
                import conf/Caddyfile.shared
                example.com {
                    # a comment line
                    import proxy api 8080
                }
            """,
            'sites/shop.caddy': """
                shop.example.com {
                    import secure
                    reverse_proxy shop:80   # trailing comment
                }
            """,
            'sites/blog.caddy': """
                blog.example.com {
                    respond /hello "a } b { c" 200
                    respond /doc <<TXT
                        hi }
                        TXT 200
                    @legacy `{path}.startsWith("/legacy")`
                    reverse_proxy @legacy legacy:80
                    reverse_proxy blog:80 \\
                        blog:80
                }
            """,
            'conf/Caddyfile.shared': 'shared.example.com {\n  reverse_proxy shared:80\n}\n',
            'sites/missing.caddy': 'missing.example.com {\n  import does-not-exist.caddy\n  reverse_proxy m:80\n}\n'})
        self.assertEqual({r['from_service'] for r in doc['rules']}, {'caddy'})       # imported files are not read twice
        api = rules_of(doc, '/', 'example.com')[0]
        self.assertEqual((api['target_service'], api['evidence'][0]['upstream']), ('api', {'host': 'api', 'port': 8080}))
        shop = rules_of(doc, '/', 'shop.example.com')[0]
        self.assertEqual((shop['evidence'][0]['file'], controls(shop)), ('sites/shop.caddy', [('auth_basic', None)]))
        blog = [r for r in rules_of(doc, '/', 'blog.example.com') if r['target_service'] == 'blog'][0]
        self.assertEqual(stops(blog), {('/hello', None, False), ('/doc', None, False)})
        self.assertEqual(blog['conditions'], ['expression'])
        legacy = [r for r in doc['rules'] if r['target_service'] == 'legacy'][0]
        self.assertEqual(legacy['conditions'], ['expression'])
        self.assertEqual(len(rules_of(doc, '/', 'shared.example.com')), 1)
        missing = rules_of(doc, '/', 'missing.example.com')[0]
        self.assertEqual(controls(missing), [('import', None)])
        self.assertIn('imported file or snippet is not in the repository', ' | '.join(s['reason'] for s in doc['skipped']))

    def test_caddy_json(self):
        config = {'apps': {'http': {'servers': {'srv0': {'listen': [':443'], 'routes': [
            {'match': [{'host': ['api.example.com']}], 'terminal': True, 'handle': [{'handler': 'subroute', 'routes': [
                {'match': [{'path': ['/admin/*']}], 'handle': [{'handler': 'static_response', 'status_code': 403}]},
                {'match': [{'path': ['/internal/*'], 'not': [{'remote_ip': {'ranges': ['10.0.0.0/8']}}]}],
                 'handle': [{'handler': 'static_response', 'status_code': 403}]},
                {'match': [{'path': ['/v1/*']}], 'handle': [{'handler': 'rewrite', 'strip_path_prefix': '/v1'},
                                                           {'handler': 'reverse_proxy', 'upstreams': [{'dial': 'orders:8080'}]}]},
                {'handle': [{'handler': 'authentication', 'providers': {'http_basic': {'accounts': []}}},
                            {'handler': 'reverse_proxy', 'upstreams': [{'dial': 'web:3000'}]}]},
            ]}]}]}}}}}
        doc = self.scan({'deploy/caddy.json': json.dumps(config, indent=2), 'web/package.json': '{"name": "web"}'})
        self.assertEqual(route(doc, 'caddy', 'GET', '/v1/orders'), ('orders', '/orders'))
        web = rules_of(doc, '/')[0]
        self.assertEqual(stops(web), {('/admin/', 403, False), ('/v1/', None, True), ('/internal/', None, True)})
        self.assertEqual((web['evidence'][0]['host'], web['evidence'][0]['listen'], web['evidence'][0]['tls']),
                         ('api.example.com', [443], True))
        self.assertEqual(controls(web), [('auth_basic', None)])
        internal = rules_of(doc, '/internal/')[0]
        self.assertEqual((internal['target_service'], internal['conditions']), ('web', ['remoteaddr']))
        self.assertEqual(controls(internal), [('auth_basic', None), ('allow', '10.0.0.0/8'), ('deny', 'all')])

    def test_another_host_that_only_answers_is_a_peer_stop(self):
        doc = self.scan({'gw/Caddyfile': 'admin.example.com {\n  respond 403\n}\napi.example.com {\n  reverse_proxy api:80\n}\n'})
        peer = doc['rules'][0]['evidence'][0]['peer_stops']
        self.assertEqual([(p['prefix'], p['status'], p['host']) for p in peer], [('/', 403, 'admin.example.com')])

    def test_what_is_not_written_as_a_rule(self):
        doc = self.scan({'gw/Caddyfile': """
            example.com {
                @php path *.php
                reverse_proxy @php php:9000
                @mid path /a/*/b
                respond @mid 403
                reverse_proxy /dyn/* {
                    dynamic a backend.internal 8080
                }
                reverse_proxy /sock/* unix//run/app.sock
                reverse_proxy /ph/* {http.request.header.X-Upstream}
                php_fastcgi /legacy/* php:9000
                reverse_proxy app:80
            }
        """, 'broken/Caddyfile': 'example.com {\n  reverse_proxy app:80\n'})
        reasons = ' | '.join(s['reason'] for s in doc['skipped'])
        for reason in ('matches by suffix', 'dynamic upstreams', 'unix socket', 'uses a placeholder', 'php_fastcgi',
                       'could not be parsed'):
            self.assertIn(reason, reasons)
        app = rules_of(doc, '/')[0]
        self.assertEqual([r['target_service'] for r in doc['rules']], ['app'])
        self.assertEqual({d for d, _ in controls(app)}, {'reverse_proxy', 'respond'})   # earlier handlers with unknown paths
        self.assertFalse(app['evidence'][0]['unrestricted'])
        # php_fastcgi runs after a reverse_proxy without a matcher (Caddy's directive order): it never takes /legacy/
        self.assertNotIn(('/legacy/', None, True), stops(app))

    def test_parser(self):
        from sade_code_worker.scan.routing.caddy_routes import caddy_parse
        tree = caddy_parse('a.example.com {\n  respond "x } y" 200\n  header {\n    -Server\n  }\n}\n')
        self.assertEqual(tree[0]['block'][0]['args'], ['x } y', '200'])
        self.assertEqual(tree[0]['block'][1]['block'][0]['name'], '-Server')
        with self.assertRaises(ValueError):
            caddy_parse('a {\n}\n}\n')


if __name__ == '__main__':
    unittest.main()
