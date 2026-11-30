"""Route map: entry hosts, environments, sade-routing.yml declaration, connectivity of rules, exposure per API."""
import textwrap
import unittest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.analysis.sensitive.pipeline import analyze as classify
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.routing.gateway_routes import extract_route_map
from sade_code_worker.scan.routing.routing_ir import connectivity, exposure


def write(base, files):
    for rel, text in files.items():
        base[rel] = textwrap.dedent(text).lstrip()


def ops(*items):
    return {'operations': [{'service': s, 'method': m, 'path': p, 'source': {'file': f'{s}/src/main/java/A.java', 'line': 1}}
                           for s, m, p in items]}


class Base(unittest.TestCase):
    def setUp(self):
        self.base = {}

    def rules(self, doc, gateway=None):
        return [r for r in doc['rules'] if gateway in (None, r['from_service'])]


class EntryAndEnvironment(Base):
    def test_nginx_host_listen_tls_and_path_environment(self):
        write(self.base, {'deploy/prod/edge/nginx.conf': '''
            server {
              listen 443 ssl;
              server_name api.example.com *.example.com;
              location /api/ { proxy_pass http://order-service:8080/; }
            }
            server {
              listen 8443;
              location /internal/ { proxy_pass http://order-service:8080/; }
            }
            '''})
        doc = extract_route_map(self.base, {'operations': []})
        evidence = [r['evidence'][0] for r in doc['rules']]
        public = [e for e in evidence if e.get('host') == 'api.example.com'][0]
        self.assertEqual((public['listen'], public['tls'], public['env'], public['stage']), ([443], True, 'prod', 'live'))
        self.assertTrue(any(e.get('host_pattern') == '*.example.com' for e in evidence))
        internal = [e for e in evidence if e.get('listen') == [8443]][0]   # 8443 without ssl is not TLS
        self.assertFalse(internal['tls'])
        self.assertEqual({r['from_service'] for r in doc['rules']}, {'edge'})       # not named after the "prod" folder

    def test_spring_profiles_keep_both_targets_default_first(self):
        write(self.base, {'gateway/src/main/resources/application.yml': '''
            spring:
              application:
                name: api-gateway
              cloud:
                gateway:
                  routes:
                    - id: orders
                      uri: lb://order-service
                      predicates: [Path=/api/orders/**, Host=**.shop.com]
            ---
            spring:
              config:
                activate:
                  on-profile: prod
              cloud:
                gateway:
                  routes:
                    - id: orders
                      uri: lb://order-service-v2
                      predicates: [Path=/api/orders/**, Host=**.shop.com]
            '''})
        doc = extract_route_map(self.base, {'operations': []})
        rules = self.rules(doc, 'api-gateway')
        self.assertEqual([(r['target_service'], r['evidence'][0].get('env')) for r in rules],
                         [('order-service', None), ('order-service-v2', 'prod')])
        self.assertEqual(rules[0]['evidence'][0]['host_pattern'], '**.shop.com')
        self.assertFalse(any('Host' in s['reason'] or 'host' in s['reason'] for s in doc['skipped']))

    def test_ingress_tls_class_httproute_hostnames_and_kong_hosts(self):
        write(self.base, {'k8s/ingress.yaml': '''
            apiVersion: networking.k8s.io/v1
            kind: Ingress
            metadata: {name: public}
            spec:
              ingressClassName: nginx-external
              tls: [{hosts: [shop.example.com]}]
              rules:
                - host: shop.example.com
                  http: {paths: [{path: /api, pathType: Prefix, backend: {service: {name: api, port: {number: 80}}}}]}
            ---
            apiVersion: gateway.networking.k8s.io/v1
            kind: HTTPRoute
            metadata: {name: r}
            spec:
              parentRefs: [{name: gw}]
              hostnames: [a.example.com, b.example.com]
              rules: [{backendRefs: [{name: api}], matches: [{path: {type: PathPrefix, value: /v1}}]}]
            ''',
            'kong/kong.yml': '''
            _format_version: "3.0"
            services:
              - name: s
                url: http://api:8080
                routes: [{name: r, paths: [/k], hosts: [k.example.com]}]
            '''})
        doc = extract_route_map(self.base, {'operations': []})
        ingress = self.rules(doc, 'public')[0]['evidence'][0]
        self.assertEqual((ingress['host'], ingress['tls'], ingress['ingress_class']), ('shop.example.com', True, 'nginx-external'))
        self.assertEqual(sorted(r['evidence'][0]['host'] for r in self.rules(doc, 'gw')), ['a.example.com', 'b.example.com'])
        self.assertEqual(self.rules(doc, 'kong')[0]['evidence'][0]['host'], 'k.example.com')


class Declaration(Base):
    def test_declared_file_role_hosts_and_ignore(self):
        write(self.base, {
            'sade-routing.yml': '''
                version: 1
                gateways:
                  - name: edge
                    kind: nginx
                    files: ops/edge.rules          # one value without brackets
                    role: edge
                    hosts: api.example.com
                    env: prod
                  - name: broken
                    kind: haproxy
                ignore: old/**
                ''',
            'ops/edge.rules': 'server { location /api/ { proxy_pass http://order-service:8080/; } }\n',
            'old/nginx.conf': 'server { location /old/ { proxy_pass http://legacy:8080/; } }\n'})
        doc = extract_route_map(self.base, {'operations': []})
        self.assertEqual([(r['from_service'], r['target_service'], r['evidence'][0]['env']) for r in doc['rules']],
                         [('edge', 'order-service', 'prod')])
        gateway = doc['gateways'][0]
        self.assertEqual((gateway['role'], gateway['hosts']), ('edge', ['api.example.com']))
        self.assertEqual(len(doc['declaration']['problems']), 1)


class Connectivity(Base):
    def test_rule_outcomes_through_gateways(self):
        write(self.base, {'edge/nginx.conf': '''
            server {
              location /api/ { proxy_pass http://api-gateway:8080/; }
              location /pay/ { proxy_pass http://api-gateway:8080; }
              location /files/ { proxy_pass http://storage:9000/; }
            }
            ''',
            'gateway/src/main/resources/application.yml': '''
            spring:
              application: {name: api-gateway}
              cloud:
                gateway:
                  routes:
                    - {id: o, uri: lb://order-service, predicates: [Path=/orders/**]}
                    - {id: u, uri: lb://user-service, predicates: [Path=/users/**]}
            '''})
        report = ops(('order-service', 'GET', '/orders/{id}'), ('user-service', 'GET', '/profiles'))
        doc = extract_route_map(self.base, report)
        status = {(r['from_service'], r['path']): r['status'] for r in doc['reachability']}
        self.assertEqual(status[('api-gateway', '/orders')], 'REACHES_CODE')
        self.assertEqual(status[('api-gateway', '/users')], 'NO_MATCHING_OPERATION')
        self.assertEqual(status[('edge', '/api/')], 'REACHES_CODE')           # /api/orders/.. -> /orders/.. at the gateway
        self.assertEqual(status[('edge', '/pay/')], 'NO_FORWARD_RULE')        # the gateway has no /pay rule
        self.assertEqual(status[('edge', '/files/')], 'TARGET_NOT_IN_SCAN')
        chain = next(r for r in doc['reachability'] if r['path'] == '/api/')
        self.assertEqual(chain['hops'], ['edge', 'api-gateway', 'order-service'])



class Exposure(Base):
    def setUp(self):
        super().setUp()
        write(self.base, {
            'sade-routing.yml': """
                gateways:
                  - {name: edge, kind: nginx, role: edge, env: prod, files: [edge/nginx.conf]}
                  - {name: internal, kind: nginx, role: internal, env: prod, files: [internal/nginx.conf]}
                """,
            'edge/nginx.conf': """
                server {
                  listen 443 ssl;
                  server_name api.example.com;
                  location /api/ { proxy_pass http://api-gateway:8080/; }
                }
                """,
            'internal/nginx.conf': """
                server { listen 8081; location /ops/ { proxy_pass http://ops-service:8080/; } }
                """,
            'docker-compose.yml': """
                services:
                  edge: {image: nginx, ports: ["443:443"], volumes: ["./edge:/etc/nginx/conf.d"]}
                  internal: {image: nginx, volumes: ["./internal:/etc/nginx/conf.d"]}
                """,
            'gateway/src/main/resources/application.yml': """
                spring:
                  application: {name: api-gateway}
                  cloud:
                    gateway:
                      routes:
                        - {id: o, uri: lb://order-service, predicates: [Path=/orders/**]}
                """,
            'k8s/billing.yaml': """
                apiVersion: v1
                kind: Service
                metadata: {name: billing}
                spec: {type: LoadBalancer, selector: {app: billing}, ports: [{port: 80}]}
                ---
                apiVersion: apps/v1
                kind: Deployment
                metadata: {name: billing-deploy}
                spec:
                  template:
                    metadata: {labels: {app: billing}}
                    spec: {containers: [{name: c, image: "registry.local/billing-service:1.2", ports: [{containerPort: 8080}]}]}
                """})
        self.report = ops(('order-service', 'GET', '/orders/{id}'), ('ops-service', 'POST', '/jobs'),
                          ('billing-service', 'GET', '/invoices'), ('lonely', 'GET', '/x'))
        for i, op in enumerate(self.report['operations']): op['id'] = f'op{i}'
        self.doc = extract_route_map(self.base, self.report)
        self.exposed = exposure(self.doc, self.report['operations'])

    def test_outside_url_through_two_gateways(self):
        order = self.exposed['op0']
        self.assertEqual(order['status'], 'EXPOSED')
        url = order['urls'][0]
        self.assertEqual(url['url'], 'https://api.example.com/api/orders/{id}')
        self.assertEqual(url['gateways'], ['edge', 'api-gateway'])
        self.assertTrue(url['edge'])

    def test_internal_gateway_direct_service_and_unknown(self):
        self.assertEqual(self.exposed['op1']['status'], 'INTERNAL_ONLY')        # compose service without published ports
        self.assertEqual(self.exposed['op1']['urls'][0]['path'], '/ops/jobs')
        billing = self.exposed['op2']
        self.assertEqual(billing['status'], 'EXPOSED')                           # LoadBalancer Service selecting its pods
        self.assertEqual(billing['direct'][0]['name'], 'billing')
        self.assertNotIn('op3', self.exposed)

    def test_catalog(self):
        by_name = {c['name']: c for c in self.doc['catalog']}
        self.assertEqual(by_name['edge']['exposure'], 'public')
        self.assertEqual(by_name['billing']['service'], 'billing-service')
        self.assertEqual(by_name['billing-deploy']['ports'], [8080])



class ComposeOverride(Base):
    """docker-compose.prod.yml overrides the base file without repeating ports: the base file's ports still publish."""
    def test_override_keeps_ports_and_unpublished_is_not_internal_only(self):
        write(self.base, {
            'frontend/nginx.conf': 'server { listen 80; location /api/ { proxy_pass http://gateway:8000; } }\n',
            'docker-compose.yml': """
                services:
                  frontend: {image: nginx, ports: ["80:80"], volumes: ["./frontend/nginx.conf:/etc/nginx/nginx.conf"]}
                  identity: {build: ./identity}
                """,
            'docker-compose.prod.yml': """
                services:
                  frontend: {image: nginx, volumes: ["./frontend/nginx.conf:/etc/nginx/nginx.conf"]}
                """})
        report = ops(('gateway', 'GET', '/api/health'), ('identity', 'POST', '/login'))
        report['operations'][0]['source']['file'] = 'gateway/main.go'
        report['operations'][1]['source']['file'] = 'identity/main.go'
        for i, op in enumerate(report['operations']): op['id'] = f'op{i}'
        exposed = exposure(extract_route_map(self.base, report), report['operations'])
        self.assertEqual(exposed['op0']['status'], 'UNKNOWN')
        self.assertIsNone(exposed['op0']['urls'][0].get('edge'))
        self.assertEqual(exposed['op1']['status'], 'UNKNOWN')                 # no port, but a gateway in code may forward to it
        self.assertIn('no port published', exposed['op1']['reason'])

    def test_port_published_only_in_dev_file_is_not_exposed(self):
        write(self.base, {
            'docker-compose.yml': """
                services:
                  identity: {build: ./identity}
                """,
            'docker/docker-compose-dev.yml': """
                services:
                  identity: {build: ../identity, ports: ["8080:8080"]}
                """})
        report = ops(('identity', 'POST', '/login'))
        report['operations'][0].update(id='op0', source={'file': 'identity/main.go', 'line': 1})
        got = exposure(extract_route_map(self.base, report), report['operations'])['op0']
        self.assertEqual(got['status'], 'UNKNOWN')
        self.assertIn('development configuration', got['reason'])



def rule(gateway, target, prefix='/', methods=None, conditions=None, host=None):
    """An nginx rule with no access directives in prod; one on a host is a gateway declared as the edge."""
    r = {'from_service': gateway, 'target_service': target, 'match': {'prefix': prefix},
         'evidence': [{'file': f'{gateway}/nginx.conf', 'line': 1, 'kind': 'nginx', 'env': 'prod', 'unrestricted': True,
                       **({'host': host, 'entry_role': 'edge'} if host else {})}]}
    if methods: r['match']['methods'] = methods
    if conditions: r['conditions'] = conditions
    return r


def chain(n):
    """g0 -> g1 -> ... -> g(n-1) -> svc: n rules, the first one on a public host."""
    return [rule(f'g{k}', f'g{k + 1}' if k < n - 1 else 'svc', host='api.example.com' if k == 0 else None) for k in range(n)]


def op(method='GET', path='/x', service='svc'):
    return {'id': 'op', 'service': service, 'method': method, 'path': path, 'source': {'file': 'svc/A.java', 'line': 1}}


class HopLimit(unittest.TestCase):
    """Forwards (reachability) and backwards (exposure) walk the same chains: at most MAX_HOPS (8) rules."""

    def test_eight_rules_reach_both_ways(self):
        rules = chain(8)
        self.assertEqual(connectivity(rules, [op()], {})[0]['status'], 'REACHES_CODE')
        got = exposure({'rules': rules}, [op()])['op']
        self.assertEqual(got['status'], 'EXPOSED')
        self.assertEqual(got['urls'][0]['gateways'], [f'g{k}' for k in range(8)])

    def test_nine_rules_are_cut_both_ways_and_backwards_is_unknown(self):
        rules = chain(9)
        reach = {r['rule']: r['status'] for r in connectivity(rules, [op()], {})}
        self.assertEqual(reach[0], 'TOO_MANY_HOPS')
        # the chain from rule 1 holds 8 rules: an outcome cut in rule 0's walk is not reused for it
        self.assertEqual(reach[1], 'REACHES_CODE')
        got = exposure({'rules': rules}, [op()])['op']
        self.assertEqual(got['status'], 'UNKNOWN')
        self.assertEqual(got['urls'], [])                      # g1 is not where the request enters: no URL from the cut
        self.assertIn('longer than 8', got['reason'])

    def test_loop_is_told_apart_from_the_limit(self):
        rules = [rule('g1', 'g2'), rule('g2', 'g1')]
        self.assertEqual({r['status'] for r in connectivity(rules, [op()], {})}, {'LOOP'})
        rules = [rule('g1', 'g2', host='api.example.com'), rule('g2', 'g1'), rule('g2', 'svc')]
        got = exposure({'rules': rules}, [op()])['op']
        self.assertEqual(got['status'], 'EXPOSED')             # g1 -> g2 -> svc enters at the public g1
        internal = [rule('g1', 'g2'), rule('g2', 'g1'), rule('g2', 'svc')]
        got = exposure({'rules': internal}, [op()])['op']
        self.assertEqual(got['status'], 'UNKNOWN')
        self.assertIn('loops', got['reason'])                  # not INTERNAL_ONLY, not "too many hops"


class ManyWays(unittest.TestCase):
    """Gateways in a row, each with rules that overlap: the walk back is read once per gateway, at most 20 ways."""

    @staticmethod
    def layers(stages, width=7):
        return [rule(f'g{k}', f'g{k + 1}' if k < stages - 1 else 'svc', host='api.example.com' if k == 0 else None)
                for k in range(stages) for _ in range(width)]

    def walk(self, rules):
        from unittest import mock
        from sade_code_worker.scan.routing import routing_ir
        with mock.patch.object(routing_ir, 'unrewrite', wraps=routing_ir.unrewrite) as read:
            got = exposure({'rules': rules}, [op()])['op']
        return got, read.call_count

    def test_overlapping_rules_are_read_once_per_gateway(self):
        got, reads = self.walk(self.layers(7))                  # 7**7 ways in
        self.assertLess(reads, 5000)
        self.assertEqual(got['status'], 'EXPOSED')
        self.assertEqual(len(got['urls']), 20)

    def test_a_chain_past_the_limit_is_cut_without_walking_every_way(self):
        got, reads = self.walk(self.layers(9))
        self.assertLess(reads, 5000)
        self.assertEqual(got['status'], 'UNKNOWN')
        self.assertIn('longer than 8', got['reason'])


class Methods(unittest.TestCase):
    def test_star_operation_is_not_read_as_get(self):
        rules = [rule('edge', 'svc', methods=['POST'], host='api.example.com')]
        got = exposure({'rules': rules}, [op('*')])['op']
        self.assertEqual(got['status'], 'EXPOSED')
        self.assertEqual(got['urls'][0]['methods'], ['POST'])  # every method in code, only POST through the gateway

    def test_every_method_of_a_rule_is_walked_on(self):
        rules = [rule('edge', 'gw', methods=['GET', 'POST']), rule('gw', 'svc', methods=['POST'])]
        reach = {r['rule']: r['status'] for r in connectivity(rules, [op('POST')], {})}
        self.assertEqual(reach[0], 'REACHES_CODE')             # not only the first method (GET) of the edge rule

    def test_middle_hop_method_mismatch_is_not_a_branch(self):
        rules = [rule('edge', 'gw', methods=['GET']), rule('gw', 'svc', methods=['POST'])]
        reach = {r['rule']: r['status'] for r in connectivity(rules, [op('POST')], {})}
        self.assertEqual(reach[0], 'NO_FORWARD_RULE')
        got = exposure({'rules': rules}, [op('POST')])['op']
        self.assertEqual(got['urls'][0]['gateways'], ['gw'])   # the GET-only edge rule does not carry it

    def test_final_operation_method_is_checked(self):
        rules = [rule('edge', 'svc', methods=['GET'])]
        reach = connectivity(rules, [op('POST')], {})
        self.assertEqual(reach[0]['status'], 'NO_MATCHING_OPERATION')
        self.assertEqual(connectivity(rules, [op('*')], {})[0]['status'], 'REACHES_CODE')


# the edge is public because it is declared so (an nginx server_name alone is not proof)
DECLARED_EDGE = "gateways:\n  - {name: edge, kind: nginx, role: edge, env: prod, files: [edge/nginx.conf]}\n"


class UnreadConditions(Base):
    """Header / RemoteAddr / allow-deny decide who gets through: such a rule alone never makes an API EXPOSED."""

    def scg(self, predicates):
        write(self.base, {
            'sade-routing.yml': DECLARED_EDGE,
            'edge/nginx.conf': """
                server {
                  listen 443 ssl;
                  server_name api.example.com;
                  location / { proxy_pass http://api-gateway:8080; }
                }
                """,
            'gateway/src/main/resources/application.yml': f"""
                spring:
                  application: {{name: api-gateway}}
                  cloud:
                    gateway:
                      routes:
                        - {{id: o, uri: lb://order-service, predicates: [{predicates}]}}
                """})
        report = ops(('order-service', 'GET', '/orders/{id}'))
        report['operations'][0]['id'] = 'op0'
        doc = extract_route_map(self.base, report)
        return doc, exposure(doc, report['operations'])['op0']

    def test_header_and_remote_addr_predicates(self):
        doc, got = self.scg('"Path=/orders/**", "Header=X-Internal, true", "RemoteAddr=10.0.0.0/8"')
        self.assertEqual(self.rules(doc, 'api-gateway')[0]['conditions'], ['header', 'remoteaddr'])
        self.assertEqual(got['status'], 'UNKNOWN')
        self.assertEqual(got['urls'][0]['conditions'], ['header', 'remoteaddr'])
        self.assertIn('header, remoteaddr', got['reason'])

    def test_weight_is_not_a_condition_on_who_gets_in(self):
        doc, got = self.scg('"Path=/orders/**", "Weight=group1, 8"')
        self.assertNotIn('conditions', self.rules(doc, 'api-gateway')[0])
        self.assertEqual(got['status'], 'EXPOSED')

    def test_nginx_allow_deny(self):
        write(self.base, {'sade-routing.yml': DECLARED_EDGE, 'edge/nginx.conf': """
            server {
              listen 443 ssl;
              server_name api.example.com;
              location /admin/ { allow 10.0.0.0/8; deny all; proxy_pass http://admin-service:8080/; }
              location /shop/ { proxy_pass http://shop-service:8080/; }
            }
            """})
        report = ops(('admin-service', 'GET', '/users'), ('shop-service', 'GET', '/items'))
        for i, o in enumerate(report['operations']): o['id'] = f'op{i}'
        got = exposure(extract_route_map(self.base, report), report['operations'])
        self.assertEqual(got['op0']['status'], 'UNKNOWN')
        self.assertEqual(got['op0']['urls'][0]['conditions'], ['remoteaddr'])
        self.assertEqual(got['op1']['status'], 'EXPOSED')

    def conditions(self, files):
        write(self.base, files)
        return {r['match'].get('prefix') or r['match'].get('segment_prefix') or r['match'].get('exact'): r.get('conditions')
                for r in extract_route_map(self.base, {'operations': []})['rules']}

    def test_kong_ip_restriction_on_route_service_global_and_route_headers(self):
        got = self.conditions({'kong/kong.yml': '''
            _format_version: "3.0"
            services:
              - name: admin
                url: http://admin-service:8080
                plugins: [{name: ip-restriction, config: {allow: [10.0.0.0/8]}}]
                routes: [{name: a, paths: [/admin]}]
              - name: shop
                url: http://shop-service:8080
                routes:
                  - {name: s, paths: [/shop]}
                  - {name: r, paths: [/report], plugins: [{name: ip-restriction, enabled: false}, {name: rate-limiting}]}
                  - {name: h, paths: [/beta], headers: {x-beta: ["1"]}}
                  - {name: t, paths: [/old]}
                  - {name: c, paths: [/mine]}
            plugins:
              - {name: request-termination, route: t}
              - {name: ip-restriction, consumer: bob}
              - {name: key-auth}
            '''})
        self.assertEqual(got, {'/admin': ['remoteaddr'], '/shop': None, '/report': None, '/beta': ['header'],
                               '/old': ['request-termination'], '/mine': None})

    def test_kong_global_ip_restriction_reaches_every_route(self):
        got = self.conditions({'kong.yml': '''
            _format_version: "3.0"
            services: [{name: s, url: http://shop-service:8080, routes: [{name: s, paths: [/shop]}]}]
            plugins: [{name: ip-restriction, config: {deny: [1.2.3.4]}}]
            '''})
        self.assertEqual(got, {'/shop': ['remoteaddr']})

    def ingress(self, name, path, annotations):
        return f'''
            apiVersion: networking.k8s.io/v1
            kind: Ingress
            metadata:
              name: {name}
              annotations: {annotations}
            spec:
              rules: [{{http: {{paths: [{{path: {path}, pathType: Prefix, backend: {{service: {{name: api, port: {{number: 80}}}}}}}}]}}}}]
            '''

    def test_ingress_controller_annotations(self):
        docs = '---'.join([
            self.ingress('a', '/allow', '{nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"}'),
            self.ingress('b', '/alb', '{alb.ingress.kubernetes.io/inbound-cidrs: "10.0.0.0/8"}'),
            self.ingress('c', '/snippet', '{nginx.ingress.kubernetes.io/server-snippet: "allow 10.0.0.0/8; deny all;"}'),
            self.ingress('d', '/canary', '{nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-by-header: x-c}'),
            self.ingress('e', '/weight', '{nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-weight: "10"}'),
            self.ingress('f', '/open', '{nginx.ingress.kubernetes.io/rewrite-target: /}'),
            self.ingress('g', '/kong', '{konghq.com/plugins: "only-office, limit"}'),
            self.ingress('h', '/kong-unknown', '{konghq.com/plugins: not-in-scan}'),
            self.ingress('i', '/traefik', '{traefik.ingress.kubernetes.io/router.middlewares: "web-office@kubernetescrd"}'),
            self.ingress('j', '/traefik-strip', '{traefik.ingress.kubernetes.io/router.middlewares: "web-strip@kubernetescrd"}'),
        ])
        got = self.conditions({'k8s/ingress.yaml': docs, 'k8s/plugins.yaml': '''
            apiVersion: configuration.konghq.com/v1
            kind: KongPlugin
            metadata: {name: only-office}
            plugin: ip-restriction
            ---
            apiVersion: configuration.konghq.com/v1
            kind: KongPlugin
            metadata: {name: limit}
            plugin: rate-limiting
            ---
            apiVersion: traefik.io/v1alpha1
            kind: Middleware
            metadata: {name: office, namespace: web}
            spec: {ipAllowList: {sourceRange: [10.0.0.0/8]}}
            ---
            apiVersion: traefik.io/v1alpha1
            kind: Middleware
            metadata: {name: strip, namespace: web}
            spec: {stripPrefix: {prefixes: [/x]}}
            '''})
        self.assertEqual(got, {
            '/allow': ['remoteaddr'], '/alb': ['remoteaddr'], '/snippet': ['remoteaddr'], '/canary': ['header'],
            '/weight': None, '/open': None, '/kong': ['remoteaddr'], '/kong-unknown': ['kong-plugin'],
            '/traefik': ['remoteaddr'], '/traefik-strip': None})

    def test_kong_global_cluster_plugin_reaches_kong_ingresses_only(self):
        kong = self.ingress('k', '/k', '{kubernetes.io/ingress.class: kong}')
        other = self.ingress('n', '/n', '{kubernetes.io/ingress.class: nginx}')
        got = self.conditions({'k8s/ingress.yaml': kong + '---' + other, 'k8s/global.yaml': '''
            apiVersion: configuration.konghq.com/v1
            kind: KongClusterPlugin
            metadata: {name: office-only, labels: {global: "true"}}
            plugin: ip-restriction
            '''})
        self.assertEqual(got, {'/k': ['remoteaddr'], '/n': None})

    def test_httproute_header_and_query_matches(self):
        got = self.conditions({'k8s/route.yaml': '''
            apiVersion: gateway.networking.k8s.io/v1
            kind: HTTPRoute
            metadata: {name: r}
            spec:
              parentRefs: [{name: gw}]
              rules:
                - backendRefs: [{name: api}]
                  matches:
                    - {path: {type: PathPrefix, value: /beta}, headers: [{name: x-beta, value: "1"}]}
                    - {path: {type: PathPrefix, value: /q}, queryParams: [{name: v, value: "2"}]}
                    - {path: {type: PathPrefix, value: /open}}
            '''})
        self.assertEqual(got, {'/beta': ['header'], '/q': ['query'], '/open': None})


class EndToEnd(unittest.TestCase):
    """The snapshot scan writes nginx routes as flow edges, exposure on each API, and passes the sensitive-rule contract."""
    def test_nginx_edge_to_spring_service(self):
        files = {
            "sade-routing.yml": ("gateways:\n  - {name: edge, kind: nginx, role: edge, env: prod, files: [deploy/prod/nginx.conf]}\n"
                                 "services:\n  - {name: order-service, exposure: internal}\n"),
            "pom.xml": "<project><artifactId>orders</artifactId><dependencies><dependency><artifactId>spring-boot-starter-actuator"
                       "</artifactId></dependency></dependencies></project>",
            "src/main/resources/application.yml": "spring:\n  application:\n    name: order-service\n",
            "src/main/java/shop/App.java": "package shop;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App {}\n",
            "src/main/java/shop/OrderController.java": (
                "package shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class OrderController {\n"
                '  @GetMapping("/orders/{id}") public String get(@PathVariable String id) { return id; }\n}\n'),
            "deploy/prod/nginx.conf": ("server {\n  listen 443 ssl;\n  server_name api.example.com;\n"
                                       "  location /api/ { proxy_pass http://order-service:8080/; }\n}\n"),
        }
        artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files), "scan-1")
        inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
        order = next(api for api in inventory["apis"] if api["path"] == "/orders/{id}")
        self.assertEqual(order["exposure"]["status"], "EXPOSED")
        self.assertEqual(order["exposure"]["urls"][0]["url"], "https://api.example.com/api/orders/{id}")
        route = next(edge for edge in flow["edges"] if edge["kind"] == "route")
        self.assertEqual((route["route"]["gateway_kind"], route["route"]["match"]["path"], route["route"]["tls"]), ("nginx", "/api/", True))
        self.assertEqual(flow["nodes"][route["to"]]["name"], "order-service")
        self.assertEqual(flow["routing"]["reachability"][0]["status"], "REACHES_CODE")
        bundle = {"inventory": inventory, "flow": flow,
                  "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                              for name, document in artifacts.items() if name.startswith("OpenAPI/")}}
        report, _ = classify(bundle, {}, "2026-11-24T00:00:00+09:00")
        self.assertIn(report["status"], {"completed", "partial"})

    def test_gateway_route_conditions_reach_the_flow_edges(self):
        """Spring Cloud Gateway in application.yml (analyzer edge) and in Java code (route-map edge) both keep their
        Header / RemoteAddr predicates as route.conditions, and the artifacts still pass the contract."""
        controller = ('package shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n'
                      'public class OrderController {\n  @GetMapping("/orders") public String list() { return ""; }\n}\n')
        files = {
            "gateway/pom.xml": "<project><artifactId>gateway</artifactId></project>",
            "gateway/src/main/resources/application.yml": (
                "spring:\n  application:\n    name: gateway\n  cloud:\n    gateway:\n      routes:\n"
                "        - id: orders\n          uri: lb://order-service\n"
                "          predicates:\n            - Path=/orders/**\n            - Header=X-Internal, true\n"),
            "gateway/src/main/java/gw/Routes.java": (
                "package gw;\nclass Routes {\n  RouteLocator routes(RouteLocatorBuilder b) {\n"
                '    return b.routes().route("admin", r -> r.path("/admin/**").and().remoteAddr("10.0.0.0/8")'
                '.uri("http://order-service:8080")).build();\n  }\n}\n'),
            "orders/pom.xml": "<project><artifactId>orders</artifactId></project>",
            "orders/src/main/resources/application.yml": "spring:\n  application:\n    name: order-service\n",
            "orders/src/main/java/shop/App.java": "package shop;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App {}\n",
            "orders/src/main/java/shop/OrderController.java": controller,
        }
        artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files), "scan-1")
        flow = artifacts["code_flow.json"]
        conditions = {edge["route"].get("route_id"): edge["route"].get("conditions") for edge in flow["edges"] if edge["kind"] == "route"}
        self.assertEqual(conditions.get("orders"), ["header"])
        self.assertEqual(conditions.get("admin"), ["remoteaddr"])
        # the long form (- name: Header / args:) is the same predicate
        files["gateway/src/main/resources/application.yml"] = textwrap.dedent("""\
            spring:
              application:
                name: gateway
              cloud:
                gateway:
                  routes:
                    - id: orders
                      uri: lb://order-service
                      predicates:
                        - name: Path
                          args:
                            pattern: /orders/**
                        - name: Header
                          args:
                            header: X-Internal
                            regexp: 'true'
                        - name: Weight
                          args:
                            group: g
                            weight: 8
            """)
        long_form = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files), "scan-2")
        edges = {edge["route"].get("route_id"): edge["route"] for edge in long_form["code_flow.json"]["edges"] if edge["kind"] == "route"}
        self.assertEqual(edges["orders"].get("conditions"), ["header"])
        rules = {r["evidence"][0].get("route_id"): r for r in extract_route_map(files, {"operations": []})["rules"]}
        self.assertEqual(rules["orders"].get("conditions"), ["header"])
        bundle = {"inventory": artifacts["code_inventory.json"], "flow": flow,
                  "openapi": {name.removeprefix("OpenAPI/").removesuffix(".json"): document
                              for name, document in artifacts.items() if name.startswith("OpenAPI/")}}
        report, _ = classify(bundle, {}, "2026-11-24T00:00:00+09:00")
        self.assertIn(report["status"], {"completed", "partial"})


if __name__ == '__main__':
    unittest.main()
