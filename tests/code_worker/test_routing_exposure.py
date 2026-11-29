"""Route map: entry hosts, environments, sade-routing.yml declaration, connectivity of rules, exposure per API."""
import textwrap
import unittest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.analysis.sensitive.pipeline import analyze as classify
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.routing.gateway_routes import extract_route_map
from sade_code_worker.scan.routing.routing_ir import exposure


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


if __name__ == '__main__':
    unittest.main()
