"""sade-routing.yml / scan-request routing YAML: checks, file matching, the scan using it, and observation levels."""
from sade_common.routing_declaration import check, parse, validate as validate_declaration
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.routing.routing_ir import observation_level


class TestValidateDeclaration:
    def test_valid_minimal(self):
        doc = {'gateways': [{'name': 'edge', 'kind': 'nginx', 'files': ['nginx.conf']}]}
        problems, normalized = validate_declaration(doc)
        assert not problems
        assert normalized['version'] == 1
        assert len(normalized['gateways']) == 1
        assert normalized['gateways'][0]['name'] == 'edge'
        assert normalized['gateways'][0]['kind'] == 'nginx'

    def test_non_dict_rejected(self):
        problems, normalized = validate_declaration("not a dict")
        assert problems == ['the document must be a YAML mapping']
        assert normalized is None

    def test_unsupported_version(self):
        doc = {'version': 2, 'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a']}]}
        problems, _ = validate_declaration(doc)
        assert any('unsupported version' in p for p in problems)

    def test_version_1_accepted(self):
        for v in (1, '1', None):
            doc = {'version': v, 'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a']}]}
            problems, _ = validate_declaration(doc)
            assert not any('unsupported version' in p for p in problems)

    def test_gateway_missing_name(self):
        doc = {'gateways': [{'kind': 'nginx', 'files': ['a']}]}
        problems, normalized = validate_declaration(doc)
        assert any('requires a non-empty name' in p for p in problems)
        assert len(normalized['gateways']) == 0

    def test_gateway_invalid_kind(self):
        doc = {'gateways': [{'name': 'x', 'kind': 'haproxy', 'files': ['a']}]}
        problems, _ = validate_declaration(doc)
        assert any('kind must be one of' in p for p in problems)

    def test_gateway_missing_files(self):
        doc = {'gateways': [{'name': 'x', 'kind': 'nginx'}]}
        problems, normalized = validate_declaration(doc)
        assert any('files is required' in p for p in problems)

    def test_gateway_invalid_role(self):
        doc = {'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a'], 'role': 'public'}]}
        problems, _ = validate_declaration(doc)
        assert any('role must be edge or internal' in p for p in problems)

    def test_gateway_valid_roles(self):
        for role in ('edge', 'internal'):
            doc = {'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a'], 'role': role}]}
            problems, normalized = validate_declaration(doc)
            assert not any('role' in p for p in problems)
            assert normalized['gateways'][0]['role'] == role

    def test_hosts_normalized_to_lowercase(self):
        doc = {'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a'], 'hosts': ['API.Example.COM']}]}
        _, normalized = validate_declaration(doc)
        assert normalized['gateways'][0]['hosts'] == ['api.example.com']

    def test_services_valid(self):
        doc = {'services': [{'name': 'order-svc', 'exposure': 'internal', 'hosts': ['order.local']}]}
        problems, normalized = validate_declaration(doc)
        assert not problems
        assert len(normalized['services']) == 1
        assert normalized['services'][0]['name'] == 'order-svc'
        assert normalized['services'][0]['exposure'] == 'internal'

    def test_services_missing_name(self):
        doc = {'services': [{'exposure': 'internal'}]}
        problems, _ = validate_declaration(doc)
        assert any('requires a name' in p for p in problems)

    def test_services_invalid_exposure(self):
        doc = {'services': [{'name': 'x', 'exposure': 'private'}]}
        problems, _ = validate_declaration(doc)
        assert any('exposure must be public or internal' in p for p in problems)

    def test_ignore_patterns(self):
        doc = {'ignore': ['legacy/**', 'test/*']}
        _, normalized = validate_declaration(doc)
        assert normalized['ignore'] == ['legacy/**', 'test/*']

    def test_ignore_single_string(self):
        doc = {'ignore': 'legacy/**'}
        _, normalized = validate_declaration(doc)
        assert normalized['ignore'] == ['legacy/**']

    def test_name_truncated_at_100(self):
        doc = {'gateways': [{'name': 'x' * 200, 'kind': 'nginx', 'files': ['a']}]}
        _, normalized = validate_declaration(doc)
        assert len(normalized['gateways'][0]['name']) == 100

    def test_env_preserved(self):
        doc = {'gateways': [{'name': 'x', 'kind': 'nginx', 'files': ['a'], 'env': 'prod'}]}
        _, normalized = validate_declaration(doc)
        assert normalized['gateways'][0]['env'] == 'prod'

    def test_gateway_non_dict_entry(self):
        doc = {'gateways': ['not-a-dict']}
        problems, _ = validate_declaration(doc)
        assert any('must be a mapping' in p for p in problems)


class TestCheck:
    def test_git_paths_preserve_case_even_on_case_insensitive_hosts(self):
        text = "gateways: [{name: edge, kind: nginx, files: ['config/edge.*']}]"
        result = check(text, ["Config/edge.conf", "config/Edge.conf", "config/edge.cfg"])
        assert result["gateways"][0]["files"] == ["config/edge.cfg"]

    def test_invalid_gateway_and_service_types_return_actionable_errors(self):
        for text, reason in (("gateways: {edge: 1}", "gateways must be a list"),
                             ("services: true", "services must be a list"),
                             ("gateways: [{name: edge, kind: [nginx]}]", "kind must be one of")):
            assert any(reason in problem for problem in check(text, [])["problems"])

    def test_not_yaml(self):
        assert parse("gateways: [")[1] == ["not readable as YAML (ParserError)"]

    def test_matched_files_and_missing_patterns_are_listed(self):
        text = "gateways:\n  - name: edge\n    kind: nginx\n    role: edge\n    files: [infra/gateway/*.conf, infra/old/*.conf]\n"
        result = check(text, ["infra/gateway/prod.conf", "infra/gateway/dev.conf", "src/App.java"])
        assert result["gateways"][0]["files"] == ["infra/gateway/dev.conf", "infra/gateway/prod.conf"]
        assert result["gateways"][0]["unmatched"] == ["infra/old/*.conf"]
        assert result["problems"] == ["gateways[0] (edge): no file matches infra/old/*.conf"]

    def test_invalid_document_lists_its_problems(self):
        assert check("- a\n- b\n", ["x"])["problems"] == ["the document must be a YAML mapping"]


ORDER_FILES = {
    "src/main/resources/application.yml": "spring:\n  application:\n    name: order-service\n",
    "src/main/java/shop/App.java": "package shop;\n@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class App {}\n",
    "src/main/java/shop/OrderController.java": (
        "package shop;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class OrderController {\n"
        '  @GetMapping("/orders/{id}") public String get(@PathVariable String id) { return id; }\n}\n'),
    # a name the gateway search does not look for
    "infra/gateway/edge.cfg": ("server {\n  listen 443 ssl;\n  server_name shop.example.com;\n"
                               "  location /shop/ { proxy_pass http://order-service:8080/; }\n}\n"),
}
DECLARATION = ("gateways:\n  - name: edge-nginx\n    kind: nginx\n    role: edge\n    env: prod\n"
               "    files: [infra/gateway/*.cfg]\n")


def scan(files, declaration=None):
    snapshot = SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files)
    return scan_snapshot(snapshot, "scan-1", routing_declaration=declaration)


class TestScanRequestDeclaration:
    def test_profile_preview_and_selection_are_independent_of_routing_environment(self):
        from sade_common.spring_profiles import candidate_file, discover
        from sade_code_worker.analysis.sensitive.validation import validate_bundle

        controller = "src/main/java/shop/OrderController.java"
        files = {**ORDER_FILES, controller: ORDER_FILES[controller].replace("/orders/{id}", "${orders.path}/{id}"),
                 "src/main/resources/application.properties": "spring.profiles.group.production[0]=prod\n",
                 "src/main/resources/application-dev.properties": "orders.path=/internal/orders\n",
                 "src/main/resources/application-prod.properties": "orders.path=/orders\n"}
        candidates, partial = discover(list(files), {p: v for p, v in files.items() if candidate_file(p)})
        assert not partial
        assert [(r["module"], r["service"], [p["name"] for p in r["profiles"]]) for r in candidates] == [
            (".", "order-service", ["dev", "prod", "production"])]
        snapshot = SourceSnapshot("example/shop", "https://github.com/example/shop", "d" * 40, None, files)
        for selected, path, active in (("dev", "/internal/orders/{id}", ["dev"]),
                                       ("production", "/orders/{id}", ["production", "prod"])):
            artifacts = scan_snapshot(snapshot, "profile-routing", profiles={"order-service": [selected], "missing": ["qa"]},
                                      routing_declaration=DECLARATION)
            inv, routing = artifacts["code_inventory.json"], artifacts["code_flow.json"]["routing"]
            validate_bundle({"inventory": inv, "flow": artifacts["code_flow.json"],
                             "openapi": {"order-service": artifacts["OpenAPI/order-service.json"]}})
            api, = inv["apis"]
            assert api["path"] == path
            assert api["exposure"]["urls"][0]["url"] == "https://shop.example.com/shop" + path
            assert inv["active_profiles"]["."]["profiles"] == active
            assert inv["active_profiles"]["."]["requested_profiles"] == [selected]
            assert inv["unapplied_profile_services"] == ["missing"]
            assert routing["source"] == "request" and routing["declaration"]["gateways"][0]["env"] == "prod"
        assert scan(ORDER_FILES)["code_flow.json"]["routing"]["source"] == "automatic"
        assert scan({**ORDER_FILES, "sade-routing.yml": DECLARATION})["code_flow.json"]["routing"]["source"] == "repository"

    def test_a_declared_file_connects_the_outside_path_to_the_service(self):
        artifacts = scan(ORDER_FILES, DECLARATION)
        order = next(api for api in artifacts["code_inventory.json"]["apis"] if api["path"] == "/orders/{id}")
        assert order["exposure"]["urls"][0]["url"] == "https://shop.example.com/shop/orders/{id}"
        route = next(edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "route")
        assert route["evidence"] == [{"file": "infra/gateway/edge.cfg", "line": 4}]
        assert artifacts["code_flow.json"]["routing"]["declaration"]["file"] == "scan request"

    def test_without_a_declaration_the_file_is_not_read(self):
        artifacts = scan(ORDER_FILES)
        assert not [edge for edge in artifacts["code_flow.json"]["edges"] if edge["kind"] == "route"]

    def test_the_request_declaration_replaces_the_repository_file(self):
        files = {**ORDER_FILES, "sade-routing.yml": "gateways:\n  - name: old\n    kind: kong\n    files: [kong.yml]\n"}
        declaration = scan(files, DECLARATION)["code_flow.json"]["routing"]["declaration"]
        assert [gateway["name"] for gateway in declaration["gateways"]] == ["edge-nginx"]
        assert "sade-routing.yml in the repository was not read" in declaration["problems"][0]


class TestObservationLevel:
    def test_config_kinds(self):
        for kind in ('nginx', 'spring-cloud-gateway', 'zuul', 'kong'):
            assert observation_level(kind) == 'config'

    def test_deploy_kinds(self):
        for kind in ('kubernetes-ingress', 'kubernetes-httproute', 'kubernetes-service',
                      'kubernetes-workload', 'compose'):
            assert observation_level(kind) == 'deploy'

    def test_declared_kinds(self):
        assert observation_level('declared') == 'declared'
        assert observation_level('spring') == 'declared'

    def test_unknown_defaults_to_config(self):
        assert observation_level('unknown-thing') == 'config'
        assert observation_level('') == 'config'
