"""PR 2 (old linkers removed) keeps PR 1's output where the corpus did not reach: small development samples for the
three risks the removal named. The expected values are PR 1's output (refactor/code-worker-common-ir 0b816ce, every
language switched, the old linkers still present), recorded by scanning these samples there.

1. a Spring-only scan (the old name rule never ran): every way the old Spring linker linked a call
2. an ambiguous name: a property key or an OpenFeign name two services match (target_candidates, the issue)
3. TARGET_API_UNRESOLVED's place among the other issues of a mixed Spring and Node.js scan
4. an ambiguous address: a host two services answer to, called from Spring, Node.js and PHP (with and without Compose)
5. PHP without a framework calling another Compose service (review of PR 2): PR 1 linked these calls with the old linker
   only, since its IR recorded the calls of Laravel, Symfony and Slim alone; the corpus had no such call, so the
   comparisons of PR 1 with PR 2 could not see that PR 2 left them at their address. The expected values are main's
   (2b5416a, the old linker), the same as PR 1's but for the TARGET_API_UNRESOLVED wording (decisions 4 and 7).
Every sample's whole scan output was also compared with PR 1's, byte for byte.
"""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _spring(folder: str, name: str, java: str, yml: str = "") -> dict[str, str]:
    return {f"{folder}/src/main/resources/application.yml": f"spring:\n  application:\n    name: {name}\n" + yml,
            f"{folder}/src/main/java/x/{folder.title().replace('-', '')}.java": java}


def _scan(name: str, files: dict[str, str]) -> dict:
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    return scan_snapshot(SourceSnapshot(f"acme/{name}", f"https://github.com/acme/{name}", "f" * 40, None, files,
                                        php_paths=php), name)["code_flow.json"]


def _rows(flow: dict) -> tuple[list, list]:
    nodes = flow["nodes"]
    edges = []
    for edge in flow["edges"]:
        if edge["kind"] != "http_call":
            continue
        to = nodes.get(edge["to"]) or {}
        site = edge["evidence"][0]
        edges.append((f"{site['file'].rsplit('/', 1)[-1]}:{site['line']}", edge["http_call"].get("method"),
                      edge["http_call"].get("path"), to.get("name") or to.get("host"), edge["resolution"],
                      edge.get("basis"), edge.get("target_api"),
                      [candidate["to"] for candidate in edge.get("target_candidates") or []] or None))
    issues = [(issue["code"], issue["at"], issue["detail"]) for issue in flow["scan"]["issues"]]
    return edges, issues


SPRING_ONLY = {
    **_spring("orders", "order-service", '''@RestController class Orders {
        private RestTemplate client;
        private MemberClient members;
        private RestClient rest;
        @Value("${yas.services.inventory}") private String inventoryUrl;
        @GetMapping("/a") String a() { return client.getForObject("http://payment:8080/api/payments/1", String.class); }
        @GetMapping("/b") String b() { return client.getForObject("http://member:8081/api/members/1", String.class); }
        @GetMapping("/c") String c() { return rest.get().uri(UriComponentsBuilder.fromUriString(inventoryUrl).path("/api/stock/1").build().toUri()).retrieve().body(String.class); }
        @GetMapping("/d") String d() { return members.one(); }
        @GetMapping("/e") String e() { return client.getForObject("http://payment:9999/api/payments/1", String.class); }
        @GetMapping("/f") String f() { return client.getForObject("http://payment:8080/api/nowhere", String.class); }
    }'''),
    "orders/src/main/java/x/MemberClient.java":
        '@FeignClient(name="member") interface MemberClient { @GetMapping("/api/members/1") String one(); }',
    **_spring("payment", "payment-service", '@RestController class Payment { @GetMapping("/api/payments/{id}") String one() '
                                            '{ return "ok"; } @PostMapping("/api/payments") String capture() { return "ok"; } }'),
    **_spring("member", "member-service", '@RestController class Member { @GetMapping("/api/members/{id}") String one() '
                                          '{ return "ok"; } }', "server:\n  port: 8081\n"),
    **_spring("inventory", "inventory-service", '@RestController class Inventory { @GetMapping("/api/stock/{id}") '
                                                'String one() { return "ok"; } }'),
    "compose.yaml": ("services:\n  orders:\n    build: ./orders\n"
                     "  payment:\n    build: ./payment\n    ports: [\"8080:8080\"]\n"
                     "  member:\n    build: ./member\n"
                     "  inventory:\n    build: ./inventory\n    ports: [\"8082:8080\"]\n"),
}


def test_a_spring_only_scan_links_every_call_as_the_old_spring_linker_did():
    edges, issues = _rows(_scan("spring-only", SPRING_ONLY))
    payments, members, stock = ({"method": "GET", "path": "/api/payments/{id}"},
                                {"method": "GET", "path": "/api/members/{id}"}, {"method": "GET", "path": "/api/stock/{id}"})
    assert edges == [
        ("Orders.java:6", "GET", "/api/payments/1", "payment", "resolved", "configured_address", payments, None),
        ("Orders.java:7", "GET", "/api/members/1", "member", "resolved", "configured_address", members, None),
        ("Orders.java:8", "GET", "/api/stock/1", "inventory", "candidate", "api_match", stock, None),
        ("Orders.java:9", "GET", "/api/members/1", "member", "candidate", "service_name", None, None),
        ("Orders.java:10", "GET", "/api/payments/1", "payment", "resolved", "code_reference", None, None),
        ("Orders.java:11", "GET", "/api/nowhere", "payment", "resolved", "configured_address", None, None),
    ]
    assert issues == [("TARGET_API_UNRESOLVED", "/edges/5/target_api", "No supported Spring MVC mapping matches the call")]


MEMBER = '@RestController class {} {{ @GetMapping("/api/members/{{id}}") String one() {{ return "ok"; }} }}'
AMBIGUOUS_KEY = {
    **_spring("orders", "order-service", '''@RestController class Orders {
        private RestClient rest;
        @Value("${yas.services.member}") private String memberUrl;
        @GetMapping("/a") String a() { return rest.get().uri(UriComponentsBuilder.fromUriString(memberUrl).path("/api/members/1").build().toUri()).retrieve().body(String.class); }
    }'''),
    **_spring("member", "member-service", MEMBER.format("Member")),
    **_spring("member-old", "member", MEMBER.format("MemberOld")),
    "compose.yaml": ("services:\n  orders:\n    build: ./orders\n"
                     "  member:\n    build: ./member\n    ports: [\"8080:8080\"]\n"
                     "  member-service:\n    build: ./member-old\n    ports: [\"8081:8080\"]\n"),
}
AMBIGUOUS_NAME = {
    **_spring("orders", "order-service", '@RestController class Orders { private MemberClient members; '
                                         '@GetMapping("/a") String a() { return members.one(); } }'),
    "orders/src/main/java/x/MemberClient.java":
        '@FeignClient(name="member-service") interface MemberClient { @GetMapping("/api/members/1") String one(); }',
    **_spring("member-a", "member-service", MEMBER.format("MemberA")),
    **_spring("member-b", "member-service", MEMBER.format("MemberB")),
}


@pytest.mark.parametrize("files, edge, issue", [
    # a property key two Compose services match: both as target_candidates
    (AMBIGUOUS_KEY,
     ("Orders.java:4", "GET", "/api/members/1", None, "unresolved", None, None,
      ["service_member_member", "service_member_old_member_service"]),
     ("SERVICE_TARGET_AMBIGUOUS", "/edges/0", "Multiple services match the declared HTTP address or property")),
    # an OpenFeign name two services carry (no Compose)
    (AMBIGUOUS_NAME,
     ("Orders.java:1", "GET", "/api/members/1", None, "unresolved", None, None, None),
     ("SERVICE_TARGET_AMBIGUOUS", "/edges/0", "Multiple services match the declared service name")),
], ids=["property-key", "openfeign-name"])
def test_an_ambiguous_name_keeps_its_candidates_and_issue(files, edge, issue):
    edges, issues = _rows(_scan("ambiguous", files))
    assert edges == [edge]
    assert issues == [issue]


MIXED = {
    **_spring("orders", "order-service", '''@RestController class Orders {
        private RestTemplate client;
        private BillingClient billing;
        @GetMapping("/a") String a() { return client.getForObject("http://payment:8080/api/nowhere", String.class); }
        @GetMapping("/b") String b() { return billing.charge(); }
        @GetMapping("/c") String c() { return client.getForObject("http://payment:8080/api/also-nowhere", String.class); }
        @GetMapping("/d") String d(@RequestParam String to) { return client.getForObject(to, String.class); }
    }'''),
    "orders/src/main/java/x/BillingClient.java":
        '@FeignClient(name="billing-service") interface BillingClient { @PostMapping("/charge") String charge(); }',
    **_spring("payment", "payment-service", '@RestController class Payment { @GetMapping("/api/payments/{id}") '
                                            'String one() { return "ok"; } }'),
    "web/package.json": '{"name": "web", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
    "web/index.js": (
        "const express = require('express');\nconst axios = require('axios');\nconst app = express();\n"
        "app.get('/x', async (req, res) => { const r = await axios.get('http://payment:8080/api/missing'); res.json(r.data); });\n"
        "app.get('/y', async (req, res) => { const r = await axios.get('http://payment:8080/api/payments/1'); res.json(r.data); });\n"
        "app.get('/z', async (req, res) => { const r = await axios.get('http://unknown-host:7000/q'); res.json(r.data); });\n"
        "app.listen(3000);\n"),
    "compose.yaml": ("services:\n  orders:\n    build: ./orders\n"
                     "  payment:\n    build: ./payment\n    ports: [\"8080:8080\"]\n"
                     "  web:\n    build: ./web\n    ports: [\"3000:3000\"]\n"),
}


def test_target_api_unresolved_keeps_its_place_among_the_issues():
    edges, issues = _rows(_scan("mixed", MIXED))
    assert [edge[0] for edge in edges] == ["Orders.java:4", "Orders.java:5", "Orders.java:6", "index.js:4", "index.js:5",
                                           "index.js:6", "Orders.java:7"]
    spring = "No supported Spring MVC mapping matches the call"
    assert issues == [
        ("TARGET_API_UNRESOLVED", "/edges/0/target_api", spring),
        ("TARGET_API_UNRESOLVED", "/edges/2/target_api", spring),
        ("TARGET_API_UNRESOLVED", "/edges/3/target_api", spring),
        ("HTTP_CLIENT_UNRESOLVED", "/edges/6", "RestTemplate request destination unresolved at "
                                               "orders/src/main/java/x/Orders.java:7: {to} comes before the URL path"),
        ("EDGE_UNRESOLVED", "/edges/1", "Destination could not be resolved at orders/src/main/java/x/Orders.java:5"),
    ]


def _compose(*services: str, alias: str = "member") -> str:
    """Compose services on port 8080; those named <alias>-... also answer to the network alias <alias>."""
    lines = ["services:"]
    for index, name in enumerate(services):
        lines += [f"  {name}:", f"    build: ./{name}", f'    ports: ["80{index}0:8080"]']
        if name.startswith(alias + "-"):
            lines += ["    networks:", "      default:", f"        aliases: [{alias}]"]
    return "\n".join(lines) + "\n"


NODE_CALLER = {
    "web/package.json": '{"name": "web", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
    "web/index.js": "\n".join([
        "const express = require('express');", "const axios = require('axios');", "const app = express();",
        "app.get('/x', async (req, res) => { const r = await axios.get('http://member:8080/api/members/1'); "
        "res.json(r.data); });", "app.listen(3000);", ""]),
}
PHP_CALLER = {
    "billing/composer.json": '{"name": "acme/billing", "require": {"laravel/framework": "^11.0"}}',
    "billing/bootstrap/app.php": "\n".join([
        "<?php", "return Application::configure(basePath: dirname(__DIR__))",
        "    ->withRouting(api: __DIR__.'/../routes/api.php')->create();", ""]),
    "billing/routes/api.php": "\n".join([
        "<?php", "use Illuminate\\Support\\Facades\\Route;", "use App\\Http\\Controllers\\BillController;", "",
        "Route::get('/bills/{id}', [BillController::class, 'show']);", ""]),
    "billing/app/Http/Controllers/BillController.php": "\n".join([
        "<?php", "namespace App\\Http\\Controllers;", "", "use Illuminate\\Support\\Facades\\Http;", "",
        "class BillController", "{", "    public function show($id)", "    {",
        "        return Http::get('http://member:8080/api/members/1')->json();", "    }", "}", ""]),
}
SPRING_CALLER = _spring("orders", "order-service", '@RestController class Orders { private RestTemplate client; '
                                                   '@GetMapping("/a") String a() { return client.getForObject('
                                                   '"http://member:8080/api/members/1", String.class); } }')
# the address host member names two Compose services (a network alias both carry), Spring targets
AMBIGUOUS_HOST = {
    **SPRING_CALLER, **NODE_CALLER, **PHP_CALLER,
    **_spring("member-a", "member-a", MEMBER.format("MemberA")),
    **_spring("member-b", "member-b", MEMBER.format("MemberB")),
    "compose.yaml": _compose("orders", "web", "billing", "member-a", "member-b"),
}


def _node_target(folder: str, name: str) -> dict[str, str]:
    return {f"{folder}/package.json": '{"name": "%s", "dependencies": {"express": "^4.18.0"}}' % name,
            f"{folder}/index.js": "\n".join([
                "const express = require('express');", "const app = express();",
                "app.get('/api/members/:id', (req, res) => res.json({ id: req.params.id }));", "app.listen(8080);", ""])}


# the same, Node.js and PHP callers only, Node.js targets
AMBIGUOUS_HOST_NODE_PHP = {
    **NODE_CALLER, **PHP_CALLER, **_node_target("member-a", "member-a"), **_node_target("member-b", "member-b"),
    "compose.yaml": _compose("web", "billing", "member-a", "member-b"),
}
# no Compose: the host is the name of two Node.js services
AMBIGUOUS_SERVICE_NAME = {
    **NODE_CALLER, **PHP_CALLER, **_node_target("member-a", "member"), **_node_target("member-b", "member"),
}

HOST = "Multiple services match the HTTP address host member"
UNVERIFIED = "the caller has no deployment information (not in Compose); services of that name: member"


@pytest.mark.parametrize("files, edges, issues", [
    # Spring, Node.js and PHP callers of one host two Spring services answer to
    (AMBIGUOUS_HOST,
     [("Orders.java:1", "member", "code_reference"), ("index.js:4", "member", "code_reference"),
      ("BillController.php:10", "member", "code_reference")],
     [("SERVICE_TARGET_AMBIGUOUS", "/edges/2", HOST), ("SERVICE_TARGET_AMBIGUOUS", "/edges/0", HOST),
      ("SERVICE_TARGET_AMBIGUOUS", "/edges/1", HOST)]),
    # Node.js and PHP callers, Node.js targets
    (AMBIGUOUS_HOST_NODE_PHP,
     [("index.js:4", "member", "code_reference"), ("BillController.php:10", "member", "code_reference")],
     [("SERVICE_TARGET_AMBIGUOUS", "/edges/1", HOST), ("SERVICE_TARGET_AMBIGUOUS", "/edges/0", HOST)]),
    # no Compose: two Node.js services of the host's name (the old name rule's link taken back)
    (AMBIGUOUS_SERVICE_NAME,
     [("index.js:4", "member", "configured_address"), ("BillController.php:10", "member", "configured_address")],
     [("SERVICE_TARGET_UNVERIFIED", "/edges/1", UNVERIFIED), ("SERVICE_TARGET_UNVERIFIED", "/edges/0", UNVERIFIED)]),
], ids=["spring-node-php", "node-php", "no-compose"])
def test_a_host_two_services_answer_to_stays_at_its_address_in_every_language(files, edges, issues):
    found, found_issues = _rows(_scan("ambiguous-host", files))
    assert [(edge[0], edge[3], edge[5]) for edge in found] == edges
    assert all(edge[1:3] == ("GET", "/api/members/1") and edge[4] == "resolved" and edge[6] is None
               and edge[7] is None for edge in found)
    assert found_issues == issues


PLAIN_PHP = {
    # Compose builds the two folders only: the old linker found each by its build folder
    "compose.yaml": 'services:\n  front:\n    build: ./front\n    ports: ["8000:80"]\n'
                    '  back:\n    build: ./back\n    ports: ["8010:80"]\n',
    "front/www/index.php": "\n".join([
        "<?php",
        "$a = file_get_contents('http://back/api.php');",
        "$h = curl_init('http://back/missing.php');",
        "$x = file_get_contents('https://example.com/feed');",
        "$both = file_get_contents('https://example.com/one') . file_get_contents('http://back/api.php');",
        "echo $a;", ""]),
    "back/www/api.php": "<?php\necho json_encode(['ok' => true]);\n",
}


# Compose mounts the document roots into a PHP image (plain.py names the services front and back)
PLAIN_PHP_MOUNTED = {**PLAIN_PHP, "compose.yaml": (
    'services:\n  front:\n    image: php:8.3-apache\n    volumes: ["./front/www:/var/www/html"]\n'
    '  back:\n    image: php:8.3-apache\n    volumes: ["./back/www:/var/www/html"]\n')}


@pytest.mark.parametrize("files, name", [(PLAIN_PHP, "www"), (PLAIN_PHP_MOUNTED, "back")], ids=["built", "mounted"])
def test_php_without_a_framework_links_its_calls_to_other_services_as_the_old_linker_did(files, name):
    edges, issues = _rows(_scan("plain-php", files))
    api = {"method": "GET", "path": "/api.php"}
    assert edges == [
        ("index.php:2", "GET", "/api.php", name, "resolved", "configured_address", api, None),
        ("index.php:3", "GET", "/missing.php", name, "resolved", "configured_address", None, None),
        ("index.php:4", "GET", "/feed", "example.com", "resolved", "code_reference", None, None),
        # two calls on one line: each keeps its own target
        ("index.php:5", "GET", "/one", "example.com", "resolved", "code_reference", None, None),
        ("index.php:5", "GET", "/api.php", name, "resolved", "configured_address", api, None),
    ]
    assert issues == [("TARGET_API_UNRESOLVED", "/edges/1/target_api", "No API declaration matches the call")]


# review of PR 2 (a70bc16): two Compose services building one folder both name its service (the old linker's
# build-folder rule, every language's services counted); PR 1 linked both calls, PR 2 left them at their address
SHARED_BUILD = {
    "compose.yaml": 'services:\n  app:\n    build: ./back\n  worker:\n    build: ./back\n'
                    '  front:\n    build: ./front\n',
    "front/package.json": '{"name": "front", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
    "front/index.js": "\n".join([
        "const express = require('express');", "const axios = require('axios');", "const app = express();",
        "app.get('/x', async (req, res) => { await axios.get('http://worker/api'); "
        "res.json(await axios.get('http://app/api')); });", "app.listen(3000);", ""]),
}
SHARED_BUILD_NODE = {**SHARED_BUILD,
                     "back/package.json": '{"name": "back", "dependencies": {"express": "^4.18.0"}}',
                     "back/index.js": "const express = require('express');\nconst app = express();\n"
                                      "app.get('/api', (req, res) => res.json({}));\napp.listen(3000);\n"}
SHARED_BUILD_PHP = {**SHARED_BUILD,
                    "back/www/api.php": "<?php\necho json_encode(['ok' => true]);\n"}
SHARED_BUILD_PHP["front/index.js"] = SHARED_BUILD_PHP["front/index.js"].replace("/api'", "/api.php'")


@pytest.mark.parametrize("files, path", [(SHARED_BUILD_NODE, "/api"), (SHARED_BUILD_PHP, "/api.php")],
                         ids=["node", "php-without-framework"])
def test_two_compose_services_building_one_folder_both_name_its_service(files, path):
    edges, _ = _rows(_scan("shared-build", files))
    targets = {(edge[0], edge[3], str(edge[6])) for edge in edges}
    api = str({"method": "GET", "path": path})
    assert targets == {("index.js:4", "back" if path == "/api" else "www", api)}, edges
    assert len(edges) == 2


# a PHP site in the build folder of another language's service is not that Compose service (the old rule counted every
# language's services): web builds ./web (Node.js), a PHP file Compose never names sits inside it
PHP_IN_NODE_FOLDER = {
    "compose.yaml": 'services:\n  web:\n    build: ./web\n  caller:\n    build: ./caller\n',
    "web/package.json": '{"name": "web", "dependencies": {"express": "^4.18.0"}}',
    "web/index.js": "const express = require('express');\nconst app = express();\n"
                    "app.get('/api', (req, res) => res.json({}));\napp.listen(3000);\n",
    "web/legacy/www/old.php": "<?php\necho 'old';\n",
    "caller/package.json": '{"name": "caller", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
    "caller/index.js": "const express = require('express');\nconst axios = require('axios');\nconst app = express();\n"
                       "app.get('/x', async (req, res) => res.json(await axios.get('http://web/api')));\n"
                       "app.listen(3000);\n",
}


def test_a_php_site_inside_another_language_service_folder_is_not_named_by_its_compose_service():
    edges, issues = _rows(_scan("php-in-node", PHP_IN_NODE_FOLDER))
    assert [(edge[0], edge[3], edge[6]) for edge in edges] == [("index.js:4", "web", {"method": "GET", "path": "/api"})]
    assert not [issue for issue in issues if issue[0] == "SERVICE_TARGET_AMBIGUOUS"]


# second review (independent audit of 0ac1dd5): the build-folder rule reaches a Spring service only from a caller of
# another language; a Spring caller names a Spring service by the Spring analyzer's own deployment rule, as in main
# (2b5416a), so Spring results do not change. app and worker both build ./back.
def _spring(folder: str, name: str, java: str) -> dict:
    return {f"{folder}/src/main/resources/application.yml":
            f"spring:\n  application:\n    name: {name}\nserver:\n  port: 8080\n",
            f"{folder}/src/main/java/x/{folder.title()}.java": java}


SHARED_SPRING_FRONT = _spring("front", "front-service", "\n".join([
    "@RestController class Front { private RestTemplate client;",
    '  @GetMapping("/a") String a() { return client.getForObject("http://worker:8080/api/x", String.class); }',
    '  @GetMapping("/b") String b() { return client.getForObject("http://app:8080/api/x", String.class); } }']))
SHARED_NODE_FRONT = {
    "front/package.json": '{"name": "front", "dependencies": {"express": "^4.18.0", "axios": "^1.6.0"}}',
    "front/index.js": "const express = require('express');\nconst axios = require('axios');\nconst app = express();\n"
                      "app.get('/a', async (q, r) => { await axios.get('http://worker:8080/api/x'); "
                      "r.json(await axios.get('http://app:8080/api/x')); });\napp.listen(3000);\n"}
SHARED_SPRING_BACK = _spring("back", "back-service",
                             '@RestController class Back { @GetMapping("/api/x") String x() { return ""; } }')
SHARED_NODE_BACK = {"back/package.json": '{"name": "back", "dependencies": {"express": "^4.18.0"}}',
                    "back/index.js": "const express = require('express');\nconst app = express();\n"
                                     "app.get('/api/x', (q, r) => r.json({}));\napp.listen(8080);\n"}
SHARED_COMPOSE = {"compose.yaml": "services:\n  app:\n    build: ./back\n  worker:\n    build: ./back\n"
                                  "  front:\n    build: ./front\n"}


@pytest.mark.parametrize("front, back, expected", [
    (SHARED_SPRING_FRONT, SHARED_SPRING_BACK, [("worker", "code_reference"), ("app", "code_reference")]),
    (SHARED_SPRING_FRONT, SHARED_NODE_BACK, [("back", "configured_address")] * 2),
    (SHARED_NODE_FRONT, SHARED_SPRING_BACK, [("back-service", "configured_address")] * 2),
    (SHARED_NODE_FRONT, SHARED_NODE_BACK, [("back", "configured_address")] * 2),
], ids=["spring-to-spring", "spring-to-node", "node-to-spring", "node-to-node"])
def test_the_build_folder_rule_reaches_a_spring_service_as_in_main(front, back, expected):
    edges, _ = _rows(_scan("shared-build-languages", {**SHARED_COMPOSE, **front, **back}))
    assert [(edge[3], edge[5]) for edge in edges] == expected, edges


# third review (d505dda): in a scan that merges languages, main (2b5416a) ran the old name rule (linking.py) after the
# analyzers, on Spring calls too, so a Spring call reached a Spring service by the Compose keys that build its folder
# (in a Spring-only scan the Spring analyzer leaves such a call at its address: test above). Decisions 1 and 2
# (EXPECTED_CHANGES S4, N1, P1) still hold: the keys the caller's Compose networks reach, never a name that is not a
# Compose host, never for a caller outside Compose (which says so with SERVICE_TARGET_UNVERIFIED).
MIXED_SPRING_FRONT = _spring("front", "front-service", "\n".join([
    "@RestController class Front { private RestTemplate client;",
    '  @GetMapping("/a") String a() { return client.getForObject("http://worker:8080/api/x", String.class); }',
    '  @GetMapping("/b") String b() { return client.getForObject("http://app:8080/api/x", String.class); }',
    '  @GetMapping("/c") String c() { return client.getForObject("http://back-service:8080/api/x", String.class); }',
    '  @GetMapping("/d") String d() { return client.getForObject("http://app:8080/api/none", String.class); } }']))
MIXED_NODE_OTHER = {"other/package.json": '{"name": "other", "dependencies": {"express": "^4.18.0"}}',
                    "other/index.js": "const express = require('express');\nconst app = express();\n"
                                      "app.get('/o', (q, r) => r.json({}));\napp.listen(3000);\n"}
BACK_BUILT = "services:\n  app:\n    build: ./back\n  worker:\n    build: ./back\n"
API = {"method": "GET", "path": "/api/x"}
LINKED = [("Front.java:2", "service", "back-service", API), ("Front.java:3", "service", "back-service", API),
          ("Front.java:4", "http_endpoint", "back-service", None), ("Front.java:5", "service", "back-service", None)]
UNLINKED = [("Front.java:2", "http_endpoint", "worker", None), ("Front.java:3", "http_endpoint", "app", None),
            ("Front.java:4", "http_endpoint", "back-service", None), ("Front.java:5", "http_endpoint", "app", None)]
# fourth review (R6): back-service (spring.application.name) is no Compose host; the call keeps its address and says why
NAME_REASON = ("SERVICE_TARGET_UNVERIFIED", "/edges/2")


@pytest.mark.parametrize("compose, expected, issues", [
    (BACK_BUILT + "  front:\n    build: ./front\n  other:\n    build: ./other\n", LINKED,
     [("TARGET_API_UNRESOLVED", "/edges/3/target_api"), NAME_REASON]),
    (BACK_BUILT + "  front:\n    build: ./front\n", LINKED,
     [("TARGET_API_UNRESOLVED", "/edges/3/target_api"), NAME_REASON]),
    (BACK_BUILT + "  other:\n    build: ./other\n", UNLINKED,
     [("SERVICE_TARGET_UNVERIFIED", f"/edges/{index}") for index in range(4)]),
], ids=["all-in-compose", "node-service-not-in-compose", "spring-caller-not-in-compose"])
def test_a_spring_call_in_a_mixed_scan_reaches_a_spring_service_by_its_build_folder(compose, expected, issues):
    flow = _scan("mixed-spring", {"compose.yaml": compose, **MIXED_SPRING_FRONT, **SHARED_SPRING_BACK,
                                  **MIXED_NODE_OTHER})
    edges = [edge for edge in flow["edges"] if edge["kind"] == "http_call"]
    nodes = [flow["nodes"][edge["to"]] for edge in edges]
    found = [(f"{edge['evidence'][0]['file'].rsplit('/', 1)[-1]}:{edge['evidence'][0]['line']}", node["kind"],
              node.get("name") or node.get("host"), edge.get("target_api")) for edge, node in zip(edges, nodes)]
    assert found == expected
    assert [(issue["code"], issue["at"]) for issue in flow["scan"]["issues"] if issue["code"] in
            ("TARGET_API_UNRESOLVED", "SERVICE_TARGET_UNVERIFIED", "SERVICE_TARGET_AMBIGUOUS")] == issues
