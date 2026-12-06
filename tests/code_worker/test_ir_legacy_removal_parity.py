"""PR 2 (old linkers removed) keeps PR 1's output where the corpus did not reach: small development samples for the
three risks the removal named. The expected values are PR 1's output (refactor/code-worker-common-ir 0b816ce, every
language switched, the old linkers still present), recorded by scanning these samples there.

1. a Spring-only scan (the old name rule never ran): every way the old Spring linker linked a call
2. an ambiguous name: a property key or an OpenFeign name two services match (target_candidates, the issue)
3. TARGET_API_UNRESOLVED's place among the other issues of a mixed Spring and Node.js scan
"""

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot


def _spring(folder: str, name: str, java: str, yml: str = "") -> dict[str, str]:
    return {f"{folder}/src/main/resources/application.yml": f"spring:\n  application:\n    name: {name}\n" + yml,
            f"{folder}/src/main/java/x/{folder.title().replace('-', '')}.java": java}


def _scan(name: str, files: dict[str, str]) -> dict:
    return scan_snapshot(SourceSnapshot(f"acme/{name}", f"https://github.com/acme/{name}", "f" * 40, None, files),
                         name)["code_flow.json"]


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
