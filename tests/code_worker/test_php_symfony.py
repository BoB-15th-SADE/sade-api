"""Symfony route, field, access and flow declarations, one small hand-written project per case (no customer code)."""

import pytest

from sade_code_worker.analysis.sensitive import validation
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

COMPOSER = '{"require": {"symfony/framework-bundle": "7.1.*"}}'
ROUTES = """controllers:
    resource:
        path: ../src/Controller/
        namespace: App\\Controller
    type: attribute
"""
USES = """<?php
namespace App\\Controller;
use Symfony\\Component\\Routing\\Attribute\\Route;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;
use Symfony\\Component\\HttpKernel\\Attribute\\MapRequestPayload;
use Symfony\\Component\\HttpKernel\\Attribute\\MapQueryString;
use Symfony\\Component\\HttpKernel\\Attribute\\MapQueryParameter;
"""


def scan(files: dict[str, str]) -> dict:
    files = {"composer.json": COMPOSER, **files}
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files,
                                             php_paths=php), "scan-1")
    validate_artifacts(artifacts)
    validation.validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def controller(body: str, routes: str = ROUTES, **extra) -> dict:
    return scan({"config/routes.yaml": routes, "src/Controller/C.php": USES + body, **extra})


def keys(artifacts: dict) -> set:
    return {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}


def by_key(artifacts: dict) -> dict:
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def issues(artifacts: dict, code: str) -> list[dict]:
    return [issue for issue in artifacts["code_inventory.json"]["scan"]["issues"] if issue["code"] == code]


@pytest.mark.parametrize("body, expected", [
    ("class C { #[Route('/a', methods: ['GET'])] public function a() {} }", {("GET", "/a")}),
    ("class C { #[Route(path: '/a', methods: 'POST')] public function a() {} }", {("POST", "/a")}),
    ("class C { #[Route('/a')] public function a() {} }", {("*", "/a")}),
    ("class C { #[Route('/a', methods: ['GET', 'HEAD'])] public function a() {} }", {("GET", "/a"), ("HEAD", "/a")}),
    ("#[Route('/api/items', methods: ['GET'])]\nclass C {\n#[Route('/{id<\\d+>}')] public function show(int $id) {}\n"
     "#[Route('', methods: ['POST'])] public function create() {} }",
     {("GET", "/api/items/{id}"), ("POST", "/api/items")}),
    ("class C { #[Route('/list/{page<\\d+>?1}', methods: ['GET'])] public function a() {} }",
     {("GET", "/list"), ("GET", "/list/{page}")}),
    ("class C { #[Route('/a', methods: ['GET'])] #[Route('/b', methods: ['GET'])] public function a() {} }",
     {("GET", "/a"), ("GET", "/b")}),
    ("#[Route('/invoke', methods: ['GET'])]\nclass C { public function __invoke() {} }", {("GET", "/invoke")}),
    ("class C {\n/**\n * @Route(\"/legacy/{id}\", methods={\"GET\", \"DELETE\"})\n */\npublic function a() {} }",
     {("GET", "/legacy/{id}"), ("DELETE", "/legacy/{id}")}),
], ids=["methods-array", "named-path", "any-method", "two-methods", "class-prefix-and-requirement",
        "optional-default", "two-routes", "invokable", "annotation"])
def test_attribute_routes(body, expected):
    assert keys(controller(body)) == expected


def test_prefix_and_yaml_routes():
    routes = """api:
    resource: ../src/Controller/
    type: attribute
    prefix: /api/v1
health:
    path: /health
    controller: App\\Controller\\HealthController
    methods: GET|HEAD
legacy:
    path: /legacy/{slug}
    controller: App\\Controller\\C::legacy
more:
    resource: routes/more.yaml
    prefix: /more
"""
    more = "ping:\n    path: /ping\n    controller: App\\Controller\\C::a\n    methods: [GET]\n"
    health = "<?php\nnamespace App\\Controller;\nclass HealthController { public function __invoke() {} }\n"
    artifacts = controller("class C { #[Route('/a', methods: ['GET'])] public function a() {}\n"
                           "public function legacy() {} }", routes,
                           **{"config/routes/more.yaml": more, "src/Controller/HealthController.php": health})
    assert keys(artifacts) == {("GET", "/api/v1/a"), ("GET", "/health"), ("HEAD", "/health"),
                               ("*", "/legacy/{slug}"), ("GET", "/more/ping")}
    apis = by_key(artifacts)
    assert apis[("GET", "/health")]["code"]["handler"] == "__invoke"
    assert apis[("*", "/legacy/{slug}")]["code"]["file"] == "src/Controller/C.php"


def test_conditions_are_reported():
    routes = ROUTES + """when@dev:
    dev_tools:
        path: /_debug
        controller: App\\Controller\\C::a
"""
    artifacts = controller("class C {\n#[Route('/a', methods: ['GET'], condition: \"request.headers.get('X') == '1'\")]"
                           " public function a() {}\n#[Route('/b', methods: ['GET'], env: 'test')] public function b() {} }",
                           routes)
    assert keys(artifacts) == {("GET", "/a"), ("GET", "/b"), ("*", "/_debug")}
    details = sorted(issue["detail"] for issue in issues(artifacts, "API_CONDITIONAL"))
    assert len(details) == 3
    assert any("APP_ENV is dev" in d for d in details) and any("env test" in d for d in details)
    assert any("condition request.headers.get" in d for d in details)


def test_missing_or_unread_loaders_are_reported():
    artifacts = scan({"src/Controller/C.php": USES + "class C { #[Route('/a')] public function a() {} }"})
    assert keys(artifacts) == set() and issues(artifacts, "APPLICATION_SCAN_UNRESOLVED")
    routes = ROUTES + "bundle:\n    resource: '@AcmeBundle/config/routes.yaml'\n"
    artifacts = controller("class C {}", routes, **{"config/routes.php": "<?php\nreturn static function () {};\n"})
    details = [issue["detail"] for issue in issues(artifacts, "APPLICATION_SCAN_UNRESOLVED")]
    assert any("@AcmeBundle" in d for d in details) and any("routes.php" in d for d in details)


@pytest.mark.parametrize("routes, files", [
    ("api:\n    resource: ../src/Api/\n    type: attribute\n", {}),                  # a folder with no file
    ("admin:\n    resource: routes/admin.yaml\n", {}),                                # a YAML file not in the scan
    ("controllers:\n    resource: routing.controllers\n", {"lib/C.php": "<?php\nclass C {}\n"}),  # no class under src/
])
def test_imports_that_match_no_file_are_reported(routes, files):
    artifacts = scan({"config/routes.yaml": routes, **files})
    assert keys(artifacts) == set()
    assert any("matches no file" in i["detail"] for i in issues(artifacts, "APPLICATION_SCAN_UNRESOLVED"))


def test_imports_that_match_files_are_not_reported():
    artifacts = controller("class C { #[Route('/a', methods: ['GET'])] public function a() {} }",
                           ROUTES + "more:\n    resource: routes/more.yaml\n",
                           **{"config/routes/more.yaml": "b:\n    path: /b\n    controller: App\\Controller\\C::a\n"})
    assert keys(artifacts) == {("GET", "/a"), ("*", "/b")}
    assert not any("matches no file" in i["detail"] for i in issues(artifacts, "APPLICATION_SCAN_UNRESOLVED"))


def test_is_granted_access():
    artifacts = controller("#[IsGranted('ROLE_USER')]\nclass C {\n"
                           "#[Route('/a', methods: ['GET'])] #[IsGranted('ROLE_ADMIN')] public function a() {}\n"
                           "#[Route('/b', methods: ['GET'])] public function b() {} }")
    apis = by_key(artifacts)
    assert [(i["name"], i["arguments"], i["scope"]) for i in apis[("GET", "/a")]["code"]["access_declarations"]["items"]] \
        == [("IsGranted", ["ROLE_USER"], "handler_class"), ("IsGranted", ["ROLE_ADMIN"], "handler_method")]
    assert [i["arguments"] for i in apis[("GET", "/b")]["code"]["access"]] == [["ROLE_USER"]]


DTO = """<?php
namespace App\\Dto;
final class Input {
    public string $name;
    public ?int $count = null;
    public function __construct(public float $price = 0, public ?\\DateTimeImmutable $at = null,
                                public array $tags = [], public ?Address $address = null, private string $hidden = '') {}
}"""
ADDRESS = "<?php\nnamespace App\\Dto;\nclass Address { public string $city; }\n"


def test_mapped_payload_and_query():
    body = """use App\\Dto\\Input;
use App\\Dto\\Filter;
class C {
    #[Route('/p', methods: ['POST'])] public function create(#[MapRequestPayload] Input $input) {}
    #[Route('/p', methods: ['GET'])] public function list(#[MapQueryString] Filter $filter,
                                                         #[MapQueryParameter] int $page = 1) {}
}"""
    artifacts = controller(body, **{"src/Dto/Input.php": DTO, "src/Dto/Address.php": ADDRESS,
                                    "src/Dto/Filter.php": "<?php\nnamespace App\\Dto;\nclass Filter { public ?string $q; }\n"})
    apis = by_key(artifacts)
    schema = apis[("POST", "/p")]["fields"]["request"]["body"]["content"][0]["schema"]
    assert schema == {"type": "object", "properties": {
        "name": {"type": "string"}, "count": {"type": ["integer", "null"]}, "price": {"type": "number"},
        "at": {"type": ["string", "null"], "format": "date-time"}, "tags": {"type": "array", "items": {"state": "unresolved"}},
        "address": {"type": ["object", "null"], "properties": {"city": {"type": "string"}}}}}
    assert apis[("GET", "/p")]["fields"]["request"]["parameters"] == [
        {"in": "query", "name": "q", "schema": {"type": ["string", "null"]}},
        {"in": "query", "name": "page", "schema": {"type": "integer"}}]


def test_request_object_reads():
    body = """class C {
    #[Route('/r/{id}', methods: ['POST'])]
    public function a(Request $request, string $id) {
        $request->query->getInt('page');
        $request->request->get('name');
        $request->headers->get('X-Trace');
        $request->cookies->get('sid');
        $data = $request->toArray();
        $email = $data['email'];
        $request->files->get('upload');
    }
    #[Route('/j', methods: ['PUT'])]
    public function b(Request $request) { $payload = json_decode($request->getContent(), true); $payload['n']; }
}"""
    apis = by_key(controller(body))
    a = apis[("POST", "/r/{id}")]["fields"]["request"]
    assert {(p["in"], p["name"]) for p in a["parameters"]} == {("path", "id"), ("query", "page"),
                                                               ("header", "x-trace"), ("cookie", "sid")}
    assert next(p for p in a["parameters"] if p["name"] == "page")["schema"] == {"type": "integer"}
    assert set(a["body"]["content"][0]["schema"]["properties"]) == {"name", "email", "upload"}
    b = apis[("PUT", "/j")]["fields"]["request"]["body"]["content"][0]
    assert b["media_type"] == "application/json" and set(b["schema"]["properties"]) == {"n"}


ENTITY = """<?php
namespace App\\Entity;
use Doctrine\\ORM\\Mapping as ORM;
#[ORM\\Entity]
#[ORM\\Table(name: 'products')]
class Product {}
"""
REPOSITORY = """<?php
namespace App\\Repository;
use Doctrine\\Bundle\\DoctrineBundle\\Repository\\ServiceEntityRepository;
class ProductRepository extends ServiceEntityRepository { public function active() { return $this->findBy([]); } }
"""


def test_doctrine_and_http_client_flows():
    body = """use App\\Entity\\Product;
use App\\Repository\\ProductRepository;
use Doctrine\\ORM\\EntityManagerInterface;
use Symfony\\Contracts\\HttpClient\\HttpClientInterface;
class C {
    public function __construct(private EntityManagerInterface $em, private ProductRepository $products,
                                private HttpClientInterface $http) {}
    #[Route('/p', methods: ['POST'])]
    public function create() {
        $this->em->getRepository(Product::class)->find(1);
        $this->products->findAll();
        $this->em->persist(new Product());
        $this->em->flush();
        $this->http->request('POST', 'https://search.example.com/index');
    }
}"""
    artifacts = controller(body, **{"src/Entity/Product.php": ENTITY, "src/Repository/ProductRepository.php": REPOSITORY,
                                    ".env": "DATABASE_URL=\"postgresql://app:pw@db:5432/catalog?serverVersion=16\"\n"})
    flow = artifacts["code_flow.json"]
    database = [(e["database"]["operation"], (e["database"]["tables"] or [{}])[0].get("name"),
                 e["database"]["repository_call"]["type_name"], e["resolution"])
                for e in flow["edges"] if e["kind"] == "database_access"]
    assert sorted(database, key=repr) == sorted([
        ("read", "products", "Product", "resolved"), ("read", None, "ProductRepository", "resolved"),
        ("write", None, "EntityManager", "resolved"), ("write", None, "EntityManager", "resolved")], key=repr)
    http = [e for e in flow["edges"] if e["kind"] == "http_call"]
    assert flow["nodes"][http[0]["to"]]["host"] == "search.example.com" and http[0]["http_call"]["method"] == "POST"
    node = next(n for n in flow["nodes"].values() if n["kind"] == "database")
    assert (node["system"], node["host"], node["port"], node["name"]) == ("postgresql", "db", 5432, "catalog")
