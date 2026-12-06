"""PHP code scan as a whole: which files are read, which repository goes to the PHP analyzer, and that Spring and
Node.js results do not change (small hand-written projects, no customer code)."""

import dataclasses
import io
import tarfile
import zipfile

import httpx
import pytest

from sade_code_worker import php_sources
from sade_code_worker.analysis.sensitive import validation
from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.upload_source_reader import UploadSourceReader

SLIM = {
    "composer.json": '{"require": {"slim/slim": "^4.12"}}',
    "public/index.php": "<?php\nuse Slim\\Factory\\AppFactory;\n$app = AppFactory::create();\n"
                        "$app->get('/ping', fn ($request, $response) => $response);\n",
}
SPRING = {"src/main/java/demo/HelloController.java": """package demo;
import org.springframework.web.bind.annotation.*;
@RestController
public class HelloController { @GetMapping("/hello") public String hello() { return "hi"; } }
"""}
KOTLIN = {"src/main/kotlin/demo/Hello.kt": """package demo
import org.springframework.web.bind.annotation.*
@RestController
class Hello { @GetMapping("/kt") fun hello() = "hi" }
"""}
NODE = {"package.json": '{"name": "api", "dependencies": {"express": "^4"}}',
        "index.js": "const app = require('express')();\napp.get('/ping', (req, res) => res.json({}));\napp.listen(3000);\n"}


def snapshot(files: dict[str, str], php: frozenset[str] = frozenset()) -> SourceSnapshot:
    return SourceSnapshot("acme/app", "https://github.com/acme/app", "a" * 40, None, dict(files), php_paths=php)


def php_paths(files: dict[str, str]) -> frozenset[str]:
    return frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))


def planned(files: dict[str, str]) -> SourceSnapshot:
    """The snapshot a repository scan makes: PHP files and composer.json only as php_sources.plan reads them."""
    read: list[str] = []
    php_sources.plan(sorted(files), None, lambda path: read.append(path) or files[path])
    return snapshot({path: text for path, text in files.items() if path in read or path not in php_paths(files)},
                    frozenset(read))


def test_php_file_selection():
    paths = ["composer.json", "vendor/x/composer.json", "vendor/x/a.php", "app/A.php", "tests/T.php",
             "resources/views/w.blade.php", "routes/api.php", "database/migrations/m.php", "storage/c.php",
             "svc/composer.json", "svc/src/C.php", "package.json", "src/Kernel.php"]
    laravel = '{"require": {"laravel/framework": "^11"}}'
    read = []
    php_sources.plan(paths, None, lambda path: read.append(path) or laravel)
    assert read == ["composer.json", "svc/composer.json", "app/A.php", "routes/api.php", "src/Kernel.php",
                    "svc/src/C.php"]
    read = []
    php_sources.plan(paths, "svc", lambda path: read.append(path) or laravel)
    assert read == ["svc/composer.json", "svc/src/C.php"]
    read = []                                           # a framework Composer does not list (CodeIgniter): as before
    php_sources.plan(["ci/composer.json", "ci/app/C.php", "web/index.php"], None,
                     lambda path: read.append(path) or '{"require": {"codeigniter4/framework": "^4"}}')
    assert read == ["ci/composer.json", "ci/app/C.php"]
    read = []                                           # Composer only for tooling: every PHP file, as without it
    php_sources.plan(["tools/composer.json", "tools/check.php", "web/index.php", "vendor/v.php"], None,
                     lambda path: read.append(path) or '{"require-dev": {"phpstan/phpstan": "^1"}}')
    assert read == ["tools/composer.json", "tools/check.php", "web/index.php"]
    read = []
    php_sources.plan(["app/A.php", "index.php", "vendor/v.php"], None, lambda path: read.append(path) or "x")
    assert read == ["app/A.php", "index.php"]           # no composer.json: read as PHP without a framework


def test_archive_reader_keeps_php_files_apart():
    contents = {**{path: text.encode() for path, text in SLIM.items()}, "vendor/slim/slim/App.php": b"<?php\n",
                ".env": b"APP_ENV=prod\n"}
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w:gz") as archive:
        for path, data in contents.items():
            member = tarfile.TarInfo("acme-app-commit/" + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

    def respond(request):
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"Location": "https://codeload.github.com/acme/app/archive.tar.gz"})
        return httpx.Response(200, content=archive_bytes.getvalue())

    reader = GitHubSourceReader("https://api.github.com", "", client=httpx.Client(transport=httpx.MockTransport(respond)))
    read = reader.read("acme/app", "a" * 40)
    assert read.php_paths == frozenset(SLIM) and not read.node_paths
    assert set(read.files) == {*SLIM, ".env"}
    apis = scan_snapshot(read, "scan-1")["code_inventory.json"]["apis"]
    assert [(api["method"], api["path"], api["code"]["framework"]) for api in apis] == [("GET", "/ping", "slim")]


def test_upload_reader_keeps_php_files_apart(tmp_path):
    path = tmp_path / "code.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in SLIM.items():
            archive.writestr("shop/" + name, text)
    read = UploadSourceReader(path).read("upload/shop")
    assert read.php_paths == frozenset(SLIM)
    assert [api["path"] for api in scan_snapshot(read, "scan-1")["code_inventory.json"]["apis"]] == ["/ping"]


@pytest.mark.parametrize("files", [SPRING, KOTLIN, NODE], ids=["spring", "kotlin", "node"])
def test_php_joins_spring_kotlin_and_node_scans_without_changing_them(files):
    # Before the shared-IR refactor (stage 3) the PHP files of such a repository were dropped; now they are merged
    # after the other languages, whose rows stay as they were.
    plain = scan_snapshot(snapshot(files), "scan-1")
    mixed = scan_snapshot(snapshot({**files, **SLIM}, php_paths(SLIM)), "scan-1")
    apis = mixed["code_inventory.json"]["apis"]
    assert plain["code_inventory.json"]["apis"]
    assert [api for api in apis if api["code"].get("framework") != "slim"] == plain["code_inventory.json"]["apis"]
    assert [(api["method"], api["path"]) for api in apis if api["code"].get("framework") == "slim"] == [("GET", "/ping")]
    taken = {api["service"]["name"] for api in plain["code_inventory.json"]["apis"]}   # decision 8: as Node.js does
    assert not {api["service"]["name"] for api in apis if api["code"].get("framework") == "slim"} & taken
    plain_edges = plain["code_flow.json"]["edges"]
    assert mixed["code_flow.json"]["edges"][:len(plain_edges)] == plain_edges


def test_unsupported_and_missing_frameworks_are_reported():
    for require, expected in (('{"laravel/lumen-framework": "^10"}', "Lumen"), ('{"yiisoft/yii2": "~2"}', "Yii"),
                              ('{"api-platform/core": "^3"}', "API Platform")):
        files = {"composer.json": '{"require": %s}' % require, "src/A.php": "<?php\nclass A {}\n"}
        artifacts = scan_snapshot(snapshot(files, php_paths(files)), "scan-1")
        validate_artifacts(artifacts)
        details = [i["detail"] for i in artifacts["code_inventory.json"]["scan"]["issues"]
                   if i["code"] == "FRAMEWORK_UNSUPPORTED"]
        assert any(expected in d for d in details), details
        assert artifacts["code_inventory.json"]["apis"] == []


def test_service_names():
    def name(files):
        files = {**SLIM, **files}
        return scan_snapshot(snapshot(files, php_paths(files)), "s")["code_inventory.json"]["apis"][0]["service"]["name"]
    assert name({"composer.json": '{"name": "acme/orders", "require": {"slim/slim": "^4"}}'}) == "orders"
    assert name({"composer.json": '{"name": "slim/slim-skeleton", "require": {"slim/slim": "^4"}}'}) == "service"
    assert name({"compose.yaml": "services:\n  orders-api:\n    build: .\n"}) == "orders-api"


def test_parse_errors_and_contract_values():
    files = {**SLIM, "src/Broken.php": "<?php\nclass {\n"}
    artifacts = scan_snapshot(snapshot(files, php_paths(files)), "scan-1")
    validate_artifacts(artifacts)
    validation.validate("inventory", artifacts["code_inventory.json"])
    inventory = artifacts["code_inventory.json"]
    assert any(i["code"] == "PHP_PARSE" and "src/Broken.php" in i["detail"] for i in inventory["scan"]["issues"])
    api = inventory["apis"][0]
    assert (api["code"]["language"], api["code"]["framework"]) == ("php", "slim")
    assert api["fields"]["responses"] is None
    assert any(i["code"] == "RESPONSES_UNRESOLVED" and i["at"] == "/apis/0/fields/responses"
               for i in inventory["scan"]["issues"])
    assert "OpenAPI/service.json" in artifacts


def test_duplicate_routes_are_reported():
    files = {**SLIM, "public/index.php": SLIM["public/index.php"] + "$app->get('/ping', fn ($q, $r) => $r);\n"}
    issues = scan_snapshot(snapshot(files, php_paths(files)), "s")["code_inventory.json"]["scan"]["issues"]
    assert any(i["code"] == "API_DUPLICATE" and i["at"] == "/apis/1" for i in issues)


def test_scan_root_limits_projects():
    files = {**{"api/" + k: v for k, v in SLIM.items()},
             "other/composer.json": '{"require": {"laravel/framework": "^11"}}'}
    read = dataclasses.replace(snapshot(files, php_paths(files)), scan_root="api")
    apis = scan_snapshot(read, "s")["code_inventory.json"]["apis"]
    assert [(a["path"], a["code"]["file"]) for a in apis] == [("/ping", "api/public/index.php")]


ORDERS = {
    "orders/composer.json": '{"name": "acme/orders", "require": {"laravel/framework": "^11"}}',
    "orders/bootstrap/app.php": "<?php\nreturn Application::configure()->withRouting("
                                "api: __DIR__.'/../routes/api.php')->create();\n",
    "orders/routes/api.php": """<?php
use Illuminate\\Support\\Facades\\Http;
Route::post('/orders', function () {
    Http::get('http://inventory:8080/items/42');
    Http::post('http://inventory:8080/nowhere');
    Http::get('http://inventory:9999/items/1');
    Http::get('https://partner.example.com/v1/stock');
});
""",
}
INVENTORY = {
    "inventory/composer.json": '{"name": "acme/inventory", "require": {"slim/slim": "^4"}}',
    "inventory/public/index.php": "<?php\nuse Slim\\Factory\\AppFactory;\n$app = AppFactory::create();\n"
                                  "$app->get('/items/{id}', fn ($q, $r) => $r);\n",
}
COMPOSE = """services:
  orders:
    build: ./orders
  inventory:
    build: ./inventory
    ports: ["18080:8080"]
"""


def test_http_calls_between_the_scan_s_services_are_linked():
    files = {**ORDERS, **INVENTORY, "compose.yaml": COMPOSE}
    artifacts = scan_snapshot(snapshot(files, php_paths(files)), "scan-1")
    validate_artifacts(artifacts)
    flow = artifacts["code_flow.json"]
    calls = {(edge["http_call"]["method"], edge["http_call"]["path"], edge["http_call"].get("library")): edge
             for edge in flow["edges"] if edge["kind"] == "http_call"}
    linked = calls[("GET", "/items/42", "laravel-http")]
    assert flow["nodes"][linked["from"]]["name"] == "orders"
    assert flow["nodes"][linked["to"]] | {"evidence": None} == {"kind": "service", "name": "inventory",
                                                                 "evidence": None}
    assert (linked["resolution"], linked["basis"]) == ("resolved", "configured_address")
    assert linked["target_api"] == {"method": "GET", "path": "/items/{id}"}
    unmatched = calls[("POST", "/nowhere", "laravel-http")]
    assert flow["nodes"][unmatched["to"]]["name"] == "inventory" and "target_api" not in unmatched
    assert any(issue["code"] == "TARGET_API_UNRESOLVED" and issue["at"].startswith(
        f"/edges/{flow['edges'].index(unmatched)}") for issue in flow["scan"]["issues"])
    other_port = calls[("GET", "/items/1", "laravel-http")]          # not a port the inventory container listens on
    assert flow["nodes"][other_port["to"]]["kind"] == "http_endpoint"
    external = calls[("GET", "/v1/stock", "laravel-http")]
    assert flow["nodes"][external["to"]] | {"evidence": None} == {
        "kind": "http_endpoint", "scheme": "https", "host": "partner.example.com", "port": None, "evidence": None}


def test_a_caller_outside_compose_keeps_only_the_address(monkeypatch):
    """EXPECTED_CHANGES P1 (decision 2): without Compose the caller has no deployment, so a service of the same name
    is not linked; the old path (SADE_IR_OUTPUT_PHP=0, kept until stage 9) still links it by name."""
    files = {**ORDERS, **INVENTORY}
    flow = scan_snapshot(snapshot(files, php_paths(files)), "scan-1")["code_flow.json"]
    linked = next(edge for edge in flow["edges"] if edge["http_call"]["path"] == "/items/42")
    assert flow["nodes"][linked["to"]] | {"evidence": None} == {
        "kind": "http_endpoint", "scheme": "http", "host": "inventory", "port": 8080, "evidence": None}
    assert "target_api" not in linked
    # decision 5 (stage 7 review): why the service of that name is not linked stays in the output
    at = f"/edges/{flow['edges'].index(linked)}"
    assert {"code": "SERVICE_TARGET_UNVERIFIED", "at": at, "detail": "the caller has no deployment information "
            "(not in Compose); services of that name: inventory"} in flow["scan"]["issues"]

    monkeypatch.setenv("SADE_IR_OUTPUT_PHP", "0")
    flow = scan_snapshot(snapshot(files, php_paths(files)), "scan-1")["code_flow.json"]
    linked = next(edge for edge in flow["edges"] if edge["http_call"]["path"] == "/items/42")
    assert flow["nodes"][linked["to"]]["name"] == "inventory"
    assert linked["target_api"] == {"method": "GET", "path": "/items/{id}"}


PLAIN = {
    "docker-compose.yml": """services:
  web:
    build: ./site
    volumes:
      - ./site/www:/var/www/html
    depends_on: [db]
  db:
    image: mysql:8
    environment:
      MYSQL_DATABASE: shop
""",
    "site/www/includes/db.php": "<?php\n$conn = new mysqli('db', 'u', 'p', 'shop');\n",
    "site/www/includes/auth.php": """<?php
function is_logged_in() { return isset($_SESSION['user_id']); }
function require_login() {
    if (!is_logged_in()) { header('Location: /login.php'); exit; }
}
""",
    "site/www/header.php": "<?php echo 'menu';\n",
    "site/www/login.php": """<?php
require_once 'includes/db.php';
include 'header.php';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $sql = "SELECT * FROM users WHERE email = '{$_POST['email']}'";
    $result = mysqli_query($conn, $sql);
}
$next = $_GET['next'] ?? '/';
""",
    "site/www/upload.php": "<?php\nrequire 'includes/auth.php';\nrequire_login();\n"
                           "move_uploaded_file($_FILES['avatar']['tmp_name'], 'uploads/a');\n"
                           "$conn->query(\"INSERT INTO files (name) VALUES ('x')\");\n",
    "site/www/admin.php": "<?php\nif ($_SESSION['role'] !== 'admin') {\n    http_response_code(403);\n    exit;\n}\n"
                          "echo $_GET['tab'];\n",
    "site/www/uploads/shell.php": "<?php system($_GET['c']);\n",
}


def test_personal_request_values_of_plain_php_are_followed_to_the_database_and_logs():
    files = {**PLAIN, "site/www/api/register.php": """<?php
require_once '../includes/db.php';
$raw = file_get_contents('php://input');
$input = json_decode($raw, true) ?? [];
$email = trim($input['email'] ?? '');
$hash = password_hash($input['password'], PASSWORD_DEFAULT);
$stmt = $conn->prepare("INSERT INTO members (email, password) VALUES (?, ?)");
$stmt->bind_param("ss", $email, $hash);
$stmt->execute();
error_log("joined " . $email);
"""}
    artifacts = scan_snapshot(snapshot(files, frozenset(p for p in files if p.endswith(".php"))), "scan-1")
    validate_artifacts(artifacts)
    rows = {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}
    register = rows[("POST", "/api/register.php")]
    # a JSON body: its keys are the fields, of any type
    assert register["fields"]["request"]["body"]["content"][0] == {
        "media_type": "application/json", "schema": {"type": "object", "properties": {
            "email": {"state": "open"}, "password": {"state": "open"}}}}
    taint = register["code"]["privacy_taint"]
    assert taint["status"] == "complete"
    # the email reaches the table and the log; the password only as its hash, which is not followed
    assert sorted((f["source"]["field"], f["sink"]["kind"], f["sink"].get("table")) for f in taint["findings"]) == \
        [("email", "database", "members"), ("email", "log", None)]
    login = rows[("POST", "/login.php")]["code"]["privacy_taint"]["findings"]
    assert [(f["source"]["field"], f["sink"]["operation"], f["sink"]["table"]) for f in login] == \
        [("email", "read", "users")]
    flows = artifacts["code_flow.json"]["privacy_flows"]["flows"]
    assert {(f["entry_api"]["path"], f["source"]["field"], f["sink"]["kind"]) for f in flows} == {
        ("/api/register.php", "email", "database"), ("/api/register.php", "email", "log"),
        ("/login.php", "email", "database")}


@pytest.mark.parametrize("files", [
    {"tools/composer.json": '{"require-dev": {"phpstan/phpstan": "^1"}}', "tools/check.php": "<?php echo 1;\n"},
    {"composer.json": '{"require": {"monolog/monolog": "^3"}}', "src/A.php": "<?php\nclass A {}\n"},
    {"build/composer.json": '{"require": {"php": "^8.2"}}', "build/bin/release.php": "<?php\n$v = $_GET['v'];\n",
     "README.md": "tools\n"},
])
def test_composer_tooling_without_a_web_root_is_not_a_php_app(files):
    # #38: a composer.json without a framework and without a web root is tooling; the result stays what it was
    artifacts = scan_snapshot(planned(files), "scan-1")
    validate_artifacts(artifacts)
    inventory = artifacts["code_inventory.json"]
    assert inventory["apis"] == [] and inventory["scan"]["status"] == "completed"
    assert inventory["scan"] == scan_snapshot(snapshot(files), "scan-1")["code_inventory.json"]["scan"]


@pytest.mark.parametrize("files, expected", [
    # a Dockerfile copies the app into the web server root; Composer only brings libraries
    ({"composer.json": '{"require": {"phpmailer/phpmailer": "^6"}}', "Dockerfile": "FROM php:8.2-apache\n"
      "COPY src/ /var/www/html/\n", "docker-compose.yml": "services:\n  shop:\n    build: .\n",
      "src/api/auth/login.php": "<?php\nif ($_SERVER['REQUEST_METHOD'] !== 'POST') { exit; }\n$e = $_POST['email'];\n",
      "src/includes/mail.php": "<?php\nfunction send() {}\n"},
     {("GET", "/api/auth/login.php"), ("POST", "/api/auth/login.php")}),
    # a Dockerfile without a Compose file
    ({"site/composer.json": '{"require": {"phpmailer/phpmailer": "^6"}}',
      "site/Dockerfile": "FROM php:8.2-apache\nCOPY pages /var/www/html\n",
      "site/pages/contact.php": "<?php\n$m = $_POST['message'];\n", "site/tools/lint.php": "<?php\necho 1;\n"},
     {("GET", "/contact.php"), ("POST", "/contact.php")}),
    # the whole build context is the web root
    ({"composer.json": '{"require": {"phpmailer/phpmailer": "^6"}}',
      "Dockerfile": "FROM php:8.2-apache\nCOPY . /var/www/html/\n", "login.php": "<?php\n$e = $_POST['email'];\n"},
     {("GET", "/login.php"), ("POST", "/login.php")}),
    # a public/ web root folder, Composer for Guzzle
    ({"app/composer.json": '{"require": {"guzzlehttp/guzzle": "^7"}}',
      "app/public/index.php": "<?php\necho 'home';\n", "app/public/search.php": "<?php\n$q = $_GET['q'];\n",
      "app/bin/cron.php": "<?php\necho 1;\n"},
     {("GET", "/index.php"), ("GET", "/search.php")}),
    # the plain PHP fixture with a composer.json for its libraries: the same APIs as without one
    ({**PLAIN, "site/composer.json": '{"require": {"vlucas/phpdotenv": "^5"}}'},
     {("GET", "/admin.php"), ("GET", "/login.php"), ("GET", "/upload.php"), ("POST", "/login.php"),
      ("POST", "/upload.php")}),
])
def test_composer_app_without_a_framework_is_mapped_by_file_path(files, expected):
    artifacts = scan_snapshot(planned(files), "scan-1")
    validate_artifacts(artifacts)
    inventory = artifacts["code_inventory.json"]
    assert {(api["method"], api["path"]) for api in inventory["apis"]} == expected
    assert all(api["code"]["framework"] == "php" for api in inventory["apis"])
    assert not [i for i in inventory["scan"]["issues"] if i["code"] == "FRAMEWORK_UNSUPPORTED"]


@pytest.mark.parametrize("files, expected", [
    # a tooling composer.json next to the served pages (PR #69 review)
    ({"tools/composer.json": '{"require-dev": {"phpstan/phpstan": "^1"}}', "tools/check.php": "<?php echo 1;\n",
      "web/index.php": "<?php\necho 'home';\n", "web/login.php": "<?php\n$e = $_POST['email'];\n"},
     {("GET", "/index.php"), ("GET", "/login.php"), ("POST", "/login.php")}),
    # pages in a folder without a web root name, Composer only for a build step
    ({"build/composer.json": '{"require": {"php": "^8.2"}}', "build/release.php": "<?php\n$v = $_GET['v'];\n",
      "pages/search.php": "<?php\n$q = $_GET['q'];\n"},
     {("GET", "/search.php")}),
    # a Dockerfile copies the pages; Composer for a QA tool beside them
    ({"qa/composer.json": '{"require-dev": {"squizlabs/php_codesniffer": "^3"}}', "qa/run.php": "<?php echo 1;\n",
      "Dockerfile": "FROM php:8.2-apache\nCOPY app /var/www/html\n", "app/contact.php": "<?php\n$m = $_POST['m'];\n"},
     {("GET", "/contact.php"), ("POST", "/contact.php")}),
])
def test_php_outside_a_composer_project_is_read_as_without_composer(files, expected):
    # the composer.json of a tool does not hide the served PHP files beside it; the tool's own files are not APIs
    artifacts = scan_snapshot(planned(files), "scan-1")
    validate_artifacts(artifacts)
    assert {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]} == expected


def test_php_without_a_framework_is_mapped_by_file_path():
    artifacts = scan_snapshot(snapshot(PLAIN, frozenset(p for p in PLAIN if p.endswith(".php"))), "scan-1")
    validate_artifacts(artifacts)
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    # the sensitive data classification reads both; a call made right in the file has no `via`
    validation.validate("inventory", inventory)
    validation.validate("flow", flow)
    rows = {(api["service"]["name"], api["method"], api["path"]): api for api in inventory["apis"]}
    # included-only files (db.php, header.php) and uploaded files are not APIs; paths come from the mounted root
    assert sorted(rows) == [("web", "GET", "/admin.php"), ("web", "GET", "/login.php"), ("web", "GET", "/upload.php"),
                            ("web", "POST", "/login.php"), ("web", "POST", "/upload.php")]
    # login: a session check that ends the request, through a guard function in an included file, or in the file
    auth = {key: (api["code"].get("auth_evidence") or {}) for key, api in rows.items()}
    assert auth[("web", "POST", "/upload.php")]["declarations"][0]["values"] == ["user_id"]
    assert auth[("web", "POST", "/upload.php")]["declarations"][0]["source"]["file"] == "site/www/includes/auth.php"
    assert {"kind": "403", "file": "site/www/admin.php", "line": 2} in auth[("web", "GET", "/admin.php")]["checks"]
    assert auth[("web", "GET", "/login.php")] == {} and rows[("web", "GET", "/login.php")]["code"]["access"] == []
    assert rows[("web", "GET", "/admin.php")]["code"]["access"][0]["name"] == "$_SESSION"
    login = rows[("web", "POST", "/login.php")]
    assert login["code"]["framework"] == "php"
    assert [p["name"] for p in login["fields"]["request"]["parameters"]] == ["next"]
    # superglobal values are strings, so the sensitive data classification can judge them by name
    assert login["fields"]["request"]["parameters"][0]["schema"] == {"type": "string"}
    assert login["fields"]["request"]["body"]["content"][0]["schema"]["properties"]["email"] == {"type": "string"}
    assert list(login["fields"]["request"]["body"]["content"][0]["schema"]["properties"]) == ["email"]
    upload = rows[("web", "POST", "/upload.php")]["fields"]["request"]["body"]["content"][0]
    assert upload["media_type"] == "multipart/form-data"
    db = [edge for edge in flow["edges"] if edge["kind"] == "database_access"]
    assert sorted((edge["database"]["tables"][0]["name"], edge["database"]["operation"]) for edge in db) == \
        [("files", "write"), ("users", "read")]
    assert all(flow["nodes"][edge["to"]] | {"evidence": None} == {"kind": "database", "system": "mysql", "name": "shop",
                                                                   "host": "db", "port": None, "evidence": None}
               for edge in db)
