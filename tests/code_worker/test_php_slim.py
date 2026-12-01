"""Slim 4 route, field and access declarations, one small hand-written project per case (no customer code)."""

import pytest

from sade_code_worker.analysis.sensitive import validation
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

COMPOSER = '{"require": {"slim/slim": "^4.12"}}'
HEAD = """<?php
use Slim\\Factory\\AppFactory;
use Slim\\Routing\\RouteCollectorProxy;
use App\\Action\\ItemAction;
use App\\Middleware\\Auth;
$app = AppFactory::create();
"""
ACTION = "<?php\nnamespace App\\Action;\nclass ItemAction { public function __invoke($request, $response, $args) {}\n" \
         "public function list($request) {} }\n"


def scan(files: dict[str, str]) -> dict:
    files = {"composer.json": COMPOSER, "src/Action/ItemAction.php": ACTION, **files}
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files,
                                             php_paths=php), "scan-1")
    validate_artifacts(artifacts)
    validation.validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def index(code: str) -> dict:
    return scan({"public/index.php": HEAD + code})


def keys(artifacts: dict) -> set:
    return {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}


def by_key(artifacts: dict) -> dict:
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


@pytest.mark.parametrize("code, expected", [
    ("$app->get('/a', ItemAction::class); $app->post('/a', ItemAction::class); $app->put('/a', ItemAction::class);"
     "$app->patch('/a', ItemAction::class); $app->delete('/a', ItemAction::class);"
     "$app->options('/a', ItemAction::class);",
     {(m, "/a") for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")}),
    ("$app->any('/hook', ItemAction::class);", {("*", "/hook")}),
    ("$app->map(['GET', 'POST'], '/m', ItemAction::class);", {("GET", "/m"), ("POST", "/m")}),
    ("$app->get('/items/{id:[0-9]+}', ItemAction::class);", {("GET", "/items/{id}")}),
    ("$app->get('/items/{id:[0-9]{3}}', ItemAction::class);", {("GET", "/items/{id}")}),
    ("$app->get('/news[/{year}[/{month}]]', ItemAction::class);",
     {("GET", "/news"), ("GET", "/news/{year}"), ("GET", "/news/{year}/{month}")}),
    ("$app->group('/v1', function (RouteCollectorProxy $group) {"
     " $group->group('/users', function (RouteCollectorProxy $g) { $g->get('/{id}', ItemAction::class); }); });",
     {("GET", "/v1/users/{id}")}),
    ("$app->group('/v1', function ($group) { $group->get('', ItemAction::class); });", {("GET", "/v1")}),
    ("$app->setBasePath('/shop'); $app->get('/a', ItemAction::class);", {("GET", "/shop/a")}),
    ("$app->redirect('/old', '/new');", {("GET", "/old")}),
    ("if (getenv('DEBUG')) { $app->get('/debug', ItemAction::class); }", {("GET", "/debug")}),
], ids=["verbs", "any", "map", "regex-param", "regex-braces", "optional-segments", "nested-groups",
        "group-root", "base-path", "redirect", "conditional"])
def test_routes(code, expected):
    assert keys(index(code)) == expected


@pytest.mark.parametrize("handler, file, name", [
    ("ItemAction::class", "src/Action/ItemAction.php", "__invoke"),
    ("'App\\\\Action\\\\ItemAction:list'", "src/Action/ItemAction.php", "list"),
    ("[ItemAction::class, 'list']", "src/Action/ItemAction.php", "list"),
    ("function ($request, $response) { return $response; }", "public/index.php", "(inline handler)"),
    ("fn ($request, $response) => $response", "public/index.php", "(inline handler)"),
], ids=["invokable", "string-colon", "array", "closure", "arrow"])
def test_handlers(handler, file, name):
    api = index(f"$app->get('/a', {handler});")["code_inventory.json"]["apis"][0]
    assert (api["code"]["file"], api["code"]["handler"]) == (file, name)


def test_routes_file_returning_a_closure_and_middleware():
    routes = """<?php
use Slim\\App;
use App\\Action\\ItemAction;
use App\\Middleware\\Auth;
return function (App $app) {
    $app->group('/api', function ($group) {
        $group->get('/items', ItemAction::class)->add(new RateLimit());
    })->add(Auth::class);
    $client->get('/not-a-route');
};
"""
    artifacts = scan({"app/routes.php": routes})
    api = by_key(artifacts)[("GET", "/api/items")]
    assert [(i["name"], i["scope"]) for i in api["code"]["access_declarations"]["items"]] == [
        ("Auth", "route_class"), ("RateLimit", "route_method")]
    assert keys(artifacts) == {("GET", "/api/items")}


def test_unknown_parts_are_reported():
    artifacts = index("$app->get($pattern, ItemAction::class); $app->group('/g', $callable);")
    details = [i["detail"] for i in artifacts["code_inventory.json"]["scan"]["issues"]
               if i["code"] == "API_MAPPING_UNRESOLVED"]
    assert any("not static" in d for d in details) and any("not an inline function" in d for d in details)
    artifacts = index("$app->setBasePath(getenv('BASE')); $app->get('/a', ItemAction::class);")
    assert keys(artifacts) == {("GET", None)}


def test_psr7_reads():
    code = """$app->post('/orders/{id}', function ($request, $response, array $args) {
    $body = $request->getParsedBody();
    $sku = $body['sku'];
    $page = $request->getQueryParams()['page'];
    $trace = $request->getHeaderLine('X-Trace');
    $file = $request->getUploadedFiles()['receipt'];
    return $response;
});"""
    fields = index(code)["code_inventory.json"]["apis"][0]["fields"]["request"]
    assert {(p["in"], p["name"]) for p in fields["parameters"]} == {("path", "id"), ("query", "page"),
                                                                    ("header", "x-trace")}
    content = fields["body"]["content"][0]
    assert set(content["schema"]["properties"]) == {"sku", "receipt"}
    assert content["media_type"] == "multipart/form-data"
