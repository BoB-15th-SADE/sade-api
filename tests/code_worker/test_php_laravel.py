"""Laravel route, field, access and flow declarations, one small hand-written project per case (no customer code)."""

import pytest

from sade_code_worker.analysis.sensitive import validation
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

COMPOSER = '{"name": "acme/shop", "require": {"laravel/framework": "^11.0"}}'
BOOTSTRAP = """<?php
return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php')->create();
"""
HEAD = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\C;\n"


def scan(files: dict[str, str]) -> dict:
    files = {"composer.json": COMPOSER, **files}
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files,
                                             php_paths=php), "scan-1")
    validate_artifacts(artifacts)
    validation.validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def api_routes(routes: str, controller: str = "", **extra) -> dict:
    """APIs of routes/api.php (prefix /api) with an optional App\\Http\\Controllers\\C body."""
    files = {"bootstrap/app.php": BOOTSTRAP, "routes/api.php": HEAD + routes, **extra}
    if controller:
        files["app/Http/Controllers/C.php"] = "<?php\nnamespace App\\Http\\Controllers;\n" + controller
    return scan(files)


def keys(artifacts: dict) -> set:
    return {(api["method"], api["path"]) for api in artifacts["code_inventory.json"]["apis"]}


def by_key(artifacts: dict) -> dict:
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def issues(artifacts: dict, code: str) -> list[dict]:
    return [issue for issue in artifacts["code_inventory.json"]["scan"]["issues"] if issue["code"] == code]


CONTROLLER = "class C { public function index() {} public function show($id) {} public function store() {} }"


@pytest.mark.parametrize("routes, expected", [
    ("Route::get('/a', [C::class, 'index']);", {("GET", "/api/a")}),
    ("Route::post('a', [C::class, 'store']);", {("POST", "/api/a")}),
    ("Route::put('/a/{id}', [C::class, 'show']); Route::patch('/a/{id}', [C::class, 'show']);"
     "Route::delete('/a/{id}', [C::class, 'show']); Route::options('/a', [C::class, 'index']);",
     {("PUT", "/api/a/{id}"), ("PATCH", "/api/a/{id}"), ("DELETE", "/api/a/{id}"), ("OPTIONS", "/api/a")}),
    ("Route::any('/hook', [C::class, 'index']);", {("*", "/api/hook")}),
    ("Route::match(['get', 'post'], '/m', [C::class, 'index']);", {("GET", "/api/m"), ("POST", "/api/m")}),
    ("Route::get('/opt/{id?}', [C::class, 'show']);", {("GET", "/api/opt"), ("GET", "/api/opt/{id}")}),
    ("Route::get('/posts/{post:slug}', [C::class, 'show']);", {("GET", "/api/posts/{post}")}),
    ("Route::get('/', [C::class, 'index']);", {("GET", "/api")}),
    ("Route::view('/about', 'about'); Route::redirect('/old', '/new');", {("GET", "/api/about"), ("*", "/api/old")}),
], ids=["get", "post-no-slash", "put-patch-delete-options", "any", "match", "optional", "binding-field", "root",
        "view-redirect"])
def test_verbs_and_paths(routes, expected):
    assert keys(api_routes(routes, CONTROLLER)) == expected


@pytest.mark.parametrize("routes, expected", [
    ("Route::resource('photos', C::class);",
     {("GET", "/api/photos"), ("GET", "/api/photos/create"), ("POST", "/api/photos"), ("GET", "/api/photos/{photo}"),
      ("GET", "/api/photos/{photo}/edit"), ("PUT", "/api/photos/{photo}"), ("PATCH", "/api/photos/{photo}"),
      ("DELETE", "/api/photos/{photo}")}),
    ("Route::apiResource('photos', C::class)->only(['index', 'show']);",
     {("GET", "/api/photos"), ("GET", "/api/photos/{photo}")}),
    ("Route::apiResource('photos', C::class)->except(['destroy', 'update']);",
     {("GET", "/api/photos"), ("POST", "/api/photos"), ("GET", "/api/photos/{photo}")}),
    ("Route::apiResource('photos.comments', C::class)->only('index', 'show');",
     {("GET", "/api/photos/{photo}/comments"), ("GET", "/api/photos/{photo}/comments/{comment}")}),
    ("Route::apiResource('photos.comments', C::class)->shallow()->only(['index', 'show']);",
     {("GET", "/api/photos/{photo}/comments"), ("GET", "/api/comments/{comment}")}),
    ("Route::apiResource('users', C::class)->parameters(['users' => 'member'])->only(['show']);",
     {("GET", "/api/users/{member}")}),
    ("Route::apiResource('categories', C::class)->only(['show']);", {("GET", "/api/categories/{category}")}),
    ("Route::apiResources(['posts' => C::class, 'tags' => C::class]);",
     {(m, p) for base, param in (("posts", "post"), ("tags", "tag")) for m, p in
      [("GET", f"/api/{base}"), ("POST", f"/api/{base}"), ("GET", f"/api/{base}/{{{param}}}"),
       ("PUT", f"/api/{base}/{{{param}}}"), ("PATCH", f"/api/{base}/{{{param}}}"),
       ("DELETE", f"/api/{base}/{{{param}}}")]}),
    ("Route::singleton('profile', C::class);",
     {("GET", "/api/profile"), ("GET", "/api/profile/edit"), ("PUT", "/api/profile"), ("PATCH", "/api/profile")}),
    ("Route::apiSingleton('profile', C::class)->destroyable();",
     {("GET", "/api/profile"), ("PUT", "/api/profile"), ("PATCH", "/api/profile"), ("DELETE", "/api/profile")}),
    ("Route::prefix('admin')->group(function () { Route::apiResource('admin/users', C::class)->only(['index']); });",
     {("GET", "/api/admin/admin/users")}),
], ids=["resource", "api-only", "api-except", "nested", "shallow", "parameters", "singular-ies", "api-resources",
        "singleton", "api-singleton-destroyable", "slash-name"])
def test_resources(routes, expected):
    artifacts = api_routes(routes, CONTROLLER)
    assert keys(artifacts) == expected
    actions = {api["code"]["handler"] for api in artifacts["code_inventory.json"]["apis"]}
    assert actions <= {"index", "create", "store", "show", "edit", "update", "destroy"}


@pytest.mark.parametrize("routes, expected", [
    ("Route::prefix('v1')->group(function () { Route::get('/a', [C::class, 'index']); });", {("GET", "/api/v1/a")}),
    ("Route::group(['prefix' => 'v2', 'middleware' => 'auth'], function () {"
     " Route::prefix('x')->group(fn () => Route::get('b', [C::class, 'index'])); });", {("GET", "/api/v2/x/b")}),
    ("Route::controller(C::class)->prefix('c')->group(function () { Route::get('/i', 'index'); });",
     {("GET", "/api/c/i")}),
    ("Route::namespace('App\\\\Http\\\\Controllers')->group(function () { Route::get('/s', 'C@show'); });",
     {("GET", "/api/s")}),
    ("Route::get('/inv', C::class);", {("GET", "/api/inv")}),
    ("Route::prefix('p')->group(base_path('routes/extra.php'));", {("GET", "/api/p/extra")}),
    ("require __DIR__.'/extra.php';", {("GET", "/api/extra")}),
], ids=["prefix-group", "array-group-nested", "controller-group", "namespace-string-action", "invokable",
        "group-file", "require"])
def test_groups_and_actions(routes, expected):
    controller = "class C { public function index() {} public function show() {} public function __invoke() {} }"
    artifacts = api_routes(routes, controller,
                           **{"routes/extra.php": "<?php\nRoute::get('/extra', fn () => 1);\n"})
    assert keys(artifacts) == expected
    for api in artifacts["code_inventory.json"]["apis"]:
        assert api["code"]["handler"] in {"index", "show", "__invoke", "(inline handler)"}
        assert not issues(artifacts, "API_MAPPING_UNRESOLVED")


def test_routes_service_provider_and_conditions():
    provider = """<?php
namespace App\\Providers;
use Illuminate\\Support\\Facades\\Route;
class RouteServiceProvider extends ServiceProvider {
    public function boot(): void {
        $this->routes(function () {
            Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));
            if (config('features.admin')) { Route::prefix('admin')->group(base_path('routes/admin.php')); }
        });
    }
}"""
    artifacts = scan({"app/Providers/RouteServiceProvider.php": provider,
                      "routes/api.php": "<?php\nRoute::get('/a', fn () => 1);\n",
                      "routes/admin.php": "<?php\nRoute::get('/b', fn () => 1);\n",
                      "routes/unused.php": "<?php\nRoute::get('/ghost', fn () => 1);\n",
                      "routes/console.php": "<?php\nArtisan::command('x', fn () => 1);\n"})
    assert keys(artifacts) == {("GET", "/api/a"), ("GET", "/admin/b")}
    conditional = issues(artifacts, "API_CONDITIONAL")
    assert len(conditional) == 1 and "features.admin" in conditional[0]["detail"]
    assert [issue["detail"] for issue in issues(artifacts, "CONTROLLER_NOT_IN_APPLICATION")] == [
        "No route loader the scan reads loads routes/unused.php; its routes are not listed"]


def test_with_routing_options():
    bootstrap = """<?php
return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(api: __DIR__.'/../routes/api.php', apiPrefix: 'api/v1', health: '/up',
        then: function () { Route::prefix('hooks')->group(base_path('routes/hooks.php')); })->create();
"""
    artifacts = scan({"bootstrap/app.php": bootstrap, "routes/api.php": "<?php\nRoute::get('/a', fn () => 1);\n",
                      "routes/hooks.php": "<?php\nRoute::post('/stripe', fn () => 1);\n"})
    assert keys(artifacts) == {("GET", "/api/v1/a"), ("GET", "/up"), ("POST", "/hooks/stripe")}
    health = by_key(artifacts)[("GET", "/up")]
    assert health["code"]["handler"] is None and health["fields"]["request"]["body"] == {"state": "absent"}


def test_no_loader_is_reported_not_guessed():
    artifacts = scan({"routes/api.php": "<?php\nRoute::get('/a', fn () => 1);\n"})
    assert keys(artifacts) == set()
    assert issues(artifacts, "APPLICATION_SCAN_UNRESOLVED")


@pytest.mark.parametrize("routes, problem", [
    ("Route::get($uri, fn () => 1);", "route URI is not static"),
    ("Route::prefix(config('app.prefix'))->group(fn () => Route::get('/a', fn () => 1));",
     "route group prefix is not static"),
    ("Route::get('/a', $handler);", "handler is not static"),
    ("Route::get('/a', [Missing::class, 'run']);", "is not a class method the scan read"),
])
def test_unknown_parts_are_reported(routes, problem):
    artifacts = api_routes(routes)
    assert any(problem in issue["detail"] for issue in issues(artifacts, "API_MAPPING_UNRESOLVED"))


def test_middleware_access_declarations():
    controller = """
class C extends Controller {
    public function __construct() {
        $this->middleware('auth')->except('index');
        $this->middleware(['throttle:10,1', 'verified'])->only(['store']);
    }
    public function index() {} public function store() {}
}"""
    base = "<?php\nnamespace App\\Http\\Controllers;\nclass Controller {}\n"
    artifacts = api_routes("""
Route::middleware(['auth:sanctum', 'can:edit,post'])->group(function () {
    Route::get('/a', [C::class, 'index'])->withoutMiddleware('auth');
    Route::post('/a', [C::class, 'store'])->middleware('role:admin');
});
Route::get('/open', [C::class, 'index']);
""", controller, **{"app/Http/Controllers/Controller.php": base})
    apis = by_key(artifacts)
    names = lambda api: [(i["name"], i["arguments"], i["scope"]) for i in api["code"]["access_declarations"]["items"]]
    assert names(apis[("GET", "/api/a")]) == [("api", [], "route_class"), ("can", ["edit", "post"], "route_class")]
    assert names(apis[("POST", "/api/a")]) == [
        ("api", [], "route_class"), ("auth", ["sanctum"], "route_class"), ("can", ["edit", "post"], "route_class"),
        ("role", ["admin"], "route_method"), ("auth", [], "handler_class"), ("throttle", ["10", "1"], "handler_class"),
        ("verified", [], "handler_class")]
    assert [i["name"] for i in apis[("POST", "/api/a")]["code"]["access"]] == ["auth", "can", "auth"]
    assert apis[("GET", "/api/open")]["code"]["access"] == []


def test_has_middleware_interface():
    controller = """
use Illuminate\\Routing\\Controllers\\HasMiddleware;
use Illuminate\\Routing\\Controllers\\Middleware;
class C implements HasMiddleware {
    public static function middleware(): array {
        return ['log', new Middleware('auth', only: ['store']), new Middleware('subscribed', except: ['store'])];
    }
    public function index() {} public function store() {}
}"""
    apis = by_key(api_routes("Route::get('/a', [C::class, 'index']); Route::post('/a', [C::class, 'store']);",
                             controller))
    assert [i["name"] for i in apis[("GET", "/api/a")]["code"]["access_declarations"]["items"]] == [
        "api", "log", "subscribed"]
    assert [i["name"] for i in apis[("POST", "/api/a")]["code"]["access_declarations"]["items"]] == [
        "api", "log", "auth"]


FORM_REQUEST = """<?php
namespace App\\Http\\Requests;
use Illuminate\\Foundation\\Http\\FormRequest;
class StoreRequest extends FormRequest {
    public function rules(): array {
        return ['name' => 'required|string|max:100', 'email' => ['required', 'email'], 'age' => 'nullable|integer',
                'price' => 'numeric', 'agree' => 'boolean', 'password' => 'required|string|confirmed',
                'address.city' => 'string', 'tags' => 'array', 'tags.*' => 'string', 'items.*.qty' => 'integer',
                'avatar' => 'nullable|image', 'role' => [Rule::in(['a', 'b'])]];
    }
}"""


def test_form_request_rules():
    controller = "use App\\Http\\Requests\\StoreRequest;\nclass C { public function store(StoreRequest $r) {} }"
    api = by_key(api_routes("Route::post('/u', [C::class, 'store']);", controller,
                            **{"app/Http/Requests/StoreRequest.php": FORM_REQUEST}))[("POST", "/api/u")]
    content = api["fields"]["request"]["body"]["content"][0]
    properties = content["schema"]["properties"]
    assert content["media_type"] == "multipart/form-data"
    assert properties["name"] == {"type": "string"} and properties["email"] == {"type": "string", "format": "email"}
    assert properties["age"] == {"type": ["integer", "null"]} and properties["price"] == {"type": "number"}
    assert properties["agree"] == {"type": "boolean"} and properties["password_confirmation"] == {"type": "string"}
    assert properties["address"] == {"type": "object", "properties": {"city": {"type": "string"}}}
    assert properties["tags"] == {"type": "array", "items": {"type": "string"}}
    assert properties["items"] == {"type": "array", "items": {"type": "object",
                                                              "properties": {"qty": {"type": "integer"}}}}
    assert properties["avatar"] == {"type": ["string", "null"], "format": "binary"}
    assert properties["role"] == {"state": "unresolved"}


@pytest.mark.parametrize("body, method", [
    ("$request->validate(['title' => 'required|string']);", "post"),
    ("$this->validate($request, ['title' => 'string']);", "post"),
    ("Validator::make($request->all(), ['title' => 'string'])->validate();", "post"),
    ("$data = request()->validate(['title' => 'string']);", "post"),
])
def test_inline_validation(body, method):
    controller = ("use Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Validator;\n"
                  f"class C {{ public function run(Request $request) {{ {body} }} }}")
    api = by_key(api_routes(f"Route::{method}('/t', [C::class, 'run']);", controller))[("POST", "/api/t")]
    assert api["fields"]["request"]["body"]["content"][0]["schema"]["properties"]["title"] == {"type": "string"}


def test_validation_of_get_is_the_query():
    controller = ("use Illuminate\\Http\\Request;\n"
                  "class C { public function run(Request $r) { $r->validate(['q' => 'string', 'page' => 'integer']); } }")
    api = by_key(api_routes("Route::get('/s', [C::class, 'run']);", controller))[("GET", "/api/s")]
    assert api["fields"]["request"]["parameters"] == [
        {"in": "query", "name": "q", "schema": {"type": "string"}},
        {"in": "query", "name": "page", "schema": {"type": "integer"}}]
    assert api["fields"]["request"]["body"] == {"state": "absent"}


def test_request_reads_without_rules():
    controller = """use Illuminate\\Http\\Request;
class C {
    public function store(Request $request, int $id) {
        $name = $request->input('name');
        $age = $request->integer('age');
        $flag = $request->boolean('flag');
        $page = $request->query('page');
        $token = $request->bearerToken();
        $lang = $request->header('Accept-Language');
        $file = $request->file('photo');
        $theme = $request->cookie('theme');
        $more = request()->input('meta.source');
        $pair = $request->only(['x', 'y']);
    }
    public function search(Request $request) { $request->input('q'); }
}"""
    apis = by_key(api_routes("Route::post('/u/{id}', [C::class, 'store']); Route::get('/u', [C::class, 'search']);",
                             controller))
    store = apis[("POST", "/api/u/{id}")]["fields"]["request"]
    assert {(p["in"], p["name"]) for p in store["parameters"]} == {
        ("path", "id"), ("query", "page"), ("header", "authorization"), ("header", "accept-language"),
        ("cookie", "theme")}
    assert store["parameters"][0]["schema"] == {"type": "integer"}
    body = store["body"]["content"][0]
    assert body["media_type"] == "multipart/form-data"
    assert set(body["schema"]["properties"]) == {"name", "age", "flag", "photo", "meta", "x", "y"}
    assert body["schema"]["properties"]["age"] == {"type": "integer"}
    assert body["schema"]["properties"]["photo"] == {"type": "string", "format": "binary"}
    assert body["schema"]["properties"]["meta"] == {"type": "object", "properties": {"source": {"state": "unresolved"}}}
    search = apis[("GET", "/api/u")]["fields"]["request"]
    assert search["parameters"] == [{"in": "query", "name": "q", "schema": {"state": "unresolved"}}]


def test_whole_body_keeps_unknown_fields_open():
    controller = """use Illuminate\\Http\\Request;
use App\\Models\\User;
class C { public function store(Request $request) { $request->input('name'); User::create($request->all()); } }"""
    api = by_key(api_routes("Route::post('/u', [C::class, 'store']);", controller))[("POST", "/api/u")]
    schema = api["fields"]["request"]["body"]["content"][0]["schema"]
    assert schema["properties"] == {"name": {"state": "unresolved"}}
    assert schema["additionalProperties"] == {"state": "unresolved"}


def test_no_reads_leaves_write_body_unknown():
    apis = by_key(api_routes("Route::post('/a', fn () => 1); Route::get('/b', fn () => 1);"))
    assert apis[("POST", "/api/a")]["fields"]["request"]["body"] == {"state": "unresolved"}
    assert apis[("GET", "/api/b")]["fields"]["request"]["body"] == {"state": "absent"}


MODELS = {
    "app/Models/User.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\n"
                           "class User extends Model { protected $table = 'members'; }\n",
    "app/Models/Post.php": "<?php\nnamespace App\\Models;\nclass Post extends \\Illuminate\\Database\\Eloquent\\Model {}\n",
}


def flows(artifacts: dict) -> list[tuple]:
    flow = artifacts["code_flow.json"]
    result = []
    for edge in flow["edges"]:
        if edge["kind"] == "database_access":
            detail = edge["database"]
            result.append(("db", edge["entry_api"]["method"], edge["entry_api"]["path"], detail["operation"],
                           (detail["tables"] or [{}])[0].get("name"),
                           detail["repository_call"]["type_name"], detail["repository_call"]["method_name"],
                           edge["resolution"], len(edge.get("via", []))))
        elif edge["kind"] == "http_call":
            target = flow["nodes"].get(edge["to"]) if edge["to"] else None
            result.append(("http", edge["entry_api"]["method"], edge["entry_api"]["path"],
                           edge["http_call"]["method"], edge["http_call"]["path"],
                           target["host"] if target else None, edge["resolution"], len(edge.get("via", []))))
    return sorted(result, key=repr)


def test_database_and_http_calls_in_the_handler():
    controller = """use App\\Models\\User;
use App\\Models\\Post;
use Illuminate\\Support\\Facades\\DB;
use Illuminate\\Support\\Facades\\Http;
use GuzzleHttp\\Client;
class C {
    public function run(User $user) {
        User::where('active', 1)->get();
        DB::table('orders')->insert([]);
        DB::select('select * from audit where id = ?', [1]);
        $user->update(['name' => 'x']);
        $user->posts()->create([]);
        $post = Post::find(1);
        $post->delete();
        Http::withToken('t')->post('https://pay.example.com/v1/charge');
        Http::get($url);
        (new Client())->request('GET', 'http://inventory:8080/items');
        $client = new Client();
        $client->post('https://mail.example.com/send');
    }
}"""
    artifacts = api_routes("Route::post('/r', [C::class, 'run']);", controller,
                           **MODELS, **{".env": "DB_CONNECTION=mysql\nDB_HOST=mysql\nDB_DATABASE=shop\n"})
    edges = flows(artifacts)
    assert ("db", "POST", "/api/r", "read", "members", "User", "get", "resolved", 0) in edges
    assert ("db", "POST", "/api/r", "write", "orders", "DB", "insert", "resolved", 0) in edges
    assert ("db", "POST", "/api/r", "read", None, "DB", "select", "resolved", 0) in edges
    assert ("db", "POST", "/api/r", "write", "members", "User", "update", "resolved", 0) in edges
    assert ("db", "POST", "/api/r", "write", None, "User", "create", "resolved", 0) in edges      # a relation: table unknown
    assert ("db", "POST", "/api/r", "read", None, "Post", "find", "resolved", 0) in edges
    assert ("db", "POST", "/api/r", "write", None, "Post", "delete", "resolved", 0) in edges
    assert ("http", "POST", "/api/r", "POST", "/v1/charge", "pay.example.com", "resolved", 0) in edges
    assert ("http", "POST", "/api/r", "GET", None, None, "unresolved", 0) in edges
    assert ("http", "POST", "/api/r", "POST", "/send", "mail.example.com", "resolved", 0) in edges
    statement = [e for e in artifacts["code_flow.json"]["edges"] if e.get("database", {}).get("query")]
    assert statement[0]["database"]["query"] == {"language": "sql", "statement": "select * from audit where id = ?"}
    database = [n for n in artifacts["code_flow.json"]["nodes"].values() if n["kind"] == "database"]
    assert [(d["system"], d["host"], d["name"]) for d in database] == [("mysql", "mysql", "shop")]


def test_calls_followed_into_services():
    controller = """use App\\Services\\OrderService;
use App\\Contracts\\Payments;
class C {
    public function __construct(private OrderService $orders, private Payments $payments) {}
    public function run() { $this->orders->place(); $this->payments->charge(); $this->audit(); }
    private function audit() { \\App\\Services\\Audit::write(); }
}"""
    services = {
        "app/Services/OrderService.php": """<?php
namespace App\\Services;
use App\\Models\\User;
class OrderService { public function place() { return $this->save(); }
  private function save() { return User::create([]); } }""",
        "app/Contracts/Payments.php": "<?php\nnamespace App\\Contracts;\ninterface Payments { public function charge(); }\n",
        "app/Services/StripePayments.php": """<?php
namespace App\\Services;
use App\\Contracts\\Payments;
use Illuminate\\Support\\Facades\\Http;
class StripePayments implements Payments { public function charge() { Http::post('https://api.stripe.com/v1/charges'); } }""",
        "app/Services/Audit.php": """<?php
namespace App\\Services;
use Illuminate\\Support\\Facades\\DB;
class Audit { public static function write() { DB::table('audit_log')->insert([]); } }""",
    }
    artifacts = api_routes("Route::post('/o', [C::class, 'run']);", controller, **MODELS, **services,
                           **{".env": "DATABASE_URL=postgresql://app@db:5432/shop\n"})
    edges = flows(artifacts)
    assert ("db", "POST", "/api/o", "write", "members", "User", "create", "resolved", 2) in edges
    assert ("http", "POST", "/api/o", "POST", "/v1/charges", "api.stripe.com", "resolved", 1) in edges
    assert ("db", "POST", "/api/o", "write", "audit_log", "DB", "insert", "resolved", 2) in edges


def test_interface_with_several_implementations_is_not_guessed():
    controller = "use App\\Contracts\\Payments;\nclass C { public function run(Payments $p) { $p->charge(); } }"
    files = {"app/Contracts/Payments.php": "<?php\nnamespace App\\Contracts;\ninterface Payments {}\n"}
    for name in ("A", "B"):
        files[f"app/Services/{name}.php"] = (f"<?php\nnamespace App\\Services;\nuse Illuminate\\Support\\Facades\\DB;\n"
                                             f"class {name} implements \\App\\Contracts\\Payments "
                                             f"{{ public function charge() {{ DB::table('x')->insert([]); }} }}")
    artifacts = api_routes("Route::post('/o', [C::class, 'run']);", controller, **files)
    assert flows(artifacts) == []
    assert any(issue["code"] == "CALL_AMBIGUOUS" for issue in artifacts["code_flow.json"]["scan"]["issues"])


def test_database_without_configuration_is_unresolved():
    controller = "use App\\Models\\User;\nclass C { public function run() { User::all(); } }"
    artifacts = api_routes("Route::get('/u', [C::class, 'run']);", controller, **MODELS)
    assert flows(artifacts) == [("db", "GET", "/api/u", "read", "members", "User", "all", "unresolved", 0)]
    flow_issues = {issue["code"] for issue in artifacts["code_flow.json"]["scan"]["issues"]}
    assert {"DATABASE_UNRESOLVED", "EDGE_UNRESOLVED"} <= flow_issues


def test_compose_names_the_service_and_configures_the_database():
    compose = """services:
  shop-api:
    build: .
    environment:
      DB_CONNECTION: pgsql
      DB_HOST: postgres
      DB_PORT: "5432"
      DB_DATABASE: shop
"""
    controller = "use App\\Models\\User;\nclass C { public function run() { User::all(); } }"
    artifacts = api_routes("Route::get('/u', [C::class, 'run']);", controller, **MODELS,
                           **{"compose.yaml": compose})
    api = artifacts["code_inventory.json"]["apis"][0]
    assert api["service"]["name"] == "shop-api"
    database = [n for n in artifacts["code_flow.json"]["nodes"].values() if n["kind"] == "database"]
    assert [(d["system"], d["host"], d["port"], d["name"]) for d in database] == [("postgresql", "postgres", 5432, "shop")]


def test_array_rule_without_children_keeps_items_unknown():
    controller = ("use Illuminate\\Http\\Request;\n"
                  "class C { public function run(Request $r) { $r->validate(['tags' => 'array', 'ids' => 'nullable|array']); } }")
    schema = by_key(api_routes("Route::post('/t', [C::class, 'run']);", controller))[("POST", "/api/t")][
        "fields"]["request"]["body"]["content"][0]["schema"]
    assert schema["properties"]["tags"] == {"type": "array", "items": {"state": "unresolved"}}
    assert schema["properties"]["ids"] == {"type": ["array", "null"], "items": {"state": "unresolved"}}


def test_model_calls_that_are_not_queries_are_not_database_access():
    models = {"app/Models/User.php": r"""<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
class User extends Model {
    public function promote() { DB::table('roles')->insert([]); }
}"""}
    controller = r"""use App\Models\User;
use Illuminate\Support\Facades\DB;
class C { public function run(User $user) {
    $user->fill(['a' => 1]); $user->setAttribute('b', 2); $user->toArray(); DB::raw('1');
    $user->promote(); $user->save();
} }"""
    edges = flows(api_routes("Route::post('/r', [C::class, 'run']);", controller, **models))
    assert [(e[3], e[4], e[6], e[8]) for e in edges] == [("write", "roles", "insert", 1), ("write", None, "save", 0)]


def test_class_middleware_with_option_array():
    middleware = {"app/Http/Middleware/Authenticate.php": r"""<?php
namespace App\Http\Middleware;
use Illuminate\Auth\Middleware\Authenticate as Middleware;
class Authenticate extends Middleware {}""",
                  "app/Http/Middleware/Trace.php": "<?php\nnamespace App\\Http\\Middleware;\nclass Trace {}\n"}
    controller = r"""use App\Http\Middleware\Authenticate;
use App\Http\Middleware\Trace;
class C {
    public function __construct() { $this->middleware([Authenticate::class, Trace::class], ['except' => ['index']]); }
    public function index() {} public function store() {}
}"""
    apis = by_key(api_routes("Route::get('/a', [C::class, 'index']); Route::post('/a', [C::class, 'store']);",
                             controller, **middleware))
    assert [i["name"] for i in apis[("GET", "/api/a")]["code"]["access_declarations"]["items"]] == ["api"]
    assert [i["name"] for i in apis[("POST", "/api/a")]["code"]["access_declarations"]["items"]] == [
        "api", "Authenticate", "Trace"]
    assert [i["name"] for i in apis[("POST", "/api/a")]["code"]["access"]] == ["Authenticate"]
