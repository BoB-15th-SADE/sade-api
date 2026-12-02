"""PHP privacy taint, call graph, responses and the gaps closed after comparing PHP with Spring and Node.js
(hand-written examples, no customer code)."""

import json

import pytest

from sade_code_worker import php_sources
from sade_code_worker.analysis.sensitive import validation
from sade_code_worker.devtools.call_coverage import measure
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

LARAVEL = {"composer.json": '{"name": "acme/shop", "require": {"laravel/framework": "^11"}}',
           ".env": "APP_ENV=production\nDB_CONNECTION=pgsql\nDB_HOST=db\nDB_DATABASE=shop\n",
           "bootstrap/app.php": "<?php\nreturn Application::configure(basePath: dirname(__DIR__))"
                                "->withRouting(api: __DIR__.'/../routes/api.php')->create();\n",
           "app/Models/User.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\n"
                                  "class User extends Model { protected $table = 'users'; }\n"}
HEAD = """<?php
namespace App\\Http\\Controllers;
use App\\Models\\User;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Http;
use Illuminate\\Support\\Facades\\Log;
use Illuminate\\Support\\Facades\\DB;
"""


def scan(files: dict[str, str]) -> dict:
    php = frozenset(path for path in files if path.endswith(".php") or path.endswith("composer.json"))
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files,
                                             php_paths=php), "scan-1")
    validate_artifacts(artifacts)
    validation.validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def laravel(routes: str, controller: str, **extra) -> dict:
    return scan({**LARAVEL, "routes/api.php": "<?php\nuse App\\Http\\Controllers\\C;\n" + routes,
                 "app/Http/Controllers/C.php": HEAD + controller, **extra})


def taint(artifacts: dict, method: str, path: str) -> dict:
    api = next(a for a in artifacts["code_inventory.json"]["apis"] if (a["method"], a["path"]) == (method, path))
    return api["code"]["privacy_taint"]


def sinks(result: dict) -> set:
    return {(f["source"]["field"], f["sink"]["kind"], bool(f.get("fragment"))) for f in result["findings"]}


def test_request_values_reach_log_database_http_and_response():
    artifacts = laravel("Route::post('/users', [C::class, 'store']);", """
class C {
    public function store(Request $request) {
        $data = $request->validate(['email' => 'required|email', 'phone' => 'string', 'nickname' => 'string']);
        Log::info('signup', ['email' => $data['email']]);
        $user = User::create(['email' => $data['email'], 'phone' => $data['phone']]);
        Http::post('https://crm.example.com/v1/contacts', ['email' => $data['email']]);
        return response()->json(['phone' => $data['phone'], 'nickname' => $data['nickname']], 201);
    }
}""")
    result = taint(artifacts, "POST", "/api/users")
    assert result["status"] == "complete" and result["unresolved"] == []
    assert sinks(result) == {("email", "log", False), ("email", "database", False), ("phone", "database", False),
                             ("email", "http", False), ("phone", "response", False)}
    database = next(f["sink"] for f in result["findings"] if f["sink"]["kind"] == "database")
    assert (database["operation"], database["table"], database["repository"], database["database"]) == (
        "write", "users", "User", "shop")
    http = next(f["sink"] for f in result["findings"] if f["sink"]["kind"] == "http")
    assert (http["method"], http["path"], http["target"]) == ("POST", "/v1/contacts", "crm.example.com")
    assert next(f for f in result["findings"] if f["source"]["field"] == "email")["source"]["types"] == ["email"]
    flows = artifacts["code_flow.json"]["privacy_flows"]
    assert flows["status"] == "ran" and len(flows["flows"]) == 5
    assert flows["flows"][0]["entry_api"] == {"service": "shop", "method": "POST", "path": "/api/users"}
    assert artifacts["code_inventory.json"]["active_profiles"]["."]["profiles"] == ["production"]


def test_form_request_keys_and_whole_request_maps():
    form = """<?php
namespace App\\Http\\Requests;
use Illuminate\\Foundation\\Http\\FormRequest;
class StoreUserRequest extends FormRequest { public function rules(): array { return ['email' => 'email', 'name' => 'string']; } }"""
    artifacts = laravel("Route::post('/a', [C::class, 'a']); Route::post('/b', [C::class, 'b']);", """
use App\\Http\\Requests\\StoreUserRequest;
class C {
    public function a(StoreUserRequest $request) { User::create($request->validated()); Log::info($request->name); }
    public function b(Request $request) { User::create($request->all()); }
}""", **{"app/Http/Requests/StoreUserRequest.php": form})
    a = taint(artifacts, "POST", "/api/a")
    assert a["status"] == "complete"
    assert sinks(a) == {("email", "database", False), ("name", "database", False), ("name", "log", False)}
    b = taint(artifacts, "POST", "/api/b")
    assert b["status"] == "partial" and b["unresolved"] == ["request_map_unresolved"]


@pytest.mark.parametrize("body, status, found, reasons", [
    ("Log::info(hash('sha256', $request->input('email')));", "complete", set(), []),
    ("Log::info(substr($request->input('email'), 0, 3));", "complete", {("email", "log", True)}, []),
    ("Log::info(strtolower(trim($request->input('email'))));", "complete", {("email", "log", False)}, []),
    ("$e = $request->input('email'); $msg = \"user {$e} joined\"; error_log($msg);", "complete",
     {("email", "log", False)}, []),
    ("Mail::to($request->input('email'))->send(new Welcome());", "partial", set(), ["call_target_unresolved"]),
    ("throw new \\RuntimeException('bad ' . $request->input('email'));", "partial", set(),
     ["thrown_value_unresolved"]),
    ("$request->input('page');", "not_analyzed", set(), []),
    ("foreach ($request->input('emails') as $email) { Log::info($email); }", "not_analyzed", set(), []),
    ("$list = [$request->input('email')]; foreach ($list as $one) { Log::info($one); }", "complete",
     {("email", "log", False)}, []),
], ids=["one-way", "fragment", "string-functions", "interpolation", "unknown-library", "thrown", "not-personal",
        "not-personal-loop", "loop"])
def test_honest_status(body, status, found, reasons):
    artifacts = laravel("Route::post('/t', [C::class, 'run']);",
                        f"class C {{ public function run(Request $request) {{ {body} }} }}")
    result = taint(artifacts, "POST", "/api/t")
    assert (result["status"], sinks(result), result["unresolved"]) == (status, found, reasons)


def test_values_followed_into_service_methods():
    service = """<?php
namespace App\\Services;
use Illuminate\\Support\\Facades\\Log;
class Signup {
    public function register(string $address): string { $this->audit($address); return $address; }
    private function audit(string $who) { Log::warning('audit ' . $who); }
}"""
    artifacts = laravel("Route::post('/s', [C::class, 'run']);", """
use App\\Services\\Signup;
class C {
    public function __construct(private Signup $signup) {}
    public function run(Request $request) { $back = $this->signup->register($request->input('email')); return ['echo' => $back]; }
}""", **{"app/Services/Signup.php": service})
    result = taint(artifacts, "POST", "/api/s")
    assert result["status"] == "complete"
    log = next(f for f in result["findings"] if f["sink"]["kind"] == "log")
    assert log["sink"]["function"] == "Signup.audit" and len(log["via"]) == 2
    assert ("email", "response", False) in sinks(result)
    graph = artifacts["code_flow.json"]["call_graph"]
    names = {f["id"]: f["function"] for f in graph["functions"]}
    assert {(names[e["from"]], names[e["to"]]) for e in graph["edges"]} == {("C.run", "Signup.register"),
                                                                           ("Signup.register", "Signup.audit")}
    assert next(f for f in graph["functions"] if f["function"] == "C.run")["entry_apis"] == [
        {"service": "shop", "method": "POST", "path": "/api/s"}]


def test_middleware_on_the_request_path():
    artifacts = laravel("Route::middleware('auth')->post('/a', [C::class, 'run']);"
                        "Route::middleware('log.requests')->post('/b', [C::class, 'run']);",
                        "class C { public function run(Request $request) { Log::info($request->input('email')); } }")
    assert taint(artifacts, "POST", "/api/a")["status"] == "complete"
    b = taint(artifacts, "POST", "/api/b")
    assert b["status"] == "partial" and b["unresolved"] == ["middleware_not_traced"]


SYMFONY = {"composer.json": '{"require": {"symfony/framework-bundle": "7.2.*"}}',
           ".env": "DATABASE_URL=postgresql://app:s3cr3t-pw@db:5432/catalog\n",
           "config/routes.yaml": "controllers:\n    resource: routing.controllers\n    type: attribute\n",
           "src/Dto/Signup.php": "<?php\nnamespace App\\Dto;\nfinal class Signup { public function __construct("
                                 "public string $email, public ?string $phone = null) {} }\n",
           "src/Entity/Customer.php": "<?php\nnamespace App\\Entity;\nclass Customer { public ?string $email = null; }\n",
           "src/Api/SignupController.php": """<?php
namespace App\\Api;
use App\\Dto\\Signup;
use App\\Entity\\Customer;
use Doctrine\\ORM\\EntityManagerInterface;
use Psr\\Log\\LoggerInterface;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\HttpKernel\\Attribute\\MapRequestPayload;
use Symfony\\Component\\Routing\\Attribute\\Route;
class SignupController extends \\Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController {
    public function __construct(private EntityManagerInterface $em, private LoggerInterface $logger) {}
    #[Route('/signup', methods: ['POST'])]
    public function __invoke(#[MapRequestPayload] Signup $in) {
        $customer = new Customer();
        $customer->email = $in->email;
        $this->em->persist($customer);
        $this->logger->info('signup', ['phone' => $in->phone]);
        return $this->json(['email' => $in->email, 'ok' => true], Response::HTTP_CREATED);
    }
}"""}


def test_symfony_routing_controllers_taint_and_response():
    artifacts = scan(SYMFONY)
    api = artifacts["code_inventory.json"]["apis"][0]
    assert (api["method"], api["path"]) == ("POST", "/signup")          # Symfony 7.1+ routing.controllers
    assert api["fields"]["responses"] == [{"status_code": "201", "headers": [], "body": {"content": [
        {"media_type": "application/json", "schema": {"type": "object", "properties": {
            "email": {"state": "unresolved"}, "ok": {"type": "boolean"}}}}]}}]
    result = api["code"]["privacy_taint"]
    assert result["status"] == "complete"
    assert sinks(result) == {("email", "database", False), ("phone", "log", False), ("email", "response", False)}
    text = json.dumps(artifacts)
    assert "s3cr3t-pw" not in text                                       # a URL's password never reaches a result


def test_symfony_event_subscriber_keeps_the_result_partial():
    files = {**SYMFONY, "src/EventSubscriber/Audit.php": """<?php
namespace App\\EventSubscriber;
use Symfony\\Component\\EventDispatcher\\EventSubscriberInterface;
class Audit implements EventSubscriberInterface { public static function getSubscribedEvents(): array { return []; } }"""}
    result = scan(files)["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]
    assert result["status"] == "partial" and "middleware_not_traced" in result["unresolved"]


def test_slim_parsed_body_and_guzzle_in_parentheses():
    files = {"composer.json": '{"require": {"slim/slim": "^4"}}', "public/index.php": """<?php
use Slim\\Factory\\AppFactory;
use GuzzleHttp\\Client;
$app = AppFactory::create();
$app->post('/c', function ($req, $res) {
    $body = $req->getParsedBody();
    error_log('new ' . $body['email']);
    (new Client())->post('https://crm.example.com/v1/contacts', ['json' => ['email' => $body['email']]]);
    return $res;
});
"""}
    artifacts = scan(files)
    result = artifacts["code_inventory.json"]["apis"][0]["code"]["privacy_taint"]
    assert result["status"] == "complete"
    assert sinks(result) == {("email", "log", False), ("email", "http", False)}
    assert [e["kind"] for e in artifacts["code_flow.json"]["edges"]] == ["http_call"]


@pytest.mark.parametrize("statement, response", [
    ("return response()->json(['id' => 1, 'name' => 'x'], 201);",
     {"status_code": "201", "headers": [], "body": {"content": [{"media_type": "application/json", "schema": {
         "type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}]}}),
    ("return response()->noContent();", {"status_code": "204", "headers": [], "body": {"state": "absent"}}),
    ("return ['ok' => true];", {"status_code": "200", "headers": [], "body": {"content": [
        {"media_type": "application/json", "schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}}]}}),
    ("return User::all();", None),
], ids=["json", "no-content", "array", "unknown"])
def test_laravel_responses(statement, response):
    artifacts = laravel("Route::get('/r', [C::class, 'run']);", f"class C {{ public function run() {{ {statement} }} }}")
    api = artifacts["code_inventory.json"]["apis"][0]
    assert api["fields"]["responses"] == ([response] if response else None)
    unresolved = [i for i in artifacts["code_inventory.json"]["scan"]["issues"] if i["code"] == "RESPONSES_UNRESOLVED"]
    assert bool(unresolved) == (response is None)


def test_named_database_connections_are_not_the_default_database():
    model = "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\n" \
            "class Event extends Model { protected $connection = 'analytics'; protected $table = 'events'; }\n"
    artifacts = laravel("Route::post('/e', [C::class, 'run']);", """
use App\\Models\\Event;
class C { public function run() { DB::connection('analytics')->table('hits')->insert([]); Event::create([]); User::all(); } }""",
                        **{"app/Models/Event.php": model})
    flow = artifacts["code_flow.json"]
    database = [(e["database"]["tables"][0]["name"] if e["database"]["tables"] else None, e["resolution"])
                for e in flow["edges"] if e["kind"] == "database_access"]
    assert sorted(database) == [("events", "unresolved"), ("hits", "unresolved"), ("users", "resolved")]
    details = [i["detail"] for i in flow["scan"]["issues"] if i["code"] == "DATABASE_UNRESOLVED"]
    assert len(details) == 2 and all("analytics" in d for d in details)


NAMED = """<?php
namespace App\\Models;
use Illuminate\\Database\\Eloquent\\Model;
class Metric extends Model { protected $connection = 'reporting'; protected $table = 'metrics'; }
"""


@pytest.mark.parametrize("config, env, expected", [
    # literal settings
    ("'connections' => ['pgsql' => ['driver' => 'pgsql'], 'reporting' => ['driver' => 'mysql', "
     "'host' => 'report-db', 'port' => 3307, 'database' => 'stats']]", "",
     ("mysql", "report-db", 3307, "stats")),
    # env() keys the deployment sets (the default argument is not used)
    ("'connections' => array('reporting' => array('driver' => env('REPORT_DRIVER', 'mysql'), "
     "'host' => env('REPORT_HOST', '127.0.0.1'), 'database' => env('REPORT_DB')))",
     "REPORT_DRIVER=pgsql\nREPORT_HOST=warehouse\nREPORT_DB=bi\n", ("postgresql", "warehouse", None, "bi")),
    # a url
    ("'connections' => ['reporting' => ['url' => 'mysql://u@olap:3306/cube', 'driver' => 'mysql']]", "",
     ("mysql", "olap", 3306, "cube")),
    # a port that is a digit but not a number (#75): no port, the scan goes on
    ("'connections' => ['reporting' => ['driver' => 'mysql', 'host' => 'report-db', 'port' => '²', "
     "'database' => env('REPORT_DB')]]", "REPORT_DB=stats\n", ("mysql", "report-db", None, "stats")),
    ("'connections' => ['reporting' => ['driver' => 'pgsql', 'host' => 'warehouse', 'port' => env('REPORT_PORT')]]",
     "REPORT_PORT=³\n", ("postgresql", "warehouse", None, None)),
])
def test_named_connections_are_read_from_config_database(config, env, expected):
    artifacts = laravel("Route::post('/m', [C::class, 'run']);", """
use App\\Models\\Metric;
class C { public function run() { DB::connection('reporting')->table('hits')->insert([]); Metric::create([]); } }""",
                        **{"app/Models/Metric.php": NAMED, "config/database.php": f"<?php\nreturn [{config}];\n",
                           ".env": LARAVEL[".env"] + env})
    flow = artifacts["code_flow.json"]
    edges = [e for e in flow["edges"] if e["kind"] == "database_access"]
    assert {e["database"]["tables"][0]["name"] for e in edges} == {"hits", "metrics"}
    assert all(e["resolution"] == "resolved" for e in edges) and len({e["to"] for e in edges}) == 1
    node = flow["nodes"][edges[0]["to"]]
    assert (node["system"], node["host"], node["port"], node["name"]) == expected
    assert not [i for i in flow["scan"]["issues"] if i["code"] == "DATABASE_UNRESOLVED"]


@pytest.mark.parametrize("port, expected", [("5433", 5433), ("²", None), ("٣", 3)])
def test_default_connection_port_is_read_only_when_it_is_a_number(port, expected):
    from sade_code_worker.scan.php import _database
    site = {"file": ".env", "line": 1}
    env = {"DB_CONNECTION": ("pgsql", site), "DB_HOST": ("db", site), "DB_PORT": (port, site)}
    assert _database(env)["port"] == expected


@pytest.mark.parametrize("config", [
    "'connections' => ['reporting' => ['driver' => 'mysql', 'host' => env('REPORT_HOST', 'report-db')]]",  # not set
    "'connections' => ['other' => ['driver' => 'mysql', 'host' => 'other-db']]",          # no such connection
    "'connections' => ['reporting' => ['driver' => $driver, 'host' => 'report-db']]",    # not static
])
def test_named_connections_not_statically_known_stay_unresolved(config):
    artifacts = laravel("Route::post('/m', [C::class, 'run']);", """
class C { public function run() { DB::connection('reporting')->table('hits')->insert([]); } }""",
                        **{"config/database.php": f"<?php\nreturn [{config}];\n"})
    flow = artifacts["code_flow.json"]
    edges = [e for e in flow["edges"] if e["kind"] == "database_access"]
    assert [(e["to"], e["resolution"]) for e in edges] == [(None, "unresolved")]
    assert any("reporting" in i["detail"] for i in flow["scan"]["issues"] if i["code"] == "DATABASE_UNRESOLVED")


def test_php_without_composer_json_is_read():
    read = []
    issues = php_sources.plan(["index.php", "lib/db.php", "README.md"], None, lambda path: read.append(path) or "x")
    assert read == ["index.php", "lib/db.php"] and issues == []


def test_call_coverage_measures_php(tmp_path):
    files = {**LARAVEL, "routes/api.php": "<?php\nuse App\\Http\\Controllers\\C;\nRoute::post('/u', [C::class, 'run']);\n",
             "app/Http/Controllers/C.php": HEAD + """
use App\\Services\\Known;
class C { public function __construct(private Known $known) {}
  public function run(Request $request, $mystery) { $this->known->go(); $mystery->call(); User::create([]); } }""",
             "app/Services/Known.php": "<?php\nnamespace App\\Services;\nclass Known { public function go() {} }\n"}
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text, encoding="utf-8")
    report = measure(tmp_path)
    php = report["languages"]["php"]
    assert (php["followed"], php["sink"], php["type_unknown"]) == (1, 1, 1)
    assert report["apis"] == 1


def handler_taint(body: str, classes: str = "", **extra) -> dict:
    artifacts = laravel("Route::post('/t', [C::class, 'run']);",
                        f"{classes}\nclass C {{ public function run(Request $request) {{ {body} }} }}", **extra)
    result = taint(artifacts, "POST", "/api/t")
    assert "handler_body_unresolved" not in result["unresolved"]       # the evaluator read the whole body
    return result


@pytest.mark.parametrize("body, found", [
    # a later write does not take back what an earlier sink saw
    ("$x = $request->input('email'); Log::info($x); $x = 'n';", {("email", "log", False)}),
    ("$x = $request->input('email'); Log::info($x); $x = strlen($x);", {("email", "log", False)}),
    # a value carried around a loop reaches the sink on a later pass
    ("$prev = ''; $cur = ''; foreach ([1, 2] as $i) { Log::info($prev); $prev = $cur; "
     "$cur = $request->input('email'); }", {("email", "log", False)}),
    ("$x = ''; $i = 0; while ($i < 2) { Log::info($x); $x = $request->input('phone'); $i++; }",
     {("phone", "log", False)}),
    # both arms of a branch reach the join
    ("if ($request->has('a')) { $x = $request->input('email'); } else { $x = $request->input('phone'); } "
     "Log::info($x);", {("email", "log", False), ("phone", "log", False)}),
    ("$x = $request->input('email'); if ($request->has('a')) { $x = 'n'; } Log::info($x);", {("email", "log", False)}),
    ("$x = ''; switch ($request->input('kind')) { case 'a': $x = $request->input('email'); break; default: break; } "
     "Log::info($x);", {("email", "log", False)}),
    ("$x = ''; try { $x = $request->input('email'); json_decode('a'); } catch (\\Exception $e) { Log::info($x); }",
     {("email", "log", False)}),
    # a value overwritten before the sink is not reported; a return ends its path
    ("$x = $request->input('email'); $x = 'n'; Log::info($x);", set()),
    ("$x = 'n'; if ($request->has('a')) { $x = $request->input('email'); return ['ok' => 1]; } Log::info($x);",
     set()),
    # the key of an array is not one of its values
    ("foreach (['email' => $request->input('email')] as $k => $v) { Log::info($k); }", set()),
], ids=["overwrite-after-sink", "overwrite-with-test", "loop-carried", "while-carried", "branch-arms",
        "branch-keeps-old", "switch", "catch", "overwritten-before-sink", "return-ends-path", "foreach-key"])
def test_sinks_see_the_values_at_their_own_point(body, found):
    result = handler_taint(body)
    assert (result["status"], sinks(result)) == ("complete", found)


EMAIL = "$x = $request->input('email'); $f = $request->has('a'); "


@pytest.mark.parametrize("body, found", [
    # the right side of && || ??, a ternary arm and a match arm may not run: the old value may reach the sink
    (EMAIL + "$f && ($x = 'masked'); Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$f and ($x = 'masked'); Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$f || ($x = 'masked'); Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$y = $request->input('page') ?? ($x = 'masked'); Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$f ? ($x = 'masked') : null; Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$f ?: ($x = 'masked'); Log::info($x);", {("email", "log", False)}),
    (EMAIL + "match ($f) { true => ($x = 'masked'), default => null }; Log::info($x);", {("email", "log", False)}),
    (EMAIL + "$y = match ($f) { ($x = 'masked') => 1, default => 2 }; Log::info($x);", {("email", "log", False)}),
    # a value set in an arm that may run reaches the sink; c ?: b gives c
    ("$x = 'n'; $request->has('a') ? ($x = $request->input('email')) : null; Log::info($x);",
     {("email", "log", False)}),
    ("Log::info($request->input('email') ?: 'none');", {("email", "log", False)}),
    # guards: the left side and the subject always run, and every arm overwriting is an overwrite
    (EMAIL + "($x = 'masked') && $f; Log::info($x);", set()),
    (EMAIL + "$f ? ($x = 'a') : ($x = 'b'); Log::info($x);", set()),
    (EMAIL + "match ($x = 'masked') { 1 => 1, default => 2 }; Log::info($x);", set()),
    (EMAIL + "match ($f) { true => ($x = 'a'), default => ($x = 'b') }; Log::info($x);", set()),
    (EMAIL + "$x = 'masked'; $f && Log::info($x);", set()),
], ids=["and", "and-word", "or", "coalesce", "ternary-arm", "short-ternary", "match-arm", "match-condition",
        "arm-sets", "short-ternary-value", "left-runs", "both-arms", "match-subject", "all-match-arms",
        "overwritten-before-sink"])
def test_conditional_expressions_may_not_run(body, found):
    result = handler_taint(body)
    assert (result["status"], sinks(result)) == ("complete", found)


MIDDLE = "$x = $request->input('email'); risky(); $x = 'n';"


@pytest.mark.parametrize("body, found", [
    # any statement of a try block may throw: catch and finally see the values in its middle
    (f"$x = ''; try {{ {MIDDLE} }} catch (\\Exception $e) {{ Log::info($x); }}", {("email", "log", False)}),
    (f"$x = ''; try {{ if ($request->has('a')) {{ {MIDDLE} }} }} catch (\\Exception $e) {{ Log::info($x); }}",
     {("email", "log", False)}),
    ("$x = ''; try { $y = [$x = $request->input('email'), risky(), $x = 'n']; } catch (\\Exception $e) "
     "{ Log::info($x); }", {("email", "log", False)}),
    (f"$x = ''; try {{ {MIDDLE} }} finally {{ Log::info($x); }}", {("email", "log", False)}),
    ("$x = ''; try { risky(); } catch (\\Exception $e) { $x = $request->input('email'); throw $e; } "
     "finally { Log::info($x); }", {("email", "log", False)}),
    (f"$x = ''; try {{ try {{ {MIDDLE} }} catch (\\LogicException $e) {{ $x = 'm'; }} }} "
     "catch (\\Exception $e) { Log::info($x); }", {("email", "log", False)}),
    ("$x = ''; try { $x = $request->input('email'); return ['ok' => 1]; } finally { Log::info($x); }",
     {("email", "log", False)}),
    # guards: a throw path does not go on after the statement, and an overwrite before the sink is one
    (f"$x = ''; try {{ {MIDDLE} }} catch (\\Exception $e) {{ return ['ok' => 0]; }} Log::info($x);", set()),
    (f"$x = ''; try {{ {MIDDLE} }} finally {{ $y = 1; }} Log::info($x);", set()),
    ("$x = $request->input('email'); $x = 'n'; try { risky(); } catch (\\Exception $e) { Log::info($x); }", set()),
    ("try { $x = $request->input('email'); risky(); } catch (\\Exception $e) { $x = 'n'; Log::info($x); }", set()),
], ids=["try-middle", "nested-block", "inside-expression", "finally-try-middle", "finally-catch-end",
        "nested-try", "finally-after-return", "throw-path-stops", "finally-normal-path", "overwritten-before-try",
        "overwritten-in-catch"])
def test_catch_and_finally_see_every_point_of_the_try_block(body, found):
    result = handler_taint(body)
    assert (result["status"], sinks(result)) == ("complete", found)


@pytest.mark.parametrize("body, found", [
    ("$u = $request->input('user'); Log::info($u['email']);", {("email", "log", False)}),
    ("Log::info($request->input('user')['email']);", {("email", "log", False)}),
    ("$d = $request->all(); Log::info($d['profile']['phone']);", {("phone", "log", False)}),
    ("foreach ($request->input('users') as $u) { Log::info($u['email']); }", {("email", "log", False)}),
    ("Log::info($request->input('profile.phone'));", {("profile.phone", "log", False)}),
    ("Log::info($request->header('X-User-Email'));", {("x-user-email", "log", False)}),
    ("Log::info($request->headers->get('x-email'));", {("x-email", "log", False)}),
    ("Log::info($request->input('userEmail'));", {("userEmail", "log", False)}),
    # a key that is not personal, used whole, stays as before
    ("Log::info($request->input('page')); $request->input('page')->format('Y');", set()),
], ids=["variable", "inline", "map-path", "list", "dot-path", "header-compound", "bag-compound", "camel-compound",
        "not-personal"])
def test_nested_request_keys_and_compound_names(body, found):
    result = handler_taint(body)
    assert (result["status"], sinks(result)) == ("complete" if found else "not_analyzed", found)


@pytest.mark.parametrize("body, status, found, reasons", [
    ("foreach ($request->all() as $k => $v) { Log::info($v); }", "partial", set(), ["request_map_unresolved"]),
    ("foreach ($request->all() as $k => $v) { Log::info($k); }", "not_analyzed", set(), []),
    ("foreach ($request->validate(['email' => 'email', 'page' => 'int']) as $v) { Log::info($v); }", "complete",
     {("email", "log", False)}, []),
    ("foreach ($request->all() as $row) { Log::info($row['email']); }", "complete", {("email", "log", False)}, []),
    ("Log::info(json_encode($request->all()));", "partial", set(), ["request_map_unresolved"]),
    ("Log::info(['data' => $request->all()]);", "partial", set(), ["request_map_unresolved"]),
], ids=["values", "keys", "known-keys", "by-name", "string-function", "in-array"])
def test_request_maps_in_loops_and_arrays(body, status, found, reasons):
    result = handler_taint(body)
    assert (result["status"], sinks(result), result["unresolved"]) == (status, found, reasons)


@pytest.mark.parametrize("body, status, found, reasons", [
    ("$x = ''; array_walk($list, function ($v) use (&$x, $request) { $x = $request->input('email'); }); "
     "Log::info($x);", "complete", {("email", "log", False)}, []),
    ("$x = ''; array_map(function ($v) use (&$x) { $x = $v; }, [$request->input('email')]); Log::info($x);",
     "complete", {("email", "log", False)}, []),
    ("$x = ''; $set = function () use (&$x, $request) { $x = $request->input('email'); }; $set(); Log::info($x);",
     "complete", {("email", "log", False)}, []),
    ("$f = fn($v) => trim($v); Log::info($f($request->input('email')));", "complete", {("email", "log", False)}, []),
    ("$f = function ($v) { return $v; }; Log::info($f($request->input('phone')));", "complete",
     {("phone", "log", False)}, []),
    # a by-value capture is what the closure saw when it was made
    ("$e = $request->input('email'); $f = function () use ($e) { Log::info($e); }; $e = 'n'; $f();", "complete",
     {("email", "log", False)}, []),
    ("$e = $request->input('email'); $f = function () use ($e) { return $e; }; Log::info(array_map(fn($v) => 1, [$e]));",
     "complete", set(), []),
    # closures given to code the scan does not read still run
    ("DB::transaction(function () use ($request) { Log::info($request->input('email')); });", "complete",
     {("email", "log", False)}, []),
    ("dispatch(function () use ($request) { Log::info($request->input('phone')); });", "complete",
     {("phone", "log", False)}, []),
    ("User::where(function ($q) use ($request) {\n $q->where('email', $request->input('email'));\n })->first();",
     "complete", {("email", "database", False)}, []),
], ids=["array_walk-by-ref", "array_map-param-by-ref", "called-by-ref", "arrow-call", "closure-call", "by-value",
        "array_map-returns", "transaction", "dispatch", "query-builder"])
def test_closures_run_and_write_back(body, status, found, reasons):
    result = handler_taint(body)
    assert (result["status"], sinks(result), result["unresolved"]) == (status, found, reasons)


@pytest.mark.parametrize("body, status, found, reasons", [
    ("$c = collect([$request->input('email')]); Log::info($c->first());", "complete", {("email", "log", False)}, []),
    ("$c = collect(['e' => $request->input('email')]); return $c->toArray();", "complete",
     {("email", "response", False)}, []),
    ("$d = new \\ArrayObject([$request->input('email')]); Log::info($d->getArrayCopy());", "complete",
     {("email", "log", False)}, []),
    ("Log::info(collect([$request->input('email')])->map(fn($v) => strtolower($v))->implode(','));", "complete",
     {("email", "log", False)}, []),
    ("$out = []; collect([1])->each(function ($v) use (&$out, $request) { $out[] = $request->input('email'); }); "
     "Log::info($out);", "complete", {("email", "log", False)}, []),
    ("$c = collect([]); $c->push($request->input('phone')); Log::info($c->all());", "complete",
     {("phone", "log", False)}, []),
    ("Log::info(collect([$request->input('email')])->count());", "complete", set(), []),
    ("Log::info($request->string('email')->trim()->lower());", "complete", {("email", "log", False)}, []),
    # what an object holds goes with a call made on it
    ("$u = new User(); $u->email = $request->input('email'); $u->save();", "complete",
     {("email", "database", False)}, []),
    ("$c = new \\Some\\Lib\\Thing($request->input('email')); $c->send();", "partial", set(),
     ["call_target_unresolved"]),
], ids=["collect-first", "collect-toArray", "array-object", "collect-map", "collect-each", "collect-push",
        "collect-count", "stringable", "model-save", "library-object"])
def test_methods_of_objects_that_hold_personal_values(body, status, found, reasons):
    result = handler_taint(body)
    assert (result["status"], sinks(result), result["unresolved"]) == (status, found, reasons)


OBJECTS = """
class Pair { public function __construct(public $email, public $phone) {} public function id() { return 1; } }
class Wrap { public function __construct(private $e) {} public function __get($n) { return $n === 'id' ? 1 : null; } }
class Magic { private $d; public function __construct($d) { $this->d = $d; } public function __get($n) { return $this->d[$n]; } }
class Box { private $v; public function set($v) { $this->v = $v; } public function get() { return $this->v; } }
"""


@pytest.mark.parametrize("body, found", [
    ("$p = new Pair($request->input('email'), $request->input('phone')); Log::info($p->phone);",
     {("phone", "log", False)}),
    ("Log::info((new Pair($request->input('email'), 'x'))->id());", set()),
    ("$w = new Wrap($request->input('email')); Log::info($w->id);", set()),
    ("$w = new Magic(['email' => $request->input('email')]); Log::info($w->email);", {("email", "log", False)}),
    ("$b = new Box(); $b->set($request->input('email')); Log::info($b->get());", {("email", "log", False)}),
    ("[$a, $b] = [$request->input('email'), 'x']; Log::info($b);", set()),
    ("[$a, $b] = [$request->input('email'), 'x']; Log::info($a);", {("email", "log", False)}),
    ("['email' => $e] = $request->all(); Log::info($e);", {("email", "log", False)}),
    ("[, $p] = [$request->input('email'), $request->input('phone')]; Log::info($p);", {("phone", "log", False)}),
    ("$l = [$request->input('email'), 'x']; Log::info($l[1]);", set()),
], ids=["promoted-property", "method", "magic-get-constant", "magic-get-array", "setter", "destructure-other",
        "destructure-same", "destructure-request", "destructure-hole", "list-index"])
def test_objects_and_arrays_keep_values_apart(body, found):
    result = handler_taint(body, OBJECTS)
    assert (result["status"], sinks(result)) == ("complete", found)
    assert result["unresolved"] == []


def test_static_properties_are_tracked_fields():
    artifacts = laravel("Route::post('/a', [C::class, 'a']); Route::post('/b', [C::class, 'b']);"
                        "Route::post('/d', [C::class, 'd']);", """
class C {
    private static $cache = ''; private static $log = [];
    public function peek() { return ['who' => self::$cache]; }
    public function a(Request $request) { self::$cache = $request->input('email'); return $this->peek(); }
    public function b(Request $request) { static::$log[] = $request->input('phone'); Log::info(self::$log); }
    public function d(Request $request) { $this->make()->x = $request->input('email'); }
}""")
    a, b, d = (taint(artifacts, "POST", "/api/" + k) for k in "abd")
    assert (a["status"], sinks(a)) == ("complete", {("email", "response", False)})
    assert (b["status"], sinks(b)) == ("complete", {("phone", "log", False)})
    assert (d["status"], d["unresolved"]) == ("partial", ["object_mutation_unresolved"])
