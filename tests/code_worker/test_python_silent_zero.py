"""Places where FastAPI routes, calls, databases or access checks went missing with no issue (step 5 of the #165
review: the independent audit's counter-examples). Each one now lists the thing or says why it does not."""

from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.python import analyze_fastapi

HEAD = "from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException, Request\napp = FastAPI()\n"
VERIFY = '''
def verify(authorization: str = Header()):
    if not authorization:
        raise HTTPException(status_code=401)
'''


def _scan(main: str, files: dict | None = None, requirements: str = "fastapi\n"):
    files = {"requirements.txt": requirements, "main.py": HEAD + main} if files is None else files
    return analyze_fastapi(files, analyze_compose(files))


def _rows(analysis):
    return {(api["method"], api["path"]): api for api in analysis.apis}


def _codes(analysis, code):
    return [issue["detail"] for issue in analysis.inventory_issues + analysis.flow_issues if issue["code"] == code]


def _mode(row):
    evidence = row["code"].get("auth_evidence")
    return evidence["mode"] if evidence else None


def test_a_router_from_a_library_or_another_package_is_reported():
    analysis = _scan('''from fastapi_users import FastAPIUsers
from shared_pkg import router as shared
users = FastAPIUsers(None, [])
app.include_router(users.get_auth_router(None), prefix="/auth")
app.include_router(shared)
''')
    found = _codes(analysis, "API_MAPPING_UNRESOLVED")
    assert any("main.py:6: include_router takes users.get_auth_router(...)" in item for item in found)
    assert any("main.py:7: include_router takes shared" in item for item in found)


def test_a_route_on_an_app_from_outside_the_project_is_reported_and_a_mock_patch_is_not():
    analysis = _scan('''from shared_pkg import api
from unittest import mock

@api.get("/orders")
def orders():
    return []

@mock.patch("main.orders")
def helper(patched):
    return patched
''')
    found = _codes(analysis, "API_MAPPING_UNRESOLVED")
    assert len(found) == 1 and found[0].startswith("main.py:6: the router api of this route")


def test_a_credential_check_in_a_project_helper_the_handler_calls_is_not_anonymous():
    analysis = _scan('''from fastapi.templating import Jinja2Templates
templates = Jinja2Templates(directory="t")

def current_user(request: Request):
    if "authorization" not in request.headers:
        raise HTTPException(status_code=401)
    return "u"

@app.get("/me")
def me(request: Request):
    return current_user(request)

@app.get("/page")
def page(request: Request):
    return templates.TemplateResponse(request, "page.html")
''')
    rows = _rows(analysis)
    assert _mode(rows[("GET", "/me")]) is None                  # unknown, with the reason
    assert any("hands the request to a project function that answers 401" in item
               for item in _codes(analysis, "ACCESS_DECLARATION_UNRESOLVED"))
    assert _mode(rows[("GET", "/page")]) == "anonymous"         # a library taking the request is no check


def test_requests_collected_with_append_and_gathered_are_listed():
    analysis = _scan('''import asyncio
import httpx

@app.get("/a")
async def a():
    async with httpx.AsyncClient() as client:
        tasks = []
        tasks.append(client.get("http://orders:8000/orders"))
        return await asyncio.gather(*tasks)
''', requirements="fastapi\nhttpx\n")
    assert [call.method for call in analysis.ir_ledger.calls.values()] == ["GET"]


def test_database_libraries_the_scan_does_not_read_are_reported():
    analysis = _scan('''from supabase import create_client
from google.cloud import firestore
import clickhouse_connect

@app.get("/a")
def a():
    return 1
''')
    found = _codes(analysis, "FRAMEWORK_UNSUPPORTED")
    assert {item.split(" ")[0] for item in found} >= {"supabase", "google-cloud-firestore", "clickhouse-connect"}


def test_a_service_in_a_folder_no_import_can_name_is_read():
    files = {"requirements.txt": "fastapi\n",
             "user-service/main.py": HEAD + '\n@app.get("/users")\ndef users():\n    return []\n'}
    assert ("GET", "/users") in _rows(_scan("", files=files))


def test_a_method_picked_with_getattr_on_a_client_variable_is_reported():
    analysis = _scan('''import httpx
http = httpx.Client(base_url="http://orders:8000")

@app.get("/a")
def a(verb: str = "get"):
    return getattr(http, verb)("/orders").json()
''', requirements="fastapi\nhttpx\n")
    assert _codes(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "main.py:8 picks the HTTP method of http at run time (getattr); that request is not read"]


def test_a_class_based_view_dependency_is_read():
    rows = _rows(_scan(VERIFY + '''from fastapi_utils.cbv import cbv
router = APIRouter()

@cbv(router)
class Items:
    user: str = Depends(verify)

    @router.get("/items")
    def items(self):
        return self.user

app.include_router(router)
'''))
    assert _mode(rows[("GET", "/items")]) == "required"


def test_methods_the_scan_cannot_read_as_strings_are_kept():
    rows = _rows(_scan('''from http import HTTPMethod
VERB = load()

@app.api_route("/enum", methods=[HTTPMethod.GET, "POST"])
def enum():
    return 1

@app.api_route("/var", methods=[VERB])
def var():
    return 1
'''))
    assert {("GET", "/enum"), ("POST", "/enum")} <= set(rows)
    assert any(path == "/var" for _, path in rows)              # its method unknown, the route still listed


# second independent review (after 391fb81)
def test_a_credential_check_in_a_project_class_method_the_handler_calls_is_not_anonymous():
    analysis = _scan('''class Auth:
    def verify(self, request):
        if not request.headers.get("authorization"):
            raise HTTPException(status_code=401)

auth = Auth()

@app.get("/a")
def a(request: Request):
    auth.verify(request)
    return 1

@app.get("/b")
def b(request: Request):
    return request.scope["user"]

@app.get("/c")
def c(request: Request):
    return isinstance(request, Request)
''')
    rows = _rows(analysis)
    assert _mode(rows[("GET", "/a")]) is None and _mode(rows[("GET", "/b")]) is None
    assert _mode(rows[("GET", "/c")]) == "anonymous"            # a builtin taking the request is no check


def test_an_http_function_passed_on_as_a_function_is_reported():
    analysis = _scan('''import functools
import requests
from concurrent.futures import ThreadPoolExecutor

@app.get("/a")
def a():
    with ThreadPoolExecutor() as pool:
        list(pool.map(requests.get, ["http://orders:8000/orders"]))
    send = functools.partial(requests.post, "http://orders:8000/orders")
    return send(json={})
''', requirements="fastapi\nrequests\n")
    assert _codes(analysis, "HTTP_CLIENT_UNRESOLVED") == [
        "main.py:10 passes requests.get on as a function; the request it makes is not read",
        "main.py:11 passes requests.post on as a function; the request it makes is not read"]


def test_an_app_used_by_a_library_object_is_no_middleware():
    rows = _rows(_scan('''from sqladmin import Admin
admin = Admin(app, None)

@app.get("/a")
def a():
    return 1
'''))
    assert _mode(rows[("GET", "/a")]) == "anonymous"


def test_getattr_on_a_database_session_is_no_http_request():
    analysis = _scan('''db_session = make()

@app.get("/a")
def a():
    getattr(db_session, "close")()
    return 1
''')
    assert _codes(analysis, "HTTP_CLIENT_UNRESOLVED") == []


def test_examples_and_load_tests_in_folders_no_import_can_name_are_not_services():
    files = {"requirements.txt": "fastapi\nrequests\n",
             "main.py": HEAD + '\n@app.get("/real")\ndef real():\n    return 1\n',
             "examples/basic-app/demo.py": HEAD + '\n@app.get("/demo")\ndef demo():\n    return 1\n',
             "load-test/locustfile.py": "import requests\n\ndef hit():\n    requests.get('http://x/orders')\n"}
    analysis = _scan("", files=files)
    assert set(_rows(analysis)) == {("GET", "/real")}
    assert list(analysis.ir_ledger.calls.values()) == []


def test_a_router_built_with_a_literal_does_not_show_the_literal():
    analysis = _scan('''from shared_pkg import make_router
app.include_router(make_router("s3cr3tValue"))
''')
    found = _codes(analysis, "API_MAPPING_UNRESOLVED")
    assert found and not any("s3cr3tValue" in item for item in found)


# third look (re-review of bbe9a8a)
def test_service_folders_whose_names_only_contain_a_skipped_word_are_read():
    route = '\n@app.get("/{0}")\ndef {0}():\n    return 1\n'
    files = {"requirements.txt": "fastapi\n", "main.py": HEAD + route.format("real"),
             "upload-service/main.py": HEAD + route.format("upload"),
             "subscription-api/main.py": HEAD + route.format("subscription")}
    assert {path for _, path in _rows(_scan("", files=files))} == {"/real", "/upload", "/subscription"}


def test_an_injected_service_and_the_request_session_are_followed_not_unknown():
    analysis = _scan('''class ItemService:
    def list(self, request):
        return [request.url.path]

class AuthService:
    def check(self, request):
        if "authorization" not in request.headers:
            raise HTTPException(status_code=401)

def get_items():
    return ItemService()

def get_auth():
    return AuthService()

@app.get("/items")
def items(request: Request, svc: ItemService = Depends(get_items)):
    request.session.setdefault("seen", []).append(1)
    return svc.list(request)

@app.get("/secret")
def secret(request: Request, auth: AuthService = Depends(get_auth)):
    auth.check(request)
    return 1
''')
    rows = _rows(analysis)
    # the handler reads request.session: since the narrowed anonymous rule (third review of #165) that is unknown
    assert _mode(rows[("GET", "/items")]) is None
    assert _mode(rows[("GET", "/secret")]) is None


# before the re-review: a request whose HTTP method is picked at run time keeps its call site, says so and is partial
def test_a_request_whose_method_is_picked_at_run_time_is_listed_with_an_issue():
    from sade_code_worker.scan.ir.links import call_url
    analysis = _scan('''import httpx
import requests
http = httpx.Client(base_url="http://orders:8000")

@app.get("/a")
def a(x: bool = False, m: str = "GET"):
    fn = http.get if x else http.post
    fn("/orders")
    (http.get if x else requests.post)("http://orders:8000/b")
    http.request(m, "/c")
    same = http.get if x else http.get
    same("/d")
    return 1
''', requirements="fastapi\nhttpx\nrequests\n")
    ledger = analysis.ir_ledger
    calls = sorted(ledger.calls.values(), key=lambda call: call.location.start_byte)
    assert [(call.location.line, call.method, call.status.state) for call in calls] == [
        (10, None, "partial"), (11, None, "partial"), (12, None, "partial"), (14, "GET", "resolved")]
    assert call_url(calls[0], ledger.settings(calls[0].service))[0] == "http://orders:8000/orders"
    found = _codes(analysis, "HTTP_CLIENT_UNRESOLVED")
    assert [item.split(": ")[0] for item in found] == ["main.py:10", "main.py:11", "main.py:12"]
    assert all("HTTP method" in item for item in found)
