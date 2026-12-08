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
    assert any("main.py:6: include_router takes users.get_auth_router(None)" in item for item in found)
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
