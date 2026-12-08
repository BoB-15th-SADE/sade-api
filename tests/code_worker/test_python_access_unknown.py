"""FastAPI access: anonymous only when every dependency, middleware and route class was read and nothing touches a
credential; anything not followed is unknown with an issue (review of #165, counter-examples)."""

import pytest

from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.python import analyze_fastapi

HEAD = "from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException, Request, Response\n"
VERIFY = '''
def verify(authorization: str = Header()):
    if not authorization:
        raise HTTPException(status_code=401)
'''


def _scan(main: str, extra: dict | None = None):
    files = {"requirements.txt": "fastapi\n", "main.py": HEAD + main, **(extra or {})}
    analysis = analyze_fastapi(files, analyze_compose(files))
    rows = {(api["method"], api["path"]): api for api in analysis.apis}
    return rows, analysis.inventory_issues


def _mode(row):
    evidence = row["code"].get("auth_evidence")
    return evidence["mode"] if evidence else None


def _unresolved(issues):
    return [issue for issue in issues if issue["code"] == "ACCESS_DECLARATION_UNRESOLVED"]


@pytest.mark.parametrize("main", [
    # a Depends() bound to a name, used as a parameter default
    VERIFY + '''USER = Depends(verify)
app = FastAPI()

@app.get("/a")
def a(u: str = USER):
    return u
''',
    # dependencies= lists bound to a name: the app, a router, an include, a decorator
    VERIFY + '''DEPS = [Depends(verify)]
app = FastAPI(dependencies=DEPS)

@app.get("/a")
def a():
    return 1
''',
    VERIFY + '''common = [Depends(verify)]
router = APIRouter(dependencies=common)

@router.get("/a")
def a():
    return 1

app = FastAPI()
app.include_router(router)
''',
    VERIFY + '''common = [Depends(verify)]
router = APIRouter()

@router.get("/a")
def a():
    return 1

app = FastAPI()
app.include_router(router, dependencies=common)
''',
    VERIFY + '''common = [Depends(verify)]
app = FastAPI()

@app.get("/a", dependencies=common)
def a():
    return 1
''',
])
def test_a_dependency_bound_to_a_name_is_followed(main):
    rows, _ = _scan(main)
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_depends_bound_to_a_name_is_no_query_parameter():
    rows, _ = _scan(VERIFY + '''USER = Depends(verify)
app = FastAPI()

@app.get("/a")
def a(u: str = USER):
    return u
''')
    parameters = rows[("GET", "/a")]["fields"]["request"]["parameters"]
    assert {(item["in"], item["name"]) for item in parameters} == {("header", "authorization")}


def test_a_dependencies_list_not_read_is_unknown():
    rows, issues = _scan('''from deps import build_dependencies
app = FastAPI(dependencies=build_dependencies())

@app.get("/a")
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


@pytest.mark.parametrize("body", [
    '''    if not authorization:
        return JSONResponse(status_code=401, content={})
    return 1''',
    '''    if not authorization:
        response.status_code = 401
        return None
    return 1''',
])
def test_a_handler_answering_401_requires_a_credential(body):
    rows, _ = _scan(f'''from fastapi.responses import JSONResponse
app = FastAPI()

@app.get("/a")
def a(response: Response, authorization: str = Header(None)):
{body}
''')
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_handler_verifying_with_a_library_is_not_anonymous():
    rows, issues = _scan('''import firebase_admin.auth as fb
app = FastAPI()

@app.get("/c")
def c(authorization: str = Header()):
    return fb.verify_id_token(authorization)
''')
    assert _mode(rows[("GET", "/c")]) != "anonymous"
    assert _unresolved(issues)


def test_a_middleware_delegating_to_a_function_of_another_module_that_rejects():
    rows, _ = _scan('''from security import check
app = FastAPI()

@app.middleware("http")
async def auth(request: Request, call_next):
    await check(request)
    return await call_next(request)

@app.get("/a")
def a():
    return 1
''', {"security.py": '''from fastapi import HTTPException

async def check(request):
    if "authorization" not in request.headers:
        raise HTTPException(status_code=401)
'''})
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_middleware_handing_the_request_to_a_library_is_unknown():
    rows, issues = _scan('''from authlib_guard import guard
app = FastAPI()

@app.middleware("http")
async def auth(request: Request, call_next):
    await guard(request)
    return await call_next(request)

@app.get("/a")
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


def test_a_middleware_registered_by_calling_the_decorator():
    rows, _ = _scan('''from fastapi.responses import JSONResponse
api = FastAPI()

async def auth(request: Request, call_next):
    if "authorization" not in request.headers:
        return JSONResponse(status_code=401, content={})
    return await call_next(request)

api.middleware("http")(auth)

@api.get("/a")
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_middleware_registered_with_a_function_not_read_is_unknown():
    rows, issues = _scan('''from guards import auth
api = FastAPI()
api.middleware("http")(auth)

@api.get("/a")
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


def test_a_custom_route_class_rejecting_requires_a_credential():
    rows, _ = _scan('''from fastapi.routing import APIRoute

class AuthRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request: Request):
            if "authorization" not in request.headers:
                raise HTTPException(status_code=401)
            return await original(request)
        return handler

router = APIRouter(route_class=AuthRoute)

@router.get("/a")
def a():
    return 1

app = FastAPI()
app.include_router(router)
''')
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_route_class_not_read_is_unknown():
    rows, issues = _scan('''from somewhere import SignedRoute
router = APIRouter(route_class=SignedRoute)

@router.get("/a")
def a():
    return 1

app = FastAPI()
app.include_router(router)
''')
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


def test_what_reads_no_credential_stays_anonymous():
    # controls: a logging middleware, a timing route class and a plain handler are read and touch no credential
    rows, issues = _scan('''import time
from fastapi.routing import APIRoute

class TimedRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request: Request):
            start = time.time()
            response = await original(request)
            response.headers["x-time"] = str(time.time() - start)
            return response
        return handler

router = APIRouter(route_class=TimedRoute)

@router.get("/a")
def a(limit: int = 10):
    return limit

app = FastAPI()
app.include_router(router)

@app.middleware("http")
async def stamp(request: Request, call_next):
    response = await call_next(request)
    response.headers["x-app"] = "1"
    return response
''')
    assert _mode(rows[("GET", "/a")]) == "anonymous"
    assert not _unresolved(issues)


def test_a_route_a_middleware_makes_required_says_on_what_condition():
    rows, _ = _scan('''from fastapi.responses import JSONResponse
api = FastAPI()

@api.middleware("http")
async def auth(request: Request, call_next):
    if "authorization" not in request.headers:
        return JSONResponse(status_code=401, content={})
    return await call_next(request)

@api.get("/a")
def a():
    return 1
''')
    evidence = rows[("GET", "/a")]["code"]["auth_evidence"]
    assert evidence["mode"] == "required" and evidence["conditions"]


@pytest.mark.parametrize("main", [
    # a route class assigned to the app's router, not read
    '''from somewhere import SignedRoute
app = FastAPI()
app.router.route_class = SignedRoute

@app.get("/a")
def a():
    return 1
''',
    # an ASGI middleware wrapping the app by hand
    '''from myauth import AuthASGI
app = FastAPI()

@app.get("/a")
def a():
    return 1

app = AuthASGI(app)
''',
    # the handler reads who the caller is, as a middleware left it
    '''app = FastAPI()

@app.get("/a")
def a(request: Request):
    return request.state.user.id
''',
    '''app = FastAPI()

@app.get("/a")
def a(request: Request):
    return request.user.display_name
''',
])
def test_what_a_route_relies_on_without_being_read_is_not_anonymous(main):
    # silent-zero audit (review of #165)
    rows, issues = _scan(main)
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


def test_a_route_class_assigned_to_the_router_is_read():
    rows, _ = _scan('''from fastapi.routing import APIRoute

class AuthRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request: Request):
            if "authorization" not in request.headers:
                raise HTTPException(status_code=401)
            return await original(request)
        return handler

app = FastAPI()
app.router.route_class = AuthRoute

@app.get("/a")
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) == "required"


def test_request_state_that_names_no_caller_and_known_wrappers_stay_anonymous():
    rows, issues = _scan('''from mangum import Mangum
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"])

@app.get("/a")
def a(request: Request):
    return request.state.request_id, request.state.db_session

handler = Mangum(app)
''')
    assert _mode(rows[("GET", "/a")]) == "anonymous"
    assert not _unresolved(issues)


# third review of #165 (02:30Z): a check the scan cannot read as one must not leave a route anonymous. A8 is narrowed
# (python/access.py touches): any raise that may be a 401 / 403, a 401 / 403, the session / headers / cookies of the
# request, a Header() / Cookie() parameter, or a dependencies list changed anywhere makes the route unknown with an issue
SESSION_CASES = {
    "session-redirect-in-handler": '''from fastapi.responses import RedirectResponse
app = FastAPI()

@app.get("/a")
def a(request: Request):
    if not request.session.get("user_id"):
        return RedirectResponse("/login")
    return 1
''',
    "custom-exception-super-init": '''class NotLoggedIn(HTTPException):
    def __init__(self):
        super().__init__(status_code=401)

app = FastAPI()

@app.get("/a")
def a(request: Request):
    if not request.query_params.get("u"):
        raise NotLoggedIn()
    return 1
''',
    "session-check-in-dependency": '''class NotLoggedIn(HTTPException):
    def __init__(self):
        super().__init__(status_code=401)

def current_user(request: Request):
    user = request.session.get("user_id")
    if not user:
        raise NotLoggedIn()
    return user

app = FastAPI()

@app.get("/a")
def a(user=Depends(current_user)):
    return user
''',
    "header-local-then-custom-exception": '''class NotLoggedIn(Exception):
    pass

app = FastAPI()

@app.get("/a")
def a(request: Request):
    tok = request.headers.get("x-access")
    if tok != "expected":
        raise NotLoggedIn()
    return 1
''',
    "exception-handler-redirects": '''from fastapi.responses import RedirectResponse

class RequiresLogin(Exception):
    pass

app = FastAPI()

@app.exception_handler(RequiresLogin)
async def to_login(request, exc):
    return RedirectResponse("/login")

def gate():
    raise RequiresLogin()

@app.get("/a")
def a():
    gate()
    return 1
''',
    "router-dependencies-append": VERIFY + '''router = APIRouter()
router.dependencies.append(Depends(verify))

@router.get("/a")
def a():
    return 1

app = FastAPI()
app.include_router(router)
''',
    "app-router-dependencies-extended": VERIFY + '''app = FastAPI()
app.router.dependencies += [Depends(verify)]

@app.get("/a")
def a():
    return 1
''',
    "status-by-name": '''from http import HTTPStatus
app = FastAPI()

@app.get("/a")
def a(request: Request):
    if request.client.host != "10.0.0.1":
        return Response(status_code=HTTPStatus.FORBIDDEN)
    return 1
''',
    "middleware-raises-custom": '''class Blocked(Exception):
    pass

app = FastAPI()

@app.middleware("http")
async def gate(request: Request, call_next):
    if request.client.host not in ("10.0.0.1",):
        raise Blocked()
    return await call_next(request)

@app.get("/a")
def a():
    return 1
''',
}


@pytest.mark.parametrize("main", list(SESSION_CASES.values()), ids=list(SESSION_CASES))
def test_a_check_the_scan_cannot_read_leaves_the_route_unknown_with_an_issue(main):
    rows, issues = _scan(main)
    assert _mode(rows[("GET", "/a")]) != "anonymous"
    assert _unresolved(issues)


def test_an_exception_whose_init_passes_401_to_its_base_is_a_rejection():
    # (b): super().__init__(status_code=401) in a project exception, raised by a dependency that reads a header
    rows, _ = _scan('''class NotLoggedIn(HTTPException):
    def __init__(self):
        super().__init__(status_code=401)

def verify(authorization: str = Header(None)):
    if authorization != "secret-value":
        raise NotLoggedIn()

app = FastAPI()

@app.get("/a", dependencies=[Depends(verify)])
def a():
    return 1
''')
    assert _mode(rows[("GET", "/a")]) == "required"


def test_a_handler_reading_its_own_data_stays_anonymous():
    # control: a database session is no HTTP session; a path value, a query page and a plain answer touch no credential
    rows, issues = _scan('''from sqlalchemy.orm import Session

def get_db():
    db = object()
    try:
        yield db
    finally:
        pass

app = FastAPI()

@app.get("/a/{item_id}")
def a(item_id: int, request: Request, page: int = 1, db: Session = Depends(get_db)):
    size = int(request.query_params.get("size", "10"))
    return {"item": item_id, "page": page, "size": size}
''')
    assert _mode(rows[("GET", "/a/{item_id}")]) == "anonymous"
    assert not _unresolved(issues)


def test_any_raise_leaves_the_route_unknown():
    # the narrowed A8: an exception handler can turn any raise into a 401 / 403 or a redirect, so even a 404 is not
    # read as "no credential check"
    rows, issues = _scan('''app = FastAPI()

@app.get("/a/{item_id}")
def a(item_id: int):
    if item_id > 10:
        raise HTTPException(status_code=404, detail="missing")
    return item_id
''')
    assert _mode(rows[("GET", "/a/{item_id}")]) != "anonymous"
    assert _unresolved(issues)
