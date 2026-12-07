"""FastAPI API identification (S7 fastapi.md F-API) and access judgement (chapter 4, A1-A11) of the Python adapter."""

from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.python import analyze_fastapi

HEAD = "from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException\n"


def _scan(main: str, extra: dict | None = None, requirements: str = "fastapi\n"):
    files = {"requirements.txt": requirements, "main.py": HEAD + main, **(extra or {})}
    analysis = analyze_fastapi(files, analyze_compose(files))
    rows = {(api["method"], api["path"]): api for api in analysis.apis}
    return rows, analysis.inventory_issues


def _codes(issues, code):
    return [issue["detail"] for issue in issues if issue["code"] == code]


def test_add_api_route_and_a_mounted_sub_application():
    rows, _ = _scan('''app = FastAPI(dependencies=[Depends(lambda: None)])
sub = FastAPI()
router = APIRouter()

def remove(item_id: int):
    return {}

router.add_api_route("/items/{item_id}", remove, methods=["DELETE"])
app.include_router(router, prefix="/v1")

@sub.get("/ping")
def ping():
    return {}

app.mount("/sub", sub)
''')
    assert set(rows) == {("DELETE", "/v1/items/{item_id}"), ("GET", "/sub/ping")}
    assert rows[("DELETE", "/v1/items/{item_id}")]["code"]["handler"] == "remove"


def test_starlette_routes_mounts_and_add_route():
    rows, issues = _scan('''from starlette.routing import Route, Mount
from starlette.responses import JSONResponse

async def legacy(request):
    return JSONResponse({"ok": True})

app = FastAPI(routes=[Route("/legacy", legacy, methods=["GET", "post"])])
app.add_route("/raw", legacy, methods=["GET"])
app.router.routes.append(Mount("/m", routes=[Route("/r", legacy)]))
''')
    assert set(rows) == {("GET", "/legacy"), ("POST", "/legacy"), ("GET", "/raw"), ("GET", "/m/r")}
    assert rows[("GET", "/raw")]["fields"]["request"] == {"parameters": None, "body": {"state": "unresolved"}}
    assert len(_codes(issues, "REQUEST_BODY_UNRESOLVED")) >= 4


def test_a_registration_function_and_a_loop_over_routers():
    rows, _ = _scan('''from routers import users, items

def register(target: FastAPI) -> None:
    for r in (users.router, items.router):
        target.include_router(r, prefix="/api")

def create_app() -> FastAPI:
    app = FastAPI()
    register(app)
    return app

app = create_app()
''', {"routers/__init__.py": "",
      "routers/users.py": 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/users")\n\n'
                          '@router.get("")\ndef users():\n    return []\n',
      "routers/items.py": 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/items")\n\n'
                          '@router.get("/{i}")\ndef item(i: int):\n    return {}\n'})
    assert set(rows) == {("GET", "/api/users"), ("GET", "/api/items/{i}")}


LATE = '''app = FastAPI()
router = APIRouter()
child = APIRouter()

@router.get("/early")
def early():
    return {}

app.include_router(router, prefix="/r")
router.include_router(child, prefix="/c")

@router.get("/late")
def late():
    return {}

@child.get("/x")
def x():
    return {}
'''


def test_routes_added_after_the_include_follow_the_pinned_fastapi_version():
    rows, issues = _scan(LATE, requirements="fastapi==0.136.3\n")
    assert set(rows) == {("GET", "/r/early")}
    # the include of child, /late, and /x (added after child was included)
    assert len([detail for detail in _codes(issues, "CONTROLLER_NOT_IN_APPLICATION") if "0.137.0" in detail]) == 3
    rows, issues = _scan(LATE, requirements="fastapi==0.137.0\n")
    assert set(rows) == {("GET", "/r/early"), ("GET", "/r/late"), ("GET", "/r/c/x")}
    assert not [issue for issue in issues if issue["code"] == "API_CONDITIONAL"]
    rows, issues = _scan(LATE, requirements="fastapi>=0.100\n")
    assert set(rows) == {("GET", "/r/early"), ("GET", "/r/late"), ("GET", "/r/c/x")}
    conditional = {issue["at"] for issue in issues if issue["code"] == "API_CONDITIONAL"}
    assert len(conditional) == 2 and all(at.startswith("/apis/") for at in conditional)


def test_prefixes_fastapi_refuses_list_no_api():
    rows, issues = _scan('''app = FastAPI()
bad = APIRouter(prefix="/bad/")

@bad.get("/x")
def x():
    return {}

@app.get("")
def empty():
    return {}

app.include_router(bad)
''')
    assert rows == {}
    assert any("must start with '/'" in detail for detail in _codes(issues, "API_MAPPING_UNRESOLVED"))
    assert any("are empty" in detail for detail in _codes(issues, "API_MAPPING_UNRESOLVED"))


def test_websocket_endpoints_are_reported_not_listed():
    rows, issues = _scan('''app = FastAPI()

@app.websocket("/ws")
async def ws(websocket):
    pass
''')
    assert rows == {} and any("WebSocket" in detail for detail in _codes(issues, "FRAMEWORK_UNSUPPORTED"))


def _mode(rows, key):
    evidence = rows[key]["code"].get("auth_evidence")
    return evidence["mode"] if evidence else None


def test_a_dependency_reading_a_header_and_rejecting_requires_a_credential():
    # A3 / F-AUTH-07, F-AUTH-10: no security class, the dependency compares a header and rejects
    rows, issues = _scan('''app = FastAPI()

def verify_token(x_token: str = Header()):
    if x_token != "fake-super-secret":
        raise HTTPException(status_code=400, detail="X-Token header invalid")

@app.get("/items", dependencies=[Depends(verify_token)])
def items():
    return []
''')
    code = rows[("GET", "/items")]["code"]
    assert code["auth_evidence"]["mode"] == "required"
    assert code["auth_evidence"]["conditions"] == ["token_verification"]
    assert code["access"] == [{"name": "verify_token", "arguments": [], "source": {"file": "main.py", "line": 8}}]
    assert "fake-super-secret" not in str(code)


def test_a_token_handed_to_a_library_not_read_is_not_presence_only():
    # a verification by a library the scan does not know must not read as "presence only"
    rows, issues = _scan('''from fastapi.security import OAuth2PasswordBearer
from firebase_admin import auth

oauth2 = OAuth2PasswordBearer(tokenUrl="token")
app = FastAPI()


def check(token: str):
    return auth.verify_id_token(token)


def plain(token: str = Depends(oauth2)):
    return token


def firebase(token: str = Depends(oauth2)):
    return check(token)


@app.get("/p")
def p(user=Depends(plain)):
    return {}


@app.get("/f")
def f(user=Depends(firebase)):
    return {}
''')
    assert rows[("GET", "/p")]["code"]["auth_evidence"]["conditions"] == ["credential_presence_only"]
    evidence = rows[("GET", "/f")]["code"]["auth_evidence"]
    assert evidence["mode"] == "required" and evidence["conditions"] == []
    assert any("firebase_admin.auth.verify_id_token" in detail
               for detail in _codes(issues, "ACCESS_DECLARATION_UNRESOLVED"))


def test_a_credential_checked_when_present_and_let_through_when_absent_is_optional():
    # A4': auto_error=False, verified and rejected when present, None goes on
    rows, issues = _scan('''from fastapi.security import HTTPBearer
import jwt

bearer = HTTPBearer(auto_error=False)

def decode(token):
    try:
        return jwt.decode(token, "k", algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)

def maybe_user(creds=Depends(bearer)):
    if creds is None:
        return None
    return decode(creds.credentials)

app = FastAPI()

@app.get("/feed")
def feed(user=Depends(maybe_user)):
    return []
''')
    evidence = rows[("GET", "/feed")]["code"]["auth_evidence"]
    assert (evidence["mode"], evidence["conditions"]) == ("optional", ["credential_branch_skipped",
                                                                       "token_verification"])
    assert not _codes(issues, "ACCESS_DECLARATION_UNRESOLVED")


MIDDLEWARE = '''from fastapi.responses import JSONResponse
app = FastAPI()

@app.middleware("http")
async def auth(request, call_next):
    if request.url.path.startswith("/public"):
        return await call_next(request)
    if not request.headers.get("authorization"):
        return JSONResponse({"detail": "x"}, status_code=401)
    return await call_next(request)

@app.get("/public/info")
def info():
    return {}

@app.get("/orders")
def orders():
    return []
'''


def test_a_middleware_rejecting_outside_a_literal_path_requires_a_credential_there():
    # A6 / A7, F-AUTH-11
    rows, issues = _scan(MIDDLEWARE)
    assert _mode(rows, ("GET", "/orders")) == "required"
    assert rows[("GET", "/orders")]["code"]["auth_evidence"]["checks"] == [
        {"kind": "401", "file": "main.py", "line": 9}]
    assert _mode(rows, ("GET", "/public/info")) == "anonymous"


def test_unread_decorators_and_authentication_middleware_stay_unknown():
    # A9: a decorator from outside the project; A11: AuthenticationMiddleware alone; @requires decides
    rows, issues = _scan('''from slowapi import limiter
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.authentication import requires
from fastapi import Request
app = FastAPI()
app.add_middleware(AuthenticationMiddleware, backend=None)

@app.get("/limited")
@limiter.limit("5/minute")
async def limited(request: Request):
    return {}

@app.get("/me")
@requires("authenticated")
async def me(request: Request):
    return {}
''')
    assert rows[("GET", "/limited")]["code"]["access"] is None
    assert any("limiter.limit is not read" in detail for detail in _codes(issues, "ACCESS_DECLARATION_UNRESOLVED"))
    assert _mode(rows, ("GET", "/me")) == "required"


def test_a_project_decorator_and_the_handler_body_checks():
    # F-AUTH-13 and a project decorator that rejects
    rows, issues = _scan('''import functools

def login_required(fn):
    @functools.wraps(fn)
    async def inner(*args, request=None, **kwargs):
        if not request.headers.get("authorization"):
            raise HTTPException(status_code=401)
        return await fn(*args, **kwargs)
    return inner

def timed(fn):
    return fn

app = FastAPI()

@app.get("/a")
@login_required
async def a():
    return {}

@app.get("/b")
@timed
def b(user=Depends(lambda: None)):
    if user is None:
        raise HTTPException(status_code=401)
    return {}

@app.get("/c")
@timed
def c(item_id: int):
    if item_id > 10:
        raise HTTPException(status_code=403)
    return {}
''')
    assert _mode(rows, ("GET", "/a")) == "required"
    assert _mode(rows, ("GET", "/b")) in ("required", None)        # the lambda dependency is not read
    assert _mode(rows, ("GET", "/c")) == "optional"


def test_a_mounted_sub_application_does_not_take_the_parent_dependencies():
    rows, _ = _scan('''from fastapi.security import OAuth2PasswordBearer
scheme = OAuth2PasswordBearer(tokenUrl="t")
app = FastAPI(dependencies=[Depends(scheme)])
sub = FastAPI()

@app.get("/top")
def top():
    return {}

@sub.get("/open")
def open_():
    return {}

app.mount("/sub", sub)
''')
    assert _mode(rows, ("GET", "/top")) == "required"
    assert _mode(rows, ("GET", "/sub/open")) == "anonymous"
