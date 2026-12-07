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


def test_two_projects_with_the_same_module_and_app_name_keep_their_own_routes():
    # object keys carry the file path: billing/main.py:app and orders/main.py:app are two apps, two root mounts
    def service(path):
        return f'from fastapi import FastAPI\napp = FastAPI()\n\n@app.get("{path}")\ndef h():\n    return []\n'
    files = {"billing/requirements.txt": "fastapi\n", "billing/main.py": service("/invoices"),
             "orders/requirements.txt": "fastapi\n", "orders/main.py": service("/orders")}
    analysis = analyze_fastapi(files, analyze_compose(files))
    assert sorted((api["service"]["name"], api["path"]) for api in analysis.apis) == \
        [("billing", "/invoices"), ("orders", "/orders")]
    assert sorted(mount.id for mount in analysis.ir_ledger.mounts) == ["root:billing/main.py:app",
                                                                       "root:orders/main.py:app"]


def test_middleware_runs_on_the_routes_of_the_app_it_is_added_to():
    # fastapi.md E-4: a sub-application's middleware is not the parent's; the parent's wraps the mounted app too
    rows, _ = _scan('''from fastapi import Request
from fastapi.responses import JSONResponse

app = FastAPI()
admin = FastAPI()

@admin.middleware("http")
async def admin_auth(request: Request, call_next):
    if not request.headers.get("authorization"):
        return JSONResponse({"detail": "no"}, status_code=401)
    return await call_next(request)

@app.middleware("http")
async def trace(request: Request, call_next):
    request.state.trace = request.query_params.get("trace")
    return await call_next(request)

@app.get("/public")
def public():
    return 1

@admin.get("/stats")
def stats():
    return 1

app.mount("/admin", admin)
''')
    assert _mode(rows, ("GET", "/public")) == "anonymous"
    assert _mode(rows, ("GET", "/admin/stats")) == "required"
    names = lambda key: {item["name"] for item in rows[key]["fields"]["request"]["parameters"]}  # noqa: E731
    assert names(("GET", "/public")) == {"trace"}
    assert names(("GET", "/admin/stats")) == {"trace", "authorization"}


def test_a_callable_instance_dependency_runs_its_call_method():
    rows, issues = _scan('''from fastapi import Request

app = FastAPI()

class RoleChecker:
    def __init__(self, role: str):
        self.role = role
    def __call__(self, request: Request):
        if request.headers.get("x-role") != self.role:
            raise HTTPException(status_code=403)

class KeyChecker:
    def __call__(self, request: Request):
        if request.headers.get("x-api-key") != "k":
            raise HTTPException(status_code=401)

class Opaque:
    pass

def require(role: str):
    def checker(x_role: str = Header()):
        if x_role != role:
            raise HTTPException(status_code=403)
    return checker

check_key = KeyChecker()

@app.get("/a", dependencies=[Depends(RoleChecker("admin"))])
def a():
    return 1

@app.get("/b", dependencies=[Depends(check_key)])
def b():
    return 1

@app.get("/c", dependencies=[Depends(KeyChecker())])
def c():
    return 1

@app.get("/d", dependencies=[Depends(Opaque())])
def d():
    return 1

@app.get("/e", dependencies=[Depends(require("admin"))])
def e():
    return 1
''')
    assert [_mode(rows, ("GET", path)) for path in ("/a", "/b", "/c", "/e")] == ["required"] * 4
    assert rows[("GET", "/d")]["code"]["access"] is None
    assert any("dependency Opaque has no __call__" in detail for detail in _codes(issues, "ACCESS_DECLARATION_UNRESOLVED"))


def test_a_handler_raise_counts_only_under_a_credential_condition():
    rows, issues = _scan('''import httpx

app = FastAPI()

@app.get("/proxy")
async def proxy():
    try:
        return httpx.get("https://example.com/x").json()
    except httpx.HTTPError:
        raise HTTPException(status_code=403, detail="upstream refused")

@app.get("/missing")
def missing(item_id: int):
    found = None
    if found is None:
        raise HTTPException(status_code=403)
    return found

@app.get("/key")
def key(x_api_key: str = Header(None)):
    if x_api_key is None:
        raise HTTPException(status_code=401)
    return 1
''')
    assert rows[("GET", "/proxy")]["code"]["access"] is None
    assert any("raises 403 in an except clause" in detail for detail in _codes(issues, "ACCESS_DECLARATION_UNRESOLVED"))
    assert _mode(rows, ("GET", "/missing")) == "optional"
    assert _mode(rows, ("GET", "/key")) == "required"


def test_a_handler_raise_on_a_header_local_or_a_failed_verify_is_required_and_on_other_values_optional():
    rows, _ = _scan('''import jwt
from fastapi import Query, Request

app = FastAPI()

class Settings:
    signup_open = False

def get_settings():
    return Settings()

@app.get("/me-auth")
def me_auth(request: Request):
    auth = request.headers.get("Authorization")
    if auth is None:
        raise HTTPException(status_code=401)
    return {"ok": True}

@app.get("/me-jwt")
def me_jwt(authorization: str = Header(...)):
    try:
        claims = jwt.decode(authorization.split()[1], "k", algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
    return claims

@app.get("/limit")
def limited(limit: int = Query(10)):
    if limit > 100:
        raise HTTPException(status_code=403, detail="limit too high")
    return []

@app.post("/signup")
def signup(settings: Settings = Depends(get_settings)):
    if not settings.signup_open:
        raise HTTPException(status_code=403, detail="signup closed")
    return {}
''', requirements="fastapi\npyjwt\n")
    assert [_mode(rows, key) for key in (("GET", "/me-auth"), ("GET", "/me-jwt"), ("GET", "/limit"),
                                         ("POST", "/signup"))] == ["required", "required", "optional", "optional"]


def test_a_router_subclass_is_a_router_and_a_factory_router_is_reported():
    rows, issues = _scan('''class VersionedRouter(APIRouter):
    pass

def make_router(prefix):
    return APIRouter(prefix=prefix)

v1 = VersionedRouter(prefix="/v1")
v2 = make_router("/v2")
app = FastAPI()

@v1.get("/users")
def users():
    return []

@v2.get("/users")
def users2():
    return []

app.include_router(v1)
app.include_router(v2)
''')
    assert set(rows) == {("GET", "/v1/users")}
    assert any(detail.startswith("main.py:") and "the router v2 of this route" in detail for detail in
               _codes(issues, "API_MAPPING_UNRESOLVED"))


def test_source_text_in_reasons_is_cleaned():
    rows, issues = _scan('''import os

app = FastAPI()

def check(token):
    return token

@app.get(f"/hook/{os.getenv('HOOK_PATH', 'token=S3CR3T-ROUTE')}")
def hook():
    return 1

@app.get("/b", dependencies=[Depends(lambda: check(token="S3CR3T-LAMBDA"))])
def b():
    return 1
''')
    assert "S3CR3T" not in repr(issues) and "S3CR3T" not in repr(rows)


def test_a_middleware_list_the_scan_cannot_read_is_no_proof_of_anonymous_access():
    # A8 / A11: middleware=[...] kept in a variable is read; one built by a function with branches is not, so
    # access is unknown
    backend = '''from starlette.middleware import Middleware
from starlette.authentication import AuthenticationBackend
from starlette.middleware.authentication import AuthenticationMiddleware
class FooBackend(AuthenticationBackend):
    async def authenticate(self, conn):
        return conn.headers.get("x-foo-key")
'''
    for middleware, reason in (("middleware = [Middleware(AuthenticationMiddleware, backend=FooBackend())]\n",
                                "AuthenticationMiddleware at main.py:8 fills request.user and rejects nothing"),
                               ("def middleware():\n    if DEBUG:\n        return []\n    return []\n",
                                "middleware at main.py:12 is not read")):
        call = "middleware" if middleware.startswith("middleware =") else "middleware()"
        rows, issues = _scan(backend + middleware + f'''app = FastAPI(middleware={call})
@app.get("/items")
def get_all():
    return {{}}
''')
        assert _mode(rows, ("GET", "/items")) != "anonymous"
        assert any(reason in detail for detail in _codes(issues, "ACCESS_DECLARATION_UNRESOLVED"))
    rows, _ = _scan('''app = FastAPI(middleware=[])
@app.get("/items")
def get_all():
    return {}
''')
    assert _mode(rows, ("GET", "/items")) == "anonymous"        # an empty list read in full: A8 still holds
    # a list changed after it is assigned (append, +=) is not the list FastAPI gets: access unknown
    for change in ("middleware.append(Middleware(AuthenticationMiddleware, backend=FooBackend()))\n",
                   "middleware += [Middleware(AuthenticationMiddleware, backend=FooBackend())]\n"):
        rows, _ = _scan(backend + "from starlette.middleware.cors import CORSMiddleware\n"
                        "middleware = [Middleware(CORSMiddleware)]\n" + change + '''app = FastAPI(middleware=middleware)
@app.get("/items")
def get_all():
    return {}
''')
        assert _mode(rows, ("GET", "/items")) != "anonymous"
    # a comment inside the list and a tuple are read like a plain list
    for listed in ("[Middleware(CORSMiddleware),  # cors\n]", "(Middleware(CORSMiddleware),)"):
        rows, _ = _scan("from starlette.middleware import Middleware\n"
                        "from starlette.middleware.cors import CORSMiddleware\n" + f'''app = FastAPI(middleware={listed})
@app.get("/items")
def get_all():
    return {{}}
''')
        assert _mode(rows, ("GET", "/items")) == "anonymous"


SETTINGS = '''from functools import lru_cache
from pydantic import BaseModel
from pydantic_settings import BaseSettings
items_router = APIRouter()
other_router = APIRouter()
@items_router.get("/items")
def items(): return {}
@other_router.get("/things")
def things(): return {}
class WebCfg(BaseModel):
    item_prefix: str = "/v9"
class BaseCfg(BaseSettings):
    root_prefix: str = "/base"
class Cfg(BaseCfg):
    kind: str = "dev"
    web: WebCfg = WebCfg()
class DevCfg(Cfg): ...
KINDS = {"dev": DevCfg}
@lru_cache
def get_cfg() -> Cfg:
    return KINDS[Cfg().kind]()
def make_app() -> FastAPI:
    cfg = get_cfg()
    app = FastAPI()
    app.include_router(items_router, prefix=cfg.root_prefix)
    app.include_router(other_router, prefix=cfg.web.item_prefix)
    return app
app = make_app()
'''


def test_a_prefix_from_a_settings_object_of_an_app_factory():
    # F-API-17 / F-API-18: a local cfg = get_cfg() (its return annotation), a field of a base class, a field of a
    # nested model: their defaults are the prefix
    rows, _ = _scan(SETTINGS)
    assert set(rows) == {("GET", "/base/items"), ("GET", "/v9/things")}
    # a project subclass that sets the field to another value: which class is used is not static, no path
    rows, issues = _scan(SETTINGS.replace("class DevCfg(Cfg): ...", 'class DevCfg(Cfg):\n    root_prefix: str = "/dev"'))
    assert ("GET", "/v9/things") in rows and ("GET", "/base/items") not in rows and ("GET", "/dev/items") not in rows
    assert any("root_prefix is set differently by DevCfg" in issue["detail"] for issue in issues)


AUTH_FORMS = '''from typing import Annotated
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
import jwt

app = FastAPI()
opt = HTTPBearer(auto_error=False)

def valid(token):
    return jwt.decode(token, "k", algorithms=["HS256"])

def check_pw(form):
    return form.password == "x"

class FooForm(BaseModel):
    user: str
    password: str

class NeedKey:
    def __init__(self, c: HTTPAuthorizationCredentials | None = Depends(opt)):
        if not c:
            raise HTTPException(401)

def _must(c=Depends(opt)):
    if not c or not valid(c.credentials):
        raise HTTPException(403)
    return c

def _maybe(c=Depends(opt)):
    return _must(c) if c else None

def make_dep(strict: bool = True):
    return _must if strict else _maybe

class Provider:
    def get_svc(self, page: int = 1):
        return page

router = APIRouter(dependencies=[Depends(NeedKey)])

@router.get("/items")
def a(svc=Depends(Provider().get_svc)): ...

app.include_router(router)

@app.get("/foo")
def b(u=Depends(make_dep())): ...

@app.get("/foo/open")
def c(u=Depends(make_dep(strict=False))): ...

@app.post("/foo/enter")
def d(form: FooForm = Depends()):
    if not check_pw(form):
        raise HTTPException(401)

@app.post("/foo/again")
def e(form: Annotated[FooForm, Depends()]):
    if not check_pw(form):
        raise HTTPException(401)
    return form

@app.post("/foo/maybe")
def f(form: FooForm = Depends()):
    if form.user:
        if not check_pw(form):
            raise HTTPException(401)
'''


def test_dependency_factories_bound_methods_bare_depends_and_an_unconditional_401():
    # fastapi.md F-REQ-12 (E-12) and F-AUTH-13: a factory's returned callable, a method of an object, the annotated
    # class of a bare Depends(), and a 401 the handler raises on every path through it
    rows, issues = _scan(AUTH_FORMS, requirements="fastapi\npyjwt\n")
    evidence = {key: (api["code"]["auth_evidence"]["mode"], api["code"]["auth_evidence"]["conditions"])
                if api["code"].get("auth_evidence") else (None, None) for key, api in rows.items()}
    assert evidence[("GET", "/foo")] == ("required", ["token_verification"])
    assert evidence[("GET", "/foo/open")] == ("optional", ["credential_branch_skipped", "token_verification"])
    assert evidence[("GET", "/items")] == ("required", ["credential_presence_only"])
    assert evidence[("POST", "/foo/enter")][0] == "required"
    assert evidence[("POST", "/foo/again")][0] == "required"
    assert evidence[("POST", "/foo/maybe")][0] != "required"        # the 401 is under a condition: not proof
    names = lambda key: [item["name"] for item in rows[key]["fields"]["request"]["parameters"]]
    assert names(("POST", "/foo/enter")) == names(("POST", "/foo/again")) == ["user", "password"]
    assert names(("GET", "/items")) == ["page"]
    assert not _codes(issues, "ACCESS_DECLARATION_UNRESOLVED")


def test_a_return_before_the_401_check_and_factory_arguments_bound_like_python():
    rows, issues = _scan('''from enum import Enum
from fastapi import Query

app = FastAPI()

class Role(str, Enum):
    ADMIN = "admin"

def check(x):
    return x == "ok"

def strictdep(x_token: str = Header()):
    if x_token != "ok":
        raise HTTPException(401)

def loosedep(q: str = Query("")):
    return q

def require(*roles, loose=False):
    return loosedep if loose else strictdep

def require_role(role):
    def inner(x_token: str = Header()):
        if x_token != role:
            raise HTTPException(401)
    return inner

@app.get("/a")
def a(public: bool = False, x: str = ""):
    if public:
        return {}
    if not check(x):
        raise HTTPException(401)

@app.get("/b")
def b(u=Depends(require("admin"))): ...

@app.get("/c")
def c(u=Depends(require_role(Role.ADMIN))): ...
''')
    assert _mode(rows, ("GET", "/a")) != "required"        # F-AUTH-13: some requests are answered before it
    assert _mode(rows, ("GET", "/b")) == "required"        # "admin" goes to *roles, loose stays False
    assert [item["name"] for item in rows[("GET", "/b")]["fields"]["request"]["parameters"]] == ["x-token"]
    # the factory returns inner whatever the argument: the same callable for access, fields and calls (E-12)
    assert _mode(rows, ("GET", "/c")) == "required"
    assert [item["name"] for item in rows[("GET", "/c")]["fields"]["request"]["parameters"]] == ["x-token"]
    assert not [detail for detail in _codes(issues, "PARAMETERS_PARTIAL") + _codes(issues, "CALL_TARGET_UNRESOLVED")
                if "main.py" in detail and ("/c" in detail or "require_role" in detail)]
