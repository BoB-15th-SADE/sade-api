"""FastAPI access, third review of #165: ways of requiring a credential that were not in the review, made up by an
independent check (30 kinds). None may be judged anonymous: each is required, or unknown with an issue. The
controls are public routes that stay anonymous; a 404 raise is not one any more (the narrowed A8: any raise)."""

import pytest

from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.python import analyze_fastapi

HEAD = "from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException, Request, Response\n"
CONSTS = {"consts.py": "DENIED = 400 + 1\nADMIN_IPS = {'10.0.0.1'}\nSECRET = 's3'\n"}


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


CASES = {
    # 1 pure ASGI middleware, Headers(scope=scope), status from a constant via send()
    "asgi_send_401": ('''from starlette.datastructures import Headers
from consts import DENIED, SECRET

class Guard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and Headers(scope=scope).get("x-api-key") != SECRET:
            await send({"type": "http.response.start", "status": DENIED, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)

app = FastAPI()
app.add_middleware(Guard)

@app.get("/a")
def a():
    return 1
''', CONSTS),
    # 2 BaseHTTPMiddleware with dispatch= a project function
    "basehttp_dispatch_fn": ('''from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.responses import JSONResponse

async def check(request, call_next):
    if request.headers.get("authorization") != "Bearer x":
        return JSONResponse({"detail": "no"}, status_code=401)
    return await call_next(request)

app = FastAPI()
app.add_middleware(BaseHTTPMiddleware, dispatch=check)

@app.get("/a")
def a():
    return 1
''', None),
    # 3 handler: IP allowlist via request.client, answer built with a status constant from another module
    "handler_client_ip_const": ('''from fastapi.responses import PlainTextResponse
from consts import DENIED, ADMIN_IPS

@app.get("/a")
def a(request: Request):
    if request.client.host not in ADMIN_IPS:
        return PlainTextResponse("forbidden", status_code=DENIED)
    return 1
''', CONSTS),
    # 4 handler: secret token in the query string, hidden with 404
    "handler_query_token_404": ('''from consts import SECRET

@app.get("/a")
def a(request: Request):
    if request.query_params.get("token") != SECRET:
        raise HTTPException(status_code=404)
    return 1
''', CONSTS),
    # 5 handler: status computed 400 + 1
    "handler_status_400_plus_1": ('''from consts import SECRET

@app.get("/a")
def a(request: Request):
    if request.query_params.get("key") != SECRET:
        raise HTTPException(status_code=400 + 1)
    return 1
''', CONSTS),
    # 6 dependency: JWT from query_params decoded with PyJWT (raises on a bad token, no raise statement)
    "dep_jwt_query_param": ('''import jwt

def current_user(request: Request):
    return jwt.decode(request.query_params["t"], "k", algorithms=["HS256"])

@app.get("/a")
def a(user=Depends(current_user)):
    return user
''', None),
    # 7 class-based dependency: __call__ delegates to self._ensure which reads a header and raises 403
    "dep_class_self_method": ('''class RoleChecker:
    def __init__(self, roles):
        self.roles = roles

    def __call__(self, request: Request):
        self._ensure(request)

    def _ensure(self, request):
        if request.headers.get("x-role") not in self.roles:
            raise HTTPException(status_code=403)

admin = RoleChecker(["admin"])

@app.get("/a", dependencies=[Depends(admin)])
def a():
    return 1
''', None),
    # 8 dependencies passed through **kwargs to the router
    "router_kwargs_splat": ('''def verify(authorization: str = Header()):
    if authorization != "Bearer x":
        raise HTTPException(status_code=401)

OPTS = {"prefix": "", "dependencies": [Depends(verify)]}
router = APIRouter(**OPTS)

@router.get("/a")
def a():
    return 1

app.include_router(router)
''', None),
    # 9 decorator **kwargs
    "decorator_kwargs_splat": ('''def verify(authorization: str = Header()):
    if authorization != "Bearer x":
        raise HTTPException(status_code=401)

PROTECTED = {"dependencies": [Depends(verify)]}

@app.get("/a", **PROTECTED)
def a():
    return 1
''', None),
    # 10 dependencies list built empty then appended before include_router
    "deps_list_appended": ('''def verify(authorization: str = Header()):
    if authorization != "Bearer x":
        raise HTTPException(status_code=401)

deps = []
deps.append(Depends(verify))
router = APIRouter()

@router.get("/a")
def a():
    return 1

app.include_router(router, dependencies=deps)
''', None),
    # 11 the ASGI app the server runs is the app wrapped under another name
    "wrapped_under_other_name": ('''class Guard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and (b"authorization", b"Bearer x") not in scope["headers"]:
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)

@app.get("/a")
def a():
    return 1

application = Guard(app)
''', {"Dockerfile": 'CMD ["uvicorn", "main:application", "--host", "0.0.0.0"]\n'}),
    # 12 FastAPI subclass overriding build_middleware_stack
    "build_middleware_stack": ('''class Guard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and (b"authorization", b"Bearer x") not in scope["headers"]:
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)

class App(FastAPI):
    def build_middleware_stack(self):
        return Guard(super().build_middleware_stack())

app = App()

@app.get("/a")
def a():
    return 1
''', None),
    # 13 user_middleware.insert(Middleware(Guard))
    "user_middleware_insert": ('''from starlette.middleware import Middleware

class Guard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and (b"authorization", b"Bearer x") not in scope["headers"]:
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)

app = FastAPI()
app.user_middleware.insert(0, Middleware(Guard))

@app.get("/a")
def a():
    return 1
''', None),
    # 14 dependency_overrides swaps a no-op dependency for the real check
    "dependency_overrides": ('''def current_user():
    return None

def real_user(authorization: str = Header()):
    if authorization != "Bearer x":
        raise HTTPException(status_code=401)
    return "u"

app.dependency_overrides[current_user] = real_user

@app.get("/a")
def a(user=Depends(current_user)):
    return user
''', None),
    # 15 functools.wraps decorator, IP allowlist, answer with status constant
    "wraps_decorator_const": ('''import functools
from fastapi.responses import JSONResponse
from consts import DENIED, ADMIN_IPS

def admin_only(fn):
    @functools.wraps(fn)
    async def inner(request: Request, *args, **kwargs):
        if request.client.host not in ADMIN_IPS:
            return JSONResponse({}, status_code=DENIED)
        return await fn(request, *args, **kwargs)
    return inner

@app.get("/a")
@admin_only
async def a(request: Request):
    return 1
''', CONSTS),
    # 16 route class from another module, rejects with status constant, reads request.client
    "route_class_other_module": ('''from routing import GuardedRoute

router = APIRouter(route_class=GuardedRoute)

@router.get("/a")
def a():
    return 1

app.include_router(router)
''', {"routing.py": '''from fastapi.routing import APIRoute
from fastapi.responses import Response
from consts import DENIED, ADMIN_IPS

class GuardedRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handler(request):
            if request.client.host not in ADMIN_IPS:
                return Response(status_code=DENIED)
            return await original(request)

        return handler
''', **CONSTS}),
    # 17 a library session helper that raises (SuperTokens get_session) called by the handler
    "handler_library_get_session": ('''from supertokens_python.recipe.session.asyncio import get_session

@app.get("/a")
async def a(request: Request):
    s = await get_session(request)
    return s.get_user_id()
''', None),
    # 18 request.scope["headers"] (dotted receiver) read, 404 to hide
    "handler_scope_headers_404": ('''@app.get("/a")
def a(request: Request):
    raw = dict(request.scope["headers"]).get(b"authorization")
    if raw != b"Bearer x":
        raise HTTPException(status_code=404)
    return 1
''', None),
    # 19 HMAC signature on request.body(), compared, 400 on mismatch
    "dep_hmac_body_400": ('''import hmac, hashlib

async def signed(request: Request):
    body = await request.body()
    sig = request.query_params.get("sig", "")
    if not hmac.compare_digest(hmac.new(b"k", body, hashlib.sha256).hexdigest(), sig):
        raise HTTPException(status_code=400)

@app.post("/a", dependencies=[Depends(signed)])
def a():
    return 1
''', None),
    # 20 starlette @requires via module alias
    "requires_module_alias": ('''from starlette import authentication as sa

@app.get("/a")
@sa.requires("authenticated")
async def a(request: Request):
    return 1
''', None),
    # 21 middleware redirect to login, state user set by an upstream ASGI middleware (scope.get)
    "middleware_redirect_scope_get": ('''from fastapi.responses import RedirectResponse

@app.middleware("http")
async def gate(request: Request, call_next):
    if request.scope.get("principal") is None:
        return RedirectResponse("/login")
    return await call_next(request)

@app.get("/a")
def a():
    return 1
''', None),
    # 22 dependency dispatch table: CHECKS[name](request)
    "dep_dispatch_table": ('''def _need_admin(request):
    if request.headers.get("x-role") != "admin":
        raise HTTPException(status_code=403)

CHECKS = {"admin": _need_admin}

def policy(request: Request):
    CHECKS["admin"](request)

@app.get("/a", dependencies=[Depends(policy)])
def a():
    return 1
''', None),
    # 23 dependency calls a project function through getattr on a module
    "dep_getattr_module": ('''import guards

def policy(request: Request):
    getattr(guards, "need_admin")(request)

@app.get("/a", dependencies=[Depends(policy)])
def a():
    return 1
''', {"guards.py": '''from fastapi import HTTPException

def need_admin(request):
    if request.headers.get("x-role") != "admin":
        raise HTTPException(status_code=403)
'''}),
    # 24 handler sets response.status_code from a constant
    "handler_response_status_const": ('''from consts import DENIED, SECRET

@app.get("/a")
def a(request: Request, response: Response):
    if request.query_params.get("k") != SECRET:
        response.status_code = DENIED
        return {"detail": "no"}
    return 1
''', CONSTS),
    # 25 handler: KeyError on api-key lookup (500 for unknown keys) - query param
    "handler_keyerror_lookup": ('''KEYS = {"abc": "alice"}

@app.get("/a")
def a(request: Request):
    user = KEYS[request.query_params["api_key"]]
    return {"user": user}
''', None),
    # 26 exc_factory raised: raise exc_factory() where factory is a lambda in a dict
    "raise_via_lambda_dict": ('''from consts import SECRET

ERRORS = {"denied": lambda: HTTPException(status_code=400 + 1)}

@app.get("/a")
def a(request: Request):
    if request.query_params.get("k") != SECRET:
        raise ERRORS["denied"]()
    return 1
''', CONSTS),
    # 27 mounted sub-app guarded by a parent pure-ASGI middleware with a constant status
    "mount_parent_asgi_const": ('''from starlette.datastructures import Headers
from consts import DENIED, SECRET

class Guard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if Headers(scope=scope).get("x-api-key") != SECRET:
            await send({"type": "http.response.start", "status": DENIED, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self.app(scope, receive, send)

app = FastAPI()
app.add_middleware(Guard)
sub = FastAPI()

@sub.get("/a")
def a():
    return 1

app.mount("/sub", sub)
''', CONSTS),
    # 28 class dependency __call__ checking request.state set by middleware via helper method, status const
    "dep_class_state_const": ('''from consts import DENIED

class Authed:
    async def __call__(self, request: Request):
        if getattr(request.state, "uid", None) is None:
            raise HTTPException(status_code=DENIED)

@app.get("/a", dependencies=[Depends(Authed())])
def a():
    return 1
''', CONSTS),
}

CASES["wrapped_other_name_no_server_cmd"] = (CASES["wrapped_under_other_name"][0], None)
CASES["run_wrapped_uvicorn"] = (CASES["wrapped_under_other_name"][0].replace("application = Guard(app)",
    "if __name__ == '__main__':\n    import uvicorn\n    uvicorn.run(Guard(app))"), None)

CASES["raise_404_only"] = ('''ITEMS = {1: "x"}

@app.get("/a")
def a(item_id: int = 1):
    if item_id not in ITEMS:
        raise HTTPException(status_code=404)
    return ITEMS[item_id]
''', None)

# truly public routes: must stay anonymous
CONTROLS = {
    "ctl_plain": ('''@app.get("/a")
def a():
    return {"ok": True}
''', None),
    "ctl_cors_gzip": ('''from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

app.add_middleware(CORSMiddleware, allow_origins=["*"])
app.add_middleware(GZipMiddleware)

@app.get("/a")
def a():
    return 1
''', None),
    "ctl_timing_middleware": ('''import time

@app.middleware("http")
async def timing(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    response.headers["x-time"] = str(time.time() - start)
    return response

@app.get("/a")
def a():
    return 1
''', None),
    "ctl_query_paging": ('''@app.get("/a")
def a(request: Request, page: int = 1):
    size = int(request.query_params.get("size", 10))
    return {"page": page, "size": size}
''', None),
    "ctl_depends_db": ('''def get_db():
    db = {}
    try:
        yield db
    finally:
        db.clear()

@app.get("/a")
def a(db=Depends(get_db)):
    return db
''', None),
}


# fourth review of #165 (independent review of the narrowed rule): each was anonymous before the fix
DENY = """def deny():
    raise HTTPException(status_code=401)

"""
CASES["seen_shallower_later"] = (DENY + """def w():
    deny()

def z():
    w()

def y():
    z()

def x():
    y()

@app.get("/a")
def a():
    x()
    w()
    return 1
""", None)
CASES["past_the_depth"] = (DENY + "".join(f"def f{i}():\n    f{i + 1}()\n\n" for i in range(1, 12)) + """def f12():
    deny()

@app.get("/a")
def a():
    f1()
    return 1
""", None)
CASES["status_by_position"] = ("""from fastapi.responses import JSONResponse
DENY = 401
API_KEY = "k"

@app.get("/a")
def a(k: str = ""):
    if k != API_KEY:
        return JSONResponse({}, DENY)
    return 1
""", None)
CASES["request_string_annotation"] = ("""@app.get("/a")
def a(r: "Request"):
    if r.cookies.get("sid") is None:
        return Response(status_code=200)
    return 1
""", None)
CASES["request_optional_annotation"] = ("""@app.get("/a")
def a(r: Request | None = None):
    return r.headers.get("x-user")
""", None)
CASES["parenthesized_dynamic_call"] = (DENY + """def noop():
    return None

@app.get("/a")
def a(x: bool = True):
    (deny if x else noop)()
    return 1
""", None)
CASES["lambda_guard"] = (DENY + """guard = lambda: deny()

@app.get("/a")
def a():
    guard()
    return 1
""", None)

# fourth review of #165: public routes the narrowed rule must not take for a credential check
CONTROLS["ctl_uvicorn_config"] = ("""import uvicorn

@app.get("/a")
def a():
    return 1

if __name__ == "__main__":
    config = uvicorn.Config(app, host="0.0.0.0", port=8000)
    uvicorn.Server(config).run()
""", None)
CONTROLS["ctl_gunicorn_application"] = ("""from gunicorn.app.base import BaseApplication

@app.get("/a")
def a():
    return 1

class StandaloneApplication(BaseApplication):
    def __init__(self, application, options=None):
        self.application = application
        super().__init__()

    def load(self):
        return self.application

if __name__ == "__main__":
    StandaloneApplication(app, {"bind": "0.0.0.0:8000"}).run()
    server = StandaloneApplication(app, {})
    server.run()
""", None)
CONTROLS["ctl_requests_kwargs"] = ("""@app.get("/a")
def a():
    return 1
""", {"client.py": "import requests\n\ndef call(url, **kw):\n    return requests.post(url, **kw)\n"})
CONTROLS["ctl_model_dependencies"] = ("""@app.get("/a")
def a():
    return 1
""", {"model.py": "class Package:\n    def __init__(self):\n        self.dependencies = []\n"
                  "        self.dependencies.append('x')\n"})
CONTROLS["ctl_author_parameter"] = ("""@app.get("/a")
def a(author: str = "", authority: str = ""):
    return {"author": author}
""", None)


# a middleware that checks other paths only (`when`) runs no check on this route, like an exempt path (fourth review)
CONTROLS["ctl_middleware_for_other_paths"] = ("""from fastapi.responses import JSONResponse

@app.middleware("http")
async def admin_only(request: Request, call_next):
    if request.url.path.startswith("/admin"):
        if request.headers.get("x-admin") != "yes":
            return JSONResponse({"detail": "no"}, status_code=401)
    return await call_next(request)

@app.get("/a")
def a():
    return 1
""", None)


def _prefix(main):
    import re
    return main if re.search(r"^app = ", main, re.M) else "app = FastAPI()\n" + main


def _route(rows):
    return next(row for key, row in rows.items() if key[1].endswith("/a"))


@pytest.mark.parametrize("name", list(CASES))
def test_auth_is_not_anonymous(name):
    main, extra = CASES[name]
    rows, issues = _scan(_prefix(main), extra)
    row = _route(rows)
    mode, unresolved = _mode(row), bool(_unresolved(issues))
    assert mode != "anonymous"
    assert unresolved or mode == "required"


@pytest.mark.parametrize("name", list(CONTROLS))
def test_public_stays_anonymous(name):
    main, extra = CONTROLS[name]
    rows, issues = _scan(_prefix(main), extra)
    row = _route(rows)
    assert _mode(row) == "anonymous"
    assert not _unresolved(issues)


def test_the_same_middleware_still_guards_its_paths():
    main = _prefix(CONTROLS["ctl_middleware_for_other_paths"][0].replace('@app.get("/a")', '@app.get("/admin/a")'))
    rows, _ = _scan(main)
    assert _mode(_route(rows)) == "required"
