"""FastAPI privacy flows (python/privacy.py): personal request values followed to the response, logs, databases,
Redis and outbound HTTP calls, through the whole scan with SADE_LANG_PYTHON."""

import copy

import pytest

from .pyrs_fixtures import dump, snapshot
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts

APP = {
    "compose.yaml": """services:
  users:
    build: ./users
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000
    environment:
      DATABASE_URL: postgresql://app:S3CR3T-PG@db:5432/users
      REDIS_URL: redis://cache:6379/0
      MAILER_URL: http://mailer:9000
  mailer:
    build: ./mailer
    command: uvicorn main:app --host 0.0.0.0 --port 9000
  db:
    image: postgres:16
  cache:
    image: redis:7
""",
    "users/requirements.txt": "fastapi\nuvicorn\nhttpx\nasyncpg\nredis\nsqlalchemy\nPyJWT\n",
    "users/app/__init__.py": "",
    "users/app/main.py": """import hashlib
import logging

import jwt
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from app import helpers, store
from app.models import User, get_db

app = FastAPI()
log = logging.getLogger(__name__)


class Address(BaseModel):
    city: str
    street_address: str


class SignUp(BaseModel):
    email: EmailStr
    phone_number: str
    nickname: str
    password: str
    address: Address


@app.post("/users")
async def sign_up(body: SignUp, tasks: BackgroundTasks):
    log.info("signup %s", body.email)
    print(f"phone={body.phone_number}")
    digest = hashlib.sha256(body.password.encode()).hexdigest()
    log.info(digest)
    await store.save_user(body.email, digest)
    tasks.add_task(helpers.welcome, body.email)
    return {"email": body.email, "nickname": body.nickname}


@app.get("/users/lookup")
async def lookup(email: str, x_user_phone: str = Header()):
    helpers.audit(email)
    await store.cache.set(email, "1"); await store.cache.get(x_user_phone)
    if len(email) > 3:
        raise HTTPException(status_code=404, detail=f"no user {email}")
    return JSONResponse(content={"who": email.lower()})


@app.get("/users/{user_id}")
async def get_user(user_id: int):
    row = await store.load(user_id)
    log.info(row["email"])
    return row


@app.post("/tokens")
def token(body: SignUp):
    helpers.audit(body.email)
    return {"token": jwt.encode({"sub": body.email}, "k")}


@app.put("/profile")
def profile(body: SignUp, db: Session = Depends(get_db)):
    db.add(User(email=body.email, nickname=body.nickname))
    return {"ok": True}


def current_token(authorization: str = Header()):
    return authorization


@app.get("/me")
async def me(request: Request, token: str = Depends(current_token)):
    log.warning(token)
    data = await request.json()
    log.info(data["email"])
    return {"item": "x"}
""",
    "users/app/helpers.py": """import logging
import os

import httpx

MAILER = os.getenv("MAILER_URL", "http://localhost:9000")
logger = logging.getLogger("audit")


def audit(email):
    logger.info("lookup " + email)


async def welcome(address):
    async with httpx.AsyncClient() as client:
        await client.post(f"{MAILER}/send", json={"to": address})
""",
    "users/app/store.py": """import os

import asyncpg
import redis.asyncio as redis

DATABASE_URL = os.environ["DATABASE_URL"]
cache = redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"))


async def save_user(email, password_hash):
    conn = await asyncpg.connect(DATABASE_URL)
    await conn.execute("INSERT INTO users (email, password) VALUES ($1, $2)", email, password_hash)


async def load(user_id):
    conn = await asyncpg.connect(DATABASE_URL)
    return await conn.fetchrow("SELECT email, phone FROM users WHERE id = $1", user_id)
""",
    "users/app/models.py": """from sqlalchemy import Column, String, create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

engine = create_engine("postgresql://app@db:5432/users")
SessionLocal = sessionmaker(bind=engine)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    email = Column(String)
    nickname = Column(String)


def get_db():
    db = SessionLocal()
    return db
""",
    "mailer/requirements.txt": "fastapi\nuvicorn\n",
    "mailer/main.py": """from fastapi import FastAPI

app = FastAPI()


@app.post("/send")
def send(payload: dict):
    return {"ok": True}
""",
}


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")


def _scan(files=APP):
    out = scan_snapshot(snapshot(copy.deepcopy(files)), "scan-1")
    validate_artifacts(out)
    validate("inventory", out["code_inventory.json"])
    return out


def _taint(out, method, path):
    return next(api["code"]["privacy_taint"] for api in out["code_inventory.json"]["apis"]
                if api["method"] == method and api["path"] == path)


def _flows(taint):
    return sorted((item["source"]["field"], item["sink"]["kind"], item["sink"]["line"], bool(item.get("fragment")),
                   bool(item.get("bg"))) for item in taint["findings"])


def _source_sinks(out, method, path):
    return {(item["source"]["field"], item["sink"]["kind"]) for item in _taint(out, method, path)["findings"]}


def test_each_sink_kind_is_reached(on):
    out = _scan()
    assert _flows(_taint(out, "POST", "/users")) == [
        ("email", "database", 12, False, False),        # asyncpg execute in store.save_user
        ("email", "http", 16, False, True),             # httpx post in the background task
        ("email", "log", 32, False, False),
        ("email", "response", 38, False, False),
        ("phone_number", "log", 33, True, False)]       # f-string with other text: a part
    taint = _taint(out, "POST", "/users")
    assert taint["status"] == "complete" and taint["unresolved"] == []
    http = next(item for item in taint["findings"] if item["sink"]["kind"] == "http")
    assert (http["sink"]["method"], http["sink"]["library"], http["sink"]["target"], http["sink"]["path"]) == \
        ("POST", "httpx", "mailer", "/send")            # filled from the shared link of the same call site
    assert http["via"] == [{"file": "users/app/main.py", "line": 37, "handler": "sign_up"}]
    database = next(item for item in taint["findings"] if item["sink"]["kind"] == "database")
    assert {key: database["sink"][key] for key in ("repository", "operation", "table", "system", "database")} == \
        {"repository": "asyncpg.Connection", "operation": "write", "table": "users", "system": "postgresql",
         "database": "users"}
    assert database["source"] == {"field": "email", "in": "body", "file": "users/app/main.py", "line": 31,
                                  "types": ["email"]}


def test_redis_orm_exceptions_responses_and_dependencies(on):
    out = _scan()
    lookup = _taint(out, "GET", "/users/lookup")
    assert _flows(lookup) == [
        ("email", "database", 44, False, False),        # Redis set: the key
        ("email", "log", 11, True, False),              # "lookup " + email in the shared helper
        ("email", "response", 46, True, False),         # HTTPException(detail=f"...")
        ("email", "response", 47, False, False),        # JSONResponse(content=...lower())
        ("x-user-phone", "database", 44, False, False)]  # a header value as a Redis key
    assert _flows(_taint(out, "PUT", "/profile")) == [("email", "database", 65, False, False)]
    orm = _taint(out, "PUT", "/profile")["findings"][0]["sink"]
    assert (orm["call"], orm["repository"], orm["table"]) == ("db.add", "sqlalchemy.orm.Session", "users")
    me = _taint(out, "GET", "/me")
    assert {(item["source"]["field"], item["source"]["in"], tuple(item["source"]["types"]))
            for item in me["findings"]} == {("authorization", "header", ("access_token",)),
                                            ("email", "body", ("email",))}


def test_two_calls_on_one_line_are_two_sinks(on):
    out = _scan()
    sinks = [item["sink"] for item in _taint(out, "GET", "/users/lookup")["findings"]
             if item["sink"]["kind"] == "database"]
    assert sorted((sink["call"], sink["operation"]) for sink in sinks) == \
        [("store.cache.get", "read"), ("store.cache.set", "write")]
    assert len({sink["start_byte"] for sink in sinks}) == 2 and len({sink["line"] for sink in sinks}) == 1
    source = APP["users/app/main.py"].encode()
    assert [source[sink["start_byte"]:].split(b"(")[0].decode() for sink in sorted(sinks, key=lambda s: s["call"])] \
        == ["store.cache.get", "store.cache.set"]       # the start byte names the call itself


def test_a_hash_cuts_the_flow(on):
    out = _scan()
    assert all(item["source"]["field"] != "password" for item in _taint(out, "POST", "/users")["findings"])


def test_an_outside_function_leaves_the_api_partial(on):
    taint = _taint(_scan(), "POST", "/tokens")
    assert taint["status"] == "partial" and taint["unresolved"] == ["call_target_unresolved"]
    assert _flows(taint) == [("email", "log", 11, True, False)]   # jwt.encode's result is not followed


def test_a_shared_helper_gives_one_flow_per_api(on):
    out = _scan()
    flows = out["code_flow.json"]["privacy_flows"]
    assert flows["status"] == "ran"
    audit = sorted((flow["entry_api"]["method"], flow["entry_api"]["path"], flow["entry_api"]["service"])
                   for flow in flows["flows"] if flow["sink"]["file"] == "users/app/helpers.py"
                   and flow["sink"]["kind"] == "log")
    assert audit == [("GET", "/users/lookup", "users"), ("POST", "/tokens", "users")]


def test_negative_cases(on):
    out = _scan()
    # a value read from the database is not a source; user_id is not personal
    assert _taint(out, "GET", "/users/{user_id}") == {"status": "not_analyzed", "findings": [], "unresolved": []}
    fields = {item["source"]["field"] for api in out["code_inventory.json"]["apis"]
              for item in api["code"]["privacy_taint"]["findings"]}
    assert "nickname" not in fields and "item" not in fields
    assert _taint(out, "POST", "/send")["status"] == "not_analyzed"      # a dict body never read
    assert "S3CR3T" not in dump(out)


EXTRA = """import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.main import SignUp
from app.models import User

router = APIRouter()
log = logging.getLogger(__name__)


class Filters:
    def __init__(self, mobile_phone: str, page: int = 1):
        self.mobile_phone = mobile_phone
        self.page = page


class Contact(BaseModel):
    home_address: str


def describe(person, *rest, **more):
    return person


@router.post("/copy")
def copy_user(body: SignUp, filters: Filters = Depends(), contact: Contact = Depends()):
    first, second = body.email, body.nickname
    data = body.model_dump()
    user = User(**data)
    log.info(user.email)
    log.info(first)
    log.info(body.email[:3])
    log.info(data["address"]["street_address"])
    log.info(len(body.phone_number))
    log.info(filters.mobile_phone)
    log.info(describe(contact.home_address))
    log.info(" ".join([body.phone_number, "x"]))
    log.info(str(body.password).upper())
    return body
"""


def test_propagation_forms(on):
    files = copy.deepcopy(APP)
    files["users/app/extra.py"] = EXTRA
    files["users/app/main.py"] += "\nfrom app import extra\napp.include_router(extra.router)\n"
    out = _scan(files)
    lines = {line: number for number, line in enumerate(EXTRA.splitlines(), 1)}
    logs = {(item["source"]["field"], item["sink"]["line"], bool(item.get("fragment")))
            for item in _taint(out, "POST", "/copy")["findings"] if item["sink"]["kind"] == "log"}
    at = lambda text: lines["    log.info(" + text + ")"]
    assert logs == {("email", at("user.email"), False),                      # **model_dump() into an ORM object
                    ("email", at("first"), False),                           # tuple unpacking
                    ("email", at("body.email[:3]"), True),                   # slicing: a part
                    ("address.street_address", at('data["address"]["street_address"]'), False),
                    ("mobile_phone", at("filters.mobile_phone"), False),     # a Depends() class's __init__
                    ("home_address", at("describe(contact.home_address)"), False),
                    ("phone_number", at('" ".join([body.phone_number, "x"])'), True),
                    ("password", at("str(body.password).upper()"), False)}
    response = {item["source"]["field"] for item in _taint(out, "POST", "/copy")["findings"]
                if item["sink"]["kind"] == "response"}
    assert response == {"email", "phone_number", "password", "address.street_address"}   # the whole model


def test_a_handler_the_engine_fails_on_is_partial_and_the_scan_goes_on(on, monkeypatch):
    from sade_code_worker.scan.python import privacy

    def broken(self):
        raise ValueError("S3CR3T-in-a-message")

    monkeypatch.setattr(privacy.Frame, "run", broken)
    out = _scan()
    taints = [api["code"]["privacy_taint"] for api in out["code_inventory.json"]["apis"]]
    assert {taint["status"] for taint in taints} == {"partial"}
    assert all(taint["unresolved"] == ["handler_body_unresolved"] for taint in taints)
    assert "S3CR3T" not in dump(out)


def test_a_security_scheme_credential_starts_no_flow(on):
    # privacy.md P-1 / fastapi.md F-REQ-13 as corrected (E-2): only a header the project declares is a source
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import Depends, FastAPI, Header
from fastapi.security import OAuth2PasswordBearer

log = logging.getLogger(__name__)
app = FastAPI()
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


@app.get("/scheme")
def scheme(token: str = Depends(oauth2)):
    log.info(token)


@app.get("/declared")
def declared(authorization: str = Header()):
    log.info(authorization)
'''}
    out = _scan(files)
    assert _taint(out, "GET", "/scheme")["findings"] == []
    assert [item["source"]["field"] for item in _taint(out, "GET", "/declared")["findings"]] == ["authorization"]


def test_a_header_the_middleware_reads_is_a_source_of_every_api_at_the_middleware(on):
    # privacy.md P-1 E-4: the project middleware's headers are request fields of each API it covers; the flow it
    # makes is found once per API, located in the middleware
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import FastAPI, Request
from starlette.authentication import AuthenticationBackend
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware

log = logging.getLogger(__name__)


class Backend(AuthenticationBackend):
    async def authenticate(self, conn):
        log.info(conn.headers.get("x-user-email"))


app = FastAPI(middleware=[Middleware(AuthenticationMiddleware, backend=Backend())])


@app.middleware("http")
async def audit(request: Request, call_next):
    log.info(request.headers["authorization"])
    return await call_next(request)


@app.get("/a")
def a():
    return {}


@app.get("/b")
def b():
    return {}
'''}
    out = _scan(files)
    for path in ("/a", "/b"):
        taint = _taint(out, "GET", path)
        assert {(item["source"]["field"], item["sink"]["kind"], item["sink"]["line"]) for item in taint["findings"]} \
            == {("x-user-email", "log", 12), ("authorization", "log", 20)}
        assert taint["unresolved"] == []                   # call_next(request) hands the request on, nothing lost
    params = {api["path"]: [(item["in"], item["name"]) for item in api["fields"]["request"]["parameters"]]
              for api in out["code_inventory.json"]["apis"]}
    assert params["/a"] == params["/b"] == [("header", "x-user-email"), ("header", "authorization")]


def test_the_response_model_drops_what_it_does_not_name_and_says_what_it_cannot_read(on):
    # a field the response model (or its include / exclude) leaves out is no response flow; a model the scan cannot
    # close (extra="allow", a library base) takes the value whole; an upload, a by_alias dump and a filter that is not
    # a literal are said
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''from fastapi import FastAPI, File, UploadFile
from pydantic import BaseModel, ConfigDict, EmailStr, Field

app = FastAPI()


class SignUp(BaseModel):
    email: EmailStr
    phone: str
    nickname: str


class Contact(BaseModel):
    email: EmailStr = Field(alias="contactEmail")


class Out(BaseModel):
    nickname: str
    phone: str
    contact: Contact


class Open(BaseModel):
    model_config = ConfigDict(extra="allow")
    nickname: str


@app.post("/model", response_model=Out, response_model_exclude={"phone"})
def model(body: SignUp):
    return {"nickname": body.nickname, "phone": body.phone, "email": body.email,
            "contact": {"contactEmail": body.email, "other": body.phone}}


@app.post("/annotated")
def annotated(body: SignUp) -> list[Out]:
    return [body]


@app.post("/open", response_model=Open)
def opened(body: SignUp):
    return {"nickname": body.nickname, "email": body.email}


@app.post("/none", response_model=None)
def none(body: SignUp):
    return {"email": body.email}


@app.post("/unread", response_model=Out, response_model_exclude=HIDDEN)
def unread(body: SignUp):
    return {"phone": body.phone}


@app.post("/upload")
def upload(email: str, file: UploadFile = File()):
    return {"email": email}


@app.post("/alias")
def alias(body: Contact):
    return body.model_dump(by_alias=True)
'''}
    out = _scan(files)
    sent = {path: {item["source"]["field"] for item in _taint(out, "POST", path)["findings"]
                   if item["sink"]["kind"] == "response"}
            for path in ("/model", "/annotated", "/open", "/none", "/unread", "/upload")}
    assert sent["/model"] == {"email"}                  # contact.contactEmail only; phone excluded, email not in Out
    assert sent["/annotated"] == {"phone"}              # Out has no email
    assert sent["/open"] == {"email"}                   # extra="allow": the value is taken whole
    assert sent["/none"] == {"email"}
    assert sent["/unread"] == {"phone"}
    # privacy.md P-4 E-13: what the reader does not follow is analysis_limit, no reason of its own
    assert _taint(out, "POST", "/unread")["unresolved"] == ["analysis_limit"]
    assert sent["/upload"] == {"email"}
    assert "analysis_limit" in _taint(out, "POST", "/upload")["unresolved"]
    assert "analysis_limit" in _taint(out, "POST", "/alias")["unresolved"]


def test_a_cookie_the_middleware_reads_is_handled_as_a_header_is(on):
    # user decision 2026-12-07: cookies a project middleware reads are request fields of every API it covers and flow
    # sources, as headers (fastapi.md / privacy.md E-4)
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware

log = logging.getLogger(__name__)
app = FastAPI()


class Audit(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        log.info(request.cookies.get("session_email"))
        return await call_next(request)


app.add_middleware(Audit)


@app.middleware("http")
async def track(request: Request, call_next):
    log.info(request.cookies["access_token"])
    return await call_next(request)


@app.get("/health")
def health():
    return {}
'''}
    out = _scan(files)
    api = out["code_inventory.json"]["apis"][0]
    assert [(item["in"], item["name"]) for item in api["fields"]["request"]["parameters"]] == [
        ("cookie", "session_email"), ("cookie", "access_token")]
    taint = _taint(out, "GET", "/health")
    assert {(item["source"]["field"], item["source"]["in"], item["sink"]["line"]) for item in taint["findings"]} == {
        ("session_email", "cookie", 11), ("access_token", "cookie", 20)}
    assert taint["unresolved"] == []


def test_nested_function_is_followed_and_scheduled_lambda_remains_partial(on):
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import FastAPI, BackgroundTasks

log = logging.getLogger(__name__)
app = FastAPI()

@app.post("/nested")
def nested(email: str):
    def audit():
        log.info("signup %s", email)
    audit()
    return {"ok": True}

@app.post("/lambda")
def lam(email: str, tasks: BackgroundTasks):
    tasks.add_task(lambda: log.info("signup %s", email))
    return {"ok": True}

@app.post("/direct")
def direct(email: str):
    log.info("signup %s", email)
    return {"ok": True}
'''}
    out = _scan(files)
    traced = _taint(out, "POST", "/nested")
    assert traced["status"] == "complete"
    assert [f["source"]["field"] for f in traced["findings"]] == ["email"]
    assert _taint(out, "POST", "/lambda") == {"status": "partial", "findings": [],
                                             "unresolved": ["call_target_unresolved"]}
    assert _taint(out, "POST", "/direct")["status"] == "complete"


def test_a_nested_function_or_lambda_no_request_value_reaches_keeps_the_api_complete(on):
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import FastAPI

log = logging.getLogger(__name__)
app = FastAPI()
ITEMS = [{"name": "b"}, {"name": "a"}]

@app.post("/map")
def with_map(email: str):
    names = list(map(lambda item: item["name"], ITEMS))
    log.info("signup %s", email)
    return {"names": names}

@app.post("/helper")
def with_helper(email: str):
    def label(n):
        return "item-" + str(n)
    log.info("signup %s", email)
    return {"label": label(3)}

@app.post("/argument")
def with_argument(email: str):
    def label(n):
        return "item-" + str(n)
    return {"label": label(email)}
'''}
    out = _scan(files)
    for path in ("/map", "/helper"):
        assert _taint(out, "POST", path)["status"] == "complete"
        assert _source_sinks(out, "POST", path) == {("email", "log")}
    assert _taint(out, "POST", "/argument")["status"] == "complete"
    assert _source_sinks(out, "POST", "/argument") == {("email", "response")}


def test_dependencies_nested_too_deep_and_recursion_with_request_values_say_the_limit(on):
    chain = "".join(f"def d{n}(x=Depends(d{n + 1})):\n    return x\n\n" for n in range(6, 0, -1))
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import Depends, FastAPI

log = logging.getLogger(__name__)
app = FastAPI()

def d7(email: str):
    log.info(email)
    return email

''' + chain + '''def walk(email, n):
    if n:
        return walk(email, n - 1)
    return email

@app.get("/deep")
def deep(x=Depends(d1)):
    return {}

@app.post("/rec")
def rec(email: str):
    log.info(walk(email, 3))
    return {}
'''}
    out = _scan(files)
    assert "analysis_limit" in _taint(out, "GET", "/deep")["unresolved"]
    assert "analysis_limit" in _taint(out, "POST", "/rec")["unresolved"]


def test_a_middleware_list_a_project_function_returns_is_read(on):
    # P2-5 / F-REQ-13 E-4: FastAPI(middleware=build_mw()) where build_mw returns the list: the backend's header is a
    # request parameter and a source of every API
    files = {"svc/requirements.txt": "fastapi\n", "svc/main.py": '''import logging
from fastapi import FastAPI
from starlette.authentication import AuthenticationBackend
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware

log = logging.getLogger(__name__)


class FooBackend(AuthenticationBackend):
    async def authenticate(self, conn):
        log.info(conn.headers.get("x-user-email"))


def build_mw():
    listed = [Middleware(AuthenticationMiddleware, backend=FooBackend())]
    return listed


app = FastAPI(middleware=build_mw())


@app.get("/items")
def get_all():
    return {}


@app.post("/items")
def add_item():
    return {}
'''}
    out = _scan(files)
    params = {(api["method"], api["path"]): [(item["in"], item["name"]) for item in api["fields"]["request"]["parameters"]]
              for api in out["code_inventory.json"]["apis"]}
    assert params == {("GET", "/items"): [("header", "x-user-email")], ("POST", "/items"): [("header", "x-user-email")]}
    for method in ("GET", "POST"):
        assert [item["source"]["field"] for item in _taint(out, method, "/items")["findings"]] == ["x-user-email"]



def test_a_request_object_handed_to_a_template_and_a_value_through_nested_models(on):
    # privacy.md P-4 E-13 (fix_patterns P3-3 a): the whole Request in a template context is request_map_unresolved;
    # P-2 / P-3 (P3-3 b): a value given through a project function into nested model constructors reaches the response
    out = _scan({"compose.yaml": "services:\n  svc:\n    build: ./svc\n",
                 "svc/requirements.txt": "fastapi\njinja2\n",
                 "svc/main.py": '''from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import store

app = FastAPI()
tpl = Jinja2Templates(directory="t")

@app.get("/")
def page(request: Request):
    return tpl.TemplateResponse("i.html", {"request": request})

class ItemIn(BaseModel):
    email: str

class Part(BaseModel):
    email: str

class Whole(BaseModel):
    item: Part

@app.put("/items")
async def edit(body: ItemIn) -> Whole:
    it = await store.update(**body.dict())
    return Whole(item=Part(email=it.email))

@app.put("/items2")
async def edit2(body: ItemIn) -> Whole:
    return Whole(item=Part(email=body.email))
''',
                 "svc/store.py": '''class Row:
    def __init__(self, email):
        self.email = email

async def update(email: str):
    return Row(email)
'''})
    page = _taint(out, "GET", "/")
    assert page["status"] == "partial" and page["unresolved"] == ["request_map_unresolved"] and not page["findings"]
    for path, line in (("/items", 25), ("/items2", 29)):
        assert _flows(_taint(out, "PUT", path)) == [("email", "response", line, False, False)]
