"""FastAPI request and response fields (stage 3, fastapi.md F-REQ / F-RES, privacy.md P-1): parameters, request
bodies and responses read from handler signatures, Pydantic models and route options."""

import pytest

from sade_code_worker.analysis.sensitive.pipeline import analyze
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.python import analyze_fastapi

from .pyrs_fixtures import snapshot

@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")


HEAD = """from dataclasses import dataclass
from typing import Annotated, Any, AsyncIterable, List, Optional, Union

from fastapi import (BackgroundTasks, Body, Cookie, Depends, FastAPI, File, Form, Header, HTTPException, Path, Query,
                     Request, Security, UploadFile, status)
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.security import APIKeyHeader, OAuth2PasswordBearer
from pydantic import AliasChoices, AliasPath, BaseModel, ConfigDict, EmailStr, Field, SecretStr
from pydantic.alias_generators import to_camel

app = FastAPI()
"""


def _scan(code: str, files: dict | None = None):
    files = {"requirements.txt": "fastapi\n", "main.py": HEAD + code, **(files or {})}
    analysis = analyze_fastapi(files, analyze_compose(files))
    rows = {(api["method"], api["path"]): api for api in analysis.apis}
    return rows, analysis


def _params(api) -> list:
    return [(item["in"], item["name"], item["schema"]) for item in api["fields"]["request"]["parameters"]]


def _body(api) -> tuple:
    content = api["fields"]["request"]["body"]["content"]
    return content[0]["media_type"], content[0]["schema"]


def _response(api, position=0) -> tuple:
    response = api["fields"]["responses"][position]
    body = response["body"]
    return response["status_code"], body.get("state") or (body["content"][0]["media_type"],
                                                           body["content"][0]["schema"])


def test_header_and_cookie_parameters_are_not_query_parameters():
    rows, analysis = _scan('''
@app.get("/h")
def h(user_agent: str = Header(None), x_token: Annotated[list[str] | None, Header()] = None,
      strange_name: Annotated[str | None, Header(convert_underscores=False)] = None,
      named: str = Header(alias="X-Custom-ID"), session: Annotated[str | None, Cookie()] = None):
    return {}
''')
    api = rows[("GET", "/h")]
    assert _params(api) == [("header", "user-agent", {"type": "string"}),
                            ("header", "x-token", {"type": "array", "items": {"type": "string"}}),
                            ("header", "strange_name", {"type": "string"}),
                            ("header", "x-custom-id", {"type": "string"}),
                            ("cookie", "session", {"type": "string"})]
    assert analysis.openapi_meta[0]["parameters_required"] == [False, False, False, True, False]


def test_alias_path_indexes_are_array_levels_and_an_own_alias_generator_not_static_is_said():
    rows, analysis = _scan('''
SUFFIX = open("suffix.txt").read()


def shout(name: str) -> str:
    return name.upper() + SUFFIX


class Loud(BaseModel):
    model_config = ConfigDict(alias_generator=shout)
    word: str


class Picked(BaseModel):
    first: str = Field(validation_alias=AliasPath("names", 0))
    city: str = Field(validation_alias=AliasPath("homes", 0, "city"))


@app.post("/loud")
def loud(body: Loud) -> Loud:
    return body


@app.post("/picked")
def picked(body: Picked):
    return {}
''')
    assert _body(rows[("POST", "/loud")]) == ("application/json", {"state": "unresolved"})
    assert _response(rows[("POST", "/loud")]) == ("200", ("application/json", {"state": "unresolved"}))
    assert [issue["detail"] for issue in analysis.inventory_issues if "alias_generator shout" in issue["detail"]] == [
        "main.py:31: model Loud names its fields with alias_generator shout, which the scan does not read (it reads "
        "SUFFIX, which is not the field name or a literal)"]
    picked = analysis.definitions[_body(rows[("POST", "/picked")])[1]["$ref"].rsplit("/", 1)[-1]]
    assert picked["properties"] == {
        "names": {"type": "array", "items": {"type": "string"}},
        "homes": {"type": "array", "items": {"type": "object", "properties": {"city": {"type": "string"}}}}}


def test_generic_models_take_their_type_arguments_or_say_they_cannot():
    rows, analysis = _scan('''
from typing import Generic, TypeVar

T = TypeVar("T")


class Pet(BaseModel):
    nick: str


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int


class Special(Page[T]):
    note: str


@app.get("/pets", response_model=Page[Pet])
def pets():
    return {}


@app.get("/ints")
def ints() -> Page[int]:
    return {}


@app.get("/special", response_model=Special[Pet])
def special():
    return {}
''')
    assert _response(rows[("GET", "/pets")]) == ("200", ("application/json", {"type": "object", "properties": {
        "items": {"type": "array", "items": {"$ref": "#/$defs/Pet"}}, "total": {"type": "integer"}}}))
    assert _response(rows[("GET", "/ints")])[1][1]["properties"]["items"] == {"type": "array",
                                                                             "items": {"type": "integer"}}
    said = [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "TYPE_UNRESOLVED"]
    assert len(said) == 1 and "Special[...]" in said[0]


def test_nested_response_filters_apply_and_an_unread_one_leaves_the_body_unresolved():
    rows, analysis = _scan('''
class Address(BaseModel):
    city: str
    secret: str


class Account(BaseModel):
    name: str
    password: str
    address: Address
    homes: list[Address]


HIDDEN = make_filter()


@app.get("/e", response_model=Account,
         response_model_exclude={"password": True, "address": {"secret"}, "homes": {"__all__": {"secret"}}})
def e():
    return {}


@app.get("/n", response_model=Account, response_model_include={"name": ..., "address": {"city"}})
def n():
    return {}


@app.get("/x", response_model=Account, response_model_exclude=HIDDEN)
def x():
    return {}
''')
    city = {"type": "object", "properties": {"city": {"type": "string"}}}
    assert _response(rows[("GET", "/e")]) == ("200", ("application/json", {"type": "object", "properties": {
        "name": {"type": "string"}, "address": city, "homes": {"type": "array", "items": city}}}))
    assert _response(rows[("GET", "/n")]) == ("200", ("application/json", {"type": "object", "properties": {
        "name": {"type": "string"}, "address": city}}))
    assert _response(rows[("GET", "/x")]) == ("200", "unresolved")
    assert any("response_model_include / exclude" in issue["detail"] for issue in analysis.inventory_issues)


def test_a_router_included_twice_takes_its_own_include_dependencies_or_says_it_cannot():
    rows, analysis = _scan('''
from fastapi import APIRouter

def key(x_key: str = Header()):
    return x_key

def other(x_other: str = Header()):
    return x_other

once = APIRouter()
twice = APIRouter()

@once.get("/o")
def o():
    return {}

@twice.get("/t")
def t():
    return {}

app.include_router(once, prefix="/once", dependencies=[Depends(key)])
app.include_router(twice, prefix="/v1", dependencies=[Depends(key)])
app.include_router(twice, prefix="/v2", dependencies=[Depends(other)])
''')
    assert _params(rows[("GET", "/once/o")]) == [("header", "x-key", {"type": "string"})]
    for path in ("/v1/t", "/v2/t"):
        api = rows[("GET", path)]
        assert _params(api) == []                     # neither list is applied to either path
        assert api["code"]["access"] != "public"
    said = [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "PARAMETERS_PARTIAL"]
    assert len(said) == 2 and "included 2 times" in said[0]
    assert analysis.flow_issues and all("included 2 times" in issue["detail"] for issue in analysis.flow_issues)


def test_middleware_headers_are_parameters_of_every_route_and_scheme_tokens_are_not():
    # the user's decision on F-REQ-13: like a Node.js app.use() middleware, a header the app's own middleware reads
    # is a parameter of every route; a library security scheme's token is not one
    rows, analysis = _scan('''
from starlette.middleware.base import BaseHTTPMiddleware

key = APIKeyHeader(name="X-Scheme-Key")


@app.middleware("http")
async def api_key(request: Request, call_next):
    if request.headers.get("X-API-Key") != "k":
        return JSONResponse({}, status_code=401)
    return await call_next(request)


class Tenant(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        request.state.tenant = request.headers["x-tenant"]
        return await call_next(request)


class Raw:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        headers = dict(scope["headers"])
        await self.app(scope, receive, send)


app.add_middleware(Tenant)
app.add_middleware(Raw)


@app.get("/a")
def a(q: str, token: str = Depends(key)):
    return {}


@app.get("/b")
def b():
    return {}
''')
    assert _params(rows[("GET", "/a")]) == [("query", "q", {"type": "string"}),
                                            ("header", "x-api-key", {"type": "string"}),
                                            ("header", "x-tenant", {"type": "string"})]
    assert _params(rows[("GET", "/b")]) == [("header", "x-api-key", {"type": "string"}),
                                            ("header", "x-tenant", {"type": "string"})]
    assert analysis.openapi_meta[0]["parameters_required"] == [True, False, False]
    raw = [issue for issue in analysis.inventory_issues if issue["code"] == "PARAMETERS_PARTIAL"]
    assert len(raw) == 2 and "ASGI scope" in raw[0]["detail"]


def test_path_and_query_parameters_in_both_forms():
    rows, analysis = _scan('''
@app.get("/items/{item_id}/{other}")
def f(item_id: Annotated[int, Path(ge=1)], request: Request, tasks: BackgroundTasks, flag: bool,
      q: Annotated[str | None, Query(alias="item-query")] = None, q2: str = Query(..., alias="x", validation_alias="x2"),
      limit: int = 10, tags: List[int] = Query([]), names: list[str] | None = None, any_value=None):
    return {}
''')
    api = rows[("GET", "/items/{item_id}/{other}")]
    assert _params(api) == [("path", "item_id", {"type": "integer"}), ("query", "flag", {"type": "boolean"}),
                            ("query", "item-query", {"type": "string"}), ("query", "x2", {"type": "string"}),
                            ("query", "limit", {"type": "integer"}),
                            ("query", "tags", {"type": "array", "items": {"type": "integer"}}),
                            ("query", "any_value", {"state": "open"}), ("path", "other", {"type": "string"})]
    assert analysis.openapi_meta[0]["parameters_required"] == [True, True, False, True, False, False, False, True]
    # F-REQ-02: a list without Query() is read from the body
    assert _body(api) == ("application/json", {"type": "array", "items": {"type": "string"}})


MODELS = '''
class Image(BaseModel):
    url: str


class Address(BaseModel):
    city: str


class User(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)
    user_name: str
    email: EmailStr
    password: SecretStr
    mail: str = Field(validation_alias=AliasChoices("mail", "e_mail"))
    zip: str = Field(validation_alias=AliasPath("addr", "zip"))
    display: str = Field(serialization_alias="displayName")
    both: str = Field(alias="aliasName", validation_alias="validName")     # F-REQ-08: validation_alias first


class Legacy(BaseModel):
    class Config:
        allow_population_by_field_name = True
    phone_number: str = Field(..., alias="phoneNumber", regex="^0")


class Item(BaseModel):
    name: str
    price: float
    tax: Optional[float] = None
    tags: list[str] = []
    images: list[Image] | None = None
    meta: dict[str, int] = {}
    owner: "Address"


@dataclass
class Point:
    x: int
    y: int
'''


def test_body_models_with_aliases_nested_refs_and_dataclasses():
    rows, analysis = _scan(MODELS + '''
@app.post("/users")
def create_user(user: User):
    return {}


@app.post("/legacy")
def legacy(body: Legacy):
    return {}


@app.put("/items/{item_id}")
def update(item_id: int, item: Item, user: User, importance: Annotated[int, Body()]):
    return {}


@app.put("/embed")
def embed(item: Annotated[Item, Body(embed=True)]):
    return {}


@app.post("/points")
def points(point: Point, payload: dict[str, Any] = Body(alias="extra")):
    return {}
''')
    defs = analysis.definitions
    assert _body(rows[("POST", "/users")]) == ("application/json", {"$ref": "#/$defs/User"})
    assert defs["User"]["properties"] == {
        "userName": {"type": "string"}, "email": {"type": "string", "format": "email"},
        "password": {"type": "string", "format": "password"}, "mail": {"type": "string"},
        "e_mail": {"type": "string"}, "addr": {"type": "object", "properties": {"zip": {"type": "string"}}},
        "display": {"type": "string"}, "validName": {"type": "string"}}
    assert _body(rows[("POST", "/legacy")]) == ("application/json", {"$ref": "#/$defs/Legacy"})
    assert defs["Legacy"]["properties"] == {"phoneNumber": {"type": "string"}}
    assert _body(rows[("PUT", "/items/{item_id}")]) == ("application/json", {"type": "object", "properties": {
        "item": {"$ref": "#/$defs/Item"}, "user": {"$ref": "#/$defs/User"}, "importance": {"type": "integer"}}})
    assert defs["Item"]["properties"] == {
        "name": {"type": "string"}, "price": {"type": "number"}, "tax": {"type": "number"},
        "tags": {"type": "array", "items": {"type": "string"}},
        "images": {"type": "array", "items": {"$ref": "#/$defs/Image"}},
        "meta": {"type": "object", "additionalProperties": {"type": "integer"}}, "owner": {"$ref": "#/$defs/Address"}}
    assert defs["Image"] == {"type": "object", "properties": {"url": {"type": "string"}}}
    assert _body(rows[("PUT", "/embed")]) == ("application/json", {"type": "object", "properties": {
        "item": {"$ref": "#/$defs/Item"}}})
    assert _body(rows[("POST", "/points")]) == ("application/json", {"type": "object", "properties": {
        "point": {"$ref": "#/$defs/Point"}, "extra": {"type": "object", "additionalProperties": {"state": "open"}}}})
    assert defs["Point"]["properties"] == {"x": {"type": "integer"}, "y": {"type": "integer"}}
    assert analysis.definition_sources["Item"] == {"file": "main.py", "line": HEAD.count("\n") + 27}


def test_form_and_file_bodies_take_form_media_types():
    rows, _ = _scan('''
class LoginForm(BaseModel):
    username: str
    password: str


@app.post("/files")
def upload(file: Annotated[bytes, File()], fileb: Annotated[UploadFile, File()], token: Annotated[str, Form()],
           many: list[UploadFile]):
    return {}


@app.post("/login")
def login(data: Annotated[LoginForm, Form()]):
    return {}


@app.post("/token")
def token(grant: str = Form(...), scope: str = Form("")):
    return {}
''')
    assert _body(rows[("POST", "/files")]) == ("multipart/form-data", {"type": "object", "properties": {
        "file": {"type": "string", "format": "binary"}, "fileb": {"type": "string", "format": "binary"},
        "token": {"type": "string"}, "many": {"type": "array", "items": {"type": "string", "format": "binary"}}}})
    assert _body(rows[("POST", "/login")]) == ("application/x-www-form-urlencoded", {"$ref": "#/$defs/LoginForm"})
    assert _body(rows[("POST", "/token")]) == ("application/x-www-form-urlencoded", {"type": "object", "properties": {
        "grant": {"type": "string"}, "scope": {"type": "string"}}})


def test_parameter_models_and_dependencies_add_their_parameters():
    rows, analysis = _scan('''
class FilterParams(BaseModel):
    model_config = {"extra": "forbid"}
    limit: int = Field(100, gt=0, le=100)
    tags: list[str] = []


class Headers(BaseModel):
    x_trace_id: str
    user_agent: str | None = None


class CommonQueryParams:
    def __init__(self, q: str | None = None, skip: int = 0):
        self.q = q


def verify(x_token: Annotated[str, Header()]):
    return x_token


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
api_key = APIKeyHeader(name="X-API-Key", auto_error=False)


def current_user(token: str = Depends(oauth2_scheme)):
    return token


@app.get("/f")
def f(filter_query: Annotated[FilterParams, Query()], headers: Annotated[Headers, Header()]):
    return {}


@app.get("/i", dependencies=[Depends(verify)])
def i(commons: Annotated[CommonQueryParams, Depends()], user=Depends(current_user), key=Security(api_key)):
    return {}
''')
    assert _params(rows[("GET", "/f")]) == [
        ("query", "limit", {"type": "integer"}), ("query", "tags", {"type": "array", "items": {"type": "string"}}),
        ("header", "x-trace-id", {"type": "string"}), ("header", "user-agent", {"type": "string"})]
    assert analysis.openapi_meta[0]["parameters_required"] == [False, False, True, False]
    assert _params(rows[("GET", "/i")]) == [
        ("query", "q", {"type": "string"}), ("query", "skip", {"type": "integer"}),
        ("header", "x-token", {"type": "string"})]       # security schemes add none, as in Spring and Node.js
    assert analysis.openapi_meta[1]["parameters_required"] == [False, False, True]
    assert rows[("GET", "/i")]["fields"]["request"]["body"] == {"state": "absent"}


def test_request_object_reads_give_inferred_fields():
    rows, _ = _scan('''
@app.post("/raw")
async def raw(request: Request):
    data = await request.json()
    q = request.query_params.get("q")
    agent = request.headers["User-Agent"]
    return {"name": data["name"], "mail": data.get("email")}


@app.post("/bytes")
async def raw_bytes(request: Request):
    return await request.body()
''')
    api = rows[("POST", "/raw")]
    assert _params(api) == [("query", "q", {"type": "string"}), ("header", "user-agent", {"type": "string"})]
    assert _body(api) == ("application/json", {"type": "object", "properties": {
        "email": {"state": "unresolved"}, "name": {"state": "unresolved"}}})
    _, analysis = _scan('''
@app.post("/bytes")
async def raw_bytes(request: Request):
    return await request.body()
''')
    assert analysis.apis[0]["fields"]["request"]["body"] == {"state": "unresolved"}
    assert [issue["at"] for issue in analysis.inventory_issues if issue["code"] == "REQUEST_BODY_UNRESOLVED"] == [
        "/apis/0/fields/request/body"]


def test_response_model_serializes_by_alias_and_filters_fields():
    rows, analysis = _scan(MODELS + '''
class BaseUser(BaseModel):
    email: EmailStr
    full_name: str | None = None


class UserIn(BaseUser):
    password: str


@app.get("/user", response_model=User)
def get_user() -> Any:
    return {}


@app.get("/plain", response_model=User, response_model_by_alias=False)
def plain() -> Any:
    return {}


@app.post("/user/", status_code=status.HTTP_201_CREATED)
async def create(user: UserIn) -> BaseUser:
    return user


@app.get("/i/{id}", response_model=Item, response_model_exclude={"tax"}, response_model_exclude_unset=True)
def i(id: int):
    return {}


@app.get("/j", response_model=list[Item], response_model_include=["name", "price"])
def j():
    return []


@app.get("/u")
def u() -> Union[Image, Address]:
    return {}
''')
    defs = analysis.definitions
    # the first view a scan meets takes the class name; the request view of User is never used here
    assert _response(rows[("GET", "/user")]) == ("200", ("application/json", {"$ref": "#/$defs/User"}))
    assert defs["User"]["properties"] == {
        "userName": {"type": "string"}, "email": {"type": "string", "format": "email"},
        "password": {"type": "string", "format": "password"}, "mail": {"type": "string"},
        "zip": {"type": "string"}, "displayName": {"type": "string"}, "aliasName": {"type": "string"}}
    assert set(defs["User_py"]["properties"]) == {"user_name", "email", "password", "mail", "zip", "display", "both"}
    # F-RES-03: only BaseUser's fields leave, never UserIn's password
    assert _response(rows[("POST", "/user/")]) == ("201", ("application/json", {"$ref": "#/$defs/BaseUser"}))
    assert set(defs["BaseUser"]["properties"]) == {"email", "full_name"}
    assert set(defs["UserIn"]["properties"]) == {"email", "full_name", "password"}
    excluded = rows[("GET", "/i/{id}")]["fields"]
    assert set(_response({"fields": excluded})[1][1]["properties"]) == {"name", "price", "tags", "images", "meta",
                                                                         "owner"}
    assert excluded["response_evidence"][0]["basis"] == "conditional"
    included = _response(rows[("GET", "/j")])[1][1]
    assert included["type"] == "array" and set(included["items"]["properties"]) == {"name", "price"}
    assert _response(rows[("GET", "/u")])[1][1] == {"type": "object",
                                                    "anyOf": [{"$ref": "#/$defs/Image"}, {"$ref": "#/$defs/Address"}]}


def test_direct_responses_streams_raises_and_declared_responses():
    rows, analysis = _scan('''
class Item(BaseModel):
    name: str


class Message(BaseModel):
    message: str


@app.get("/items/{item_id}", response_model=Item, responses={404: {"model": Message}, 401: {"description": "No"}, 409: {"content": {"text/plain": {}}}})
def read(item_id: str):
    if item_id == "x":
        return JSONResponse(status_code=404, content={"message": "Item not found"})
    if item_id == "y":
        raise HTTPException(status_code=403, detail="Forbidden")
    return {"name": "a"}


@app.get("/stream")
def stream():
    return StreamingResponse(iter([b"a"]), media_type="text/plain")


@app.get("/file")
def file():
    return FileResponse("a.txt")


@app.get("/lines")
async def lines() -> AsyncIterable[Item]:
    yield Item(name="a")


@app.get("/literal")
def literal(user_id: int):
    return {"id": user_id, "email": "a@example.com", "nested": {"ok": True}, "rows": [1]}


@app.delete("/gone", status_code=204)
def gone():
    return None
''')
    api = rows[("GET", "/items/{item_id}")]
    assert api["fields"]["responses"] == [
        {"status_code": "200", "headers": [], "body": {"content": [{"media_type": "application/json",
                                                                    "schema": {"$ref": "#/$defs/Item"}}]}},
        {"status_code": "404", "headers": [], "body": {"content": [{"media_type": "application/json", "schema": {
            "type": "object", "properties": {"message": {"type": "string"}}}}]}},
        {"status_code": "403", "headers": [], "body": {"content": [{"media_type": "application/json", "schema": {
            "type": "object", "properties": {"detail": {"type": "string"}}}}]}}]
    assert api["fields"]["response_evidence"] == [{"basis": "declared", "source": {"file": "main.py",
                                                                                   "line": HEAD.count("\n") + 10},
                                                   "responses": [{"status_code": "404", "headers": [], "body": {
                                                       "content": [{"media_type": "application/json",
                                                                    "schema": {"$ref": "#/$defs/Message"}}]}},
                                                       {"status_code": "401", "headers": [],
                                                        "body": {"state": "unresolved"}},
                                                       {"status_code": "409", "headers": [], "body": {
                                                           "content": [{"media_type": "text/plain",
                                                                        "schema": {"state": "open"}}]}}]}]
    assert _response(rows[("GET", "/stream")]) == ("200", "unresolved")
    assert _response(rows[("GET", "/file")]) == ("200", "unresolved")
    stream_at = {issue["at"] for issue in analysis.inventory_issues if issue["code"] == "RESPONSES_UNRESOLVED"}
    assert stream_at == {f"/apis/{position}/fields/responses/0/body" for position, api in enumerate(analysis.apis)
                         if api["path"] in ("/stream", "/file")}
    assert _response(rows[("GET", "/lines")]) == ("200", ("application/jsonl", {"$ref": "#/$defs/Item"}))
    assert _response(rows[("GET", "/literal")]) == ("200", ("application/json", {"type": "object", "properties": {
        "id": {"type": "integer"}, "email": {"type": "string"}, "nested": {"type": "object", "properties": {
            "ok": {"type": "boolean"}}}, "rows": {"type": "array", "items": {"type": "integer"}}}}))
    assert _response(rows[("DELETE", "/gone")]) == ("204", "absent")


def test_one_routes_failure_keeps_the_route_and_the_others(monkeypatch):
    from sade_code_worker.scan.python import fields

    def broken(self, module, function, options):
        raise ValueError("boom")

    monkeypatch.setattr(fields.Reader, "responses", broken)
    rows, analysis = _scan('''
@app.get("/a")
def a():
    return {}
''')
    assert rows[("GET", "/a")]["fields"] == {"request": {"parameters": None, "body": {"state": "unresolved"}},
                                             "responses": None}
    assert [(issue["code"], issue["at"]) for issue in analysis.inventory_issues if issue["code"] != "SERVICE_NAME_FALLBACK"] == [
        ("PYTHON_ANALYSIS_FAILED", "/apis/0/fields")]


PRIVATE = {
    "requirements.txt": "fastapi\npydantic[email]\n",
    "main.py": """from fastapi import FastAPI, Header
from pydantic import BaseModel, EmailStr, Field, SecretStr

app = FastAPI()


class SignUp(BaseModel):
    contact: EmailStr
    secret: SecretStr
    nick: str = Field(alias="nickName")


class Account(BaseModel):
    id: int
    contact: EmailStr


@app.post("/accounts", response_model=Account, status_code=201)
def sign_up(body: SignUp, user_agent: str = Header(None)):
    return body
""",
}


def test_the_full_scan_inventory_is_valid_and_the_classifier_reads_the_formats(on):
    out = scan_snapshot(snapshot(PRIVATE), "scan-1")
    validate_artifacts(out)
    validate("inventory", out["code_inventory.json"])
    inventory = out["code_inventory.json"]
    api = inventory["apis"][0]
    assert api["fields"]["request"]["parameters"] == [{"in": "header", "name": "user-agent",
                                                       "schema": {"type": "string"}}]
    assert inventory["$defs"]["SignUp"]["properties"]["contact"] == {"type": "string", "format": "email"}
    openapi = {key.removeprefix("OpenAPI/").removesuffix(".json"): value for key, value in out.items()
               if key.startswith("OpenAPI/")}
    report, _ = analyze({"inventory": inventory, "flow": out["code_flow.json"], "openapi": openapi}, {},
                        "2026-12-07T00:00:00Z")
    declared = {field["target"]["schema_at"]: match["type_id"] for field in report["fields"]
                for match in field["matches"] if "DECLARED_FORMAT" in match["reasons"]}
    # P-1: EmailStr and SecretStr are judged by their type, whatever the field is called
    assert declared == {"/$defs/SignUp/properties/contact": "email", "/$defs/SignUp/properties/secret": "password",
                        "/$defs/Account/properties/contact": "email"}


def test_a_dependency_not_read_is_said_and_a_callable_instance_gives_its_call_parameters():
    rows, analysis = _scan('''def tenant(header_name: str):
    def read(x_tenant: str = Header()):
        return x_tenant
    return read

class Pager:
    def __call__(self, page: int = 1):
        return page

class Opaque:
    pass

@app.get("/a")
def a(t: str = Depends(tenant("x")), p: int = Depends(Pager()), o=Depends(Opaque())):
    return 1
''')
    # tenant("x") is the read it returns (fastapi.md F-REQ-12 E-12)
    assert rows[("GET", "/a")]["fields"]["request"]["parameters"] == [
        {"in": "header", "name": "x-tenant", "schema": {"type": "string"}},
        {"in": "query", "name": "page", "schema": {"type": "integer"}}]
    partial = [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "PARAMETERS_PARTIAL"]
    assert len(partial) == 1 and "dependency Opaque() has no __call__" in partial[0]


def test_a_dependency_factory_whose_result_is_not_static_is_said():
    rows, analysis = _scan('''import os

def tenant(header_name: str):
    def read(x_tenant: str = Header()):
        return x_tenant
    return read if os.environ.get(header_name) else None

@app.get("/a")
def a(t: str = Depends(tenant("x"))):
    return 1
''')
    assert rows[("GET", "/a")]["fields"]["request"]["parameters"] == []
    partial = [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "PARAMETERS_PARTIAL"]
    assert len(partial) == 1 and 'dependency tenant("…") is not read' in partial[0]   # a literal of an issue is masked


def test_a_middleware_not_read_or_on_an_app_not_resolved_leaves_the_parameters_partial():
    rows, analysis = _scan('''from app_factory import make_app

class NoDispatch:
    pass

other = make_app()
app.add_middleware(NoDispatch)

@other.middleware("http")
async def gate(request: Request, call_next):
    return await call_next(request)

@app.get("/a")
def a():
    return 1
''')
    partial = [issue["detail"] for issue in analysis.inventory_issues if issue["code"] == "PARAMETERS_PARTIAL"]
    assert len(partial) == 2
    assert any("is not read (no dispatch / __call__ found)" in item for item in partial)
    assert any("is added to an app the scan did not resolve" in item for item in partial)


def test_a_generic_response_model_with_an_any_union_is_a_valid_scan(on):
    # dict | Any is open, a model union carries its type: the whole scan is kept, not lost to validation
    out = scan_snapshot(snapshot({"requirements.txt": "fastapi==0.110.0\n", "app/main.py": '''
from typing import Any, Generic, Sequence, TypeVar
from fastapi import FastAPI
from pydantic import BaseModel, RootModel
T = TypeVar("T")
class Free(RootModel[Any]):
    pass
class Cat(BaseModel):
    meow: str
class Dog(BaseModel):
    bark: int
class Base(BaseModel, Generic[T]):
    meta: dict | Any | None = {}
    data: T | None = None
    pet: Cat | Dog | None = None
    free: Free | int = 0
class GetResponse(Base[T], Generic[T]):
    message: str | None = "ok"
app = FastAPI()
@app.get("/items")
async def items() -> GetResponse[Sequence[Cat]]:
    return {}
@app.get("/raw", response_model=GetResponse)
async def raw():
    return {}
'''}), "scan-1")
    validate_artifacts(out)
    inventory = out["code_inventory.json"]
    assert not [issue for issue in inventory["scan"]["issues"] if issue["code"].endswith("_INVALID")]
    assert inventory["$defs"]["GetResponse"]["properties"]["meta"] == {"state": "open"}
    assert inventory["$defs"]["GetResponse"]["properties"]["pet"] == {
        "type": "object", "anyOf": [{"$ref": "#/$defs/Cat"}, {"$ref": "#/$defs/Dog"}]}
    # a root model of Any has no type, so a union with it has none either: unresolved, not "object"
    assert inventory["$defs"]["GetResponse"]["properties"]["free"]["state"] == "unresolved"


def test_an_own_alias_generator_is_read_without_running_it():
    # F-REQ-08: the generator names every field without an explicit alias, in the request and the response (F-RES-05);
    # a v1 Config inherited (class Config(Base.Config)) keeps it; an explicit alias wins
    rows, analysis = _scan('''
from pydantic import BaseConfig

def camelize(s: str) -> str:
    head, *rest = s.split("_")
    return head + "".join(w.capitalize() for w in rest)

class Base(BaseModel):
    class Config(BaseConfig):
        allow_population_by_field_name = True
        alias_generator = camelize

class ItemOut(Base):
    item_name: str
    created_at: str = Field(alias="made")

class ItemsOut(Base):
    items: list[ItemOut]
    items_count: int

class ItemIn(Base):
    item_name: str

class Sub(ItemIn):
    class Config(Base.Config):
        pass
    extra_field: int

class Lambda(BaseModel):
    model_config = ConfigDict(alias_generator=lambda name: name[:1] + name.replace("_", "-")[1:] if name else name)
    long_name: str

@app.post("/items", response_model=ItemsOut)
def add_item(item: ItemIn = Body(..., embed=True, alias="item")): ...

@app.post("/sub", response_model=Sub)
def sub(body: Sub, other: Lambda): ...
''')
    assert _body(rows[("POST", "/items")])[1] == {"type": "object", "properties": {"item": {"$ref": "#/$defs/ItemIn"}}}
    names = {name: list(definition["properties"]) for name, definition in analysis.definitions.items()}
    assert names == {"ItemIn": ["itemName"], "ItemOut": ["itemName", "made"], "ItemsOut": ["items", "itemsCount"],
                     "Sub": ["itemName", "extraField"], "Lambda": ["long-name"]}
    assert not [issue for issue in analysis.inventory_issues if "alias_generator" in issue["detail"]]


def test_an_alias_generator_too_large_or_with_an_escape_is_said_not_a_failed_route():
    rows, analysis = _scan('''
def grow(name):
    s = name * 64
    s = s + s
    s = s + s
    s = s + s
    s = s + s
    s = s + s
    s = s + s
    return s

def wide(name):
    return name.ljust(100000000000000000000000)

def tabbed(name):
    return f"{name}\\t"

class A(BaseModel):
    model_config = ConfigDict(alias_generator=grow)
    a_b: str

class B(BaseModel):
    model_config = ConfigDict(alias_generator=wide)
    a_b: str

class C(BaseModel):
    model_config = ConfigDict(alias_generator=tabbed)
    a_b: str

@app.post("/x")
def x(a: A, b: B, c: C): ...
''')
    assert _body(rows[("POST", "/x")])[1]["properties"] == {name: {"state": "unresolved"} for name in "abc"}
    notes = [issue["detail"] for issue in analysis.inventory_issues if "alias_generator" in issue["detail"]]
    assert len(notes) == 3 and sum("too large" in note for note in notes) == 2 and \
        sum("escape" in note for note in notes) == 1
    assert not [issue for issue in analysis.inventory_issues if issue["code"] == "PYTHON_ANALYSIS_FAILED"]


def test_a_union_with_a_bare_list_carries_items_beside_its_array_type(on):
    # F-REQ-09 / F-RES-04: the contract wants items whenever the type names array, anyOf or not
    out = scan_snapshot(snapshot({"requirements.txt": "fastapi\n", "main.py": HEAD + """
class Item(BaseModel):
    data: dict | list | str | None = None
    extra: Optional[Union[list, int]] = None
    pair: Union[List[int], List[str]] = []


@app.post("/items", response_model=Item)
def create(item: Item):
    return item
"""}), "scan-1")
    validate_artifacts(out)
    validate("inventory", out["code_inventory.json"])
    item = out["code_inventory.json"]["$defs"]["Item"]["properties"]
    assert item["data"]["type"] == ["object", "array", "string"] and item["data"]["items"] == {"state": "open"}
    assert item["extra"]["type"] == ["array", "integer"] and item["extra"]["items"] == {"state": "open"}
    assert item["pair"]["type"] == "array" and item["pair"]["items"] == {"state": "open"}


def test_a_union_of_a_list_and_a_list_root_model_leaves_its_items_open(on):
    # top-level items bind every array alternative: a list[int] member must not narrow a RootModel[list[str]] one
    out = scan_snapshot(snapshot({"requirements.txt": "fastapi\n", "main.py": HEAD + """
from pydantic import RootModel


class Tags(RootModel[List[str]]):
    pass


class Item(BaseModel):
    ids: Union[List[int], Tags]
    one: Optional[List[int]] = None


@app.post("/items")
def create(item: Item):
    return {}
"""}), "scan-1")
    validate("inventory", out["code_inventory.json"])
    item = out["code_inventory.json"]["$defs"]["Item"]["properties"]
    assert item["ids"]["items"] == {"state": "open"}
    assert item["one"] == {"type": "array", "items": {"type": "integer"}}
