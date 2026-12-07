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
    assert _response(rows[("GET", "/u")])[1][1] == {"anyOf": [{"$ref": "#/$defs/Image"}, {"$ref": "#/$defs/Address"}]}


def test_direct_responses_streams_raises_and_declared_responses():
    rows, analysis = _scan('''
class Item(BaseModel):
    name: str


class Message(BaseModel):
    message: str


@app.get("/items/{item_id}", response_model=Item, responses={404: {"model": Message}})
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
                                                                    "schema": {"$ref": "#/$defs/Message"}}]}}]}]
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
