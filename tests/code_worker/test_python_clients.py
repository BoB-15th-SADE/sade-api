"""FastAPI calls stage 3: the HTTP clients, value forms, client injection paths, PostgreSQL / Redis patterns and
BackgroundTasks of clients_db.md A-C and fastapi.md 5 (the IDs are in each test's name or comment). Every S3CR3T
value is a planted secret that must not reach any output."""

import pytest

from .pyrs_fixtures import dump, snapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.scan.ir.facts import EnvRef
from sade_code_worker.scan.ir.links import call_url, request_path
from sade_code_worker.scan.python import analyze_fastapi

APP = "from fastapi import FastAPI\n\napp = FastAPI()\n"


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")


def _analyze(code: dict[str, str], requirements: str = "fastapi\n", extra: dict | None = None):
    files = {"svc/requirements.txt": requirements, **{f"svc/{path}": text for path, text in code.items()},
             **(extra or {})}
    return analyze_fastapi(files, analyze_compose(files))


def _calls(analysis) -> set:
    ledger = analysis.ir_ledger
    found = set()
    for call in ledger.calls.values():
        url, _ = call_url(call, ledger.settings(call.service))
        found.add((call.method, url, call.entry_api["path"] if call.entry_api else None))
    return found


def _accesses(analysis) -> list:
    rows = []
    for edge in analysis.edges:
        if edge["kind"] != "database_access":
            continue
        database = edge["database"]
        node = analysis.nodes.get(edge["to"]) if edge["to"] else None
        tables = None if database["tables"] is None else \
            [".".join(filter(None, (table.get("schema"), table["name"]))) for table in database["tables"]]
        rows.append((database["execution"]["method_name"], database["operation"], tables,
                     database.get("entity_type"), node["host"] if node else None,
                     (edge.get("entry_api") or {}).get("path")))
    return rows


def test_aiohttp_session_base_url_absolute_url_and_module_request():
    # H-PY-40 / 41 / 42 / 43: RFC 3986 join, an absolute URL replaces the base, unsent calls are not requests (C-05)
    analysis = _analyze({"main.py": "import aiohttp\n" + APP + '''

@app.get("/a")
async def a():
    async with aiohttp.ClientSession(base_url="http://example.com/foo/") as s:
        async with s.get("bar") as r:
            pass
        await s.get("/bar")
        await s.post("https://b.example/x")
        s.get("unsent")
    async with aiohttp.request("GET", "http://c.example/y") as r:
        pass
'''})
    assert _calls(analysis) == {("GET", "http://example.com/foo/bar", "/a"), ("GET", "http://example.com/bar", "/a"),
                                ("POST", "https://b.example/x", "/a"), ("GET", "http://c.example/y", "/a")}


def test_urllib_urlopen_data_and_request_method_rules():
    # H-PY-50 / 51 / 52
    analysis = _analyze({"main.py": "import urllib.request\nfrom urllib.request import Request, urlopen\n" + APP + '''

@app.get("/u")
def u(payload: bytes):
    urllib.request.urlopen("http://www.example.com/")
    urlopen("http://h.example/p", data=b"x=1")
    req = Request("https://h.example/post", data=b"spam=1")
    urlopen(req)
    req2 = Request("http://localhost:8080/put", data=b"d", method="PUT")
    urlopen(req2)
    urlopen("http://h.example/maybe", data=payload)
    Request("http://never.example/")
'''})
    assert _calls(analysis) == {("GET", "http://www.example.com/", "/u"), ("POST", "http://h.example/p", "/u"),
                                ("POST", "https://h.example/post", "/u"), ("PUT", "http://localhost:8080/put", "/u"),
                                (None, "http://h.example/maybe", "/u")}


def test_built_requests_streams_params_and_in_process_transports():
    # H-PY-11 stream, H-PY-15 build_request + send, H-PY-16 params merge, H-PY-17 ASGITransport, H-PY-32 prepare + send
    analysis = _analyze({"main.py": "import httpx\nimport requests\n" + APP + '''
API_KEY = "S3CR3T-QUERY-KEY"


@app.get("/h")
def h(n: int):
    c = httpx.Client(base_url="https://api.example.com/v1", params={"client_id": "abc"})
    req = c.build_request("GET", "/items")
    c.send(req)
    c.build_request("POST", "/never")
    with httpx.stream("GET", "https://s.example/stream") as r:
        pass
    httpx.stream("GET", "https://s.example/not-entered")
    c.get("/q", params={"api_key": API_KEY, "page": n})
    s = requests.Session()
    prepped = s.prepare_request(requests.Request("DELETE", "https://r.example/x"))
    s.send(prepped)
    r2 = requests.Request("PUT", "https://r.example/y").prepare()
    s.send(r2)
    t = httpx.Client(transport=httpx.ASGITransport(app=app), base_url="http://test")
    t.get("/internal")
'''})
    assert _calls(analysis) == {
        ("GET", "https://api.example.com/v1/items?client_id=abc", "/h"), ("GET", "https://s.example/stream", "/h"),
        ("GET", "https://api.example.com/v1/q?client_id=abc&api_key=REDACTED&page={page}", "/h"),
        ("DELETE", "https://r.example/x", "/h"), ("PUT", "https://r.example/y", "/h")}
    assert "S3CR3T" not in repr(analysis.ir_ledger.calls)


VALUES = "import configparser\nimport json\nfrom functools import lru_cache\nfrom typing import Annotated\n" \
         "from urllib.parse import urljoin\n\nimport httpx\nimport yaml\nfrom fastapi import Depends, FastAPI\n" \
         "from pydantic_settings import BaseSettings\n\napp = FastAPI()\n" + '''

class Settings(BaseSettings):
    payment_url: str = "http://payment:8080"


@lru_cache
def get_settings() -> Settings:
    return Settings()


BASE = "http://base.example"
CFG = yaml.safe_load(open("config.yaml"))
JSON = json.load(open("conf/app.json"))
INI = configparser.ConfigParser()
INI.read("settings.ini")


@app.get("/v/{item_id}")
async def v(item_id: str, s: Annotated[Settings, Depends(get_settings)]):
    async with httpx.AsyncClient() as c:
        await c.get("{}/items/{}".format(BASE, item_id))
        await c.get("{base}/named/{id}".format(base=BASE, id=item_id))
        await c.get("%s/pct/%s" % (BASE, item_id))
        await c.get("/".join([BASE, "joined", item_id]))
        await c.get(urljoin("http://j.example/b/c", "d"))
        await c.get(urljoin(BASE + "/x/", item_id))
        await c.post(f"{s.payment_url}/charge")
        await c.post(get_settings().payment_url + "/direct")
        await c.get(CFG["services"]["payment"]["url"] + "/yaml")
        await c.get(JSON.get("api") + "/json")
        await c.get(INI["upstream"]["url"] + "/ini")
'''
CONFIGS = {"svc/config.yaml": "services:\n  payment:\n    url: http://user:S3CR3T-YAML@pay.example:9000\n"
                              "    token: S3CR3T-YAML-TOKEN\n",
           "svc/conf/app.json": '{"api": "http://json.example", "api_key": "S3CR3T-JSON"}',
           "svc/settings.ini": "[upstream]\nurl = http://ini.example\npassword = S3CR3T-INI\n"}


def test_value_forms_settings_injection_and_configuration_files():
    # H-PY-62 format / % / join, H-PY-67 Depends(get_settings) and lru_cache get_settings(), H-PY-68, H-PY-69
    analysis = _analyze({"main.py": VALUES}, extra=CONFIGS)
    path = "/v/{item_id}"
    assert _calls(analysis) == {
        ("GET", "http://base.example/items/{item_id}", path), ("GET", "http://base.example/named/{item_id}", path),
        ("GET", "http://base.example/pct/{item_id}", path), ("GET", "http://base.example/joined/{item_id}", path),
        ("GET", "http://j.example/b/d", path), ("GET", "http://base.example/x/{item_id}", path),
        ("POST", "http://payment:8080/charge", path), ("POST", "http://payment:8080/direct", path),
        ("GET", "http://pay.example:9000/yaml", path), ("GET", "http://json.example/json", path),
        ("GET", "http://ini.example/ini", path)}
    assert "S3CR3T" not in repr(analysis.ir_ledger)


INJECTED = "import os\nfrom contextlib import asynccontextmanager\nfrom typing import Annotated\n\nimport httpx\n" \
           "from fastapi import Depends, FastAPI, Request\n" + '''

@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http = httpx.AsyncClient(base_url=os.getenv("UP", "http://up:80"))
    async with httpx.AsyncClient(base_url="http://z.example") as c:
        yield {"lhttp": c}
    await app.state.http.aclose()


app = FastAPI(lifespan=lifespan)
legacy = None


@app.on_event("startup")
async def startup():
    global legacy
    legacy = httpx.AsyncClient(base_url="http://legacy.example")


async def get_client(request: Request) -> httpx.AsyncClient:
    return request.app.state.http


async def get_client2():
    async with httpx.AsyncClient(base_url="http://dep.example") as c:
        yield c


ClientDep = Annotated[httpx.AsyncClient, Depends(get_client2)]


class PaymentClient:
    def __init__(self, client: httpx.AsyncClient):
        self._c = client

    async def charge(self, oid):
        return await self._c.post(f"/orders/{oid}/charge")


async def helper(client: httpx.AsyncClient, oid: str):
    await client.delete(f"/h/{oid}")


@app.get("/b/{oid}")
async def b(oid: str, request: Request, cl: Annotated[httpx.AsyncClient, Depends(get_client)], c2: ClientDep):
    await request.app.state.http.get("/y")
    await request.state.lhttp.get("/lifespan")
    await cl.get("/dep")
    await c2.get("/z")
    await PaymentClient(request.app.state.http).charge(oid)
    await helper(request.app.state.http, oid)
    await legacy.get("/old")


@app.get("/p")
async def p(svc: Annotated[PaymentClient, Depends()]):
    await svc.charge("1")
'''


def test_a_redis_method_passed_by_reference_is_said_not_read():
    analysis = _analyze({"main.py": '''import redis
from fastapi import BackgroundTasks, FastAPI

app = FastAPI()
r = redis.Redis(host="cache", port=6379)


@app.post("/k")
def k(tasks: BackgroundTasks):
    tasks.add_task(r.delete, "k")
'''}, "fastapi\nredis\n")
    said = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "CALL_TARGET_UNRESOLVED"]
    assert any("redis method delete passed by reference" in detail for detail in said)


def test_app_state_assigned_two_different_clients_is_not_guessed():
    analysis = _analyze({"main.py": '''import httpx
from fastapi import FastAPI, Request

app = FastAPI()


@app.on_event("startup")
async def one():
    app.state.http = httpx.AsyncClient(base_url="http://a.example")


async def reconfigure():
    app.state.http = httpx.AsyncClient(base_url="http://b.example")


@app.get("/x")
async def x(request: Request):
    await request.app.state.http.get("/y")
'''})
    assert not any("a.example" in (url or "") for _, url, _ in _calls(analysis))
    said = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "CALL_TARGET_UNRESOLVED"]
    assert any("state.http" in detail and "different values" in detail for detail in said)


def test_clients_injected_by_lifespan_state_depends_classes_arguments_and_startup():
    # H-PY-81 app.state, H-PY-82 lifespan state, H-PY-83 Depends / Annotated alias, H-PY-84 class attribute and
    # function argument (and unresolved base kept as a path), H-PY-85 on_event("startup") global
    analysis = _analyze({"main.py": INJECTED})
    path = "/b/{oid}"
    assert _calls(analysis) == {
        ("GET", "http://up:80/y", path), ("GET", "http://z.example/lifespan", path), ("GET", "http://up:80/dep", path),
        ("GET", "http://dep.example/z", path), ("POST", "http://up:80/orders/{oid}/charge", path),
        ("DELETE", "http://up:80/h/{oid}", path), ("GET", "http://legacy.example/old", path),
        ("POST", "/orders/{oid}/charge", "/p")}
    unresolved = [call for call in analysis.ir_ledger.calls.values() if call.entry_api["path"] == "/p"]
    assert unresolved[0].base[0].reason == "client base_url unresolved: self._c"


def test_unsupported_python_http_libraries_are_reported_on_the_flow_side(on):
    # H-PY-90: direct dependencies (PEP 503 names) and imports; a dev requirements file is not read
    files = {"svc/requirements.txt": "fastapi\nurllib3==2\nRequests_Toolbelt\n",
             "svc/requirements-dev.txt": "pycurl\n",
             "svc/main.py": "import http.client\nfrom requests_toolbelt.sessions import BaseUrlSession\n" + APP +
                            '\n\n@app.get("/x")\ndef x():\n    return {}\n'}
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    found = sorted(issue["detail"] for issue in out["code_flow.json"]["scan"]["issues"]
                   if issue["code"] == "FRAMEWORK_UNSUPPORTED")
    assert found == [
        "http.client is imported at svc/main.py:1; its HTTP calls are not listed",
        "requests-toolbelt is a dependency of svc/requirements.txt (svc/requirements.txt:3); its HTTP calls are not "
        "listed",
        "urllib3 is a dependency of svc/requirements.txt (svc/requirements.txt:2); its HTTP calls are not listed"]
    assert not [issue for issue in out["code_inventory.json"]["scan"]["issues"]
                if issue["code"] == "FRAMEWORK_UNSUPPORTED"]


MODELS = '''import os

from sqlalchemy import Column, Integer, MetaData, Table, create_engine
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, declared_attr, sessionmaker
from sqlmodel import Field, SQLModel

engine = create_engine("postgresql+psycopg2://app:S3CR3T-ORM@main-db:5432/app")
reports = create_engine("postgresql://reports-db:5432/reports")
aengine = create_async_engine(os.environ["DATABASE_URL"])
SessionLocal = sessionmaker(bind=engine)
ReportSession = sessionmaker(reports)
AsyncLocal = async_sessionmaker(aengine, expire_on_commit=False)
metadata = MetaData(schema="billing")
invoices = Table("invoices", metadata, Column("id", Integer))


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"


class Admin(User):
    pass


class Employee(User):
    __tablename__ = "employees"


class Order(Base):
    __tablename__ = "orders"
    __table_args__ = {"schema": "shop"}


class Legacy(Base):
    __table__ = Table("legacy_items", Base.metadata, Column("id", Integer))


class Auto(DeclarativeBase):
    @declared_attr.directive
    def __tablename__(cls):
        return cls.__name__.lower()


class Widget(Auto):
    pass


class Hero(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
'''
ROUTES = '''from fastapi import Depends, FastAPI
from sqlalchemy import insert, select, text, update
from sqlalchemy.orm import Session

from app.models import (Admin, AsyncLocal, Employee, Hero, Legacy, Order, ReportSession, User, Widget, engine,
                        get_db, invoices)

app = FastAPI()


@app.get("/users/{uid}")
def read_user(uid: int, table: str, db: Session = Depends(get_db)):
    db.get(User, uid)
    db.execute(select(User).where(User.id == uid).join(Order))
    db.query(Admin).filter(Admin.id == uid).first()
    db.query(User).filter(User.id == uid).delete()
    db.query(User)
    db.add(Employee(name="x"))
    db.add_all([Order(), Order()])
    db.delete(Legacy())
    db.merge(Widget())
    db.execute(update(User).where(User.id == uid).values(active=False))
    db.execute(insert(invoices).values(id=1))
    with engine.connect() as conn:
        conn.execute(invoices.delete())
    db.execute(text(f"SELECT * FROM {table} WHERE id = :id"))


@app.get("/reports")
def reports_route():
    with ReportSession() as s:
        s.execute(text("SELECT id FROM monthly"))


@app.get("/heroes")
async def heroes():
    async with AsyncLocal() as session:
        await session.execute(select(Hero))
        session.execute(select(User))
'''


def test_sqlalchemy_orm_core_sessions_engines_and_table_names():
    # D-PG-02 dynamic SQL, D-PG-11 sessionmaker binding, several engines (D-PG-13 / 14), D-PG-20..27 ORM,
    # D-PG-30..35 table names, D-PG-40 Core Table
    analysis = _analyze({"app/__init__.py": "", "app/models.py": MODELS, "app/main.py": ROUTES},
                        "fastapi\nsqlalchemy\nsqlmodel\npsycopg2\n")
    path = "/users/{uid}"
    assert _accesses(analysis) == [
        ("get", "read", ["users"], "User", "main-db", path),
        ("execute", "read", ["users", "shop.orders"], "User", "main-db", path),
        ("query.first", "read", ["users"], "Admin", "main-db", path),
        ("query.delete", "write", ["users"], "User", "main-db", path),
        ("add", "write", ["employees", "users"], "Employee", "main-db", path),
        ("add_all", "write", ["shop.orders"], "Order", "main-db", path),
        ("delete", "write", ["legacy_items"], "Legacy", "main-db", path),
        ("merge", "write", ["widget"], "Widget", "main-db", path),
        ("execute", "write", ["users"], "User", "main-db", path),
        ("execute", "write", ["billing.invoices"], None, "main-db", path),
        ("execute", "write", ["billing.invoices"], None, "main-db", path),
        ("execute", "read", None, None, "main-db", path),
        ("execute", "read", ["monthly"], None, "reports-db", "/reports"),
        ("execute", "read", ["hero"], "Hero", None, "/heroes")]
    dynamic = [issue for issue in analysis.flow_issues if issue["code"] == "QUERY_UNRESOLVED"]
    assert dynamic == [{"code": "QUERY_UNRESOLVED", "at": "/edges/11/database",
                        "detail": "svc/app/main.py:26: SQL is built at run time: table"}]
    assert analysis.edges[-1]["database"]["technology"] == "sqlalchemy"
    assert "S3CR3T" not in repr(analysis.edges) + repr(analysis.nodes) + repr(analysis.flow_issues)


PSYCOPG = "import asyncpg\nimport psycopg\nfrom psycopg import sql\n" + APP + '''

@app.post("/copy")
async def copy_route(f):
    with psycopg.connect("host=pg dbname=app user=u password=S3CR3T-PSY") as conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("SELECT * FROM {} WHERE id = %s").format(sql.Identifier("users")), (1,))
            cur.copy_expert("COPY events TO STDOUT WITH CSV", f)
            with cur.copy("COPY events (a, b) FROM STDIN") as cp:
                pass
            cur.copy_from(f, "events")
    pool = await asyncpg.create_pool(dsn="postgresql://u:S3CR3T-APG@apg:5432/logs")
    await pool.copy_to_table("events", source=f, schema_name="audit")
'''


def test_psycopg_composition_and_copy():
    # D-PG-12 key=value conninfo, D-PG-52 COPY, D-PG-53 psycopg.sql, D-PG-61 asyncpg COPY
    analysis = _analyze({"main.py": PSYCOPG}, "fastapi\npsycopg\nasyncpg\n")
    assert _accesses(analysis) == [
        ("execute", "read", ["users"], None, "pg", "/copy"), ("copy_expert", "read", ["events"], None, "pg", "/copy"),
        ("copy", "write", ["events"], None, "pg", "/copy"), ("copy_from", "write", ["events"], None, "pg", "/copy"),
        ("copy_to_table", "write", ["audit.events"], None, "apg", "/copy")]
    assert "S3CR3T" not in repr(analysis.edges) + repr(analysis.nodes)


REDIS = "import redis\nimport redis.asyncio as aioredis\nfrom contextlib import asynccontextmanager\n" \
        "from fastapi import FastAPI, Request\n" + '''

pool = redis.ConnectionPool(host="cache", port=6380, db=2)
sync_r = redis.Redis(connection_pool=pool)
cluster = redis.cluster.RedisCluster(host="c1", port=7000)


@asynccontextmanager
async def lifespan(app):
    app.state.r = aioredis.from_url("redis://:S3CR3T-RL@cache:6379/0")
    yield


app = FastAPI(lifespan=lifespan)


@app.get("/r")
async def r(request: Request):
    ar = request.app.state.r
    await ar.get("k")
    await ar.set("k", "v", ex=60)
    await ar.set("k", "v", get=True)
    await ar.getdel("k")
    await ar.delete("k")
    await ar.publish("events", "S3CR3T-MESSAGE")
    await ar.getex("k", ex=5)
    ar.get("unawaited")
    async with ar.pipeline(transaction=True) as p:
        await p.set("a", 1).get("a").execute()
    pipe2 = ar.pipeline()
    pipe2.incr("never")
    ps = ar.pubsub()
    await ps.subscribe("events")
    await ar.execute_command("HSET", "h", "f", "v")
    await ar.eval("return 1", 0)


def work(pipe):
    pipe.lpush("q", 1)


@app.get("/s")
def s():
    sync_r.hgetall("h")
    pipe = sync_r.pipeline()
    pipe.incr("k").expire("k", 60)
    pipe.execute()
    sync_r.transaction(work, "k")
    cluster.get("x")
'''


def test_redis_commands_pipelines_transactions_pub_sub_pools_and_clusters():
    # D-RD-03 pool, D-RD-05 lifespan app.state, D-RD-10 command table, D-RD-11 set expiry, D-RD-20 pipeline,
    # D-RD-21 transaction(), D-RD-22 pub/sub, D-RD-23 cluster (address not read)
    analysis = _analyze({"main.py": REDIS}, "fastapi\nredis\n")
    rows = [(method, operation, host, entry) for method, operation, _, _, host, entry in _accesses(analysis)]
    assert rows == [
        ("get", "read", "cache", "/r"), ("set", "write", "cache", "/r"), ("set", "read_write", "cache", "/r"),
        ("getdel", "read_write", "cache", "/r"), ("delete", "write", "cache", "/r"),
        ("publish", "write", "cache", "/r"), ("getex", "read_write", "cache", "/r"),
        ("get", "read", "cache", "/r"), ("set", "write", "cache", "/r"), ("subscribe", "read", "cache", "/r"),
        ("execute_command", "write", "cache", "/r"), ("eval", None, "cache", "/r"),
        ("hgetall", "read", "cache", "/s"), ("expire", "write", "cache", "/s"), ("incr", "write", "cache", "/s"),
        ("lpush", "write", "cache", "/s"), ("get", "read", None, "/s")]
    types = {edge["database"]["execution"]["type_name"] for edge in analysis.edges}
    assert {"redis.asyncio.client.Pipeline", "redis.client.Pipeline", "redis.asyncio.client.PubSub"} <= types
    unresolved = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "DATABASE_UNRESOLVED"]
    line = REDIS.splitlines().index('    cluster.get("x")') + 1
    assert unresolved == [f"Database address of svc is not statically known at svc/main.py:{line}: Redis Cluster "
                          "addresses are not read"]
    assert "S3CR3T" not in repr(analysis.edges) + repr(analysis.nodes) + repr(analysis.flow_issues)


def test_a_redis_database_index_is_kept_as_the_name_like_node_js():
    # the label "0" is the shared bug filed apart; the index keeps the Mapper node id stable between scans
    analysis = _analyze({"main.py": REDIS}, "fastapi\nredis\n")
    redis_nodes = sorted((node_id, node["host"], node["port"], node["name"]) for node_id, node in analysis.nodes.items()
                         if node["kind"] == "database")
    assert redis_nodes == [("database_svc_redis_cache_0", "cache", 6379, "0"),
                           ("database_svc_redis_cache_2", "cache", 6380, "2")]


BACKGROUND = "import httpx\nfrom fastapi import BackgroundTasks, Depends\nfrom fastapi.responses import JSONResponse\n" \
             "from starlette.background import BackgroundTask\n" + APP + '''

async def notify():
    async with httpx.AsyncClient() as c:
        await c.post("http://notify:9000/n")


async def audit():
    async with httpx.AsyncClient() as c:
        await c.post("http://audit:9000/a")


def with_task(tasks: BackgroundTasks):
    tasks.add_task(notify)


@app.post("/x", dependencies=[Depends(with_task)])
async def x():
    return {}


@app.post("/y")
async def y():
    return JSONResponse({}, background=BackgroundTask(audit))


@app.post("/z")
async def z(_=Depends(with_task)):
    return {}
'''


def test_background_tasks_of_a_dependency_and_of_a_response_run_after_it():
    # F-BG-02 add_task in a dependency (decorator dependencies= and a parameter), F-BG-03 BackgroundTask(fn)
    analysis = _analyze({"main.py": BACKGROUND})
    found = {(call.url[0].text, call.entry_api["path"], call.after_response)
             for call in analysis.ir_ledger.calls.values()}
    assert found == {("http://notify:9000/n", "/x", True), ("http://audit:9000/a", "/y", True),
                     ("http://notify:9000/n", "/z", True)}


MIDDLEWARE = "import httpx\nimport requests\nfrom starlette.middleware.base import BaseHTTPMiddleware\n" + APP + '''

@app.middleware("http")
async def log_requests(request, call_next):
    async with httpx.AsyncClient() as c:
        await c.post("http://log:9000/l")
    return await call_next(request)


class Timing(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        requests.get("http://metrics:9000/m")
        return await call_next(request)


app.add_middleware(Timing)


@app.get("/one")
def one():
    return {}


@app.get("/two")
def two():
    return {}
'''


def test_calls_in_middleware_are_recorded_once_without_an_api():
    analysis = _analyze({"main.py": MIDDLEWARE})
    assert _calls(analysis) == {("POST", "http://log:9000/l", None), ("GET", "http://metrics:9000/m", None)}
    assert len(analysis.ir_ledger.calls) == 2


SECRET_ERROR = "connect postgresql://app:S3CR3T-DIAG@db:5432/x?password=S3CR3T-DIAG-Q failed; token=S3CR3T-DIAG-T"


def _raise(*args, **kwargs):
    raise ValueError(SECRET_ERROR)


def test_no_secret_of_any_new_path_reaches_the_output_or_the_log(on, caplog):
    # config file, code literal, Compose env, query params, Redis values: the whole scan's artifacts and log
    caplog.set_level("DEBUG")
    files = {"compose.yaml": "services:\n  svc:\n    build: ./svc\n    environment:\n"
                             "      UP: http://u:S3CR3T-COMPOSE@up:80/?token=S3CR3T-COMPOSE-Q\n"
                             "      DATABASE_URL: postgresql://app:S3CR3T-PGENV@pg:5432/app\n",
             "svc/requirements.txt": "fastapi\nhttpx\nsqlalchemy\nredis\naiohttp\n",
             "svc/main.py": VALUES, "svc/injected.py": INJECTED, "svc/redis_routes.py": REDIS, "svc/app/__init__.py": "", "svc/app/models.py": MODELS,
             "svc/app/main.py": ROUTES, "svc/psy.py": PSYCOPG, **CONFIGS}
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    assert out["code_flow.json"]["edges"]
    assert "S3CR3T" not in dump(out) and "S3CR3T" not in caplog.text


def test_no_secret_of_a_failing_call_site_reaches_the_diagnostics(on, monkeypatch, caplog):
    caplog.set_level("DEBUG")
    from sade_code_worker.scan.python import calls
    monkeypatch.setattr(calls, "_http", _raise)
    files = {"svc/requirements.txt": "fastapi\nhttpx\n", "svc/main.py": VALUES, **CONFIGS}
    out = scan_snapshot(snapshot(files), "scan-1")
    failures = [issue["detail"] for issue in out["code_flow.json"]["scan"]["issues"]
                if issue["code"] == "PYTHON_ANALYSIS_FAILED"]
    assert failures and all(detail.endswith("could not be analyzed: ValueError") for detail in failures)
    assert out["code_inventory.json"]["apis"]                     # the API stays; only its calls are partial
    assert "S3CR3T" not in dump(out) and "S3CR3T" not in caplog.text


def test_no_secret_of_a_failing_flow_analysis_reaches_the_diagnostics(on, monkeypatch, caplog):
    caplog.set_level("DEBUG")
    from sade_code_worker.scan import python as python_adapter
    monkeypatch.setattr(python_adapter, "flows", _raise)
    files = {"svc/requirements.txt": "fastapi\nhttpx\n", "svc/main.py": VALUES, **CONFIGS}
    out = scan_snapshot(snapshot(files), "scan-1")
    failures = [issue["detail"] for issue in out["code_flow.json"]["scan"]["issues"]
                if issue["code"] == "PYTHON_ANALYSIS_FAILED"]
    assert failures and "db:5432" in failures[0]
    assert "S3CR3T" not in dump(out) and "S3CR3T" not in caplog.text


SUBCLASS = "import httpx\nimport requests\n" + APP + '''

class ApiSession(requests.Session):
    def request(self, method, url, *args, **kwargs):
        return super().request(method, self.base + url, *args, **kwargs)


class Plain(requests.Session):
    pass


class Pinned(httpx.Client):
    pass


@app.get("/s")
def s():
    ApiSession().get("/users")
    Plain().post("http://plain.example/p")
    Pinned(base_url="http://pinned.example/v1").get("/x")
'''


def test_session_subclasses_follow_the_base_client_or_say_the_override(on):
    # H-PY-33: no override -> the base client's request; an override of request -> an unresolved URL, said
    analysis = _analyze({"main.py": SUBCLASS})
    assert _calls(analysis) >= {("POST", "http://plain.example/p", "/s"), ("GET", "http://pinned.example/v1/x", "/s")}
    custom = next(call for call in analysis.ir_ledger.calls.values() if call.method == "GET" and call.library == "requests")
    assert custom.status.state == "unresolved"
    assert "custom Session subclass: ApiSession.request" in custom.status.reason


LIBPQ = "import asyncpg\nimport psycopg2\n" + APP + '''

@app.get("/a")
async def a():
    conn = await asyncpg.connect()
    await conn.fetch("SELECT id FROM accounts")


@app.get("/b")
def b():
    psycopg2.connect("dbname=ledger").cursor().execute("SELECT id FROM entries")


@app.get("/c")
def c():
    psycopg2.connect(host="db", dbname="main").cursor().execute("SELECT 1 FROM t")
'''


def test_an_address_left_out_comes_from_the_libpq_environment(on):
    # D-PG-12 edge: PGHOST / PGPORT (5432) / PGDATABASE fill what the code leaves out; PGPASSWORD is never kept
    compose = {"compose.yaml": "services:\n  svc:\n    build: ./svc\n    environment:\n      PGHOST: pg\n"
                               "      PGDATABASE: app\n      PGUSER: u\n      PGPASSWORD: S3CR3T-PG\n"}
    analysis = _analyze({"main.py": LIBPQ}, "fastapi\nasyncpg\npsycopg2\n", compose)
    nodes = sorted((node["host"], node["port"], node["name"]) for node in analysis.nodes.values()
                   if node["kind"] == "database")
    assert nodes == [("db", None, "main"), ("pg", 5432, "app"), ("pg", 5432, "ledger")]
    assert "S3CR3T" not in str(analysis.nodes) + str(analysis.edges)
    unset = _analyze({"main.py": LIBPQ}, "fastapi\nasyncpg\npsycopg2\n")
    reasons = [issue["detail"] for issue in unset.flow_issues if issue["code"] == "DATABASE_UNRESOLVED"]
    assert len(reasons) == 2 and all("PGHOST, which is not set" in reason for reason in reasons)


ROUTER_DEPS = "import httpx\nimport logging\nfrom fastapi import APIRouter, Depends\n" + APP + '''
log = logging.getLogger(__name__)


def audit(email: str):
    httpx.post("http://audit.example/a")
    log.info(email)


router = APIRouter(dependencies=[Depends(audit), Depends(lambda: None)])


@router.get("/r")
def r():
    return {}


app.include_router(router)
'''


def test_router_dependencies_are_walked_and_the_rest_is_said(on):
    analysis = _analyze({"main.py": ROUTER_DEPS})
    assert ("POST", "http://audit.example/a", "/r") in _calls(analysis)
    assert any(issue["code"] == "CALL_TARGET_UNRESOLVED" and "GET /r" in issue["detail"] and "lambda" in issue["detail"]
               for issue in analysis.flow_issues)
    taint = analysis.apis[0]["code"]["privacy_taint"]
    assert taint["status"] == "partial" and "call_target_unresolved" in taint["unresolved"]
    assert any(finding["sink"]["kind"] == "log" for finding in taint["findings"])     # the query email reaches the log


SCHEDULED = "import asyncio\nimport anyio\nimport httpx\nimport requests\nfrom fastapi import BackgroundTasks\n" + APP + '''
client = httpx.AsyncClient()


@app.get("/t")
async def t(tasks: BackgroundTasks):
    asyncio.create_task(coro=client.get("http://kw.example/k"))
    await asyncio.to_thread(requests.get, "http://thread.example/t")
    async with anyio.create_task_group() as tg:
        tg.start_soon(client.post, "http://soon.example/s")
    tasks.add_task(client.put, "http://later.example/l")
    client.delete("http://never.example/n")


def main():
    asyncio.run(client.get("http://run.example/r"))
'''


def test_calls_run_without_await_are_recorded_and_dropped_coroutines_are_not(on):
    analysis = _analyze({"main.py": SCHEDULED})
    found = {(method, url) for method, url, _ in _calls(analysis)}
    assert {("GET", "http://kw.example/k"), ("GET", "http://thread.example/t"), ("POST", "http://soon.example/s"),
            ("PUT", "http://later.example/l")} <= found
    assert ("DELETE", "http://never.example/n") not in found
    later = next(call for call in analysis.ir_ledger.calls.values() if call.method == "PUT")
    assert later.after_response


def test_a_source_default_of_a_secret_variable_is_not_kept(on):
    # os.getenv / os.environ.get / BaseSettings / Field defaults are cleaned as a deployment value of that name is
    files = {"svc/requirements.txt": "fastapi\nhttpx\npydantic-settings\n", "svc/main.py": '''import os
import httpx
from fastapi import FastAPI
from pydantic import Field
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    hook_secret: str = "S3CR3T-SETTINGS-DEFAULT"
    api_token: str = Field(default="S3CR3T-FIELD-DEFAULT")
    stripe_secret: str = Field("S3CR3T-ALIAS-DEFAULT", alias="STRIPE_SK")

settings = Settings()
app = FastAPI()

@app.get("/a")
async def a():
    async with httpx.AsyncClient() as c:
        await c.get(f"https://hooks.example.com/bot{os.getenv('BOT_TOKEN', 'S3CR3T-GETENV-DEFAULT')}/send")
        await c.get("https://hooks.example.com/h/" + settings.hook_secret)
        await c.get("https://hooks.example.com/t/" + settings.api_token)
        await c.get("https://hooks.example.com/p/" + os.environ.get("DB_PASSWORD", "S3CR3T-ENVIRON-GET"))
        await c.get("https://hooks.example.com/s/" + settings.stripe_secret)
        await c.get("https://hooks.example.com/k/" + os.getenv("STRIPE_KEY", "S3CR3T-KEY-DEFAULT"))
        await c.get("https://hooks.example.com/m/" + os.getenv("MONKEY", "banana"))
'''}
    out = scan_snapshot(snapshot(files), "scan-1")
    validate_artifacts(out)
    assert len(out["code_flow.json"]["edges"]) == 7
    assert "S3CR3T" not in dump(out)
    # the facts too: a default is dropped when either the field name or the variable name says secret
    ledger = analyze_fastapi(files, analyze_compose(files)).ir_ledger
    defaults = {part.name: part.default for call in ledger.calls.values() for part in call.url
                if isinstance(part, EnvRef)}
    assert defaults == {"BOT_TOKEN": "REDACTED", "HOOK_SECRET": "REDACTED", "API_TOKEN": "REDACTED",
                        "DB_PASSWORD": "REDACTED", "STRIPE_SK": "REDACTED", "STRIPE_KEY": "REDACTED",
                        "MONKEY": "banana"}


def test_a_secret_joined_into_a_literal_is_cleaned_in_the_call_fact():
    analysis = _analyze({"main.py": "import httpx\n" + APP + '''
API_KEY = "S3CR3T-QUERY-CONST"
PW = "S3CR3T-USERINFO-CONST"

@app.get("/a")
async def a():
    async with httpx.AsyncClient() as c:
        await c.get(f"https://api.example.com/v1/items?api_key={API_KEY}")
        await c.get("https://bob:" + PW + "@api2.example.com/v1/items")
        await c.get("https://api3.example.com/v1/items?token={}".format(API_KEY))
'''}, "fastapi\nhttpx\n")
    assert sorted(repr(call.url) for call in analysis.ir_ledger.calls.values()) == [
        "[Literal(text='https://api.example.com/v1/items?api_key=REDACTED')]",
        "[Literal(text='https://api2.example.com/v1/items')]",
        "[Literal(text='https://api3.example.com/v1/items?token=REDACTED')]"]
    assert "S3CR3T" not in repr(analysis.ir_ledger)


def test_sql_on_an_object_not_shown_to_be_a_database_client_is_said_not_recorded():
    analysis = _analyze({"main.py": '''import sqlite3
import asyncpg
from fastapi import FastAPI
from sqlalchemy import create_engine

engine = create_engine("postgresql://db:5432/orders")
local = sqlite3.connect("cache.db")
app = FastAPI()

@app.get("/a")
def a():
    local.execute("SELECT * FROM users")
    return 1

@app.get("/b")
async def b(conn: asyncpg.Connection):
    await conn.fetch("SELECT * FROM orders")
'''}, "fastapi\nsqlalchemy\nasyncpg\n")
    # /a: not a database access; /b: a PostgreSQL connection whose creation is not known is not the only engine
    assert _accesses(analysis) == [("fetch", "read", ["orders"], None, None, "/b")]
    said = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "DATABASE_UNRESOLVED"]
    assert any("statement on local, which is not shown to be a database client" in item for item in said)
    assert any("the project's only engine (svc/main.py:6) is not shown to be the one it uses" in item for item in said)


def test_settings_env_names_follow_the_prefix_and_the_alias():
    # H-PY-66: env_prefix on the field name; alias / validation_alias / v1 env= replace it without the prefix
    compose = {"compose.yaml": "services:\n  svc:\n    build: ./svc\n    environment:\n"
                               "      SHOP_PAY_URL: http://pay:8000\n      LEDGER_ENDPOINT: http://ledger:8000\n"
                               "      OLD_URL: http://old:8000\n"}
    analysis = _analyze({"main.py": "import httpx\n" + '''from fastapi import FastAPI
import pydantic
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SHOP_")
    pay_url: str = "http://stub:8000"
    ledger_url: str = Field("http://stub:8000", alias="LEDGER_ENDPOINT")
    any_url: str = Field("http://stub:8000", validation_alias=AliasChoices("A_URL", "B_URL"))

class Old(pydantic.BaseSettings):
    legacy: str = Field("http://stub:8000", env="OLD_URL")
    class Config:
        env_prefix = "LEG_"

settings = Settings()
old = Old()
app = FastAPI()

@app.get("/x")
async def x():
    async with httpx.AsyncClient() as c:
        await c.post(settings.pay_url + "/charge")
        await c.post(settings.ledger_url + "/entries")
        await c.post(settings.any_url + "/any")
        await c.post(old.legacy + "/legacy")
'''}, "fastapi\nhttpx\npydantic-settings\n", compose)
    assert _calls(analysis) == {("POST", "http://pay:8000/charge", "/x"), ("POST", "http://ledger:8000/entries", "/x"),
                                ("POST", None, "/x"), ("POST", "http://old:8000/legacy", "/x")}
    unknown = [call.status.reason for call in analysis.ir_ledger.calls.values() if call.status.state == "unresolved"]
    assert unknown == ["the environment variable of any_url is not static: validation_alias=AliasChoices(\"A_URL\", "
                       "\"B_URL\")"]


def test_a_value_reassigned_is_not_known():
    analysis = _analyze({"main.py": "import httpx\n" + '''from fastapi import FastAPI

BASE = "http://other:8000"
BASE = "http://other:8000/v2"
SAME = "http://same:8000"
SAME = "http://same:8000"
app = FastAPI()

def f(path):
    return "/v2" + path

@app.get("/a")
async def a():
    url = "http://other:8000/orders"
    url += "/all"
    async with httpx.AsyncClient() as c:
        await c.get(url)
        await c.get(BASE + "/orders")
        await c.get(SAME + "/same")
    async with httpx.AsyncClient(base_url="http://other:8000") as d:
        await d.get(f("/orders"))
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", None, "/a"), ("GET", "http://same:8000/same", "/a")}
    reasons = sorted(call.status.reason for call in analysis.ir_ledger.calls.values()
                     if call.status.state == "unresolved")
    assert reasons == ["BASE is assigned more than once in svc/main.py", "url is reassigned",
                       "value of a call to f is not static"]


STARTUP = '''import httpx
from fastapi import APIRouter
router = APIRouter()
client = None

async def startup():
    global client
    client = httpx.AsyncClient(base_url="http://{host}:8000")

@router.get("/{host}")
async def h():
    return (await client.get("/items")).json()
'''


def test_startup_globals_are_per_module_and_read_through_a_module_attribute():
    analysis = _analyze({"app/__init__.py": "", "app/a.py": STARTUP.format(host="orders"),
                         "app/b.py": STARTUP.format(host="billing"), "app/main.py": '''from fastapi import FastAPI
from app import a, b
app = FastAPI(on_startup=[a.startup, b.startup])
app.include_router(a.router)
app.include_router(b.router)

@app.get("/c")
async def c():
    return (await b.client.get("/items")).json()
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", "http://orders:8000/items", "/orders"),
                                ("GET", "http://billing:8000/items", "/billing"),
                                ("GET", "http://billing:8000/items", "/c")}


def test_a_shutdown_hook_resetting_a_startup_global_to_none_keeps_the_call():
    analysis = _analyze({"main.py": STARTUP.format(host="orders") + '''
async def shutdown():
    global client
    await client.aclose()
    client = None

from fastapi import FastAPI
app = FastAPI(on_startup=[startup], on_shutdown=[shutdown])
app.include_router(router)
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", "http://orders:8000/items", "/orders")}
    assert not [issue for issue in analysis.flow_issues if issue["code"] == "CALL_TARGET_UNRESOLVED"]


def test_a_provider_returning_different_clients_is_not_guessed():
    analysis = _analyze({"main.py": "import httpx\n" + '''from fastapi import Depends, FastAPI
app = FastAPI()

def regional(region: str):
    if region == "eu":
        return httpx.AsyncClient(base_url="http://eu:8000")
    return httpx.AsyncClient(base_url="http://us:8000")

def nested():
    def inner():
        return httpx.AsyncClient(base_url="http://inner:8000")
    return httpx.AsyncClient(base_url="http://one:8000")

@app.get("/a")
async def a(client: httpx.AsyncClient = Depends(regional), one: httpx.AsyncClient = Depends(nested)):
    await client.get("/items")
    await one.get("/items")
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", "http://one:8000/items", "/a")}
    said = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "CALL_TARGET_UNRESOLVED"]
    assert said == ["regional at svc/main.py:5 returns different clients (lines 7, 8); calls through it are not "
                    "listed"]


def test_a_host_named_auth_keeps_its_port_and_path():
    analysis = _analyze({"main.py": "import httpx\n" + APP + '''HOST = "auth"

@app.get("/a")
async def a():
    async with httpx.AsyncClient() as c:
        await c.get(f"http://{HOST}:8000/verify")
        await c.get("http://auth:8000/verify")
        await c.get("http://token:" + "8000/verify#frag")
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", "http://auth:8000/verify", "/a"), ("GET", "http://token:8000/verify", "/a")}


def test_statements_after_a_comment_and_statements_not_read_are_kept():
    analysis = _analyze({"main.py": '''import asyncpg
from fastapi import FastAPI
app = FastAPI()

@app.post("/a")
async def a():
    conn = await asyncpg.connect("postgresql://db:5432/orders")
    await conn.execute("/* audit */ INSERT INTO audit_log(kind) VALUES ('a')")
    await conn.execute("""-- note
        UPDATE plain SET kind = 'b'""")
    await conn.execute("CALL archive_orders()")
''' + "".join(f'    await conn.execute("{control}")\n' for control in (
        "SET search_path TO app", "BEGIN", "LISTEN order_events", "COMMIT", "SAVEPOINT s", "SHOW x", "ROLLBACK",
        "NOTIFY ch", "LOCK TABLE t", "VACUUM", "ANALYZE t")) + '''
    await conn.execute("CREATE TABLE IF NOT EXISTS audit (id int)")
    await conn.execute("ALTER TABLE audit ADD COLUMN at int")
    await conn.execute("DROP TABLE old_audit")
'''}, "fastapi\nasyncpg\n")
    # D-PG-01: control statements make no record; DDL is recorded as the shared SQL reading gives it
    assert _accesses(analysis) == [("execute", "write", ["audit_log"], None, "db", "/a"),
                                   ("execute", "write", ["plain"], None, "db", "/a"),
                                   ("execute", None, None, None, "db", "/a"),
                                   ("execute", "write", ["audit"], None, "db", "/a"),
                                   ("execute", "write", ["audit"], None, "db", "/a"),
                                   ("execute", "write", ["old_audit"], None, "db", "/a")]
    said = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "QUERY_UNRESOLVED"]
    assert said == ["svc/main.py:11: statement CALL is not read; its operation and tables are not known"]


def test_params_as_pairs_are_read_and_params_not_read_are_said():
    analysis = _analyze({"main.py": "import httpx\n" + APP + '''
@app.get("/a")
def a(extra: dict):
    httpx.get("https://api.example.com/x", params=[("page", 1), ("q", "all")])
    httpx.get("https://api.example.com/y", params=extra)
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("GET", "https://api.example.com/x?page=1&q=all", "/a"),
                                ("GET", "https://api.example.com/y", "/a")}
    partial = [call.status.reason for call in analysis.ir_ledger.calls.values() if call.status.state == "partial"]
    assert partial == ["params= at svc/main.py:9 is not a literal dict or list of pairs; its query keys are not "
                       "listed"]


def test_a_bare_depends_runs_the_annotated_class_init():
    analysis = _analyze({"main.py": "import httpx\n" + '''from fastapi import Depends, FastAPI
app = FastAPI()

class Audit:
    def __init__(self):
        httpx.post("http://audit.example/log")

@app.get("/a")
def a(audit: Audit = Depends()):
    return 1
'''}, "fastapi\nhttpx\n")
    assert _calls(analysis) == {("POST", "http://audit.example/log", "/a")}


ITEM_MODELS = '''from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
class Base(DeclarativeBase):
    pass
class Item(Base):
    __tablename__ = "items"
    id: Mapped[int] = mapped_column(primary_key=True)
'''


def test_library_names_from_submodules_and_aliases_are_the_library_s():
    # clients_db.md E-10: redis.asyncio.client.Redis is redis.asyncio.Redis; an aliased class is the class
    analysis = _analyze({"main.py": '''import os
from httpx import AsyncClient as C
from redis.asyncio.client import Redis
from psycopg_pool import ConnectionPool
from fastapi import FastAPI
app = FastAPI()
pool = ConnectionPool("postgresql://db:5432/shop")

@app.get("/ping")
async def ping():
    await Redis.from_url(os.environ["CACHE_URL"]).ping()
    async with C(base_url="http://orders:8000") as c:
        await c.get("/items")
    with pool.connection() as conn:
        conn.execute("SELECT * FROM items")
'''}, "fastapi\nhttpx\nredis\npsycopg\npsycopg_pool\n")
    assert _calls(analysis) == {("GET", "http://orders:8000/items", "/ping")}
    assert _accesses(analysis) == [("ping", None, [], None, None, "/ping"),
                                   ("execute", "read", ["items"], None, "db", "/ping")]


def test_receivers_by_annotation_bound_method_dependencies_and_factories():
    # E-9 (b): an annotation naming a client class is that client (X | None too, a container's argument is not);
    # Depends(provider.get_svc) runs the method with its object; Api.session() gives what the classmethod returns
    analysis = _analyze({"main.py": '''from contextvars import ContextVar
import aiohttp
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Depends, FastAPI
from models import Item
app = FastAPI()
cache: ContextVar[Redis] = ContextVar("cache")

async def open_db():
    yield None

async def first(db: AsyncSession | None, q):
    return (await db.scalars(q)).first()

class Store:
    def __init__(self, kind, db: AsyncSession):
        self.kind, self.db = kind, db
    async def first(self, q):
        return (await self.db.scalars(q)).first()

class Svc:
    def __init__(self, store):
        self.store = store

class Provider:
    def get_svc(self, s: AsyncSession = Depends(open_db)):
        return Svc(store=Store(Item, db=s))

class Api:
    @classmethod
    def session(cls):
        return aiohttp.ClientSession()

provider = Provider()

@app.get("/first")
async def by_function(session=None):
    await cache.get().get("k")
    return await first(session, select(Item))

@app.get("/svc")
async def by_service(service: Svc = Depends(provider.get_svc)):
    return await service.store.first(select(Item))

@app.get("/f")
async def by_factory(method: str):
    async with Api.session() as session:
        async with session.request(method, "http://orders:8000/items") as r:
            return await r.json()
''', "models.py": ITEM_MODELS}, "fastapi\nsqlalchemy\naiohttp\nredis\n")
    assert sorted(_accesses(analysis), key=str) == [("scalars", "read", ["items"], "Item", None, "/first"),
                                                    ("scalars", "read", ["items"], "Item", None, "/svc")]
    assert _calls(analysis) == {(None, "http://orders:8000/items", "/f")}


def test_calls_no_route_reaches_are_recorded_without_an_api():
    # C-02: a function no route reaches; E-9 (d): a partial-made object is not followed from the route, its method
    # is recorded without an API; test files are not walked; a lifespan-state client's base
    # joins a relative path with a request value (H-PY-82)
    analysis = _analyze({"main.py": '''import os
from contextlib import asynccontextmanager
from functools import partial
import aiohttp
from redis.asyncio.client import Redis
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Depends, FastAPI, Request

@asynccontextmanager
async def lifespan(app):
    await Redis.from_url("redis://cache:6379/0").ping()
    async with aiohttp.ClientSession(base_url="http://orders:8000/api/") as s:
        yield {"orders": s}

app = FastAPI(lifespan=lifespan)

async def open_db():
    yield None

class Store:
    def __init__(self, kind, db: AsyncSession):
        self.kind, self.db = kind, db
    async def first(self, q):
        return (await self.db.scalars(q)).first()

ItemStore = partial(Store, "item")

@app.get("/o/{i}")
async def o(request: Request, i: int, s: AsyncSession = Depends(open_db)):
    await ItemStore(db=s).first(i)
    async with request.state.orders.get(f"rel/{i}") as r:
        return await r.json()

async def nightly():
    await Redis.from_url(os.environ["CACHE_URL"]).delete("k")
''', "test_main.py": '''from redis import Redis
def test_x():
    Redis.from_url("redis://cache:6379/0").set("k", 1)
'''}, "fastapi\naiohttp\nredis\nsqlalchemy\n")
    assert _calls(analysis) == {("GET", "http://orders:8000/api/rel/{i}", "/o/{i}")}
    # C-04: the ping lifespan sends is recorded without an API and said to run at startup
    assert sorted(_accesses(analysis), key=str) == [("delete", "write", [], None, None, None),
                                                    ("ping", None, [], None, "cache", None),
                                                    ("scalars", None, None, None, None, None)]
    unconfirmed = [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "ENTRY_API_UNRESOLVED"]
    assert unconfirmed == ["No API path confirmed for call at svc/main.py:11: it runs at application startup or "
                           "shutdown (lifespan or a startup / shutdown hook), not in a request",
                           "No API path confirmed for call at svc/main.py:24",
                           "No API path confirmed for call at svc/main.py:35"]



LIFESPAN = '''import os
from contextlib import asynccontextmanager
import httpx
from fastapi import FastAPI
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from models import Item

engine = create_async_engine("postgresql+asyncpg://db:5432/app")
FOO_URL = os.environ["FOO_URL"]

async def warm(client):
    await client.get("/warm")

@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.connect() as conn:
        await conn.execute(text("SELECT count(*) FROM items"))
    app.state.http = httpx.AsyncClient(base_url=os.getenv("FOO_URL", "http://foo:9000"))
    await app.state.http.get("/alive")
    await warm(app.state.http)
    yield

app = FastAPI(lifespan=lifespan)

class Repo:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def latest_n(self, limit: int | None):
        q = select(Item).order_by(Item.id.desc())
        if limit is not None:
            q = q.limit(limit)
        res = await self.session.execute(q)
        return res.scalars().all()

@app.post("/items")
async def add(n: int):
    async with httpx.AsyncClient() as c:
        await c.post(f"{FOO_URL}/items", json={"n": n})
    return await Repo(AsyncSession(engine)).latest_n(n)
'''

LIFESPAN_MODELS = '''from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

class Base(DeclarativeBase):
    pass

class Item(Base):
    __tablename__ = "items"
    id: Mapped[int] = mapped_column(primary_key=True)
'''


def test_lifespan_sends_a_reassigned_select_and_an_env_base_path():
    # C-04 / C-02 (fix_patterns misc-14): what lifespan and a helper it calls send is recorded without an API, the DB
    # one said to run at startup; misc-15 (D-PG-20): q = q.limit(n) keeps read items; misc-16 (H-PY-63): the path
    # after an environment base the deployment does not set is kept
    analysis = _analyze({"main.py": LIFESPAN, "models.py": LIFESPAN_MODELS},
                        requirements="fastapi\nhttpx\nsqlalchemy\nasyncpg\n")
    ledger = analysis.ir_ledger
    sent = sorted((call.location.line, call.method, request_path(call, call_url(call, ledger.settings(call.service))[0]),
                   (call.entry_api or {}).get("path")) for call in ledger.calls.values())
    assert sent == [(13, "GET", "/warm", None), (20, "GET", "/alive", None), (40, "POST", "/items", "/items")]
    assert sorted(_accesses(analysis), key=str) == sorted([
        ("execute", "read", ["items"], "Item", "db", "/items"), ("execute", "read", ["items"], None, "db", None)], key=str)
    assert [issue["detail"] for issue in analysis.flow_issues if issue["code"] == "ENTRY_API_UNRESOLVED"] == [
        "No API path confirmed for call at svc/main.py:18: it runs at application startup or shutdown (lifespan or a "
        "startup / shutdown hook), not in a request"]
    assert not [issue for issue in analysis.flow_issues if issue["code"] == "QUERY_UNRESOLVED"]


def test_a_reassigned_statement_that_joins_or_differs_by_branch_is_not_guessed():
    analysis = _analyze({"main.py": '''from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from models import Item, Other

app = FastAPI()

@app.get("/health")
def health():
    return {}

async def joined(s: AsyncSession, k: bool):
    q = select(Item)
    if k:
        q = q.join(Other)
    await s.execute(q)

async def either(s: AsyncSession, k: bool):
    q = select(Item)
    if k:
        q = select(Other)
    await s.execute(q)
''', "models.py": LIFESPAN_MODELS + '''

class Other(Base):
    __tablename__ = "others"
    id: Mapped[int] = mapped_column(primary_key=True)
'''}, requirements="fastapi\nsqlalchemy\nasyncpg\n")
    assert [row[1:3] for row in _accesses(analysis)] == [(None, None), (None, None)]



def test_a_statement_name_rebound_by_a_loop_unpacking_walrus_or_with_is_not_guessed():
    analysis = _analyze({"main.py": '''from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from models import Item

app = FastAPI()

@app.get("/health")
def health():
    return {}

async def looped(s: AsyncSession, extra):
    q = select(Item)
    for q in extra:
        await s.execute(q)

async def unpacked(s: AsyncSession, build):
    q, n = build(), 1
    if n:
        q = select(Item)
    await s.execute(q)

async def walrus(s: AsyncSession, build):
    q = select(Item)
    if (q := build()):
        pass
    await s.execute(q)

async def within(s: AsyncSession, build):
    q = select(Item)
    with build() as q:
        await s.execute(q)
''', "models.py": LIFESPAN_MODELS}, requirements="fastapi\nsqlalchemy\nasyncpg\n")
    assert [row[1:3] for row in _accesses(analysis)] == [(None, None)] * 4



def test_a_call_in_a_generic_crud_base_class_method_is_attributed_to_every_api_reaching_it():
    # clients_db.md C-02 (as Node.js does): obj.method() on an object of a project subclass runs the base class's
    # method, self.<attr> set by the base __init__ included; the model's table is not resolved (Node.js gives none)
    analysis = _analyze({"main.py": '''import crud
from fastapi import FastAPI

app = FastAPI()

@app.get("/customers/{id}")
async def read_customer(id: int):
    return await crud.customer.get(id=id)

@app.post("/shelves")
async def add_shelf(body: dict):
    await crud.customer.get(id=1)
    return await crud.shelf.create(obj_in=body)
''', "crud.py": '''import os
from typing import Generic, TypeVar
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from models import Customer, Shelf

Session = async_sessionmaker(create_async_engine(os.environ["DATABASE_URL"]))
ModelT = TypeVar("ModelT")

class CRUDBase(Generic[ModelT]):
    def __init__(self, model):
        self.model = model
        self.engine = create_async_engine(os.environ["DATABASE_URL"])

    async def get(self, *, id):
        async with AsyncSession(self.engine) as session:
            return (await session.execute(select(self.model).where(self.model.id == id))).scalar_one_or_none()

    async def create(self, *, obj_in):
        async with Session() as session:
            session.add(self.model(**obj_in))
            await session.commit()

class CRUDCustomer(CRUDBase[Customer]): ...
customer = CRUDCustomer(Customer)
shelf = CRUDBase(Shelf)
''', "models.py": LIFESPAN_MODELS}, requirements="fastapi\nsqlalchemy\nasyncpg\n")
    rows = sorted((row[0], row[1], row[5]) for row in _accesses(analysis))
    assert rows == [("add", "write", "/shelves"), ("execute", "read", "/customers/{id}"),
                    ("execute", "read", "/shelves")]


def test_an_inherited_method_follows_python_method_order_and_a_base_class_cycle_ends():
    # C-02: Store(Left, Right) with Left(Base), Right(Base) runs Right.save (C3 order Store, Left, Right, Base), not
    # Base.save; classes deriving from each other end the walk without an access
    analysis = _analyze({"main.py": '''import store
from fastapi import FastAPI

app = FastAPI()

@app.post("/save")
async def save():
    return await store.store.save()

@app.get("/loop")
async def loop():
    return await store.loop.save()
''', "store.py": '''import os
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from models import Customer

engine = create_async_engine(os.environ["DATABASE_URL"])

class Base:
    async def save(self):
        async with AsyncSession(engine) as session:
            session.add(Customer())

class Left(Base): ...

class Right(Base):
    async def save(self):
        async with AsyncSession(engine) as session:
            return await session.execute(select(Customer))

class Store(Left, Right): ...

class Ping(Pong): ...

class Pong(Ping): ...

store = Store()
loop = Ping()
''', "models.py": LIFESPAN_MODELS}, requirements="fastapi\nsqlalchemy\nasyncpg\n")
    rows = sorted((row[0], row[1], row[5]) for row in _accesses(analysis))
    assert [row for row in rows if row[2]] == [("execute", "read", "/save")]    # Base.save is reached by no API
