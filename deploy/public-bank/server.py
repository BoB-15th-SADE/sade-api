"""Public demo entry point. Native SADE reads are backed by isolated stores; chat has no management tools."""
from collections import Counter
from contextlib import asynccontextmanager
import json
import re
import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from sade_backend import api_ref as refs
from native_reads import READS, register, run_chat_context
from snapshot import public_id
from public_chat import Chat, Question
from snapshot import PRIMARY, COMPARE

PREFIX = "/api/v1/demo"
REPOSITORY = "https://github.com/BoB-15th-SADE/sade-api"
SUMMARY = ("id","service","method","path","domain","priority","sources","access_scope","calls","summary")


def require_run(run):
    if run != PRIMARY:
        raise HTTPException(404, "분석을 찾을 수 없습니다.")


def create_app(snapshot_path=None, static_dir=None, chat=None):
    @asynccontextmanager
    async def lifespan(app):
        data = json.loads(Path(snapshot_path or os.environ["SADE_DEMO_SNAPSHOT"]).read_bytes())
        records = data["records"]
        indexed = {row["id"]:row for row in records}
        if (data["run_id"] != PRIMARY or len(indexed) != 1054 or len(records) != len(indexed)
                or len({(r["service"],r["method"],r["path"]) for r in records}) != len(records)):
            raise ValueError("Invalid public bank snapshot")
        app.state.data = data
        app.state.apis = indexed
        app.state.chat = chat or Chat()
        yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def public_only(request, call_next):
        path = request.url.path
        if request.method not in ("GET","HEAD") and not (request.method == "POST" and path == PREFIX+"/chat"):
            message = "공개 데모에서는 변경을 적용할 수 없습니다. SADE GitHub에서 직접 실행해 보세요."
            return JSONResponse({"detail": message, "error": message, "code": "demo_read_only",
                                 "repository": REPOSITORY},
                                status_code=403, headers={"X-SADE-Demo": "read-only", "Cache-Control": "no-store"})
        if path.startswith("/api/") and not path.startswith(PREFIX+"/") and not READS.fullmatch(path):
            return JSONResponse({"detail":"공개된 조회 경로가 아닙니다."}, status_code=403)
        response = await call_next(request)
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def api(ident):
        row = app.state.apis.get(ident)
        if row is None:
            raise HTTPException(404, "API를 찾을 수 없습니다.")
        return row

    def overview_data():
        data = app.state.data
        rows = data["records"]
        counts = Counter(r["priority"] or "unassessed" for r in rows)
        return dict(run_id=PRIMARY,data_version=data["data_version"],total=len(rows),cases=data["cases"],ledger_api_id=data["ledger_api_id"],
                    domains=Counter(r["domain"] for r in rows),services=sorted({r["service"] for r in rows}),
                    priorities={p:counts[p] for p in ("P1","P2","P3","P4","P5","unassessed")},
                    sources=Counter(s for r in rows for s in r["sources"]),
                    chat_configured=bool(app.state.chat.token))

    @app.get(PREFIX+"/repository")
    def repository():
        return RedirectResponse(REPOSITORY)

    @app.get(PREFIX+"/overview")
    def overview(run_id: str = PRIMARY):
        require_run(run_id)
        return overview_data()

    @app.get(PREFIX+"/inventory")
    def inventory(run_id: str = PRIMARY, q: str = Query("",max_length=200),
                  priority: str = "", service: str = "", domain: str = "", access_scope: str = "",
                  source: str = "", sort: Literal["path","priority","calls","service"] = "priority",
                  order: Literal["asc","desc"] = "asc", page: int = Query(1,ge=1),
                  page_size: int = Query(25,ge=1,le=100)):
        require_run(run_id)
        term = q.strip().casefold()
        rows = [r for r in app.state.data["records"]
                if (not priority or (r["priority"] or "unassessed") in priority.split(","))
                and (not service or r["service"] == service) and (not domain or r["domain"] == domain)
                and (not access_scope or r["access_scope"].casefold() in access_scope.casefold().split(","))
                and (not source or source in r["sources"])
                and (not term or term in " ".join((r["method"],r["path"],r["service"],r["summary"])).casefold())]
        rows.sort(key=lambda r:(r["path"], r["method"], r["service"]))
        known = [r for r in rows if r[sort] is not None]
        known.sort(key=lambda r:r[sort], reverse=order == "desc")
        rows = known + [r for r in rows if r[sort] is None]
        start = (page - 1) * page_size
        return dict(run_id=PRIMARY,total=len(rows),page=page,page_size=page_size,
                    items=[{k:r[k] for k in SUMMARY} for r in rows[start:start+page_size]])

    @app.get(PREFIX+"/cases")
    def cases(run_id: str = PRIMARY):
        require_run(run_id)
        return {"run_id":PRIMARY,"items":app.state.data["cases"]}

    @app.get(PREFIX+"/deployments")
    def deployment_comparison(run_id: str = COMPARE):
        if run_id != COMPARE:
            raise HTTPException(404)
        items = []
        for ident, receipts in app.state.data["comparison"].items():
            row = api(ident)
            items.extend(dict(receipt,api_id=ident,method=row["method"],path=row["path"]) for receipt in receipts)
        return dict(run_id=COMPARE,items=items)

    @app.get(PREFIX+"/flows")
    def flows(run_id: str = PRIMARY, api_id: str | None = None, trace_id: str | None = None):
        require_run(run_id)
        data = app.state.data
        edges = data["edges"] if api_id is None else api(api_id)["edges"]
        traces = [t for t in data["traces"] if api_id is None or t["api_id"]==api_id]
        if trace_id:
            trace = next((t for t in traces if t["id"] == trace_id),None)
            if trace is None:
                raise HTTPException(404,"이 API의 trace를 찾을 수 없습니다.")
            traces = [trace]
        ids = {e[k] for e in edges for k in ("from","to")}
        ids.update(e[k] for t in traces for e in t["edges"] for k in ("from","to"))
        if api_id:
            ids.add("svc:"+api(api_id)["service"])
        return {"run_id":PRIMARY,"edges":edges,"traces":traces,
                "nodes":[n for n in data["nodes"] if n["id"] in ids]}

    @app.get(PREFIX+"/apis/{ident}")
    def detail(ident: str, run_id: str = PRIMARY):
        require_run(run_id)
        row = api(ident)
        path_key = re.sub(r"\{[^/{}]*\}", "{}", row["path"])
        key = f'{row["service"]}:{row["method"]}:{path_key}'
        return {**{k:v for k,v in row.items() if k!="edges"}, "run_id":PRIMARY, "api_ref":refs.encode(key),
                "flow":flows(run_id,ident)}

    @app.get(PREFIX+"/connect")
    def connect(run_id: str = PRIMARY):
        require_run(run_id)
        counts = overview_data()["sources"]
        names = {"code":"CodeScan", "spec":"OpenAPI 명세", "log":"게이트웨이·서비스 요청 로그"}
        return dict(run_id=PRIMARY,items=[dict(title=title,description=f"{counts.get(src,0):,}개 API에서 확인")
                                         for src,title in names.items()])

    @app.get(PREFIX+"/rules")
    def rules(run_id: str = PRIMARY):
        require_run(run_id)
        versions = sorted({r["rule_version"] for r in app.state.data["records"] if r["rule_version"]})
        return dict(run_id=PRIMARY,items=[dict(title=v,description="분석에 고정된 관리 우선순위 규칙") for v in versions])

    @app.post(PREFIX+"/chat")
    async def ask(request: Request):
        if request.headers.get("content-type","").split(";")[0].strip() != "application/json":
            raise HTTPException(415,"JSON 요청이 필요합니다.")
        buf = bytearray()
        async for chunk in request.stream():
            if len(buf)+len(chunk) > 32000:
                raise HTTPException(413,"질문이 너무 깁니다.")
            buf.extend(chunk)
        try:
            question = Question.model_validate_json(bytes(buf))
        except ValidationError:
            raise HTTPException(422, "질문 또는 대화 형식을 확인해 주세요.") from None
        if os.getenv("SADE_DATABASE_URL") and (question.api_ref or question.check_id or question.run_id != PRIMARY):
            from starlette.concurrency import run_in_threadpool
            async def grounded():
                return await run_in_threadpool(run_chat_context, question.run_id, question.api_ref, question.check_id)
            return await app.state.chat.answer(question, grounded, request.client.host if request.client else "local")
        require_run(question.run_id)
        facts = overview_data()
        def public_facts(ident):
            row = detail(ident)
            item = {k:row[k] for k in (*SUMMARY,"reasons","assessments","deployments","missing","scope_evidence")}
            item["fields"] = row["fields"][:40]
            item["flow"] = row["flow"]
            return item
        selected = question.api_id
        if question.api_ref:
            try:
                selected = public_id(refs.decode(question.api_ref))
            except ValueError:
                raise HTTPException(422, "API 참조 형식을 확인해 주세요.") from None
        if selected:
            facts["selected_api"] = public_facts(selected)
        else:
            facts["representative_apis"] = [public_facts(c["api_id"]) for c in facts["cases"]]
        return await app.state.chat.answer(question,facts,request.client.host if request.client else "local")

    register(app)

    assets = static_dir or os.getenv("SADE_DEMO_UI")
    if assets:
        app.mount("/", StaticFiles(directory=assets,html=True), name="dashboard")
    return app
