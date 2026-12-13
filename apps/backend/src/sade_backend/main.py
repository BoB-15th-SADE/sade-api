import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

import psycopg
from fastapi import FastAPI, HTTPException, Request, Response

from sade_backend import code_scan_auth, db, problems
from sade_backend.api import ai, assessment_evidence, logs, policy, red_agent, results, settings, sensitive, slack, notifications
from sade_backend.services import log_daily
from sade_backend.services.notifications import worker as notification_worker
from sade_common import settings as common_settings
from sade_backend.code_sources import router as code_router
from sade_common import db as common_db
from sade_common import secrets

API_PREFIX = "/api/v1"

log = logging.getLogger("sade_backend")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    try:
        secrets.check_key()
    except secrets.SecretKeyError as exc:
        log.error("%s. Saving or reading connection tokens and model keys will fail.", exc)
    try:
        logs.apply_schema()
    except (OSError, RuntimeError, KeyError, psycopg.Error) as exc:
        log.error("could not bring the log tables up to date: %s", exc)
    try:
        log_daily.ensure(common_settings.load())
    except (OSError, RuntimeError, KeyError) as exc:
        log.error("could not create the daily API rollup: %s", exc)
    try:
        logs.apply_saved_mapping()
    except (OSError, RuntimeError) as exc:
        log.error("could not write the vector mapping transform: %s", exc)
    try:
        logs.apply_saved_lines()
    except (OSError, RuntimeError) as exc:
        log.error("could not write the vector transform of uploaded lines: %s", exc)
    try:
        days = logs.apply_retention()
        log.info("sade.logs retention: %s days", days)
    except (OSError, RuntimeError, KeyError) as exc:
        log.error("could not apply the sade.logs retention: %s", exc)
    try:
        daily_days = log_daily.apply_retention(common_settings.load())
        log.info("sade.log_api_daily retention: %s days", daily_days)
    except (OSError, RuntimeError, KeyError) as exc:
        log.error("could not apply the daily API rollup retention: %s", exc)
    try:
        logs.apply_saved_sources()
    except (OSError, RuntimeError, psycopg.Error) as exc:
        log.error("could not write the syslog/kafka source files: %s", exc)
    notifier = notification_worker.start()
    try:
        yield
    finally:
        if notifier:
            stop, thread = notifier
            stop.set()
            await asyncio.to_thread(thread.join, 25)
        db.close_pool()


app = FastAPI(
    title="SADE backend",
    version="1",
    openapi_url=f"{API_PREFIX}/openapi.json",
    docs_url=f"{API_PREFIX}/docs",
    swagger_ui_oauth2_redirect_url=f"{API_PREFIX}/docs/oauth2-redirect",
    redoc_url=None,
    lifespan=lifespan,
)
problems.install(app)
app.include_router(results.router, prefix=API_PREFIX)
app.include_router(ai.router, prefix=API_PREFIX)
app.include_router(red_agent.router, prefix=API_PREFIX)
app.include_router(assessment_evidence.router, prefix=API_PREFIX)
app.include_router(settings.router, prefix=API_PREFIX)
app.include_router(slack.router, prefix=API_PREFIX)
app.include_router(notifications.router, prefix=API_PREFIX)
app.include_router(policy.router, prefix=API_PREFIX)
app.include_router(logs.inputs, prefix=API_PREFIX)
app.include_router(logs.router)
app.include_router(logs.internal)
app.include_router(code_router)
app.include_router(sensitive.router)


@app.get("/api/health", include_in_schema=False)
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/v1/health")
def health_v1() -> dict:
    return health()


@app.get("/api/v1/jobs/{job_id}", responses=problems.responses(401, 503), openapi_extra={"security": [{}]})
def get_job(job_id: UUID, request: Request, response: Response, credentials: code_scan_auth.Credentials):
    with common_db.connect() as conn:
        row = conn.execute("""SELECT id,kind,status,stage,progress,error,created_at,
            started_at,finished_at,result_ref FROM ops.jobs WHERE id=%s""", (job_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Job not found")
    if row[1] == "code_scan":
        code_scan_auth.require_access(request, response, credentials)
    keys = ("job_id", "kind", "status", "stage", "progress", "error", "created_at",
            "started_at", "finished_at", "result_ref")
    return dict(zip(keys, row))
