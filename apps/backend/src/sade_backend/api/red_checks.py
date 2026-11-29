"""Run one registered access-policy example for an explicitly selected role."""
from hmac import compare_digest
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from sade_backend.services import akto_dast, red_checks

router = APIRouter(prefix="/red-checks", tags=["red-checks"])
fixture = APIRouter(include_in_schema=False)
NO_STORE = {"Cache-Control": "no-store"}


class CatalogItem(BaseModel):
    id: str
    label: str
    label_en: str


class TestRole(CatalogItem):
    expected: str
    expected_en: str


class TestScenario(CatalogItem):
    category: Literal["authentication", "authorization"]
    roles: list[TestRole]


class TestAPI(BaseModel):
    id: str
    method: Literal["GET"]
    path: str
    service: str
    scenarios: list[TestScenario]


class TestEnvironment(CatalogItem):
    apis: list[TestAPI]


class RedCheckCatalog(BaseModel):
    environments: list[TestEnvironment]


class RedCheckRun(BaseModel):
    id: UUID
    environment_id: str
    api_id: str
    scenario_id: str
    role_id: str
    environment: str
    environment_en: str
    service: str | None = None
    method: Literal["GET"]
    path: str
    scenario: str
    scenario_en: str
    role: str
    role_en: str
    expected_access: red_checks.Access
    expected: str
    expected_en: str
    observed: str
    observed_en: str
    observation: Literal["fixture_returned", "login_required", "forbidden", "conflicting_evidence",
                         "unknown_response", "unreachable", "credential_unavailable", "interrupted"]
    status_code: int | None
    verdict: red_checks.Verdict
    checked_at: datetime


class RedCheckHistory(BaseModel):
    items: list[RedCheckRun]
    total: int


@router.get("/catalog", response_model=RedCheckCatalog)
def list_contracts(response: Response):
    response.headers.update(NO_STORE)
    return red_checks.catalog()


@router.get("/akto/catalog", include_in_schema=False)
def list_akto_templates(response: Response):
    response.headers.update(NO_STORE)
    return akto_dast.catalog()


@router.post("/akto/runs", include_in_schema=False)
def run_akto_template(body: akto_dast.AktoRunInput, response: Response):
    response.headers.update(NO_STORE)
    return akto_dast.run(body)


@router.get("/akto/runs", include_in_schema=False)
def list_akto_runs(response: Response, limit: Annotated[int, Query(ge=1, le=100)] = 20):
    response.headers.update(NO_STORE)
    return akto_dast.list_runs(limit)


@router.get("/akto/runs/{run_id}", include_in_schema=False)
def get_akto_run(run_id: UUID, response: Response):
    response.headers.update(NO_STORE)
    return akto_dast.get_run(run_id)


@router.post("/runs", response_model=RedCheckRun)
def run_contract(body: red_checks.RunInput, response: Response):
    response.headers.update(NO_STORE)
    return red_checks.run_check(body)


@router.get("/runs", response_model=RedCheckHistory)
def list_runs(response: Response, limit: Annotated[int, Query(ge=1, le=100)] = 20,
              offset: Annotated[int, Query(ge=0, le=2147483647)] = 0,
              verdict: red_checks.Verdict | None = None,
              service: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
              method: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
              path: Annotated[str | None, Query(min_length=1, max_length=8192)] = None):
    response.headers.update(NO_STORE)
    return red_checks.list_runs(limit, offset, verdict, service, method, path)


@router.get("/runs/{run_id}", response_model=RedCheckRun)
def get_run(run_id: UUID, response: Response):
    response.headers.update(NO_STORE)
    return red_checks.get_run(run_id)


@fixture.get("/internal/red-fixture/orders/sample")
async def sample_order(request: Request):
    """Small synthetic order service, independent of the check's expected outcome."""
    credential = request.headers.get("Authorization", "").encode()
    if compare_digest(credential, ("Bearer " + red_checks.demo_token("member-a")).encode()):
        return JSONResponse({"fixture_id": "sample-order-a"}, headers=NO_STORE)
    if compare_digest(credential, ("Bearer " + red_checks.demo_token("member-b")).encode()):
        return JSONResponse({"error": "forbidden"}, status_code=403, headers=NO_STORE)
    return JSONResponse({"error": "login_required"}, status_code=401, headers=NO_STORE)
