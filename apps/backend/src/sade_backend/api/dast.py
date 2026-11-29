"""DAST API: the bundled Akto templates run on one inventory API at an allowed QA address (services/akto_dast)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Response

from sade_backend import problems
from sade_backend.services import akto_dast

router = APIRouter(prefix="/dast", tags=["dast"])
NO_STORE = {"Cache-Control": "no-store"}


@router.get("/templates", response_model=list[akto_dast.DastTemplate])
def list_templates() -> list[akto_dast.DastTemplate]:
    """Every bundled template, with the reason it cannot run when it cannot."""
    return akto_dast.templates()


@router.get("/origins", response_model=akto_dast.DastOrigins)
def list_origins(response: Response) -> akto_dast.DastOrigins:
    """Addresses runs may send to, from SADE_DAST_ALLOWED_ORIGINS. Empty: DAST is off."""
    response.headers.update(NO_STORE)
    return akto_dast.origins()


@router.post("/runs", response_model=akto_dast.DastRun, responses=problems.responses(404, 409, 422, 429))
def start_run(body: akto_dast.DastRunInput, response: Response) -> akto_dast.DastRun:
    """Send the API's GET and the selected templates' requests, then return the verdicts. Takes up to a minute."""
    response.headers.update(NO_STORE)
    return akto_dast.run(body)


@router.get("/runs", response_model=akto_dast.DastRuns, responses=problems.responses(422))
def list_runs(response: Response,
              api_ref: Annotated[str | None, Query(min_length=1, max_length=4000)] = None,
              limit: Annotated[int, Query(ge=1, le=100)] = 20) -> akto_dast.DastRuns:
    """Recent runs, newest first; only one API's with api_ref."""
    response.headers.update(NO_STORE)
    return akto_dast.list_runs(api_ref, limit)


@router.get("/runs/{run_id}", response_model=akto_dast.DastRun, responses=problems.responses(404))
def get_run(run_id: UUID, response: Response) -> akto_dast.DastRun:
    response.headers.update(NO_STORE)
    return akto_dast.get_run(run_id)
