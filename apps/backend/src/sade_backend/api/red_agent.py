"""Red Agent: model proposals for fields the Data Types rules missed (services/red_agent.py)."""

from fastapi import APIRouter, Response

from sade_backend import db, problems
from sade_backend.api.results import RUN_HEADER, RunIdQuery, _run_or_404
from sade_backend.services import framework_checks, red_agent

router = APIRouter(prefix="/red-agent", tags=["red-agent"])


def _run(conn, run_id):
    run = _run_or_404(conn, run_id)
    if run is None:
        raise problems.ProblemException(404, "No completed run yet")
    return run


@router.post("/missed-fields", response_model=red_agent.MissedFields, responses=problems.responses(404, 409, 422, 429, 503))
def missed_fields(response: Response, run_id: RunIdQuery = None) -> red_agent.MissedFields:
    """Fields no Data Types rule marked that the model reads as a sensitive type. Nothing is saved."""
    with db.connection() as conn:
        run = _run(conn, run_id)
        apis = framework_checks.load_apis(conn, run.run_id)
        response.headers[RUN_HEADER] = run.run_id
        return red_agent.missed_fields(conn, apis)
