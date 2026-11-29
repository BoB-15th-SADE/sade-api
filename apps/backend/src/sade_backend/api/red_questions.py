from uuid import UUID

from fastapi import APIRouter, Response

from sade_backend import problems
from sade_backend.services import red_checks, red_explain


router = APIRouter(prefix="/red-checks", tags=["red-checks"])


@router.post("/runs/{run_id}/questions", response_model=red_explain.Reply,
             responses=problems.responses(404, 409, 422))
def ask(run_id: UUID, body: red_explain.Question, response: Response) -> red_explain.Reply:
    """Answer a question using the server's saved result for this run."""
    response.headers["Cache-Control"] = "no-store"
    return red_explain.explain(red_checks.get_run(run_id), body)
