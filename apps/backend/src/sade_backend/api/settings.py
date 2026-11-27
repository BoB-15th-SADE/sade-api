"""Settings API: GET, PATCH /settings (api.md 3-2장)."""

from fastapi import APIRouter, Response

from sade_backend import db, problems
from sade_backend.models import Settings, SettingsPatch, SettingsSaved
from sade_backend.problems import ProblemException
from sade_backend.services import settings

router = APIRouter(tags=["settings"])


@router.get("/settings", response_model=Settings)
def get_settings() -> Settings:
    """Current settings: internal networks, partner IPs and the mapping exception rules."""
    with db.connection() as conn:
        return Settings.model_validate(settings.current(conn))


@router.patch("/settings", response_model=SettingsSaved, responses={202: {"model": SettingsSaved}, **problems.responses(409, 422)})
def patch_settings(body: SettingsPatch, response: Response) -> SettingsSaved:
    """Replace the fields sent, as a new version. `base_version` must be current, else 409.

    A new version queues a `mapping` job in the same transaction: 202, `job_id` and `Location: /api/v1/jobs/{job_id}`.
    Saving again before the job starts adds no second job (dedupe `mapping:main`). `/status` reports
    `results_stale: true` until that mapping has made a run with this version.
    Only `base_version` sent: 200 with the current settings and `job_id` null, no new version.
    """
    try:
        with db.connection() as conn:
            new = settings.update(conn, body.base_version, body.changes())
    except settings.VersionConflict as e:
        detail = (
            f"base_version {e.base_version} is not the current version {e.current}"
            if e.current is not None
            else f"another change from base_version {e.base_version} was saved first"
        )
        raise ProblemException(
            409, detail, errors=[{"loc": ["body", "base_version"], "msg": detail}]
        ) from None
    if new["job_id"]:
        response.status_code = 202
        response.headers["Location"] = f"/api/v1/jobs/{new['job_id']}"
    return SettingsSaved.model_validate(new)
