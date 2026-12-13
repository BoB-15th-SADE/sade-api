"""Slack connection preferences; saving does not contact Slack or send a DM."""

from fastapi import APIRouter, Response

from sade_backend import db, problems
from sade_backend.services import slack_settings
from sade_backend.slack_models import SlackSettingsInput, SlackSettingsView

router = APIRouter(prefix="/slack", tags=["slack"])


@router.get("/settings", response_model=SlackSettingsView, deprecated=True)
def get_settings(response: Response):
    response.headers["Cache-Control"] = "no-store"
    with db.connection() as conn:
        return slack_settings.public(conn)


@router.put("/settings", response_model=SlackSettingsView, deprecated=True, responses=problems.responses(409, 422))
def put_settings(body: SlackSettingsInput, response: Response):
    response.headers["Cache-Control"] = "no-store"
    with db.connection() as conn:
        return slack_settings.update(conn, body)
