"""Notification configuration; saving settings never sends messages."""

from fastapi import APIRouter, Response

from sade_backend import db, problems
from sade_backend.notification_models import NotificationSettingsInput, NotificationSettingsView
from sade_backend.services.notifications import settings

router = APIRouter(prefix='/notifications', tags=['notifications'])


@router.get('/settings', response_model=NotificationSettingsView)
def get_settings(response: Response):
    response.headers['Cache-Control'] = 'no-store'
    with db.connection() as conn:
        return settings.public(conn)


@router.put('/settings', response_model=NotificationSettingsView, responses=problems.responses(409, 422))
def put_settings(body: NotificationSettingsInput, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    with db.connection() as conn:
        return settings.update(conn, body)
