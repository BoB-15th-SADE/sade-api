"""Compatibility facade for the previous Slack settings endpoint."""

from sade_backend.notification_models import NotificationChannelInput, NotificationSettingsInput
from sade_backend.slack_models import SlackSettingsView
from .notifications import settings


def public(conn):
    view = settings.public(conn)
    slack = view.channels['slack']
    row = settings.read(conn)
    members = row['members'] or {'users': {}}
    return SlackSettingsView(
        version=view.version, enabled=view.enabled and slack.enabled, has_token=slack.has_credentials,
        members_filename=view.members_filename, member_count=view.member_count,
        enabled_member_count=sum(user.get('enabled', True) and user.get('destinations', {}).get('slack', {}).get('enabled', True)
            and 'slack' in user.get('destinations', {}) for user in members['users'].values()),
        team_count=view.team_count, updated_at=view.updated_at, dashboard_url=view.dashboard_url,
    )


def update(conn, body):
    other_active = any(name != 'slack' and connection['enabled'] for name, connection in settings.channels(conn).items())
    global_enabled = body.enabled or (settings.read(conn)['enabled'] and other_active)
    settings.update(conn, NotificationSettingsInput(
        base_version=body.base_version, enabled=global_enabled,
        channels={'slack': NotificationChannelInput(enabled=body.enabled,
            credentials={'bot_token': body.bot_token} if body.bot_token else None)},
        members_json=body.members_json, members_filename=body.members_filename, dashboard_url=body.dashboard_url,
    ))
    return public(conn)
