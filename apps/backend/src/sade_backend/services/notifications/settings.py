"""Versioned notification settings; encrypted credentials stay inside the server."""

import json

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from sade_common.secrets import decrypt, encrypt
from sade_backend.notification_models import NotificationSettingsView, parse_members
from sade_backend.problems import ProblemException
from .registry import CHANNELS


def read(conn, *, lock=False):
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM ops.notification_settings WHERE singleton" + (" FOR UPDATE" if lock else "")).fetchone()


def channels(conn):
    with conn.cursor(row_factory=dict_row) as cur:
        return {row['channel']: row for row in cur.execute("SELECT * FROM ops.notification_channels").fetchall()}


def has_recipients(members, channel):
    return any(member.get('enabled', True) and member.get('destinations', {}).get(channel, {}).get('enabled', True)
               and channel in member.get('destinations', {}) for member in (members or {}).get('users', {}).values())


def public(conn):
    row, connections = read(conn), channels(conn)
    members = row['members'] or {'users': {}, 'teams': {}}
    return NotificationSettingsView(
        version=row['version'], enabled=row['enabled'], members_filename=row['members_filename'],
        member_count=len(members['users']),
        enabled_member_count=sum(member.get('enabled', True) and any(d.get('enabled', True)
            for d in member.get('destinations', {}).values()) for member in members['users'].values()),
        team_count=len(members.get('teams', {})), updated_at=row['updated_at'], dashboard_url=row['dashboard_url'],
        channels={name: {'label': adapter.label, 'enabled': connections.get(name, {}).get('enabled', False),
                         'has_credentials': connections.get(name, {}).get('credentials_ciphertext') is not None}
                  for name, adapter in CHANNELS.items()},
    )


def credentials(channel, ciphertext):
    value = decrypt(bytes(ciphertext))
    try:
        result = json.loads(value)
    except json.JSONDecodeError:
        # Existing Slack installations encrypted the token directly, before channel-neutral settings existed.
        result = CHANNELS[channel].decode_legacy_credentials(value)
    CHANNELS[channel].validate_credentials(result)
    return result


def update(conn, body):
    parsed = None
    if body.members_json is not None:
        try:
            parsed = parse_members(body.members_json).model_dump()
        except ValueError as error:
            raise ProblemException(422, str(error)) from None
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ('sade.result.run.latest',))
    row = read(conn, lock=True)
    if row['version'] != body.base_version:
        raise ProblemException(409, '알림 설정이 변경됐습니다. 새로고침한 뒤 저장해 주세요.')
    members = parsed if parsed is not None else row['members']
    connections = channels(conn)
    for name, change in body.channels.items():
        previous = connections.get(name, {})
        ciphertext = previous.get('credentials_ciphertext')
        if change.credentials is not None:
            values = {key: value.get_secret_value().strip() for key, value in change.credentials.items()}
            try:
                CHANNELS[name].validate_credentials(values)
            except ValueError as error:
                raise ProblemException(422, str(error)) from None
            ciphertext = encrypt(json.dumps(values, separators=(',', ':')))
        if change.enabled and ciphertext is None:
            raise ProblemException(422, '메신저를 활성화하려면 연결 정보를 등록해 주세요.')
        connections[name] = {**previous, 'enabled': change.enabled, 'credentials_ciphertext': ciphertext}
    active = [name for name, connection in connections.items() if connection['enabled'] and name in CHANNELS]
    if body.enabled and (not active or any(not has_recipients(members, name) for name in active)):
        raise ProblemException(422, '자동 알림을 사용하려면 메신저 연결과 알림을 받을 담당자 매핑을 등록해 주세요.')
    filename = (body.members_filename.replace('\\', '/').split('/')[-1]
                if parsed is not None else row['members_filename'])
    conn.execute("""UPDATE ops.notification_settings SET version=version+1,
        generation=generation + CASE WHEN NOT enabled AND %s THEN 1 ELSE 0 END,
        enabled=%s, members=%s, members_filename=%s, dashboard_url=%s, updated_at=now() WHERE singleton""",
        (body.enabled, body.enabled, Jsonb(members) if members is not None else None, filename,
         body.dashboard_url if body.dashboard_url is not None else row['dashboard_url']))
    for name in body.channels:
        connection = connections[name]
        conn.execute("""INSERT INTO ops.notification_channels(channel, enabled, credentials_ciphertext)
            VALUES (%s,%s,%s) ON CONFLICT(channel) DO UPDATE SET version=ops.notification_channels.version+1,
            generation=ops.notification_channels.generation + CASE WHEN NOT ops.notification_channels.enabled AND EXCLUDED.enabled THEN 1 ELSE 0 END,
            enabled=EXCLUDED.enabled, credentials_ciphertext=EXCLUDED.credentials_ciphertext""",
            (name, connection['enabled'], connection['credentials_ciphertext']))
    return public(conn)
