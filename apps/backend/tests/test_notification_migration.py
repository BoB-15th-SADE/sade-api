"""Upgrade an existing Slack installation without losing encrypted secrets or delivery identities."""

import json
from pathlib import Path

from cryptography.fernet import Fernet
from psycopg.types.json import Jsonb

from sade_common import jobs
from sade_common.secrets import encrypt
from sade_backend.services.notifications import settings


def test_existing_slack_installation_upgrades_with_settings_queue_and_success_history_intact(conn, monkeypatch):
    monkeypatch.setenv('SADE_SECRET_KEY', Fernet.generate_key().decode())
    migrations = Path(__file__).resolve().parents[3] / 'db/postgres/migrations'
    upgrade = migrations / '202612132200_notification_channels.sql'
    with conn.transaction(force_rollback=True):
        conn.execute('DROP SCHEMA staging, result, ops CASCADE')
        for path in sorted(migrations.glob('*.sql')):
            if path.name < upgrade.name:
                conn.execute(path.read_text())
        ciphertext = encrypt('xoxb-existing-test-token')
        members = {'users': {'developer-a': {'slack_user_id': 'U012ABC3456', 'enabled': True}}, 'teams': {}}
        conn.execute("""UPDATE ops.slack_settings SET version=7,enabled=true,generation=3,
            token_ciphertext=%s,members=%s,members_filename='private.json',dashboard_url='https://sade.internal'""",
            (ciphertext, Jsonb(members)))
        job = jobs.enqueue(conn, 'slack_p1', {'run_id': 'old-run', 'api_key': 'old-api', 'generation': 3},
                           created_by='test', dedupe_key='slack-p1:old-run:hash')
        conn.execute("""INSERT INTO ops.slack_deliveries(job_id,slack_user_id,channel_id,message_ts,sent_at)
            VALUES (%s,'U012ABC3456','D012ABC3456','123.456',now())""", (job,))
        conn.execute(upgrade.read_text())
        view = settings.public(conn)
        assert view.version == 7 and view.enabled and view.channels['slack'].has_credentials
        assert view.member_count == 1 and view.members_filename == 'private.json'
        assert settings.read(conn)['members']['schema_version'] == 2
        connection = settings.channels(conn)['slack']
        assert bytes(connection['credentials_ciphertext']) == ciphertext
        assert settings.credentials('slack', ciphertext) == {'bot_token': 'xoxb-existing-test-token'}
        kind, payload, dedupe = conn.execute('SELECT kind,payload,dedupe_key FROM ops.jobs WHERE id=%s', (job,)).fetchone()
        assert kind == 'notification_p1' and dedupe == 'notification-p1:old-run:hash:slack'
        assert payload['channel'] == 'slack' and payload['generation'] == 3 and payload['channel_generation'] == 0
        delivery = conn.execute('SELECT channel,recipient_id,conversation_id,external_message_id,sent_at FROM ops.notification_deliveries WHERE job_id=%s', (job,)).fetchone()
        assert delivery[:4] == ('slack', 'U012ABC3456', 'D012ABC3456', '123.456') and delivery[4] is not None
