"""A second in-memory adapter proves the P1 pipeline and settings have no Slack dependency."""

import json
from dataclasses import asdict

import pytest
from cryptography.fernet import Fernet
from psycopg.types.json import Jsonb

from sade_backend.notification_models import parse_members
from sade_backend.services.notifications import registry, settings, worker
from sade_backend.services.notifications.channels.base import DeliveryError
from sade_backend.services.notifications.models import DeliveryResult
from sade_common.secrets import encrypt
from .test_notifications import MEMBERS, Slack, notices, publish


class OtherChannel:
    name = 'other'
    label = 'Other test messenger'

    def validate_recipient(self, user_id):
        if not user_id.startswith('person-'):
            raise ValueError('Invalid test recipient')

    def validate_credentials(self, credentials):
        if credentials != {'key': 'other-test-key'}:
            raise ValueError('Invalid test credentials')

    def create_sender(self, credentials):
        self.validate_credentials(credentials)
        raise AssertionError('Tests inject the transport explicitly')


@pytest.fixture
def other_channel(monkeypatch):
    monkeypatch.setitem(registry.CHANNELS, 'other', OtherChannel())


def test_members_accept_version_two_and_convert_old_slack_documents():
    old = {'users': {'@Dev': {'slack_user_id': 'U012ABC3456'}}, 'teams': {}}
    parsed = parse_members(json.dumps(old))
    assert parsed.schema_version == 2
    assert parsed.users['dev'].destinations['slack'].user_id == 'U012ABC3456'
    assert parse_members(parsed.model_dump_json()) == parsed


def test_one_person_can_have_distinct_destinations_and_per_channel_preferences(other_channel):
    parsed = parse_members(json.dumps({'schema_version': 2, 'users': {'dev': {
        'destinations': {'slack': {'user_id': 'U012ABC3456'},
                         'other': {'user_id': 'person-dev', 'enabled': False}}}}}))
    assert parsed.users['dev'].destinations['other'].enabled is False


@pytest.mark.parametrize('document', [
    {'schema_version': 3, 'users': {}},
    {'schema_version': 2, 'users': {'dev': {'destinations': {'unknown': {'user_id': 'person-dev'}}}}},
    {'schema_version': 2, 'users': {'dev': {'destinations': {'slack': {'user_id': '@display'}}}}},
    {'users': {'dev': {'slack_user_id': 'U012ABC3456', 'token': 'PRIVATE-DO-NOT-ECHO'}}},
])
def test_unknown_versions_channels_and_credential_files_are_rejected_without_echo(document):
    with pytest.raises(ValueError) as error:
        parse_members(json.dumps(document))
    assert 'PRIVATE-DO-NOT-ECHO' not in str(error.value)


def test_channel_failures_retry_independently_and_do_not_repeat_successful_slack_deliveries(notices, other_channel):
    conn = notices
    members = json.loads(json.dumps(MEMBERS))
    members['users']['alice']['destinations']['other'] = {'user_id': 'person-alice', 'enabled': True}
    conn.execute('UPDATE ops.notification_settings SET members=%s', (Jsonb(members),))
    conn.execute("""INSERT INTO ops.notification_channels(channel,enabled,credentials_ciphertext)
        VALUES ('other',true,%s)""", (encrypt('{"key":"other-test-key"}'),))
    run, queued = publish(conn)
    assert len(queued) == 2
    slack, other_calls = Slack(), []

    class OtherSender:
        def send(self, recipient, content, *, delivery_id, conversation_id=None):
            other_calls.append((recipient, asdict(content), delivery_id))
            if len(other_calls) == 1:
                raise DeliveryError('other_temporary_failure', retryable=True)
            return DeliveryResult('other-thread', 'other-message')

        def close(self):
            pass

    def factory(channel, credentials):
        if channel == 'slack':
            return slack.sender(channel, credentials)
        assert channel == 'other' and credentials == {'key': 'other-test-key'}
        return OtherSender()

    for _ in range(2):
        worker.process_one(conn, sender_factory=factory)
    assert len([call for path, call in slack.calls if path.endswith('chat.postMessage')]) == 2
    assert len(other_calls) == 1
    recipient, message, delivery_id = other_calls[0]
    assert recipient.user_id == 'person-alice'
    assert message['title'] == '[담당 API 점검 요청]' and 'blocks' not in message
    assert message['reasons'] and message['actions'] and run in message['detail_url']
    conn.execute("UPDATE ops.jobs SET run_after=now() WHERE kind='notification_p1' AND status='queued'")
    assert worker.process_one(conn, sender_factory=factory) == 'sent'
    assert other_calls[1][2] == delivery_id
    assert len([call for path, call in slack.calls if path.endswith('chat.postMessage')]) == 2
    assert conn.execute('SELECT count(*) FROM ops.notification_deliveries WHERE sent_at IS NOT NULL').fetchone()[0] == 3


def test_reenabled_channel_does_not_send_an_earlier_period_job(notices):
    conn = notices
    publish(conn)
    conn.execute("UPDATE ops.notification_channels SET generation=generation+1 WHERE channel='slack'")
    assert worker.process_one(conn, sender_factory=lambda *_: pytest.fail('stale channel must not send')) == 'skipped'


def test_generic_settings_api_encrypts_credentials_accepts_old_mapping_and_exposes_only_supported_channels(conn, client, monkeypatch):
    monkeypatch.setenv('SADE_SECRET_KEY', Fernet.generate_key().decode())
    conn.execute("UPDATE ops.notification_settings SET enabled=false,version=0,members=NULL")
    conn.execute("UPDATE ops.notification_channels SET enabled=false,credentials_ciphertext=NULL")
    document = {'users': {'dev': {'slack_user_id': 'U012ABC3456'}}}
    response = client.put('/api/v1/notifications/settings', json={
        'base_version': 0, 'enabled': True, 'members_json': json.dumps(document), 'members_filename': 'old.json',
        'channels': {'slack': {'enabled': True, 'credentials': {'bot_token': 'xoxb-secret-test'}}},
        'dashboard_url': 'https://sade.internal',
    })
    assert response.status_code == 200, response.text
    view = response.json()
    assert view['channels'] == {'slack': {'label': 'Slack', 'enabled': True, 'has_credentials': True}}
    assert 'xoxb-secret-test' not in response.text and 'ciphertext' not in response.text
    assert response.headers['Cache-Control'] == 'no-store'
    row = settings.read(conn)
    assert row['members']['schema_version'] == 2
    old = settings.channels(conn)['slack']['credentials_ciphertext']
    second = client.put('/api/v1/notifications/settings', json={
        'base_version': view['version'], 'enabled': False, 'channels': {'slack': {'enabled': True}}})
    assert second.status_code == 200 and settings.channels(conn)['slack']['credentials_ciphertext'] == old
    assert client.put('/api/v1/notifications/settings', json={'base_version': 0, 'enabled': False}).status_code == 409


@pytest.mark.parametrize('channels', [
    {'unimplemented': {'enabled': False, 'credentials': {'key': 'PRIVATE-DO-NOT-ECHO'}}},
    {'slack': {'enabled': False, 'credentials': {'bot_token': 'PRIVATE-DO-NOT-ECHO'}}},
    {'slack': {'enabled': False, 'credentials': {'unexpected': 'PRIVATE-DO-NOT-ECHO'}}},
])
def test_invalid_generic_channel_settings_are_atomic_and_do_not_echo_credentials(conn, client, channels):
    version = settings.read(conn)['version']
    before = settings.channels(conn)['slack']['credentials_ciphertext']
    response = client.put('/api/v1/notifications/settings', json={
        'base_version': version, 'enabled': False, 'channels': channels})
    assert response.status_code == 422
    assert 'PRIVATE-DO-NOT-ECHO' not in response.text
    assert settings.read(conn)['version'] == version
    assert settings.channels(conn)['slack']['credentials_ciphertext'] == before
