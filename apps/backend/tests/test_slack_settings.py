"""Slack preferences: bounded mapping uploads, encrypted tokens and versioned saves."""

import json

import pytest
from cryptography.fernet import Fernet

from sade_backend.notification_models import parse_members
from sade_common.secrets import decrypt

MAPPING = {"users": {"developer-a": {"slack_user_id": "U012ABC3456", "enabled": True}},
           "teams": {"my-org/backend": ["developer-a"]}}
TOKEN = "xoxb-test-only-not-a-real-token"


def test_mapping_normalizes_github_handles_and_checks_team_members():
    mapping = parse_members(json.dumps({"users": {"@Developer-A": MAPPING["users"]["developer-a"]},
                                      "teams": {"@My-Org/Backend": ["@Developer-A", "developer-a"]}}))
    assert list(mapping.users) == ["developer-a"]
    assert mapping.teams == {"my-org/backend": ["developer-a"]}


@pytest.mark.parametrize("text", [
    '{"users":',
    '{"users":{},"users":{}}',
    json.dumps({"users": {}}),
    json.dumps({"users": {"dev": {"slack_user_id": "@display-name"}}}),
    json.dumps({"users": {"dev": {"slack_user_id": "U012ABC3456", "enabled": "false"}}}),
    json.dumps({**MAPPING, "bot_token": TOKEN}),
    json.dumps({**MAPPING, "teams": {"my-org/backend": ["not-registered"]}}),
    json.dumps({**MAPPING, "users": {"dev": MAPPING["users"]["developer-a"], "@DEV": MAPPING["users"]["developer-a"]}}),
    ' ' * 262145,
    '[' * 1500,
])
def test_invalid_mapping_is_rejected_without_echoing_input(text):
    with pytest.raises(ValueError) as error:
        parse_members(text)
    assert TOKEN not in str(error.value)


@pytest.fixture
def slack_settings(conn, client, monkeypatch):
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    conn.execute("UPDATE ops.notification_settings SET version=0, enabled=false, members=NULL, members_filename='', updated_at=NULL")
    conn.execute("UPDATE ops.notification_channels SET enabled=false, credentials_ciphertext=NULL WHERE channel='slack'")
    yield client
    conn.execute("UPDATE ops.notification_settings SET enabled=false, members=NULL, members_filename=''")
    conn.execute("UPDATE ops.notification_channels SET enabled=false, credentials_ciphertext=NULL WHERE channel='slack'")


def save(client, **changes):
    return client.put('/api/v1/slack/settings', json={"base_version": 0, "enabled": False, **changes})


def test_settings_roundtrip_encrypts_token_and_preserves_it_when_omitted(conn, slack_settings):
    client = slack_settings
    before = client.get('/api/v1/slack/settings')
    assert before.json()["has_token"] is False
    assert before.headers['Cache-Control'] == 'no-store'
    first = save(client, bot_token=TOKEN, members_json=json.dumps(MAPPING), members_filename='C:\\config\\members.json', enabled=True)
    assert first.status_code == 200, first.text
    public = first.json()
    assert public['version'] == 1 and public['enabled'] and public['has_token']
    assert (public['member_count'], public['enabled_member_count'], public['team_count']) == (1, 1, 1)
    assert public['members_filename'] == 'members.json'
    assert TOKEN not in first.text and 'ciphertext' not in first.text and 'bot_token' not in first.text
    stored = (conn.execute("SELECT credentials_ciphertext FROM ops.notification_channels WHERE channel='slack'").fetchone()[0],
              conn.execute('SELECT members FROM ops.notification_settings').fetchone()[0])
    assert TOKEN.encode() not in stored[0] and json.loads(decrypt(bytes(stored[0]))) == {'bot_token': TOKEN}
    assert stored[1] == parse_members(json.dumps(MAPPING)).model_dump()
    second = save(client, base_version=1, enabled=False, bot_token='')
    assert second.status_code == 200 and second.json()['has_token']
    assert second.json()['members_filename'] == 'members.json'
    assert conn.execute("SELECT credentials_ciphertext FROM ops.notification_channels WHERE channel='slack'").fetchone()[0] == stored[0]
    assert client.get('/api/v1/slack/settings').json() == second.json()


def test_enable_requires_token_and_enabled_members(slack_settings):
    client = slack_settings
    for fields in [{}, {'bot_token': TOKEN}, {'members_json': json.dumps(MAPPING), 'members_filename': 'members.json'},
                   {'bot_token': TOKEN, 'members_json': json.dumps({'users': {'dev': {'slack_user_id': 'U012ABC3456', 'enabled': False}}}), 'members_filename': 'members.json'}]:
        response = save(client, enabled=True, **fields)
        assert response.status_code == 422
    assert client.get('/api/v1/slack/settings').json()['version'] == 0


def test_invalid_upload_is_atomic_and_stale_saves_conflict(slack_settings):
    client = slack_settings
    bad = save(client, bot_token=TOKEN, members_json='{"users":', members_filename='bad.json')
    assert bad.status_code == 422 and client.get('/api/v1/slack/settings').json()['has_token'] is False
    assert save(client, bot_token=TOKEN).status_code == 200
    assert save(client, bot_token='xoxb-replacement').status_code == 409
    assert client.get('/api/v1/slack/settings').json()['version'] == 1


def test_dashboard_url_and_enabled_generation_are_saved(slack_settings, conn):
    client = slack_settings
    original = conn.execute('SELECT generation FROM ops.notification_settings').fetchone()[0]
    first = save(client, enabled=True, bot_token=TOKEN, members_json=json.dumps(MAPPING), members_filename='members.json',
                 dashboard_url='https://sade.internal:8443/')
    assert first.status_code == 200 and first.json()['dashboard_url'] == 'https://sade.internal:8443'
    assert conn.execute('SELECT generation FROM ops.notification_settings').fetchone()[0] == original + 1
    assert save(client, base_version=1, enabled=False).status_code == 200
    assert save(client, base_version=2, enabled=True).status_code == 200
    assert conn.execute('SELECT generation FROM ops.notification_settings').fetchone()[0] == original + 2


@pytest.mark.parametrize('fields', [
    {'bot_token': 'xoxp-private-secret'},
    {'members_json': '{}'},
    {'members_json': '{}', 'members_filename': 'members.txt'},
    {'enabled': 'false'},
    {'dashboard_url': 'https://user:password@sade.internal'},
    {'dashboard_url': 'https://sade.internal/?token=private'},
    {'dashboard_url': 'https://sade.internal/#/overview'},
    {'dashboard_url': 'file:///tmp/slack'},
])
def test_api_validation_does_not_echo_token(fields, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sade_backend import db, problems
    from sade_backend.api.slack import router

    def no_db():
        pytest.fail('Invalid input should not open the database')
    monkeypatch.setattr(db, 'connection', no_db)
    app = FastAPI()
    problems.install(app)
    app.include_router(router, prefix='/api/v1')
    with TestClient(app) as client:
        response = save(client, **fields)
    assert response.status_code == 422
    assert 'xoxp-private-secret' not in response.text
