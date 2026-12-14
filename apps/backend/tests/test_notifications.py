"""P1 transitions and real worker/client code against a disposable DB and a fake Slack HTTP transport."""

import copy
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from cryptography.fernet import Fernet
from psycopg.types.json import Jsonb

from sade_common import jobs, notification_events as queue
from sade_common.secrets import encrypt
from sade_backend import api_ref
from sade_backend.dev.fake_results import api, fake_services, insert_run
from sade_backend.models import ApiDetail
from sade_backend.services.notifications import content, recipients, worker
from sade_backend.services.notifications.channels.slack import render, SlackSender
from sade_backend.notification_models import parse_members
from sade_backend.services.notifications.channels.slack_client import SlackClient, SlackError

EXAMPLES = json.loads((Path(__file__).resolve().parents[3] / 'docs/contracts/api_priority_examples.json').read_text())
MEMBERS = {'users': {'alice': {'slack_user_id': 'U012AAA0001', 'enabled': True},
                     'bob': {'slack_user_id': 'U012BBB0002', 'enabled': True},
                     'off': {'slack_user_id': 'U012CCC0003', 'enabled': False}},
           'teams': {'org/backend': ['alice', 'bob', 'off']}}


MEMBERS = parse_members(json.dumps(MEMBERS)).model_dump()


def compose(api, run_id, handles, dashboard_url):
    return render(content.build(api, run_id, handles, dashboard_url))


def payload(grade='P1', rule='P1_EXTERNAL_HTTP_SENSITIVE'):
    value = api('user-service', 'POST', '/slack-p1/orders', sources='log', status='unknown', calls=3,
                labels=('email',))
    priority = copy.deepcopy(EXAMPLES['stored_examples']['legacy_response'])
    priority.update(grade=grade, status='evaluated' if grade else 'unassessed', matched_rules=[rule] if grade else [],
                    rule_version='api-priority-v1', evidence_version='priority-evidence-v1')
    evidence = dict(id='observed-http', signal='O', value=True, source='log', kind='observation', input_ref=None,
                    pointer=None, api_key=value['sade.api_key'], window={'from': None, 'to': None},
                    point={'id': 'DO-NOT-SHARE', 'kind': 'external_http', 'direction': 'request', 'scheme': 'http', 'scheme_basis': 'observed'},
                    request={'event_id': 'DO-NOT-SHARE', 'request_id': 'DO-NOT-SHARE', 'trace_id': None, 'span_id': None},
                    type_id='email', location='body', code='LOG_EXTERNAL_HTTP_SENSITIVE', credential_kind=None,
                    value_present=None, context_confirmed=None)
    priority.update(evidence=[evidence], reasons=[{'code': rule, 'signals': ['O'], 'evidence_ids': [evidence['id']]}])
    value['sade.priority'] = priority
    value['raw_body'] = 'DO-NOT-SHARE'
    return value


def detail(value):
    return ApiDetail.model_validate({**value, 'api_ref': api_ref.encode(value['sade.api_key'])})


def test_person_and_team_mapping_deduplicates_slack_ids_and_omits_disabled_people():
    members = copy.deepcopy(MEMBERS)
    members['users']['alias'] = members['users']['alice']
    assert {p.user_id: ['@' + h for h in p.handles] for p in recipients.resolve(['@ALICE', '@Org/Backend', '@alias', '@missing'], members, 'slack')} == {
        'U012AAA0001': ['@alice', '@alias'], 'U012BBB0002': ['@bob']}


@pytest.mark.parametrize(('rule', 'check'), [('P1_EXTERNAL_HTTP_SENSITIVE', '3.5.4-1'), ('P1_URL_LONG_CREDENTIAL', '3.6.1-3')])
def test_message_uses_existing_guidance_and_stored_evidence_without_raw_values(rule, check):
    message = compose(detail(payload(rule=rule)), 'run-pinned', ['@alice'], 'https://sade.internal:8443')
    guidance = content.CHECK_SUMMARIES.get(check, (content.CHECKS[check]['조치_사항'],))
    assert all(step in message['text'] for step in guidance)
    assert content.P1_REASONS[rule] in message['text']
    assert 'DO-NOT-SHARE' not in json.dumps(message)
    elements = message['blocks'][-1]['elements'][0]['elements']
    assert message['blocks'][0]['type'] == 'rich_text'
    assert 'run_id=run-pinned' in elements[-1]['url']
    assert '/#/apis/' in elements[-1]['url']


def test_http_message_matches_requested_template_and_formats_labels_and_endpoint():
    message = compose(detail(payload()), 'run-pinned', ['@alice'], 'https://sade.internal:8443')
    url = 'https://sade.internal:8443/#/apis/' + api_ref.encode(payload()['sade.api_key']) + '?run_id=run-pinned'
    assert message['text'] == (
        '[담당 API 점검 요청]\n\n\n'
        '대상: POST /slack-p1/orders\n'
        '담당자: alice\n\n\n'
        '점검 근거\n'
        '- 민감정보가 포함된 평문 HTTP 전송이 관측됐습니다.\n\n\n'
        '조치 안내\n'
        '- 해당 호출 구간의 HTTPS 적용 여부를 확인해 주세요.\n'
        '- 요청 및 응답에 불필요한 민감정보가 포함되는지 점검해 주세요.\n\n\n'
        '상세 보기: ' + url)
    elements = [element for block in message['blocks'] if block['type'] == 'rich_text'
                for element in block['elements'][0]['elements']]
    bold = [e['text'] for e in elements if e.get('style', {}).get('bold')]
    assert bold == ['[담당 API 점검 요청]', '대상:', '담당자:', '점검 근거', '조치 안내', '상세 보기:']
    assert [e['text'] for e in elements if e.get('style', {}).get('code')] == ['POST /slack-p1/orders']


def test_message_adds_an_extra_blank_line_without_dividers_and_uses_a_short_detail_link():
    message = compose(detail(payload()), 'run-pinned', ['@alice'], 'https://sade.internal:8443')
    blocks = message['blocks']
    assert [b['type'] for b in blocks] == ['rich_text']
    elements = blocks[0]['elements'][0]['elements']
    # Send three newlines between groups, leaving an extra blank line for Slack to render.
    assert sum(e.get('text') == '\n\n\n' for e in elements) == 4
    assert message['text'].count('\n\n\n') == 4
    link = blocks[-1]['elements'][0]['elements'][-1]
    assert link['text'] == 'API 상세 화면 열기'
    assert link['url'].endswith('?run_id=run-pinned')


def test_message_treats_owner_and_path_markup_as_literal_text():
    value = payload()
    value['sade.path_template'] = '/slack-p1/<@U012AAA0001>`orders'
    message = compose(detail(value), 'run', ['@<@U012AAA0001>'], '')
    assert not any(e['type'] in ('user', 'broadcast') for e in message['blocks'][0]['elements'][0]['elements'])
    assert all(block['type'] != 'section' for block in message['blocks'])


def test_missing_guidance_is_not_invented(monkeypatch):
    monkeypatch.setitem(content.P1_CHECKS, 'P1_EXTERNAL_HTTP_SENSITIVE', ())
    message = compose(detail(payload()), 'run', ['@alice'], '')
    assert '연결된 기존 조치 안내가 없습니다' in message['text']
    assert 'HTTPS로만' not in message['text']


@pytest.mark.parametrize(('status', 'body', 'headers', 'retryable', 'delay'), [
    (200, {'ok': False, 'error': 'invalid_auth'}, {}, False, None),
    (200, {'ok': False, 'error': 'internal_error'}, {}, True, None),
    (429, {}, {'Retry-After': '7200'}, True, 7200),
    (503, {}, {}, True, None),
    (302, {}, {'Location': 'https://example.invalid'}, False, None),
])
def test_slack_errors_are_bounded_and_sanitized(status, body, headers, retryable, delay):
    client = SlackClient('xoxb-test-only', transport=httpx.MockTransport(lambda request: httpx.Response(status, json=body, headers=headers)))
    try:
        with pytest.raises(SlackError) as error:
            client.open_dm('U012AAA0001')
        assert error.value.retryable is retryable and error.value.delay == delay
        assert 'xoxb-test-only' not in str(error.value)
    finally:
        client.close()


@pytest.fixture
def notices(conn, monkeypatch):
    monkeypatch.setenv('SADE_SECRET_KEY', Fernet.generate_key().decode())
    def no_llm(*args, **kwargs):
        pytest.fail('P1 Slack notifications must never call an LLM')
    monkeypatch.setattr('sade_backend.services.ai_providers.generate', no_llm)
    with conn.transaction(force_rollback=True):
        conn.execute("UPDATE result.run SET is_latest=false WHERE is_latest")
        conn.execute("DELETE FROM ops.jobs WHERE kind='notification_p1'")
        conn.execute("UPDATE ops.notification_settings SET enabled=true, generation=10, members=%s, dashboard_url=%s",
                     (Jsonb(MEMBERS), 'https://sade.internal:8443'))
        conn.execute("UPDATE ops.notification_channels SET enabled=true, generation=0, credentials_ciphertext=%s WHERE channel='slack'", (encrypt('xoxb-test-only'),))
        key = payload()['sade.api_key']
        conn.execute("""INSERT INTO ops.api_owners(api_key,owners,source) VALUES (%s,%s,'manual')
            ON CONFLICT(api_key) DO UPDATE SET owners=EXCLUDED.owners,source='manual'""", (key, ['@org/backend', '@alice']))
        yield conn


def publish(conn, grade='P1', *, notify=True, value=None):
    run_id = 'slack-test-' + uuid4().hex
    value = value or payload(grade)
    ungraded = {key: item for key, item in value.items() if key != 'sade.priority'}
    insert_run(conn, run_id, [ungraded], fake_services(), latest=False)
    conn.execute("UPDATE result.inventory SET priority_grade=%s,priority_status=%s,payload=%s WHERE run_id=%s",
                 (grade, 'evaluated' if grade else 'unassessed', Jsonb(value), run_id))
    queued = queue.enqueue_new_p1(conn, run_id) if notify else []
    conn.execute("UPDATE result.run SET is_latest=false WHERE is_latest")
    conn.execute("UPDATE result.run SET is_latest=true WHERE run_id=%s", (run_id,))
    return run_id, queued


class Slack:
    def __init__(self, *, fail_once=None):
        self.calls, self.fail_once = [], fail_once

    def handle(self, request):
        assert request.url.host == 'slack.com'
        assert request.headers['Authorization'] == 'Bearer xoxb-test-only'
        data = json.loads(request.content)
        self.calls.append((request.url.path, data))
        if request.url.path.endswith('conversations.open'):
            assert ',' not in data['users']  # one personal DM, never a team group DM
            return httpx.Response(200, json={'ok': True, 'channel': {'id': 'D' + data['users'][1:]}})
        if data['channel'] == self.fail_once:
            self.fail_once = None
            return httpx.Response(503, json={})
        return httpx.Response(200, json={'ok': True, 'ts': '123.456'})

    def sender(self, channel, credentials):
        assert channel == 'slack'
        return SlackSender(credentials['bot_token'], client_factory=self.client)

    def client(self, token):
        return SlackClient(token, transport=httpx.MockTransport(self.handle))


def test_transition_definition_and_enable_baseline(notices):
    conn = notices
    assert len(publish(conn)[1]) == 1
    assert publish(conn)[1] == []  # repeated P1
    assert publish(conn, 'P2')[1] == []
    assert len(publish(conn)[1]) == 1  # P2 -> P1
    assert publish(conn, None)[1] == []
    assert len(publish(conn)[1]) == 1  # unassessed -> P1
    conn.execute('UPDATE ops.notification_settings SET enabled=false')
    assert publish(conn)[1] == []
    conn.execute('UPDATE ops.notification_settings SET enabled=true,generation=generation+1')
    assert publish(conn)[1] == []  # existing P1 is the baseline on enable


def test_worker_sends_one_dm_per_enabled_person_and_does_not_call_llm(notices):
    conn = notices
    run, queued = publish(conn)
    slack = Slack()
    assert worker.process_one(conn, sender_factory=slack.sender) == 'sent'
    posts = [data for path, data in slack.calls if path.endswith('chat.postMessage')]
    assert len(posts) == 2 and len({post['channel'] for post in posts}) == 2
    assert all('\n\n조치 안내\n' in post['text'] for post in posts)
    assert all(post['mrkdwn'] is False and post['unfurl_links'] is False for post in posts)
    assert all(f'run_id={run}' in post['text'] for post in posts)
    assert conn.execute('SELECT count(*) FROM ops.notification_deliveries WHERE sent_at IS NOT NULL').fetchone()[0] == 2
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (queued[0],)).fetchone()[0] == 'done'
    assert worker.process_one(conn, sender_factory=slack.sender) is None


def test_partial_success_retries_only_the_unsent_recipient(notices):
    conn = notices
    _, queued = publish(conn)
    slack = Slack(fail_once='D012BBB0002')
    assert worker.process_one(conn, sender_factory=slack.sender) == 'error'
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (queued[0],)).fetchone()[0] == 'queued'
    conn.execute('UPDATE ops.jobs SET run_after=now() WHERE id=%s', (queued[0],))
    assert worker.process_one(conn, sender_factory=slack.sender) == 'sent'
    posts = [data for path, data in slack.calls if path.endswith('chat.postMessage')]
    assert [post['channel'] for post in posts] == ['D012AAA0001', 'D012BBB0002', 'D012BBB0002']
    assert posts[1]['client_msg_id'] == posts[2]['client_msg_id']


@pytest.mark.parametrize('change', ['disabled', 'reenabled', 'lower_priority', 'unmapped', 'hidden'])
def test_stale_or_unroutable_notifications_do_not_contact_slack(notices, change):
    conn = notices
    run, _ = publish(conn)
    if change == 'disabled':
        conn.execute('UPDATE ops.notification_settings SET enabled=false')
    elif change == 'reenabled':
        conn.execute('UPDATE ops.notification_settings SET generation=generation+1')
    elif change == 'lower_priority':
        publish(conn, 'P2')
    elif change == 'unmapped':
        conn.execute('UPDATE ops.notification_settings SET members=%s', (Jsonb({'users': {}, 'teams': {}}),))
    else:
        conn.execute("UPDATE result.inventory SET payload=jsonb_set(payload,'{sade.row_kind}','\"external_target\"') WHERE run_id=%s", (run,))
    def no_slack(channel, credentials):
        pytest.fail('Skipped notifications must not contact Slack')
    assert worker.process_one(conn, sender_factory=no_slack) == 'skipped'


def test_rate_limit_delay_is_not_shortened(notices):
    conn = notices
    _, queued = publish(conn)
    def factory(channel, credentials):
        return SlackSender(credentials['bot_token'], client_factory=lambda token: SlackClient(token,
            transport=httpx.MockTransport(lambda request: httpx.Response(429, headers={'Retry-After': '7200'}))))
    assert worker.process_one(conn, sender_factory=factory) == 'error'
    assert conn.execute("SELECT run_after >= now() + interval '7199 seconds' FROM ops.jobs WHERE id=%s", (queued[0],)).fetchone()[0]


def test_publish_hook_and_queue_are_atomic_and_older_runs_do_not_notify(notices, monkeypatch):
    from sade_analysis_worker.mapping.entry import map_available_inputs
    from sade_analysis_worker.mapping.store import save_results, start_run
    conn = notices
    inputs = Path(__file__).resolve().parents[2] / 'analysis-worker/tests/mapping/inputs'
    seen = []
    def fail_after_enqueue(tx, run_id):
        jobs.enqueue(tx, 'notification_p1', {'run_id': run_id}, created_by='test')
        seen.append(run_id)
        raise RuntimeError('simulate publication failure')
    monkeypatch.setattr(queue, 'enqueue_new_p1', fail_after_enqueue)
    failed = 'slack-failed-' + uuid4().hex
    value = payload()
    value.pop('sade.priority')
    start_run(conn, failed, {}, None, None, priority_rule_version=None)
    with pytest.raises(RuntimeError, match='publication failure'):
        save_results(conn, failed, {'sade.apis': [value], 'sade.services': []}, {'nodes': [], 'edges': []})
    assert seen
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='notification_p1'").fetchone()[0] == 0
    assert conn.execute('SELECT count(*) FROM result.inventory WHERE run_id=%s', (seen[0],)).fetchone()[0] == 0
    monkeypatch.setattr(queue, 'enqueue_new_p1', lambda tx, run_id: seen.append(run_id))
    latest = map_available_inputs(conn, inputs, logs='folder')
    count = len(seen)
    old = 'slack-old-' + uuid4().hex
    start_run(conn, old, {}, None, None, priority_rule_version=None)
    conn.execute("UPDATE result.run SET started_at=started_at - interval '1 day' WHERE run_id=%s", (old,))
    value = payload()
    value.pop('sade.priority')
    assert save_results(conn, old, {'sade.apis': [value], 'sade.services': []}, {'nodes': [], 'edges': []}) is False
    assert len(seen) == count and latest.latest


def test_collected_http_evidence_flows_through_real_mapper_publication_and_dm(notices):
    from sade_analysis_worker.log_analysis import aggregate, priority_evidence
    from sade_analysis_worker.mapping import MappingInputs, build_results
    from sade_analysis_worker.mapping.ip_spool import OriginAddressSpool
    from sade_analysis_worker.mapping.priority import RULE_VERSION
    from sade_analysis_worker.mapping.store import save_results, start_run

    conn = notices
    window = {'from': '2026-12-13T00:00:00Z', 'to': '2026-12-13T00:01:00Z'}
    metadata = {'schema_version': priority_evidence.VERSION,
                'coverage': dict.fromkeys(priority_evidence.COVERAGE, 'complete'),
                'observations': [{'point_id': 'edge', 'point_kind': 'external_http', 'direction': 'request',
                                  'scheme': 'http', 'scheme_basis': 'observed', 'external': True,
                                  'sensitive': [{'type_id': 'email', 'location': 'body', 'detection': 'value',
                                                 'value_present': True, 'credential_kind': 'not_credential', 'context_confirmed': None}]}]}
    row = {'service': 'user-service', 'method': 'POST', 'path': '/slack-p1/orders', 'status': '200', 'calls': 1,
           'first_seen': window['from'], 'last_seen': window['to'],
           'priority_events': [(json.dumps(metadata), 'notice-event', 'csv', window['from'], '198.51.100.1')]}
    logs = aggregate.inventory('notice-log', window, [row])
    priority_evidence.attach(logs, [row], {}, set(), {payload()['sade.api_key']: ['198.51.100.1']})
    run_id = 'slack-real-' + uuid4().hex
    inputs = MappingInputs(run_id, log_inventory=logs, settings_version=1, log_input_ref='staging.log_inventory:notice')
    with OriginAddressSpool() as addresses:
        inventory, flow = build_results(inputs, origin_address_sink=addresses)
        assert inventory['sade.apis'][0]['sade.priority']['grade'] == 'P1'
        start_run(conn, run_id, {}, 1, window, priority_rule_version=RULE_VERSION)
        assert save_results(conn, run_id, inventory, flow, origin_address_rows=addresses)
    slack = Slack()
    assert worker.process_one(conn, sender_factory=slack.sender) == 'sent'
    posts = [data for path, data in slack.calls if path.endswith('chat.postMessage')]
    assert len(posts) == 2
    assert all('민감정보가 포함된 평문 HTTP 전송이 관측됐습니다.' in post['text'] for post in posts)
    assert all('해당 호출 구간의 HTTPS 적용 여부를 확인해 주세요.' in post['text'] for post in posts)
