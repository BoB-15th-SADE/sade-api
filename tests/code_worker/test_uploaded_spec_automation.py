"""File API -> default convert/classify/map dispatch -> dashboard HTTP, no code scan."""
import json

import psycopg
import pytest
from fastapi.testclient import TestClient

from sade_backend.main import app
from sade_backend import db as backend_db
from sade_common import db, jobs
from sade_common.migrate import apply_migrations
from sade_code_worker import job_runner
from sade_code_worker.analysis.sensitive import worker as classifier
from sade_analysis_worker.mapping import worker as mapper
from sade_analysis_worker.mapping.staging import read_main
from .test_sensitive_staging_integration import database, MIGRATIONS, TEST_URL
from .test_uploaded_spec_analysis import document

pytestmark = pytest.mark.skipif(not TEST_URL, reason='requires disposable PostgreSQL')


@pytest.fixture
def connection(database):
    apply_migrations(MIGRATIONS)
    backend_db.close_pool()
    with db.connect(database[0], autocommit=True) as conn, TestClient(app) as client:
        yield conn, client
    backend_db.close_pool()


def upload(client, *, legacy=False, **kwargs):
    doc = document()
    if legacy:
        response = client.post('/api/v1/specs', json={'service': 'actual-service', 'document': doc})
        assert response.status_code == 202, response.text
        return response.json(), None
    raw = (json.dumps(doc, indent=2) + '\n').encode()
    response = client.post('/api/v1/specs/files', data={'service': 'actual-service', **kwargs},
        files={'file': ('company.json', raw, 'application/json')})
    assert response.status_code == 202, response.text
    return response.json(), raw


def save_rules(conn, enabled_types):
    """A Data Types save (next ops.sensitive_rules version); classifications read it when they start."""
    conn.execute("INSERT INTO ops.sensitive_rules (version, payload) SELECT max(version) + 1, %s FROM ops.sensitive_rules",
                 (json.dumps({'enabled_types': enabled_types, 'custom_rules': []}),))


def latest_rows(conn):
    run = conn.execute("SELECT run_id,inputs FROM result.run WHERE is_latest AND status='done'").fetchone()
    return run, conn.execute('SELECT payload FROM result.inventory WHERE run_id=%s', (run[0],)).fetchall()


@pytest.mark.parametrize('legacy', [False, True])
def test_spec_only_pipeline_populates_typed_results_and_dashboard(connection, legacy):
    conn, client = connection
    saved, raw = upload(client, legacy=legacy)
    assert conn.execute('SELECT count(*) FROM staging.code_inventory').fetchone()[0] == 0
    if not legacy:
        assert mapper.process_one(conn)['status'] == 'done'
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping'").fetchone()[0] == 0
    original = conn.execute('SELECT to_jsonb(t) FROM staging.openapi_spec t').fetchone()[0]
    queued = read_main(conn, run_id='queued')
    assert queued.inputs.spec_uploads[0].analysis['status'] == 'pending'
    claimed = job_runner.process_one(conn)
    assert claimed['kind'] == 'sensitive_classify'
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (claimed['id'],)).fetchone()[0] == 'done'
    target_type, target_id, report, payload = conn.execute(
        "SELECT target_type,parent_id,analysis->'report',payload FROM staging.sensitive_result").fetchone()
    assert target_type == 'openapi_spec' and str(target_id) == saved['spec_id']
    assert report['source'] == 'spec' and report['coverage']['apis_unprocessed'] == 0
    assert {label for row in payload for label in row['labels']} == {'email', 'password'}
    assert conn.execute('SELECT to_jsonb(t) FROM staging.openapi_spec t').fetchone()[0] == original
    assert mapper.process_one(conn)['status'] == 'done'
    (run_id, used), rows = latest_rows(conn)
    assert used['codes'] == [] and used['uploads'][0]['id'] == saved['spec_id']
    assert used['uploads'][0]['classification']['status'] == 'done'
    assert rows[0][0]['sade.sources'] == {'code': False, 'spec': True, 'log': False}
    assert set(rows[0][0]['sade.sensitive_labels']) == {'email', 'password'}
    status = client.get('/api/v1/status').json()
    assert status['run']['run_id'] == run_id
    assert status['counts']['sensitive_apis'] == 1
    response = client.get('/api/v1/apis').json()
    assert set(response['items'][0]['sensitive_labels']) == {'email', 'password'}
    assert response['items'][0]['sensitive_analysis']['spec']['status'] in {'completed', 'partial'}
    result_id = conn.execute('SELECT id FROM staging.sensitive_result').fetchone()[0]
    detail = client.get(f'/api/v1/sensitive/analyses/{result_id}')
    assert detail.status_code == 200, detail.text
    assert detail.json()['report']['source'] == 'spec'
    if raw:
        assert client.get(f"/api/v1/specs/{saved['spec_id']}").content == raw
    assert not mapper.process_one(conn)


def test_retry_pins_rules_and_publication_is_atomic(connection, monkeypatch):
    conn, client = connection
    saved, _ = upload(client)
    mapper.process_one(conn)
    analyze = classifier.analyze_uploaded_spec
    def transient(*args, **kwargs):
        raise psycopg.OperationalError('not persisted')
    monkeypatch.setattr(classifier, 'analyze_uploaded_spec', transient)
    save_rules(conn, ['email'])
    first = job_runner.process_one(conn, rules={'enabled_types': ['email']})
    pinned = conn.execute('SELECT payload FROM ops.jobs WHERE id=%s', (first['id'],)).fetchone()[0]
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result').fetchone()[0] == 0
    conn.execute('UPDATE ops.jobs SET run_after=now() WHERE id=%s', (first['id'],))
    monkeypatch.setattr(classifier, 'analyze_uploaded_spec', analyze)
    save_rules(conn, [])  # saved after the first attempt pinned its rules: the retry keeps the pinned ones
    second = job_runner.process_one(conn, rules={'enabled_types': []})
    assert second['id'] == first['id']
    assert conn.execute('SELECT payload FROM ops.jobs WHERE id=%s', (first['id'],)).fetchone()[0] == pinned
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (first['id'],)).fetchone()[0] == 'done'
    assert {label for row in conn.execute('SELECT payload FROM staging.sensitive_result').fetchone()[0]
        for label in row['labels']} == {'email'}
    assert mapper.process_one(conn)['status'] == 'done'


def test_lost_lease_does_not_publish_spec_judgment(connection, monkeypatch):
    conn, client = connection
    upload(client)
    mapper.process_one(conn)
    original = classifier.analyze_uploaded_spec
    def expired(*args, **kwargs):
        result = original(*args, **kwargs)
        conn.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE kind='sensitive_classify'")
        return result
    monkeypatch.setattr(classifier, 'analyze_uploaded_spec', expired)
    job_runner.process_one(conn)
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result').fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping'").fetchone()[0] == 0


def test_new_reanalysis_marks_dashboard_stale_without_input_scope_change(connection):
    conn, client = connection
    saved, _ = upload(client)
    mapper.process_one(conn)
    job_runner.process_one(conn)
    mapper.process_one(conn)
    first = client.get('/api/v1/status').json()
    jobs.enqueue(conn, 'sensitive_classify', {'target_type': 'openapi_spec', 'target_id': saved['spec_id']}, created_by='test')
    assert client.get('/api/v1/status').json()['results_stale'] is True
    assert read_main(conn, run_id='pending').inputs.spec_uploads[0].analysis['status'] == 'pending'
    job_runner.process_one(conn)
    mapper.process_one(conn)
    second = client.get('/api/v1/status').json()
    assert second['run']['run_id'] != first['run']['run_id']
    assert second['run']['input_scope'] == first['run']['input_scope']
    assert second['results_stale'] is False


def test_classification_failure_is_displayed_without_a_false_negative(connection, monkeypatch):
    conn, client = connection
    upload(client)
    mapper.process_one(conn)
    original = conn.execute('SELECT to_jsonb(t) FROM staging.openapi_spec t').fetchone()[0]
    def invalid(*args, **kwargs):
        raise ValueError('private-input-do-not-echo')
    monkeypatch.setattr(classifier, 'analyze_uploaded_spec', invalid)
    job = job_runner.process_one(conn)
    state, error = conn.execute('SELECT status,error FROM ops.jobs WHERE id=%s', (job['id'],)).fetchone()
    assert state == 'failed' and 'private-input-do-not-echo' not in error
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result').fetchone()[0] == 0
    assert mapper.process_one(conn)['status'] == 'done'
    item = client.get('/api/v1/apis').json()['items'][0]
    assert item['sensitive_labels'] == []
    assert item['sensitive_analysis']['spec']['status'] == 'failed'
    assert conn.execute('SELECT to_jsonb(t) FROM staging.openapi_spec t').fetchone()[0] == original


def test_judgment_and_job_finish_rollback_together(connection, monkeypatch):
    conn, client = connection
    upload(client)
    mapper.process_one(conn)
    finish = jobs.finish
    def after_write(connection, *args, **kwargs):
        write = kwargs['write_result']
        def broken(tx):
            write(tx)
            raise RuntimeError('abort after judgment and mapping enqueue')
        return finish(connection, *args, **{**kwargs, 'write_result': broken})
    monkeypatch.setattr(jobs, 'finish', after_write)
    job = job_runner.process_one(conn)
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (job['id'],)).fetchone()[0] == 'failed'
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result').fetchone()[0] == 0


def test_late_old_upload_judgment_does_not_replace_new_upload_result(connection):
    conn, client = connection
    first, _ = upload(client)
    mapper.process_one(conn)
    old = jobs.claim(conn, ['sensitive_classify'], 'delayed')
    second, _ = upload(client, logical_spec_id=first['logical_spec_id'])
    mapper.process_one(conn)
    save_rules(conn, ['email'])
    job_runner.process_one(conn, rules={'enabled_types': ['email']})
    assert mapper.process_one(conn)['status'] == 'done'
    assert latest_rows(conn)[0][1]['uploads'][0]['id'] == second['spec_id']
    assert classifier.run_sensitive_classify(conn, old, rules={})['status'] == 'done'
    assert mapper.process_one(conn)['status'] == 'done'
    _, used = latest_rows(conn)[0]
    assert used['uploads'][0]['id'] == second['spec_id']
    assert latest_rows(conn)[1][0][0]['sade.sensitive_labels'] == ['email']
