"""Default dispatch + real PostgreSQL; every test owns a disposable database."""
from uuid import uuid4

import pytest
from psycopg.types.json import Jsonb

from sade_common import db, jobs, mapping_jobs
from sade_common.migrate import apply_migrations
from sade_common.tables.code_sensitive import digest
from sade_code_worker import job_runner
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.analysis.sensitive import worker as classifier
from sade_analysis_worker.mapping import worker as mapper
from sade_analysis_worker.mapping.build import build_results
from sade_analysis_worker.mapping.staging import read_main, mapping_stale
from .test_sensitive_staging_integration import database, MIGRATIONS, TEST_URL, originals

pytestmark = pytest.mark.skipif(not TEST_URL, reason="requires dedicated staging test PostgreSQL")


class Reader:
    service = None

    def __init__(self, *_):
        pass

    def resolve_branch(self, *_):
        return "a" * 40

    def read(self, repo, commit, root, *, on_progress=None):
        if on_progress:
            on_progress(0.5)
        return SourceSnapshot(repo, "https://github.com/" + repo, commit, root, {
            "app/src/main/resources/application.yml": "spring:\n  application:\n    name: " + (self.service or repo.split('/')[-1]) + "\n",
            "app/src/main/java/x/C.java": '@RestController class C { @GetMapping("/profile") Profile profile() { return null; } }',
            "app/src/main/java/x/Profile.java": 'class Profile { private String email; public String getEmail() { return email; } }',
        })


@pytest.fixture
def connection(database, monkeypatch):
    apply_migrations(MIGRATIONS)
    monkeypatch.setattr(job_runner, "get_credential", lambda *_: ("https://github.com", "test"))
    with db.connect(database[0], autocommit=True) as conn:
        yield conn


def enqueue_scan(conn, repo="org/alpha", source=None, *, reader=Reader):
    identifier = jobs.enqueue(conn, "code_scan", {"source_id": source or str(uuid4()), "repo": repo,
        "branch": "main", "scan_id": str(uuid4())}, created_by="test")
    job = job_runner.process_one(conn, reader_factory=reader)
    assert str(job["id"]) == identifier
    assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (identifier,)).fetchone()[0] == "done"
    return str(conn.execute("SELECT id FROM staging.code_inventory WHERE job_id=%s", (identifier,)).fetchone()[0])


def latest(conn):
    row = conn.execute("SELECT run_id,inputs FROM result.run WHERE is_latest AND status='done'").fetchone()
    return row


def rows(conn):
    return conn.execute("SELECT payload FROM result.inventory WHERE run_id=%s ORDER BY api_key", (latest(conn)[0],)).fetchall()


def test_default_dispatch_preliminary_then_classified(connection):
    conn = connection
    target = enqueue_scan(conn)
    before = originals(conn)
    assert mapper.process_one(conn)["status"] == "done"
    first, used = latest(conn)
    assert used["codes"][0]["id"] == target
    assert rows(conn)[0][0]["sade.sensitive_analysis"]["code"]["status"] == "pending"
    assert conn.execute("SELECT count(*) FROM result.flow WHERE run_id=%s", (first,)).fetchone()[0] == 1
    job = job_runner.process_one(conn)
    assert job["kind"] == "sensitive_classify"
    assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (job["id"],)).fetchone()[0] == "done"
    assert mapper.process_one(conn)["status"] == "done"
    second, used_after = latest(conn)
    assert first != second and used["input_scope"] == used_after["input_scope"]
    assert used_after["codes"][0]["judgment"] is not None
    assert rows(conn)[0][0]["sade.sensitive_labels"]
    assert rows(conn)[0][0]["sade.sensitive_analysis"]["code"]["status"] in {"completed", "partial"}
    assert originals(conn) == before
    assert not mapping_stale(conn, second)


@pytest.mark.parametrize('path,expected_status', [
    ('${client.base}/latest', 'done'), ('private-value-do-not-log', 'failed')])
def test_unresolved_call_path_classification_and_safe_error(connection, path, expected_status):
    conn = connection
    target = enqueue_scan(conn)
    identifier, flow = conn.execute('SELECT id,payload FROM staging.code_flow').fetchone()
    source = next(k for k, n in flow['nodes'].items() if n['kind'] == 'service')
    flow['edges'] = [{'from': source, 'to': None, 'kind': 'http_call', 'resolution': 'unresolved',
        'evidence': [{'file': 'C.java', 'line': 1}], 'http_call': {'method': 'GET', 'path': path}}]
    flow['scan']['status'] = 'partial'
    flow['scan']['issues'] = [{'code': 'EDGE_UNRESOLVED', 'at': '/edges/0', 'detail': 'Unresolved destination.'}]
    conn.execute("UPDATE staging.code_flow SET payload=%s,scan_status='partial' WHERE id=%s", (Jsonb(flow), identifier))
    before = originals(conn)
    job = job_runner.process_one(conn)
    status, error = conn.execute('SELECT status,error FROM ops.jobs WHERE id=%s', (job['id'],)).fetchone()
    assert status == expected_status
    assert originals(conn) == before
    if status == 'done':
        stored = conn.execute('SELECT analysis FROM staging.sensitive_result WHERE parent_id=%s', (target,)).fetchone()[0]
        assert stored['report']['status'] == 'partial'
        assert stored['report']['coverage']['apis_unprocessed'] == 0
        assert mapper.process_one(conn)['status'] == 'done'
        assert rows(conn)[0][0]['sade.sensitive_labels']
    else:
        assert 'INPUT_CONTRACT_INVALID' in error and '/edges/0/http_call/path' in error
        assert 'private-value-do-not-log' not in error


def test_local_context_labels_are_stored_and_remapped_without_changing_originals(connection):
    conn = connection
    target = enqueue_scan(conn)
    inventory = conn.execute('SELECT payload FROM staging.code_inventory WHERE id=%s', (target,)).fetchone()[0]
    inventory['apis'][0]['fields']['responses'][0]['body'] = {'content': [{
        'media_type': 'application/json', 'schema': {'type': 'object', 'properties': {
            'dateOfBirth': {'type': 'string'}, 'contactName': {'type': 'string'}, 'street': {'type': 'string'},
            'city': {'type': 'string'}, 'newPassword': {'type': 'string'},
            'user': {'type': 'object', 'properties': {
                'email': {'type': 'string'}, 'username': {'type': 'string'}, 'token': {'type': 'string'},
                'accessToken': {'type': 'string'},
                'items': {'type': 'array', 'items': {'type': 'object',
                    'properties': {'name': {'type': 'string'}}}}}}}}}]}
    conn.execute('UPDATE staging.code_inventory SET payload=%s WHERE id=%s', (Jsonb(inventory), target))
    before = originals(conn)
    assert mapper.process_one(conn)['status'] == 'done'
    first = latest(conn)[0]
    job = job_runner.process_one(conn)
    assert conn.execute('SELECT status FROM ops.jobs WHERE id=%s', (job['id'],)).fetchone()[0] == 'done'
    stored, payload = conn.execute('SELECT analysis,payload FROM staging.sensitive_result WHERE parent_id=%s',
        (target,)).fetchone()
    assert stored['report']['engine_version'] == 'sade-code-sensitive-1.0.11'
    assert set(label for row in payload for label in row['labels']) >= {'name', 'address', 'password', 'access_token'}
    assert not next(row for row in payload if row['field_path'] == ['user', 'items', '[]', 'name'])['labels']
    assert not next(row for row in payload if row['field_path'] == ['user', 'token'])['labels']
    assert next(row for row in payload if row['field_path'] == ['user', 'accessToken'])['labels'] == ['access_token']
    assert any(i['code'] == 'FIELD_CONTEXT_UNRESOLVED' for i in stored['report']['issues'])
    assert mapper.process_one(conn)['status'] == 'done'
    assert latest(conn)[0] != first
    assert set(rows(conn)[0][0]['sade.sensitive_labels']) >= {'name', 'address', 'password', 'access_token'}
    assert originals(conn) == before


def test_classification_first_needs_only_one_mapping(connection):
    conn = connection
    enqueue_scan(conn)
    job_runner.process_one(conn)
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping'").fetchone()[0] == 1
    assert mapper.process_one(conn)["status"] == "done"
    assert rows(conn)[0][0]["sade.sensitive_labels"]
    assert mapper.process_one(conn) is None


def test_multiple_repositories_and_rescan_keep_spec_and_logs(connection):
    conn = connection
    source = str(uuid4())
    first = enqueue_scan(conn, source=source)
    job_runner.process_one(conn)
    second = enqueue_scan(conn, "org/beta")
    job_runner.process_one(conn)
    spec = {"openapi": "3.0.3", "info": {"title": "spec-only", "version": "1"},
        "paths": {"/spec": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    conn.execute("INSERT INTO staging.openapi_spec(source_ref,status,source,service,payload) "
        "VALUES ('{}','scanned','upload','spec-only',%s)", (Jsonb(spec),))
    log_inv = {"sade.job_id": "log-test", "sade.window": {"from": "2026-11-01T00:00:00Z", "to": "2026-11-01T00:00:01Z"},
        "sade.apis": [{"sade.service": "log-only", "http.request.method": "GET", "sade.path_template": "/log", "sade.calls": 3,
            "sade.status_counts": {"200": 3}, "sade.first_seen": "2026-11-01T00:00:00Z", "sade.last_seen": "2026-11-01T00:00:01Z"}]}
    parent = conn.execute("INSERT INTO staging.log_inventory(source_ref,status,payload) VALUES ('{}','done',%s) RETURNING id", (Jsonb(log_inv),)).fetchone()[0]
    conn.execute("INSERT INTO staging.log_flow(source_ref,parent_id,status,payload) VALUES ('{}',%s,'done',%s)",
        (parent, Jsonb({"sade.job_id": "log-test", "sade.window": log_inv["sade.window"], "sade.services": [{"sade.service": "log-only", "hosts": []}], "sade.calls": []})))
    assert mapper.process_one(conn)["status"] == "done"
    newer = enqueue_scan(conn, source=source)
    assert mapper.process_one(conn)["status"] == "done"
    assert {item[0]["sade.service"] for item in rows(conn)} == {"alpha", "beta", "spec-only", "log-only"}
    assert {item["id"] for item in latest(conn)[1]["codes"]} == {newer, second}
    assert first not in {item["id"] for item in latest(conn)[1]["codes"]}
    assert next(item[0] for item in rows(conn) if item[0]["sade.service"] == "log-only")["sade.usage"]["calls"] == 3
    assert conn.execute("SELECT count(*) FROM staging.code_inventory").fetchone()[0] == 3


def test_service_collision_publishes_distinct_repositories(connection):
    conn = connection
    enqueue_scan(conn)
    job_runner.process_one(conn)
    mapper.process_one(conn)
    previous = latest(conn)
    class CollisionReader(Reader):
        service = "alpha"
    enqueue_scan(conn, "different/repository", reader=CollisionReader)
    result = mapper.process_one(conn)
    assert result["status"] == "done"
    assert latest(conn)[0] != previous[0]
    services = {item[0]["sade.service"] for item in rows(conn)}
    assert len(services) == 2
    assert all(service.startswith("alpha--") for service in services)


def test_judgment_during_mapping_preserves_invalidation(connection):
    conn = connection
    enqueue_scan(conn)
    def interleave(inputs, count, *, origin_address_sink=None):
        with db.connect(autocommit=True) as other:
            job_runner.process_one(other)
            assert other.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()[0] == 1
        return build_results(inputs, count, origin_address_sink=origin_address_sink)
    result = mapper.process_one(conn, build=interleave)
    assert result["error_type"] == "MappingRetryableError"
    assert latest(conn) is None
    assert conn.execute("SELECT status FROM ops.jobs WHERE id=%s", (result["job_id"],)).fetchone()[0] == "superseded"
    assert mapper.process_one(conn)["status"] == "done"
    assert rows(conn)[0][0]["sade.sensitive_labels"]


def test_lost_mapping_lease_cannot_publish(connection):
    conn = connection
    enqueue_scan(conn)
    replacement = []
    def expire(inputs, count, *, origin_address_sink=None):
        conn.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE kind='mapping' AND status='running'")
        replacement.append(jobs.claim(conn, ["mapping"], "replacement"))
        return build_results(inputs, count, origin_address_sink=origin_address_sink)
    result = mapper.process_one(conn, build=expire)
    assert result["status"] == "lost_lease" and latest(conn) is None
    assert mapper.run_mapping_job(conn, replacement[0])["status"] == "done"


def test_retry_pins_rules_and_analysis_time(connection, monkeypatch):
    conn = connection
    target = enqueue_scan(conn)
    real = classifier.analyze
    def transient(*args, **kwargs):
        import psycopg
        raise psycopg.OperationalError("simulated transient failure")
    monkeypatch.setattr(classifier, "analyze", transient)
    job = job_runner.process_one(conn, rules={})
    pinned = conn.execute("SELECT payload,status FROM ops.jobs WHERE id=%s", (job["id"],)).fetchone()
    assert pinned[1] == "queued"
    assert pinned[0]["rules_version"] == digest(pinned[0]["rules_snapshot"])
    conn.execute("UPDATE ops.jobs SET run_after=now() WHERE id=%s", (job["id"],))
    monkeypatch.setattr(classifier, "analyze", real)
    job_runner.process_one(conn, rules={"invalid": "must never replace the pinned rules"})
    after = conn.execute("SELECT payload,status FROM ops.jobs WHERE id=%s", (job["id"],)).fetchone()
    assert after == (pinned[0], "done")
    assert conn.execute("SELECT analysis->'report'->>'analysis_at' FROM staging.sensitive_result WHERE parent_id=%s", (target,)).fetchone()[0] == pinned[0]["analysis_at"]


def test_classifier_terminal_failure_is_mapped_as_failure(connection, monkeypatch):
    conn = connection
    enqueue_scan(conn)
    assert mapper.process_one(conn)["status"] == "done"
    def invalid(*args, **kwargs):
        raise ValueError("invalid source contract")
    monkeypatch.setattr(classifier, "analyze", invalid)
    job_runner.process_one(conn)
    assert mapper.process_one(conn)["status"] == "done"
    api = rows(conn)[0][0]
    assert api["sade.sensitive_analysis"]["code"]["status"] == "failed"
    assert api["sade.sensitive_state"] == "not_analyzed"
    assert conn.execute("SELECT count(*) FROM staging.sensitive_result").fetchone()[0] == 0


def test_older_scan_finished_late_is_not_selected(connection):
    conn = connection
    source = str(uuid4())
    first = enqueue_scan(conn, source=source)
    job_runner.process_one(conn)
    second = enqueue_scan(conn, source=source)
    job_runner.process_one(conn)
    # Simulate a late publication timestamp on the older requested scan.
    conn.execute("UPDATE staging.code_inventory SET created_at=now()+interval '1 hour' WHERE id=%s", (first,))
    assert mapper.process_one(conn)["status"] == "done"
    assert latest(conn)[1]["codes"][0]["id"] == second


def test_mapping_failure_keeps_previous_results(connection):
    conn = connection
    enqueue_scan(conn)
    mapper.process_one(conn)
    previous = latest(conn)
    mapping_jobs.request(conn)
    def broken(inputs, count, *, origin_address_sink=None):
        raise RuntimeError("build failure")
    assert mapper.process_one(conn, build=broken)["status"] == "error"
    assert latest(conn) == previous
    assert conn.execute("SELECT count(*) FROM result.run WHERE status='failed'").fetchone()[0] == 1


def test_default_worker_exhausted_classification_invalidates_mapping(connection):
    conn = connection
    enqueue_scan(conn)
    mapper.process_one(conn)
    conn.execute("UPDATE ops.jobs SET status='running',attempts=max_attempts,lease_until=now()-interval '1 second' "
                 "WHERE kind='sensitive_classify'")
    assert job_runner.process_one(conn) is None
    assert mapper.process_one(conn)["status"] == "done"
    assert rows(conn)[0][0]["sade.sensitive_analysis"]["code"]["status"] == "failed"


def test_mapping_commit_and_job_finish_rollback_together(connection, monkeypatch):
    conn = connection
    enqueue_scan(conn)
    real = mapper.save_results
    def failed_save(*args, **kwargs):
        real(*args, **kwargs)
        raise RuntimeError("failure after result inserts")
    monkeypatch.setattr(mapper, "save_results", failed_save)
    result = mapper.process_one(conn)
    assert result["status"] == "error" and latest(conn) is None
    assert conn.execute("SELECT count(*) FROM result.inventory").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM result.flow").fetchone()[0] == 0


def test_staged_mapping_api_quality_filters_and_counts(connection):
    from fastapi.testclient import TestClient
    from sade_backend.main import app
    from sade_backend import db as backend_db
    conn = connection
    states = ('pending', 'running', 'completed', 'partial', 'failed', 'unknown', 'not_analyzed')
    empty_counts = dict.fromkeys(states, 0)
    enqueue_scan(conn)
    mapper.process_one(conn)
    backend_db.close_pool()
    client = TestClient(app)
    try:
        response = client.get('/api/v1/status')
        assert response.status_code == 200, response.text
        body = response.json()
        assert body['run']['input_scope'] == latest(conn)[1]['input_scope']
        assert body['counts']['by_analysis'] == {**empty_counts, 'pending': 1}
        assert client.get('/api/v1/apis', params={'sensitive': 'false'}).json()['items'] == []
        assert len(client.get('/api/v1/apis', params={'analysis_status': 'pending'}).json()['items']) == 1
        assert client.get('/api/v1/flow').status_code == 200
        job_runner.process_one(conn)
        mapper.process_one(conn)
        classified = client.get('/api/v1/apis').json()['items'][0]
        assert classified['sensitive_labels']
        assert classified['sensitive_analysis']['code']['status'] in {'completed', 'partial'}
        assert client.get('/api/v1/status').json()['results_stale'] is False
        run_id = latest(conn)[0]
        for state in states:
            api = rows(conn)[0][0]
            api['sade.sensitive_labels'] = []
            api['sade.sensitive_analysis']['code']['status'] = state
            conn.execute("UPDATE result.inventory SET payload=%s,has_sensitive=false,sensitive_count=0 WHERE run_id=%s", (Jsonb(api),run_id))
            expected = 1 if state == 'completed' else 0
            assert len(client.get('/api/v1/apis', params={'sensitive': 'false'}).json()['items']) == expected
            assert len(client.get('/api/v1/apis', params={'analysis_status': state}).json()['items']) == 1
            assert client.get('/api/v1/status').json()['counts']['by_analysis'] == {**empty_counts, state: 1}
    finally:
        client.close()
        backend_db.close_pool()


def test_old_target_late_classification_cannot_replace_new_scan(connection):
    conn = connection
    source = str(uuid4())
    old_target = enqueue_scan(conn, source=source)
    old_job = jobs.claim(conn, ['sensitive_classify'], 'delayed')
    new_target = enqueue_scan(conn, source=source)
    job_runner.process_one(conn)
    assert mapper.process_one(conn)['status'] == 'done'
    expected = latest(conn)[1]['codes'][0]
    assert expected['id'] == new_target
    assert classifier.run_sensitive_classify(conn, old_job, rules={})['status'] == 'done'
    assert mapper.process_one(conn)['status'] == 'done'
    assert latest(conn)[1]['codes'][0] == expected
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result WHERE parent_id=%s', (old_target,)).fetchone()[0] == 1


def test_new_scan_during_old_mapping_keeps_newer_published_run(connection):
    conn = connection
    source = str(uuid4())
    enqueue_scan(conn, source=source)
    job_runner.process_one(conn)
    mapper.process_one(conn)
    mapping_jobs.request(conn)
    newer = []
    def interleave(inputs, count, *, origin_address_sink=None):
        with db.connect(autocommit=True) as other:
            target = enqueue_scan(other, source=source)
            assert mapper.process_one(other)['status'] == 'done'
            newer.append((target, latest(other)))
        return build_results(inputs, count, origin_address_sink=origin_address_sink)
    result = mapper.process_one(conn, build=interleave)
    assert result['error_type'] == 'MappingRetryableError'
    assert latest(conn) == newer[0][1]
    assert latest(conn)[1]['codes'][0]['id'] == newer[0][0]


def test_classification_finish_failure_rolls_back_judgment_and_invalidation(connection, monkeypatch):
    import psycopg
    conn = connection
    enqueue_scan(conn)
    mapper.process_one(conn)
    real = jobs.finish
    def after_write(*args, **kwargs):
        real(*args, **kwargs)
        raise psycopg.OperationalError('simulated failure after finish callback')
    monkeypatch.setattr(jobs, 'finish', after_write)
    job_runner.process_one(conn)
    assert conn.execute('SELECT count(*) FROM staging.sensitive_result').fetchone()[0] == 0
    # The earlier classification-start invalidation survives; publication adds
    # no judgment or completed job when its transaction rolls back.
    assert conn.execute("SELECT count(*) FROM ops.jobs WHERE kind='mapping' AND status='queued'").fetchone()[0] == 1
    assert conn.execute("SELECT status FROM ops.jobs WHERE kind='sensitive_classify'").fetchone()[0] == 'queued'


def test_actual_default_worker_loops_complete_the_pipeline(connection, monkeypatch):
    import threading
    import time
    from sade_analysis_worker import main as analysis_main
    conn = connection
    original = job_runner.process_one
    monkeypatch.setattr(job_runner, 'process_one', lambda *args, **kwargs: original(*args, reader_factory=Reader, **kwargs))
    stop = threading.Event()
    errors = []
    def serve(run):
        try:
            run(stop)
        except BaseException as error:
            errors.append(error)
    threads = [threading.Thread(target=serve, args=(run,), daemon=True)
               for run in (job_runner.run_forever, analysis_main.run_forever)]
    for thread in threads:
        thread.start()
    try:
        jobs.enqueue(conn, 'code_scan', {'source_id': str(uuid4()), 'repo': 'org/alpha',
            'branch': 'main', 'scan_id': str(uuid4())}, created_by='test')
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            result = latest(conn)
            if result and result[1]['codes'] and result[1]['codes'][0]['judgment'] is not None:
                break
            if errors:
                raise errors[0]
            stop.wait(0.05)
        else:
            pytest.fail('Default worker loops did not publish classified results')
        assert rows(conn)[0][0]['sade.sensitive_labels']
        assert conn.execute("SELECT count(*) FROM ops.jobs WHERE status IN ('queued','running')").fetchone()[0] == 0
    finally:
        stop.set()
        conn.execute("SELECT pg_notify('jobs_ready','test-stop')")
        for thread in threads:
            thread.join(5)
        assert not errors
        assert not any(thread.is_alive() for thread in threads)
