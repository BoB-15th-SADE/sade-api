"""Priority, search copies, history, job completion and latest share the existing publication boundary."""
from copy import deepcopy
from types import SimpleNamespace

import jsonschema
import pytest

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_analysis_worker.mapping.priority import RULE_VERSION
from sade_analysis_worker.mapping.store import run_mapping, start_run, save_results
from sade_common import jobs
from .test_priority import declared_api, inventory, log_row, logs, WINDOW, SCHEMA
from .test_store_db import conn, clean, SCENARIO_SETTINGS  # noqa: F401


def source(run_id):
    return MappingInputs(run_id, code_inventory=inventory(declared_api()), log_inventory=logs(log_row()),
        settings=SCENARIO_SETTINGS, settings_version=2)


def publish(connection, run_id, *, edit=None, version=RULE_VERSION):
    def build():
        result, flow = build_results(source(run_id))
        if edit:
            edit(result)
        return result, flow
    return run_mapping(connection, run_id, {"selection": "synthetic-priority-fixture"}, 2, WINDOW,
        build, priority_rule_version=version, rule_version="sensitive-version-preserved")


def latest(connection):
    return connection.execute("SELECT run_id FROM result.run WHERE is_latest").fetchone()[0]


def test_new_payload_search_copies_versions_history_and_immutable_old_run(clean):
    publish(clean, "old")
    original, grade, status = clean.execute("SELECT payload,priority_grade,priority_status FROM result.inventory WHERE run_id='old'").fetchone()
    jsonschema.validate(original["sade.priority"], SCHEMA)
    assert (grade, status) == (original["sade.priority"]["grade"], original["sade.priority"]["status"])
    assert clean.execute("SELECT rule_version,priority_rule_version,settings_version,log_window FROM result.run WHERE run_id='old'").fetchone() == (
        "sensitive-version-preserved", RULE_VERSION, "2", WINDOW)
    found = clean.execute("SELECT first_found_at FROM ops.api_history").fetchone()[0].isoformat()
    assert original["sade.priority"]["reference"]["first_found_at"] == found
    publish(clean, "next")
    assert latest(clean) == "next"
    assert clean.execute("SELECT payload FROM result.inventory WHERE run_id='old'").fetchone()[0] == original
    assert clean.execute("SELECT payload->'sade.priority'->'reference'->>'first_found_at' FROM result.inventory WHERE run_id='next'").fetchone()[0] == found


def test_codeowners_refreshes_automatic_owners_but_preserves_manual_changes(clean):
    def candidate(handle):
        def edit(result):
            code = next(api["sade.code"] for api in result["sade.apis"] if api.get("sade.code"))
            code["owner_candidates"] = [{"handle": handle, "source_file": ".github/CODEOWNERS",
                                         "pattern": "*", "line": 1}] if handle else []
        return edit

    publish(clean, "owners-1", edit=candidate("@team/old"))
    key = clean.execute("SELECT api_key FROM ops.api_owners WHERE owners=ARRAY['@team/old']").fetchone()[0]
    publish(clean, "owners-legacy")  # missing candidates from a legacy result are not an empty CODEOWNERS file
    assert clean.execute("SELECT owners,version FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        ["@team/old"], 1)
    publish(clean, "owners-2", edit=candidate("@team/new"))
    assert clean.execute("SELECT owners,source,version FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        ["@team/new"], "codeowners", 2)

    def last_editor(result):
        code = next(api["sade.code"] for api in result["sade.apis"] if api.get("sade.code"))
        code["owner_candidates"] = []
        code["last_change"] = {"author_login": "bob", "commit": "b" * 40, "at": "2024-11-10T00:00:00Z"}

    publish(clean, "owners-fallback", edit=last_editor)
    assert clean.execute("SELECT owners,source,version FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        ["@bob"], "last_editor", 3)
    publish(clean, "owners-fallback-same", edit=last_editor)
    assert clean.execute("SELECT version FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone()[0] == 3
    publish(clean, "owners-codeowners-again", edit=candidate("@team/new"))
    assert clean.execute("SELECT owners,source FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        ["@team/new"], "codeowners")

    clean.execute("UPDATE ops.api_owners SET owners=ARRAY['@person'],source='manual',version=version+1 WHERE api_key=%s", (key,))
    publish(clean, "owners-3", edit=candidate("@team/changed-again"))
    assert clean.execute("SELECT owners,source FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        ["@person"], "manual")

    clean.execute("UPDATE ops.api_owners SET source='codeowners' WHERE api_key=%s", (key,))
    publish(clean, "owners-4", edit=candidate(None))
    assert clean.execute("SELECT owners,source FROM ops.api_owners WHERE api_key=%s", (key,)).fetchone() == (
        [], "none")


@pytest.mark.parametrize("damage", ["rule", "settings", "window", "evidence_ref", "raw_field", "contradiction", "grade", "provisional_type"])
def test_invalid_new_publication_keeps_previous_latest_and_writes_no_partial_results(clean, damage):
    publish(clean, "old")
    def edit(result):
        priority = result["sade.apis"][0]["sade.priority"]
        if damage == "rule":
            priority["rule_version"] = "other"
        elif damage == "settings":
            priority["quality"]["settings_version"] = "other"
        elif damage == "window":
            priority["quality"]["log_window"] = {"from": None, "to": None}
        elif damage == "evidence_ref":
            priority["reasons"][0]["evidence_ids"] = ["missing-evidence"]
        elif damage == "raw_field":
            priority["evidence"][0]["raw_body"] = "forbidden"
        elif damage == "contradiction":
            priority["signals"].update(S=False, U=True)
        elif damage == "grade":
            priority["grade"] = "P2" if priority["grade"] == "P1" else "P1"
        else:
            priority["provisional"] = 1
    with pytest.raises(ValueError):
        publish(clean, "bad", edit=edit)
    assert latest(clean) == "old"
    assert clean.execute("SELECT status FROM result.run WHERE run_id='bad'").fetchone()[0] == "failed"
    for table in ("inventory", "service", "flow", "flow_client_ip"):
        assert clean.execute(f"SELECT count(*) FROM result.{table} WHERE run_id='bad'").fetchone()[0] == 0
    assert clean.execute("SELECT last_run_id FROM ops.api_history").fetchone()[0] == "old"


def test_sql_error_after_normalization_rolls_back_priority_copies_and_history(clean):
    import psycopg
    publish(clean, "old")
    with pytest.raises(psycopg.errors.CheckViolation):
        publish(clean, "bad", edit=lambda inv: inv["sade.apis"][0].update({"sade.status": "invalid"}))
    assert latest(clean) == "old"
    assert clean.execute("SELECT count(*) FROM result.inventory WHERE run_id='bad'").fetchone()[0] == 0
    assert clean.execute("SELECT last_run_id FROM ops.api_history").fetchone()[0] == "old"


def test_old_writer_still_stores_unassessed_without_rewriting_legacy_payload(clean):
    result, flow = build_results(source("legacy"))
    for api in result["sade.apis"]:
        del api["sade.priority"]
    expected = deepcopy(result["sade.apis"][0])
    start_run(clean, "legacy", {}, 2, WINDOW)
    save_results(clean, "legacy", result, flow)
    payload, grade, status = clean.execute("SELECT payload,priority_grade,priority_status FROM result.inventory").fetchone()
    assert payload == expected and (grade, status) == (None, "unassessed")
    assert clean.execute("SELECT priority_rule_version FROM result.run WHERE run_id='legacy'").fetchone()[0] is None


@pytest.mark.parametrize("failure", [None, "lease", "inputs"])
def test_worker_priority_publication_requires_valid_lease_and_input_snapshot(clean, monkeypatch, failure):
    from sade_analysis_worker.mapping import worker
    publish(clean, "old")
    clean.execute("DELETE FROM ops.jobs")
    identifier = jobs.enqueue(clean, "mapping", {}, created_by="priority-test")
    job = jobs.claim(clean, ["mapping"], "priority-test")
    used = {"settings": 2}
    monkeypatch.setattr(worker, "new_run_id", lambda: "job-run")
    monkeypatch.setattr(worker, "_renew", lambda *args: None)
    monkeypatch.setattr(worker, "read_main", lambda *args, **kwargs: SimpleNamespace(
        inputs=source("job-run"), settings_version=2, used=deepcopy(used)))
    def build(inputs, count, *, origin_address_sink=None):
        result = build_results(inputs, count, origin_address_sink=origin_address_sink)
        if failure == "lease":
            clean.execute("UPDATE ops.jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (identifier,))
        elif failure == "inputs":
            used["settings"] = 3
        return result
    result = worker.run_mapping_job(clean, job, heartbeat_conn=object(), build=build)
    if failure:
        assert result["status"] == ("lost_lease" if failure == "lease" else "error")
        assert latest(clean) == "old"
        assert clean.execute("SELECT count(*) FROM result.inventory WHERE run_id='job-run'").fetchone()[0] == 0
        assert clean.execute("SELECT status FROM ops.jobs WHERE id=%s", (identifier,)).fetchone()[0] != "done"
    else:
        assert result["status"] == "done" and latest(clean) == "job-run"
        assert clean.execute("SELECT priority_rule_version FROM result.run WHERE run_id='job-run'").fetchone()[0] == RULE_VERSION
        assert clean.execute("SELECT status,result_ref FROM ops.jobs WHERE id=%s", (identifier,)).fetchone() == ("done", "job-run")
        payload = clean.execute("SELECT payload->'sade.priority' FROM result.inventory WHERE run_id='job-run'").fetchone()[0]
        jsonschema.validate(payload, SCHEMA)


@pytest.mark.parametrize("change", ["settings", "file"])
def test_folder_publication_rechecks_real_settings_and_file_fingerprints(clean, monkeypatch, tmp_path, change):
    import json
    import shutil
    from sade_analysis_worker.mapping import entry, MappingRetryableError
    from .test_store_db import INPUTS
    publish(clean, "old")
    for file in INPUTS.glob("*.json"):
        shutil.copy(file, tmp_path / file.name)
    original = entry.build_results
    def changed(inputs, counts, *, origin_address_sink=None):
        result = original(inputs, counts, origin_address_sink=origin_address_sink)
        if change == "settings":
            clean.execute("INSERT INTO ops.settings(version,payload) VALUES (3,%s::jsonb)", (json.dumps(SCENARIO_SETTINGS),))
        else:
            path = tmp_path / "code_inventory.json"
            value = json.loads(path.read_text())
            value["repo"]["commit"] = "different-source-snapshot"
            path.write_text(json.dumps(value))
        return result
    monkeypatch.setattr(entry, "build_results", changed)
    with pytest.raises(MappingRetryableError):
        entry.map_available_inputs(clean, tmp_path, logs="folder", run_id="bad")
    assert latest(clean) == "old"
    assert clean.execute("SELECT count(*) FROM result.inventory WHERE run_id='bad'").fetchone()[0] == 0
    assert clean.execute("SELECT status FROM result.run WHERE run_id='bad'").fetchone()[0] == "failed"


def test_explicit_staging_keeps_real_code_judgment_refs_and_independent_versions(clean):
    from uuid import uuid4
    import os
    from sade_code_worker.github_source_reader import SourceSnapshot
    from sade_code_worker.scan import scan_snapshot
    from sade_code_worker.result_publisher import publish as publish_bundle
    from sade_code_worker.analysis.sensitive.pipeline import analyze_staged
    from sade_common.tables.code_sensitive import digest
    from sade_analysis_worker.mapping.staging import map_staged, mapping_stale
    snapshot = SourceSnapshot("synthetic/prio", "https://example.invalid/synthetic/prio", "a" * 40, None, {
        "app/src/main/resources/application.yml": "spring:\n  application:\n    name: shop\n",
        "app/src/main/java/x/Api.java": '@RestController class Api { @PermitAll @DeleteMapping("/items") void remove() {} }',
    })
    bundle = scan_snapshot(snapshot, "explicit-priority-source")
    job_id = jobs.enqueue(clean, "test-publish", {}, created_by="priority-test")
    parent = publish_bundle(clean, {"id": job_id, "payload": {"source_id": str(uuid4()), "repo": "synthetic/prio", "branch": "test"}}, bundle)
    analyze_staged(parent, rules={}, analysis_at="2026-11-15T00:00:00Z", database_url=os.environ["SADE_TEST_DATABASE_URL"])
    run_id, is_latest = map_staged(clean, parent, digest({}), run_id="explicit")
    assert is_latest and run_id == "explicit" and not mapping_stale(clean, run_id)
    payload = clean.execute("SELECT payload->'sade.priority' FROM result.inventory WHERE run_id='explicit'").fetchone()[0]
    jsonschema.validate(payload, SCHEMA)
    # @PermitAll alone does not establish that JSR-250 method security is enabled.
    assert payload["context"]["anonymous_allowed"] is None
    assert payload["context"]["W"] is True
    assert payload["quality"]["log_window"] == {"from": None, "to": None}
    assert any(e["input_ref"] == "staging.code_inventory:" + parent for e in payload["evidence"] if e["signal"] == "anonymous_allowed")
    assert clean.execute("SELECT rule_version,priority_rule_version FROM result.run WHERE run_id='explicit'").fetchone() == (digest({}), RULE_VERSION)
    clean.execute("UPDATE result.run SET priority_rule_version=NULL WHERE run_id='explicit'")
    assert mapping_stale(clean, run_id)


def test_publish_waits_on_inputs_without_holding_latest_lock(clean):
    import os
    import queue
    import threading
    import time
    import psycopg
    from sade_common import mapping_jobs
    from sade_analysis_worker.mapping.store import LATEST_LOCK
    pid_queue, outcomes = queue.Queue(), queue.Queue()
    def concurrent_publish():
        try:
            with psycopg.connect(os.environ["SADE_TEST_DATABASE_URL"], autocommit=True) as other:
                pid_queue.put(other.info.backend_pid)
                publish(other, "concurrent")
            outcomes.put(None)
        except BaseException as error:
            outcomes.put(error)
    thread = threading.Thread(target=concurrent_publish)
    try:
        with clean.transaction():
            mapping_jobs.lock_inputs(clean)
            thread.start()
            pid = pid_queue.get(timeout=5)
            deadline = time.monotonic() + 5
            while True:
                clean.execute("SELECT pg_stat_clear_snapshot()")
                waiting = clean.execute("SELECT wait_event_type,wait_event FROM pg_stat_activity WHERE pid=%s", (pid,)).fetchone()
                if waiting == ("Lock", "advisory"):
                    break
                assert time.monotonic() < deadline, "publication did not wait for the input boundary"
                time.sleep(0.01)
            assert clean.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s))", (LATEST_LOCK,)).fetchone()[0] is True
    finally:
        if thread.ident is not None:
            thread.join(timeout=10)
    assert not thread.is_alive()
    assert outcomes.get(timeout=1) is None
    assert latest(clean) == "concurrent"
