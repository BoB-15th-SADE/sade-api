"""Step 3a: the scenario folder written to the result tables (postgres_tables.md chapter 3).

The PostgreSQL tests are skipped unless SADE_TEST_DATABASE_URL is set; there is no default address
(implementation_guide.md 3장). Use the mapper's own container `sade-mapper-dbtest` on port 55432, started
with compose.dbtest.yaml next to this file. The module drops and rebuilds the staging, result and ops
schemas from db/postgres/migrations, so it refuses any database not named `sade_test`.
"""

import hashlib
import copy
from dataclasses import replace
import json
import os
import shutil
from pathlib import Path

import psycopg
import pytest
from psycopg import sql

from sade_analysis_worker.mapping import MappingRetryableError, build_results
from sade_analysis_worker.mapping.entry import map_available_inputs
from sade_analysis_worker.mapping.files import FileCounts, read_folder
from sade_analysis_worker.mapping.staging_logs import LogInputError
from sade_analysis_worker.mapping.store import DEFAULT_SETTINGS, read_settings, save_results, start_run
from sade_analysis_worker.mapping.priority import RULE_VERSION
from sade_analysis_worker.mapping.priority_v4 import comparable_sort_usage
from .conftest import without_priority
from sade_common import db

HERE = Path(__file__).parent
INPUTS = HERE / "inputs"
EXPECTED_INVENTORY = json.loads((HERE / "expected" / "result_inventory.json").read_text(encoding="utf-8"))
EXPECTED_FLOW = json.loads((HERE / "expected" / "result_flow.json").read_text(encoding="utf-8"))
SCENARIO_SETTINGS = {k: v for k, v in json.loads((INPUTS / "settings.json").read_text(encoding="utf-8")).items() if k not in ("version", "updated_at")}
TEST_URL = os.environ.get("SADE_TEST_DATABASE_URL")
MIGRATIONS = Path(__file__).resolve().parents[4] / "db" / "postgres" / "migrations"


# ---- without a database ------------------------------------------------------------------------


def test_folder_gives_the_expected_results():
    loaded = read_folder(INPUTS, "run-test-1", SCENARIO_SETTINGS)
    inventory, flow = build_results(loaded.inputs, loaded.count_calls_by_path)
    assert without_priority(inventory) == EXPECTED_INVENTORY
    assert flow == EXPECTED_FLOW
    assert loaded.log_window == loaded.inputs.log_inventory["sade.window"]
    names = {source: [f["name"] for f in files["files"]] for source, files in loaded.used.items()}
    assert "settings.json" not in sum(names.values(), [])  # settings come from ops.settings
    assert "spec_upload_admin-service.json" in names["spec"] and "path_counts.json" in names["log"]
    assert all(len(f["sha256"]) == 64 for files in loaded.used.values() for f in files["files"])


def _contract_named_copy(tmp_path):
    """The scenario folder with openapi_generated_{service}.json moved to OpenAPI/{service}.json."""
    (tmp_path / "OpenAPI").mkdir()
    for path in INPUTS.iterdir():
        if path.name.startswith("openapi_generated_"):
            shutil.copy(path, tmp_path / "OpenAPI" / path.name[len("openapi_generated_") :])
        else:
            shutil.copy(path, tmp_path)
    return tmp_path


def test_contract_names_give_the_same_results(tmp_path):
    folder = _contract_named_copy(tmp_path)
    assert not list(folder.glob("openapi_generated_*"))
    loaded = read_folder(folder, "run-test-1", SCENARIO_SETTINGS)
    inventory, flow = build_results(loaded.inputs, loaded.count_calls_by_path)
    assert without_priority(inventory) == EXPECTED_INVENTORY
    assert flow == EXPECTED_FLOW
    code_files = [f["name"] for f in loaded.used["code"]["files"]]
    assert "OpenAPI/order-service.json" in code_files and "OpenAPI/payment-service.json" in code_files


def test_same_service_under_both_names_fails(tmp_path):
    folder = _contract_named_copy(tmp_path)
    shutil.copy(INPUTS / "openapi_generated_order-service.json", folder)
    with pytest.raises(ValueError) as error:
        read_folder(folder, "r", SCENARIO_SETTINGS)
    assert "OpenAPI/order-service.json" in str(error.value) and "openapi_generated_order-service.json" in str(error.value)


def test_unknown_files_are_logged(tmp_path, caplog):
    folder = _contract_named_copy(tmp_path)
    (folder / "code-inventory.json").write_text("{}", encoding="utf-8")  # not the contract name
    (folder / "OpenAPI" / "notes.txt").write_text("", encoding="utf-8")
    (folder / "extra").mkdir()
    (folder / "extra" / "log_flow.json").write_text("{}", encoding="utf-8")
    with caplog.at_level("WARNING", logger="sade_analysis_worker.mapping"):
        loaded = read_folder(folder, "r", SCENARIO_SETTINGS)
    assert loaded.unread == ["OpenAPI/notes.txt", "code-inventory.json", "extra/log_flow.json", "settings.json"]
    message = " ".join(r.getMessage() for r in caplog.records)
    assert all(name in message for name in loaded.unread)


def test_folder_without_path_counts_cannot_split(tmp_path):
    for path in INPUTS.iterdir():
        if path.name != "path_counts.json":
            shutil.copy(path, tmp_path)
    loaded = read_folder(tmp_path, "r", SCENARIO_SETTINGS)
    with pytest.raises(MappingRetryableError):
        build_results(loaded.inputs, loaded.count_calls_by_path)


# ---- PostgreSQL --------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def conn():
    if not TEST_URL:
        pytest.skip("SADE_TEST_DATABASE_URL is not set")
    with db.connect(TEST_URL) as c:
        c.rollback()  # connect() leaves its check query's transaction open
        c.autocommit = True
        name = c.execute("SELECT current_database()").fetchone()[0]
        if name != "sade_test":
            pytest.fail(f"refusing to rebuild database {name!r}: only sade_test is rebuilt")
        c.execute("DROP SCHEMA IF EXISTS staging, result, ops CASCADE")
        for sql in sorted(MIGRATIONS.glob("*.sql")):
            c.execute(sql.read_text(encoding="utf-8"))
        yield c


@pytest.fixture
def clean(conn):
    """Empty result tables and the scenario settings as ops.settings version 2."""
    conn.execute("DELETE FROM result.run")
    conn.execute("DELETE FROM ops.api_history")
    conn.execute("DELETE FROM ops.api_owners")
    conn.execute("DELETE FROM staging.log_flow")
    conn.execute("DELETE FROM staging.log_inventory")
    conn.execute("DELETE FROM ops.settings WHERE version > 1")
    conn.execute("INSERT INTO ops.settings (version, payload) VALUES (2, %s::jsonb)", (json.dumps(SCENARIO_SETTINGS),))
    return conn


def map_folder(conn, folder, *, logs="folder", count_calls=None):
    outcome = map_available_inputs(conn, folder, logs=logs, count_calls=count_calls)
    return outcome.run_id, outcome.latest


def runs(conn):
    return conn.execute("SELECT run_id, status, is_latest FROM result.run ORDER BY started_at").fetchall()


def test_stricter_code_auth_publishes_auditable_management_gap(clean):
    from sade_analysis_worker.mapping import MappingInputs, SpecUpload
    from .test_priority import declaration, declared_api
    from .test_rules import inventory, spec

    run_id = "run-stricter-code"
    api = declared_api("GET", [declaration("PreAuthorize", ["isAuthenticated()"])])
    official = spec({"/items": {"get": {"security": [], "responses": {}}}})
    result, flow = build_results(MappingInputs(run_id, settings_version=2, code_inventory=inventory(api),
                                               spec_uploads=[SpecUpload("shop", official)]))
    start_run(clean, run_id, {}, 2, None, priority_rule_version=RULE_VERSION)
    save_results(clean, run_id, result, flow)
    payload, = clean.execute("SELECT payload FROM result.inventory WHERE run_id = %s", (run_id,)).fetchone()
    priority = payload["sade.priority"]
    assert priority["grade"] == "P3" and priority["matched_rules"] == ["P3_MAINTENANCE"]
    assert priority["signals"]["D"] is True and priority["signals"]["H"] is False
    refs = next(r["evidence_ids"] for r in priority["reasons"] if r["code"] == "P3_MAINTENANCE")
    linked = [e for e in priority["evidence"] if e["id"] in refs]
    assert any(e["signal"] == "D" and e["value"] is True for e in linked)
    assert {(e["source"], e["value"]) for e in linked if e["signal"] == "anonymous_allowed"} == {
        ("spec", True), ("code", False)}


def count(conn, table, run_id):
    query = sql.SQL("SELECT count(*) FROM {} WHERE run_id = %s").format(sql.Identifier("result", table))
    return conn.execute(query, (run_id,)).fetchone()[0]


def test_scenario_is_stored(clean):
    conn = clean
    run_id, latest = map_folder(conn, INPUTS)
    assert latest
    assert runs(conn) == [(run_id, "done", True)]
    assert count(conn, "inventory", run_id) == len(EXPECTED_INVENTORY["sade.apis"]) == 18
    assert count(conn, "service", run_id) == len(EXPECTED_INVENTORY["sade.services"]) == 5
    assert count(conn, "flow", run_id) == 1

    # payloads are the expected files, row for row
    stored = conn.execute("SELECT api_key, payload FROM result.inventory WHERE run_id = %s", (run_id,)).fetchall()
    assert without_priority(dict(stored)) == {api["sade.api_key"]: api for api in EXPECTED_INVENTORY["sade.apis"]}
    services = conn.execute("SELECT service, payload FROM result.service WHERE run_id = %s", (run_id,)).fetchall()
    assert dict(services) == {s["sade.service"]: s for s in EXPECTED_INVENTORY["sade.services"]}
    flow = conn.execute("SELECT payload FROM result.flow WHERE run_id = %s", (run_id,)).fetchone()[0]
    expected_flow = copy.deepcopy(EXPECTED_FLOW)
    expected_flow["nodes"][0]["client_origin"]["settings_version"] = 2
    assert flow == {**expected_flow, "sade.run_id": run_id}

    # run record
    inputs, rule_version, settings_version, log_window, finished_at = conn.execute(
        "SELECT inputs, rule_version, settings_version, log_window, finished_at FROM result.run WHERE run_id = %s", (run_id,)
    ).fetchone()
    assert settings_version == "2" and rule_version is None and finished_at is not None
    assert set(inputs) == {"code", "spec", "log"}
    hashes = {f["name"]: f["sha256"] for files in inputs.values() for f in files["files"]}
    assert hashes["code_inventory.json"] == hashlib.sha256((INPUTS / "code_inventory.json").read_bytes()).hexdigest()
    assert len(hashes) == len([p for p in INPUTS.iterdir() if p.name != "settings.json"])
    assert log_window == json.loads((INPUTS / "log_inventory.json").read_text(encoding="utf-8"))["sade.window"]


def test_search_columns_come_from_payload(clean):
    conn = clean
    run_id, _ = map_folder(conn, INPUTS)
    rows = conn.execute(
        "SELECT service, method, path_template, status, has_sensitive, calls, last_seen, exposure, reachable,"
        " gateway_bypass, external, auth_summary, sensitive_count, base_url, payload FROM result.inventory WHERE run_id = %s",
        (run_id,),
    ).fetchall()
    for service, method, path, status, has_sensitive, calls, last_seen, exposure, reachable, bypass, external, auth, n, base_url, api in rows:
        assert (service, method, path, status) == (api["sade.service"], api["http.request.method"], api["sade.path_template"], api["sade.status"])
        assert (has_sensitive, n) == (bool(api["sade.sensitive_labels"]), len(api["sade.sensitive_labels"]))
        assert calls == api["sade.usage"]["calls"]
        assert (last_seen is None) == (api["sade.usage"]["last_seen"] is None)
        assert (exposure, reachable, bypass, external) == (api["sade.exposure"], api["sade.reachable"], api["sade.gateway_bypass"], api["sade.external"])
        assert auth == api["sade.access"]["auth_summary"]
        assert base_url == (api["sade.base_urls"][0]["url"] if api["sade.base_urls"] else None)
    assert any(r[13] is not None for r in rows) and any(r[13] is None for r in rows)


def test_second_run_becomes_latest_and_first_stays(clean):
    conn = clean
    first, _ = map_folder(conn, INPUTS)
    second, latest = map_folder(conn, INPUTS)
    assert latest
    assert runs(conn) == [(first, "done", False), (second, "done", True)]
    assert count(conn, "inventory", first) == count(conn, "inventory", second) == len(EXPECTED_INVENTORY["sade.apis"])


def test_failed_run_keeps_the_latest(clean, tmp_path):
    conn = clean
    good, _ = map_folder(conn, INPUTS)
    for path in INPUTS.iterdir():
        if path.name != "path_counts.json":  # the scenario needs a split count, so the build fails
            shutil.copy(path, tmp_path)
    with pytest.raises(MappingRetryableError):
        map_folder(conn, tmp_path)
    (bad, status, latest), = [r for r in runs(conn) if r[0] != good]
    assert (status, latest) == ("failed", False)
    assert runs(conn)[0] == (good, "done", True)
    assert conn.execute("SELECT finished_at IS NOT NULL FROM result.run WHERE run_id = %s", (bad,)).fetchone()[0]
    assert count(conn, "inventory", bad) == count(conn, "service", bad) == count(conn, "flow", bad) == 0


def test_failure_while_saving_leaves_no_rows(clean):
    conn = clean
    good, _ = map_folder(conn, INPUTS)
    loaded = read_folder(INPUTS, "run-bad-save", SCENARIO_SETTINGS)
    inventory, flow = build_results(replace(loaded.inputs, settings_version=2), loaded.count_calls_by_path)
    inventory["sade.apis"][-1] = {**inventory["sade.apis"][-1], "sade.status": "not-a-status"}  # breaks the CHECK
    from sade_analysis_worker.mapping.store import run_mapping

    with pytest.raises(psycopg.errors.CheckViolation):
        run_mapping(conn, "run-bad-save", loaded.used, 2, loaded.log_window, lambda: (inventory, flow))
    assert ("run-bad-save", "failed", False) in runs(conn)
    assert (good, "done", True) in runs(conn)
    assert count(conn, "inventory", "run-bad-save") == count(conn, "service", "run-bad-save") == 0


def test_late_run_with_older_inputs_does_not_take_over(clean):
    conn = clean
    loaded = read_folder(INPUTS, "run-old", SCENARIO_SETTINGS)
    inventory, flow = build_results(replace(loaded.inputs, settings_version=2), loaded.count_calls_by_path)
    start_run(conn, "run-old", loaded.used, 2, loaded.log_window, priority_rule_version=RULE_VERSION)  # started first, finishes last
    newer, _ = map_folder(conn, INPUTS)
    assert save_results(conn, "run-old", inventory, flow) is False
    assert runs(conn) == [("run-old", "done", False), (newer, "done", True)]
    assert count(conn, "inventory", "run-old") == len(EXPECTED_INVENTORY["sade.apis"])  # kept, readable by run_id


# ---- ops.api_history (#87) ---------------------------------------------------------------------


def _history(conn):
    rows = conn.execute("SELECT api_key, first_found_at, last_found_at, first_called_at, last_called_at, last_run_id"
                        " FROM ops.api_history").fetchall()
    return {r[0]: tuple(r[1:]) for r in rows}


def _started(conn, run_id):
    return conn.execute("SELECT started_at FROM result.run WHERE run_id = %s", (run_id,)).fetchone()[0]


def _save_run(conn, run_id, edit):
    """A run of the scenario whose inventory `edit` changed first (e.g. the logs are gone)."""
    loaded = read_folder(INPUTS, run_id, SCENARIO_SETTINGS)
    inventory, flow = build_results(replace(loaded.inputs, settings_version=2), loaded.count_calls_by_path)
    edit(inventory)
    for api in inventory["sade.apis"]:
        priority, usage = api["sade.priority"], api["sade.usage"]
        priority["reference"].update(calls=usage["calls"], last_called_at=usage["last_seen"])
        sort = priority["assessment"]["sort"]
        if sort["calls"] is not None or sort["last_called_at"] is not None:
            sort["calls"], sort["last_called_at"] = comparable_sort_usage(loaded.log_window, usage["calls"], usage["last_seen"])
    start_run(conn, run_id, loaded.used, 2, loaded.log_window, priority_rule_version=RULE_VERSION)
    save_results(conn, run_id, inventory, flow)
    return inventory


def _without_logs(inventory):
    for api in inventory["sade.apis"]:
        api["sade.usage"] = {**api["sade.usage"], "calls": 0, "first_seen": None, "last_seen": None,
                             "status_counts": {}, "reason": "not_called"}


def test_history_keeps_the_last_call_after_the_logs_are_gone(clean):
    """Run 1 saw calls; the logs then passed the retention, so run 2 sees none and one API is gone: the call times
    stay run 1's, the found times move, and the gone API keeps its row."""
    conn = clean
    first, _ = map_folder(conn, INPUTS)
    called = {a["sade.api_key"]: a["sade.usage"] for a in EXPECTED_INVENTORY["sade.apis"] if a["sade.usage"]["calls"]}
    assert called and len(called) < len(EXPECTED_INVENTORY["sade.apis"])
    before = _history(conn)
    assert set(before) == {a["sade.api_key"] for a in EXPECTED_INVENTORY["sade.apis"]}
    for key, (found_first, found_last, call_first, call_last, run_id) in before.items():
        assert found_first == found_last == _started(conn, first) and run_id == first
        assert (call_last is None) == (key not in called) and (call_first is None) == (key not in called)
    gone = sorted(called)[0]

    def logs_gone(inventory):
        _without_logs(inventory)
        inventory["sade.apis"] = [a for a in inventory["sade.apis"] if a["sade.api_key"] != gone]

    _save_run(conn, "run-no-logs", logs_gone)
    after = _history(conn)
    assert set(after) == set(before)  # the gone API's row is not deleted
    for key, (found_first, found_last, call_first, call_last, run_id) in after.items():
        assert (call_first, call_last) == before[key][2:4]
        assert found_first == before[key][0]
        if key == gone:
            assert (found_last, run_id) == (before[key][1], first)
        else:
            assert (found_last, run_id) == (_started(conn, "run-no-logs"), "run-no-logs")


def test_history_call_times_only_widen(clean):
    conn = clean
    map_folder(conn, INPUTS)
    key = next(a["sade.api_key"] for a in EXPECTED_INVENTORY["sade.apis"] if a["sade.usage"]["calls"])
    before = _history(conn)[key]

    def older_calls(inventory):
        for api in inventory["sade.apis"]:
            if api["sade.api_key"] == key:
                api["sade.usage"] = {**api["sade.usage"], "first_seen": "2020-01-01T00:00:00Z",
                                     "last_seen": "2020-01-02T00:00:00Z"}

    inventory = _save_run(conn, "run-older-calls", older_calls)
    priority = next(api["sade.priority"] for api in inventory["sade.apis"] if api["sade.api_key"] == key)
    assert priority["reference"]["last_called_at"] == "2020-01-02T00:00:00Z"
    assert priority["assessment"]["sort"]["last_called_at"] is None
    assert priority["assessment"]["sort"]["calls"] is None
    after = _history(conn)[key]
    assert after[2].year == 2020 and after[3] == before[3]  # an earlier first call is taken, an earlier last is not


def test_history_late_run_does_not_move_found_times_back(clean):
    conn = clean
    loaded = read_folder(INPUTS, "run-old", SCENARIO_SETTINGS)
    inventory, flow = build_results(replace(loaded.inputs, settings_version=2), loaded.count_calls_by_path)
    start_run(conn, "run-old", loaded.used, 2, loaded.log_window, priority_rule_version=RULE_VERSION)  # started first, finishes last
    newer, _ = map_folder(conn, INPUTS)
    save_results(conn, "run-old", inventory, flow)
    for found_first, found_last, _first_call, _last_call, run_id in _history(conn).values():
        assert found_first == _started(conn, "run-old") and found_last == _started(conn, newer) and run_id == newer


def test_history_migration_fills_from_the_latest_run_and_runs_again(clean):
    """Upgrading an installation: the migration fills ops.api_history once from the latest run; run again it
    neither fails nor changes rows already there."""
    conn = clean
    map_folder(conn, INPUTS)
    latest, _ = map_folder(conn, INPUTS)
    kept = _history(conn)
    conn.execute("DELETE FROM ops.api_history")
    migration = (MIGRATIONS / "202611112252_api_history.sql").read_text(encoding="utf-8")
    conn.execute(migration)
    filled = _history(conn)
    assert set(filled) == set(kept)
    for key, (found_first, found_last, call_first, call_last, run_id) in filled.items():
        assert found_first == found_last == _started(conn, latest) and run_id == latest
        assert (call_first, call_last) == kept[key][2:4]
    conn.execute("UPDATE ops.api_history SET last_run_id = 'kept'")
    conn.execute(migration)
    assert {r[4] for r in _history(conn).values()} == {"kept"}


def test_settings_defaults_without_rows(clean):
    conn = clean
    conn.execute("DELETE FROM ops.settings")
    try:
        assert read_settings(conn) == (DEFAULT_SETTINGS, None)
    finally:
        conn.execute("INSERT INTO ops.settings (version, payload) VALUES (1, %s::jsonb)", (json.dumps(DEFAULT_SETTINGS),))
    assert read_settings(conn) == (DEFAULT_SETTINGS, 1)


# ---- logs from staging (3b-1) ------------------------------------------------------------------

LOG_INVENTORY = json.loads((INPUTS / "log_inventory.json").read_text(encoding="utf-8"))
LOG_FLOW = json.loads((INPUTS / "log_flow.json").read_text(encoding="utf-8"))
PATH_COUNTS = FileCounts(json.loads((INPUTS / "path_counts.json").read_text(encoding="utf-8")))


def put_logs(conn, inventory=LOG_INVENTORY, flow=LOG_FLOW, status="done", created_at="2026-11-02T00:10:00Z"):
    """One log analysis run in staging, as log_analysis/run.py stores it. Returns the log_inventory id."""
    ref = json.dumps({"window": inventory["sade.window"]})
    inv_id = conn.execute(
        "INSERT INTO staging.log_inventory (source_ref, status, created_at, payload) VALUES (%s::jsonb, %s, %s, %s::jsonb) RETURNING id",
        (ref, status, created_at, json.dumps(inventory)),
    ).fetchone()[0]
    if flow is not None:
        conn.execute(
            "INSERT INTO staging.log_flow (source_ref, parent_id, status, created_at, payload) VALUES (%s::jsonb, %s, %s, %s, %s::jsonb)",
            (ref, inv_id, status, created_at, json.dumps(flow)),
        )
    return inv_id


def code_and_spec_only(tmp_path):
    for path in INPUTS.iterdir():
        if path.name not in ("log_inventory.json", "log_flow.json", "path_counts.json"):
            shutil.copy(path, tmp_path)
    return tmp_path


def test_staging_logs_give_the_same_results_as_files(clean, tmp_path):
    conn = clean
    inv_id = put_logs(conn)
    run_id, latest = map_folder(conn, code_and_spec_only(tmp_path), logs="staging", count_calls=PATH_COUNTS)
    assert latest
    stored = dict(conn.execute("SELECT api_key, payload FROM result.inventory WHERE run_id = %s", (run_id,)).fetchall())
    assert without_priority(stored) == {api["sade.api_key"]: api for api in EXPECTED_INVENTORY["sade.apis"]}
    services = dict(conn.execute("SELECT service, payload FROM result.service WHERE run_id = %s", (run_id,)).fetchall())
    assert services == {s["sade.service"]: s for s in EXPECTED_INVENTORY["sade.services"]}
    flow = conn.execute("SELECT payload FROM result.flow WHERE run_id = %s", (run_id,)).fetchone()[0]
    expected_flow = copy.deepcopy(EXPECTED_FLOW)
    expected_flow["nodes"][0]["client_origin"]["settings_version"] = 2
    assert flow == {**expected_flow, "sade.run_id": run_id}

    inputs, log_window = conn.execute("SELECT inputs, log_window FROM result.run WHERE run_id = %s", (run_id,)).fetchone()
    assert inputs["log"] == {"id": str(inv_id), "source_ref": {"window": LOG_INVENTORY["sade.window"]}}
    assert "files" in inputs["code"] and "files" in inputs["spec"]
    assert log_window == LOG_INVENTORY["sade.window"]


def test_staging_logs_ignore_log_files_in_the_folder(clean, caplog):
    conn = clean
    put_logs(conn, inventory={**LOG_INVENTORY, "sade.job_id": "log-2"}, flow={**LOG_FLOW, "sade.job_id": "log-2"})
    with caplog.at_level("WARNING", logger="sade_analysis_worker.mapping"):
        run_id, _ = map_folder(conn, INPUTS, logs="staging", count_calls=PATH_COUNTS)
    assert "log_inventory.json" in caplog.text and "path_counts.json" in caplog.text
    inputs = conn.execute("SELECT inputs FROM result.run WHERE run_id = %s", (run_id,)).fetchone()[0]
    assert set(inputs["log"]) == {"id", "source_ref"}


def test_staging_reads_the_newest_done_pair(clean, tmp_path):
    conn = clean
    put_logs(conn, created_at="2026-11-01T00:00:00Z")
    newest = put_logs(conn, inventory={**LOG_INVENTORY, "sade.job_id": "log-2"}, flow={**LOG_FLOW, "sade.job_id": "log-2"})
    put_logs(conn, inventory={**LOG_INVENTORY, "sade.job_id": "log-3"}, flow=None, status="running", created_at="2026-11-03T00:00:00Z")
    run_id, _ = map_folder(conn, code_and_spec_only(tmp_path), logs="staging", count_calls=PATH_COUNTS)
    assert conn.execute("SELECT inputs->'log'->>'id' FROM result.run WHERE run_id = %s", (run_id,)).fetchone()[0] == str(newest)


@pytest.mark.parametrize(
    "setup",
    [
        pytest.param(lambda conn: None, id="no rows"),
        pytest.param(lambda conn: put_logs(conn, status="running"), id="only running"),
    ],
)
def test_no_finished_log_rows_maps_without_logs(clean, tmp_path, setup):
    conn = clean
    setup(conn)
    outcome = map_available_inputs(conn, code_and_spec_only(tmp_path), logs="staging", count_calls=PATH_COUNTS)
    assert outcome.sources == {"code": True, "spec": True, "log": False}
    assert runs(conn) == [(outcome.run_id, "done", True)]
    inputs, log_window = conn.execute("SELECT inputs, log_window FROM result.run WHERE run_id = %s", (outcome.run_id,)).fetchone()
    assert inputs["log"] is None and log_window is None


@pytest.mark.parametrize(
    "setup",
    [
        pytest.param(lambda conn: put_logs(conn, flow=None), id="no flow"),
        pytest.param(lambda conn: put_logs(conn, flow={**LOG_FLOW, "sade.job_id": "log-other"}), id="flow of another job"),
        pytest.param(lambda conn: (put_logs(conn), put_logs(conn, created_at="2026-11-01T00:00:00Z")), id="two flows of one job"),
    ],
)
def test_staging_logs_that_do_not_pair_fail(clean, tmp_path, setup):
    conn = clean
    setup(conn)
    with pytest.raises(LogInputError):
        map_folder(conn, code_and_spec_only(tmp_path), logs="staging", count_calls=PATH_COUNTS)
    assert runs(conn) == []


# ---- only the sources that exist (3e) ----------------------------------------------------------

CODE_FILES = ("code_inventory.json", "code_flow.json", "sensitive_code.json", "openapi_generated_")
SPEC_FILES = ("spec_upload_", "sensitive_spec_")

# combination: (API count, {sources of an API: how many APIs}). The full set is the scenario's expected file.
COMBINATIONS = {
    "code": (9, {("code",): 9}),
    "spec": (11, {("spec",): 11}),
    "log": (11, {("log",): 11}),
    "code+spec": (15, {("code",): 4, ("spec",): 6, ("code", "spec"): 5}),
    "code+log": (15, {("code",): 3, ("log",): 6, ("code", "log"): 6}),
    "code+spec+log": (18, {("spec",): 2, ("log",): 3, ("code", "spec"): 3, ("code", "log"): 4, ("spec", "log"): 4, ("code", "spec", "log"): 2}),
}


def folder_with(tmp_path, parts):
    """Scenario code and spec files of `parts` only. An empty folder when neither is asked for."""
    for path in INPUTS.iterdir():
        if ("code" in parts and path.name.startswith(CODE_FILES)) or ("spec" in parts and path.name.startswith(SPEC_FILES)):
            shutil.copy(path, tmp_path)
    return tmp_path


def assert_no_log_values(inventory, flow):
    """Without logs, nothing that needs logs reads as zero calls seen or as a "no"."""
    for api in inventory:
        usage = api["sade.usage"]
        assert usage["reason"] == "no_logs_for_service"  # contract: calls stay an int; the screen shows "—"
        assert (usage["first_seen"], usage["last_seen"], usage["status_counts"]) == (None, None, {})
        assert api["sade.exposure"] == "unknown" and api["sade.gateway_bypass"] is None
        assert "log_ip" not in api["sade.exposure_from"] and "log_service" not in api["sade.exposure_from"]
        assert all(b["calls"] is None for b in api["sade.base_urls"])
        assert not [p for p in api["sade.external_paths"] if p["from"] == "log"]
    assert not [n for n in flow["nodes"] if n["type"] == "clients"]
    assert flow["layers"]["log"] == {"nodes": [], "edges": []}
    assert all(e["observed"] is False and e["count"] == 0 for e in flow["edges"])


@pytest.mark.parametrize("combination", list(COMBINATIONS))
def test_each_combination_of_sources_is_mapped(clean, tmp_path, combination):
    conn = clean
    parts = combination.split("+")
    if "log" in parts:
        put_logs(conn)
    folder = folder_with(tmp_path, parts) if {"code", "spec"} & set(parts) else None
    outcome = map_available_inputs(conn, folder, logs="staging", count_calls=PATH_COUNTS)

    assert outcome.sources == {source: source in parts for source in ("code", "spec", "log")}
    assert outcome.latest and runs(conn) == [(outcome.run_id, "done", True)]
    rows = conn.execute("SELECT payload FROM result.inventory WHERE run_id = %s", (outcome.run_id,)).fetchall()
    inventory = [r[0] for r in rows]
    n, by_sources = COMBINATIONS[combination]
    assert len(inventory) == n
    seen: dict[tuple, int] = {}
    for api in inventory:
        key = tuple(s for s in ("code", "spec", "log") if api["sade.sources"][s])
        seen[key] = seen.get(key, 0) + 1
    assert seen == by_sources

    inputs, log_window = conn.execute("SELECT inputs, log_window FROM result.run WHERE run_id = %s", (outcome.run_id,)).fetchone()
    assert set(inputs) == {"code", "spec", "log"}
    for source in ("code", "spec", "log"):
        assert (inputs[source] is not None) == (source in parts)
    flow = conn.execute("SELECT payload FROM result.flow WHERE run_id = %s", (outcome.run_id,)).fetchone()[0]

    for api in inventory:
        assert api["sade.access"]["auth"]["log"] == "unknown"
        if "code" not in parts:
            assert api["sade.access"]["auth"]["code"] == "unknown"
        if "spec" not in parts:
            assert api["sade.access"]["auth"]["spec"] == "unknown" and api["sade.status"] != "documented"
        if "code" not in parts and "spec" not in parts:
            assert api["sade.status"] == "unknown" and api["sade.access"]["auth_summary"] == "unknown"
            assert api["sade.sensitive_state"] in ("value_unavailable", "analyzed")
    if "log" in parts:
        assert log_window == LOG_INVENTORY["sade.window"]
    else:
        assert log_window is None
        assert_no_log_values(inventory, flow)


def test_no_input_makes_no_run(clean, tmp_path, caplog):
    conn = clean
    put_logs(conn, status="running")  # an unfinished log analysis is not an input yet
    for folder in (None, tmp_path, tmp_path / "missing"):
        with caplog.at_level("INFO", logger="sade_analysis_worker.mapping"):
            outcome = map_available_inputs(conn, folder, logs="staging", count_calls=PATH_COUNTS)
        assert (outcome.run_id, outcome.latest) == (None, False)
        assert outcome.sources == {"code": False, "spec": False, "log": False}
    assert runs(conn) == []
    assert "no inputs" in caplog.text


def test_cli_keeps_the_folder_and_staging_usage(clean, tmp_path, monkeypatch):
    from sade_analysis_worker.mapping import __main__ as cli
    from sade_analysis_worker.log_analysis import path_counts

    conn = clean
    monkeypatch.setattr(path_counts, "count_calls_by_path", PATH_COUNTS)
    put_logs(conn)
    assert cli.main([str(code_and_spec_only(tmp_path)), "--logs", "staging", "--database-url", TEST_URL]) == 0
    (run_id, status, latest), = runs(conn)
    assert (status, latest) == ("done", True)
    assert count(conn, "inventory", run_id) == len(EXPECTED_INVENTORY["sade.apis"])

    conn.execute("DELETE FROM result.run")
    conn.execute("DELETE FROM staging.log_flow")
    conn.execute("DELETE FROM staging.log_inventory")
    monkeypatch.delenv("SADE_MAPPER_INPUT_DIR", raising=False)
    assert cli.main(["--logs", "staging", "--database-url", TEST_URL]) == cli.NO_INPUT
    assert runs(conn) == []


# ---- automatic run after log analysis (job queue) -------------------------------------------


@pytest.fixture
def worker(clean, monkeypatch):
    """main.py's log analysis with the analysis replaced by storing the scenario logs (ClickHouse is not here),
    and a second connection for the mapping job's heartbeat."""
    from sade_analysis_worker import main as worker_main
    from sade_analysis_worker.mapping import worker as mapping_worker

    jobs = iter(f"log-auto-{n}" for n in range(1, 100))

    def analysis(conn):
        job_id = next(jobs)
        put_logs(conn, inventory={**LOG_INVENTORY, "sade.job_id": job_id}, flow={**LOG_FLOW, "sade.job_id": job_id},
                 created_at=f"2026-11-02T00:{len(analysis.calls):02d}:00Z")
        analysis.calls.append(job_id)
        return job_id

    analysis.calls = []
    monkeypatch.setattr(worker_main.log_analysis, "run", analysis)
    clean.execute("DELETE FROM ops.jobs WHERE kind = 'mapping'")
    with db.connect(TEST_URL, autocommit=True) as heartbeat:
        def process(**kwargs):
            return mapping_worker.process_one(clean, heartbeat_conn=heartbeat, count_calls=PATH_COUNTS, **kwargs)
        yield worker_main, clean, analysis, process
    clean.execute("DELETE FROM ops.jobs WHERE kind = 'mapping'")


def mapping_jobs(conn):
    return conn.execute("SELECT status, result_ref FROM ops.jobs WHERE kind = 'mapping' ORDER BY created_at").fetchall()


def test_new_log_analysis_makes_one_job_and_one_run(worker):
    worker_main, conn, analysis, process = worker
    worker_main.analyze(conn)
    assert mapping_jobs(conn) == [("queued", None)]
    assert process()["status"] == "done"
    (run_id, status, latest), = runs(conn)
    assert (status, latest) == ("done", True)
    assert mapping_jobs(conn) == [("done", run_id)]
    newest = conn.execute("SELECT id FROM staging.log_inventory WHERE payload->>'sade.job_id' = %s", (analysis.calls[0],)).fetchone()[0]
    assert conn.execute("SELECT inputs->'log'->>'id' FROM result.run WHERE run_id = %s", (run_id,)).fetchone()[0] == str(newest)
    assert process() is None and len(runs(conn)) == 1  # nothing left in the queue


def test_no_new_logs_no_job(worker, monkeypatch):
    worker_main, conn, _, process = worker
    monkeypatch.setattr(worker_main.log_analysis, "run", lambda conn: None)  # ClickHouse had no logs
    worker_main.analyze(conn)
    assert mapping_jobs(conn) == []
    assert process() is None and runs(conn) == []


def test_analyses_before_the_job_runs_make_one_run(worker):
    worker_main, conn, analysis, process = worker
    for _ in range(3):
        worker_main.analyze(conn)
    assert len(analysis.calls) == 3 and mapping_jobs(conn) == [("queued", None)]  # queued requests coalesce
    process()
    assert len(runs(conn)) == 1 and process() is None
    newest = conn.execute("SELECT id FROM staging.log_inventory WHERE payload->>'sade.job_id' = %s", (analysis.calls[-1],)).fetchone()[0]
    assert conn.execute("SELECT inputs->'log'->>'id' FROM result.run").fetchone()[0] == str(newest)


def test_failed_mapping_keeps_the_latest_and_the_worker(worker, caplog):
    worker_main, conn, _, process = worker
    worker_main.analyze(conn)
    process()
    (good, _, _), = runs(conn)

    def broken(inputs, count_calls, *, origin_address_sink=None):
        raise MappingRetryableError("/made/up/path 10.0.0.1")  # made-up values that must not be stored or logged

    worker_main.analyze(conn)
    with caplog.at_level("INFO"):
        assert process(build=broken)["status"] == "error"  # returned: the worker goes on
    (bad, status, latest), = [r for r in runs(conn) if r[0] != good]
    assert (status, latest) == ("failed", False)
    assert (good, "done", True) in runs(conn)
    error = conn.execute("SELECT status, error FROM ops.jobs WHERE kind = 'mapping' ORDER BY created_at DESC LIMIT 1").fetchone()
    assert error == ("queued", "MappingRetryableError: mapping failed")  # retried later
    assert "/made/up/path" not in caplog.text and "10.0.0.1" not in caplog.text
