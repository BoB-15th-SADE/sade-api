"""PostgreSQL test (skipped unless SADE_TEST_DATABASE_URL is set): the CSV upload list and a deletion after the newest log
analysis on /api/logs/status and /api/v1/status (services/log_store.py). ClickHouse does not answer here (conftest), so
its counts are null; a deletion alone makes the analysis out of date. All values are made up."""
from sade_backend.services import log_store


def test_uploads_are_listed_newest_first(client, conn):
    first = log_store.record_upload(conn, file_name="a.csv", profile="p", since="2026-11-09 01:00:00.000",
                                    until="2026-11-09 01:00:01.000", rows_in_file=3, rows_stored=3, time_mapped=True)
    second = log_store.record_upload(conn, file_name="b.csv", profile="p", since="2026-11-09 01:00:02.000",
                                     until="2026-11-09 01:00:03.000", rows_in_file=4, rows_stored=0, time_mapped=False,
                                     rows_already_sent=3, rows_empty=1, older_than_retention=0)
    try:
        before = log_store.upload_summary(conn)
        answer = client.get("/api/logs/csv/uploads").json()
        uploads = answer["uploads"]
        assert [u["id"] for u in uploads[:2]] == [second, first]
        assert uploads[0]["file_name"] == "b.csv" and uploads[0]["time_mapped"] is False and uploads[0]["deleted_at"] is None
        assert (uploads[0]["rows_already_sent"], uploads[0]["rows_empty"], uploads[0]["older_than_retention"]) == (3, 1, 0)
        assert uploads[1]["rows_already_sent"] is None  # not given: unknown
        assert answer["summary"] == before and before["files"] >= 2
        conn.execute("UPDATE ops.log_csv_upload SET deleted_at = now() WHERE id = %s", (second,))
        assert log_store.upload_summary(conn) == {"files": before["files"] - 1, "rows_stored": before["rows_stored"]}
    finally:
        conn.execute("DELETE FROM ops.log_csv_upload WHERE id IN (%s, %s)", (first, second))


def test_a_deletion_after_the_log_analysis_shows_on_both_status_answers(client, conn):
    analysis = conn.execute(
        "INSERT INTO staging.log_inventory (source_ref, status, payload, created_at)"
        " VALUES ('{}', 'done', '{}', now() - interval '1 hour') RETURNING id").fetchone()[0]
    deletion = conn.execute("INSERT INTO ops.log_deletion (source, rows) VALUES ('kafka', 40) RETURNING id").fetchone()[0]
    log_store.forget_cache()
    try:
        logs = client.get("/api/v1/status").json()["logs"]
        assert logs["deletions_since_analysis"] == 1 and logs["rows_deleted_since_analysis"] == 40
        assert logs["out_of_date"] is True and logs["rows_since_analysis"] is None
        assert client.get("/api/v1/status").json()["results_stale"] is True
        fresh = client.get("/api/logs/status").json()["freshness"]
        assert fresh["out_of_date"] is True and fresh["last_analysis_at"] is not None
    finally:
        conn.execute("DELETE FROM ops.log_deletion WHERE id = %s", (deletion,))
        conn.execute("DELETE FROM staging.log_inventory WHERE id = %s", (analysis,))
