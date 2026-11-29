"""GET /status analysis_failure: why the newest mapping failed after the shown run, without a database."""
from datetime import datetime, timezone

from sade_backend.services.results import Run, analysis_failure

RUN = Run(run_id="run-1", finished_at=datetime(2026, 11, 13, 1, 54, tzinfo=timezone.utc), inputs={})
LATER = datetime(2026, 11, 18, 7, 58, tzinfo=timezone.utc)
EARLIER = datetime(2026, 11, 12, 0, 0, tzinfo=timezone.utc)


class Conn:
    def __init__(self, row):
        self.row = row

    def execute(self, sql, params=None):
        row = self.row

        class Result:
            def fetchone(self):
                return row

        return Result()


def job(status="failed", error="ValueError: mapping failed", finished_at=LATER):
    return {"status": status, "error": error, "finished_at": finished_at}


def test_names_the_service_two_scans_both_have():
    found = analysis_failure(Conn(job(error="ValueError: Ambiguous service ownership: tax")), RUN)
    assert found == {"failed_at": LATER, "reason": "service_in_two_scans", "service": "tax"}


def test_names_two_scans_requested_at_once():
    found = analysis_failure(Conn(job(error="ValueError: Ambiguous scan request order")), RUN)
    assert found["reason"] == "scan_order" and found["service"] is None


def test_any_other_error_is_unknown_and_shows_no_text():
    found = analysis_failure(Conn(job(error="KeyError: mapping failed")), RUN)
    assert found == {"failed_at": LATER, "reason": "unknown", "service": None}


def test_nothing_when_the_newest_mapping_did_not_fail():
    for status in ("done", "queued", "running"):
        assert analysis_failure(Conn(job(status=status)), RUN) is None
    assert analysis_failure(Conn(None), RUN) is None


def test_nothing_once_a_run_finished_after_the_failure():
    assert analysis_failure(Conn(job(finished_at=EARLIER)), RUN) is None


def test_a_failure_before_any_run_is_reported():
    assert analysis_failure(Conn(job()), None)["reason"] == "unknown"
