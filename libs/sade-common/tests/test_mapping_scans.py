"""Which code scans go into the results: the latest successful scan per source, repository and scan root."""
from contextlib import contextmanager
from datetime import datetime, timedelta

import pytest

from sade_common.mapping_jobs import selected_scans

T0 = datetime(2026, 11, 13, 1, 46)


def scan(identifier, branch, minutes, *, repo="acme/shop", source="src-1", root=None):
    ref = {"source_id": source, "repo": repo, "branch": branch}
    if root:
        ref["scan_root"] = root
    return identifier, ref, T0 + timedelta(minutes=minutes)


class Conn:
    """Answers the one query selected_scans runs, newest first as the SQL orders them."""

    def __init__(self, rows):
        self.rows = sorted(rows, key=lambda r: (r[2], r[0]), reverse=True)

    @contextmanager
    def cursor(self, row_factory=None):
        rows = self.rows

        class Cursor:
            def execute(self, sql, params=None):
                pass

            def fetchall(self):
                return rows

        yield Cursor()


def ids(rows):
    return [identifier for _, identifier, _ in selected_scans(Conn(rows))]


def test_another_branch_of_the_same_repository_replaces_the_earlier_scan():
    # The 11-13 feat/codeowners scan and the 11-18 sade-poc scan of one repository used to both
    # be selected, so the same services came twice and every mapping failed.
    assert ids([scan("old", "feat/codeowners", 0), scan("new", "sade-poc", 7000)]) == ["new"]


def test_rescanning_the_same_branch_keeps_only_the_latest():
    assert ids([scan("a", "main", 0), scan("b", "main", 10)]) == ["b"]


def test_different_repositories_and_scan_roots_stay_separate():
    rows = [scan("shop", "main", 0), scan("billing", "main", 1, repo="acme/billing"),
            scan("orders", "main", 2, root="services/orders"), scan("pay", "dev", 3, root="services/pay")]
    assert sorted(ids(rows)) == ["billing", "orders", "pay", "shop"]


def test_the_same_repository_through_two_connections_stays_separate():
    rows = [scan("cloud", "main", 0, source="github-com"), scan("onprem", "main", 1, source="ghe")]
    assert sorted(ids(rows)) == ["cloud", "onprem"]


def test_two_latest_scans_requested_at_the_same_time_are_still_refused():
    with pytest.raises(ValueError, match="Ambiguous scan request order"):
        ids([scan("x", "main", 5), scan("y", "dev", 5)])
