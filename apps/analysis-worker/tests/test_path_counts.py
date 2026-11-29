"""count_calls_by_path (log_analysis/path_counts.py) with a stand-in for ClickHouse. All values are made up."""

import re

import pytest

from sade_common.paths import make_path_key

from sade_analysis_worker.log_analysis import aggregate
from sade_analysis_worker.log_analysis.path_counts import (
    COUNTS,
    SERVICE_ROWS,
    count_calls_by_path,
    path_pattern,
)
from sade_analysis_worker.log_analysis.run import PAIRS_FOR_SERVICE, ROUTE_COLUMNS_READY

WINDOW = {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}


class FakeClickHouse:
    """Answers like ClickHouse would: the gateway prefix pairs of the service, every row of the service and method
    (SERVICE_ROWS), then COUNTS rows grouped by raw path and status (already without the rows matched to a closer
    log), filtered by the pattern."""

    def __init__(self, rows, pairs=(), routes=False):
        self.rows, self.pairs, self.routes = rows, list(pairs), routes
        self.calls = []

    def __call__(self, sql, params=None):
        if sql == ROUTE_COLUMNS_READY:
            return [{"ready": "1" if self.routes else "0"}]
        self.calls.append((sql, params))
        if sql == PAIRS_FOR_SERVICE:
            return self.pairs
        if sql in SERVICE_ROWS.values():
            return [r for r in self.rows if r["service"] == params["service"] and r["method"] == params["method"]]
        return [r for r in self.rows if re.search(params["pattern"], r["path"])]


def row(path, status, calls, first, last, observed=1, mode="count", gateway_answered=0):
    return {"service": "order", "method": "GET", "path": path, "status": status, "calls": str(calls),
            "first_seen": first, "last_seen": last, "observed": observed, "mode": mode,
            "gateway_answered": gateway_answered}


ROWS = [
    row("/shop/reports/2024", "200", 5, "2026-11-01 02:00:00.120", "2026-11-01 20:00:00.000"),
    row("/shop/reports/2023", "200", 3, "2026-11-01 04:00:00.000", "2026-11-01 05:00:00.000"),
    row("/shop/reports/2023", "500", 1, "2026-11-01 22:00:00.900", "2026-11-01 22:00:00.900"),
    row("/shop/reports/2022?page=2", "0", 2, "2026-11-01 06:00:00.000", "2026-11-01 07:00:00.000"),
    row("/shop/reports/latest", "200", 9, "2026-11-01 01:00:00.000", "2026-11-01 01:00:00.000"),  # key /shop/reports/latest
    row("/shop/reports/2024/pdf", "200", 7, "2026-11-01 01:00:00.000", "2026-11-01 01:00:00.000"),  # one segment more
]


def test_contract_shape():
    fake = FakeClickHouse(ROWS)
    counts = count_calls_by_path(
        service="order", method="GET", path_key="/shop/reports/{}", exact_paths=["/shop/reports/2024", "/shop/reports/1999"],
        window=WINDOW, query=fake,
    )
    assert counts == {
        "exact": {
            "/shop/reports/2024": {"calls": 5, "status_counts": {"200": 5}, "first_seen": "2026-11-01T02:00:00Z", "last_seen": "2026-11-01T20:00:00Z"},
            "/shop/reports/1999": {"calls": 0, "status_counts": {}, "first_seen": None, "last_seen": None},
        },
        "other": {"calls": 6, "status_counts": {"200": 3, "500": 1}, "first_seen": "2026-11-01T04:00:00Z", "last_seen": "2026-11-01T22:00:00Z"},
    }


def test_trailing_slash_calls_count_with_the_same_api():
    # make_path_key drops the trailing slash, so `/shop/reports/2024/` is the fixed path `/shop/reports/2024`
    # and `/shop/reports/2023/` is another call of `/shop/reports/{}`: the same answer the Mapper's key gives.
    rows = ROWS + [
        row("/shop/reports/2024/", "200", 2, "2026-11-01 03:00:00.000", "2026-11-01 21:00:00.000"),
        row("/shop/reports/2023/", "200", 4, "2026-11-01 03:00:00.000", "2026-11-01 05:00:00.000"),
    ]
    counts = count_calls_by_path(service="order", method="GET", path_key="/shop/reports/{}",
                                 exact_paths=["/shop/reports/2024"], window=WINDOW, query=FakeClickHouse(rows))
    assert counts["exact"]["/shop/reports/2024"]["calls"] == 7
    assert counts["other"]["calls"] == 10
    # log_inventory keeps the path as seen (two rows); the Mapper's key of both templates is the one counted here
    for raw in ("/shop/reports/2024/", "/shop/reports/2023"):
        assert make_path_key(aggregate.path_template(raw), "observed") == "/shop/reports/{}"


def test_values_go_in_as_parameters():
    fake = FakeClickHouse(ROWS)
    count_calls_by_path(service="order", method="GET", path_key="/shop/reports/{}", exact_paths=[], window=WINDOW, query=fake)
    (pairs_sql, pairs_params), (every_sql, every_params), (sql, params) = fake.calls
    assert pairs_sql == PAIRS_FOR_SERVICE and pairs_params == {"service": "order"}
    assert every_sql == SERVICE_ROWS[False] and every_params == {"service": "order", "method": "GET"}
    assert sql == COUNTS[False]
    assert "order" not in sql and "/shop/reports" not in sql
    assert params == {"service": "order", "method": "GET", "pattern": path_pattern("/shop/reports/{}"),
                      "window_from": WINDOW["from"], "window_to": WINDOW["to"]}


def test_pattern_keeps_fixed_segments():
    pattern = path_pattern("/api/v1.0/users/{}")
    assert re.search(pattern, "/api/v1.0/users/42") and re.search(pattern, "/api/v1.0/users/42?x=1")
    assert not re.search(pattern, "/api/v1x0/users/42") and not re.search(pattern, "/api/v1.0/users/42/x")


def test_query_failure_raises():
    def broken(sql, params):
        raise OSError("connection refused")

    with pytest.raises(OSError):
        count_calls_by_path(service="order", method="GET", path_key="/shop/reports/{}", exact_paths=[], window=WINDOW, query=broken)


def test_window_is_required():
    with pytest.raises(ValueError):
        count_calls_by_path(service="order", method="GET", path_key="/x/{}", exact_paths=[], window={}, query=FakeClickHouse([]))


def test_pattern_has_no_backslashes():
    # ClickHouse unescapes backslashes in parameter values, so the pattern must not need them.
    assert "\\" not in path_pattern(r"/a.b/{}/c+d(e)/x[1]/y\z")
    assert re.search(path_pattern("/a.b/{}/c+d(e)"), "/a.b/7/c+d(e)")


def test_counts_follow_the_inventory_rules_for_gateway_prefixes_and_guesses():
    # Pairs show the gateway adds /shop to order's paths; a gateway row of a request order did not log counts under the
    # service path, a caller's guess row for an API order logs itself does not.
    rows = [row("/reports/2024", "200", 2, "2026-11-01 01:00:00.000", "2026-11-01 01:00:00.000"),
            row("/shop/reports/2023", "200", 1, "2026-11-01 02:00:00.000", "2026-11-01 02:00:00.000", observed=2),
            row("/reports/2022", "200", 4, "2026-11-01 03:00:00.000", "2026-11-01 03:00:00.000", observed=3, mode="guess")]
    pairs = [{"service": "order", "gateway_path": "/shop/reports/1", "own_path": "/reports/1", "n": 3}]
    counts = count_calls_by_path(service="order", method="GET", path_key="/reports/{}", exact_paths=["/reports/2023"],
                                 window=WINDOW, query=FakeClickHouse(rows, pairs))
    assert counts["exact"]["/reports/2023"]["calls"] == 1
    assert counts["other"]["calls"] == 2


def _customers(n):
    # Short customer IDs no ID_SEGMENT rule matches (cus_ + 14 letters and digits), one row each.
    return [{"service": "billing", "method": "GET", "path": f"/v1/customers/cus_Nffr{i:02d}eUfNVHib", "status": "200",
             "calls": "1", "first_seen": "2026-11-01 01:00:00.000", "last_seen": "2026-11-01 01:00:00.000",
             "observed": 1, "mode": "count"} for i in range(n)]


def test_ids_counted_by_number_are_counted_like_the_inventory():
    # 21 different values under /v1/customers/ (more than 20): the Inventory has one API /v1/customers/{id}, and
    # path_counts must count its calls under the Mapper's key instead of 0 (make_path_key alone keeps the values).
    rows = _customers(21)
    doc = aggregate.inventory("j", WINDOW, aggregate.choose_rows(rows))
    assert [a["sade.path_template"] for a in doc["sade.apis"]] == ["/v1/customers/{id}"]
    counts = count_calls_by_path(service="billing", method="GET", path_key="/v1/customers/{}",
                                 exact_paths=["/v1/customers/cus_Nffr00eUfNVHib"], window=WINDOW,
                                 query=FakeClickHouse(rows))
    assert counts["exact"]["/v1/customers/cus_Nffr00eUfNVHib"]["calls"] == 1
    assert counts["other"]["calls"] == 20
    assert counts["other"]["calls"] + 1 == doc["sade.apis"][0]["sade.calls"]


def test_few_values_stay_their_own_apis_in_path_counts_too():
    rows = _customers(5)
    counts = count_calls_by_path(service="billing", method="GET", path_key="/v1/customers/{}", exact_paths=[],
                                 window=WINDOW, query=FakeClickHouse(rows))
    assert counts["other"]["calls"] == 0


def test_rows_a_gateway_answered_itself_are_not_counted():
    # nginx answered /shop/reports/2021 itself (a 503 before the app): not a call of the Inventory's APIs
    rows = ROWS + [row("/shop/reports/2021", "503", 4, "2026-11-01 03:00:00.000", "2026-11-01 03:00:00.000",
                       gateway_answered=1)]
    counts = count_calls_by_path(service="order", method="GET", path_key="/shop/reports/{}",
                                 exact_paths=["/shop/reports/2024"], window=WINDOW, query=FakeClickHouse(rows))
    assert counts["other"]["calls"] == 6


def test_with_routes_the_route_queries_are_used():
    fake = FakeClickHouse(ROWS, routes=True)
    count_calls_by_path(service="order", method="GET", path_key="/shop/reports/{}", exact_paths=[], window=WINDOW,
                        query=fake)
    assert [sql for sql, _ in fake.calls][1:] == [SERVICE_ROWS[True], COUNTS[True]]
    assert "`http.route` AS route" in COUNTS[True] and "`http.route`" not in COUNTS[False]
