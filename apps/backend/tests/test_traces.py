"""The Flow request list: traces through a service, newest first, each with its path of service nodes."""

import pytest

from sade_backend import cursor as cursors
from sade_backend.services import traces

NODES = [{"id": "svc:gateway", "type": "service"}, {"id": "svc:order", "type": "service"},
         {"id": "svc:payment", "type": "service"}, {"id": "client:clients", "type": "clients"}]


def fake_clickhouse(monkeypatch, page_rows, step_rows):
    calls = []

    def query(sql, params=None, **_):
        calls.append((sql, params))
        return page_rows if "anyIf" in sql else step_rows

    monkeypatch.setattr(traces.clickhouse, "query", query)
    return calls


def test_requests_through_a_service_come_with_their_service_path(monkeypatch):
    rows = [{"trace_id": f"t{i}", "ts": f"2026-11-25 10:00:{59 - i:02d}.000", "request_id": "r" if i == 0 else ""}
            for i in range(traces.PAGE + 1)]
    # gateway → order (logged under its alias too) → payment, and order's own database call; one span stored twice.
    span = lambda sid, parent, svc: {"trace_id": "t0", "span": sid, "parent": parent, "service": svc, "ts": "x"}  # noqa: E731
    steps = [span("g", "", "gateway"), span("o", "g", "order-svc"), span("o2", "o", "order"), span("p", "o2", "payment"),
             span("db", "o", "order"), span("u", "p", "unknown"), span("p", "o2", "payment")]
    calls = fake_clickhouse(monkeypatch, rows, steps)
    page = traces.traces_through("run-1", "svc:order", (), None, nodes=NODES, alias={"order-svc": "order"},
                                 log_window={"from": "2026-11-25T00:00:00Z", "to": "2026-11-26T00:00:00Z"})
    assert len(page["items"]) == traces.PAGE and page["next_cursor"]
    first = page["items"][0]
    # The alias and the service's own name are one node; a repeat in a row is one step; an unknown name is left out.
    assert first == {"trace_id": "t0", "request_id": "r", "timestamp": "2026-11-25T10:00:59.000Z",
                     "path": ["svc:gateway", "svc:order", "svc:payment"]}
    assert page["items"][1]["request_id"] is None and page["items"][1]["path"] == []
    sql, params = calls[0]
    assert params["names"] == "['order','order-svc']" and params["start"] == "2026-11-25T00:00:00Z"
    assert "{start:String}" in sql and "HAVING 1" in sql

    # The next page continues after the last request of this one.
    calls.clear()
    traces.traces_through("run-1", "svc:order", (), page["next_cursor"], nodes=NODES)
    assert calls[0][1]["last_trace"] == f"t{traces.PAGE - 1}" and "(ts, trace_id) <" in calls[0][0]


def test_only_a_service_on_the_log_layer_has_requests(monkeypatch):
    calls = fake_clickhouse(monkeypatch, [], [])
    assert traces.traces_through("run-1", "client:clients", (), None, nodes=NODES)["items"] == []
    assert traces.traces_through("run-1", "svc:order", ("code",), None, nodes=NODES)["items"] == []
    assert calls == []


def test_a_cursor_of_another_run_or_focus_is_refused():
    token = cursors.encode(cursors.Cursor(run_id="run-1", filters={"focus": "svc:order"}, sort=traces.SORT, last=["t", "x"]))
    with pytest.raises(cursors.InvalidCursor):
        traces.traces_through("run-2", "svc:order", (), token)
    with pytest.raises(cursors.InvalidCursor):
        traces.traces_through("run-1", "svc:payment", (), token)


def test_flow_still_answers_when_clickhouse_cannot_be_read(monkeypatch):
    def down(*_, **__):
        raise OSError("connection refused")
    monkeypatch.setattr(traces.clickhouse, "query", down)
    assert traces.traces_through("run-1", "svc:order", (), None, nodes=NODES) == {"items": [], "next_cursor": None}


def test_array_parameters_escape_quotes():
    assert traces._array(["a", "o'k"]) == "['a','o\\'k']"


def test_a_branching_request_goes_back_to_the_caller_between_calls():
    names = traces._Names([{"id": f"svc:{n}", "type": "service"} for n in ("order", "payment", "stock")], {})
    span = lambda sid, parent, svc: {"span": sid, "parent": parent, "service": svc}  # noqa: E731
    spans = [span("o", "", "order"), span("p", "o", "payment"), span("s", "o", "stock")]
    assert traces._path(spans, names) == ["svc:order", "svc:payment", "svc:order", "svc:stock"]
    # Rows without span ids keep their time order.
    assert traces._path([span("", "", "payment"), span("", "", "order")], names) == ["svc:payment", "svc:order"]
