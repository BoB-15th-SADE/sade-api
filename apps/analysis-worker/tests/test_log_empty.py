"""Deleting the last stored log must replace the previous log analysis with empty inputs."""
from contextlib import nullcontext

from sade_analysis_worker.log_analysis import run


class Connection:
    def __init__(self, previous=True):
        self.previous = previous
        self.writes = []

    def transaction(self):
        return nullcontext()

    def execute(self, sql, params=()):
        if "SELECT EXISTS" in sql:
            return Result((self.previous,))
        if "SELECT to_char" in sql:
            return Result(("2026-11-27 00:00:00",))
        self.writes.append((sql, params))
        return Result(("inventory-id",))


class Result:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


def test_empty_store_replaces_previous_analysis_with_empty_documents(monkeypatch):
    monkeypatch.setattr(run, "query", lambda sql, *args: [{"n": 0}] if sql == run.WINDOW else
                        [{"ready": 0}] if sql == run.ROUTE_COLUMNS_READY else [])
    monkeypatch.setattr(run, "refresh", lambda conn: None)
    monkeypatch.setattr(run, "next_job_id", lambda conn: "log-20261127-002")
    conn = Connection()

    assert run.run(conn) == "log-20261127-002"
    inventory = next(params[1].obj for sql, params in conn.writes if "INSERT INTO staging.log_inventory" in sql)
    flow = next(params[2].obj for sql, params in conn.writes if "INSERT INTO staging.log_flow" in sql)
    assert inventory["sade.apis"] == []
    assert flow["sade.calls"] == []
    assert inventory["sade.window"] == flow["sade.window"]


def test_empty_store_without_previous_analysis_does_nothing(monkeypatch):
    monkeypatch.setattr(run, "query", lambda sql, *args: [{"n": 0}] if sql == run.WINDOW else [])
    conn = Connection(previous=False)

    assert run.run(conn) is None
    assert conn.writes == []
