import threading

from sade_code_worker import job_runner


def test_worker_opens_dedicated_work_listen_and_heartbeat_connections(monkeypatch):
    opened = []
    stop = threading.Event()

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, statement):
            assert statement == "LISTEN jobs_ready"

        def notifies(self, **_):
            return iter(())

    def connect(*, autocommit):
        assert autocommit is True
        connection = Connection()
        opened.append(connection)
        return connection

    def claim(work, kinds, worker_id, **options):
        assert set(kinds) == {"code_scan", "sensitive_classify"}
        assert callable(options["on_exhausted"])
        stop.set()
        return None

    monkeypatch.setattr(job_runner.db, "connect", connect)
    monkeypatch.setattr(job_runner.jobs, "claim", claim)

    job_runner.run_forever(stop)

    assert len(opened) == 3
    assert len({id(connection) for connection in opened}) == 3
