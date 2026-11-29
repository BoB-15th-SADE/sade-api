import threading
from types import SimpleNamespace

import pytest
from sade_analysis_worker import main


@pytest.mark.parametrize('channels', [[], ['jobs_ready'], ['jobs_ready', main.CHANNEL, main.CHANNEL]])
def test_mapping_polling_preserves_coalesced_log_notifications(monkeypatch, channels):
    stop = threading.Event()
    opened, analyzed, mapped = [], [], []
    pending = [SimpleNamespace(channel=channel) for channel in channels]
    class Connection:
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def execute(self, statement):
            assert statement in ('LISTEN jobs_ready', 'LISTEN ' + main.CHANNEL)
        def notifies(self, **options):
            if options.get('stop_after'):
                return iter([pending.pop(0)] if pending else [])
            drained = list(pending)
            pending.clear()
            return iter(drained)
    def connect(**kwargs):
        assert kwargs == {'autocommit': True}
        value = Connection()
        opened.append(value)
        return value
    def process(conn, **kwargs):
        mapped.append(conn)
        assert kwargs['heartbeat_conn'] is opened[2]
        stop.set()
    monkeypatch.setattr(main.db, 'connect', connect)
    monkeypatch.setattr(main, 'analyze', analyzed.append)
    monkeypatch.setattr(main, 'process_one', process)
    main.run_forever(stop)
    assert len(opened) == 3 and len({id(c) for c in opened}) == 3
    assert mapped == [opened[1]]
    assert analyzed == ([opened[0]] if main.CHANNEL in channels else [])
