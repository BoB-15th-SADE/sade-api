import pytest

from sade_code_worker import main


def test_exits_nonzero_when_database_is_unreachable(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://sade:sade@127.0.0.1:1/sade?connect_timeout=2")
    with pytest.raises(SystemExit) as exited:
        main.main([])
    assert exited.value.code != 0


def test_exits_nonzero_without_database_url(monkeypatch):
    monkeypatch.delenv("SADE_DATABASE_URL", raising=False)
    with pytest.raises(SystemExit) as exited:
        main.main([])
    assert exited.value.code != 0
