import psycopg
import pytest

from sade_common import db, settings


def test_settings_read_database_url(monkeypatch):
    monkeypatch.setenv("SADE_DATABASE_URL", "postgresql://u:p@db:5432/sade")
    assert settings.load().database_url == "postgresql://u:p@db:5432/sade"


def test_settings_require_database_url(monkeypatch):
    monkeypatch.delenv("SADE_DATABASE_URL", raising=False)
    with pytest.raises(RuntimeError):
        settings.load()


def test_connect_fails_when_database_is_unreachable():
    with pytest.raises(psycopg.OperationalError):
        db.connect("postgresql://sade:sade@127.0.0.1:1/sade", timeout=2)
