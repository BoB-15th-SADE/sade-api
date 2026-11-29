"""The DB tests refuse other sessions' test databases (implementation_guide.md 3장, 11-08). No database needed."""

import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("backend_conftest", Path(__file__).with_name("conftest.py"))
conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conftest)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://sade:x@127.0.0.1:55432/sade_test",
        "postgresql://sade:x@localhost:55433/sade_test",
        "host=127.0.0.1 port=55432 dbname=sade_test user=sade",
    ],
)
def test_other_session_ports_are_refused(url):
    with pytest.raises(pytest.fail.Exception, match="refusing port"):
        conftest.refuse_other_session_port(url)


@pytest.mark.parametrize(
    "url", ["postgresql://sade:x@127.0.0.1:55441/sade_test", "postgresql://sade:x@127.0.0.1/sade_test"]
)
def test_own_port_is_allowed(url):
    conftest.refuse_other_session_port(url)
