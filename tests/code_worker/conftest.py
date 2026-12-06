"""Spring regression lock for the language-adapter refactor.

SADE_GOLDEN=record  write the digest of every scan_snapshot()/analyze() result the suite produces
SADE_GOLDEN=check   fail a test whose scan results differ by a single character from the recorded digest
(unset)             do nothing

The shared-IR refactor tests (test_ir_baseline.py and the other tests on fixtures/ir) keep their own lock in
ir_baseline/ (SADE_IR_BASELINE=record): they are left out here, so neither record mode writes the other's files.
A record run merges into the digest file, so recording part of the suite keeps the digests of the tests not run.

The digest is keyed by test id and call order, so it covers every Spring snapshot the existing tests build,
not only the fixture folders. Run with PYTHONHASHSEED=0 so set iteration order is the same between runs.
"""

import dataclasses
import hashlib
import json
import os
from pathlib import Path

import pytest

GOLDEN_FILE = Path(__file__).parent / "golden" / "spring_suite_digests.json"
_MODE = os.environ.get("SADE_GOLDEN", "")
# inputs that differ on every run, not results: these tests build a jar in tmp_path whose zip entries carry the
# current time, so its sha256 (copied into the result) changes; their own assertions still guard them.
_UNSTABLE_INPUTS = ("tests/code_worker/test_deployment_links.py::",
                    "tests/code_worker/test_library_environments.py::",
                    "tests/code_worker/test_scan_build_and_privacy.py::")
_IR_BASELINE_TESTS = ("tests/code_worker/test_ir_baseline.py::", "tests/code_worker/test_known_misses.py::",
                      "tests/code_worker/test_php_in_merged_scan.py::",
                      "tests/code_worker/test_mixed_failure_isolation.py::", "tests/code_worker/test_ir_shadow.py::")
_recorded: dict[str, list[str]] = {}
_current: list[str] | None = None
_expected: dict[str, list[str]] = {}


def _digest(value) -> str:
    text = json.dumps(value, ensure_ascii=False, default=repr)   # key order kept: "byte for byte" includes order
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _analysis_view(analysis) -> dict:
    return {f.name: getattr(analysis, f.name) for f in dataclasses.fields(analysis) if f.name != "classes"}


if _MODE in {"record", "check"}:
    import sade_code_worker.scan as scan_module
    import sade_code_worker.scan.spring_boot.analyzer as analyzer_module

    _scan, _analyze = scan_module.scan_snapshot, analyzer_module.analyze

    def scan_snapshot(*args, **kwargs):
        result = _scan(*args, **kwargs)
        if _current is not None:
            _current.append("scan:" + _digest(result))
        return result

    def analyze(*args, **kwargs):
        result = _analyze(*args, **kwargs)
        if _current is not None:
            _current.append("analyze:" + _digest(_analysis_view(result)))
        return result

    scan_module.scan_snapshot = scan_snapshot
    analyzer_module.analyze = analyze
    if _MODE == "check":
        _expected = json.loads(GOLDEN_FILE.read_text(encoding="utf-8"))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if call.when == "call" and outcome.get_result().failed:
        item._golden_failed = True


@pytest.fixture(autouse=True)
def _spring_golden(request):
    global _current
    if _MODE not in {"record", "check"}:
        yield
        return
    _current = []
    yield
    calls, _current = _current, None
    if not calls or request.node.nodeid.startswith(_UNSTABLE_INPUTS + _IR_BASELINE_TESTS):
        return
    if _MODE == "record":
        if not getattr(request.node, "_golden_failed", False):   # a failed run (a missing tool) is not a result
            _recorded[request.node.nodeid] = calls
    elif request.node.nodeid in _expected:
        assert calls == _expected[request.node.nodeid], "Spring scan result changed against the golden digest"


def pytest_sessionfinish(session, exitstatus):
    if _MODE == "record" and _recorded:
        GOLDEN_FILE.parent.mkdir(exist_ok=True)
        kept = json.loads(GOLDEN_FILE.read_text(encoding="utf-8")) if GOLDEN_FILE.exists() else {}
        GOLDEN_FILE.write_text(json.dumps(dict(sorted({**kept, **_recorded}.items())), indent=1) + "\n",
                               encoding="utf-8")
