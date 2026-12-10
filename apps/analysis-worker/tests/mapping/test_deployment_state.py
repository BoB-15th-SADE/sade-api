from copy import deepcopy

import pytest

from sade_analysis_worker.mapping.deployment_state import annotate_state


WINDOW = {"complete": True, "minimum_seconds": 75, "start": "2026-12-09T10:00:00Z", "end": "2026-12-09T10:01:15Z"}


def scope(official=True, calls=0, observation=WINDOW, deployed=True):
    return {"deployed": deployed, "official": official, "usage": {"calls": calls}, "observation": observation}


@pytest.mark.parametrize("facts,expected,reason", [
    (scope(), "zombie", None),
    (scope(official=False, calls=2, observation=None), "shadow", "observation_missing"),
    (scope(observation={**WINDOW, "end": "2026-12-09T10:00:15Z"}), None, "observation_too_short"),
    (scope(observation={**WINDOW, "complete": False}), None, "observation_incomplete"),
    (scope(observation={**WINDOW, "end": "bad"}), None, "observation_invalid"),
    (scope(calls=None), None, "calls_unknown"),
    (scope(official=False, calls=None), None, "calls_unknown"),
    (scope(deployed=None), None, "deployment_unconfirmed"),
    (scope(deployed=False), None, "not_registered"),
])
def test_state_requires_qualified_evidence(facts, expected, reason):
    row = {"sade.deployment_evidence": [deepcopy(facts)]}
    annotate_state(row)
    result, = row["sade.deployment_evidence"]
    assert result["state"] == row["sade.state_value"] == expected
    if reason:
        assert reason in result["reasons"]


def test_environment_disagreement_and_ambiguous_observations_suppress_asset_label():
    row = {"sade.deployment_evidence": [scope(), scope(official=False, calls=1)]}
    annotate_state(row)
    assert row["sade.state_scope_status"] == "mixed" and row["sade.state_value"] is None
    assert [env["state"] for env in row["sade.deployment_evidence"]] == ["zombie", "shadow"]
    row = {"sade.deployment_evidence": [scope(official=False)], "sade.state_scope_incomplete": True}
    annotate_state(row)
    env, = row["sade.deployment_evidence"]
    assert env["shadow"] is env["zombie"] is True
    assert row["sade.state_value"] is None


@pytest.mark.parametrize("status,sources,reason,calls,expected", [
    ("documented", {"spec": True}, "not_called", 0, "zombie"),
    ("not_in_spec", {"code": True}, "ok", 1, "shadow"),
    ("shadow", {"log": True}, "ok", 1, "shadow"),
    ("documented", {"spec": True}, "route_not_found", 3, None),
    ("not_in_spec", {"code": True}, "gateway_not_called", 0, None),
    ("unknown", {"code": True}, "no_logs_for_service", 0, None),
])
def test_service_state_without_deployment_settings(status, sources, reason, calls, expected):
    row = {"sade.row_kind": "api", "sade.sources": sources, "sade.status": status,
           "sade.usage": {"reason": reason, "calls": calls}}
    annotate_state(row)
    assert row["sade.state_value"] == expected
    if expected:
        assert row["sade.state_scope_status"] == "service_logs"


def test_environment_tag_alone_preserves_baseline_but_verified_spec_overrides_it():
    row = {"sade.row_kind": "api", "sade.sources": {"code": True, "log": True},
           "sade.status": "not_in_spec", "sade.usage": {"reason": "ok", "calls": 1},
           "sade.deployment_evidence": [scope(official=None, calls=1, deployed=None, observation=None)]}
    annotate_state(row)
    assert row["sade.state_value"] == "shadow"
    row["sade.deployment_evidence"][0].update(official=True, deployed=True)
    annotate_state(row)
    assert row["sade.state_value"] is None
