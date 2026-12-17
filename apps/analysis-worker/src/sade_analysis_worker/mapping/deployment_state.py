"""Judge absence only within the deployment and collection attested for this input."""
from datetime import datetime


def _coverage_reason(observation):
    if not observation:
        return "observation_missing"
    if observation.get("complete") is not True:
        return "observation_incomplete"
    try:
        start, end = (datetime.fromisoformat(observation[key].replace("Z", "+00:00"))
                      for key in ("start", "end"))
        minimum = observation["minimum_seconds"]
        if start.utcoffset() is None or end.utcoffset() is None or end <= start or minimum <= 0:
            return "observation_invalid"
        if (end - start).total_seconds() < minimum:
            return "observation_too_short"
    except (AttributeError, KeyError, TypeError, ValueError):
        return "observation_invalid"
    return None


def _service_state(row):
    if row.get("sade.row_kind") != "api":
        return None
    usage = row.get("sade.usage") or {}
    sources = row.get("sade.sources") or {}
    if usage.get("reason") == "not_called" and (sources.get("spec") or sources.get("code")):
        return "zombie"
    if (usage.get("reason") == "ok" and usage.get("calls", 0) > 0 and
            row.get("sade.status") in ("not_in_spec", "shadow")):
        return "shadow"
    return None


def _window_days(window):
    """Days between the first and the last log of the service, or None when either is missing."""
    try:
        first, last = (datetime.fromisoformat(window[key].replace("Z", "+00:00")) for key in ("first_seen", "last_seen"))
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    return (last - first).total_seconds() / 86400


def annotate_state(row, service_window=None, min_days=0):
    """min_days: the service's logs must span at least this many days before no call counts as Zombie (settings
    zombie_min_observation_days, 0 = no minimum). A deprecated API still called is Zombie whatever the span."""
    scopes = row.get("sade.deployment_evidence") or []
    values = []
    for scope in scopes:
        deployed = scope.get("deployed") is True
        official = scope.get("official")
        calls = (scope.get("usage") or {}).get("calls")
        reasons = []
        if scope.get("deployed") is False:
            reasons.append("not_registered")
        elif not deployed:
            reasons.append("deployment_unconfirmed")
        if official is None:
            reasons.append("official_scope_unknown")
        coverage = _coverage_reason(scope.get("observation"))
        if coverage:
            reasons.append(coverage)
        if calls is None:
            reasons.append("calls_unknown")
        shadow = not official if deployed and isinstance(official, bool) else None
        zombie = None
        if isinstance(calls, int) and calls > 0:
            zombie = False
        elif deployed and not coverage and calls == 0:
            zombie = True
        # Registration outside the official spec is evidence even without a request.
        # The asset-level Shadow label also needs an observed call.
        value = "zombie" if zombie else "shadow" if shadow and calls else None
        scope.update(shadow=shadow, zombie=zombie, state=value, reasons=reasons)
        values.append(value)
    mixed = len(set(values)) > 1
    incomplete = row.get("sade.state_scope_incomplete") is True
    row["sade.state_value"] = values[0] if values and not (mixed or incomplete) else None
    if mixed:
        status = "mixed"
    elif incomplete or not scopes or any(
        s["state"] is None and (s["shadow"] is None or s["zombie"] is None) for s in scopes
    ):
        status = "unconfirmed"
    else:
        status = "assessed"
    # Service-wide observations remain usable when no deployment was attested.
    # An explicit contrary result or disagreement between environments takes precedence.
    baseline = _service_state(row)
    attested = any(s.get("deployed") is not None or s.get("official") is not None or
                   s.get("observation") for s in scopes)
    if baseline == "zombie" and min_days > 0 and ((span := _window_days(service_window)) is None or span < min_days):
        row["sade.state_hold"] = "observation_too_short"
        baseline = None
    if baseline and not row["sade.state_value"] and not mixed and not (incomplete and attested):
        contradicted = any(s.get("deployed") is False or s.get(baseline) is False or
                           (baseline == "shadow" and s.get("official") is True) for s in scopes)
        if not contradicted:
            row["sade.state_value"] = baseline
            status = "service_logs"
    # Marked deprecated in the spec or the code and still called (12-16): replaced but not removed, its callers
    # not moved yet. Zombie whatever the call-based judgement said; Shadow gives way as Zombie does in one environment.
    if row.get("sade.deprecated") and (row.get("sade.usage") or {}).get("calls", 0) > 0:
        row["sade.state_value"] = "zombie"
    if row.get("sade.row_kind", "api") != "api" or (row.get("sade.usage") or {}).get("reason") == "route_not_found":
        row["sade.state_value"] = None
    if row["sade.state_value"] or row.get("sade.row_kind", "api") != "api":
        row.pop("sade.state_hold", None)
    if (row["sade.state_value"] == "zombie" or row.get("sade.state_hold")) and service_window:
        row["sade.service_log_window"] = service_window
    row["sade.state_scope_status"] = status
