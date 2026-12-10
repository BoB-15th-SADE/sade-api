"""Per-environment evidence attached to the existing service/method/path asset."""
from collections import defaultdict
from datetime import datetime

from sade_common.paths import make_path_key

from .hosts import REQUEST_HOST
from .deployment_state import _coverage_reason
from .inventory import Usage
from .paths import declared_match


def _instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _registered_inputs(entry):
    """Node registration captures, matched Spring mappings and verified gateway targets."""
    registrations = defaultdict(set)
    for ref in entry.codes:
        code = ref.api["code"]
        for fact in code.get("deployment_registrations") or []:
            if fact.get("environment") and fact.get("artifact"):
                registrations[fact["environment"]].add(fact["artifact"])
        library = code.get("library") or {}
        if library.get("revision_match") == "match":
            for capture in library.get("captures") or []:
                if capture.get("environment") and capture.get("mappings_sha256"):
                    registrations[capture["environment"]].add("sha256:" + capture["mappings_sha256"])
        for url in (ref.api.get("exposure") or {}).get("urls") or []:
            if not isinstance(url, dict) or url.get("route_status") != "deployed":
                continue
            deployment = url.get("deployment") or {}
            if deployment.get("environment") and deployment.get("build_sha256"):
                registrations[deployment["environment"]].add("sha256:" + deployment["build_sha256"])
    return registrations


class DeploymentEvidence:
    def __init__(self, inputs, names):
        self.inputs = inputs
        self.scopes = defaultdict(dict)
        self.routes = {}
        for scope in inputs.settings.get("deployment_scopes") or []:
            service, env = scope["service"], scope["environment"]
            self.scopes[service][env] = scope
            self.routes[service, env] = {(r["method"].upper(), make_path_key(r["path"], "declared"))
                                         for r in scope.get("registered_routes") or []}
        self.uploads = {(spec.service, spec.input_ref) for spec in inputs.spec_uploads if spec.input_ref}
        logs = inputs.log_inventory or {}
        self.scoped_coverage = logs.get("sade.environment_usage_version") == 1
        self.unassigned = defaultdict(set)
        for route in logs.get("sade.unassigned_routes") or []:
            self.unassigned[route["method"]].add(make_path_key(route["path_template"], "observed"))
        self.unassigned_truncated = logs.get("sade.unassigned_routes_truncated", False)
        # Collection attestations describe the selected input. If it includes scoped events
        # outside the attested period the aggregate cannot answer counts for that window.
        self.bounds = {}
        self.service_windows = {}
        for row in logs.get("sade.apis") or []:
            if row.get("sade.calls") and not row.get(REQUEST_HOST):
                service = names.group(row["sade.service"])
                window = self.service_windows.setdefault(service, {})
                for key, pick in (("first_seen", min), ("last_seen", max)):
                    stamp = row.get("sade." + key)
                    if stamp:
                        window[key] = pick(window.get(key, stamp), stamp, key=_instant)
            for env, stats in (row.get("sade.environment_usage") or {}).items():
                key = (row["sade.service"], env)
                first, last = _instant(stats["first_seen"]), _instant(stats["last_seen"])
                if key in self.bounds:
                    old_first, old_last = self.bounds[key]
                    first, last = min(first, old_first), max(last, old_last)
                self.bounds[key] = first, last

    def _observation(self, scope):
        observation = scope.get("observation")
        if (not self.scoped_coverage or not observation or not self.inputs.log_input_ref
                or observation.get("log_input_ref") != self.inputs.log_input_ref):
            return None
        bounds = self.bounds.get((scope["service"], scope["environment"]))
        if bounds:
            try:
                if bounds[0] < _instant(observation["start"]) or bounds[1] > _instant(observation["end"]):
                    return None
            except (KeyError, TypeError, ValueError):
                return None
        return observation

    def gateway_usage(self, api, entry, builder):
        """A gateway zero describes one ingress, never the deployment as a whole."""
        usage = api["sade.usage"]
        if usage["calls"] or usage["reason"] not in ("no_logs_for_service", "not_called") or not (
                entry.codes or entry.spec or entry.deployment_template):
            return
        evidence = []
        for (_, source, env), rule in builder.gateway_witnesses.items():
            if rule.service != entry.group:
                continue
            gateway = builder.names.display(source)
            for path in rule.coverage_route.outside_paths(entry.method, entry.path_key, api["sade.path_template"]):
                if (builder.rewriter.coverage_rule(source, entry.method, path) is not rule or
                        make_path_key(rule.rewrite(path), "declared") != entry.path_key):
                    continue
                scope = self.scopes.get(gateway, {}).get(env)
                obs = self._observation(scope) if scope else None
                ambiguous = self.unassigned_truncated or any(
                    (declared_match(p, make_path_key(path, "declared")) is not None or
                     declared_match(p, entry.path_key) is not None)
                    for p in self.unassigned.get(entry.method, ()))
                logs = self.inputs.log_inventory or {}
                ambiguous |= bool((logs.get("sade.gateway_answered") or {}).get("truncated"))
                window = logs.get("sade.window") or {}
                within_window = bool(obs and window.get("from") and window.get("to") and
                                     _instant(window["from"]) <= _instant(obs["start"]) and
                                     _instant(obs["end"]) <= _instant(window["to"]))
                evidence.append({"gateway": gateway, "path": path, "environment": env,
                                 "start": obs["start"] if obs else None, "end": obs["end"] if obs else None,
                                 "complete": within_window and not ambiguous and _coverage_reason(obs) is None})
        if evidence:
            usage["gateway_coverage"] = evidence
            if usage["reason"] == "no_logs_for_service":
                usage["reason"] = ("gateway_not_called" if all(e["complete"] for e in evidence)
                                   else "gateway_scope_incomplete")

    def attach(self, api, entry):
        service = api["sade.service"]
        scopes = self.scopes.get(service, {})
        registrations = _registered_inputs(entry)
        environment_states = defaultdict(set)
        for ref in entry.codes:
            for env, state in (ref.api["code"].get("environments") or {}).items():
                environment_states[env].add(state)
        stats = defaultdict(Usage)
        ambiguous = api["sade.usage"]["reason"] == "undetermined"
        for row, split in entry.priority_logs:
            usage = row.get("sade.environment_usage") or {}
            if split or row.get(REQUEST_HOST) or row["sade.service"] != service:
                ambiguous = True
                continue
            if sum(group["calls"] for group in usage.values()) != row.get("sade.calls", 0):
                ambiguous = True
            for env, group in usage.items():
                found = stats[env]
                found.add(group["calls"], group["status_counts"], None, None)
                # ISO strings may have different fractional precision around an exact second.
                first, last = group["first_seen"], group["last_seen"]
                found.first_seen = min(first, found.first_seen or first, key=_instant)
                found.last_seen = max(last, found.last_seen or last, key=_instant)
        environments = scopes.keys() | stats.keys() | registrations.keys() | environment_states.keys()
        if not environments:
            return
        ambiguous |= self.unassigned_truncated or any(
            declared_match(path, entry.path_key) is not None for path in self.unassigned.get(entry.method, ()))
        if ambiguous:
            api["sade.state_scope_incomplete"] = True
        evidence = []
        for env in sorted(environments):
            scope = scopes.get(env, {"service": service, "environment": env})
            result = {"service": service, "environment": env, "deployed": None, "official": None}
            for ref in entry.codes:
                original = ref.inputs.original_services.get(service, ref.api["service"]["name"])
                if ref.inputs.code_input_ref and ref.inputs.code_input_ref == scope.get("code_input_ref") and original == scope.get("code_service"):
                    result.update(code_input_ref=ref.inputs.code_input_ref, code_service=original)
                    break
            if scope.get("deployment_ref") and scope.get("registered_routes") is not None:
                result["deployment_ref"] = scope["deployment_ref"]
                if (entry.method, entry.path_key) in self.routes[service, env]:
                    result["deployed"] = True
            if environment_states[env] == {"not_registered"} and result["deployed"] is None:
                result["deployed"] = False
            if registrations[env]:
                result.update(deployed=True, registration_refs=sorted(registrations[env]))
            spec_ref = scope.get("official_spec_ref")
            prefix = scope.get("official_path_prefix")
            if (service, spec_ref) in self.uploads and prefix and (
                entry.path_key == prefix or entry.path_key.startswith(prefix.rstrip("/") + "/")
            ):
                result.update(official=spec_ref in entry.spec_input_refs, official_spec_ref=spec_ref,
                              official_path_prefix=prefix)
            observation = self._observation(scope)
            found = stats[env]
            usage = {"calls": found.calls, "first_seen": found.first_seen,
                     "last_seen": found.last_seen, "status_counts": found.status_counts}
            if not usage["calls"] and (ambiguous or not observation or observation.get("complete") is not True):
                usage["calls"] = None
            result.update(usage=usage, observation=observation)
            if self.inputs.log_input_ref and (observation or stats[env].calls):
                result["log_input_ref"] = self.inputs.log_input_ref
            evidence.append(result)
        api["sade.deployment_evidence"] = evidence
