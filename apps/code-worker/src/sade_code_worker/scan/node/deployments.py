"""Apply only matched CI/CD pairs. Missing entries in partial captures carry no negative evidence."""
from collections import defaultdict
import re

from sade_common.paths import make_path_key


def route_key(method, path):
    return method, make_path_key(path, "declared")


def apply_registrations(analysis, service, captures, selected):
    index = defaultdict(list)
    for api in analysis.apis:
        if api["service"]["name"] == service and api["method"] and api["path"]:
            index[route_key(api["method"], api["path"])].append(api)
    found = defaultdict(list)
    coverage = defaultdict(list)
    templates = defaultdict(set)
    for artifact, report in captures:
        env = report["capture"]["environment"]
        coverage[env].append(report["route_collection"])
        for template in report.get("node_build_paths", ()):
            normalized = re.sub(r"\[\[\.\.\.([\w-]+)\]\]|\[(?:\.\.\.)?([\w-]+)\]",
                                lambda m: "{" + (m[1] or m[2]) + "}", template)
            templates[artifact, normalized].add(template)
            if "/[[..." in template:
                templates[artifact, normalized.rsplit("/", 1)[0] or "/"].add(template)
        for route in report.get("registered_routes", ()):
            found[route_key(route["method"], route["path"])].append((artifact, report, route))
    for key, matches in sorted(found.items()):
        if not index[key]:
            route = matches[0][2]
            api = {"service": {"name": service}, "method": route["method"], "path": route["path"],
                   "fields": {"request": {"parameters": None, "body": {"state": "unresolved"}}, "responses": None},
                   "code": {"file": None, "line": None, "handler": None, "access": None}}
            analysis.apis.append(api)
            analysis.openapi_meta.append({})
            analysis.api_history_eligible.append(False)
            index[key].append(api)
            analysis.inventory_issues.append({"code": "DEPLOYMENT_REGISTRATION_ONLY", "at": f"/apis/{len(analysis.apis)-1}",
                                             "detail": "Registered by the deployed application; fields and access are unresolved."})
        for artifact, report, route in matches:
            capture, build = report["capture"], report["build"]
            fact = {k: capture[k] for k in ("environment", "deployment_version", "observed_at")}
            fact.update(artifact=artifact, build_id=build["build_id"], sha256=build["sha256"])
            origins = templates.get((artifact, route["path"]), ())
            if len(origins) == 1:
                fact["build_path"] = next(iter(origins))
            for api in index[key]:
                facts = api["code"].setdefault("deployment_registrations", [])
                if fact not in facts:
                    facts.append(fact)
    for key, apis in index.items():
        registered = {report["capture"]["environment"] for _, report, _ in found[key]}
        for api in apis:
            states = api["code"].setdefault("environments", {})
            for env, kinds in coverage.items():
                states[env] = ("registered" if env in registered else "not_registered"
                               if all(k == "complete" for k in kinds) else "unconfirmed")
    if found and not any(n.get("kind") == "service" and n.get("name") == service for n in analysis.nodes.values()):
        artifact = next(iter(found.values()))[0][0]
        node_id = "deployment_service:" + service
        analysis.nodes[node_id] = {"kind": "service", "name": service, "evidence": [{"file": artifact, "line": 1}]}
    from sade_code_worker.scan.node.implementation import add_implementation
    add_implementation(analysis, service, captures, selected)
