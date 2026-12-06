"""Service-to-service links that need every language's APIs: run after the Spring and Node.js analyses are merged.

The Spring analyzer already linked its own HTTP calls to its own services (_link_http_services). Here, an HTTP call
edge still pointing at a plain http_endpoint is pointed at a service of the scan when its host names one:
  - the Compose service key of a Node.js service, or of the Compose service that builds a Spring module;
  - the service name itself.
When the service declares container ports, the URL's port must be one of them. Then, as in the Spring linker, the
method and path are matched against that service's APIs (target_api). Nothing is linked on a guess: several
matching services give SERVICE_TARGET_AMBIGUOUS, a path no API serves gives TARGET_API_UNRESOLVED.
"""

import re

from sade_code_worker.scan.compose_config import ComposeIndex
from sade_code_worker.scan.api_matching import match_target_api


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def link_services(analysis, node_scan, compose: ComposeIndex) -> None:
    nodes, edges, issues = analysis.nodes, analysis.edges, analysis.flow_issues
    services = {node_id: node for node_id, node in nodes.items() if node["kind"] == "service"}
    by_host: dict[str, set[str]] = {}
    ports: dict[str, set[int]] = {}
    for node_id, node in services.items():
        by_host.setdefault(str(node["name"]).lower(), set()).add(node_id)
    for directory, settings in (node_scan.services if node_scan else {}).items():
        node_id = "service_" + _slug(directory + "_" + settings.name)
        if node_id in services and settings.compose is not None:
            by_host.setdefault(settings.compose.key.lower(), set()).add(node_id)
            if settings.ports:
                ports[node_id] = set(settings.ports)
    for key, service in compose.services.items():
        if service.build_context is None or service.profiles:
            continue
        prefix = "service_" + _slug(service.build_context + "_")
        matches = {node_id for node_id in services if node_id.startswith(prefix)}
        if len(matches) == 1:
            node_id = next(iter(matches))
            by_host.setdefault(key.lower(), set()).add(node_id)
            if service.ports:
                ports.setdefault(node_id, {internal for _, internal in service.ports})
    for index, edge in enumerate(edges):
        if edge["kind"] != "http_call" or edge.get("to") is None:
            continue
        endpoint = nodes.get(edge["to"])
        if endpoint is None or endpoint["kind"] != "http_endpoint":
            continue
        candidates = set(by_host.get(str(endpoint["host"]).lower(), set()))
        port = endpoint.get("port")
        if port is not None:
            candidates = {node_id for node_id in candidates if node_id not in ports or port in ports[node_id]}
        if edge["from"] in candidates and len(candidates) > 1:
            candidates.discard(edge["from"])
        if len(candidates) != 1:
            if len(candidates) > 1:
                issues.append({"code": "SERVICE_TARGET_AMBIGUOUS", "at": f"/edges/{index}",
                               "detail": "Multiple services match the HTTP address host " + str(endpoint["host"])})
            continue
        target = next(iter(candidates))
        edge["to"] = target
        edge["resolution"] = "resolved"
        edge["basis"] = "configured_address"
        method, path = edge["http_call"].get("method"), edge["http_call"].get("path")
        target_api, reason = match_target_api(method, path, analysis.apis, nodes[target]["name"])
        if target_api:
            edge["target_api"] = target_api
        elif reason:
            issues.append({"code": "TARGET_API_UNRESOLVED", "at": f"/edges/{index}/target_api", "detail": reason})
    referenced = {edge["to"] for edge in edges if edge.get("to") is not None}
    for node_id in [key for key, value in nodes.items() if value["kind"] == "http_endpoint" and key not in referenced]:
        del nodes[node_id]
