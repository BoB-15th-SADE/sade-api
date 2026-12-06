"""A scan with a Node.js backend: Spring (when Java or Kotlin modules exist) and Node.js analyses merged into one Analysis,
then the language-independent stages once over the merged result."""

import copy
import dataclasses
import re
from collections.abc import Callable

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.api_provenance import HistoryReader, enrich_api_provenance
from sade_code_worker.scan.artifact_builder import build_artifacts
from sade_code_worker.scan.build_reports import import_build_reports
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.database_deployments import read_database_deployments
from sade_code_worker.scan.node import analyze_node
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.routing import analyze_routing
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.spring_boot.analyzer import analyze
from sade_code_worker.scan.spring_boot.ci_enrichment import enrich_code_artifact
from sade_code_worker.scan.spring_boot.code_declarations import build_code_artifact
from sade_code_worker.scan.spring_boot.spring_config import analyze_application_config

SPRING_SOURCE = re.compile(r"\.(?:java|kt)$")


def scan_with_node(snapshot: SourceSnapshot, packages: list[NodePackage], scan_id: str,
                   on_progress: Callable[[float], None] | None = None, *,
                   history_reader: HistoryReader | None = None, sensitive_rules: dict | None = None,
                   build: dict | None = None, profiles: dict[str, list[str]] | None = None,
                   profiles_framework: str | None = None,
                   routing_declaration: str | None = None) -> dict[str, dict]:
    from sade_code_worker.scan import routing_deferred, spring_view
    from sade_code_worker.scan.ci_inputs import read_compiler_inputs
    from sade_code_worker.scan.node.compiler import compiler_reports
    spring_snapshot = spring_view(snapshot)
    compose = analyze_compose(snapshot.files)
    has_spring_source = any(SPRING_SOURCE.search(path) for path in spring_snapshot.files)
    compiler_inputs, problems = (), set()
    spring = None
    if has_spring_source:
        config = analyze_application_config(spring_snapshot.files)
        compiler_inputs, build, problems = read_compiler_inputs(spring_snapshot, build)
        with routing_deferred():
            spring = analyze(spring_snapshot, config, compose,
                             (lambda fraction: on_progress(0.1 + 0.4 * fraction)) if on_progress else None,
                             sensitive_rules=sensitive_rules, compiler_inputs=compiler_inputs,
                             requested_profiles=profiles, routing_declaration=routing_declaration)
    if on_progress:
        on_progress(0.5)
    taken = set()
    if spring is not None:
        taken = {api["service"]["name"] for api in spring.apis} | {
            value["name"] for value in spring.nodes.values() if value.get("kind") == "service"}
    node = analyze_node(snapshot.files, compose, scan_root=snapshot.scan_root,
                        requested_profiles=None if profiles_framework == "spring" else profiles,
                        packages=packages, sensitive_rules=sensitive_rules, taken_names=taken,
                        deployment_databases=read_database_deployments(snapshot), dependency_data=snapshot.node_dependency_data,
                        compiler_reports=compiler_reports(snapshot))
    if on_progress:
        on_progress(0.8)
    analysis = merge(spring, node.analysis)
    from sade_code_worker.scan.linking import link_services
    link_services(analysis, node, compose)
    analysis.routing = analyze_routing(snapshot.files, analysis.apis, snapshot.repo.rsplit("/", 1)[-1],
                                       analysis.nodes, analysis.edges, analysis.flow_issues, routing_declaration,
                                       extra=node.gateway)
    enrich_api_provenance(snapshot, analysis, history_reader)
    build_evidence = import_build_reports(spring_snapshot, analysis, include_spring=has_spring_source,
                                          node_services=frozenset(s.name for s in node.services.values()))
    if on_progress:
        on_progress(0.9)
    full = dataclasses.replace(snapshot, issues=[*snapshot.issues, *snapshot.node_issues])
    artifacts = build_artifacts(full, scan_id, analysis, build_evidence=build_evidence, requested_profiles=profiles)
    if snapshot.node_dependency_data:
        imports = [{"importer": importer, "specifier": spec, "mode": mode, "repository": record.repo,
                    "commit": record.commit, "file": record.path, "blob_sha": record.blob}
                   for (importer, spec, mode), record in sorted(snapshot.node_dependency_data.items())]
        for name, document in artifacts.items():
            if name.startswith("OpenAPI/"):
                document["x-sade-snapshot-dependency-imports"] = imports
    artifacts["code_evidence.json"] = evidence = build_code_artifact(full, scan_id, analysis, build)
    if problems:
        evidence["payload"]["reasons"] = sorted({*evidence["payload"]["reasons"], *problems})
        evidence["payload"]["status"] = "partial"
    enrich_code_artifact(spring_snapshot, analysis, evidence, compiler_inputs)
    if on_progress:
        on_progress(1.0)
    return artifacts


def scan_with_php(snapshot: SourceSnapshot, scan_id: str,
                  on_progress: Callable[[float], None] | None = None, *,
                  history_reader: HistoryReader | None = None, sensitive_rules: dict | None = None,
                  build: dict | None = None, profiles: dict[str, list[str]] | None = None,
                  routing_declaration: str | None = None) -> dict[str, dict]:
    """A scan of PHP projects (no Node.js backend, no Java / Kotlin sources)."""
    from sade_code_worker.scan.php import analyze_php
    snapshot = dataclasses.replace(
        snapshot, files={path: text for path, text in snapshot.files.items() if path not in snapshot.node_paths},
        blob_shas={path: sha for path, sha in snapshot.blob_shas.items() if path not in snapshot.node_paths},
        node_paths=frozenset(), node_issues=[])
    compose = analyze_compose(snapshot.files)
    analysis = analyze_php(snapshot.files, compose, scan_root=snapshot.scan_root, requested_profiles=profiles,
                           sensitive_rules=sensitive_rules)
    if on_progress:
        on_progress(0.8)
    analysis.routing = analyze_routing(snapshot.files, analysis.apis, snapshot.repo.rsplit("/", 1)[-1],
                                       analysis.nodes, analysis.edges, analysis.flow_issues, routing_declaration)
    enrich_api_provenance(snapshot, analysis, history_reader)
    full = dataclasses.replace(snapshot, issues=[*snapshot.issues, *snapshot.php_issues])
    artifacts = build_artifacts(full, scan_id, analysis, build_evidence=[])
    artifacts["code_evidence.json"] = build_code_artifact(full, scan_id, analysis, build)
    if on_progress:
        on_progress(1.0)
    return artifacts


def _rewrite_refs(value, renames: dict[str, str]):
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            if key == "$ref" and isinstance(child, str) and child.startswith("#/$defs/"):
                name = child[len("#/$defs/"):]
                result[key] = "#/$defs/" + renames.get(name, name)
            else:
                result[key] = _rewrite_refs(child, renames)
        return result
    if isinstance(value, list):
        return [_rewrite_refs(child, renames) for child in value]
    return value


def _shift(issues: list[dict], apis: int, edges: int) -> list[dict]:
    shifted = []
    for issue in issues:
        at = issue.get("at", "")
        match = re.match(r"^/(apis|edges)/(\d+)(.*)$", at)
        if match:
            index = int(match.group(2)) + (apis if match.group(1) == "apis" else edges)
            at = f"/{match.group(1)}/{index}{match.group(3)}"
        shifted.append({**issue, "at": at})
    return shifted


def merge(spring: Analysis | None, node: Analysis) -> Analysis:
    """Spring rows first (their indices and issue locations stay), Node.js rows after them. A Node.js DTO whose name
    a Spring DTO already uses is renamed <name>_node (and every $ref to it)."""
    if spring is None:
        return node
    renames = {name: f"{name}_node" for name in node.definitions if name in spring.definitions}
    node = copy.deepcopy(node) if renames else node
    if renames:
        node.apis = _rewrite_refs(node.apis, renames)
        node.definitions = {renames.get(name, name): _rewrite_refs(value, renames)
                            for name, value in node.definitions.items()}
        node.openapi_constraints = {renames.get(name, name): value for name, value in node.openapi_constraints.items()}
        node.definition_sources = {renames.get(name, name): value for name, value in node.definition_sources.items()}
    apis, edges = len(spring.apis), len(spring.edges)
    merged = dataclasses.replace(
        spring,
        apis=[*spring.apis, *node.apis],
        definitions={**spring.definitions, **node.definitions},
        nodes={**spring.nodes, **{key: value for key, value in node.nodes.items() if key not in spring.nodes}},
        edges=[*spring.edges, *node.edges],
        inventory_issues=[*spring.inventory_issues, *_shift(node.inventory_issues, apis, edges)],
        flow_issues=[*spring.flow_issues, *_shift(node.flow_issues, apis, edges)],
        server_urls={**spring.server_urls, **node.server_urls},
        server_issues={**spring.server_issues, **node.server_issues},
        openapi_meta=[*spring.openapi_meta, *node.openapi_meta],
        openapi_constraints={**spring.openapi_constraints, **node.openapi_constraints},
        definition_sources={**spring.definition_sources, **node.definition_sources},
        api_history_eligible=[*spring.api_history_eligible, *node.api_history_eligible],
        call_graph=_merge_graphs(spring.call_graph, node.call_graph),
        privacy_flows=_merge_privacy(spring.privacy_flows, node.privacy_flows),
        inactive_apis=[*spring.inactive_apis, *node.inactive_apis],
        active_profiles={**spring.active_profiles, **{("node:" + module if module in spring.active_profiles else module): row
                                                      for module, row in node.active_profiles.items()}},
    )
    return merged


def _merge_graphs(first: dict, second: dict) -> dict:
    """Spring call graph + Node.js call graph: the second graph's function ids move past the first's."""
    if not first or not second:
        return first or second
    offset = len(first.get("functions") or [])
    functions = [*first.get("functions", []), *({**item, "id": item["id"] + offset} for item in second.get("functions", []))]
    graph_edges = [*first.get("edges", []),
                   *({**item, "from": item["from"] + offset, "to": item["to"] + offset} for item in second.get("edges", []))]
    return {**first, "functions": functions, "edges": graph_edges,
            "truncated": bool(first.get("truncated") or second.get("truncated"))}


def _merge_privacy(first: dict, second: dict) -> dict:
    if not first or not second:
        return first or second
    return {**first, "flows": [*first.get("flows", []), *second.get("flows", [])],
            "truncated": bool(first.get("truncated") or second.get("truncated"))}
