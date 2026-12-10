"""A scan with more than one language, or with a Node.js backend: the Spring (Java / Kotlin modules), Node.js and PHP
(Composer projects) analyses that apply, merged into one Analysis, then the language-independent stages once over the
merged result. Each analyzer reads the files it read when it ran alone (spring_view, without_php, php_view)."""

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
from sade_code_worker.scan.spring_boot.gateway_dsl import read_gateway_routes
from sade_code_worker.scan.spring_boot.spring_config import analyze_application_config

SPRING_SOURCE = re.compile(r"\.(?:java|kt)$")


def route_identity_for(path: str):
    """The route identity reader of a source file's language, for API history: Kotlin and Java (the Spring adapter's),
    JavaScript / TypeScript (the Node.js adapter's). Any other file takes the Java reader, as it always did."""
    from sade_code_worker.scan.spring_boot.history import kotlin_identity, method_identity
    if path.endswith(".kt"):
        return kotlin_identity(path)
    if path.endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx")):
        from sade_code_worker.scan.node.history import route_identity
        return route_identity
    return method_identity


def scan_with_node(snapshot: SourceSnapshot, packages: list[NodePackage], scan_id: str,
                   on_progress: Callable[[float], None] | None = None, *,
                   history_reader: HistoryReader | None = None, sensitive_rules: dict | None = None,
                   build: dict | None = None, profiles: dict[str, list[str]] | None = None,
                   profiles_framework: str | None = None,
                   routing_declaration: str | None = None) -> dict[str, dict]:
    from sade_code_worker.scan import routing_deferred, spring_view
    from sade_code_worker.scan.ci_inputs import read_compiler_inputs
    from sade_code_worker.scan.node.compiler import compiler_reports
    from sade_code_worker.scan import without_php
    spring_snapshot = spring_view(snapshot)
    php_snapshot = php_view(snapshot) if snapshot.php_paths or snapshot.php_issues else None
    original, snapshot = snapshot, without_php(snapshot)   # the Node.js view; PHP's files rejoin for the artifacts
    compose = analyze_compose(snapshot.files)
    has_spring_source = any(SPRING_SOURCE.search(path) for path in spring_snapshot.files)
    compiler_inputs, problems = (), set()
    failed: list[dict] = []           # one issue per language analyzer that raised; the others' results are kept

    def isolated(language: str, run: Callable[[], object]):
        try:
            return run()
        except Exception as error:   # noqa: BLE001 - any analyzer bug; re-raised below when nothing else ran
            failed.append({"language": language, "error": error})
            return None

    spring = None
    if has_spring_source:
        config = analyze_application_config(spring_snapshot.files)
        compiler_inputs, build, problems = read_compiler_inputs(spring_snapshot, build)
        with routing_deferred():
            spring = isolated("Spring", lambda: analyze(
                spring_snapshot, config, compose,
                (lambda fraction: on_progress(0.1 + 0.4 * fraction)) if on_progress else None,
                sensitive_rules=sensitive_rules, compiler_inputs=compiler_inputs,
                requested_profiles=profiles, routing_declaration=routing_declaration))
        if spring is None:
            compiler_inputs = ()   # the compiler enrichment reads the Spring classes
    if on_progress:
        on_progress(0.5)
    taken = set()
    if spring is not None:
        taken = {api["service"]["name"] for api in spring.apis} | {
            value["name"] for value in spring.nodes.values() if value.get("kind") == "service"}
    node = None
    if packages:
        node = isolated("Node.js", lambda: analyze_node(
            snapshot.files, compose, scan_root=snapshot.scan_root,
            requested_profiles=None if profiles_framework == "spring" else profiles,
            packages=packages, sensitive_rules=sensitive_rules, taken_names=taken,
            deployment_databases=read_database_deployments(snapshot),
            dependency_data=snapshot.node_dependency_data, compiler_reports=compiler_reports(snapshot)))
    php = None
    if php_snapshot is not None:
        php_compose = []

        def run_php():
            # the PHP view's Compose reading is part of the PHP analysis: a failure there is isolated too
            from sade_code_worker.scan.php import analyze_php
            php_compose.append(analyze_compose(php_snapshot.files))
            return analyze_php(
                php_snapshot.files, php_compose[0], scan_root=php_snapshot.scan_root,
                requested_profiles=None if profiles_framework == "spring" else profiles,
                sensitive_rules=sensitive_rules,
                taken_names=taken | ({settings.name for settings in node.services.values()} if node else set()))
        php = isolated("PHP", run_php)
        if php is not None and (spring is not None or node is not None):
            # every analyzer starts its flow issues with its own Compose issues: keep one copy (the other analyzers')
            php.flow_issues = php.flow_issues[len(php_compose[0].issues):]
    python = rust = None
    names = taken | ({settings.name for settings in node.services.values()} if node else set()) | (
        {node_["name"] for node_ in php.nodes.values() if node_.get("kind") == "service"} if php else set())
    if python_rust_present(original, "python"):
        from sade_code_worker.scan.python import analyze_fastapi
        python = isolated("Python", lambda: analyze_fastapi(
            original.files, compose, scan_root=original.scan_root, taken_names=names,
            compose_issues=not (spring or node or php), sensitive_rules=sensitive_rules))
        if python is not None:
            names |= {node_["name"] for node_ in python.nodes.values() if node_.get("kind") == "service"}
    if python_rust_present(original, "rust"):
        from sade_code_worker.scan.rust import analyze_rust
        rust = isolated("Rust", lambda: analyze_rust(
            original.files, compose, scan_root=original.scan_root, taken_names=names,
            compose_issues=not (spring or node or php or python)))
    if on_progress:
        on_progress(0.8)
    analysis = merge(merge(merge(merge(spring, node.analysis if node else None), php, "php"), python, "python"),
                     rust, "rust")
    if analysis is None:   # every language analyzer raised: the scan fails as it did before
        error = failed[0]["error"]
        if failed[0]["language"] not in ("Python", "Rust"):
            raise error
        # new adapters: no secret in the raised message (ir/sanitize); the type stays, the job runner retries by it
        from sade_code_worker.scan.ir.sanitize import safe_text
        try:
            clean = type(error)(safe_text(str(error)))
        except Exception:                                  # noqa: BLE001 - a type that wants other arguments
            clean = RuntimeError(f"{type(error).__name__}: {safe_text(str(error))}")
        raise clean from None
    for item in failed:
        error = item["error"]
        message = str(error).splitlines()[0][:300] if str(error) else ""
        if item["language"] in ("Python", "Rust"):             # new adapters: no secret in a message (ir/sanitize)
            from sade_code_worker.scan.ir.sanitize import safe_text
            message = safe_text(message)
        issue = {"code": "LANGUAGE_ANALYSIS_FAILED", "at": "/repo",
                 "detail": f"The {item['language']} analysis failed and its APIs and calls are missing from this "
                           f"result: {type(error).__name__}: {message}"}
        analysis.inventory_issues.append(issue)
        analysis.flow_issues.append(dict(issue))
    ledgers = [node.ledger if node is not None else None, getattr(spring, "ir_ledger", None),
               getattr(php, "ir_ledger", None), getattr(python, "ir_ledger", None), getattr(rust, "ir_ledger", None)]
    if any(ledgers):
        _shared_ir(analysis, compose, ledgers)
    analysis.routing = analyze_routing(snapshot.files, analysis.apis, snapshot.repo.rsplit("/", 1)[-1],
                                       analysis.nodes, analysis.edges, analysis.flow_issues, routing_declaration,
                                       extra=node.gateway if node else None, code_routes=read_gateway_routes,
                                       local_ports=_uvicorn_ports(getattr(python, "ir_ledger", None)))
    if php_snapshot is not None or snapshot is not original:
        snapshot = original
    enrich_api_provenance(snapshot, analysis, history_reader, route_identity_for)
    build_evidence = import_build_reports(spring_snapshot, analysis, include_spring=has_spring_source,
                                          node_services=frozenset(s.name for s in node.services.values()) if node
                                          else frozenset())
    if on_progress:
        on_progress(0.9)
    full = dataclasses.replace(snapshot, issues=[*snapshot.issues, *snapshot.node_issues, *snapshot.php_issues,
                                                 *snapshot.pyrs_issues])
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


def _uvicorn_ports(ledger) -> dict[int, str]:
    """port -> FastAPI service of each port one server command declares (two services on a port name neither)."""
    owners: dict[int, set[str]] = {}
    for item in ledger.configs if ledger is not None else ():
        if item.key == "uvicorn.port":
            owners.setdefault(item.value, set()).add(item.service)
    return {port: next(iter(names)) for port, names in owners.items() if len(names) == 1}


def _shared_ir(analysis, compose, ledgers, replay: bool = True) -> None:
    """Shadow mode compares the routes, never changes the analysis; then the shared IR writes the call links and sinks.
    replay=False: a Spring-only scan (ir/output.py)."""
    from sade_code_worker.scan.ir import shadow_requested
    if shadow_requested():
        from sade_code_worker.scan.ir.shadow import run
        run(analysis, compose, *ledgers)
    from sade_code_worker.scan.ir.output import apply
    apply(analysis, compose, *ledgers, replay=replay)


def scan_with_php(snapshot: SourceSnapshot, scan_id: str,
                  on_progress: Callable[[float], None] | None = None, *,
                  history_reader: HistoryReader | None = None, sensitive_rules: dict | None = None,
                  build: dict | None = None, profiles: dict[str, list[str]] | None = None,
                  routing_declaration: str | None = None) -> dict[str, dict]:
    """A scan of PHP projects (no Node.js backend, no Java / Kotlin sources)."""
    from sade_code_worker.scan.php import analyze_php
    snapshot = php_view(snapshot)
    compose = analyze_compose(snapshot.files)
    analysis = analyze_php(snapshot.files, compose, scan_root=snapshot.scan_root, requested_profiles=profiles,
                           sensitive_rules=sensitive_rules)
    if getattr(analysis, "ir_ledger", None) is not None:
        _shared_ir(analysis, compose, [analysis.ir_ledger])
    if on_progress:
        on_progress(0.8)
    analysis.routing = analyze_routing(snapshot.files, analysis.apis, snapshot.repo.rsplit("/", 1)[-1],
                                       analysis.nodes, analysis.edges, analysis.flow_issues, routing_declaration,
                                       code_routes=read_gateway_routes)
    enrich_api_provenance(snapshot, analysis, history_reader, route_identity_for)
    full = dataclasses.replace(snapshot, issues=[*snapshot.issues, *snapshot.php_issues])
    artifacts = build_artifacts(full, scan_id, analysis, build_evidence=[])
    artifacts["code_evidence.json"] = build_code_artifact(full, scan_id, analysis, build)
    if on_progress:
        on_progress(1.0)
    return artifacts


def python_rust_present(snapshot: SourceSnapshot, language: str | None = None) -> bool:
    """A FastAPI project (Python switched on) or a reqwest crate (Rust switched on) in the snapshot, or a framework /
    HTTP client / web server of theirs CodeScan does not read; always False while both are off, so the scan takes the path it
    took before."""
    from sade_code_worker.languages_enabled import python_enabled, rust_enabled
    from sade_code_worker.pyrs_sources import dockerfile, python_manifest
    # both answers need a manifest: without one the analyzers are not imported (their import is most of the cost)
    if language in (None, "python") and python_enabled() and any(
            python_manifest(path) or dockerfile(path) for path in snapshot.files):
        from sade_code_worker.pyrs_sources import fastapi_servers, fastapi_sources, unsupported_dependencies
        if (fastapi_sources(snapshot.files, snapshot.scan_root)
                or unsupported_dependencies(snapshot.files, snapshot.scan_root, "python")
                or fastapi_servers(snapshot.files, snapshot.scan_root)):
            return True
    if language in (None, "rust") and rust_enabled() and any(
            path.rsplit("/", 1)[-1] == "Cargo.toml" for path in snapshot.files):
        from sade_code_worker.pyrs_sources import unsupported_dependencies
        from sade_code_worker.scan.rust import reqwest_crates
        if (reqwest_crates(snapshot.files, snapshot.scan_root)
                or unsupported_dependencies(snapshot.files, snapshot.scan_root, "rust")
                or unsupported_dependencies(snapshot.files, snapshot.scan_root, "rust-server")
                or unsupported_dependencies(snapshot.files, snapshot.scan_root, "rust-db")):
            return True
    return False


def php_view(snapshot: SourceSnapshot) -> SourceSnapshot:
    """The snapshot as the PHP analyzer reads it: without the files only the Node.js (or Python / Rust) phase added."""
    from sade_code_worker.scan import without_pyrs
    snapshot = without_pyrs(snapshot)
    return dataclasses.replace(
        snapshot, files={path: text for path, text in snapshot.files.items() if path not in snapshot.node_paths},
        blob_shas={path: sha for path, sha in snapshot.blob_shas.items() if path not in snapshot.node_paths},
        node_paths=frozenset(), node_issues=[])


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


def merge(spring: Analysis | None, node: Analysis | None, language: str = "node") -> Analysis | None:
    """The first analysis's rows first (their indices and issue locations stay), the second's after them: Spring then
    Node.js, then that result and PHP. A DTO of the second whose name the first already uses is renamed
    <name>_<language> (and every $ref to it); so is a module key of active_profiles (<language>:<module>)."""
    if spring is None or node is None:
        return node if spring is None else spring
    renames = {name: f"{name}_{language}" for name in node.definitions if name in spring.definitions}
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
        active_profiles={**spring.active_profiles, **{(f"{language}:{module}" if module in spring.active_profiles else module): row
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
    transformations = [*first.get("transformations", []), *second.get("transformations", [])]
    scope = first.get("scope", "")
    if "Mongoose database documents" in second.get("scope", "") and "Mongoose database documents" not in scope:
        scope += " Source-backed consumed Mongoose database documents are also followed by the Node.js analyzer; " \
                 "their sources explicitly use kind=database_document."
    return {**first, **({"scope": scope} if scope else {}), "flows": [*first.get("flows", []), *second.get("flows", [])],
            **({"transformations": transformations} if transformations else {}),
            "truncated": bool(first.get("truncated") or second.get("truncated"))}
