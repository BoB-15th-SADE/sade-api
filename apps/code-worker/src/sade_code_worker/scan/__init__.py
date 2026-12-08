"""Analyze a source snapshot and any supplied build evidence.

Language adapters: a snapshot without a Node.js backend takes exactly the original Spring path (_scan_spring, the
same code and the same input files as before Node.js support, so Spring results do not change). With a Node.js
backend (alone, or next to Java modules in a monorepo) the Spring analyzer and the Node.js analyzer each produce an
Analysis; they are merged and the language-independent stages (service links, gateway routing, API history,
artifacts) run once over the merged result. PHP joins that merge whenever another language is there too (Spring,
Node.js or both); a snapshot with PHP alone takes the PHP path (languages.scan_with_php). Each analyzer reads the files
it read when it ran alone: the files only the PHP phase read are left out of the Spring and Node.js analyses, and the
Node.js files out of the PHP one.
Python (FastAPI) and Rust (reqwest), each behind its switch (languages_enabled), join the same merge; their files are
left out of every other analysis.
"""

import dataclasses
from collections.abc import Callable
from contextlib import contextmanager

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.api_provenance import HistoryReader, enrich_api_provenance
from sade_code_worker.scan.artifact_builder import build_artifacts
from sade_code_worker.scan.build_reports import import_build_reports
from sade_code_worker.scan.ci_inputs import read_compiler_inputs
from sade_code_worker.scan.compose_config import analyze_compose
from sade_code_worker.scan.spring_boot.analyzer import analyze
from sade_code_worker.scan.spring_boot.ci_enrichment import enrich_code_artifact
from sade_code_worker.scan.spring_boot.code_declarations import build_code_artifact
from sade_code_worker.scan.spring_boot.spring_config import analyze_application_config


def scan_snapshot(snapshot: SourceSnapshot, scan_id: str,
                  on_progress: Callable[[float], None] | None = None,
                  *, history_reader: HistoryReader | None = None,
                  sensitive_rules: dict | None = None, build: dict | None = None,
                  profiles: dict[str, list[str]] | None = None,
                  profiles_framework: str | None = None,
                  routing_declaration: str | None = None) -> dict[str, dict]:
    """sensitive_rules: a saved Data Types payload joined with the built-in rules for privacy flows (None: built-in only).
    build: the build the scan is pinned to ({repository_id, commit, module, build_id, artifact_sha256}).
    profiles: {service_name: ["prod", ...]} — active profiles per service in activation order, overriding auto-detection
    (legacy unscoped requests use the first value as a Node.js service's NODE_ENV).
    profiles_framework: "spring" restricts the overrides to Spring modules.
    routing_declaration: sade-routing.yml text entered with the scan; replaces the repository's file."""
    from sade_code_worker.scan.node.detect import node_packages
    if profiles_framework not in (None, "spring"):
        raise ValueError("Unsupported profile framework")
    packages = node_packages(snapshot.files, snapshot.scan_root)
    has_php = bool(snapshot.php_paths or snapshot.php_issues)
    from sade_code_worker.scan.languages import python_rust_present
    if not packages and not python_rust_present(snapshot):
        spring = spring_view(snapshot)
        from sade_code_worker.scan.languages import SPRING_SOURCE
        has_spring = any(SPRING_SOURCE.search(path) for path in spring.files)
        if has_php and not has_spring:
            from sade_code_worker.scan.languages import scan_with_php
            return scan_with_php(snapshot, scan_id, on_progress, history_reader=history_reader,
                                 sensitive_rules=sensitive_rules, build=build, profiles=profiles,
                                 routing_declaration=routing_declaration)
        if not has_php:
            return _scan_spring(spring, scan_id, on_progress, history_reader=history_reader,
                                sensitive_rules=sensitive_rules, build=build, profiles=profiles,
                                routing_declaration=routing_declaration)
    from sade_code_worker.scan.languages import scan_with_node
    return scan_with_node(snapshot, packages, scan_id, on_progress, history_reader=history_reader,
                          sensitive_rules=sensitive_rules, build=build, profiles=profiles,
                          profiles_framework=profiles_framework,
                          routing_declaration=routing_declaration)


def without_pyrs(snapshot: SourceSnapshot) -> SourceSnapshot:
    """The snapshot without the files only the Python / Rust phase added (none while both languages are off)."""
    if not snapshot.pyrs_paths and not snapshot.pyrs_issues:
        return snapshot
    return dataclasses.replace(
        snapshot, files={path: text for path, text in snapshot.files.items() if path not in snapshot.pyrs_paths},
        blob_shas={path: sha for path, sha in snapshot.blob_shas.items() if path not in snapshot.pyrs_paths},
        pyrs_paths=frozenset(), pyrs_issues=[])


def without_php(snapshot: SourceSnapshot) -> SourceSnapshot:
    """The snapshot without the files only the PHP (or the Python / Rust) phase added."""
    snapshot = without_pyrs(snapshot)
    if not snapshot.php_paths and not snapshot.php_issues:
        return snapshot
    return dataclasses.replace(
        snapshot, files={path: text for path, text in snapshot.files.items() if path not in snapshot.php_paths},
        blob_shas={path: sha for path, sha in snapshot.blob_shas.items() if path not in snapshot.php_paths},
        php_paths=frozenset(), php_issues=[])


def spring_view(snapshot: SourceSnapshot) -> SourceSnapshot:
    """The snapshot as the Spring file selection read it: without the files only the Node.js or PHP phase added."""
    snapshot = without_php(snapshot)
    if not snapshot.node_paths and not snapshot.node_issues:
        return snapshot
    return dataclasses.replace(
        snapshot, files={path: text for path, text in snapshot.files.items() if path not in snapshot.node_paths},
        blob_shas={path: sha for path, sha in snapshot.blob_shas.items() if path not in snapshot.node_paths},
        node_paths=frozenset(), node_issues=[])


def _scan_spring(snapshot: SourceSnapshot, scan_id: str,
                 on_progress: Callable[[float], None] | None = None,
                 *, history_reader: HistoryReader | None = None,
                 sensitive_rules: dict | None = None, build: dict | None = None,
                 profiles: dict[str, list[str]] | None = None,
                 routing_declaration: str | None = None) -> dict[str, dict]:
    """The Spring Boot scan, unchanged."""
    config = analyze_application_config(snapshot.files)
    if on_progress:
        on_progress(0.1)
    compose = analyze_compose(snapshot.files)
    if on_progress:
        on_progress(0.2)
    compiler_inputs, build, problems = read_compiler_inputs(snapshot, build)
    analysis = analyze(snapshot, config, compose,
                       (lambda fraction: on_progress(0.2 + 0.7 * fraction)) if on_progress else None,
                       sensitive_rules=sensitive_rules, compiler_inputs=compiler_inputs,
                       requested_profiles=profiles, routing_declaration=routing_declaration)
    if getattr(analysis, "ir_ledger", None) is not None:
        from sade_code_worker.scan.languages import _shared_ir
        _shared_ir(analysis, compose, [analysis.ir_ledger], replay=False)
    from sade_code_worker.scan.languages import route_identity_for
    enrich_api_provenance(snapshot, analysis, history_reader, route_identity_for)
    build_evidence = import_build_reports(snapshot, analysis)
    if on_progress:
        on_progress(0.9)
    artifacts = build_artifacts(snapshot, scan_id, analysis, build_evidence=build_evidence, requested_profiles=profiles)
    artifacts["code_evidence.json"] = evidence = build_code_artifact(snapshot, scan_id, analysis, build)
    if problems:
        evidence["payload"]["reasons"] = sorted({*evidence["payload"]["reasons"], *problems})
        evidence["payload"]["status"] = "partial"
    enrich_code_artifact(snapshot, analysis, evidence, compiler_inputs)
    if on_progress:
        on_progress(1.0)
    return artifacts


@contextmanager
def routing_deferred():
    """Run the Spring analyzer without its gateway-routing step, so routing runs once over every language's APIs.
    The analyzer module is only patched for the call; scan/spring_boot itself stays untouched."""
    from sade_code_worker.scan.spring_boot import analyzer as spring_analyzer
    original = spring_analyzer.analyze_routing
    spring_analyzer.analyze_routing = lambda *args, **kwargs: {}
    try:
        yield
    finally:
        spring_analyzer.analyze_routing = original
