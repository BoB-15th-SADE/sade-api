"""Trace only the exact implementation of exported functions bound to deployed routes."""
import json
import re
from collections import defaultdict

from sade_common.node_evidence import valid_implementation
from sade_common.paths import make_path_key
from sade_code_worker.scan.compose_config import analyze_compose

IDENTITY_FIELDS = ("name", "version", "mode", "entry", "sha256")
SYMBOL = re.compile(r"[A-Za-z_$][\w$]{0,199}", flags=re.ASCII)


def _binding_names(rows, allowed):
    names = defaultdict(set)
    if not isinstance(rows, list) or len(rows) > 5000:
        return names
    for row in rows:
        if not isinstance(row, dict):
            continue
        method, path, symbol = (row.get(key) for key in ("method", "path", "symbol"))
        if (isinstance(method, str) and isinstance(path, str) and (method, path) in allowed
                and isinstance(symbol, str) and SYMBOL.fullmatch(symbol)
                and symbol not in {"__proto__", "constructor", "prototype"}):
            names[method, path].add(symbol)
    return names


def _trace_package(service, receipt, routes, prefix):
    from sade_code_worker.scan.node import analyze_node

    package = receipt["package"]
    files = {prefix + name: source for name, source in receipt["files"].items()}
    # The bridge feeds verified route/function pairs to the ordinary Node analyzer. Its own
    # source locations and API declarations never enter the application artifacts.
    entry = json.dumps("./" + prefix + package["entry"])
    commonjs = package["mode"] == "require"
    if commonjs:
        script = ["const router = require('fastify')();", f"const lib = require({entry});"]
    else:
        script = ["import fastify from 'fastify';", "const router = fastify();", f"import * as lib from {entry};"]
    for (method, path), symbol in sorted(routes.items()):
        handler = "lib" if symbol == "default" and commonjs else f"lib.{symbol}"
        script.append(f"router.route({{method:{json.dumps(method)},url:{json.dumps(path)},handler:{handler}}});")
    script.append("router.listen({port:3000});")
    files["bridge.cjs" if commonjs else "bridge.mjs"] = "\n".join(script)
    files["package.json"] = json.dumps({"name": service, "dependencies": {"fastify": "*"}})
    return analyze_node(files, analyze_compose(files)).analysis


def _attach_edges(analysis, traced, source_id, routes, prefix):
    for edge in traced.edges:
        entry = edge.get("entry_api") or {}
        if (entry.get("method"), entry.get("path")) not in routes:
            continue
        if not all(site["file"].startswith(prefix) for site in edge["evidence"]):
            continue
        targets = {candidate["to"] for candidate in edge.get("target_candidates", [])}
        if edge.get("to"):
            targets.add(edge["to"])
        if any(target not in traced.nodes or traced.nodes[target]["kind"] == "service"
               or (target in analysis.nodes and analysis.nodes[target]["kind"] != traced.nodes[target]["kind"])
               for target in targets):
            continue
        for target in targets:
            analysis.nodes.setdefault(target, traced.nodes[target])
        edge = {**edge, "from": source_id, "package_implementation": True,
                "via": [s for s in edge.get("via", []) if s["file"].startswith(prefix)]}
        if edge in analysis.edges:
            continue
        analysis.edges.append(edge)
        if edge["resolution"] == "unresolved":
            analysis.flow_issues.append({"code": "NODE_LIBRARY_DESTINATION_UNRESOLVED",
                                         "at": f"/edges/{len(analysis.edges) - 1}",
                                         "detail": "A package call was identified but its destination was unresolved."})


def add_implementation(analysis, service, captures, selected):
    if not any(r.get("node_registrations") or r.get("node_package") for _, r in captures):
        return
    receipts = [(r["build"], r["node_implementation"]) for _, r in selected
                if "capture" not in r and valid_implementation(r.get("node_implementation"))]
    apis = [api for api in analysis.apis if api["service"]["name"] == service and api["path"]]
    inventory_paths = defaultdict(set)
    for api in apis:
        inventory_paths[api["method"], make_path_key(api["path"], "declared")].add(api["path"])

    bindings = defaultdict(set)
    packages = {}
    for artifact, report in captures:
        identity = report.get("node_package")
        receipt = next((r for build, r in receipts if build == report["build"] and r["package"] == identity), None)
        allowed = {(r["method"], r["path"]) for r in report.get("registered_routes", ())}
        names = {}
        if receipt:
            package_key = tuple(identity[k] for k in IDENTITY_FIELDS)
            packages[package_key] = receipt
            names = _binding_names(report.get("node_registrations"), allowed)
        elif identity or report.get("node_registrations"):
            analysis.flow_issues.append({"code": "NODE_IMPLEMENTATION_UNVERIFIED", "at": "/edges",
                                         "detail": f"Package evidence did not match {artifact}."})
        for method, path in allowed:
            paths = inventory_paths.get((method, make_path_key(path, "declared")), ())
            if len(paths) == 1:
                symbols = names.get((method, path), ())
                binding = (package_key, next(iter(symbols))) if len(symbols) == 1 else None
                bindings[method, next(iter(paths))].add(binding)

    # The Inventory is shared across captured environments. Only attach a unique binding.
    verified = defaultdict(dict)
    for route, origins in bindings.items():
        if len(origins) == 1 and None not in origins:
            package_key, symbol = next(iter(origins))
            verified[package_key][route] = symbol

    source_ids = [key for key, node in analysis.nodes.items() if node.get("kind") == "service" and node["name"] == service]
    if len(source_ids) != 1:
        return
    for key, routes in verified.items():
        receipt = packages[key]
        package = receipt["package"]
        prefix = f"packages/{package['name']}@{package['version']}/"
        for api in apis:
            symbol = routes.get((api["method"], api["path"]))
            if symbol:
                for fact in api["code"].get("deployment_registrations", []):
                    fact.update(package=package["name"], version=package["version"], entry=package["entry"],
                                symbol=symbol, mode=package["mode"], implementation_sha256=package["sha256"])
        try:
            traced = _trace_package(service, receipt, routes, prefix)
        except (ValueError, OSError, RecursionError) as error:
            analysis.flow_issues.append({"code": "NODE_IMPLEMENTATION_UNRESOLVED", "at": "/edges",
                                         "detail": f"Could not trace {package['name']}@{package['version']} ({type(error).__name__})."})
            continue
        _attach_edges(analysis, traced, source_ids[0], routes, prefix)
