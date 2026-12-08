"""Safety net for the shared-IR refactor: the IR fixtures, their scanner view, metrics and answer comparison.

Fixtures live in fixtures/ir/<name>; answers (written from the source alone, before any scan) in ir_baseline/answers.
"""

import json
from collections import Counter
from pathlib import Path

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures" / "ir"
BASELINE = HERE / "ir_baseline"
NAMES = ("express_shop", "spring_shop", "nest_shop", "fastify_shop", "next_shop",
         "laravel_shop", "symfony_shop", "slim_shop", "polyglot_shop", "name_clash_shop", "link_rules_shop")


def files(name: str) -> dict[str, str]:
    root = FIXTURES / name
    return {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(root.rglob("*")) if path.is_file()}


def snapshot(name: str) -> SourceSnapshot:
    found = files(name)
    # PHP files reach the scan only as php_sources.plan marks them, as in the PHP tests
    php = frozenset(path for path in found if path.endswith(".php") or path.endswith("composer.json"))
    return SourceSnapshot(f"fixture/{name}", f"https://github.com/fixture/{name}", "f" * 40, None, found,
                          php_paths=php)


def scan(name: str) -> dict[str, dict]:
    return scan_snapshot(snapshot(name), f"ir-{name}")


def auth_class(api: dict) -> str:
    """The scanner's own access judgement, read without reinterpreting it:
    auth_evidence.mode when the analyzer gave one, else declared / none_declared / unknown from code.access."""
    code = api.get("code") or {}
    if evidence := code.get("auth_evidence"):
        return evidence.get("mode") or "unknown"
    access = code.get("access")
    return "unknown" if access is None else "declared" if access else "none_declared"


def view(artifacts: dict) -> dict:
    inventory, flow = artifacts["code_inventory.json"], artifacts["code_flow.json"]
    nodes = flow.get("nodes") or {}
    routes = {}
    for active, rows in ((True, inventory.get("apis") or []), (False, inventory.get("inactive_apis") or [])):
        for api in rows:
            service = (api.get("service") or {}).get("name")
            code = api.get("code") or {}
            routes[f"{service} {api.get('method')} {api.get('path')}"] = {
                "file": code.get("file"), "line": code.get("line"), "auth": auth_class(api), "active": active}
    calls = []
    for edge in flow.get("edges") or []:
        if edge.get("kind") != "http_call":
            continue
        target = nodes.get(edge.get("to")) or {}
        sources = sorted({(source.get("file"), source.get("line"))
                          for source in [*(edge.get("evidence") or []), *(edge.get("via") or [])]
                          if isinstance(source, dict)}, key=str)
        calls.append({
            "from": (nodes.get(edge.get("from")) or {}).get("name"),
            "method": (edge.get("http_call") or {}).get("method"),
            "path": (edge.get("http_call") or {}).get("path"),
            "target": target.get("name") if target.get("kind") == "service" else target.get("host"),
            "target_kind": target.get("kind"),
            "resolution": edge.get("resolution"),
            "target_api": edge.get("target_api"),
            "sources": [list(item) for item in sources],
        })
    sinks = []
    for item in (flow.get("privacy_flows") or {}).get("flows") or []:
        sink = item.get("sink") or {}
        source = item.get("source") or {}
        sinks.append({"entry_api": item.get("entry_api"), "parameter": source.get("parameter", source.get("field")),
                      "types": item.get("types", source.get("types")), "kind": sink.get("kind"),
                      "call": sink.get("call"), "file": sink.get("file"), "line": sink.get("line"),
                      "target": {key: sink[key] for key in ("target", "method", "path") if key in sink} or None})
    return {"routes": routes, "calls": calls, "privacy_sinks": sinks}


def metrics(artifacts: dict) -> dict:
    """Deterministic metrics (scan time and peak memory are measured apart, see ir_baseline/measure.py)."""
    seen = view(artifacts)
    calls = seen["calls"]
    linked = [call for call in calls if call["target_kind"] == "service"]
    unresolved = [call for call in calls if call["resolution"] == "unresolved"]
    return {
        "routes": sum(1 for route in seen["routes"].values() if route["active"]),
        "inactive_routes": sum(1 for route in seen["routes"].values() if not route["active"]),
        "http_calls": len(calls),
        "linked_calls": len(linked),
        "linked_with_target_api": sum(1 for call in linked if call["target_api"]),
        "unresolved_calls": len(unresolved),
        "unresolved_ratio": round(len(unresolved) / len(calls), 3) if calls else 0.0,
        "auth": dict(sorted(Counter(route["auth"] for route in seen["routes"].values() if route["active"]).items())),
        "privacy_flows": len(seen["privacy_sinks"]),
        "privacy_sinks": sorted(f"{sink['kind']} {sink['file']}:{sink['line']} -> {json.dumps(sink['target'], sort_keys=True)}"
                                for sink in seen["privacy_sinks"]),
        "issues": dict(sorted(Counter(issue["code"] for name in ("code_inventory.json", "code_flow.json")
                                      for issue in artifacts[name]["scan"]["issues"]).items())),
    }


def anonymous_gains(before: dict, after: dict) -> list[str]:
    """Routes whose judgement went from unknown or none_declared to anonymous: must stay 0 at every stage
    (an output change may sharpen a judgement, never invent the absence of authentication)."""
    old, new = view(before)["routes"], view(after)["routes"]
    return sorted(f"{key}: {old[key]['auth']} -> anonymous" for key in old.keys() & new.keys()
                  if old[key]["auth"] in {"unknown", "none_declared"} and new[key]["auth"] == "anonymous")


def _auth_matches(answer: str, scanner: str) -> bool:
    return scanner == answer or answer == "required" and scanner == "declared"


def _same_location(answer: dict, route: dict, found: dict) -> bool:
    """Exact file and line; a development answer may give line_range (first annotation line .. method declaration),
    any line in it being the same declaration. Judgement samples get no such leeway (see answers/CHANGELOG.md)."""
    if found["file"] != route["file"]:
        return False
    if answer.get("sample") == "development" and "line_range" in route:
        first, last = route["line_range"]
        return first <= (found["line"] or 0) <= last
    return found["line"] == route["line"]


def compare(answer: dict, seen: dict) -> list[str]:
    """Every place the scanner differs from the answer, as one readable line each (sorted)."""
    differences = []
    expected_routes = {f"{r['service']} {r['method']} {r['path']}": r for r in answer["routes"]}
    for key, route in expected_routes.items():
        found = seen["routes"].get(key)
        if found is None:
            differences.append(f"route missing: {key}")
            continue
        if not _same_location(answer, route, found):
            differences.append(f"route location: {key} answer={route['file']}:{route['line']} "
                               f"scanner={found['file']}:{found['line']}")
        if not _auth_matches(route["auth"], found["auth"]):
            differences.append(f"route auth: {key} answer={route['auth']} scanner={found['auth']}")
        if found["active"] != route.get("active", True):
            differences.append(f"route active: {key} answer={route.get('active', True)} scanner={found['active']}")
    for key in sorted(set(seen["routes"]) - set(expected_routes)):
        differences.append(f"route extra: {key}")
    for call in answer["calls"]:
        label = f"{call['file']}:{call['line']} {call['method']}"
        found = [item for item in seen["calls"] if [call["file"], call["line"]] in item["sources"]]
        if not found:
            differences.append(f"call missing: {label}")
            continue
        target = call["target"]
        want = target.get("service") or target.get("external_host")
        for item in found:
            if target.get("service") and item["target_kind"] != "service":   # a plain endpoint at that host is not a link
                differences.append(f"call target: {label} answer=service {want} scanner={item['target_kind']} "
                                   f"{item['target']} ({item['resolution']})")
            elif target.get("external_host") and item["target_kind"] == "service":   # a link where only the address is
                differences.append(f"call target: {label} answer=host {want} scanner=service {item['target']} "
                                   f"({item['resolution']})")
            elif item["target"] != want:
                differences.append(f"call target: {label} answer={want} scanner={item['target']} ({item['resolution']})")
            elif target.get("service"):
                got = item["target_api"] or {"method": item["method"], "path": item["path"]}
                if (got.get("method"), got.get("path")) != (target["method"], target["path"]):
                    differences.append(f"call target_api: {label} answer={target['method']} {target['path']} "
                                       f"scanner={got.get('method')} {got.get('path')}")
    for sink in answer["privacy_sinks"]:
        entry = sink["entry_api"]
        label = f"{entry['service']} {entry['method']} {entry['path']} {sink['parameter']} -> {sink['sink']['kind']} " \
                f"{sink['sink']['file']}:{sink['sink']['line']}"
        found = [item for item in seen["privacy_sinks"]
                 if (item["kind"], item["file"], item["line"]) == (sink["sink"]["kind"], sink["sink"]["file"], sink["sink"]["line"])]
        if not found:
            differences.append(f"privacy missing: {label}")
            continue
        want = sink["target"] and (sink["target"].get("service") or sink["target"].get("external_host"))
        got = sorted({str((item["target"] or {}).get("target")) for item in found})
        if want and got != [want]:
            differences.append(f"privacy target: {label} answer={want} scanner={','.join(got)}")
        elif want and sink["target"].get("service"):
            paths = sorted({f"{(item['target'] or {}).get('method')} {(item['target'] or {}).get('path')}" for item in found})
            if paths != [f"{sink['target']['method']} {sink['target']['path']}"]:
                differences.append(f"privacy target path: {label} answer={sink['target']['method']} "
                                   f"{sink['target']['path']} scanner={','.join(paths)}")
    return sorted(differences)
