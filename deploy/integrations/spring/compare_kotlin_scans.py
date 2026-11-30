"""Measure Kotlin API and call-target precision/recall before and after CI symbols.

Truth JSON: {"apis": [["GET", "/path"]],
             "calls": [["Controller.handler", "Service.method"]]}.
Call names must be unique in the measured repository; use a smaller scan scope otherwise.
"""

import argparse
import json
from pathlib import Path


def _read(folder):
    inventory = json.loads((folder / "code_inventory.json").read_text())
    flow = json.loads((folder / "code_flow.json").read_text())
    if inventory["repo"]["commit"] != flow["repo"]["commit"]:
        raise ValueError("Inventory and flow describe different commits")
    return inventory, flow


def _scores(found, expected):
    matched = len(found & expected)
    return {"found": len(found), "expected": len(expected), "correct": matched,
            "precision": matched / len(found) if found else None,
            "recall": matched / len(expected) if expected else None}


def _measure(inventory, flow, truth):
    apis = {(api["method"], api["path"]) for api in inventory["apis"]
            if api.get("code", {}).get("language") == "kotlin"}
    graph = flow["call_graph"]
    functions = {item["id"]: item for item in graph["functions"]}
    edges = [edge for edge in graph["edges"]
             if functions[edge["from"]]["file"].endswith(".kt")]
    calls = {(functions[edge["from"]]["function"], functions[edge["to"]]["function"])
             for edge in edges}
    api = _scores(apis, {tuple(row) for row in truth["apis"]})
    call = _scores(calls, {tuple(row) for row in truth["calls"]})
    return {"api_precision": api["precision"], "api_recall": api["recall"],
            "api_found": api["found"], "api_correct": api["correct"],
            "call_precision": call["precision"], "call_recall": call["recall"],
            "call_found": call["found"], "call_correct": call["correct"],
            "compiler_resolved_calls": sum(edge.get("compiler_resolved") is True for edge in edges)}


def compare(source_folder, build_folder, truth):
    source_inventory, source_flow = _read(source_folder)
    build_inventory, build_flow = _read(build_folder)
    if source_inventory["repo"]["commit"] != build_inventory["repo"]["commit"]:
        raise ValueError("The two scans must use the same commit")
    return {"repo": source_inventory["repo"]["name"], "commit": source_inventory["repo"]["commit"],
            "source_only": _measure(source_inventory, source_flow, truth),
            "build_enriched": _measure(build_inventory, build_flow, truth)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Directory containing source-only scan artifacts")
    parser.add_argument("--build", type=Path, required=True, help="Directory containing CI-enriched scan artifacts")
    parser.add_argument("--truth", type=Path, required=True, help="Reviewed API and call-target ground truth JSON")
    args = parser.parse_args()
    print(json.dumps(compare(args.source, args.build, json.loads(args.truth.read_text())), indent=2))


if __name__ == "__main__":
    main()
