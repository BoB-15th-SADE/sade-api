"""Score the code scan on the evaluation set (A1): API identification, call targets and taint, each on its own.

    python -m sade_code_worker.devtools.eval_report SET.json --checkouts DIR [--specs DIR] [--split dev|eval] [--json OUT]

SET.json is docs/eval/codescan_eval_set.json. A project is read from DIR/<name> (its commit is checked with git); a
project without a checkout is listed as missing. Nothing in a checkout is run.

  API identification  scan APIs against the project's OpenAPI spec (in the repository, or a shared one in --specs):
                      matched (TP), only in the scan (FP), only in the spec (FN). Paths compare with parameters as {}
                      and with or without the spec's server base path; a scan API for every method matches any method.
  call targets        call_coverage: unresolved share of the call sites the API traversal met, and `several` (calls
                      followed into more than one target: the mislink risk)
  taint               with labels ([{"api": "POST /users", "field": "email", "sink": "log"}], the project's whole list):
                      TP, FP (a finding no label names), FN (a label not found on a complete API) and undetermined
                      (a label not found where the API is partial / not analyzed). Without labels: status counts only.
"""

import argparse
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from sade_code_worker.devtools.call_coverage import measure, scan_with_sites

HTTP = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def path_key(path: str) -> str:
    key = re.sub(r"\{[^}]*\}", "{}", "/" + path.strip("/"))
    return key if key != "/" else "/"


def spec_operations(spec: dict) -> tuple[set[tuple[str, str]], list[str]]:
    """({(METHOD, path key)}, base paths from servers[])."""
    bases = sorted({urlsplit(str(server.get("url") or "")).path.rstrip("/") for server in spec.get("servers") or []
                    if isinstance(server, dict)} - {""})
    operations = {(method.upper(), path_key(path)) for path, item in (spec.get("paths") or {}).items()
                  if isinstance(item, dict) for method in item if method in HTTP}
    return operations, bases


def api_identification(apis: list[dict], spec: dict) -> dict:
    operations, bases = spec_operations(spec)
    found = set()
    false_positive = []
    for api in apis:
        if not api.get("path"):
            continue
        # the spec's base path, or its tail (/shop/api: a scan path written below /api, the context path apart)
        tails = {"/" + "/".join(base.strip("/").split("/")[i:]) for base in bases
                 for i in range(len(base.strip("/").split("/")))}
        keys = {path_key(api["path"])} | {path_key(api["path"][len(tail):]) for tail in tails
                                          if api["path"].startswith(tail + "/")}
        hits = {op for op in operations if op[1] in keys and (api["method"] in ("*", None) or op[0] == api["method"])}
        if hits:
            found |= hits
        else:
            false_positive.append(f"{api['method']} {api['path']}")
    missing = sorted(f"{method} {path}" for method, path in operations - found)
    return {"spec_operations": len(operations), "tp": len(found), "fp": len(false_positive), "fn": len(missing),
            "fp_apis": sorted(false_positive), "fn_operations": missing}


def taint_score(apis: list[dict], labels: list[dict] | None) -> dict:
    taints = {f"{api['method']} {api['path']}": api["code"].get("privacy_taint") or {} for api in apis if api.get("path")}
    statuses: dict[str, int] = {}
    for taint in taints.values():
        statuses[taint.get("status", "none")] = statuses.get(taint.get("status", "none"), 0) + 1
    out = {"statuses": statuses, "findings": sum(len(t.get("findings") or []) for t in taints.values())}
    if labels is None:
        return {**out, "labels": None}
    expected = {(item["api"], item["field"], item["sink"]) for item in labels}
    seen = {(api, f["source"]["field"], f["sink"]["kind"]) for api, t in taints.items() for f in t.get("findings") or []}
    tp = expected & seen
    fn = [item for item in expected - seen if (taints.get(item[0]) or {}).get("status") == "complete"]
    undetermined = [item for item in expected - seen if item not in fn]
    fp = sorted(seen - expected)
    return {**out, "labels": len(expected), "tp": len(tp), "fp": len(fp), "fn": len(fn), "undetermined": len(undetermined),
            "fp_findings": [" ".join(item) for item in fp], "fn_labels": sorted(" ".join(item) for item in fn)}


def _commit(root: Path) -> str | None:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _spec(project: dict, root: Path, specs: Path | None, shared: dict) -> tuple[dict | None, str]:
    spec = project.get("spec") or {}
    if spec.get("path"):
        file = root / spec["path"]
    elif spec.get("shared") and specs is not None:
        file = specs / shared.get(spec["shared"], {}).get("file", spec["shared"])
    else:
        return None, "no spec" if not spec else f"shared spec {spec.get('shared')} not given (--specs)"
    if not file.is_file():
        return None, f"spec file missing: {file.name}"
    return yaml.safe_load(file.read_text(encoding="utf-8")), file.name


def score(project: dict, root: Path, specs: Path | None, shared: dict, labels_dir: Path | None) -> dict:
    report = {"project": project["name"], "split": project["split"], "language": project["language"]}
    if not root.is_dir():
        return {**report, "missing": "no checkout"}
    commit = _commit(root)
    if project.get("commit") and commit and commit != project["commit"]:
        report["commit_mismatch"] = commit
    scanned = scan_with_sites(root)
    apis = scanned[0]["code_inventory.json"]["apis"]
    spec, spec_note = _spec(project, root, specs, shared)
    report["api_identification"] = api_identification(apis, spec) if spec else {"skipped": spec_note}
    calls = measure(root, scanned)["languages"]
    report["call_targets"] = {language: {"unresolved_rate": row["unresolved_rate"], "several": row.get("several", 0),
                                         "total": row["total"]} for language, row in calls.items()}
    labels_file = labels_dir / f"{project['name']}.json" if labels_dir else None
    labels = json.loads(labels_file.read_text(encoding="utf-8")) if labels_file and labels_file.is_file() else None
    report["taint"] = taint_score(apis, labels)
    return report


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("set", type=Path)
    parser.add_argument("--checkouts", type=Path, required=True)
    parser.add_argument("--specs", type=Path)
    parser.add_argument("--labels", type=Path, help="folder of <project>.json taint labels")
    parser.add_argument("--split", choices=("dev", "eval"))
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    manifest = json.loads(args.set.read_text(encoding="utf-8"))
    reports = [score(project, args.checkouts / project["name"], args.specs, manifest.get("specs") or {}, args.labels)
               for project in manifest["projects"] if args.split in (None, project["split"])]
    for report in reports:
        head = f"{report['split']:4} {report['project'][:34]:34}"
        if "missing" in report:
            print(f"{head} missing: {report['missing']}")
            continue
        api = report["api_identification"]
        api_text = api.get("skipped") or f"api tp {api['tp']} fp {api['fp']} fn {api['fn']} (spec {api['spec_operations']})"
        calls = " ".join(f"{lang} unresolved {100 * row['unresolved_rate']:.1f}% several {row['several']}"
                         for lang, row in report["call_targets"].items())
        taint = report["taint"]
        taint_text = (f"taint tp {taint['tp']} fp {taint['fp']} fn {taint['fn']} undetermined {taint['undetermined']}"
                      if taint.get("labels") is not None else f"taint (no labels) {taint['statuses']}")
        print(f"{head} | {api_text} | {calls} | {taint_text}")
    if args.json:
        args.json.write_text(json.dumps(reports, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
