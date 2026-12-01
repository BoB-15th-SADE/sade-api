"""Select per-module Actions evidence, including builds with identical Git inputs."""

import hashlib
import json
from functools import lru_cache

from sade_code_worker.github_build_artifact import (
    _COMMIT, _PATH, _READ_ERRORS, _download, _find_artifacts, _read_problem, _read_zip,
)
from sade_code_worker.github_source_reader import BUILD_EVIDENCE_FILE, CI_INPUT_FILE

INDEX_ARTIFACT = "sade-code-evidence-index"
INDEX_FILE = "sade-build-index.json"
MAX_MODULES = 32
MAX_INPUTS = 40
MAX_INDEX_BYTES = 128 * 1024
MAX_MODULE_BYTES = 40 * 1024**2
MAX_TREE_REQUESTS = 256


def _path(value):
    return (isinstance(value, str) and len(value) <= 120 and _PATH.fullmatch(value)
            and not set(value.split("/")) & {".", ".."})


def _projects(text):
    if len(text.encode()) > MAX_INDEX_BYTES:
        raise ValueError("Build index exceeds its size limit")
    value = json.loads(text)
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ValueError("Unsupported build index")
    modules = value.get("modules")
    if not isinstance(modules, list) or not 0 < len(modules) <= MAX_MODULES:
        raise ValueError("Invalid number of modules in build index")
    names = set()
    for row in modules:
        module, inputs, digest = row["module"], row["inputs"], row["fingerprint"]
        if (not _path(module) or module in names or not isinstance(inputs, list)
                or len(inputs) > MAX_INPUTS or not all(_path(path) for path in inputs)
                or len(set(inputs)) != len(inputs) or not {module, "pom.xml"} <= set(inputs)
                or not isinstance(digest, str) or len(digest) != 64
                or any(char not in "0123456789abcdef" for char in digest)):
            raise ValueError("Invalid module in build index")
        names.add(module)
    return modules


def _git_inputs(reader, repo):
    prefix = reader._repo_path(repo)
    requests = 0

    def get(path):
        nonlocal requests
        requests += 1
        if requests > MAX_TREE_REQUESTS:
            raise ValueError("Git build input verification exceeds the request limit")
        return reader._get(prefix + path)

    @lru_cache(maxsize=MAX_MODULES + 1)
    def commit_tree(commit):
        result = get(f"/git/commits/{commit}")["tree"]["sha"]
        if not isinstance(result, str) or not _COMMIT.fullmatch(result):
            raise ValueError("Invalid git commit tree")
        return result

    @lru_cache(maxsize=MAX_TREE_REQUESTS)
    def tree(sha):
        document = get(f"/git/trees/{sha}")
        if document.get("truncated") or not isinstance(document.get("tree"), list):
            raise ValueError("Incomplete git tree")
        return {item["path"]: (item["sha"], item["type"]) for item in document["tree"]}

    def resolve(root, path):
        sha, kind = root, "tree"
        for part in path.split("/"):
            if kind != "tree":
                return None, None
            sha, kind = tree(sha).get(part, (None, None))
            if sha is not None and (not isinstance(sha, str) or not _COMMIT.fullmatch(sha)):
                raise ValueError("Invalid git object")
        return sha, kind

    def fingerprint(commit, module, inputs):
        root = commit_tree(commit)
        objects = {path: resolve(root, path) for path in inputs}
        if objects[module][1] != "tree" or objects["pom.xml"][1] != "blob":
            raise ValueError("Missing Maven module or reactor POM")
        body = {"module": module, "inputs": {path: sha for path, (sha, _) in objects.items()}}
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    return fingerprint


def _read_module(reader, prefix, item, repo, module):
    files = _read_zip(_download(reader, prefix, item), None, "")
    ci_text, build_text = files[CI_INPUT_FILE], files[BUILD_EVIDENCE_FILE]
    ci, report = json.loads(ci_text), json.loads(build_text)
    origin = item["workflow_run"]["head_sha"]
    build = ci["build"]
    recorded = ci["ci"]["manifest"]["payload"]["build"]
    digest = report["build"]["sha256"]
    if (ci["repo"].lower() != repo.lower()
            or recorded != {**build, "repository_id": f"github.com/{repo.lower()}"}
            or build["commit"] != origin or build["module"] != module or build["artifact_sha256"] != digest
            or report["build"]["revision"] != origin or "environment" in report.get("capture", {})
            or not isinstance(report.get("service"), str)):
        raise ValueError("Module evidence does not describe the uploaded build")
    return ci_text, build_text, build, report["service"]


def read_indexed_builds(reader, prefix, snapshot, pinned_build):
    """Keep both reports for each verified module, including their original build identity."""
    errors = (*_READ_ERRORS, KeyError, RecursionError)
    try:
        items = _find_artifacts(reader, prefix, snapshot.commit, INDEX_ARTIFACT, 1)
    except errors as exc:
        return {}, {}, set(), {_read_problem(exc, "listing build index artifacts")}
    if not items:
        return {}, {}, set(), {"No build index was found for the scanned commit."}
    try:
        index = items[0]
        text = _read_zip(_download(reader, prefix, index), None, "", {INDEX_FILE})[INDEX_FILE]
        projects = _projects(text)
    except errors as exc:
        return {}, {}, set(), {_read_problem(exc, "downloading the build index")}

    fingerprint = _git_inputs(reader, snapshot.repo)
    files, modules, origins = {}, {}, set()
    services = set()
    problems = set()
    total = 0
    requested_module = (pinned_build or {}).get("module")
    requested_keys = {key: (pinned_build or {}).get(key) for key in ("build_id", "artifact_sha256")}
    index_run = index["workflow_run"]
    for project in projects:
        module, inputs, expected = (project[key] for key in ("module", "inputs", "fingerprint"))
        if snapshot.scan_root and not (module == snapshot.scan_root or module.startswith(snapshot.scan_root + "/")):
            continue
        try:
            if fingerprint(snapshot.commit, module, inputs) != expected:
                raise ValueError("Build index does not match the scanned Git tree")
        except errors as exc:
            problems.add(_read_problem(exc, "checking Git build inputs"))
            continue
        try:
            candidates = _find_artifacts(reader, prefix, None, f"sade-module-{expected}", 5)
            # Prefer an exact-commit build over a newer run of equivalent sources.
            candidates.sort(key=lambda item: item["workflow_run"]["head_sha"] != snapshot.commit)
        except errors as exc:
            problems.add(_read_problem(exc, "listing module artifacts"))
            continue
        candidate_problems = set()
        for item in candidates:
            run = item["workflow_run"]
            origin = run["head_sha"]
            action = "checking Git build inputs"
            try:
                if (run["repository_id"] != index_run["repository_id"]
                        or run.get("head_branch") != index_run.get("head_branch")
                        or (origin != snapshot.commit and item["id"] > index["id"])
                        or fingerprint(origin, module, inputs) != expected):
                    continue
                action = "downloading a module artifact"
                ci, report, build, service = _read_module(reader, prefix, item, snapshot.repo, module)
                if module == requested_module and (origin != snapshot.commit or any(
                        value is not None and build.get(key) != value for key, value in requested_keys.items())):
                    continue
                directory = f".sade-ci/modules/{module}"
                report_path, ci_path = f"{directory}/{BUILD_EVIDENCE_FILE}", f"{directory}/{CI_INPUT_FILE}"
                size = len(ci.encode()) + len(report.encode())
                if (service in services or total + size > MAX_MODULE_BYTES or report_path in snapshot.files
                        or ci_path in snapshot.files):
                    raise ValueError("Ambiguous or oversized module evidence")
            except errors as exc:
                candidate_problems.add(_read_problem(exc, action))
                continue
            total += size
            services.add(service)
            files[report_path], modules[report_path] = report, module
            files[ci_path] = ci
            if origin != snapshot.commit:
                origins.add(origin)
            break
        else:
            problems.update(candidate_problems or {"No usable per-module artifact was found for the scanned inputs."})
    return files, modules, origins, problems
