"""Schedule Spring Boot Maven evidence builds from an exact Git snapshot."""

import json
import os
import posixpath
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path, PurePosixPath
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "libs/sade-common/src"))
from sade_common.ci_build_index import fingerprint
from sade_common.ci_maven import MODULE_PATH, _modules, _pom_path, _projects


COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")
SERVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)")
MAX_INPUTS = 40
MAX_PATH = 120
MAX_ARTIFACT_BYTES = 20 * 1024**2
ARTIFACT_PAGE_SIZE = 100
MAX_ARTIFACT_PAGES = 5


def _git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)


def _snapshot(root, commit):
    if _git(root, "cat-file", "-t", commit) != b"commit\n":
        raise ValueError("GITHUB_SHA must identify a Git commit")
    entries = {}
    for entry in _git(root, "ls-tree", "--full-tree", "-rtz", commit).split(b"\0"):
        if not entry:
            continue
        metadata, path = entry.split(b"\t", 1)
        mode, _, sha = metadata.decode("ascii").split()
        entries[path.decode("utf-8", errors="surrogateescape")] = (mode, sha)
    return entries


def _valid_path(path):
    return len(path) <= MAX_PATH and MODULE_PATH.fullmatch(path) and not set(path.split("/")) & {".", ".."}


def _shared_paths(entries, services):
    # Use whole trees where they cannot also contain an unrelated service.
    parents = set()
    for module in services:
        ancestors = {parent.as_posix() for parent in PurePosixPath(module).parents}
        if ancestors.isdisjoint(services):
            parents.update(ancestors)
    return {path for path in entries if (posixpath.dirname(path) or ".") in parents
            and path not in parents and path not in services}


def _reactor_dependencies(projects):
    by_artifact = defaultdict(set)
    by_pom_path = {_pom_path(project): project for project in projects}
    unresolved = set()
    for module, pom in projects.items():
        artifact = pom.findtext("artifactId", "").strip()
        if not artifact or "${" in artifact:
            unresolved.add(module)
        else:
            by_artifact[artifact].add(module)

    edges = {}
    for module, pom in projects.items():
        linked = set()
        # Match possible reactor projects even when group and version come from profiles or properties.
        for tag in ("dependency", "plugin", "extension", "parent"):
            for item in pom.iter(tag):
                artifact = item.findtext("artifactId", "").strip()
                linked.update(projects if "${" in artifact else by_artifact.get(artifact, ()))
                linked.update(unresolved)
        parent = pom.find("parent")
        if parent is not None:
            relative = parent.findtext("relativePath", "../pom.xml").strip()
            if relative:
                target = posixpath.normpath(posixpath.join(module, relative))
                if target in by_pom_path:
                    linked.add(by_pom_path[target])
        edges[module] = linked - {module}
    return edges


def _dependency_paths(module, edges, shared):
    pending = [module]
    visited = set()
    while pending:
        project = pending.pop()
        if project in visited:
            continue
        visited.add(project)
        pending.extend(edges[project] - visited)
    paths = {module, *shared}
    for project in sorted(visited - {".", module}):
        if not any(parent.as_posix() in paths for parent in PurePosixPath(project).parents):
            paths.add(project)
    return sorted(paths)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _utc_time(value):
    if isinstance(value, str) and UTC_TIME.fullmatch(value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    return None


def _artifact_candidate(row, name, branch, repository_id, now):
    if not isinstance(row, dict) or row.get("name") != name or row.get("expired") is not False:
        return None
    identifier, size, digest = (row.get(key) for key in ("id", "size_in_bytes", "digest"))
    if (type(identifier) is not int or identifier <= 0 or type(size) is not int or not 0 < size <= MAX_ARTIFACT_BYTES
            or not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
        return None
    run = row.get("workflow_run")
    if not isinstance(run, dict) or run.get("head_branch") != branch:
        return None
    repo, head_repo, head_sha = (run.get(key) for key in ("repository_id", "head_repository_id", "head_sha"))
    if (type(repo) is not int or repo <= 0 or type(head_repo) is not int or repo != head_repo
            or (repository_id and repository_id != str(repo))
            or not isinstance(head_sha, str) or not COMMIT.fullmatch(head_sha)):
        return None
    created = _utc_time(row.get("created_at"))
    expires = _utc_time(row.get("expires_at"))
    if created is None or created > now or ("expires_at" in row and (expires is None or expires <= now)):
        return None
    return created, identifier


def _find_artifact(opener, env, fingerprint_value):
    name = f"sade-module-{fingerprint_value}"
    prefix = f"https://api.github.com/repos/{env['GITHUB_REPOSITORY']}/actions/artifacts"
    headers = {"Authorization": f"Bearer {env['GH_TOKEN']}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    now = datetime.now(timezone.utc)
    best, selected = None, None
    for page in range(1, MAX_ARTIFACT_PAGES + 1):
        query = urlencode({"name": name, "per_page": ARTIFACT_PAGE_SIZE, "page": page})
        with opener.open(Request(f"{prefix}?{query}", headers=headers), timeout=10) as response:
            document = json.loads(response.read(1024**2))
        if not isinstance(document, dict) or not isinstance(document.get("artifacts"), list):
            raise ValueError("Invalid GitHub artifact inventory")
        rows = document["artifacts"]
        for row in rows:
            rank = _artifact_candidate(row, name, env["GITHUB_REF_NAME"], env.get("GITHUB_REPOSITORY_ID"), now)
            if rank is not None and (best is None or rank > best):
                best, selected = rank, row
        if len(rows) < ARTIFACT_PAGE_SIZE:
            return selected
    # An incomplete inventory cannot establish which eligible artifact is newest.
    return None


def deployment_targets(raw, entries, modules):
    targets = json.loads(raw)
    if not isinstance(targets, list) or not 1 <= len(targets) <= 32:
        raise ValueError("Set deploy-targets to a JSON array of 1 to 32 targets")
    by_module = {}
    services = set()
    for target in targets:
        if (not isinstance(target, dict) or target.keys() != {"module", "service", "script"}
                or not all(isinstance(value, str) for value in target.values())):
            raise ValueError("Each deploy-targets entry requires module, service, and script strings")
        module, service, script = (target[key] for key in ("module", "service", "script"))
        if module not in modules or module == "." or module in by_module:
            raise ValueError("Set a distinct Spring Boot module for each deploy-targets entry")
        if not SERVICE_NAME.fullmatch(service) or service in services:
            raise ValueError("Set a distinct CodeScan service name for each deploy-targets entry")
        if not _valid_path(script) or entries.get(script, ("",))[0] not in {"100644", "100755"}:
            raise ValueError("Use a tracked deployment script for each deploy-targets entry")
        by_module[module] = target
        services.add(service)
    return by_module


def plan(root, env):
    commit, tool_ref = env["GITHUB_SHA"], env["TOOL_REF"]
    if not COMMIT.fullmatch(commit) or not COMMIT.fullmatch(tool_ref):
        raise ValueError("Indexed CI requires full lowercase Git SHAs for the source commit and tool ref")
    selected, service = env.get("MODULE") or ".", env.get("SERVICE", "")
    deployment = bool(env.get("DEPLOY_SCRIPT"))
    targets_input = env.get("DEPLOY_TARGETS")
    java = env.get("JAVA_VERSION", "")
    if selected != "." and not _valid_path(selected):
        raise ValueError("Set module to a repository-relative Maven project directory")
    if deployment and selected == ".":
        raise ValueError("Indexed deployment requires an explicit non-root Maven module")
    if service and not SERVICE_NAME.fullmatch(service):
        raise ValueError("Set service to the service name reported by CodeScan")
    if targets_input and (deployment or service or selected != "."):
        raise ValueError("Use deploy-targets without the single deployment module, service, or script")
    if java and (len(java) > 128 or not java.isprintable() or java != java.strip()):
        raise ValueError("Set java-version to a printable JDK version")

    entries = _snapshot(root, commit)
    tracked = {path for path, (mode, _) in entries.items() if mode != "040000"}

    def read_pom(path):
        mode, sha = entries[path]
        if mode not in {"100644", "100755"}:
            raise ValueError(f"Expected a regular tracked Maven POM at {path}")
        return _git(root, "cat-file", "blob", sha)

    projects = _projects(tracked, read_pom)
    discovered = _modules(tracked, projects)
    services = {module.path for module in discovered}
    targets = deployment_targets(targets_input, entries, services) if targets_input else {}
    if selected != "." and selected not in services:
        raise ValueError("Select one of the discovered Spring Boot modules using the module input")
    modules = discovered if deployment or selected == "." else [item for item in discovered if item.path == selected]
    if any(item.path == "." for item in modules):
        raise ValueError("Indexed CI requires non-root Spring Boot modules. Use ordinary CI for a root application.")
    if service and selected == "." and len(modules) != 1:
        raise ValueError("Set the service override for one module using the module input")

    shared = _shared_paths(entries, services - {"."})
    edges = _reactor_dependencies(projects)
    opener = None
    if env.get("GH_TOKEN") and env.get("GITHUB_REF_NAME") and env.get("GITHUB_REF_TYPE") != "tag":
        if not REPOSITORY.fullmatch(env.get("GITHUB_REPOSITORY", "")):
            raise ValueError("GITHUB_REPOSITORY must name the application repository")
        opener = build_opener(_NoRedirect())

    index = {"schema_version": 2, "modules": []}
    matrix = []
    deploy = False
    scheduled = {}
    for module in modules:
        inputs = _dependency_paths(module.path, edges, shared)
        if len(inputs) > MAX_INPUTS or not all(_valid_path(path) for path in inputs):
            raise ValueError(f"Indexed CI inputs for {module.path} exceed the supported path or count limits. "
                             "Group shared files under directories or use ordinary CI.")
        target = targets.get(module.path)
        service_name = target["service"] if target else service if selected in {".", module.path} else ""
        context = {"tool_ref": tool_ref, "java_version": java or str(module.java), "service": service_name}
        digest = fingerprint(module.path, {path: entries[path][1] for path in inputs}, context)
        row = {"module": module.path, "inputs": inputs, "fingerprint": digest, "context": context}
        index["modules"].append(row)
        artifact = None
        if opener is not None:
            try:
                artifact = _find_artifact(opener, env, digest)
            except (HTTPException, OSError, ValueError):
                print("GitHub artifact inventory is unavailable. Scheduling fresh builds for remaining modules.",
                      file=sys.stderr)
                opener = None
        if artifact is not None:
            row["artifact_id"] = artifact["id"]
        else:
            matrix.append({"module": module.path, "fingerprint": digest, "java_version": context["java_version"],
                           "service": service_name, "deploy": bool(target)})
        # Retries of the same run can use its existing, verified JAR bundle.
        deploy_here = artifact is None or str(artifact["workflow_run"].get("id")) == env.get("GITHUB_RUN_ID")
        if deployment and module.path == selected:
            deploy = deploy_here
        if target and deploy_here:
            scheduled[module.path] = {**target, "fingerprint": digest}
    return index, matrix, [scheduled[module] for module in targets if module in scheduled] if targets else deploy


def main():
    index, matrix, deploy = plan(Path.cwd(), os.environ)
    path = Path(os.environ["INDEX_FILE"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        print(f"matrix={json.dumps(matrix, separators=(',', ':'))}", file=stream)
        print(f"deploy={str(deploy is True).lower()}", file=stream)
        print(f"deploy-targets={json.dumps(deploy if isinstance(deploy, list) else [], separators=(',', ':'))}",
              file=stream)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
