"""Read bounded evidence files for the selected GitHub Actions commit."""

import hashlib
import io
import json
import re
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import TYPE_CHECKING
from urllib.parse import urlparse
from zipfile import BadZipFile, ZipFile

import httpx

from sade_common.node_evidence import scoped_artifact_name

from sade_code_worker.github_source_reader import (
    BUILD_EVIDENCE_FILE, BUILD_INDEX_DECLARATION, CI_INPUT_FILE, SourceSnapshot,
)

if TYPE_CHECKING:
    from sade_code_worker.github_source_reader import GitHubSourceReader


ARTIFACT_NAME = "sade-code-evidence"
# uploaded by a deployment run: the deployed build's evidence with that environment's registered-API snapshot
DEPLOY_ARTIFACT_NAME = "sade-deploy-evidence"
MAX_DEPLOY_ARTIFACTS = 10
MAX_INDEXED_DEPLOY_ARTIFACTS = 32
EVIDENCE_NAMES = {BUILD_EVIDENCE_FILE, CI_INPUT_FILE}
MAX_FILE_BYTES = 4 * 1024**2
MAX_ARTIFACT_BYTES = 20 * 1024**2
MAX_FILES = 35
INDEX_PAGE_SIZE = 100
MAX_INDEX_PAGES = 5
_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
_STORAGE = re.compile(r"(?:[a-z0-9-]+\.)*actions\.githubusercontent\.com|"
                      r"productionresultssa[0-9]+\.blob\.core\.windows\.net|objects\.githubusercontent\.com")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                        r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-5][0-9])")


def _candidate(row: object, commit: str | set[str] | None, name: str = ARTIFACT_NAME) -> bool:
    if not isinstance(row, dict) or row.get("name") != name or row.get("expired") is not False:
        return False
    size, identifier, digest = (row.get(key) for key in ("size_in_bytes", "id", "digest"))
    run = row.get("workflow_run")
    return (type(size) is int and 0 < size <= MAX_ARTIFACT_BYTES
            and type(identifier) is int and identifier > 0
            and isinstance(digest, str) and _DIGEST.fullmatch(digest) is not None
            and isinstance(run, dict) and isinstance(run.get("head_sha"), str) and _COMMIT.fullmatch(run["head_sha"])
            and (commit is None or (run["head_sha"] in commit if isinstance(commit, set) else run["head_sha"] == commit))
            and type(run.get("repository_id")) is int and run["repository_id"] == run.get("head_repository_id"))


def _read_zip(payload: bytes, scan_root: str | None, prefix: str = ".sade-ci/",
              names: set[str] = EVIDENCE_NAMES) -> dict[str, str]:
    files = {}
    total = 0
    with ZipFile(io.BytesIO(payload)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_FILES * 3:
            raise ValueError("Too many entries in the code evidence archive")
        wanted = []
        for entry in entries:
            name = entry.filename
            if entry.is_dir() or PurePosixPath(name).name not in names:
                continue
            if (len(name) > 350 or not _PATH.fullmatch(name) or set(name.split("/")) & {".", ".."}
                    or name != entry.orig_filename or entry.file_size > MAX_FILE_BYTES):
                raise ValueError("Unsupported code evidence archive entry")
            wanted.append(entry)
        if scan_root:
            # upload-artifact drops the common parent folder, so the archive may not repeat scan_root:
            # files under it win; otherwise the archive is read whole and reports are matched by service later
            inside = [entry for entry in wanted if entry.filename.startswith(scan_root.rstrip("/") + "/")]
            wanted = inside or wanted
        for entry in wanted:
            name = entry.filename
            key = f"{prefix}{name}"
            if key in files or len(files) >= MAX_FILES or total + entry.file_size > MAX_ARTIFACT_BYTES:
                raise ValueError("Ambiguous or oversized code evidence archive")
            with archive.open(entry) as stream:
                raw = stream.read(MAX_FILE_BYTES + 1)
            if len(raw) != entry.file_size:
                raise ValueError("Unexpected code evidence entry size")
            total += len(raw)
            files[key] = raw.decode("utf-8")
    return files


def _artifact_created_at(item: dict) -> datetime | None:
    raw = item.get("created_at")
    if not isinstance(raw, str) or not _TIMESTAMP.fullmatch(raw):
        return None
    try:
        return datetime.fromisoformat(raw).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _creation_order(item: dict):
    return _artifact_created_at(item) or datetime.min.replace(tzinfo=UTC), item["id"]


def _find_artifacts(reader: "GitHubSourceReader", prefix: str, commit: str | set[str] | None,
                    name: str, limit: int, artifact_id: int | None = None, *,
                    eligible=None, sort_key=None) -> list[dict]:
    """The newest matching artifacts first."""
    def matches(row):
        return _candidate(row, commit, name) and (eligible is None or eligible(row))

    if artifact_id is not None:
        if type(artifact_id) is not int or artifact_id <= 0:
            return []
        try:
            row = reader._get(f"{prefix}/{artifact_id}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            # A private repository can also return 404 on denied access. Check whether this
            # credential can list artifacts before describing the pinned ID as unavailable.
            reader._get(f"{prefix}?name={name}&per_page=1")
            return []
        if not isinstance(row, dict) or row.get("id") != artifact_id:
            return []
        actual = row.get("name")
        if actual != name and not (isinstance(actual, str) and
                                   re.fullmatch(re.escape(name) + r"--[A-Za-z0-9][A-Za-z0-9_.-]{0,127}--[a-f0-9]{32}", actual)):
            return []
        if row.get("expired") is True:
            raise ExpiredArtifact()
        if not _candidate(row, commit, actual) or (eligible is not None and not eligible(row)):
            return []
        return [row]
    found = []
    for page in range(1, MAX_INDEX_PAGES + 1):
        index = reader._get(f"{prefix}?name={name}&per_page={INDEX_PAGE_SIZE}&page={page}")
        rows = index.get("artifacts", [])
        found.extend(row for row in rows if matches(row))
        if len(rows) < INDEX_PAGE_SIZE or (sort_key is None and len(found) >= limit):
            break
    # shortcut: only the newest MAX_INDEX_PAGES pages are searched; an older commit's artifacts may be missed
    return sorted(found, key=sort_key or (lambda row: row["id"]), reverse=True)[:limit]


def _download(reader: "GitHubSourceReader", prefix: str, item: dict) -> bytes:
    response = reader.client.get(f"{reader.base}{prefix}/{item['id']}/zip",
                                 headers={"Authorization": f"Bearer {reader.token}"}, follow_redirects=False)
    if response.is_error:
        response.raise_for_status()
    url = response.headers.get("location", "")
    parsed = urlparse(url)
    if (response.status_code != 302 or parsed.scheme != "https" or not parsed.hostname
            or not _STORAGE.fullmatch(parsed.hostname) or parsed.port not in (None, 443)
            or parsed.username or parsed.password):
        raise ValueError("Unsupported code evidence download location")
    payload = bytearray()
    request = reader.client.build_request("GET", url)
    request.headers.pop("authorization", None)
    request.headers.pop("cookie", None)
    download = reader.client.send(request, stream=True, auth=None, follow_redirects=False)
    try:
        download.raise_for_status()
        for chunk in download.iter_bytes():
            payload.extend(chunk)
            if len(payload) > MAX_ARTIFACT_BYTES:
                raise ValueError("Code evidence artifact exceeds the size limit")
    finally:
        download.close()
    if "sha256:" + hashlib.sha256(payload).hexdigest() != item["digest"]:
        raise ValueError("Code evidence artifact digest differs")
    return bytes(payload)


_READ_ERRORS = (httpx.HTTPError, ValueError, AttributeError, TypeError, BadZipFile, RuntimeError)
_UNVERIFIED = "The artifact could not be verified or read."
_MISSING_TOKEN = "The SADE GitHub connection has no token. Use a token with repository access and Actions: Read."


class ExpiredArtifact(ValueError):
    pass


def _read_problem(error: Exception, action: str) -> str:
    """Use safe diagnostics; HTTP bodies, credentials and signed URLs stay out of scan artifacts."""
    if isinstance(error, ExpiredArtifact):
        return "GitHub marked the requested artifact as expired. Publish evidence in a new workflow run."
    if isinstance(error, httpx.HTTPStatusError):
        response = error.response
        status = response.status_code
        if response.url.host != "api.github.com":
            return (f"Artifact storage returned HTTP {status} while downloading evidence. "
                    "Retry the scan and check whether the artifact has expired.")
        permission = "Contents: Read" if action == "checking Git build inputs" else "Actions: Read"
        if status == 429 or (status == 403 and (response.headers.get("x-ratelimit-remaining") == "0"
                                                or "retry-after" in response.headers)):
            hint = "GitHub rate-limited the request. Retry after the rate limit resets."
        elif status == 401:
            hint = "Check whether the token configured in the SADE GitHub connection is valid."
        elif status == 403:
            hint = f"Check whether the SADE GitHub token has access to the repository and {permission} permission."
        elif status == 404:
            hint = (f"Check repository access and {permission} permission. "
                    "GitHub can return 404 for resources the token cannot access.")
        elif status == 410:
            hint = "Check whether the artifact expired or was deleted."
        else:
            hint = "Retry the scan if GitHub is temporarily unavailable."
        return f"GitHub returned HTTP {status} while {action}. {hint}"
    if isinstance(error, httpx.RequestError):
        return f"The request failed while {action}. Check connectivity and retry the scan."
    return _UNVERIFIED


def _artifact_issue(kind: str, problems: set[str]) -> dict[str, str]:
    label = "CI build" if kind == "BUILD" else "deployment"
    return {"code": f"{kind}_ARTIFACT_UNAVAILABLE", "at": "/repo",
            "detail": f"Could not load all GitHub Actions {label} evidence. " + " ".join(sorted(problems))}


def _matches_external_source(text: str, snapshot: SourceSnapshot) -> bool:
    try:
        report = json.loads(text)
    except (ValueError, RecursionError):
        return False
    if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report["schema_version"] != 3:
        return False
    source = report.get("source")
    return (isinstance(source, dict) and isinstance(source.get("repo"), str)
            and source["repo"].lower() == snapshot.repo.lower() and source.get("commit") == snapshot.commit)


def _read(reader, prefix, snapshot, name, limit, place, *, expected: bool, external=False,
          commits: set[str] | None = None, artifact_id: int | None = None, eligible=None) -> tuple[dict[str, str], set[str]]:
    """An empty successful search is normal. A failed read drops only that artifact."""
    try:
        items = _find_artifacts(reader, prefix, None if external else commits or snapshot.commit, name, limit,
                                artifact_id, eligible=eligible)
    except _READ_ERRORS as exc:
        if (not expected and isinstance(exc, httpx.HTTPStatusError)
                and exc.response.status_code in {401, 403, 404}):
            return {}, set()
        return {}, {_read_problem(exc, "listing artifacts")}
    files, problems = {}, set()
    total = 0
    for item in items:
        try:
            read = _read_zip(_download(reader, prefix, item), snapshot.scan_root, *place(item))
            if item["name"] != name:
                if len(read) != 1:
                    raise ValueError("Expected one service-scoped report")
                text = next(iter(read.values()))
                if not _matches_external_source(text, snapshot):
                    raise ValueError("Service-scoped evidence has a different source identity")
                try:
                    bound_name = scoped_artifact_name(name, json.loads(text))
                except (KeyError, TypeError, AttributeError):
                    raise ValueError("Invalid service-scoped report identity") from None
                if bound_name != item["name"]:
                    raise ValueError("Service-scoped artifact name does not match its report")
            if external:
                bound = {path: report for path, report in read.items() if _matches_external_source(report, snapshot)}
                if len(bound) != len(read):
                    problems.add("A deployment report did not match the scanned repository and commit.")
                read = bound
            elif commits:
                # Historical deployment observations must describe the revision of the workflow that captured them.
                origin = item["workflow_run"]["head_sha"]
                read = {path: text for path, text in read.items()
                        if (report := json.loads(text)).get("build", {}).get("revision") == origin
                        or (report.get("schema_version") == 3 and report.get("source", {}).get("commit") == origin)}
                size = sum(len(text.encode()) for text in read.values())
                if total + size > MAX_ARTIFACT_BYTES:
                    raise ValueError("Indexed deployment evidence exceeds its total size limit")
                total += size
            # A committed file cannot impersonate a workflow artifact's virtual path.
            if snapshot.files.keys() & read.keys() or files.keys() & read.keys():
                raise ValueError("Code evidence artifact overlaps another path")
        except _READ_ERRORS as exc:
            problems.add(_read_problem(exc, "downloading an artifact"))
            continue
        files.update(read)
    if artifact_id and not files and not problems:
        problems.add(f"The requested {name} artifact {artifact_id} is missing, inaccessible, "
                     "does not match the source, or contains no usable evidence.")
    return files, problems


def add_build_artifact(reader: "GitHubSourceReader", snapshot: SourceSnapshot, *, deployment_repo: str | None = None,
                       deployment_reader: "GitHubSourceReader | None" = None, pinned_build: dict | None = None,
                       workflow_artifacts: dict | None = None, branch: str | None = None
                       ) -> SourceSnapshot:
    if reader.base != "https://api.github.com":
        return snapshot
    requested = workflow_artifacts or {}
    index_id = requested.get("ci_index_id")
    expected_build = BUILD_INDEX_DECLARATION in snapshot.files or pinned_build is not None or bool(requested)
    same_repository = deployment_repo is not None and deployment_repo.lower() == snapshot.repo.lower()
    if not reader.token:
        issues = list(snapshot.issues)
        if expected_build:
            issues.append(_artifact_issue("BUILD", {_MISSING_TOKEN}))
        if requested.get("deploy_id") or (deployment_repo is not None and not requested):
            issues.append(_artifact_issue("DEPLOY", {_MISSING_TOKEN}))
        return replace(snapshot, issues=issues) if len(issues) != len(snapshot.issues) else snapshot
    prefix = reader._repo_path(snapshot.repo) + "/actions/artifacts"
    modules, origins = {}, set()
    if index_id is not None or (BUILD_INDEX_DECLARATION in snapshot.files and not requested):
        from sade_code_worker.indexed_build_artifact import read_indexed_builds
        build, modules, origins, build_problems = read_indexed_builds(
            reader, prefix, snapshot, pinned_build, index_id=index_id, branch=branch)
    else:
        build, build_problems = _read(reader, prefix, snapshot, ARTIFACT_NAME, 1, lambda item: (".sade-ci/",),
                                      expected=expected_build, artifact_id=requested.get("ci_id"))
        if not build and not build_problems and not requested:
            # the generated workflow uploads only a build index; a rescan from the UI names no artifact
            from sade_code_worker.indexed_build_artifact import read_indexed_builds
            indexed, found, found_origins, indexed_problems = read_indexed_builds(
                reader, prefix, snapshot, pinned_build, branch=branch)
            if found:
                build, modules, origins, build_problems = indexed, found, found_origins, indexed_problems
    if requested and not requested.get("deploy_id"):
        deploy, deploy_problems = {}, set()
    elif index_id is not None or deployment_repo is None or same_repository:
        limit = MAX_INDEXED_DEPLOY_ARTIFACTS if modules else MAX_DEPLOY_ARTIFACTS
        deploy, deploy_problems = _read(reader, prefix, snapshot, DEPLOY_ARTIFACT_NAME, limit,
                                      lambda item: (f".sade-ci/deploy-{item['id']}/", {BUILD_EVIDENCE_FILE}),
                                      expected=same_repository or bool(requested),
                                      commits={snapshot.commit, *origins} if modules else None,
                                      artifact_id=requested.get("deploy_id"),
                                      eligible=(lambda item: item["workflow_run"].get("head_branch") == branch)
                                      if index_id is not None else None)
        if same_repository and not deploy and not deploy_problems:
            deploy_problems.add("No deployment evidence in this repository matched the scanned commit. "
                                "Check that CD ran and uploaded the sade-deploy-evidence artifact.")
    elif deployment_reader is None or not deployment_reader.token or deployment_reader.base != "https://api.github.com":
        deploy, deploy_problems = {}, {"The linked deployment repository needs an authenticated GitHub.com connection."}
    else:
        deployment_prefix = deployment_reader._repo_path(deployment_repo) + "/actions/artifacts"
        deploy, deploy_problems = _read(deployment_reader, deployment_prefix, snapshot,
            f"{DEPLOY_ARTIFACT_NAME}-{snapshot.commit}", MAX_DEPLOY_ARTIFACTS,
            lambda item: (f".sade-ci/deploy-{item['id']}/external/", {BUILD_EVIDENCE_FILE}), expected=True, external=True,
            artifact_id=requested.get("deploy_id"))
    if index_id is not None and deploy:
        from sade_code_worker.indexed_build_artifact import _matching_deployments
        matched = _matching_deployments(build, modules, deploy, snapshot.commit)
        for path in deploy.keys() - matched.keys():
            parts = PurePosixPath(path).parts
            if len(parts) == 4 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", parts[2]):
                deploy_problems.add(f"Deployment evidence did not match the indexed CI build for {parts[2]}.")
            else:
                deploy_problems.add("A deployment report did not match a build selected by the requested index.")
        deploy = matched
    issues = []
    if build_problems:
        issues.append(_artifact_issue("BUILD", build_problems))
    if deploy_problems:
        issues.append(_artifact_issue("DEPLOY", deploy_problems))
    return replace(snapshot, files={**snapshot.files, **build, **deploy}, issues=[*snapshot.issues, *issues],
                   workflow_evidence_files=frozenset(build) | frozenset(deploy),
                   verified_build_modules=modules)
