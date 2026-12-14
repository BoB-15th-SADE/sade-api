"""GitHub connections, CodeScan requests, and staging artifact reads."""

import os
import base64
import re
import json
import hashlib
from base64 import b64decode
import zipfile
from pathlib import Path, PurePosixPath
from typing import Literal
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5
from urllib.parse import quote, urlparse

import httpx
from openapi_spec_validator.shortcuts import get_validator_cls
from openapi_spec_validator.validation.exceptions import DuplicateOperationIDError
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sade_backend.management_models import (CiWorkflowView, CodeInventoriesView, ConnectionsView, RepositoriesView,
    ProfilePreviewView, RoutingPreviewView, ScanDetailView, SpecificationsView, OpenApiDocumentView, ScansView)

from sade_backend import code_scan_auth, problems
from sade_backend.services import ci_workflow
from sade_backend.services.spec_fetch import (MAX_SPEC_BYTES, MAX_DIRECTORY_FILES,
    discover_spec_directory, fetch_directory_spec)
from sade_common import db, deployment_sources, jobs, mapping_jobs, routing_declaration, spring_profiles, make_path_key
from sade_common.spring_project import analyze_application_config
from sade_common.fields import openapi_operations
from sade_common.secrets import decrypt, encrypt, github_api_url

router = APIRouter(prefix="/api/v1")
code_router = APIRouter(prefix="/sources/code", dependencies=[Depends(code_scan_auth.require_access)],
                        responses=problems.responses(401, 403, 503))
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")


def _github_owner(base_url: str) -> str | None:
    parsed = urlparse(base_url)
    if parsed.hostname == "github.com":
        return parsed.path.strip("/") or None
    return None


class ConnectionInput(BaseModel):
    provider: str = "github"
    base_url: str = Field(min_length=1)
    token: str = ""


class DeploymentRepositoryInput(BaseModel):
    repo: str = Field(max_length=201)
    deployment_source_id: UUID
    deployment_repo: str = Field(max_length=201)


class ScanBuildInput(BaseModel):
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    module: str = Field(default=".", min_length=1, max_length=512)
    build_id: str | None = Field(default=None, min_length=1, max_length=512)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class ScanConfigInput(BaseModel):
    """An external configuration repository (Spring Cloud Config git backend) read with the application."""
    repo: str
    ref: str = Field(default="main", min_length=1, max_length=255)     # a branch, or a commit
    path: str | None = Field(default=None, max_length=512)               # the configuration path inside it


class WorkflowArtifacts(BaseModel):
    model_config = ConfigDict(json_schema_extra={"oneOf": [
        {"required": [field], "properties": {field: {"type": "integer"}}}
        for field in ("ci_id", "ci_index_id")
    ]})
    ci_id: int | None = Field(default=None, gt=0)
    ci_index_id: int | None = Field(default=None, gt=0)
    deploy_id: int | None = Field(default=None, gt=0)
    release_key: str = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def _one_ci_artifact(self):
        if (self.ci_id is None) == (self.ci_index_id is None):
            raise ValueError("Provide exactly one of ci_id or ci_index_id")
        return self


class ScanInput(BaseModel):
    repo: str
    branch: str = Field(min_length=1)
    scan_root: str | None = None
    build: ScanBuildInput | None = None      # pin the scan to one build of one module (code_evidence.json)
    # active Spring profiles per service, in activation order ({"orders": ["prod"]}); omitted: read from the repository
    profiles: dict[str, list[str]] | None = Field(default=None, max_length=200)
    profiles_framework: Literal["spring"] | None = None  # unset preserves legacy Node NODE_ENV requests
    # sade-routing.yml text for gateway files the search misses; replaces the repository's file for this scan
    routing: str | None = Field(default=None, max_length=routing_declaration.MAX_TEXT_BYTES)
    # the commit a routing preview returned, so the scan reads what was previewed (a build pin sets its own)
    commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    # the application's external configuration repository; environment = the profiles above
    config: ScanConfigInput | None = None
    workflow_artifacts: WorkflowArtifacts | None = None


class ProfilePreviewInput(BaseModel):
    repo: str
    branch: str = Field(min_length=1)
    commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    scan_root: str | None = None


class RoutingPreviewInput(ProfilePreviewInput):
    routing: str = Field(max_length=routing_declaration.MAX_TEXT_BYTES)


class CiWorkflowInput(BaseModel):
    repo: str = Field(max_length=201)
    branch: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._/+!-]{0,254}$")


class DeleteCodeInventoriesInput(BaseModel):
    ids: list[UUID] = Field(min_length=1, max_length=100)


class SpecUpload(BaseModel):
    service: str = Field(min_length=1)
    document: dict


class SpecDirectoryInput(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class SpecDirectoryItem(BaseModel):
    filename: str = Field(min_length=1, max_length=133)
    service: str = Field(min_length=1, max_length=128)


class SpecDirectoryImportInput(SpecDirectoryInput):
    items: list[SpecDirectoryItem] = Field(min_length=1, max_length=MAX_DIRECTORY_FILES)


class SpecServiceInput(BaseModel):
    service: str = Field(min_length=1, max_length=128)


def _github_get(api_base: str, token: str, path: str, params: dict | None = None,
                *, allow_404: bool = False):
    try:
        with httpx.Client(timeout=10, follow_redirects=False) as client:
            response = client.get(api_base + path, params=params,
                headers={**({"Authorization": f"Bearer {token}"} if token else {}),
                         "Accept": "application/vnd.github+json"})
        if response.is_redirect:
            raise HTTPException(502, "GitHub API redirect refused")
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code == 404 and allow_404:
            return None
        raise HTTPException(400 if code in {401, 403, 404} else 502,
                            f"GitHub API returned HTTP {code}") from None
    except httpx.HTTPError:
        raise HTTPException(502, "GitHub API unavailable") from None


def _github_owner_type(api_base: str, token: str, owner: str) -> str:
    if _github_get(api_base, token, f"/orgs/{owner}", allow_404=True) is not None:
        return "organization"
    if _github_get(api_base, token, f"/users/{owner}", allow_404=True) is not None:
        return "user"
    raise HTTPException(404, "GitHub organization or user not found")


@code_router.post("", status_code=201)
def create_connection(body: ConnectionInput):
    if body.provider != "github":
        raise HTTPException(422, "Unsupported provider")
    try:
        api_base = github_api_url(body.base_url)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    owner = _github_owner(body.base_url)
    if api_base == "https://api.github.com" and not owner:
        raise HTTPException(422, "GitHub.com organization or user URL is required")
    if not body.token and api_base != "https://api.github.com":
        raise HTTPException(422, "Enterprise connections require a token")
    _github_get(api_base, body.token, "/user" if body.token else "/rate_limit")
    if owner:
        _github_owner_type(api_base, body.token, owner)
    source_id = str(uuid4())
    with db.connect() as conn, conn.transaction():
        conn.execute("INSERT INTO ops.connection(id,provider,base_url) VALUES (%s,'github',%s)",
                     (source_id, body.base_url.rstrip("/")))
        conn.execute("INSERT INTO ops.secrets(connection_id,token_ciphertext) VALUES (%s,%s)",
                     (source_id, encrypt(body.token)))
    return {"source_id": source_id, "base_url": body.base_url.rstrip("/"),
            "connected": True, "authenticated": bool(body.token)}


@code_router.get("", response_model=ConnectionsView)
def list_connections(limit: int = Query(50, ge=1, le=500)):
    with db.connect() as conn:
        rows = conn.execute("""SELECT c.id,c.provider,c.base_url,s.token_ciphertext FROM ops.connection c
            JOIN ops.secrets s ON s.connection_id=c.id
            WHERE c.base_url NOT IN ('https://github.com', 'https://github.com/')
            ORDER BY c.created_at DESC LIMIT %s""", (limit,)).fetchall()
    return {"items": [{"source_id": str(row[0]), "provider": row[1],
                       "base_url": row[2], "connected": True,
                       "authenticated": bool(decrypt(row[3]))} for row in rows],
            "next_cursor": None}


@code_router.delete("/{source_id}", status_code=204)
def delete_connection(source_id: UUID):
    with db.connect() as conn:
        row = conn.execute("DELETE FROM ops.connection WHERE id=%s RETURNING id", (source_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Connection not found")


@code_router.get("/{source_id}/repos", response_model=RepositoriesView)
def list_repos(source_id: UUID, limit: int = Query(50, ge=1, le=100), cursor: str | None = None,
               repo: str | None = None):
    with db.connect() as conn:
        row = conn.execute("""SELECT c.base_url,s.token_ciphertext FROM ops.connection c
            JOIN ops.secrets s ON s.connection_id=c.id WHERE c.id=%s""", (source_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Connection not found")
    try:
        page = int(cursor) if cursor is not None else 1
    except ValueError:
        raise HTTPException(400, "Invalid cursor") from None
    if page < 1:
        raise HTTPException(400, "Invalid cursor")
    api_base, token = github_api_url(row[0]), decrypt(row[1])
    owner = _github_owner(row[0])
    if owner:
        owner_type = _github_owner_type(api_base, token, owner)
        # /users/{owner}/repos lists only public repositories, whoever asks. The token's own account lists its
        # private ones through /user/repos; another person's private repositories are never listed.
        own = (owner_type != "organization" and bool(token)
               and str((_github_get(api_base, token, "/user") or {}).get("login", "")).lower() == owner.lower())
        if own:
            repos = _github_get(api_base, token, "/user/repos", {"per_page": limit, "page": page, "sort": "updated",
                                                                "affiliation": "owner", "visibility": "all"})
        else:
            repos = _github_get(api_base, token, f"/{'orgs' if owner_type == 'organization' else 'users'}/{owner}/repos",
                                {"per_page": limit, "page": page, "sort": "updated",
                                 "type": ("all" if token else "public") if owner_type == "organization" else "owner"})
    elif not token:
        if not repo:
            return {"items": [], "next_cursor": None}
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise HTTPException(422, "repo must be owner/name")
        public_repo = _github_get(api_base, token, f"/repos/{repo}")
        if public_repo.get("private") is not False:
            raise HTTPException(400, "Repository is not public")
        repos = [public_repo]
    else:
        repos = _github_get(api_base, token, "/user/repos", {"per_page": limit, "page": page,
                                                            "sort": "updated"})
    items = []
    for repo in repos:
        name = repo.get("full_name")
        if not name:
            continue
        branches = _github_get(api_base, token, f"/repos/{name}/branches", {"per_page": 100})
        items.append({"name": name, "private": repo.get("private"), "default_branch": repo.get("default_branch"),
                      "branches": [item["name"] for item in branches],
                      "branches_truncated": len(branches) == 100})
    return {"items": items, "next_cursor": str(page + 1) if (token or owner) and len(repos) == limit else None}


def _check_repository(repo: str, branch: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise HTTPException(422, "repo must be owner/name")
    if branch.startswith("/") or ".." in branch:
        raise HTTPException(422, "Invalid branch")


def _repository_access(conn, source_id: UUID, repo: str) -> tuple[str, str]:
    """-> (GitHub API base, token) for a repository the connection may scan."""
    credential = conn.execute("""SELECT c.base_url,s.token_ciphertext FROM ops.connection c
        JOIN ops.secrets s ON s.connection_id=c.id WHERE c.id=%s""", (source_id,)).fetchone()
    if credential is None:
        raise HTTPException(404, "Connection not found")
    owner = _github_owner(credential[0])
    if owner and repo.split("/", 1)[0].lower() != owner.lower():
        raise HTTPException(422, "Repository must belong to the selected organization or user")
    token = decrypt(credential[1])
    if not token:
        public_repo = _github_get(github_api_url(credential[0]), "", f"/repos/{repo}")
        if public_repo.get("private") is not False:
            raise HTTPException(400, "Repository is not public")
    return credential[0], token


@code_router.post("/{source_id}/ci-workflow", response_model=CiWorkflowView)
def generate_ci_workflow(source_id: UUID, body: CiWorkflowInput):
    """Generate CI integration examples for the selected GitHub.com branch."""
    _check_repository(body.repo, body.branch)
    if set(body.repo.split("/")) & {".", ".."}:
        raise HTTPException(422, "repo must be owner/name")
    with db.connect() as conn:
        base_url, token = _repository_access(conn, source_id, body.repo)
    api = github_api_url(base_url)
    if api != "https://api.github.com":
        raise HTTPException(422, "CI workflow generation requires a GitHub.com connection.")
    action_sha = os.environ.get("SADE_CI_TOOL_REF") or ci_workflow.DEFAULT_ACTION_SHA
    if not re.fullmatch(r"[0-9a-f]{40}", action_sha):
        raise HTTPException(503, "Set SADE_CI_TOOL_REF to a full SADE integration release commit SHA.")
    multi_deploy_sha = os.environ.get("SADE_CI_MULTI_DEPLOY_TOOL_REF", "")
    if multi_deploy_sha and not re.fullmatch(r"[0-9a-f]{40}", multi_deploy_sha):
        raise HTTPException(503, "Set SADE_CI_MULTI_DEPLOY_TOOL_REF to a full SADE integration release commit SHA.")
    if not multi_deploy_sha and action_sha == ci_workflow.DEFAULT_ACTION_SHA:
        # The default release supports deploy-targets. A custom SADE_CI_TOOL_REF may not, so it keeps single-target YAML.
        multi_deploy_sha = action_sha

    prefix = f"/repos/{body.repo}"
    branch = _github_get(api, token, f"{prefix}/branches/{quote(body.branch, safe='')}")
    commit = str(branch.get("commit", {}).get("sha", ""))
    if branch.get("name") != body.branch or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise HTTPException(502, "GitHub returned an invalid branch commit.")
    tree = _github_get(api, token, f"{prefix}/git/trees/{commit}", {"recursive": "1"})
    if tree.get("truncated"):
        raise HTTPException(422, "GitHub truncated the repository tree. The build layout could not be verified.")
    paths = {entry["path"] for entry in tree.get("tree", []) if entry.get("mode") in {"100644", "100755"}}

    def read_pom(path: str) -> bytes:
        item = _github_get(api, token, f"{prefix}/contents/{quote(path, safe='/')}", {"ref": commit})
        content = item.get("content")
        if (item.get("type") == "file" and item.get("encoding") == "base64" and isinstance(content, str)
                and len(content) <= 2 * ci_workflow.MAX_POM_BYTES):
            try:
                return b64decode("".join(content.split()), validate=True)
            except ValueError:
                pass
        raise ValueError(f"Cannot read the Maven POM at {path}.")

    try:
        workflow = ci_workflow.generate(body.branch, commit, paths, read_pom, action_sha,
                                        multi_deploy_sha=multi_deploy_sha)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if ".github/sade-build-index.yml" in paths and (not workflow.modules or any(
            module.path == "." for module in workflow.modules)):
        raise HTTPException(409, "This branch uses .github/sade-build-index.yml. Keep using its indexed SADE workflow.")
    return workflow


@code_router.get("/{source_id}/deployment-repository", response_model=DeploymentRepositoryInput | None)
def get_deployment_repository(source_id: UUID, repo: str = Query(max_length=201)):
    _check_repository(repo, "main")
    with db.connect() as conn:
        row = deployment_sources.lookup(conn, source_id, repo)
    return {"repo": repo.lower(), "deployment_source_id": row[0], "deployment_repo": row[1]} if row else None


@code_router.put("/{source_id}/deployment-repository", response_model=DeploymentRepositoryInput)
def set_deployment_repository(source_id: UUID, body: DeploymentRepositoryInput):
    repo, deployment_repo = body.repo.lower(), body.deployment_repo.lower()
    _check_repository(repo, "main")
    _check_repository(deployment_repo, "main")
    same_repository = repo == deployment_repo
    if same_repository and body.deployment_source_id != source_id:
        raise HTTPException(422, "Same-repository deployment evidence must use the source connection")
    connections = [(source_id, repo)]
    if not same_repository:
        connections.append((body.deployment_source_id, deployment_repo))
    with db.connect() as conn, conn.transaction():
        for connection_id, repository in connections:
            base_url, token = _repository_access(conn, connection_id, repository)
            if github_api_url(base_url) != "https://api.github.com" or not token:
                raise HTTPException(422, "Deployment links require authenticated GitHub.com connections")
            path = f"/repos/{repository}"
            if same_repository:
                _github_get("https://api.github.com", token, path)
            else:
                _github_get("https://api.github.com", token, f"{path}/actions/artifacts", {"per_page": 1})
        conn.execute("""INSERT INTO ops.code_deployment_source (source_id, source_repo, deployment_source_id, deployment_repo)
            VALUES (%s,%s,%s,%s) ON CONFLICT (source_id, source_repo) DO UPDATE SET
            deployment_source_id=EXCLUDED.deployment_source_id, deployment_repo=EXCLUDED.deployment_repo""",
            (source_id, repo, body.deployment_source_id, deployment_repo))
    return body.model_copy(update={"repo": repo, "deployment_repo": deployment_repo})


@code_router.delete("/{source_id}/deployment-repository", status_code=204)
def remove_deployment_repository(source_id: UUID, repo: str = Query(max_length=201)):
    _check_repository(repo, "main")
    with db.connect() as conn:
        conn.execute("DELETE FROM ops.code_deployment_source WHERE source_id=%s AND source_repo=%s",
                     (source_id, repo.lower()))
    return Response(status_code=204)


def _declaration_problems(text: str) -> list[str]:
    doc, problems = routing_declaration.parse(text)
    return problems if doc is None else routing_declaration.validate(doc)[0]


def _scan_root(value: str | None) -> str | None:
    if value in {None, "", ".", "./"}:
        return None
    if value.startswith("/") or ".." in value.split("/"):
        raise HTTPException(422, "scan_root must be a repository-relative path")
    return value


def _preview_tree(source_id: UUID, body: ProfilePreviewInput):
    _check_repository(body.repo, body.branch)
    _scan_root(body.scan_root)
    with db.connect() as conn:
        base_url, token = _repository_access(conn, source_id, body.repo)
    api = github_api_url(base_url)
    commit = body.commit
    if commit is None:
        commit = str(_github_get(api, token, f"/repos/{body.repo}/commits/{quote(body.branch, safe='')}").get("sha", ""))
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit):
            raise HTTPException(502, "GitHub returned an invalid commit")
    tree = _github_get(api, token, f"/repos/{body.repo}/git/trees/{commit}", {"recursive": "1"})
    entries = [entry for entry in tree.get("tree", [])
               if entry.get("type") == "blob" and entry.get("mode") != "120000"]
    return api, token, commit.lower(), entries, bool(tree.get("truncated"))


@code_router.post("/{source_id}/routing/preview", response_model=RoutingPreviewView)
def preview_routing(source_id: UUID, body: RoutingPreviewInput):
    """Check the declaration against files from the exact revision used by the scan."""
    _, _, commit, entries, truncated = _preview_tree(source_id, body)
    return {"commit": commit, "tree_truncated": truncated,
            **routing_declaration.check(body.routing, [entry["path"] for entry in entries])}


_PROFILE_FILE_LIMIT = 48
_ANONYMOUS_PROFILE_FILE_LIMIT = 6
_PROFILE_FILE_BYTES = 128 * 1024
_PROFILE_TOTAL_BYTES = 2 * 1024 * 1024


@code_router.post("/{source_id}/profiles/preview", response_model=ProfilePreviewView)
def preview_profiles(source_id: UUID, body: ProfilePreviewInput):
    api, token, commit, entries, truncated = _preview_tree(source_id, body)
    root = _scan_root(body.scan_root)
    files = {}
    partial = truncated
    size = requests = 0
    limit = _PROFILE_FILE_LIMIT if token else _ANONYMOUS_PROFILE_FILE_LIMIT
    candidates = {e["path"]: e for e in entries if spring_profiles.candidate_file(e["path"], root)}
    pending = sorted((p for p in candidates if spring_profiles.preview_order(p) < 4),
                     key=lambda p: (spring_profiles.preview_order(p), p))
    remaining_resources = set(candidates).difference(pending)
    while pending:
        for path in pending:
            entry = candidates[path]
            length = entry.get("size")
            if (requests >= limit or not isinstance(length, int) or not 0 <= length <= _PROFILE_FILE_BYTES
                    or size + length > _PROFILE_TOTAL_BYTES or not re.fullmatch(r"[0-9a-fA-F]{40}", entry.get("sha", ""))):
                partial = True
                continue
            requests += 1
            blob = _github_get(api, token, f"/repos/{body.repo}/git/blobs/{entry['sha']}", allow_404=True)
            if blob is None or blob.get("encoding") != "base64" or not isinstance(blob.get("content"), str):
                partial = True
                continue
            try:
                data = base64.b64decode("".join(blob["content"].split()), validate=True)
                if len(data) != length:
                    partial = True
                    continue
                files[path] = data.decode("utf-8-sig")
            except ValueError:
                partial = True
                continue
            size += length
        if not remaining_resources:
            break
        references = analyze_application_config(files).referenced_resources
        pending = sorted(remaining_resources.intersection(references))
        remaining_resources.difference_update(pending)
    services, parse_partial = spring_profiles.discover(
        [entry["path"] for entry in entries], files, root, tree_truncated=truncated)
    return {"commit": commit, "tree_truncated": truncated, "partial": partial or parse_partial, "services": services}


@code_router.post("/{source_id}/scans", status_code=202)
def create_scan(source_id: UUID, body: ScanInput):
    _check_repository(body.repo, body.branch)
    if body.commit and body.build is not None and body.commit != body.build.commit:
        raise HTTPException(422, "commit differs from the build's commit")
    if body.routing is not None and (problems := _declaration_problems(body.routing)):
        raise HTTPException(422, "Routing declaration: " + "; ".join(problems[:5]))
    scan_root = _scan_root(body.scan_root)
    for service, names in (body.profiles or {}).items():
        if not _PROFILE_NAME.fullmatch(service) or len(names) > 20 or not all(_PROFILE_NAME.fullmatch(n) for n in names):
            raise HTTPException(422, "profiles must map a service name to a list of profile names")
    with db.connect() as conn, conn.transaction():
        base_url, _ = _repository_access(conn, source_id, body.repo)
        scan_id = str(uuid4())
        payload = {"source_id": str(source_id), "repo": body.repo,
                   "branch": body.branch, "scan_root": scan_root, "scan_id": scan_id}
        if body.profiles:
            payload["profiles"] = body.profiles
            if body.profiles_framework is not None:
                payload["profiles_framework"] = body.profiles_framework
        if body.routing is not None:
            payload["routing_declaration"] = body.routing
        if body.commit:
            payload["commit"] = body.commit
        if body.workflow_artifacts:
            if not body.commit or body.config or body.build or body.profiles or body.routing or body.scan_root:
                raise HTTPException(422, "Workflow evidence requires a commit-pinned repository scan")
            artifacts = body.workflow_artifacts
            ci_identity = artifacts.ci_id if artifacts.ci_id is not None else {"ci_index_id": artifacts.ci_index_id}
            scan_id = str(uuid5(NAMESPACE_URL, json.dumps([str(source_id), body.repo.lower(), body.branch, body.commit,
                ci_identity, artifacts.deploy_id, artifacts.release_key])))
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (scan_id,))
            existing = conn.execute("SELECT id FROM ops.jobs WHERE dedupe_key=%s AND kind='code_scan' LIMIT 1",
                                    (f"code_scan:{scan_id}",)).fetchone()
            if existing:
                return {"job_id": str(existing[0]), "scan_id": scan_id}
            payload.update(scan_id=scan_id, workflow_artifacts=artifacts.model_dump(exclude_none=True))
        if body.config is not None:
            _check_repository(body.config.repo, body.config.ref)
            path = (body.config.path or "").strip("/")
            if path and (".." in path.split("/") or "\\" in path or ":" in path):
                raise HTTPException(422, "config.path must be a repository-relative path")
            _repository_access(conn, source_id, body.config.repo)   # the same connection's rules as the application
            payload["config"] = {"repo": body.config.repo, "ref": body.config.ref, **({"path": path} if path else {})}
        if body.build is not None:
            build = body.build.model_dump()
            module = body.build.module
            if module != "." and ("\\" in module or ":" in module or
                                  any(part in {"", ".", ".."} for part in module.split("/"))):
                raise HTTPException(422, "Build module must be a repository-relative directory")
            if scan_root and module != scan_root and not module.startswith(scan_root.rstrip("/") + "/"):
                raise HTTPException(422, "Build module is outside the scan root")
            if not (body.build.artifact_sha256 or body.build.build_id):
                raise HTTPException(422, "A build identifier or artifact digest is required")
            if body.build.build_id is not None and body.build.build_id.strip() != body.build.build_id:
                raise HTTPException(422, "Invalid build identifier")
            build["repository_id"] = f"{urlparse(base_url).netloc.lower()}/{body.repo.lower()}"
            payload.update(build=build, commit=body.build.commit)
        job_id = jobs.enqueue(conn, "code_scan", payload, created_by="backend",
                              dedupe_key=f"code_scan:{scan_id}")
    return {"job_id": job_id, "scan_id": scan_id}


def _scan_job(conn, scan_id: str):
    row = conn.execute("""SELECT id,payload FROM ops.jobs WHERE kind='code_scan'
        AND payload->>'scan_id'=%s ORDER BY created_at DESC LIMIT 1""", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Scan not found")
    return row


def _scan_option_results(inventory: dict, flow: dict) -> dict:
    profiles = [{"module": module, "service": item.get("service"), "profiles": item["profiles"],
                 "unknown": item["unknown"], "sources": item.get("sources", []),
                 "requested_profiles": item.get("requested_profiles")}
                for module, item in sorted(inventory.get("active_profiles", {}).items())
                if item.get("framework") == "spring"]
    routing = flow.get("routing") or {}
    declaration = routing.get("declaration") or {}
    declaration_file = declaration.get("file")
    source = routing.get("source")
    # Older artifacts may still identify a declaration, but silence does not establish automatic routing.
    if not source and declaration_file:
        source = "request" if declaration_file == "scan request" else "repository"
    return {"profile_results": profiles, "unapplied_profile_services": inventory.get("unapplied_profile_services"),
            "routing_source": source, "routing_file": declaration_file if source == "repository" else None,
            "routing_gateways": declaration.get("gateways", [])}


@code_router.get("/scans/{scan_id}", response_model=ScanDetailView)
def get_scan(scan_id: str):
    with db.connect() as conn:
        job_id, payload = _scan_job(conn, scan_id)
        rows = []
        for table, name in (("staging.code_inventory", "code_inventory"),
                            ("staging.code_flow", "code_flow")):
            row = conn.execute(f"SELECT scan_status,payload FROM {table} WHERE job_id=%s", (job_id,)).fetchone()
            if row:
                rows.append((name, row[0], row[1]))
        for service, status, document in conn.execute("""SELECT service,scan_status,payload
            FROM staging.openapi_spec WHERE job_id=%s AND source='generated' ORDER BY service""", (job_id,)):
            rows.append((f"openapi/{service}", status, document))
        code_evidence = conn.execute("""SELECT e.payload #>> '{payload,status}' FROM staging.code_evidence e
            JOIN staging.code_inventory i ON i.id=e.inventory_id WHERE i.job_id=%s""", (job_id,)).fetchone()
    issues = []
    overall_status = None
    ranks = {"completed": 0, "partial": 1, "failed": 2}
    for name, _, document in rows:
        scan = document.get("scan") or document.get("x-sade", {}).get("scan", {})
        issues.extend({"artifact": name, **issue} for issue in scan.get("issues", []))
    for _, status, _ in rows:
        if overall_status is None or ranks.get(status, -1) > ranks.get(overall_status, -1):
            overall_status = status
    inventory = next((document for name, _, document in rows if name == "code_inventory"), {})
    flow = next((document for name, _, document in rows if name == "code_flow"), {})
    artifact_repo = inventory.get("repo") or flow.get("repo") or {}
    builds = []
    for evidence in inventory.get("build_evidence", []):
        capture = evidence.get("capture", {})
        candidates = evidence.get("library_candidates", [])
        registered = evidence.get("library_routes", [])
        builds.append({"file": evidence["file"], "service": evidence["service"],
                       "build_sha256": evidence["build"]["sha256"], "revision_match": evidence["revision_match"],
                       "build_revision": evidence["build"].get("revision"),
                       "build_inputs_match": evidence.get("build_inputs_match"),
                       "ci_build_match": evidence.get("ci_build_match"),
                       "profile": capture.get("profile"), "deployment_version": capture.get("deployment_version"),
                       "environment": capture.get("environment"), "target": capture.get("target"),
                       "image_digest": capture.get("image_digest"), "config_revision": capture.get("config_revision"),
                       "observed_at": capture.get("observed_at"),
                       "bytecode_complete": evidence.get("bytecode_complete"),
                       "registered_count": len(registered) if registered or capture.get("mappings_sha256") else None,
                       "registered_api_count": len(evidence["registered_routes"]) if "registered_routes" in evidence else None,
                       "gateway_route_count": len(evidence["gateway_routes"]) if "gateway_routes" in evidence else None,
                       "candidate_count": len(candidates) if "library_candidates" in evidence else None,
                       "candidates": candidates[:12]})
    return {"scan_id": scan_id, "job_id": str(job_id),
            "repo": {"name": payload["repo"], "commit": artifact_repo.get("commit") or payload.get("commit"),
                     "url": artifact_repo.get("url"),
                     "scan_root": payload.get("scan_root"),
                     # the configuration repository read with the app: its commit, profiles, readable
                     **({"config_source": artifact_repo["config_source"]}
                        if artifact_repo.get("config_source") else {})},
            "scan_status": overall_status,
            "issues": issues,
            "artifacts": [{"name": name, "scan_status": status} for name, status, _ in rows]
                         + ([{"name": "code_evidence", "scan_status": code_evidence[0]}] if code_evidence else []),
            "build_evidence": builds, **_scan_option_results(inventory, flow)}


@code_router.get("/scans/{scan_id}/artifacts/{name:path}")
def get_artifact(scan_id: str, name: str):
    with db.connect() as conn:
        job_id, _ = _scan_job(conn, scan_id)
        if name in {"code_inventory", "code_flow"}:
            table = "staging.code_inventory" if name == "code_inventory" else "staging.code_flow"
            row = conn.execute(f"SELECT payload FROM {table} WHERE job_id=%s", (job_id,)).fetchone()
        elif name.startswith("openapi/") and name.count("/") == 1:
            row = conn.execute("""SELECT payload FROM staging.openapi_spec WHERE job_id=%s
                AND service=%s AND source='generated'""", (job_id, name.split("/", 1)[1])).fetchone()
        elif name == "code_evidence":
            row = conn.execute("""SELECT e.payload FROM staging.code_evidence e
                JOIN staging.code_inventory i ON i.id=e.inventory_id WHERE i.job_id=%s""", (job_id,)).fetchone()
        else:
            raise HTTPException(404, "Artifact not found")
    if row is None:
        raise HTTPException(404, "Artifact not found")
    return row[0]


@router.get("/specs", response_model=SpecificationsView, openapi_extra={"security": [{}]})
def list_specs(request: Request, response: Response, credentials: code_scan_auth.Credentials,
               limit: int = Query(50, ge=1, le=500)):
    response.headers.update(code_scan_auth.NO_STORE)
    include_generated = code_scan_auth.can_read_generated_specs(request, credentials)
    with db.connect() as conn:
        rows = conn.execute("""SELECT id,service,source,scan_id,created_at,payload,
                logical_spec_id,original_sha256,conversion_status,source_ref,original_filename FROM (
            SELECT DISTINCT ON (service,source) id,service,source,scan_id,created_at,payload,
                logical_spec_id,original_sha256,conversion_status,source_ref,original_filename
            FROM staging.openapi_spec WHERE (%s OR source IS DISTINCT FROM 'generated')
            ORDER BY service,source,created_at DESC,id DESC) latest
            ORDER BY created_at DESC,id DESC LIMIT %s""", (include_generated, limit)).fetchall()
    return {"items": [{"spec_id": str(row[0]), "service": row[1], "source": row[2],
                       "logical_spec_id": str(row[6]) if row[6] else None,
                       "original_sha256": row[7], "conversion_status": row[8],
                       "original_filename": row[10],
                       "import_method": ("url" if row[9].get("import_method") == "url" else "file")
                           if row[2] == "upload" else None,
                       "scan_id": row[3], "created_at": row[4],"info":row[5].get('info'),"openapi":row[5].get('openapi'),
                       "operation_count":sum(1 for path,_,_ in openapi_operations(row[5]) if path.startswith('/')),
                       "base_url":next((s.get('url') for s in row[5].get('servers',[]) if isinstance(s,dict) and s.get('url')),None),
                       "repo":row[5].get('x-sade',{}).get('repo')} for row in rows],
            "next_cursor": None}


def _api_change_counts(current: dict, previous: dict | None) -> tuple[int | None, int | None]:
    if previous is None:
        return None, None

    def keys(inventory: dict) -> set[tuple[str, str, str]]:
        return {(api["service"]["name"], api["method"].upper(), make_path_key(api["path"], "declared"))
                for api in inventory["apis"] if api.get("method") is not None and api.get("path") is not None}

    current_keys, previous_keys = keys(current), keys(previous)
    return len(current_keys - previous_keys), len(previous_keys - current_keys)


def _route_map_views(flows: list[tuple]) -> list[dict]:
    """Keep empty snapshots in existing gateway histories; commits are versions, not scan scopes."""
    routes = []
    for identifier, scan_id, created_at, flow, job_id, source, requested, scan_status in flows:
        source, requested = source or {}, requested or {}
        config = requested.get("config") or source.get("config") or {}
        scope = {k: source.get(k, requested.get(k)) for k in ("source_id", "repo", "branch", "scan_root")}
        scope["scan_root"] = scope["scan_root"] or None
        scope.update({k: requested.get(k) for k in ("profiles", "profiles_framework")})
        scope["routing"] = requested.get("routing_declaration")  # the key create_scan stores it under
        scope["config"] = {k: config.get(k) for k in ("repo", "ref", "path")}
        # Legacy records without provenance cannot safely be merged by display name alone.
        key = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest() if all(
            scope.get(k) for k in ("source_id", "repo", "branch")) else "scan:" + scan_id
        labels = [scope.get("branch"), scope.get("scan_root")]
        labels += [f"{service}: {', '.join(profiles)}" for service, profiles in sorted((scope["profiles"] or {}).items())]
        if config.get("repo"):
            labels.append(f"{config['repo']}@{config.get('ref', 'main')}" + (f"/{config['path']}" if config.get("path") else ""))
        if scope["routing"]:
            labels.append("sade-routing.yml (" + hashlib.sha256(scope["routing"].encode()).hexdigest()[:7] + ")")
        routes.append(dict(id=str(identifier), scan_id=scan_id, created_at=created_at,
                           count=sum(e["kind"] == "route" for e in flow["edges"]), job_id=str(job_id) if job_id else None,
                           repo=flow["repo"], scan_status=scan_status, group_key=key, scope_label=", ".join(s for s in labels if s) or None))
    gateway_groups = {r["group_key"] for r in routes if r["count"] > 0}
    return [r for r in routes if r["group_key"] in gateway_groups]


@code_router.get("/inventories", response_model=CodeInventoriesView, responses=problems.responses(409))
def list_code_inventories(limit: int = Query(100,ge=1,le=500)):
    with db.connect() as conn:
        rows=conn.execute("""SELECT c.id,c.scan_id,c.created_at,c.scan_status,c.payload,c.job_id,prior.scan_id,prior.payload
            FROM (SELECT id,scan_id,created_at,scan_status,payload,job_id,source_ref
                  FROM staging.code_inventory ORDER BY created_at DESC,id DESC LIMIT %s) c
            LEFT JOIN LATERAL (
                SELECT p.scan_id,p.payload FROM staging.code_inventory p
                WHERE c.scan_status IN ('completed','partial')
                  AND p.scan_status IN ('completed','partial')
                  AND c.source_ref->>'source_id' IS NOT NULL
                  AND c.source_ref->>'repo' IS NOT NULL
                  AND c.source_ref->>'branch' IS NOT NULL
                  AND p.source_ref->>'source_id' = c.source_ref->>'source_id'
                  AND p.source_ref->>'repo' = c.source_ref->>'repo'
                  AND p.source_ref->>'branch' = c.source_ref->>'branch'
                  AND COALESCE(p.source_ref->>'scan_root','') = COALESCE(c.source_ref->>'scan_root','')
                  AND (p.created_at,p.id) < (c.created_at,c.id)
                ORDER BY p.created_at DESC,p.id DESC LIMIT 1
            ) prior ON true
            ORDER BY c.created_at DESC,c.id DESC""",(limit,)).fetchall()
        flows=conn.execute("""SELECT f.id,f.scan_id,f.created_at,f.payload,f.job_id,f.source_ref,j.payload,f.scan_status
            FROM staging.code_flow f LEFT JOIN ops.jobs j ON j.id=f.job_id
            ORDER BY f.created_at DESC,f.id DESC LIMIT %s""",(limit,)).fetchall()
        mapped = conn.execute("""SELECT DISTINCT ON (scan_id) scan_id, run_id FROM (
            SELECT code->>'scan_id' AS scan_id, run_id, finished_at FROM result.run,
                jsonb_array_elements(COALESCE(inputs->'codes', '[]'::jsonb)) AS code
                WHERE status='done'
            UNION ALL
            SELECT inputs->'code'->>'scan_id', run_id, finished_at FROM result.run
                WHERE status='done' AND inputs->'code'->>'scan_id' IS NOT NULL
            ) runs WHERE scan_id = ANY(%s)
            ORDER BY scan_id, finished_at DESC, run_id DESC""",
            ([scan_id for r in rows for scan_id in (r[1], r[6]) if scan_id],)).fetchall() if rows else []
    mapped_runs = dict(mapped)
    try:
        items = []
        for r in rows:
            added, removed = _api_change_counts(r[4], r[7])
            items.append(dict(id=str(r[0]),scan_id=r[1],created_at=r[2],status=r[3],repo=r[4]['repo'],job_id=str(r[5]) if r[5] else None,
                mapped_run_id=mapped_runs.get(r[1]),
                services=sorted({a['service']['name'] for a in r[4]['apis']}),operation_count=len(r[4]['apis']),
                unbound_handlers=sum(a.get('code',{}).get('handler') is None for a in r[4]['apis']),
                added_apis=added,removed_apis=removed,
                previous_scan_id=r[6],previous_mapped_run_id=mapped_runs.get(r[6])))
        result = {"items":items, "routes": _route_map_views(flows)}
        return CodeInventoriesView.model_validate(result)
    except (KeyError, TypeError, AttributeError, ValidationError):
        raise HTTPException(409,"Stored code inventory is incomplete; cannot display this result") from None


@code_router.delete("/inventories/batch")
def delete_code_inventories(body: DeleteCodeInventoriesInput):
    identifiers = sorted(set(body.ids), key=str)
    with db.connect() as conn, conn.transaction():
        mapping_jobs.lock_inputs(conn)
        rows = conn.execute("SELECT id,job_id,scan_id FROM staging.code_inventory WHERE id=ANY(%s) FOR UPDATE",
                            (identifiers,)).fetchall()
        if len(rows) != len(identifiers):
            raise HTTPException(404, "Code inventory not found")
        _delete_inventory_rows(conn, rows)
        mapping_jobs.request(conn)
    return {"deleted": len(identifiers)}


def _delete_inventory_rows(conn, rows) -> None:
    """Delete code inventories (id, job_id, scan_id rows) with their flow, generated OpenAPI and sensitive results.
    The scan jobs stay as history; their result reference is cleared."""
    identifiers = [row[0] for row in rows]
    job_ids = [row[1] for row in rows if row[1] is not None]
    scan_ids = [row[2] for row in rows]
    if not identifiers:
        return
    conn.execute("""UPDATE ops.jobs SET
        status=CASE WHEN status IN ('queued','running') THEN 'failed' ELSE status END,
        error=CASE WHEN status IN ('queued','running') THEN 'Code inventory deleted' ELSE error END,
        finished_at=CASE WHEN status IN ('queued','running') THEN now() ELSE finished_at END,
        lease_token=NULL, lease_until=NULL, result_ref=NULL
        WHERE kind='sensitive_classify' AND payload->>'target_type'='code_inventory'
            AND payload->>'target_id'=ANY(%s)""", ([str(identifier) for identifier in identifiers],))
    conn.execute("DELETE FROM staging.sensitive_result WHERE target_type='code_inventory' AND parent_id=ANY(%s)",
                 (identifiers,))
    conn.execute("DELETE FROM staging.code_flow WHERE scan_id=ANY(%s)", (scan_ids,))
    conn.execute("DELETE FROM staging.openapi_spec WHERE source='generated' AND scan_id=ANY(%s)", (scan_ids,))
    conn.execute("DELETE FROM staging.code_inventory WHERE id=ANY(%s)", (identifiers,))
    if job_ids:
        conn.execute("UPDATE ops.jobs SET result_ref=NULL WHERE id=ANY(%s)", (job_ids,))


def _check_openapi(document: dict, *, allow_duplicate_operation_ids: bool) -> None:
    """422 naming the first problem the OpenAPI validator finds. SADE tells APIs apart by method and path, so a
    repeated operationId (FastAPI derives it from function names) does not change any result (#254)."""
    try:
        problem = next((error for error in get_validator_cls(document)(document).iter_errors()
                        if not (allow_duplicate_operation_ids and isinstance(error, DuplicateOperationIDError))), None)
    except Exception:
        raise HTTPException(422, "Invalid OpenAPI document") from None
    if problem is not None:
        where = getattr(problem, "json_path", "$")
        detail = problem.message if where == "$" else f"{problem.message} at {where}"
        raise HTTPException(422, f"Invalid OpenAPI document: {detail[:300]}")


@router.post("/specs", status_code=202)
def upload_spec(body: SpecUpload):
    if len(json.dumps(body.document).encode()) > 2 * 1024 * 1024:
        raise HTTPException(413,"OpenAPI document exceeds 2 MiB")
    if not str(body.document.get("openapi","")).startswith(("3.0.","3.1.")):
        raise HTTPException(422,"OpenAPI 3.0 or 3.1 JSON is supported")
    def local_refs(value):
        if isinstance(value,dict):
            for key,child in value.items():
                if key in ("$ref","$dynamicRef") and (not isinstance(child,str) or not child.startswith("#")):
                    raise HTTPException(422,"Bundle external references into this document before uploading")
                local_refs(child)
        elif isinstance(value,list):
            for child in value:
                local_refs(child)
    local_refs(body.document)
    _check_openapi(body.document, allow_duplicate_operation_ids=False)
    spec_id = str(uuid4())
    with db.connect() as conn, conn.transaction():
        from psycopg.types.json import Jsonb
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,source_ref,status,service,source,payload)
            VALUES (%s,%s,'scanned',%s,'upload',%s)""",
            (spec_id, Jsonb({"upload_id": spec_id}), body.service, Jsonb(body.document)))
        job_id = jobs.enqueue(conn, "sensitive_classify",
            {"target_type": "openapi_spec", "target_id": spec_id},
            created_by="backend", dedupe_key=f"sensitive_classify:spec:{spec_id}")
    return {"spec_id": spec_id, "job_id": job_id, "source": "upload"}


@router.post("/specs/files", status_code=202)
async def upload_spec_file(file: UploadFile = File(), service: str = Form(),
                           logical_spec_id: UUID | None = Form(None)):
    if not (file.filename or "").lower().endswith(".json"):
        if (file.filename or "").lower().endswith((".yaml", ".yml")):
            raise HTTPException(422, "YAML is not supported. Upload OpenAPI JSON (.json).")
        raise HTTPException(422, "Choose an OpenAPI .json file")
    raw = await file.read(MAX_SPEC_BYTES + 1)
    document = _parse_spec_bytes(raw)
    return _stage_spec(raw, document, service, logical_spec_id, filename=file.filename)


@router.post("/specs/directories/preview")
def preview_spec_directory(body: SpecDirectoryInput):
    return {"items": [{"filename": name, "service": name[:-5]}
                      for name in discover_spec_directory(body.url)]}


@router.post("/specs/directories", status_code=202)
def import_spec_directory(body: SpecDirectoryImportInput):
    available = set(discover_spec_directory(body.url))
    filenames = [item.filename for item in body.items]
    services = [item.service.strip() for item in body.items]
    if any(name not in available for name in filenames):
        raise HTTPException(422, "Selected file is not in the specification directory")
    if any(not service for service in services) or len(set(filenames)) != len(filenames) or len(set(services)) != len(services):
        raise HTTPException(422, "Choose unique files and service names")
    results = []
    for item, service in zip(body.items, services):
        try:
            raw = fetch_directory_spec(body.url, item.filename)
            document = _parse_spec_bytes(raw)
            sha256 = hashlib.sha256(raw).hexdigest()
            with db.connect() as conn:
                previous = conn.execute("""SELECT logical_spec_id,original_sha256,conversion_status
                    FROM staging.openapi_spec WHERE source='upload' AND service=%s
                    ORDER BY created_at DESC,id DESC LIMIT 1""", (service,)).fetchone()
            if previous and previous[1] == sha256 and previous[2] != "failed":
                results.append({"filename": item.filename, "service": service, "status": "skipped"})
                continue
            saved = _stage_spec(raw, document, service, previous[0] if previous else None,
                                filename=item.filename, import_method="url")
            results.append({"filename": item.filename, "service": service, "status": "queued",
                            "spec_id": saved["spec_id"], "job_id": saved["job_id"]})
        except HTTPException as exc:
            results.append({"filename": item.filename, "service": service, "status": "failed",
                            "error": str(exc.detail)})
    return {"items": results}


def _parse_spec_bytes(raw: bytes) -> dict:
    if len(raw) > MAX_SPEC_BYTES:
        raise HTTPException(413, "OpenAPI document exceeds 2 MiB")
    if not raw:
        raise HTTPException(422, "OpenAPI document is empty")
    try:
        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate JSON key")
                result[key] = value
            return result
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite JSON number")))
    except UnicodeError:
        raise HTTPException(422, "OpenAPI JSON must be UTF-8 encoded.") from None
    except ValueError:
        raise HTTPException(422, "Invalid OpenAPI JSON.") from None
    if not isinstance(document, dict) or "x-sade" in document:
        raise HTTPException(422, "OpenAPI object must not contain reserved x-sade")
    if not isinstance(document.get("openapi"), str) or not re.fullmatch(r"3\.[01]\.\d+", document["openapi"]):
        raise HTTPException(422, "OpenAPI 3.0.x or 3.1.x is supported")
    def local_refs(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("$ref", "$dynamicRef") and (not isinstance(child, str) or not child.startswith("#")):
                    raise HTTPException(422, "Bundle external references into this document before uploading")
                local_refs(child)
        elif isinstance(value, list):
            for child in value:
                local_refs(child)
    local_refs(document)
    _check_openapi(document, allow_duplicate_operation_ids=True)
    return document


def _stage_spec(raw: bytes, document: dict, service: str, logical_spec_id: UUID | None,
                *, filename: str | None = None, import_method: str = "file") -> dict:
    service = service.strip()
    if not service:
        raise HTTPException(422, "Service name is required")
    row_id = uuid4()
    logical_id = logical_spec_id or uuid4()
    sha256 = hashlib.sha256(raw).hexdigest()
    with db.connect() as conn, conn.transaction():
        from psycopg.types.json import Jsonb
        mapping_jobs.lock_inputs(conn)
        if logical_spec_id:
            previous = conn.execute("""SELECT service FROM staging.openapi_spec
                WHERE source='upload' AND logical_spec_id=%s
                ORDER BY created_at DESC,id DESC LIMIT 1""", (logical_id,)).fetchone()
            if previous is None:
                raise HTTPException(404, "Specification identity not found")
            if previous[0] != service:
                raise HTTPException(409, "Specification belongs to another service")
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,source_ref,status,service,source,payload,logical_spec_id,
             original_bytes,original_sha256,original_filename,conversion_status)
            VALUES (%s,%s,'scanned',%s,'upload',%s,%s,%s,%s,%s,'pending')""",
            (row_id, Jsonb({"upload_id": str(row_id), "import_method": import_method}), service,
             Jsonb(document), logical_id, raw, sha256, filename))
        job_id = jobs.enqueue(conn, "spec_convert", {"spec_id": str(row_id)},
                              created_by="backend", dedupe_key=f"spec_convert:{row_id}")
        conn.execute("UPDATE staging.openapi_spec SET job_id=%s WHERE id=%s", (job_id, row_id))
    return {"spec_id": str(row_id), "logical_spec_id": str(logical_id),
            "sha256": sha256, "job_id": job_id, "source": "upload"}


@router.patch("/specs/{spec_id}/service", responses=problems.responses(404, 409))
def rename_spec_service(spec_id: UUID, body: SpecServiceInput):
    service = body.service.strip()
    if not service:
        raise HTTPException(422, "Service name is required")
    with db.connect() as conn, conn.transaction():
        mapping_jobs.lock_inputs(conn)
        row = conn.execute("SELECT service,source,logical_spec_id FROM staging.openapi_spec WHERE id=%s FOR UPDATE",
                           (spec_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Specification not found")
        previous, source, logical_id = row
        if source != "upload":
            raise HTTPException(409, "Only uploaded specifications can be renamed")
        if previous == service:
            return {"service": service}
        if logical_id:
            conflict = conn.execute("""SELECT 1 FROM staging.openapi_spec WHERE source='upload' AND service=%s
                AND logical_spec_id IS DISTINCT FROM %s LIMIT 1""", (service, logical_id)).fetchone()
            where, key = "logical_spec_id=%s", logical_id
        else:
            conflict = conn.execute("""SELECT 1 FROM staging.openapi_spec WHERE source='upload' AND service=%s
                AND id<>%s LIMIT 1""", (service, spec_id)).fetchone()
            where, key = "id=%s", spec_id
        if conflict:
            raise HTTPException(409, "Another specification is registered for this service")
        ids = [item[0] for item in conn.execute(
            f"UPDATE staging.openapi_spec SET service=%s WHERE source='upload' AND {where} RETURNING id",
            (service, key)).fetchall()]
        conn.execute("DELETE FROM staging.sensitive_result WHERE target_type='openapi_spec' AND parent_id=ANY(%s)",
                     (ids,))
        latest = conn.execute("""SELECT id FROM staging.openapi_spec WHERE source='upload' AND service=%s
            AND status='scanned' AND (conversion_status IS NULL OR conversion_status='converted')
            ORDER BY created_at DESC,id DESC LIMIT 1""", (service,)).fetchone()
        if latest:
            jobs.enqueue(conn, "sensitive_classify", {"target_type": "openapi_spec", "target_id": str(latest[0])},
                         created_by="backend", dedupe_key=f"sensitive_classify:spec:{latest[0]}")
        mapping_jobs.request(conn)
    return {"service": service}


@router.delete("/specs/{spec_id}", responses=problems.responses(404, 409))
def delete_uploaded_spec(spec_id: UUID):
    with db.connect() as conn, conn.transaction():
        mapping_jobs.lock_inputs(conn)
        row = conn.execute("SELECT service,source FROM staging.openapi_spec WHERE id=%s FOR UPDATE",
                           (spec_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Specification not found")
        service, source = row
        if source != "upload":
            raise HTTPException(409, "Only uploaded specifications can be deleted")
        identifiers = [item[0] for item in conn.execute(
            "SELECT id FROM staging.openapi_spec WHERE source='upload' AND service=%s FOR UPDATE",
            (service,)).fetchall()]
        values = [str(identifier) for identifier in identifiers]
        conn.execute("""UPDATE ops.jobs SET
            status=CASE WHEN status IN ('queued','running') THEN 'failed' ELSE status END,
            error=CASE WHEN status IN ('queued','running') THEN 'Specification deleted' ELSE error END,
            finished_at=CASE WHEN status IN ('queued','running') THEN now() ELSE finished_at END,
            lease_token=NULL, lease_until=NULL, result_ref=NULL
            WHERE (kind='spec_convert' AND payload->>'spec_id'=ANY(%s))
               OR (kind='sensitive_classify' AND payload->>'target_type'='openapi_spec'
                   AND payload->>'target_id'=ANY(%s))""", (values, values))
        conn.execute("DELETE FROM staging.sensitive_result WHERE target_type='openapi_spec' AND parent_id=ANY(%s)",
                     (identifiers,))
        conn.execute("DELETE FROM staging.openapi_spec WHERE id=ANY(%s)", (identifiers,))
        mapping_jobs.request(conn)
    return {"deleted": len(identifiers)}


@router.get("/specs/{spec_id}", response_model=OpenApiDocumentView, responses=problems.responses(401, 404, 503),
            openapi_extra={"security": [{}]})
def get_spec(spec_id: UUID, request: Request, response: Response, credentials: code_scan_auth.Credentials):
    with db.connect() as conn:
        row=conn.execute("SELECT payload,original_bytes,source FROM staging.openapi_spec WHERE id=%s",(spec_id,)).fetchone()
    if row is None:
        raise HTTPException(404,"Specification not found")
    if row[2] == "generated":
        code_scan_auth.require_access(request, response, credentials)
    return Response(row[1], media_type="application/json", headers=dict(response.headers)) if row[1] is not None else row[0]


@router.get("/specs/{spec_id}/converted", response_model=OpenApiDocumentView,
            responses=problems.responses(401, 404, 409, 503), openapi_extra={"security": [{}]})
def get_converted_spec(spec_id: UUID, request: Request, response: Response, credentials: code_scan_auth.Credentials):
    with db.connect() as conn:
        row = conn.execute("SELECT payload,conversion_status,source FROM staging.openapi_spec WHERE id=%s",
                           (spec_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Specification not found")
    if row[2] == "generated":
        code_scan_auth.require_access(request, response, credentials)
    if row[1] not in (None, "converted"):
        raise HTTPException(409, "Specification conversion is not complete")
    return row[0]


# Code uploaded from a person's computer: kept in a volume the code worker also mounts, until the scan has read it.
UPLOAD_SOURCE = "upload"
_UPLOAD_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def _upload_dir() -> Path:
    return Path(os.environ.get("SADE_CODE_UPLOAD_DIR", "/var/lib/sade/code-uploads"))


def _upload_limit() -> int:
    value = os.environ.get("SADE_CODE_UPLOAD_MAX_BYTES", "").strip()
    return int(value) if value.isdigit() and int(value) > 0 else 500_000_000


def _upload_path(name: str) -> str:
    """A file's path inside an uploaded folder: relative, forward slashes, no '..', no drive or absolute path."""
    path = name.replace("\\", "/")
    parts = PurePosixPath(path).parts
    if not path or path.startswith("/") or ":" in path or any(part in {"", ".", ".."} for part in path.split("/")) or not parts:
        raise HTTPException(422, "Upload paths must be relative paths inside the folder")
    return path


@code_router.post("/uploads", status_code=202)
def upload_code(name: str = Form(min_length=1, max_length=100), files: list[UploadFile] = File()):
    """Scan code uploaded as one zip, or as a folder's files (each named by its path in the folder). It is scanned like
    a repository with no commit history: commit, owners and change times are unknown."""
    label = name.strip()
    if not _UPLOAD_LABEL.fullmatch(label):
        raise HTTPException(422, "Name may use letters, digits, '.', '_' and '-'")
    if not files:
        raise HTTPException(422, "Upload one zip file or a folder's files")
    paths = [_upload_path(item.filename or "") for item in files]
    archive_upload = len(paths) == 1 and "/" not in paths[0] and paths[0].lower().endswith(".zip")
    if not archive_upload and any("/" not in path for path in paths):
        raise HTTPException(422, "Choose a .zip file or upload a folder with relative file paths")
    limit, upload_id = _upload_limit(), str(uuid4())
    directory = _upload_dir()
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{upload_id}.zip"
    try:
        if archive_upload:
            with target.open("wb") as out:
                written = 0
                while chunk := files[0].file.read(1024 * 1024):
                    written += len(chunk)
                    if written > limit:
                        raise HTTPException(413, "Upload is larger than the limit")
                    out.write(chunk)
            if not zipfile.is_zipfile(target):
                raise HTTPException(422, "The file is not a zip archive")
        else:
            total = 0
            with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
                for item, path in zip(files, paths):
                    with archive.open(path, "w") as out:
                        while chunk := item.file.read(1024 * 1024):
                            total += len(chunk)
                            if total > limit:
                                raise HTTPException(413, "Upload is larger than the limit")
                            out.write(chunk)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    scan_id = str(uuid4())
    payload = {"source_id": UPLOAD_SOURCE, "upload_id": upload_id, "repo": f"upload/{label}", "branch": None,
               "scan_root": None, "scan_id": scan_id}
    try:
        with db.connect() as conn, conn.transaction():
            job_id = jobs.enqueue(conn, "code_scan", payload, created_by="backend", dedupe_key=f"code_scan:{scan_id}")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return {"job_id": job_id, "scan_id": scan_id}


@code_router.delete("/uploads/{name}", responses=problems.responses(404, 409))
def remove_upload(name: str):
    """Disconnect uploaded code: every upload under this name goes. Its zip files, code inventories and what they
    produced (flow, generated OpenAPI, sensitive results) are deleted and mapping runs again without them. The scan
    jobs stay as history, marked removed, so the upload list no longer shows them."""
    label = name.strip()
    if not _UPLOAD_LABEL.fullmatch(label):
        raise HTTPException(422, "Name may use letters, digits, '.', '_' and '-'")
    with db.connect() as conn, conn.transaction():
        mapping_jobs.lock_inputs(conn)
        scans = conn.execute("""SELECT id,status,payload->>'upload_id' FROM ops.jobs WHERE kind='code_scan'
            AND payload->>'source_id'=%s AND payload->>'repo'=%s AND NOT payload ? 'removed_at' FOR UPDATE""",
            (UPLOAD_SOURCE, f"upload/{label}")).fetchall()
        if not scans:
            raise HTTPException(404, "Upload not found")
        if any(status in ("queued", "running") for _, status, _ in scans):
            raise HTTPException(409, "A scan of this upload is still running; remove it after the scan ends")
        job_ids = [job_id for job_id, _, _ in scans]
        inventories = conn.execute("SELECT id,job_id,scan_id FROM staging.code_inventory WHERE job_id=ANY(%s) FOR UPDATE",
                                   (job_ids,)).fetchall()
        _delete_inventory_rows(conn, inventories)
        conn.execute("""UPDATE ops.jobs SET payload=payload || jsonb_build_object('removed_at', now())
            WHERE id=ANY(%s)""", (job_ids,))
        if inventories:
            mapping_jobs.request(conn)
    directory = _upload_dir()
    for _, _, upload_id in scans:
        if upload_id and re.fullmatch(r"[0-9a-f-]{36}", upload_id):
            (directory / f"{upload_id}.zip").unlink(missing_ok=True)
    return {"removed_scans": len(scans), "removed_inventories": len(inventories)}


@code_router.get("/scans", response_model=ScansView)
def list_scans(limit:int=Query(30,ge=1,le=100)):
    with db.connect() as conn:
        rows=conn.execute("""SELECT j.id,j.payload,j.status,j.stage,j.progress,j.error,j.created_at,
            EXISTS (SELECT 1 FROM staging.code_inventory i WHERE i.scan_id=j.payload->>'scan_id'),
            j.detail,
            (SELECT jsonb_array_length(i.payload->'apis') FROM staging.code_inventory i
              WHERE i.job_id=j.id AND jsonb_typeof(i.payload->'apis')='array')
            FROM ops.jobs j WHERE j.kind='code_scan' AND NOT j.payload ? 'removed_at'
            ORDER BY j.created_at DESC LIMIT %s""",(limit,)).fetchall()
    def detail(value, key):
        part = (value or {}).get(key)
        return part if isinstance(part, dict) else None
    return {"items":[dict(job_id=str(r[0]),scan_id=r[1].get("scan_id"),source_id=r[1].get("source_id"),repo=r[1].get("repo"),
                         branch=r[1].get("branch"),status=r[2],stage=r[3],progress=r[4],error=r[5],created_at=r[6],
                         inventory_available=r[7],
                         commit=detail(r[8], "commit") or ({"sha": r[1]["commit"]} if r[1].get("commit") else None),
                         files=detail(r[8], "files"), fetch=detail(r[8], "fetch") or None, api_count=r[9])
                    for r in rows]}


router.include_router(code_scan_auth.router)
router.include_router(code_router)
