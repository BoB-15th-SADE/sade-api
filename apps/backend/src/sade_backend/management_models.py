"""Dashboard response shapes, not scanner or persistence contracts."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, RootModel


class ManagementIssue(BaseModel):
    model_config = ConfigDict(extra="allow")
    code: str
    at: str
    detail: str


class DataTypeView(BaseModel):
    id: str
    label: str
    category: str


class RulesView(BaseModel):
    read_only: Literal[True]
    types: list[DataTypeView]


class AnalysisView(BaseModel):
    id: str
    rule_version: str
    created_at: datetime
    status: str | None
    source: str | None
    field_count: int | None


class AnalysesView(BaseModel):
    items: list[AnalysisView]


class SensitiveCatalogView(BaseModel):
    # No counts until an agreed input/result association exists.
    integration_pending: Literal[True]


class DecisionApiView(BaseModel):
    service: str
    method: str | None
    path: str | None


class PropertySegment(BaseModel):
    property: str


class ItemsSegment(BaseModel):
    items: Literal[True]


class MapSegment(BaseModel):
    additional_properties: Literal[True]


class DecisionTargetView(BaseModel):
    model_config = ConfigDict(extra="allow")
    api: DecisionApiView
    location: str
    status_code: str | None
    media_type: str | None
    path: list[PropertySegment | ItemsSegment | MapSegment]


class DecisionMatchView(BaseModel):
    model_config = ConfigDict(extra="allow")
    type_id: str
    reasons: list[str]
    excluded: bool


class DecisionSourceView(BaseModel):
    model_config = ConfigDict(extra="allow")
    artifact: str
    at: str
    via: list[str]


class DecisionView(BaseModel):
    model_config = ConfigDict(extra="allow")
    target: DecisionTargetView
    state: str
    matches: list[DecisionMatchView]
    sources: list[DecisionSourceView]
    schema_: dict[str, Any] = Field(alias="schema")


class AnalysisReportView(BaseModel):
    model_config = ConfigDict(extra="allow")
    status: str
    issues: list[ManagementIssue]


class AnalysisDetailView(BaseModel):
    id: str
    rule_version: str
    report: AnalysisReportView
    items: list[DecisionView]
    total: int
    offset: int
    limit: int


class RepoView(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str
    commit: str | None


class SpecInfoView(BaseModel):
    title: str
    version: str


class SpecificationView(BaseModel):
    spec_id: str
    logical_spec_id: str | None = None
    original_sha256: str | None = None
    original_filename: str | None = None
    conversion_status: Literal["pending", "converted", "failed"] | None = None
    import_method: Literal["file", "url"] | None = None
    service: str
    source: Literal["generated", "upload"]
    scan_id: str | None
    created_at: datetime
    info: SpecInfoView
    openapi: str
    operation_count: int
    base_url: str | None
    repo: RepoView | None


class SpecificationsView(BaseModel):
    items: list[SpecificationView]
    next_cursor: str | None


class OpenApiDocumentView(RootModel[dict[str, Any]]):
    """Unmodified standard OpenAPI document, including customer extensions."""


class CodeInventoryView(BaseModel):
    id: str
    scan_id: str
    job_id: str | None
    mapped_run_id: str | None = None
    created_at: datetime
    status: str
    repo: RepoView
    services: list[str]
    operation_count: int
    unbound_handlers: int
    added_apis: int | None
    removed_apis: int | None
    previous_scan_id: str | None
    previous_mapped_run_id: str | None


class RouteMapView(BaseModel):
    id: str
    scan_id: str
    job_id: str | None
    created_at: datetime
    count: int
    # failed: the scan read no rules, so count 0 means unknown, not none. partial: some files were not read.
    scan_status: Literal["completed", "partial", "failed"] = "completed"
    repo: RepoView | None = None
    group_key: str | None = None
    scope_label: str | None = None


class CodeInventoriesView(BaseModel):
    items: list[CodeInventoryView]
    routes: list[RouteMapView]


class ScanCommitView(BaseModel):
    """The commit the scan read. committed_at, author and message are null when GitHub did not give them."""
    sha: str
    committed_at: str | None = None
    author: str | None = None
    message: str | None = None


class ScanFilesView(BaseModel):
    """While the source is read: files chosen to read, and read so far."""
    identified: int
    read: int


class ScanFetchView(BaseModel):
    """After the source is read. method: one commit archive, or the API file by file. unread: chosen files that
    could not be read (over a read limit, Git LFS, not UTF-8), with up to 20 of their paths."""
    method: Literal["archive", "api", "upload"]
    identified: int
    read: int
    unread: int
    unread_examples: list[str]


class ScanView(BaseModel):
    job_id: str
    scan_id: str | None
    inventory_available: bool
    source_id: str | None
    repo: str | None
    branch: str | None
    status: str
    stage: str | None
    progress: int
    error: str | None
    created_at: datetime
    commit: ScanCommitView | None = None
    files: ScanFilesView | None = None
    fetch: ScanFetchView | None = None
    # APIs the finished scan found
    api_count: int | None = None


class ScansView(BaseModel):
    items: list[ScanView]


class ConnectionView(BaseModel):
    source_id: str
    provider: str
    base_url: str
    connected: bool
    authenticated: bool


class ConnectionsView(BaseModel):
    items: list[ConnectionView]
    next_cursor: str | None


class RepositoryView(BaseModel):
    name: str
    private: bool | None = None
    default_branch: str | None
    branches: list[str]
    branches_truncated: bool


class RepositoriesView(BaseModel):
    items: list[RepositoryView]
    next_cursor: str | None


class CiWorkflowModuleView(BaseModel):
    path: str
    java: int
    needs_maven_profile: bool


class CiWorkflowView(BaseModel):
    commit: str
    path: str
    profile_url: str
    modules: list[CiWorkflowModuleView]
    yaml: str
    action_yaml: str


class ScanIssueView(ManagementIssue):
    artifact: str


class ScanArtifactView(BaseModel):
    name: str
    scan_status: str | None


class LibraryRouteCandidateView(BaseModel):
    method: str
    path: str
    archive: str
    handler: str
    auto_configurations: list[str] = Field(default_factory=list)


class ScanBuildEvidenceView(BaseModel):
    file: str
    service: str
    build_sha256: str
    build_revision: str | None = None
    build_inputs_match: Literal["match"] | None = None
    revision_match: Literal["match", "different", "unknown"]
    ci_build_match: Literal["match", "different", "unknown"] | None = None
    profile: str | None = None
    deployment_version: str | None = None
    environment: str | None = None
    target: dict[str, str | int] | None = None     # the deployment's address (host, port, namespace) from CD
    image_digest: str | None = None
    config_revision: str | None = None
    observed_at: datetime | None = None
    registered_count: int | None
    registered_api_count: int | None = None
    gateway_route_count: int | None = None
    candidate_count: int | None
    bytecode_complete: bool | None = None
    candidates: list[LibraryRouteCandidateView]


class ProfileEvidenceLocation(BaseModel):
    file: str
    line: int | None = None


class ScanProfileResult(BaseModel):
    module: str
    service: str | None = None
    profiles: list[str]
    unknown: bool
    sources: list[ProfileEvidenceLocation]
    requested_profiles: list[str] | None = None


class ScanRoutingGatewayView(BaseModel):
    name: str
    kind: str
    env: str | None = None
    files: list[str]


class ScanDetailView(BaseModel):
    scan_id: str
    job_id: str
    repo: RepoView
    scan_status: str | None
    issues: list[ScanIssueView]
    artifacts: list[ScanArtifactView]
    build_evidence: list[ScanBuildEvidenceView] = Field(default_factory=list)
    profile_results: list[ScanProfileResult] = Field(default_factory=list)
    unapplied_profile_services: list[str] | None = None
    routing_source: Literal["request", "repository", "automatic"] | None = None
    routing_file: str | None = None
    routing_gateways: list[ScanRoutingGatewayView] = Field(default_factory=list)


class ProfileCandidateView(BaseModel):
    name: str
    sources: list[str]


class ServiceProfilesView(BaseModel):
    service: str | None
    module: str
    profiles: list[ProfileCandidateView]


class ProfilePreviewView(BaseModel):
    commit: str
    tree_truncated: bool
    partial: bool
    services: list[ServiceProfilesView]


class RoutingGatewayPreviewView(BaseModel):
    name: str
    kind: str
    role: str | None
    env: str | None
    hosts: list[str]
    files: list[str]          # files in the commit the declaration's globs match: the scan reads these
    unmatched: list[str]      # globs that match nothing in the commit


class RoutingServicePreviewView(BaseModel):
    name: str
    exposure: str | None
    hosts: list[str]


class RoutingPreviewView(BaseModel):
    commit: str               # pass it with the scan request to scan exactly what was previewed
    tree_truncated: bool      # GitHub listed only part of the tree: a glob may match more at scan time
    problems: list[str]
    gateways: list[RoutingGatewayPreviewView]
    services: list[RoutingServicePreviewView]
    ignore: list[str]
