"""Response models for backend API v1.

Result rows keep the data-spec names (`sade.api_key`, `http.request.method`). Fields read those names through
`validation_alias` and are written out under the snake_case names of api.md 1-1.
"""

import ipaddress
from datetime import datetime
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    AwareDatetime,
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)

ApiStatus = Literal["documented", "not_in_spec", "shadow", "unknown"]
Auth = Literal["declared", "not_declared", "unknown"]
SensitiveState = Literal["analyzed", "not_analyzed", "value_unavailable"]
UsageReason = Literal["route_not_found", "gateway_not_called", "gateway_scope_incomplete", "ok", "no_logs_for_service", "not_called", "undetermined"]
# undetermined: the logs cannot tell whether this API was called. same_name_repositories: several scanned repositories
# declare this method and path under the service name the logs carry (reason undetermined).
# language_analysis_failed: a language analysis of the repository failed (LANGUAGE_ANALYSIS_FAILED), so whether its code
# declares this log-only API is unknown; it is not Shadow. The calls are counted (reason ok).
UsageUndetermined = Literal["same_name_repositories", "language_analysis_failed"]
# history.last_call: called (a call time is known), not_called (the service has logs, no call of this API was seen),
# unknown (no logs of the service, so whether it is called cannot be told)
LastCall = Literal["called", "not_called", "unknown"]
Direction = Literal["request", "response"]
FieldPart = Literal["body", "header", "query", "path", "cookie"]
FieldType = Literal["str", "int", "num", "bool", "obj", "arr", "unknown"]
# api.md 3장 /apis (v1.6). Same list as services.results.SORT_NAMES; a leading `-` reverses the order
ApiSort = Literal[
    "priority", "-priority",
    "path", "-path", "service", "-service", "base_url", "-base_url", "external", "-external",
    "access_scope", "-access_scope",
    "sensitive", "-sensitive", "auth", "-auth", "status", "-status", "calls", "-calls", "last_seen", "-last_seen",
]
# mapping_rules.md 7장 (v1.6): one answer to "does this API need auth", from the code and spec values
AuthSummary = Literal["required", "none", "mismatch", "unknown"]
# mapping_rules.md 11장 (11-06 v1.2)
Exposure = Literal["public", "partner", "internal", "unknown"]
ExposureFrom = Literal["log_ip", "log_service", "code_route", "settings_gateway", "spec_servers", "spec_x_internal"]
# The one exposure verdict the screens and filters use (v1.4). `unknown` means not enough evidence, not safe.
External = Literal["public", "none", "unknown"]

API_STATUSES: tuple[ApiStatus, ...] = ("documented", "not_in_spec", "shadow", "unknown")
SOURCE_NAMES = ("code", "spec", "log")


class Model(BaseModel):
    model_config = ConfigDict(populate_by_name=True)


class ResponseWithDefaults(Model):
    """Defaults only cover rows written before a field existed; the response always has the field."""

    model_config = ConfigDict(json_schema_serialization_defaults_required=True)


# Common shapes

class Sources(Model):
    code: bool
    spec: bool
    log: bool


def read_sources(value: Any = None) -> Sources:
    """No true attribution in missing/null legacy fields; retain validation of explicit malformed values."""
    if value is None:
        value = {}
    if isinstance(value, dict):
        value = {**value, **{source: False for source in SOURCE_NAMES if value.get(source) is None}}
    return Sources.model_validate(value)


class AuthBySource(Model):
    spec: Auth
    code: Auth
    log: Auth


class Access(ResponseWithDefaults):
    auth: AuthBySource
    # Rows written before v1.6 have no summary; they read as unknown, like the auth_summary column
    auth_summary: AuthSummary = "unknown"
    scope: str | None = None  # v1.6: unused. The Inventory displays the top-level access_scope.


class BaseUrl(Model):
    """mapping_rules.md 12장 (v1.6). `url` is https://domain when the scheme is known, else the domain."""

    url: str
    from_: Literal["settings", "log", "code_route", "spec"] = Field(alias="from")
    calls: int | None


class ExternalPath(Model):
    """A path called before the gateway rewrote it to the service path (mapping_rules.md 12장, v1.6)."""

    path: str
    from_: Literal["log", "code_route", "settings_gateway"] = Field(alias="from")
    # from is "log" (a request on this path was logged) and a gateway rule or setting also configures it
    configured_by: Literal["code_route", "settings_gateway"] | None = Field(default=None, exclude_if=lambda v: v is None)
    # the gateway rule's deployment registers the API (deployed), does not (not_deployed), or is not known
    # (configuration: the path stands on configuration files alone); absent without a deployment capture
    route_status: Literal["deployed", "not_deployed", "configuration"] | None = Field(
        default=None, exclude_if=lambda v: v is None)
    environment: str | None = Field(default=None, exclude_if=lambda v: v is None)


class LogVia(Model):
    """A gateway or BFF whose log rows were passed to this API (mapping_rules.md 4장, #155)."""

    service: str  # the service that recorded the rows on the way
    calls: int  # calls it recorded; counted in usage only when the API has no log calls of its own
    # gateway_answered (11-27): requests the gateway answered itself on a path the API declares
    matched_by: Literal["route", "settings", "same_path_and_call", "gateway_answered"]


class GatewayCoverage(Model):
    gateway: str
    path: str
    environment: str | None
    start: datetime | None
    end: datetime | None
    complete: bool


class UsageSummary(Model):
    gateway_coverage: list[GatewayCoverage] | None = None
    calls: int
    last_seen: datetime | None
    reason: UsageReason
    undetermined: UsageUndetermined | None = None


class Usage(UsageSummary):
    first_seen: datetime | None
    status_counts: dict[str, int]
    # 12-01: log lines whose request carried credentials ("credential": Authorization, Proxy-Authorization or Cookie
    # header, or an authenticated user) or did not ("none"). Only uploaded proxy logs say it; absent otherwise.
    auth_observed: dict[str, int] | None = None


# API detail parts

class Mismatch(Model):
    direction: Direction
    part: str
    name: str
    # Field key (11-06): tells apart items that differ only in format or status code
    field_path: list[str]
    status_code: str | None
    mime_type: str | None
    kind: Literal["not_in_spec", "not_in_code", "not_in_log", "type_differs"]


class FieldSensitive(Model):
    labels: list[str]
    field_matched: bool
    value_matched: bool


class ApiField(Model):
    direction: Direction
    part: FieldPart
    field_path: list[str]
    name: str
    type: FieldType
    status_code: str | None
    mime_type: str | None
    sensitive: FieldSensitive
    in_: Sources = Field(alias="in")
    sensitive_from: Sources


class SourceLocation(Model):
    file: str | None
    line: int | None


class CodeAccess(Model):
    name: str
    arguments: list[str] | None  # [] = checked, no arguments; null = arguments not resolved (v1.6.2)
    source: SourceLocation


class DbTable(Model):
    name: str
    schema_: str | None = Field(alias="schema")


class DbStatementTable(DbTable):
    schema_: str | None = Field(default=None, alias="schema")
    access: Literal["read", "write", "read_write"]


class DbStatement(Model):
    command: Literal["SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP", "TRUNCATE"] | None
    tables_complete: bool
    tables_incomplete_reason: Literal["unresolved_query", "unresolved_mapping"] | None = None
    tables: list[DbStatementTable] | None


class RepositoryCall(Model):
    type_name: str
    method_name: str


class Evidence(Model):
    file: str
    line: int | None
    handler: str | None


class DbAccess(Model):
    conditional_call: bool | None = Field(default=None, exclude_if=lambda v: v is None)
    after_response: bool | None = Field(default=None, exclude_if=lambda v: v is None)  # runs after its API answered (G5)
    database: str | None  # result_flow DB node id; null when the target is unknown (11-06)
    system: str | None
    operation: Literal["read", "write", "read_write"] | None
    tables: list[DbTable] | None
    statements: list[DbStatement] | None = Field(default=None, exclude_if=lambda v: v is None)
    entity_type: str | None
    repository_call: RepositoryCall | None
    # FastAPI / Rust adapters only: the database library and the call made (a Redis command has no table)
    technology: str | None = Field(default=None, exclude_if=lambda v: v is None)
    execution: RepositoryCall | None = Field(default=None, exclude_if=lambda v: v is None)
    resolution: Literal["resolved", "candidate", "unresolved"]
    evidence: list[Evidence]


class CodeOwnerCandidate(Model):
    handle: str
    source_file: str
    pattern: str
    line: int


OwnerHandle = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200, pattern=r"^\S+$")]


class OwnerAssignment(Model):
    owners: list[str]
    source: Literal["codeowners", "last_editor", "manual", "none"]
    version: int = Field(ge=0)
    updated_at: datetime | None


class OwnerUpdate(Model):
    run_id: str = Field(min_length=1, max_length=200)
    base_version: int = Field(ge=0)
    mode: Literal["automatic", "codeowners", "manual"]
    owners: list[OwnerHandle] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def validate_owners(self):
        if len(self.owners) != len(set(self.owners)):
            raise ValueError("owner handles must be unique")
        if self.mode in ("automatic", "codeowners") and self.owners:
            raise ValueError("owners must be empty when restoring automatic assignment")
        return self


class CodeChange(Model):
    author_login: str | None
    commit: str
    at: datetime


class LibraryMappingObservation(Model):
    log_entries: int = Field(ge=1)
    first_seen: datetime
    last_seen: datetime


class LibraryCapture(Model):
    mappings_sha256: str
    profile: str | None = None
    deployment_version: str | None = None
    environment: str | None = None
    context_path: str | None = None
    observation: LibraryMappingObservation | None = None
    # true: log analysis kept only the newest route observations and this build is not among them, so whether its
    # logs exist is unknown (not "no observation").
    observation_unavailable: bool | None = None


class LibraryMapping(Model):
    archive: str
    handler: str
    revision_match: Literal["match", "different", "unknown"]
    build_sha256: str | None = None
    captures: list[LibraryCapture] = Field(default_factory=list)


class PrivacySource(Model):
    field: str
    file: str
    line: int
    types: list[str] = Field(default_factory=list)   # Data Types rule ids the field matched


class PrivacySink(Model):
    kind: Literal["log", "response", "database", "http"]
    file: str
    line: int
    call: str | None = None
    function: str | None = None
    # http: the called method, path and, for a call to a known service, its name (null: an outside or unknown host).
    method: str | None = None
    path: str | None = None
    target: str | None = None
    # database: the table written or read.
    table: str | None = None
    # database: the column bound to this value, when the write can be traced to a named column.
    column: str | None = None
    operation: str | None = None
    # database: the client or repository the code calls (redis, drizzle, a repository class ...), and the database
    # node the call is linked to, by name or host. http: the client library (axios, nodemailer ...).
    repository: str | None = None
    database: str | None = None
    library: str | None = None
    # database: the database kind (postgresql, redis ...): the linked node's, or the one the code names (client
    # package, driver adapter) when the address is not known.
    system: str | None = None
    # database: the call was taken for a database call by its name alone; the table is not known. The code worker writes
    # it only when true, so absent stays None and the sink reads back as written.
    guessed: bool | None = None


class PrivacyTrace(Model):
    source: PrivacySource
    sink: PrivacySink
    via: list[Evidence]
    # Only a part of the value reaches the sink (substring, slice, replace ...). The code worker writes it only when
    # true and drops it once the whole value reaches the same sink, so absent stays None and reads back as written.
    fragment: bool | None = None


class PrivacyTaint(Model):
    status: Literal["complete", "partial", "not_analyzed"]
    findings: list[PrivacyTrace]
    unresolved: list[str]


class RequestVersion(Model):
    kind: Literal["header", "media_type"]
    header: str | None = None
    key: str | None = None
    value: str | None = None
    state: Literal["exact", "neutral", "unresolved"]
    file: str
    line: int
    handler: str


class RegistrationSite(Model):
    kind: Literal["application", "controller", "mount", "declaration", "handler"]
    file: str
    line: int
    condition: str | None = Field(default=None, exclude_if=lambda v: v is None)


class RegistrationChain(Model):
    repo: str | None
    commit: str | None
    sites: list[RegistrationSite]


class DeploymentRegistration(Model):
    environment: str
    deployment_version: str
    build_id: str
    sha256: str
    observed_at: str
    artifact: str
    package: str | None = None
    version: str | None = None
    entry: str | None = None
    build_path: str | None = None
    symbol: str | None = None
    mode: Literal["import", "require"] | None = None
    implementation_sha256: str | None = None


class NextRouteAlias(Model):
    path: str
    file: str
    line: int


class NextRoute(Model):
    router: Literal["pages", "app"] = "app"
    method_resolved: bool = True
    handler_resolved: bool
    automatic_methods: list[Literal["HEAD", "OPTIONS"]]
    catch_all: Literal["required", "optional"] | None = None
    aliases: list[NextRouteAlias] = Field(default_factory=list, exclude_if=lambda v: not v)


class ApiCode(ResponseWithDefaults):
    scan_id: str
    repo: str
    commit: str | None
    url: str | None
    file: str | None
    line: int | None
    handler: str | None
    owner_candidates: list[CodeOwnerCandidate] = Field(default_factory=list)
    first_change: CodeChange | None = None
    last_change: CodeChange | None = None
    access: list[CodeAccess] | None  # null = unknown, [] = nothing declared
    db_access: list[DbAccess]
    request_versions: list[RequestVersion] = Field(default_factory=list)
    registration_chains: list[RegistrationChain] = Field(default_factory=list)
    deployment_registrations: list[DeploymentRegistration] | None = Field(default=None, exclude_if=lambda v: v is None)
    next_route: NextRoute | None = Field(default=None, exclude_if=lambda v: v is None)
    library: LibraryMapping | None = None
    # a library API: confirmed or unconfirmed by the build's mapping snapshots, and its state per captured environment
    build_status: Literal["confirmed", "unconfirmed"] | None = None
    environments: dict[str, Literal["registered", "not_registered", "unconfirmed"]] | None = None
    privacy_taint: PrivacyTaint | None = None


# GET /apis, /apis/{api_ref}

class SensitiveAnalysis(Model):
    status: Literal["pending", "running", "completed", "partial", "failed", "unknown", "not_analyzed"]
    job_id: str | None = None
    inspected_declarations: int | None = None
    unresolved_declarations: int | None = None
    apis_total: int | None = None
    apis_processed: int | None = None
    apis_unprocessed: int | None = None
    issue_codes: list[str] = Field(default_factory=list)
    result_id: str | None = None
    engine_version: str | None = None
    rule_version: str | None = None
    reason: str | None = None
    declaration_variants: bool = False


def api_history(usage: dict[str, Any], stored: dict[str, Any] | None) -> dict[str, Any]:
    """`history` of an API (api.md 3장): the ops.api_history row, or for an API with none (a run saved before the
    table existed) this run's calls. last_call tells a known call, logs without a call of it, and no logs at all."""
    if stored is None:
        called = bool(usage.get("calls"))
        stored = {"first_found_at": None, "last_found_at": None,
                  "first_called_at": usage.get("first_seen") if called else None,
                  "last_called_at": usage.get("last_seen") if called else None}
    if stored.get("last_called_at"):
        last_call = "called"
    elif usage.get("reason") in ("no_logs_for_service", "undetermined", "gateway_scope_incomplete", "gateway_not_called"):
        last_call = "unknown"
    else:
        last_call = "not_called"
    return {**stored, "last_call": last_call}


def api_state(payload: dict[str, Any], sources: dict[str, bool]) -> dict[str, Any]:
    """The mapper qualifies the state per deployment. Generic source gaps remain informational."""
    reason = (payload.get("sade.usage") or {}).get("reason")
    service = payload.get("sade.service_sources") or {}
    scoped_value = payload.get("sade.state_value")
    value = scoped_value if scoped_value in ("shadow", "zombie") else None
    missing = [place for place in ("spec", "code") if service.get(place) and not sources.get(place)]
    if reason == "no_logs_for_service":
        missing.append("log")
    days = None
    # Historical calls are service-wide and cannot date an environment-specific assessment.
    basis = bool(sources.get("spec") or sources.get("code") or service.get("spec") or service.get("code"))
    window = payload.get("sade.service_log_window")
    return {**({"service_log_window": window} if window else {}),
            "value": value, "missing": missing, "days": days, "basis": basis,
            "scope_status": payload.get("sade.state_scope_status", "unconfirmed"),
            "hold": payload.get("sade.state_hold")}


class ApiHistory(Model):
    """When SADE first and last found the API (start of the mapping run) and its first and last call seen in logs.
    `usage` covers the stored logs only; these stay after the logs pass the retention. Null: not known."""

    first_found_at: datetime | None
    last_found_at: datetime | None
    first_called_at: datetime | None
    last_called_at: datetime | None
    last_call: LastCall
    # 12-06: the first and last call of any API of the same service (state.days). Null: not known.
    service_first_called_at: datetime | None = None
    service_last_called_at: datetime | None = None


class ServiceLogWindow(Model):
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class ApiState(Model):
    """Mapper verdict from deployment evidence or the service log comparison."""

    value: Literal["shadow", "zombie"] | None
    missing: list[Literal["spec", "code", "log"]]
    days: int | None
    basis: bool
    scope_status: Literal["unconfirmed", "mixed", "assessed", "service_logs"] = "unconfirmed"
    service_log_window: ServiceLogWindow | None = None
    # 12-17: not Zombie yet, because the service's logs span less than zombie_min_observation_days
    hold: Literal["observation_too_short"] | None = None


class ScopedUsage(Model):
    calls: int | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    status_counts: dict[str, int] = Field(default_factory=dict)


class DeploymentEvidence(Model):
    service: str
    environment: str | None
    deployed: bool | None = None
    official: bool | None = None
    usage: ScopedUsage
    shadow: bool | None = None
    zombie: bool | None = None
    state: Literal["shadow", "zombie"] | None = None
    reasons: list[str] = Field(default_factory=list)
    code_service: str | None = None
    code_input_ref: str | None = None
    deployment_ref: str | None = None
    registration_refs: list[str] = Field(default_factory=list)
    official_spec_ref: str | None = None
    official_path_prefix: str | None = None
    log_input_ref: str | None = None
    observation: "ObservationScope | None" = None


PriorityGrade = Literal["P1", "P2", "P3", "P4", "P5"]
PriorityStatus = Literal["evaluated", "provisional", "unassessed"]
PRIORITY_GRADES = get_args(PriorityGrade)
PRIORITY_STATUSES = ("evaluated", "provisional", "unassessed")
PrioritySignal = Literal["S", "E", "H", "U", "M", "O", "D", "public_access", "anonymous_allowed", "W", "T", "F"]
PriorityRuleV1 = Literal[
    "P1_EXTERNAL_HTTP_SENSITIVE", "P1_URL_LONG_CREDENTIAL", "P2_SENSITIVE_EXTERNAL", "P2_URL_CREDENTIAL",
    "P2_PUBLIC_ANON_WRITE", "P2_AUTH_CONFLICT", "P3_SENSITIVE", "P3_EXTERNAL", "P3_AUTH_CONFLICT",
    "P3_MAINTENANCE", "P4_EVALUATED_NEGATIVE",
]
PriorityRuleV4 = Literal[
    "V4_MATRIX", "P1_EXTERNAL_HTTP_SENSITIVE", "P1_URL_LONG_CREDENTIAL", "P2_URL_CREDENTIAL",
    "P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE", "P3_AUTH_CONFLICT", "P3_MAINTENANCE",
]
PriorityRuleV5 = Literal[
    "P1_EXTERNAL_HTTP_SENSITIVE", "P1_URL_LONG_CREDENTIAL", "P2_URL_CREDENTIAL", "P2_EXTERNAL_HIGH_IMPACT",
    "P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE", "P3_EXTERNAL_MEDIUM_IMPACT", "P3_HIGH_IMPACT_UNKNOWN_REACH",
    "P3_AUTH_CONFLICT", "P3_MAINTENANCE", "P3_EXTERNAL_HTTP", "P4_CHECK_AUTH", "P4_CHECK_WRITE",
    "P4_CHECK_DATA", "P4_CHECK_REACHABILITY", "P4_CHECK_AUTH_COMPARISON", "P4_CHECK_FIELD_COMPARISON",
    "P4_CHECK_METHOD_REACH", "P5_CHECKS_COMPLETE",
]
PriorityRule = PriorityRuleV1 | PriorityRuleV4 | PriorityRuleV5
PrioritySourceState = Literal["complete", "partial", "failed", "not_available", "unsupported", "unknown"]
PriorityCode = Annotated[str, StringConstraints(min_length=1)]


class PriorityModel(BaseModel):
    """Frozen priority DTO: preserve JSON primitives and reject unknown stored fields."""
    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("*")
    @classmethod
    def unique_strings(cls, value):
        # All string arrays in api_priority.schema.json have uniqueItems=true.
        if isinstance(value, list) and all(isinstance(v, str) for v in value) and len(set(value)) != len(value):
            raise ValueError("duplicate priority values")
        return value


class PriorityWindow(PriorityModel):
    from_: str | None = Field(alias="from")
    to: str | None


class PrioritySignals(PriorityModel):
    S: bool | None
    E: bool | None
    H: bool | None
    U: bool | None
    M: bool | None
    O: bool | None
    D: bool | None


class PriorityContext(PriorityModel):
    public_access: bool | None
    anonymous_allowed: bool | None
    W: bool | None
    T: bool | None
    F: bool | None


class PrioritySources(PriorityModel):
    code: PrioritySourceState
    spec: PrioritySourceState
    log: PrioritySourceState


class PriorityQuality(PriorityModel):
    status: Literal["complete", "partial", "unknown"]
    code_spec_comparison: Literal["comparable", "not_comparable", "unknown"]
    sources: PrioritySources
    input_refs: list[str] = Field(json_schema_extra={"uniqueItems": True})
    settings_version: str | None
    log_window: PriorityWindow
    classifier_versions: list[str] = Field(json_schema_extra={"uniqueItems": True})


class PriorityReason(PriorityModel):
    code: PriorityCode
    signals: list[PrioritySignal] = Field(json_schema_extra={"uniqueItems": True})
    evidence_ids: list[str] = Field(json_schema_extra={"uniqueItems": True})


class PriorityPoint(PriorityModel):
    id: str | None
    kind: Literal["external_http", "service_http", "unknown"]
    direction: Literal["request", "response", "unknown"]
    scheme: Literal["http", "https", "unknown"]
    scheme_basis: Literal["observed", "trusted_forwarded", "declared", "unknown"]


class PriorityRequest(PriorityModel):
    event_id: str | None
    trace_id: str | None
    span_id: str | None
    request_id: str | None


class PriorityEvidence(PriorityModel):
    id: PriorityCode
    signal: PrioritySignal
    value: bool | None
    source: Literal["code", "spec", "log", "mapping"]
    kind: Literal["declaration", "observation", "inference"]
    input_ref: str | None
    pointer: str | None
    api_key: PriorityCode
    window: PriorityWindow
    point: PriorityPoint | None
    request: PriorityRequest | None
    type_id: str | None
    location: FieldPart | None
    code: PriorityCode
    credential_kind: Literal["password", "long_lived", "short_lived", "unknown", "not_credential"] | None
    value_present: bool | None
    context_confirmed: bool | None


class PriorityReference(PriorityModel):
    calls: Annotated[int, Field(ge=0)] | None
    first_found_at: str | None
    last_called_at: str | None


class PrioritySortFacts(PriorityModel):
    db_write: Literal[True] | None
    calls: Annotated[int, Field(ge=0)] | None
    dependency_count: Annotated[int, Field(ge=0)] | None
    last_called_at: str | None

    @field_validator("last_called_at")
    @classmethod
    def valid_call_time(cls, value):
        if value is not None and datetime.fromisoformat(value).tzinfo is None:
            raise ValueError("last call must include timezone")
        return value


class PriorityManagement(PriorityModel):
    registration_gap: bool | None
    field_mismatch: bool | None


class PriorityAssessment(PriorityModel):
    impact: Literal["high", "medium", "low", "unknown"]
    reachability: Literal["public", "partner", "unknown"]
    matrix_rank: Literal["P2", "P3"] | None
    applied_rules: list[PriorityRuleV4]
    unknowns: list[PriorityCode]
    evidence: list[PriorityCode]
    auth_conflict_direction: Literal["code_stricter", "code_weaker"] | None
    code_anonymous: bool | None
    spec_anonymous: bool | None
    sensitive_response: list[Literal["declared", "observed"]]
    management: PriorityManagement
    sort: PrioritySortFacts
    environment: str | None
    deployment_version: str | None


class PrioritySortV5(PrioritySortFacts):
    db_write: bool | None
    o_event_count: Annotated[int, Field(ge=0)] | None
    o_last_seen_at: str | None
    evidence_basis: Literal["observation", "declaration", "inference"] | None

    @field_validator("o_last_seen_at")
    @classmethod
    def valid_observation_time(cls, value):
        return cls.valid_call_time(value)


class PriorityCheck(PriorityModel):
    code: PriorityCode
    status: Literal["confirmed", "not_applicable", "unknown"]
    reason: PriorityCode


class PriorityAssessmentV5(PriorityAssessment):
    matrix_rank: None
    applied_rules: list[PriorityRuleV5]
    data_level: Literal["high", "medium", "none", "unknown"]
    sensitive_write: Literal[True] | None
    checks: list[PriorityCheck]
    sort: PrioritySortV5


PRIORITY_V4 = "api-priority-v4"
PRIORITY_V5 = "api-priority-v5"


class ApiPriority(PriorityModel):
    """Stored run-pinned management priority, not a vulnerability severity or a backend calculation."""
    grade: PriorityGrade | None
    status: PriorityStatus
    provisional: bool
    rule_version: Literal["api-priority-v1", "api-priority-v4", "api-priority-v5"] | None
    evidence_version: Literal["priority-evidence-v1", "priority-evidence-v2"] | None
    matched_rules: list[PriorityRule] = Field(json_schema_extra={"uniqueItems": True})
    signals: PrioritySignals
    context: PriorityContext
    quality: PriorityQuality
    missing_inputs: list[PriorityCode] = Field(json_schema_extra={"uniqueItems": True})
    reasons: list[PriorityReason]
    evidence: list[PriorityEvidence]
    reference: PriorityReference
    assessment: PriorityAssessmentV5 | PriorityAssessment | None = Field(default=None, exclude_if=lambda v: v is None)

    @model_validator(mode="after")
    def stored_contract(self):
        # Schema invariants only. Never derive a grade or provisional status from facts here.
        if self.status == "unassessed":
            valid = self.grade is None and not self.provisional and not self.matched_rules
        elif self.status == "provisional":
            valid = self.grade in ("P2", "P3") and self.provisional and bool(self.matched_rules)
        else:
            valid = self.grade is not None and not self.provisional and bool(self.matched_rules)
        if (self.signals.U is True or self.signals.O is True) and self.signals.S is not True:
            raise ValueError("inconsistent stored priority signals")
        if self.rule_version == PRIORITY_V5:
            a = self.assessment
            if (not isinstance(a, PriorityAssessmentV5) or self.provisional or not valid
                    or self.evidence_version != "priority-evidence-v2"
                    or a.unknowns != self.missing_inputs or a.applied_rules != self.matched_rules
                    or self.grade and any(not rule.startswith(self.grade + "_") for rule in a.applied_rules)
                    or not set(a.evidence) <= {e.id for e in self.evidence}):
                raise ValueError("invalid ladder priority assessment")
            return self
        if self.rule_version == PRIORITY_V4:
            if (type(self.assessment) is not PriorityAssessment or self.grade in ("P4", "P5") or self.provisional or not valid
                    or self.evidence_version != "priority-evidence-v1"
                    or self.assessment.unknowns != self.missing_inputs
                    or self.assessment.applied_rules != self.matched_rules
                    or not set(self.assessment.evidence) <= {e.id for e in self.evidence}):
                raise ValueError("invalid v4 priority assessment")
            return self
        if (self.assessment is not None or not valid
                or self.grade == "P5" or not set(self.matched_rules) <= set(get_args(PriorityRuleV1))
                or self.grade and any(not rule.startswith(self.grade + "_") for rule in self.matched_rules)):
            raise ValueError("inconsistent stored priority state")
        if self.rule_version is None:
            if self.status != "unassessed" or self.evidence_version is not None:
                raise ValueError("invalid legacy priority version")
        elif self.evidence_version != "priority-evidence-v1":
            raise ValueError("invalid priority evidence version")
        if self.signals.M is True and not all(v is True for v in (
                self.signals.E, self.context.public_access, self.context.anonymous_allowed, self.context.W)):
            raise ValueError("inconsistent stored public access context")
        return self


def read_priority(value: Any = None) -> ApiPriority:
    """Missing/null historical data uses the frozen legacy_response; malformed new data never does."""
    if value is None:
        value = {
            "grade": None, "status": "unassessed", "provisional": False,
            "rule_version": None, "evidence_version": None, "matched_rules": [],
            "signals": dict.fromkeys(("S", "E", "H", "U", "M", "O", "D")),
            "context": dict.fromkeys(("public_access", "anonymous_allowed", "W", "T", "F")),
            "quality": {"status": "unknown", "code_spec_comparison": "unknown",
                        "sources": dict.fromkeys(("code", "spec", "log"), "unknown"),
                        "input_refs": [], "settings_version": None, "log_window": {"from": None, "to": None},
                        "classifier_versions": []},
            "missing_inputs": ["legacy_priority_missing"],
            "reasons": [{"code": "LEGACY_PRIORITY_MISSING", "signals": [], "evidence_ids": []}],
            "evidence": [], "reference": {"calls": None, "first_found_at": None, "last_called_at": None},
        }
    return ApiPriority.model_validate(value)


class ApiAccessScopeEvidence(Model):
    scope: Exposure
    environment: str | None
    source: Literal["code", "log"]
    disposition: Literal["forward", "blocked", "local", "overridden", "unknown"]
    reason: str
    host: str | None = None
    host_independent: bool = False
    state: Literal["confirmed", "candidate", "unresolved"]
    selected: bool = False
    input_ref: str | None = None
    pointer: str | None = None
    location: SourceLocation | None = None
    response_from: Literal["app", "gateway", "unknown"] | None = None
    status: int | None = None


class ApiAuthDeclaration(Model):
    name: str
    values: list[str]
    source: SourceLocation


class ApiAuthCheck(SourceLocation):
    kind: Literal["credential_read", "credential_check", "401", "403"]


class ApiAuthEvidence(Model):
    mode: Literal["required", "optional", "anonymous", "unknown"]
    conditions: list[str]
    declarations: list[ApiAuthDeclaration]
    checks: list[ApiAuthCheck]


class ApiResponseHeader(Model):
    name: str
    schema_: dict[str, Any] = Field(alias="schema")


class ApiResponseShape(Model):
    status_code: str | None
    headers: list[ApiResponseHeader] | None
    body: dict[str, Any] | None


class ApiResponseEvidence(Model):
    basis: Literal["declared", "conditional", "handler"]
    source: SourceLocation
    responses: list[ApiResponseShape]
    conditions: list[str] = Field(default_factory=list)


class DeprecationMark(Model):
    """Where an API is marked deprecated: the uploaded spec (`deprecated: true`) or a code annotation."""
    source: Literal["spec", "code"]
    annotation: str | None = None  # Deprecated | Operation
    file: str | None = None
    line: int | None = None


class ApiListItem(ResponseWithDefaults):
    priority: ApiPriority = Field(default_factory=read_priority, validation_alias="sade.priority")
    api_ref: str
    api_key: str = Field(validation_alias="sade.api_key")
    service: str = Field(validation_alias="sade.service")
    method: str = Field(validation_alias="http.request.method")
    path_template: str = Field(validation_alias="sade.path_template")
    summary: str | None = Field(default=None, validation_alias="sade.summary")
    sources: Sources = Field(validation_alias="sade.sources")
    status: ApiStatus = Field(validation_alias="sade.status")
    # #154: an outside target seen only in callers' outbound logs (not a service). Rows written before read as false
    external_target: bool = Field(default=False, validation_alias="sade.external_target")
    # 12-16: not part of the Shadow or Zombie state. Rows written before read as []
    deprecated: list[DeprecationMark] = Field(default_factory=list, validation_alias="sade.deprecated")
    hosts: list[str] = Field(validation_alias="sade.hosts")
    access: Access = Field(validation_alias="sade.access")
    auth_evidence: ApiAuthEvidence | None = Field(default=None, validation_alias="sade.auth_evidence")
    # v1.6. Rows written before v1.6 have none; they read as []
    base_urls: list[BaseUrl] = Field(default_factory=list, validation_alias="sade.base_urls")
    sensitive_labels: list[str] = Field(validation_alias="sade.sensitive_labels")
    sensitive_state: SensitiveState = Field(validation_alias="sade.sensitive_state")
    # Missing per-source metadata in historic rows means completeness is unknown.
    sensitive_analysis: dict[str, SensitiveAnalysis] = Field(default_factory=dict, validation_alias="sade.sensitive_analysis")
    external: External = Field(validation_alias="sade.external")
    # Evidence behind `external`
    exposure: Exposure = Field(validation_alias="sade.exposure")  # seen in logs (source IPs)
    access_scope: Exposure = Field(default="unknown", validation_alias="sade.access_scope")
    access_scope_evidence: list[ApiAccessScopeEvidence] = Field(default_factory=list, validation_alias="sade.access_scope_evidence")
    external_access_unconfirmed: bool = Field(default=True, validation_alias="sade.external_access_unconfirmed")
    reachable: bool | None = Field(validation_alias="sade.reachable")  # from code and settings gateway routes
    gateway_bypass: bool | None = Field(validation_alias="sade.gateway_bypass")
    usage: UsageSummary = Field(validation_alias="sade.usage")
    # 11-27: an API-looking request a gateway answered itself that no code or spec declares (POST /api/graphql).
    # Rows written before read as false
    observation_reason: Literal["only_404_405", "static_mount", "framework_doc", "unsupported_method", "static_file", "scanner_probe"] | None = Field(
        default=None, validation_alias="sade.observation_reason")
    gateway_probe: bool = Field(default=False, validation_alias="sade.gateway_probe")
    history: ApiHistory  # ops.api_history: kept across mapping runs and after the stored logs are gone (#87)
    state: ApiState

    @field_validator("priority", mode="before")
    @classmethod
    def _priority(cls, value):
        return read_priority(value)

    @field_validator("access_scope", mode="before")
    @classmethod
    def _access_scope(cls, value):
        return "unknown" if value is None else value

    @model_validator(mode="before")
    @classmethod
    def _history(cls, data: Any) -> Any:
        if isinstance(data, dict):
            sources = read_sources(data.get("sade.sources", data.get("sources")))
            usage = data.get("sade.usage") or {}
            history = api_history(usage, data.get("history"))
            data = {**data, "history": history, "sade.sources": sources,
                    "state": api_state(data, sources.model_dump())}
        return data


class ApiDetail(ApiListItem):
    deployment_evidence: list[DeploymentEvidence] = Field(default_factory=list, validation_alias="sade.deployment_evidence")
    path_key: str = Field(validation_alias="sade.path_key")
    exposure_from: list[ExposureFrom] = Field(validation_alias="sade.exposure_from")
    external_paths: list[ExternalPath] = Field(default_factory=list, validation_alias="sade.external_paths")  # v1.6
    # #155. Rows written before have none; they read as []
    log_via: list[LogVia] = Field(default_factory=list, validation_alias="sade.log_via")
    mismatch: list[Mismatch] | None = Field(validation_alias="sade.mismatch")  # null = not compared
    fields: list[ApiField] = Field(validation_alias="sade.fields")
    response_evidence: list[ApiResponseEvidence] = Field(default_factory=list, validation_alias="sade.response_evidence")
    code: ApiCode | None = Field(validation_alias="sade.code")
    owner_assignment: OwnerAssignment = Field(default_factory=lambda: OwnerAssignment(
        owners=[], source="none", version=0, updated_at=None))
    usage: Usage = Field(validation_alias="sade.usage")


class ApiPage(Model):
    items: list[ApiListItem]
    next_cursor: str | None
    # APIs matching the filters in the whole run, for page numbers (11-10).
    total: int


# GET /apis/facets


class FacetValue(Model):
    value: str
    count: int


class ApiFacets(Model):
    """Values the inventory filters can take in one run, most APIs first. Only values some API has.
    labels, methods and usage count the listed APIs only (kind api); `kinds` counts every stored row by kind:
    api, gateway_probe (the gateway answered it itself, no code or spec has it) or external_target."""

    labels: list[FacetValue]
    methods: list[FacetValue]
    usage: list[FacetValue]
    kinds: list[FacetValue]
    observation_reasons: list[FacetValue] = Field(default_factory=list)


# GET /sensitive/types, /sensitive/types/{label}


class SensitiveTypeCount(Model):
    """One sensitive label of a run. last_seen: the latest log call to an API with it (null: none in logs)."""

    label: str
    apis: int
    services: int
    last_seen: datetime | None


class SensitiveTypes(Model):
    items: list[SensitiveTypeCount]


class SensitiveTypeApi(Model):
    api_ref: str
    method: str
    path_template: str
    last_seen: datetime | None


class SensitiveTypeService(Model):
    service: str
    apis: list[SensitiveTypeApi]


class SensitiveTypeDetail(Model):
    """The APIs that carry one label, by service. A label no API has in the run gives no services."""

    label: str
    apis: int
    last_seen: datetime | None
    services: list[SensitiveTypeService]


# GET /status

class RunRef(Model):
    run_id: str
    finished_at: datetime
    input_scope: str | None = None
    priority_rule_version: str | None = None


class InputState(Model):
    connected: bool
    updated_at: datetime | None


class Inputs(Model):
    code: InputState
    spec: InputState
    log: InputState


class StatusCounts(Model):
    documented: int
    not_in_spec: int
    shadow: int
    unknown: int


class StateCounts(Model):
    """APIs by state.value (models.api_state); none: neither Shadow nor Zombie."""

    shadow: int
    zombie: int
    none: int


class PriorityGradeCounts(Model):
    P1: int
    P2: int
    P3: int
    P4: int
    P5: int = 0
    unassessed: int


class PriorityStatusCounts(Model):
    evaluated: int
    provisional: int
    unassessed: int


class AnalysisCounts(Model):
    pending: int
    running: int
    completed: int
    partial: int
    failed: int
    unknown: int
    not_analyzed: int


class HiddenCounts(Model):
    observation: int = 0
    """Stored rows the inventory list and the other counts leave out (GET /apis?kind= shows them)."""

    gateway_probe: int  # requests the gateway answered itself for a path no code or spec declares
    external_target: int  # calls to hosts outside our services (Flow's External edge)


class Counts(Model):
    """Counts of the listed APIs only: rows of kind gateway_probe or external_target are in `hidden`."""

    apis: int
    services: int
    sensitive_apis: int
    exposed_apis: int  # external = public
    bypass_apis: int  # gateway_bypass true
    by_status: StatusCounts
    by_state: StateCounts
    by_analysis: AnalysisCounts
    by_priority: PriorityGradeCounts
    by_priority_status: PriorityStatusCounts
    hidden: HiddenCounts


class AssetSourceCounts(Model):
    code: int = Field(ge=0)
    spec: int = Field(ge=0)
    log: int = Field(ge=0)
    unknown: int = Field(ge=0)


class AssetLogWindow(Model):
    start: datetime | None
    end: datetime | None


class AssetExposureCounts(Model):
    public: int = Field(ge=0)
    partner: int = Field(ge=0)
    internal: int = Field(ge=0)
    unknown: int = Field(ge=0)


class AssessmentScore(Model):
    score: float | None = Field(ge=0, le=100)
    evaluated: int = Field(ge=0)
    satisfied: int = Field(ge=0)
    excluded: int = Field(ge=0)
    status: Literal["ready", "not_assessed"]


class MetricHistoryPoint(Model):
    run_id: str
    finished_at: datetime
    apis: int = Field(ge=0)
    priority_p1_p2: int = Field(ge=0)
    external_apis: int = Field(ge=0)
    sensitive_apis: int = Field(ge=0)


class AssetOverview(Model):
    state: Literal["ready", "no_completed_run"]
    run: RunRef | None
    counts: Counts
    source_counts: AssetSourceCounts
    exposure_counts: AssetExposureCounts
    access_scope_counts: AssetExposureCounts
    log_window: AssetLogWindow | None
    assessment_score: AssessmentScore
    metric_history: list[MetricHistoryPoint] = Field(max_length=12)


class AssessmentReadiness(Model):
    framework: Literal["not_configured"]
    model: Literal["not_connected"]
    execution: Literal["not_started"]


class Assessments(Model):
    run: RunRef | None
    api_ref: str | None
    readiness: AssessmentReadiness
    score: AssessmentScore
    # v1 has no execution store or future result item schema.
    history: list[Any] = Field(max_length=0)
    results: list[Any] = Field(max_length=0)


class LogFreshness(Model):
    """Stored logs against the newest log analysis (services/log_store.py). ClickHouse counts are null when it does
    not answer. out_of_date: rows were stored or deleted after the analysis, so the results do not show them yet."""
    last_analysis_at: datetime | None
    rows_since_analysis: int | None
    deletions_since_analysis: int
    rows_deleted_since_analysis: int
    unknown_service_rows: int | None
    stored_rows: int | None
    out_of_date: bool


class UnnamedServiceGroup(Model):
    source: str
    host: str
    source_network: str
    request_address: str
    rows: int
    example_paths: list[str]


class UnnamedServiceSummary(Model):
    total: int
    groups: list[UnnamedServiceGroup]
    truncated: bool


class ServiceNameRule(Model):
    kind: Literal["host", "ip_range", "path_prefix"]
    pattern: str
    service: str


class ServiceNameRules(Model):
    rules: list[ServiceNameRule]


class LogUploadLimit(Model):
    max_bytes: int


class AnalysisFailure(Model):
    failed_at: datetime
    # service_in_two_scans: two selected code scans both have `service`; scan_order: two newest scans of one
    # scope were requested at the same moment; unknown: any other error (its text is not shown).
    reason: Literal["service_in_two_scans", "scan_order", "unknown"]
    service: str | None = None


class AnalysisActivity(Model):
    state: Literal["queued", "running"]
    started_at: datetime | None = None


class StatusResponse(Model):
    run: RunRef | None
    inputs: Inputs
    results_stale: bool
    counts: Counts
    # null when the log store could not be read
    logs: LogFreshness | None = None
    # Mapping or preparation of its inputs.
    analysis: AnalysisActivity | None = None
    # The newest analysis failed after the shown run; null otherwise.
    analysis_failure: AnalysisFailure | None = None


# GET /services

class ServiceCounts(Model):
    apis: int
    sensitive_apis: int
    shadow: int


TrafficKind = Literal["redirect", "probe", "api", "static", "page"]


class GatewayTraffic(Model):
    """Requests a gateway answered itself (mapping_rules.md 4장, 11-27): access-log traffic, not APIs."""

    calls: int
    kinds: dict[TrafficKind, int]
    declared_calls: int  # of `calls`, the ones that a code or spec API declares (counted on that API)
    truncated: bool  # the per-path list was cut; `calls` and `kinds` still count every row


class AliasSuggestion(Model):
    """A service with many of this log-only or spec-only service's APIs (mapping_rules.md 2장). Not applied: a
    person adds the rule (settings `service_aliases`) or renames the spec."""

    service: str  # the name to put in settings `service_aliases[].service`
    display: str
    shared_apis: int
    log_apis: int | None = None  # set when this service comes from logs
    spec_apis: int | None = None  # set when it comes from an uploaded spec
    examples: list[str]


class ServiceItem(Model):
    service: str = Field(validation_alias="sade.service")
    sources: Sources
    hosts: list[str]
    counts: ServiceCounts
    gateway_traffic: GatewayTraffic | None = Field(default=None, validation_alias="sade.gateway_traffic")
    alias_suggestions: list[AliasSuggestion] = Field(default_factory=list, validation_alias="sade.alias_suggestions")


class ServicePage(Model):
    items: list[ServiceItem]
    next_cursor: str | None


# GET /flow, /flow/explore (result_flow.json, mapping_rules.md 9장)

NodeType = Literal["service", "clients", "host", "database", "external"]
EdgeKind = Literal["http", "route", "database"]
FlowLayer = Literal["code", "spec", "log"]
ExploreDirection = Literal["upstream", "downstream", "both"]


class ClientIpSnapshot(Model):
    status: Literal["complete", "capped", "legacy", "not_available"]
    total: Annotated[int, Field(strict=True, ge=0)] | None
    unattributed_count: Annotated[int, Field(strict=True, ge=0)] | None
    reanalysis_required: bool | None


class ClientOrigin(Model):
    """Stored mapping-run attribution; counts and completeness are not inferred from the IP preview."""

    scope: Literal["public", "partner", "internal", "unknown", "legacy"]
    partner_name: str | None
    partner_cidrs: list[str]
    settings_version: Annotated[int, Field(strict=True)] | None
    ip_count: Annotated[int, Field(strict=True, ge=0)] | None
    ips_truncated: bool | None
    complete: bool
    reasons: list[Literal[
        "ambiguous_partner", "missing_or_invalid_ip", "settings_unavailable", "legacy_input", "incomplete_ip_counts", "untraced_ingress_estimate",
    ]]
    ip_snapshot: ClientIpSnapshot | None = None


class ClientIpItem(Model):
    ip: str
    count: Annotated[int, Field(strict=True, gt=0)]


class ClientIpPage(Model):
    run_id: str
    node_id: str
    settings_version: Annotated[int, Field(strict=True)] | None
    snapshot: ClientIpSnapshot
    search_total: Annotated[int, Field(strict=True, ge=0)] | None
    items: list[ClientIpItem]
    next_cursor: str | None


class FlowNode(Model):
    id: str
    type: NodeType
    label: str
    sources: Sources
    hosts: list[str]
    ips: list[str]
    system: str | None
    sensitive: bool
    exposed: bool  # one of its APIs has external = public, or Clients call it (mapping_rules.md 9장 끝)
    bypass: bool  # services only: one of its APIs skips the gateway. Other nodes false
    # databases only: code names the kind (`system`) but not the address, e.g. a URI read from the environment
    address_unresolved: bool = Field(default=False, exclude_if=lambda v: not v)
    client_origin: ClientOrigin | None = None


class EdgeApi(Model):
    """One API-to-API call carried by an http or route edge."""

    from_api: str | None  # api_key of the caller. Always null on route edges
    to_api: str | None  # api_key of the API called
    request_labels: list[str]  # sensitive data sent (stays with the callee)
    response_labels: list[str]  # sensitive data that comes back (goes out to the caller)
    estimated: bool  # true for an external target: labels are the caller's request labels
    package_sites: list[SourceLocation] | None = Field(default=None, exclude_if=lambda value: value is None)


class EdgeTable(Model):
    """One table reached by a database edge."""

    name: str
    schema_: str | None = Field(alias="schema")
    operation: Literal["read", "write", "read_write"] | None
    by_api: list[str]  # api_keys that access it


def _omit_none(value: object) -> bool:
    return value is None


class FlowSite(SourceLocation):
    """A FastAPI / Rust call behind a line: where it is made and what it does. A Redis key is never kept."""

    resolution: Literal["resolved", "candidate", "unresolved"] | None = None
    method: str | None = Field(default=None, exclude_if=_omit_none)  # http
    path: str | None = Field(default=None, exclude_if=_omit_none)  # http: the path the code calls
    technology: str | None = Field(default=None, exclude_if=_omit_none)  # database
    operation: Literal["read", "write", "read_write"] | None = Field(default=None, exclude_if=_omit_none)
    command: str | None = Field(default=None, exclude_if=_omit_none)  # database: the call made (GET, SET)
    after_response: bool | None = Field(default=None, exclude_if=_omit_none)  # BackgroundTasks (G5)
    conditional_call: bool | None = Field(default=None, exclude_if=_omit_none)
    related_locations: list[SourceLocation] | None = Field(default=None, exclude_if=_omit_none)


class FlowIssue(Model):
    """A code scan issue pointing at a call behind the line: why the target is not confirmed."""

    code: str
    detail: str | None = None


class FlowEdge(Model):
    id: str
    source: str
    target: str
    kind: EdgeKind
    code: Literal["resolved", "candidate"] | None
    observed: bool
    count: int
    apis: list[EdgeApi]  # http and route edges; [] when unknown and on database edges
    tables: list[EdgeTable]  # database edges only
    labels: list[str]  # database edges only: labels guessed from the fields of the APIs that access it
    labels_estimated: bool  # always true on database edges
    # FastAPI / Rust calls only (12-07): their sites and the scan issues on them
    sites: list[FlowSite] | None = Field(default=None, exclude_if=_omit_none)
    issues: list[FlowIssue] | None = Field(default=None, exclude_if=_omit_none)


class DbEntryOrigin(Model):
    kind: Literal["startup", "scheduled"]
    source: SourceLocation


class UnresolvedDbEvidence(Model):
    scan_id: str | None = None
    api_key: str | None = Field(default=None, exclude_if=lambda v: v is None)
    method: str | None = None
    path: str | None = None
    operation: str | None = None
    tables: list[str]
    file: str | None = None
    line: int | None = None
    reason: str
    count: int
    entry_origin: DbEntryOrigin | None = Field(default=None, exclude_if=lambda v: v is None)
    conditional_call: bool | None = Field(default=None, exclude_if=lambda v: v is None)
    after_response: bool | None = Field(default=None, exclude_if=_omit_none)


class UnresolvedHttpEvidence(Model):
    related_locations: list[SourceLocation] | None = Field(default=None, exclude_if=_omit_none)
    scan_id: str | None = None
    api_key: str | None = None
    method: str | None = None
    path: str | None = None
    library: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    file: str | None = None
    line: int | None = None
    conditional_call: bool = False
    after_response: bool | None = Field(default=None, exclude_if=_omit_none)
    count: int


class Unresolved(Model):
    from_: str = Field(alias="from")
    kind: Literal["http", "route", "database"]  # database: a DB access whose target is unknown (11-06)
    count: int
    evidence: list[UnresolvedDbEvidence] = Field(default_factory=list)
    http_evidence: list[UnresolvedHttpEvidence] = Field(default_factory=list, exclude_if=lambda v: not v)


class LayerIds(Model):
    nodes: list[str]
    edges: list[str]


class FlowLayers(Model):
    code: LayerIds
    spec: LayerIds
    log: LayerIds


class ServiceNameCollisionScope(Model):
    service: str
    repository: str
    scan_root: str | None = None


class ServiceNameCollision(Model):
    name: str
    scopes: list[ServiceNameCollisionScope]
    log_matching: str


class FlowResponse(Model):
    nodes: list[FlowNode]
    edges: list[FlowEdge]
    unresolved: list[Unresolved]
    layers: FlowLayers
    truncated: bool
    service_name_collisions: list[ServiceNameCollision] = Field(default_factory=list, exclude_if=lambda v: not v)


class ExploreGraph(Model):
    nodes: list[FlowNode]
    edges: list[FlowEdge]
    unresolved: list[Unresolved]  # only for nodes in this graph
    truncated: bool


class TraceItem(Model):
    trace_id: str | None
    request_id: str | None
    timestamp: datetime
    path: list[str]


class TracePage(Model):
    items: list[TraceItem]
    next_cursor: str | None


class ExploreResponse(Model):
    focus: str
    graph: ExploreGraph
    traces: TracePage


# GET /flow/table-reach: the APIs that reach a database's tables, and the external ones among them or above them.
class ReachApi(Model):
    api_ref: str
    method: str
    path: str
    service: str
    external: bool


class ReachEntry(ReachApi):
    via: ReachApi
    calls: int


class ReachTable(Model):
    schema_: str | None = Field(alias="schema")
    name: str | None
    operations: list[str]
    labels: list[str]
    apis: list[ReachApi]
    unidentified_apis: int
    external_entries: list[ReachEntry]


class TableReachResponse(Model):
    node: str
    tables: list[ReachTable]


# GET /flow/data-flows: where each sensitive data type goes (collect, respond, transfer, store, external, log)

DataFlowKind = Literal["collect", "respond", "transfer", "store", "external", "log"]


DbOperation = Literal["select", "insert", "update", "upsert", "delete", "read", "write"]


class DataFlowTable(Model):
    """A table an API touches. operations: the calls the code makes on it, by common name (select, insert, update,
    upsert, delete); a call whose name says neither keeps the code's read or write. calls: the names as written."""

    name: str
    operations: list[DbOperation]
    calls: list[str]


class DataFlowRow(Model):
    """One place a data type shows up, each from code, spec or logs (`evidence`). target: the called API, the table
    the code traces the value into, the outside call or the log call; null for request and response rows.
    tables and outside: what the API itself touches according to code (every table it reads or writes, every outside
    host it calls). They are facts about the API, not a claim that this data goes there."""

    kind: DataFlowKind
    evidence: list[Literal["code", "spec", "log"]]
    service: str
    method: str | None
    path: str | None
    api_ref: str | None
    field: str | None
    part: Literal["body", "header", "query", "path", "cookie"] | None  # where the field sits, for request and response rows
    direction: Literal["request", "response"] | None
    target: str | None
    tables: list[DataFlowTable]
    outside: list[str]
    file: str | None
    line: int | None
    node_ids: list[str]
    edge_ids: list[str]
    # store, external and log rows: only a part of the value goes there (code traces a substring, slice ...).
    fragment: bool = False
    # store, external and log rows from a code trace: the sink as the trace wrote it, so screens can name it.
    sink: PrivacySink | None = None


class DataFlowType(Model):
    """category: from the built-in data type (Data Types); null for a label Data Types does not know."""

    label: str
    category: Literal["personal", "financial", "credential"] | None
    rows: list[DataFlowRow]


class DataFlows(Model):
    flow_available: bool
    types: list[DataFlowType]


# GET, PATCH /settings (api.md 3-2장)

# No empty strings and no leading or trailing spaces.
Text = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^\S(.*\S)?$")]
# A path such as `/api` or `/cart/storefront`.
UrlPath = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^/\S*$")]
# host[:port], or [IPv6][:port]
Address = Annotated[
    str, StringConstraints(max_length=200, pattern=r"^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$")
]
MAX_SETTING_ITEMS = 1000


def _cidr(value: str) -> str:
    """Network in CIDR form with no host bits (`10.0.0.0/8`, not `10.0.0.1/8`). Returned normalized."""
    if "/" not in value:
        raise ValueError("expected CIDR such as 10.0.0.0/8")
    try:
        return str(ipaddress.ip_network(value, strict=True))
    except ValueError as e:
        raise ValueError(f"not a network in CIDR form: {e}") from None


Cidr = Annotated[str, StringConstraints(max_length=100), AfterValidator(_cidr)]


class PartnerIp(Model):
    model_config = ConfigDict(extra="forbid")
    name: Text
    cidr: Cidr


class ServiceAlias(Model):
    model_config = ConfigDict(extra="forbid")
    alias: Text
    service: Text


class GatewayRule(Model):
    model_config = ConfigDict(extra="forbid")
    prefix: UrlPath
    service: Text
    rewrite_to: UrlPath


class ContextPath(Model):
    model_config = ConfigDict(extra="forbid")
    service: Text
    path: UrlPath


class AddressService(Model):
    model_config = ConfigDict(extra="forbid")
    address: Address
    service: Text


class RegisteredRoute(Model):
    model_config = ConfigDict(extra="forbid")
    method: Annotated[str, StringConstraints(to_upper=True, pattern=r"^[A-Za-z]+$", max_length=32)]
    path: UrlPath


class ObservationScope(Model):
    model_config = ConfigDict(extra="forbid")
    log_input_ref: Text
    start: AwareDatetime
    end: AwareDatetime
    minimum_seconds: int = Field(gt=0)
    complete: bool

    @model_validator(mode="after")
    def _ordered(self):
        if self.end <= self.start:
            raise ValueError("end must be after start")
        return self


class DeploymentScope(Model):
    """Operator evidence for one service/environment, pinned to the selected input snapshots."""
    model_config = ConfigDict(extra="forbid")
    service: Text
    environment: Text
    code_service: Text | None = None
    code_input_ref: Text | None = None
    deployment_ref: Text | None = None
    registered_routes: list[RegisteredRoute] = Field(default_factory=list, max_length=10000)
    official_spec_ref: Text | None = None
    official_path_prefix: UrlPath | None = None
    observation: ObservationScope | None = None

    @model_validator(mode="after")
    def _evidence_pairs(self):
        if bool(self.code_service) != bool(self.code_input_ref):
            raise ValueError("code_service and code_input_ref must be provided together")
        if self.registered_routes and not self.deployment_ref:
            raise ValueError("registered_routes requires deployment_ref")
        if bool(self.official_spec_ref) != bool(self.official_path_prefix):
            raise ValueError("official_spec_ref and official_path_prefix must be provided together")
        return self


def _unique(items: list[Any], key: str) -> list[Any]:
    seen: set[str] = set()
    for item in items:
        value = getattr(item, key)
        if value in seen:
            raise ValueError(f"{key} {value!r} appears more than once")
        seen.add(value)
    return items


# The value that must not repeat within each list.
UNIQUE_KEY = {"service_aliases": "alias", "gateway_rules": "prefix", "context_paths": "service", "address_services": "address"}

SETTING_FIELDS = (
    "internal_networks", "partner_ips", "service_aliases", "gateway_rules", "context_paths", "address_services",
    "deployment_scopes", "zombie_min_observation_days",
)


class SettingsBody(Model):
    deployment_scopes: list[DeploymentScope] = Field(default_factory=list)
    # 12-17: a service's logs must span at least this many days before an API with no call is Zombie. 0: no minimum.
    # Settings saved before have none; they read as 0
    zombie_min_observation_days: int = Field(default=0, ge=0, le=365)
    internal_networks: list[str]
    partner_ips: list[PartnerIp]
    service_aliases: list[ServiceAlias]
    gateway_rules: list[GatewayRule]
    context_paths: list[ContextPath]
    address_services: list[AddressService]


class Settings(SettingsBody):
    version: int
    updated_at: datetime


class SettingsSaved(Settings):
    """PATCH /settings: the settings now stored, and the `mapping` job a new version queued (GET /jobs/{job_id})."""

    job_id: str | None  # null when nothing changed (200); a new version answers 202 with the job


class SettingsPatch(Model):
    """`base_version` plus only the fields to replace. A field that is sent replaces the whole list.

    Sending only `base_version` changes nothing: the current settings come back as they are.
    """

    model_config = ConfigDict(extra="forbid")

    base_version: int = Field(ge=1)
    deployment_scopes: list[DeploymentScope] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    zombie_min_observation_days: int = Field(default=None, ge=0, le=365)

    @field_validator("deployment_scopes")
    @classmethod
    def _distinct_scopes(cls, scopes):
        if len({(s.service, s.environment) for s in scopes}) != len(scopes):
            raise ValueError("duplicate service and environment")
        return scopes
    # Defaults are not validated, so an omitted field stays None while an explicit null is a 422.
    internal_networks: list[Cidr] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    partner_ips: list[PartnerIp] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    service_aliases: list[ServiceAlias] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    gateway_rules: list[GatewayRule] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    context_paths: list[ContextPath] = Field(default=None, max_length=MAX_SETTING_ITEMS)
    address_services: list[AddressService] = Field(default=None, max_length=MAX_SETTING_ITEMS)

    @field_validator("service_aliases", "gateway_rules", "context_paths", "address_services")
    @classmethod
    def _no_duplicates(cls, items: list[Any], info: ValidationInfo) -> list[Any]:
        return _unique(items, UNIQUE_KEY[info.field_name])

    def changes(self) -> dict[str, Any]:
        """The sent fields, as JSON-ready values."""
        dumped = self.model_dump(mode="json", by_alias=True, exclude_unset=True)
        return {name: dumped[name] for name in SETTING_FIELDS if name in dumped}


# Errors (RFC 9457)

class ProblemError(Model):
    loc: list[str | int]
    msg: str


class Problem(Model):
    type: str
    title: str
    status: int
    detail: str | None = None
    instance: str | None = None
    errors: list[ProblemError] | None = None


# GET /framework-checks: the framework's checks judged from this run's facts (services/framework_checks.py)
CheckStatus = Literal["fail", "unknown", "pass", "manual", "not_applicable"]


class CheckFinding(Model):
    api_ref: str
    method: str
    path: str
    service: str
    status: Literal["fail", "unknown"]
    evidence: str


class CheckCounts(Model):
    targets: int
    fail: int
    unknown: int
    # A passing API is counted but not listed.
    pass_: int = Field(alias="pass")


class FrameworkCheck(Model):
    id: str
    number: str
    question: str
    action: str
    action_details: list[str]
    unit: str
    sources: list[str]
    applies_to: str
    # sade: SADE's collected evidence answers the check. company: the answer needs the company's documents or records,
    # even where a rule finds the APIs to look at.
    decided_by: Literal["sade", "company"]
    status: CheckStatus
    # Why it is manual or has no target. Null when SADE judged it.
    reason: str | None
    counts: CheckCounts | None
    findings: list[CheckFinding]
    # Placeholders {method} {path} {service} {evidence}; null when the framework gives no copy text.
    copy_template: str | None


class FrameworkCheckItem(Model):
    id: str
    name: str
    risk: str
    criterion: str
    checks: list[FrameworkCheck]


class FrameworkCheckArea(Model):
    id: str
    name: str
    description: str
    items: list[FrameworkCheckItem]


class FrameworkCheckSummary(Model):
    fail: int
    unknown: int
    pass_: int = Field(alias="pass")
    manual: int
    not_applicable: int


class FrameworkRef(Model):
    name: str
    edition: str
    source_url: str


class FrameworkChecks(Model):
    run: RunRef | None
    framework: FrameworkRef
    summary: FrameworkCheckSummary
    rule_count: int
    areas: list[FrameworkCheckArea]


# GET /apis/{api_ref}/impact: who calls one API and what it reaches (services/impact.py)
class ImpactEvidence(Model):
    observed: bool  # seen in logs
    count: int  # calls seen in logs
    code: Literal["resolved", "candidate"] | None  # found in code: resolved, or only a candidate
    estimated: bool  # labels guessed (a database's labels, an outside target's request labels)


class ImpactStep(Model):
    edge: str  # flow edge id (result.flow edges[].id) the step travels
    depth: int
    # The step's id (its api_key, or node:<flow node id> when the edge names no API) and the step it connects to:
    # the focus API's api_key at depth 1, else another step's key. Draws the path as a tree.
    key: str
    parent: str
    node: str
    node_kind: NodeType
    api_key: str | None
    method: str | None
    path: str | None
    via: EdgeKind | None
    request_labels: list[str]
    response_labels: list[str]
    evidence: ImpactEvidence


class ImpactTable(Model):
    edge: str
    depth: int
    parent: str  # api_key of the API on the path that reads or writes the table
    store: str
    table: str | None
    schema_: str | None = Field(alias="schema")
    operation: Literal["read", "write", "read_write"] | None
    api_key: str
    labels: list[str]
    evidence: ImpactEvidence


class ImpactServiceEdge(Model):
    edge: str
    direction: Literal["in", "out"]
    node: str
    node_kind: NodeType
    via: EdgeKind | None
    evidence: ImpactEvidence


class ImpactUnresolvedDatabase(Model):
    parent: str
    count: int
    evidence: list[UnresolvedDbEvidence]


class ImpactUnresolvedHttp(Model):
    parent: str
    count: int
    evidence: list[UnresolvedHttpEvidence]


class ApiImpact(Model):
    run: RunRef | None
    api_ref: str
    flow_available: bool
    upstream: list[ImpactStep]
    downstream: list[ImpactStep]
    tables: list[ImpactTable]
    unresolved_databases: list[ImpactUnresolvedDatabase] = Field(default_factory=list)
    unresolved_http_calls: list[ImpactUnresolvedHttp] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Edges of the API's service that name no API; the API may or may not take part
    service_level: list[ImpactServiceEdge]
    external_count: int
    sensitive: list[str]
