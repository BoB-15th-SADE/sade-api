"""Request and response models for the Policy tab and Overview."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Category = Literal["personal", "financial", "credential"]
RuleMode = Literal["field", "value"]
Impact = Literal["high", "medium", "low"]  # data impact for API priority
Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
Scope = Literal["public", "partner", "internal"]
Lang = Literal["en", "ko"]

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Pattern = Annotated[str, StringConstraints(min_length=1, max_length=300)]
MAX_CUSTOM_RULES = 300
MAX_SAMPLE = 10_000
MAX_YAML = 20_000


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# Data Types: GET, PUT /rules/sensitive, POST /rules/sensitive/test


class SensitiveRule(Model):
    id: str
    mode: RuleMode
    names: list[str]
    pattern: str | None  # value rules expose their regex; validator holds additional built-in checks
    enabled: bool
    builtin: bool
    # field rules: the names match only as the whole field name (no compound taint-source names such as userEmail)
    exact: bool = False
    modified: bool = False
    default_names: list[str] = Field(default_factory=list)
    default_pattern: str | None = None
    validator: str | None = None


class SensitiveType(Model):
    id: str
    label: str
    category: Category
    enabled: bool
    builtin: bool
    rules: list[SensitiveRule]
    impact: Impact  # what API priority uses: the saved level, else default_impact
    default_impact: Impact


RuleTarget = Literal["csv_upload", "code_scan", "syslog", "kafka"]


class RulesView(Model):
    version: int
    read_only: Literal[False] = False
    applies_to: list[RuleTarget]  # where saved rules take effect now: ["csv_upload", "syslog", "kafka", "code_scan"]
    not_applied_to: list[RuleTarget]  # where they do not yet: []
    types: list[SensitiveType]


class ClassifyJob(Model):
    job_id: str
    target_type: Literal["code_inventory", "openapi_spec"]
    target_id: str


class RulesSaved(RulesView):
    """PUT /rules/sensitive: the rules now stored, and one `sensitive_classify` job per code scan (latest of each
    repository scope) and uploaded spec (latest of each service). Each finished job queues `mapping`; when there is
    none and the impacts changed, `mapping` is queued directly (202 with empty `jobs`)."""

    # Empty when nothing was classified again. The status is 202 when any job was queued (classify, or `mapping`
    # alone after an impact-only save), else 200.
    jobs: list[ClassifyJob]


class AppliedEngine(Model):
    # csv_upload: backend CSV detection. syslog, kafka: the VRL vector runs. code_scan: code/spec scans (code-worker)
    engine: RuleTarget
    # synced: applies the current rules. pending: applies an older version (the transform is rewritten when rules are
    # saved; vector reloads it). not_written: no transform for that source. not_connected: saved rules do not reach it.
    state: Literal["synced", "pending", "not_written", "not_connected"]
    version: str | None  # sha256:… of sade_common.sensitive.effective; null when unknown


class SkippedRule(Model):
    rule: str  # rule_<n>: the n-th custom rule of the saved payload
    engines: list[RuleTarget]
    reason: str


class SensitiveRulesApplied(Model):
    """GET /rules/sensitive/applied: which version of the saved Data Types rules each engine applies."""

    rules_version: int  # ops.sensitive_rules version
    current: str  # sha256:… of the ruleset those rules make (built-in types + saved rules)
    engines: list[AppliedEngine]
    skipped: list[SkippedRule]  # saved rules an engine cannot apply, and why


class CustomRuleIn(Model):
    type_id: str
    mode: RuleMode
    names: list[Name] = Field(default_factory=list, max_length=100)
    pattern: Pattern | None = None
    enabled: bool = True
    # field rules: match only names written like these (case, -, _ ignored), not variants such as userEmail.
    # Value rules ignore it.
    exact: bool = False


class BuiltinRuleOverride(Model):
    names: list[Name] | None = Field(default=None, max_length=100)
    pattern: Pattern | None = None
    enabled: bool = True
    # field rules: match only names written like these (case, -, _ ignored), not variants such as userEmail.
    # Value rules ignore it.
    exact: bool = False


class SensitiveRulesPut(Model):
    base_version: int = Field(ge=1)
    enabled_types: list[str] = Field(max_length=100)
    custom_rules: list[CustomRuleIn] = Field(default_factory=list, max_length=MAX_CUSTOM_RULES)
    # {type id: level} for types whose data impact differs from default_impact. Given, the whole map is replaced
    # ({} resets every type to its default); left out (null), the stored impacts are kept.
    impacts: dict[str, Impact] | None = Field(
        default=None, description="Data impact per type id. Left out keeps the stored impacts; {} resets to defaults.")
    builtin_overrides: dict[str, BuiltinRuleOverride] | None = Field(
        default=None, max_length=100, description="Built-in rule replacements by rule id. Omitted keeps saved edits; {} restores all defaults.")


class RuleTestIn(Model):
    mode: RuleMode
    names: list[Name] | None = Field(default=None, max_length=100)
    pattern: Pattern | None = None
    sample: str = Field(max_length=MAX_SAMPLE)
    builtin_rule_id: str | None = Field(default=None, max_length=120)


class RuleTestOut(Model):
    matched: bool
    matches: list[str]


# Access Scope: POST /settings/scope/test


class ScopeTestIn(Model):
    client_ip: str = Field(max_length=100)
    forwarded_for: list[Annotated[str, StringConstraints(max_length=100)]] | None = Field(default=None, max_length=50)


class ScopeTestOut(Model):
    scope: Scope
    matched: str | None  # the CIDR that decided it; null for public
    effective_ip: str


class ScopeDefaults(Model):
    default_internal_networks: list[str]
    applied: bool  # true while settings internal_networks is empty


# Policies


class PolicyItem(Model):
    id: str
    name: str
    severity: Severity
    category: str  # auth, data, inventory, exposure, headers, availability, egress
    enabled: bool  # always false when availability is needs_data
    builtin: bool
    yaml: str
    # ready: evaluated. needs_data: SADE lacks data_needed. unsupported: the Akto adapter cannot run it
    # (unsupported_reason). Only ready policies can be on.
    availability: Literal["ready", "needs_data", "unsupported"]
    data_needed: list[str]  # e.g. ["response headers"], in the requested language; [] when ready
    akto_ref: str | None  # Akto tests-library template(s) the check is based on; null for SADE's own
    owasp: str | None  # OWASP API Security Top 10 id, e.g. "API2:2023"; null for egress (no matching item)
    summary: str  # what the check looks for, one sentence (English)
    impact: str  # why it is a problem ("Why That's a Problem")
    remediation: str  # what to do ("What You Should Do")
    format: Literal["sade", "akto"]  # akto: `yaml` is the Akto tests-library template as published (MIT)
    unsupported_reason: str | None
    modified: bool  # the YAML differs from the built-in one
    default_yaml: str | None  # the built-in YAML; send it back in PUT to restore
    default_enabled: bool  # on unless someone turned it off; false for weak-evidence policies (off_reason)
    off_reason: str | None  # why it is off by default, in the requested language; null when on by default


class PolicyList(Model):
    lang: Lang
    items: list[PolicyItem]


class PolicyPut(Model):
    enabled: bool | None = None
    yaml: str | None = Field(default=None, max_length=MAX_YAML)


class PolicyValidateIn(Model):
    yaml: str = Field(max_length=MAX_YAML)


class PolicyError(Model):
    line: int | None  # 1-based
    msg: str


class PolicyValidateOut(Model):
    valid: bool
    errors: list[PolicyError]


class PolicyRunOut(Model):
    run_at: datetime
    policies: int
    findings: int
    auto_closed: int  # open or acknowledged findings resolved because this evaluation did not find them
    reopened: int  # resolved findings found again
    auto_close_skipped: str | None  # why nothing was auto closed (no analysis input, or too many at once)


# Findings


FindingStatus = Literal["open", "acknowledged", "resolved"]


class PolicyTexts(Model):
    summary: str
    impact: str
    remediation: str
FindingSort = Literal["severity", "first_seen", "last_seen", "category"]


class FindingTarget(Model):
    kind: Literal["api", "flow"]
    ref: str  # api_ref for an API, edge id for a flow edge
    label: str  # "GET /path", or "source → target" for a flow edge
    method: str | None  # null for a flow edge
    path: str | None  # path template; null for a flow edge


class Finding(Model):
    id: str
    policy_id: str
    policy_name: str
    category: str
    owasp: str | None
    severity: Severity
    target: FindingTarget
    evidence: str
    response_codes: list[int]  # status codes seen for the API; [] when none (and for flow edges)
    first_seen: datetime  # detection time: the first evaluation that found it
    last_seen: datetime  # the last evaluation that found it
    status: FindingStatus
    status_changed_at: datetime | None
    # Why it is resolved: target_removed (its API or flow edge left the latest run), no_longer_detected (the policy
    # no longer matches), manual (PATCH). Null while open or acknowledged.
    resolution: Literal["target_removed", "no_longer_detected", "manual"] | None
    reopen_count: int  # times it was found again after being resolved
    policy: PolicyTexts | None  # the policy's texts; null when the policy is no longer in the catalog


class FindingPatch(Model):
    status: FindingStatus


class SeverityCounts(Model):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class FindingPage(Model):
    lang: Lang
    items: list[Finding]
    next_cursor: str | None
    total: int  # with the filters applied
    counts: SeverityCounts  # with the filters applied


# GET /policies/checks


class CheckApi(Model):
    ref: str
    method: str | None
    path: str | None
    label: str


class CheckItem(Model):
    policy_id: str
    name: str
    category: str
    severity: Severity
    status: Literal["pass", "fail", "not_applicable", "disabled", "needs_data"]  # disabled: turned off, not judged
    evidence: str | None  # fail only
    finding_id: str | None  # fail with a stored finding


class PolicyChecks(Model):
    lang: Lang
    api: CheckApi
    passed: int
    total: int  # pass + fail; not_applicable and needs_data are left out
    items: list[CheckItem]


# GET /overview/policy-summary


class Score(Model):
    compliant: int
    total: int
    percent: int | None  # null when there are no APIs


class Kpi(Model):
    value: int
    series: list[int]  # one value per day of the range


class Kpis(Model):
    non_compliant_apis: Kpi
    open_findings: Kpi
    compliant_apis: Kpi  # series: today's API count minus that day's non-compliant APIs (an estimate)
    closed_findings: Kpi


class CategoryCounts(Model):
    critical: int
    high: int
    medium: int
    low: int


class CategoryRow(Model):
    key: str
    label: str
    owasp: str | None
    counts: CategoryCounts
    total: int


class OwaspRow(Model):
    owasp: str  # API1:2023 … API10:2023, always all 10 in order
    title: str
    policies: int  # built-in policies mapped to it; 0 = SADE checks nothing there
    counts: CategoryCounts  # open findings
    total: int


class Unmapped(Model):
    policies: int  # built-in policies without an OWASP item (egress)
    counts: CategoryCounts
    total: int


class DayCount(Model):
    date: str  # YYYY-MM-DD (UTC)
    detected: int
    closed: int


class DetectedVsClosed(Model):
    detected: int
    closed: int
    series: list[DayCount]


class DataTypeCount(Model):
    type: str
    apis: int


class PolicySummary(Model):
    lang: Lang
    from_: datetime = Field(alias="from")
    to: datetime
    days: list[str]  # the dates the series use
    score: Score
    kpis: Kpis
    by_category: list[CategoryRow]
    by_owasp: list[OwaspRow]
    unmapped: Unmapped
    detected_vs_closed: DetectedVsClosed
    datatypes: list[DataTypeCount]

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# Overview: GET /calls/timeline


class TimelineBucket(Model):
    t: datetime
    calls: int
    errors: int  # 5xx responses


class Timeline(Model):
    bucket_seconds: int
    from_: datetime | None = Field(alias="from")  # null when there are no logs and none was asked for
    to: datetime | None
    buckets: list[TimelineBucket]

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# GET /overview/top-apis, /overview/traffic-by-scope


class TopApi(Model):
    api_ref: str
    method: str | None
    path: str | None
    service: str | None
    calls: int
    errors_5xx: int
    error_rate: float  # 0-1
    exposure: Literal["public", "partner", "internal"] | None  # null: unknown
    open_findings: int  # open or acknowledged findings of the policies that are on


class TopApis(Model):
    by: Literal["calls", "errors"]
    from_: datetime = Field(alias="from")
    to: datetime
    counts_from: datetime | None  # the window the per-API counts cover (log analysis), not from / to
    counts_to: datetime | None
    items: list[TopApi]

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ScopeCalls(Model):
    scope: Scope
    calls: int
    percent: int  # the three add up to 100 (0 each when there are no calls)


class TopClient(Model):
    ip: str
    scope: Scope
    calls: int
    partner_name: str | None


class TrafficByScope(Model):
    from_: datetime = Field(alias="from")
    to: datetime
    total_calls: int
    scopes: list[ScopeCalls]  # always public, partner, internal in that order
    top_clients: list[TopClient]  # by calls, at most 5
    truncated: bool  # more than 100,000 distinct client IPs: only the busiest were judged

    model_config = ConfigDict(extra="forbid", populate_by_name=True)
