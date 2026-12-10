"""Result APIs: GET /status, /apis, /apis/{api_ref}, /services, /flow, /flow/explore (api.md 3장)."""

import logging
from dataclasses import replace
from typing import Annotated, Literal
from urllib.parse import quote

import psycopg
from fastapi import APIRouter, Depends, Path, Query, Request, Response

from sade_common import settings as common_settings

from sade_backend import api_ref as api_refs
from sade_backend import cursor as cursors
from sade_backend import db, problems
from sade_backend.models import (
    ApiDetail,
    ApiFacets,
    ApiImpact,
    ApiListItem,
    ApiPage,
    ApiSort,
    AssetOverview,
    Assessments,
    ClientIpPage,
    ExploreDirection,
    ExploreResponse,
    FlowResponse,
    FrameworkChecks,
    OwnerAssignment,
    OwnerUpdate,
    SensitiveTypeDetail,
    SensitiveTypes,
    ServiceItem,
    ServicePage,
    StatusResponse,
    DataFlows,
    TableReachResponse,
    RunRef,
    read_sources,
)
from sade_backend.problems import ProblemException
from sade_backend.services import api_owners, client_ips, data_flows, framework_checks, impact
from sade_backend.services.assessment_score import aggregate_score
from sade_backend.services import flow as flows
from sade_backend.services import inventory_csv, inventory_xlsx, log_store, recompute, results, settings, table_reach, traces
from sade_backend.services.results import ApiFilters, Run

log = logging.getLogger("sade_backend.results")

router = APIRouter(tags=["results"])

RUN_HEADER = "SADE-Run-Id"

LimitQuery = Annotated[int, Query(ge=1, le=500)]
CursorQuery = Annotated[str | None, Query(max_length=4000)]
LayersQuery = Annotated[
    str | None,
    Query(pattern=r"^(code|spec|log)(,(code|spec|log))*$", description="Sources to show, comma separated. Default: all"),
]
RunIdQuery = Annotated[
    str | None, Query(min_length=1, max_length=200, description="Result run to read. Default: latest completed run")
]

_STATUS_PATTERN = r"^(documented|not_in_spec|shadow|unknown)(,(documented|not_in_spec|shadow|unknown))*$"
_SOURCE_PATTERN = r"^(code|spec|log|unknown)(,(code|spec|log|unknown))*$"
_EXTERNAL_PATTERN = r"^(public|none|unknown)(,(public|none|unknown))*$"
_EXPOSURE_PATTERN = r"^(public|partner|internal|unknown)(,(public|partner|internal|unknown))*$"
_AUTH_PATTERN = r"^(required|none|mismatch|unknown)(,(required|none|mismatch|unknown))*$"
# `*` = any method (mapping_rules.md 3장: a code route without a method keeps `*`)
_USAGE_PATTERN = r"^(ok|not_called|no_logs_for_service|undetermined|route_not_found|gateway_not_called|gateway_scope_incomplete)(,(ok|not_called|no_logs_for_service|undetermined|route_not_found|gateway_not_called|gateway_scope_incomplete))*$"
_STATE_PATTERN = r"^(shadow|zombie|none)(,(shadow|zombie|none))*$"
_METHOD_PATTERN = r"^([A-Za-z]+|\*)(,([A-Za-z]+|\*))*$"
_PRIORITY_GRADE_PATTERN = r"^P[1-5](,P[1-5])*$"
_PRIORITY_STATUS_PATTERN = r"^(evaluated|provisional|unassessed)(,(evaluated|provisional|unassessed))*$"
_KIND_PATTERN = r"^(api|gateway_probe|external_target|observation)(,(api|gateway_probe|external_target|observation))*$"


def _run_or_404(conn: psycopg.Connection, run_id: str | None) -> Run | None:
    try:
        return results.resolve_run(conn, run_id)
    except results.RunNotFound:
        raise ProblemException(404, "No completed run with this run_id") from None


def _bad_cursor(e: cursors.InvalidCursor, run: Run | None = None) -> ProblemException:
    headers = {RUN_HEADER: run.run_id} if run else None
    return ProblemException(400, str(e), errors=[{"loc": ["query", "cursor"], "msg": str(e)}], headers=headers)


def _read_cursor(token: str) -> cursors.Cursor:
    try:
        return cursors.decode(token)
    except cursors.InvalidCursor as e:
        raise _bad_cursor(e) from None


def _split(value: str | None, *, upper: bool = False) -> tuple[str, ...]:
    if not value:
        return ()
    items = {part.strip().upper() if upper else part.strip() for part in value.split(",")}
    return tuple(sorted(item for item in items if item))


def _snapshot_query(request: Request) -> None:
    errors = [{"loc": ["query", key], "msg": "date filters are not supported"}
              for key in ("from", "to") if key in request.query_params]
    if errors:
        raise ProblemException(422, "Date filters are not supported for stored run summaries", errors=errors)


def _run_ref(run: Run | None) -> RunRef | None:
    return RunRef(run_id=run.run_id, finished_at=run.finished_at,
                  input_scope=run.inputs.get("input_scope"), priority_rule_version=run.priority_rule_version) if run else None


@router.get("/overview/assets", response_model=AssetOverview, dependencies=[Depends(_snapshot_query)],
            responses=problems.responses(404, 422, 500))
def asset_overview(response: Response, run_id: RunIdQuery = None) -> AssetOverview:
    """Stored asset counts of one completed run, independent of current inputs/settings/log connections.

    Source counts overlap. Analysis counts describe code/spec declaration analysis, not log coverage or safety.
    Date filters (from/to) are rejected.
    """
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        selected = run.run_id if run else None
        if run:
            response.headers[RUN_HEADER] = selected
        window = run.log_window if run else None
        if window is not None:
            # Mapper stores from/to. Keep older start/end inputs and unknown bounds without filling them.
            window = {"start": window.get("from", window.get("start")), "end": window.get("to", window.get("end"))}
        counts = results.counts(conn, selected)
        # The framework checks judged by rule for this run (GET /framework-checks); no run gives no score.
        # A row the checks cannot read must not take the Overview down: the score then reads "not assessed".
        score = aggregate_score([])
        if run:
            try:
                score = framework_checks.score(framework_checks.evaluate_run(conn, selected))
            except (ValueError, KeyError, TypeError) as exc:  # pydantic ValidationError is a ValueError
                log.error("framework checks could not be judged for run %s: %s", selected, exc)
        return AssetOverview(state="ready" if run else "no_completed_run", run=_run_ref(run),
                             counts=counts, source_counts=results.source_counts(conn, selected),
                             exposure_counts=results.exposure_counts(conn, selected),
                             access_scope_counts=results.access_scope_counts(conn, selected),
                             log_window=window, assessment_score=score,
                             metric_history=results.metric_history(conn, run, counts))


@router.get("/assessments", response_model=Assessments, dependencies=[Depends(_snapshot_query)],
            responses=problems.responses(404, 422, 500))
def assessments(response: Response, run_id: RunIdQuery = None,
                api_ref: Annotated[str | None, Query(min_length=1, max_length=2000)] = None) -> Assessments:
    """Framework/model preparation only; no assessments have run. Date filters (from/to) are rejected."""
    api_key = None
    if api_ref is not None:
        try:
            api_key = api_refs.decode(api_ref)
        except ValueError as e:
            raise ProblemException(422, str(e), errors=[{"loc": ["query", "api_ref"], "msg": str(e)}]) from None
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run:
            response.headers[RUN_HEADER] = run.run_id
        if api_key is not None and (run is None or conn.execute(
                "SELECT 1 FROM result.inventory WHERE run_id=%s AND api_key=%s", (run.run_id, api_key)).fetchone() is None):
            raise ProblemException(404, "No such API in the selected completed run",
                                   headers={RUN_HEADER: run.run_id} if run else None)
        return Assessments(run=_run_ref(run), api_ref=api_ref,
                           readiness={"framework": "not_configured", "model": "not_connected", "execution": "not_started"},
                           history=[], results=[], score=aggregate_score([]))


@router.get("/framework-checks", response_model=FrameworkChecks, responses=problems.responses(404, 422))
def get_framework_checks(response: Response, run_id: RunIdQuery = None) -> FrameworkChecks:
    """The framework's checks judged from this run's facts by fixed rules. No model is called."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run:
            response.headers[RUN_HEADER] = run.run_id
        result = framework_checks.evaluate_run(conn, run.run_id) if run else framework_checks.evaluate([])
    return FrameworkChecks.model_validate({"run": _run_ref(run), **result})


@router.get("/status", response_model=StatusResponse, responses=problems.responses(404, 422))
def get_status(response: Response, run_id: RunIdQuery = None) -> StatusResponse:
    """Result run, counts, current input freshness and activity for the next analysis."""
    with db.connection() as conn:
        return _status(conn, response, run_id)


def _status(conn: psycopg.Connection, response: Response, run_id: str | None) -> StatusResponse:
    # Workers commit the completed run and finish the job together. Read activity first so an
    # observed completion is followed by a read of the new run, or polling continues.
    analysis = _analysis_activity(conn)
    run = _run_or_404(conn, run_id)
    latest_run = run if run_id is None else results.resolve_run(conn, None)
    latest = results.latest_inputs(conn)
    if run:
        response.headers[RUN_HEADER] = run.run_id
    logs = _log_freshness(conn)
    return StatusResponse.model_validate(
        {
            "run": _run_ref(run),
            "inputs": {
                source: {"connected": row is not None, "updated_at": row["created_at"] if row else None}
                for source, row in latest.items()
            },
            # Logs stored or deleted after the newest log analysis are inputs the results do not show yet either.
            "results_stale": (_mapping_stale(conn, latest_run, latest)
                              or bool(logs and logs["out_of_date"])),
            "counts": results.counts(conn, run.run_id if run else None),
            "logs": logs,
            "analysis": analysis,
            "analysis_failure": None if analysis else _analysis_failure(conn, latest_run),
        }
    )


def _mapping_stale(conn: psycopg.Connection, latest_run: Run | None, latest: dict) -> bool:
    return (results.results_stale(latest_run, latest, settings.current_version(conn))
            or results.judgments_stale(conn, latest_run))


@router.post("/analysis/retry", status_code=204, response_class=Response)
def retry_analysis() -> Response:
    """Queue mapping for stale results if no mapping or input preparation is active."""
    with db.connection() as conn:
        recompute.lock_inputs(conn)
        if results.analysis_activity(conn) is None:
            latest_run = results.resolve_run(conn, None)
            if _mapping_stale(conn, latest_run, results.latest_inputs(conn)):
                recompute.request_mapping(conn)
    return Response(status_code=204)


def _analysis_activity(conn: psycopg.Connection) -> dict | None:
    try:
        with conn.transaction():
            return results.analysis_activity(conn)
    except psycopg.Error:
        return None


def _analysis_failure(conn: psycopg.Connection, latest_run) -> dict | None:
    """Why the newest analysis failed, if it did; None when it cannot be read, so /status still answers."""
    try:
        with conn.transaction():
            return results.analysis_failure(conn, latest_run)
    except psycopg.Error:
        return None


def _log_freshness(conn: psycopg.Connection) -> dict | None:
    """Stored logs against the newest log analysis (services/log_store.py); None when they cannot be read."""
    try:
        return log_store.freshness(conn, common_settings.load())
    except (psycopg.Error, RuntimeError, ValueError):
        return None


def _api_filters(
    request: Request,
    service: Annotated[str | None, Query(max_length=2000, description="Service names, comma separated")] = None,
    scan_id: Annotated[str | None, Query(max_length=200, description="Code scan ID of APIs in this run")] = None,
    added_since_run_id: Annotated[str | None, Query(max_length=200, description="Previous mapped run for added code APIs")] = None,
    added_since_scan_id: Annotated[str | None, Query(max_length=200, description="Previous code scan for added code APIs")] = None,
    method: Annotated[str | None, Query(pattern=_METHOD_PATTERN, description="HTTP methods or *, comma separated")] = None,
    status: Annotated[str | None, Query(pattern=_STATUS_PATTERN, description="API statuses, comma separated")] = None,
    sensitive: Annotated[bool | None, Query(description="true: APIs with sensitive labels")] = None,
    analysis_status: Annotated[str | None, Query(pattern=r"^(pending|running|completed|partial|failed|unknown|not_analyzed)$")] = None,
    source: Annotated[str | None, Query(pattern=_SOURCE_PATTERN,
        description="Sources, comma separated (OR); unknown: no code/spec/log source is true")] = None,
    q: Annotated[str | None, Query(max_length=200, description="Text in path, method, sensitive label or Base URL")] = None,
    external: Annotated[
        str | None, Query(pattern=_EXTERNAL_PATTERN, description="External exposure verdict, comma separated")
    ] = None,
    exposure: Annotated[
        str | None, Query(pattern=_EXPOSURE_PATTERN, description="Exposure seen in logs, comma separated")
    ] = None,
    access_scope: Annotated[
        str | None, Query(pattern=_EXPOSURE_PATTERN, description="Verified access scopes, comma separated")
    ] = None,
    reachable: Annotated[
        bool | None, Query(description="Reachable by a code or settings gateway route. APIs with null match neither")
    ] = None,
    gateway_bypass: Annotated[bool | None, Query(description="Only `true`: APIs that skip the gateway")] = None,
    state: Annotated[str | None, Query(pattern=_STATE_PATTERN, description=(
        "state.value, comma separated: shadow, zombie, none (neither)"))] = None,
    auth: Annotated[
        str | None, Query(pattern=_AUTH_PATTERN, description="access.auth_summary values, comma separated")
    ] = None,
    usage: Annotated[
        str | None, Query(pattern=_USAGE_PATTERN, description="usage.reason values, comma separated")
    ] = None,
    label: Annotated[
        str | None, Query(max_length=2000, description="Sensitive labels, comma separated: APIs with any of them")
    ] = None,
    priority_grade: Annotated[str | None, Query(pattern=_PRIORITY_GRADE_PATTERN, max_length=200,
                                               description="Stored priority grades, comma separated (OR)")] = None,
    priority_status: Annotated[str | None, Query(pattern=_PRIORITY_STATUS_PATTERN, max_length=200,
                                                description="Stored evaluation statuses, comma separated (OR)")] = None,
    kind: Annotated[str | None, Query(pattern=_KIND_PATTERN, max_length=200, description=(
        "Row kinds, comma separated (OR). Default: api. gateway_probe: requests the gateway answered itself"
        " for a path no code or spec declares; external_target: calls to outside hosts; observation: other observed requests"))] = None,
) -> ApiFilters:
    """The inventory filters of a request: GET /apis and GET /apis/export read the same query (#119)."""
    for key in ("priority_grade", "priority_status", "kind"):
        if len(request.query_params.getlist(key)) > 1:
            msg = f"use one comma-separated {key} filter"
            raise ProblemException(422, msg, errors=[{"loc": ["query", key], "msg": msg}])
    if bool(added_since_run_id) != bool(added_since_scan_id) or (added_since_run_id and not scan_id):
        raise ProblemException(422, "added API filter needs a current scan and both previous IDs")
    filters = ApiFilters(
        service=_split(service),
        scan_id=scan_id,
        added_since_run_id=added_since_run_id,
        added_since_scan_id=added_since_scan_id,
        method=_split(method, upper=True),
        status=_split(status),
        source=_split(source),
        sensitive=sensitive,
        analysis_status=analysis_status,
        q=q or None,
        external=_split(external),
        exposure=_split(exposure),
        access_scope=_split(access_scope),
        reachable=reachable,
        gateway_bypass=gateway_bypass,
        state=_split(state),
        auth=_split(auth),
        usage=_split(usage),
        label=_split(label),
        priority_grade=_split(priority_grade),
        priority_status=_split(priority_status),
        kind=_split(kind),
    )
    if gateway_bypass is False:
        msg = "only gateway_bypass=true is a filter"
        raise ProblemException(422, msg, errors=[{"loc": ["query", "gateway_bypass"], "msg": msg}])
    return filters


ApiFiltersQuery = Annotated[ApiFilters, Depends(_api_filters)]
ApiSortQuery = Annotated[
    ApiSort, Query(description="Column to sort by; a leading `-` reverses it. Missing values stay last")
]


@router.get("/apis", response_model=ApiPage, responses=problems.responses(400, 404, 409, 422))
def list_apis(
    response: Response,
    filters: ApiFiltersQuery,
    run_id: RunIdQuery = None,
    sort: ApiSortQuery = "priority",
    limit: LimitQuery = 50,
    cursor: CursorQuery = None,
    offset: Annotated[
        int, Query(ge=0, le=100_000, description="Rows to skip first, for page numbers. Not with `cursor`")
    ] = 0,
) -> ApiPage:
    if offset and cursor:
        msg = "use cursor or offset, not both"
        raise ProblemException(422, msg, errors=[{"loc": ["query", "offset"], "msg": msg}])
    parsed = _read_cursor(cursor) if cursor else None
    with db.connection() as conn:
        return _list(conn, response, run_id, filters, sort, limit, parsed, offset)


def _list(
    conn: psycopg.Connection,
    response: Response,
    run_id: str | None,
    filters: ApiFilters,
    sort: str,
    limit: int,
    parsed: cursors.Cursor | None,
    offset: int = 0,
) -> ApiPage:
    run = _run_or_404(conn, run_id)
    if run is None:
        if parsed:
            raise _bad_cursor(cursors.InvalidCursor("cursor belongs to another run"))
        return ApiPage(items=[], next_cursor=None, total=0)
    response.headers[RUN_HEADER] = run.run_id
    try:
        if parsed:
            cursors.check(parsed, run_id=run.run_id, filters=filters.as_dict(), sort=sort)
        rows, last = results.list_apis(conn, run.run_id, filters, sort, limit, parsed.last if parsed else None, offset,
                                       priority_version=run.priority_rule_version)
        total = results.count_apis(conn, run.run_id, filters)
    except cursors.InvalidCursor as e:
        raise _bad_cursor(e, run) from None
    next_cursor = (
        cursors.encode(cursors.Cursor(run_id=run.run_id, filters=filters.as_dict(), sort=sort, last=last))
        if last is not None
        else None
    )
    items = [ApiListItem.model_validate({**results.with_history(row["payload"], row["history"], row["service_sources"]),
                                         "api_ref": api_refs.encode(row["api_key"])}) for row in rows]
    return ApiPage(items=items, next_cursor=next_cursor, total=total)


@router.get("/apis/facets", response_model=ApiFacets, responses=problems.responses(404, 422))
def get_api_facets(response: Response, run_id: RunIdQuery = None) -> ApiFacets:
    """Values the inventory filters can take in the run (sensitive labels, methods, usage), with
    how many APIs have each. An empty run, or no run yet, gives empty lists."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            return ApiFacets(labels=[], methods=[], usage=[], kinds=[])
        response.headers[RUN_HEADER] = run.run_id
        return ApiFacets.model_validate(results.api_facets(conn, run.run_id))


@router.get(
    "/apis/export",
    response_class=Response,
    responses={
        200: {
            "content": {
                "text/csv": {"schema": {"type": "string"}},
                inventory_xlsx.MEDIA_TYPE: {"schema": {"type": "string", "format": "binary"}},
            }
        },
        **problems.responses(404, 409, 422),
    },
)
def export_apis(
    filters: ApiFiltersQuery,
    run_id: RunIdQuery = None,
    sort: ApiSortQuery = "priority",
    lang: Annotated[Literal["en", "ko"], Query(description="Words of the header and values, as on the screen")] = "en",
    utc_offset: Annotated[
        int, Query(ge=-840, le=840, description="Minutes east of UTC for Last Seen, the viewer's time zone")
    ] = 0,
    file_format: Annotated[
        Literal["csv", "xlsx"], Query(alias="format", description="csv: plain text; xlsx: an Excel workbook laid out to read")
    ] = "csv",
) -> Response:
    """The inventory as a CSV file or an Excel workbook (#119): every API matching the filters of GET /apis,
    in `sort` order, one row each with a check per source. The same filters make the same rows as the list."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        # with_history: the State column needs the history and the service's sources, as the list (12-06).
        export_filters = filters
        if file_format == "xlsx" and not filters.kind:
            export_filters = replace(filters, kind=("api", "observation"))
        payloads = [results.with_history(row["payload"], row["history"], row["service_sources"])
                    for row in results.all_apis(conn, run.run_id, export_filters, sort, run.priority_rule_version)] if run else []
        for payload in payloads:
            payload["sade.sources"] = read_sources(payload.get("sade.sources")).model_dump()
    name = (f"sade-inventory-{run.run_id}" if run else "sade-inventory") + f".{file_format}"
    headers = {"Content-Disposition": "attachment; filename*=UTF-8''" + quote(name, safe="")}
    if run:
        headers[RUN_HEADER] = run.run_id
    if file_format == "xlsx":
        workbook = inventory_xlsx.render(payloads, lang, utc_offset, priority_version=run.priority_rule_version if run else None)
        return Response(workbook, media_type=inventory_xlsx.MEDIA_TYPE, headers=headers)
    body = inventory_csv.render(payloads, lang=lang, utc_offset=utc_offset)
    return Response(body, media_type="text/csv; charset=utf-8", headers=headers)


@router.get("/sensitive/types", response_model=SensitiveTypes, responses=problems.responses(404, 422))
def get_sensitive_types(response: Response, run_id: RunIdQuery = None) -> SensitiveTypes:
    """Sensitive labels of the run's APIs (code, spec and logs together): APIs and services with each,
    most APIs first. No run yet gives an empty list."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            return SensitiveTypes(items=[])
        response.headers[RUN_HEADER] = run.run_id
        return SensitiveTypes.model_validate({"items": results.sensitive_types(conn, run.run_id)})


@router.get("/sensitive/types/{label}", response_model=SensitiveTypeDetail, responses=problems.responses(404, 422))
def get_sensitive_type(
    response: Response,
    label: Annotated[str, Path(min_length=1, max_length=200, description="Sensitive label, as in sensitive_labels")],
    run_id: RunIdQuery = None,
) -> SensitiveTypeDetail:
    """The run's APIs with one sensitive label, grouped by service."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            return SensitiveTypeDetail(label=label, apis=0, last_seen=None, services=[])
        response.headers[RUN_HEADER] = run.run_id
        rows = results.sensitive_type_apis(conn, run.run_id, label)
    services: dict[str, list[dict]] = {}
    for row in rows:
        services.setdefault(row["service"], []).append({
            "api_ref": api_refs.encode(row["api_key"]), "method": row["method"],
            "path_template": row["path_template"], "last_seen": row["last_seen"],
        })
    seen = [row["last_seen"] for row in rows if row["last_seen"] is not None]
    return SensitiveTypeDetail.model_validate({
        "label": label, "apis": len(rows), "last_seen": max(seen) if seen else None,
        "services": [{"service": name, "apis": apis} for name, apis in services.items()],
    })


@router.get("/apis/{api_ref}", response_model=ApiDetail, responses=problems.responses(400, 404, 409, 422))
def get_api(
    response: Response,
    api_ref: Annotated[str, Path(max_length=4000, description="base64url(UTF-8 api_key), no padding")],
    run_id: RunIdQuery = None,
) -> ApiDetail:
    try:
        api_key = api_refs.decode(api_ref)
    except ValueError as e:
        raise ProblemException(400, str(e), errors=[{"loc": ["path", "api_ref"], "msg": str(e)}]) from None
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            raise ProblemException(404, "No completed run yet")
        payload = results.get_api(conn, run.run_id, api_key)
        owner_assignment = api_owners.read(conn, api_key) if payload is not None else None
    response.headers[RUN_HEADER] = run.run_id
    if payload is None:
        raise ProblemException(404, "No API with this api_ref in the run", headers={RUN_HEADER: run.run_id})
    return ApiDetail.model_validate({**payload, "api_ref": api_ref, "owner_assignment": owner_assignment})


@router.get("/apis/{api_ref}/impact", response_model=ApiImpact, responses=problems.responses(400, 404, 422))
def get_api_impact(
    response: Response,
    api_ref: Annotated[str, Path(max_length=4000, description="base64url(UTF-8 api_key), no padding")],
    run_id: RunIdQuery = None,
) -> ApiImpact:
    """Who calls the API and what it reaches, from the run's flow graph (services/impact.py). No model call."""
    try:
        api_key = api_refs.decode(api_ref)
    except ValueError as e:
        raise ProblemException(400, str(e), errors=[{"loc": ["path", "api_ref"], "msg": str(e)}]) from None
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            raise ProblemException(404, "No completed run yet")
        payload = results.get_api(conn, run.run_id, api_key)
        graph = _flow_graph(conn, run, ()) if payload is not None else None
    response.headers[RUN_HEADER] = run.run_id
    if payload is None:
        raise ProblemException(404, "No API with this api_ref in the run", headers={RUN_HEADER: run.run_id})
    result = impact.impact(graph, api_key, payload["sade.service"])
    return ApiImpact.model_validate({"run": _run_ref(run), "api_ref": api_ref, **result})


@router.put("/apis/{api_ref}/owners", response_model=OwnerAssignment,
            responses=problems.responses(400, 404, 409, 422))
def put_api_owners(
    api_ref: Annotated[str, Path(max_length=4000)], body: OwnerUpdate,
) -> OwnerAssignment:
    try:
        api_key = api_refs.decode(api_ref)
    except ValueError as e:
        raise ProblemException(400, str(e), errors=[{"loc": ["path", "api_ref"], "msg": str(e)}]) from None
    with db.connection() as conn:
        saved = api_owners.update(conn, api_key, run_id=body.run_id,
                                  base_version=body.base_version, mode=body.mode, owners=body.owners)
    return OwnerAssignment.model_validate(saved)


@router.get("/services", response_model=ServicePage, responses=problems.responses(400, 404, 422))
def list_services(
    response: Response, run_id: RunIdQuery = None, limit: LimitQuery = 50, cursor: CursorQuery = None
) -> ServicePage:
    """Services of the run by name, with API, sensitive API and Shadow counts."""
    parsed = _read_cursor(cursor) if cursor else None
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            if parsed:
                raise _bad_cursor(cursors.InvalidCursor("cursor belongs to another run"))
            return ServicePage(items=[], next_cursor=None)
        response.headers[RUN_HEADER] = run.run_id
        try:
            if parsed:
                cursors.check(parsed, run_id=run.run_id, filters={}, sort="service")
            rows, last = results.list_services(conn, run.run_id, limit, parsed.last if parsed else None)
        except cursors.InvalidCursor as e:
            raise _bad_cursor(e, run) from None
    next_cursor = (
        cursors.encode(cursors.Cursor(run_id=run.run_id, filters={}, sort="service", last=last)) if last else None
    )
    items = [
        ServiceItem.model_validate(
            {**row["payload"], "counts": {k: row[k] for k in ("apis", "sensitive_apis", "shadow")}}
        )
        for row in rows
    ]
    return ServicePage(items=items, next_cursor=next_cursor)


def _flow_graph(conn: psycopg.Connection, run: Run, layers: tuple[str, ...]) -> flows.Graph:
    return flows.filter_layers(flows.Graph.from_payload(results.get_flow(conn, run.run_id)), layers)


@router.get("/flow", response_model=FlowResponse, responses=problems.responses(404, 422))
def get_flow(response: Response, run_id: RunIdQuery = None, layers: LayersQuery = None) -> FlowResponse:
    """The run's Flow graph. `layers` keeps the nodes and edges of those sources (union)."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            return FlowResponse.model_validate(flows.Graph(nodes=[], edges=[]).response())
        graph = _flow_graph(conn, run, _split(layers))
    response.headers[RUN_HEADER] = run.run_id
    return FlowResponse.model_validate(flows.truncate(graph).response())


@router.get("/flow/client-ips", response_model=ClientIpPage, responses=problems.responses(400, 404, 409, 422))
def get_client_ips(
    response: Response,
    run_id: Annotated[str, Query(min_length=1, max_length=200)],
    node_id: Annotated[str, Query(min_length=1, max_length=2000)],
    q: Annotated[str, Query(max_length=128)] = "",
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: CursorQuery = None,
) -> ClientIpPage:
    """Search the pinned origin's stored IP snapshot, using native IP keyset order."""
    headers = {RUN_HEADER: run_id}
    try:
        search = client_ips.normalize_query(q)
        last = client_ips.read_cursor(cursor, run_id, node_id, search, limit)
        with db.connection() as conn:
            page = client_ips.read_page(conn, run_id, node_id, search, limit, last)
    except client_ips.InvalidQuery as exc:
        raise ProblemException(422, str(exc), errors=[{"loc": ["query", "q"], "msg": str(exc)}],
                               headers=headers) from None
    except cursors.InvalidCursor as exc:
        raise ProblemException(400, str(exc), errors=[{"loc": ["query", "cursor"], "msg": str(exc)}],
                               headers=headers) from None
    except (results.RunNotFound, client_ips.NodeNotFound):
        raise ProblemException(404, "No completed run or client origin with this id", headers=headers) from None
    except client_ips.SnapshotConflict as exc:
        raise ProblemException(409, str(exc), headers=headers) from None
    response.headers[RUN_HEADER] = run_id
    return page


@router.get("/flow/table-reach", response_model=TableReachResponse, responses=problems.responses(404, 422))
def flow_table_reach(
    response: Response,
    node: Annotated[str, Query(min_length=4, max_length=1000, pattern=r"^db:", description="Database node id (db:...)")],
    run_id: RunIdQuery = None,
) -> TableReachResponse:
    """The run's APIs that read or write each table of `node`, directly or through calls, and which are external."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            raise ProblemException(404, "No completed run yet")
        graph = flows.Graph.from_payload(results.get_flow(conn, run.run_id))
        apis = framework_checks.load_apis(conn, run.run_id)
    response.headers[RUN_HEADER] = run.run_id
    if not any(n.get("id") == node for n in graph.nodes):
        raise ProblemException(404, "No database node with this id in the run", headers={RUN_HEADER: run.run_id})
    return TableReachResponse.model_validate(table_reach.reach(graph, apis, node))


@router.get("/flow/data-flows", response_model=DataFlows, responses=problems.responses(404, 422))
def flow_data_flows(response: Response, run_id: RunIdQuery = None) -> DataFlows:
    """Per sensitive data type: the APIs that receive or return it, the calls, tables, outside hosts and logs it reaches."""
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            return DataFlows(flow_available=False, types=[])
        graph = flows.Graph.from_payload(results.get_flow(conn, run.run_id))
        apis = framework_checks.load_apis(conn, run.run_id)
    response.headers[RUN_HEADER] = run.run_id
    return data_flows.analyze(graph, apis)


@router.get("/flow/explore", response_model=ExploreResponse, responses=problems.responses(400, 404, 422))
def explore_flow(
    response: Response,
    focus: Annotated[str, Query(min_length=1, max_length=1000, description="Node id (svc:..., client:...)")],
    direction: ExploreDirection = "both",
    depth: Annotated[int, Query(ge=1, le=5)] = 2,
    layers: LayersQuery = None,
    run_id: RunIdQuery = None,
    traces_cursor: CursorQuery = None,
) -> ExploreResponse:
    """Nodes reached from `focus` along edge direction within `depth` steps, and the edges walked.

    `both` joins the upstream and the downstream walk; siblings do not come in.
    """
    shown = _split(layers)
    with db.connection() as conn:
        run = _run_or_404(conn, run_id)
        if run is None:
            raise ProblemException(404, "No completed run yet")
        graph = _flow_graph(conn, run, shown)
        alias = traces.aliases(conn, run.settings_version)
    headers = {RUN_HEADER: run.run_id}
    try:
        part = flows.explore(graph, focus, direction=direction, depth=depth)
    except KeyError:
        raise ProblemException(404, "No node with this id in the run and layers", headers=headers) from None
    try:
        trace_page = traces.traces_through(run.run_id, focus, shown, traces_cursor,
                                           nodes=graph.nodes, alias=alias, log_window=run.log_window)
    except cursors.InvalidCursor as e:
        raise ProblemException(
            400, str(e), errors=[{"loc": ["query", "traces_cursor"], "msg": str(e)}], headers=headers
        ) from None
    response.headers[RUN_HEADER] = run.run_id
    cut = flows.truncate(part, keep=[focus])
    return ExploreResponse.model_validate(
        {
            "focus": focus,
            "graph": {"nodes": cut.nodes, "edges": cut.edges, "unresolved": cut.unresolved, "truncated": cut.truncated},
            "traces": trace_page,
        }
    )
