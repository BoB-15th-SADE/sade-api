"""DAST: run the bundled Akto templates (services/akto/) on one inventory API, at a QA address the installer allows.

Akto runs each test template on a captured request of an API in a collection. Here the API comes from the
inventory, its path parameters are filled in by the user, and the request goes only to an origin listed in
SADE_DAST_ALLOWED_ORIGINS, with SADE_DAST_AUTHORIZATION as its Authorization header when set. Each run sends the
API's GET once, then the requests the selected templates make from it (Akto `modify_url`), never the same path
twice. Templates that change the method, headers or body, or follow redirects, are listed with the reason and
do not run. Requests are GET, never redirected or proxied, and bounded in count, time and size. A run keeps the
status, path and verdict of each request (ops.dast_run); response bodies and headers and the credential are not
stored.
"""

import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from sade_backend import api_ref as api_refs, db
from sade_backend.problems import ProblemException
from sade_backend.services import akto_adapter, results

ORIGINS_ENV = "SADE_DAST_ALLOWED_ORIGINS"
AUTHORIZATION_ENV = "SADE_DAST_AUTHORIZATION"
MAX_REQUESTS = 200       # per run, the API's own GET included
MAX_SECONDS = 60         # per run
REQUEST_SECONDS = 4      # per request
MAX_BODY = 32 * 1024     # bytes read from one response; a longer body leaves that check inconclusive
RUNS_PER_MINUTE = 6      # per origin, and one run at a time
STALE_AGE = timedelta(minutes=3)

Verdict = Literal["fail", "pass", "not_applicable", "inconclusive"]
_PARAM = re.compile(r"\{([^{}/]+)\}")
_SEGMENT_VALUE = re.compile(r"[A-Za-z0-9._~-]{1,200}")
_PATH_CHARS = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]+")


# ---- templates ------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Plan:
    template: akto_adapter.Template
    targets: tuple[tuple[str, bool], ...]  # (suffix of the API path, or a path from the host root when True)
    reason: str | None                     # why it cannot run; None when it can

    @property
    def name(self) -> str:
        return str(self.template.info.get("name") or self.template.id)

    @property
    def category(self) -> str:
        return str((self.template.info.get("category") or {}).get("displayName") or "Other")


def _conditions(node):
    """api_selection_filters or validate without `extract`: it binds a variable and is not a condition."""
    if isinstance(node, dict):
        out = {k: _conditions(v) for k, v in node.items() if k != "extract"}
        return {k: v for k, v in out.items() if v != {}}
    if isinstance(node, list):
        return [_conditions(v) for v in node]
    return node


def _plan(template: akto_adapter.Template) -> Plan:
    doc = template.doc
    steps = [s for r in (doc.get("execute") or {}).get("requests") or [] for s in r.get("req") or []
             if isinstance(s, dict)]
    actions = {k for s in steps for k in s}

    def refused(reason: str) -> Plan:
        return Plan(template, (), reason)

    if "follow_redirect" in actions:
        return refused("follows redirects; DAST runs do not")
    if actions - {"modify_url"}:
        return refused("changes the request (" + ", ".join(sorted(actions - {"modify_url"})) + ")")
    ops, strings = set(), []
    for part in ("api_selection_filters", "validate"):
        akto_adapter._walk(_conditions(doc.get(part)), set(), ops, strings)
    if bad := sorted(ops - akto_adapter.SUPPORTED):
        return refused("operator " + ", ".join(bad))
    if any("${" in s for s in strings):
        return refused("${variable} in a condition")
    if "modify_url" not in actions:
        return Plan(template, (("", False),), None)
    try:
        urls = akto_adapter.probe_urls(doc)
    except akto_adapter.Unsupported as e:
        return refused(str(e))
    targets = set()
    for url in urls:
        if url.startswith("${urlVar}"):
            target = (url[len("${urlVar}"):], False)
        elif url.startswith("/"):
            target = (url, True)
        else:
            continue  # another host (http://${hostVal}...)
        if "${" not in target[0]:
            targets.add(target)
    if not targets:
        return refused("requests only another host or a variable path")
    return Plan(template, tuple(sorted(targets)), None)


PLANS = {t.id: _plan(t) for t in akto_adapter.load()}


class DastTemplate(BaseModel):
    id: str
    name: str
    category: str
    executable: bool
    reason: str | None
    requests: int = Field(description="Requests it adds to a run, at most")


def templates() -> list[DastTemplate]:
    return [DastTemplate(id=p.template.id, name=p.name, category=p.category, executable=p.reason is None,
                         reason=p.reason, requests=len(p.targets)) for p in PLANS.values()]


# ---- where requests may go ------------------------------------------------------------------------------------

def _origin(value: str) -> str | None:
    """`scheme://host[:port][/prefix]` without a trailing slash, or None when it is not one."""
    try:
        parts = urlsplit(value.strip())
        parts.port  # noqa: B018 - raises on a bad port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment or "\\" in value:
        return None
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def allowed_origins() -> list[str]:
    found = (_origin(v) for v in os.environ.get(ORIGINS_ENV, "").split(",") if v.strip())
    return sorted({o for o in found if o})


def _authorization() -> str | None:
    value = os.environ.get(AUTHORIZATION_ENV, "")
    return value if re.fullmatch(r"[\x20-\x7e]{1,8192}", value) else None


class DastOrigins(BaseModel):
    origins: list[str] = Field(description=f"Addresses DAST may send to ({ORIGINS_ENV})")
    authorization: bool = Field(description=f"Whether {AUTHORIZATION_ENV} is set (the value is never returned)")


def origins() -> DastOrigins:
    return DastOrigins(origins=allowed_origins(), authorization=_authorization() is not None)


# ---- one run --------------------------------------------------------------------------------------------------

TemplateId = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,100}$")]


class DastRunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = Field(
        None, description="Result run the API is read from. Default: latest completed run")
    api_ref: Annotated[str, StringConstraints(min_length=1, max_length=4000)]
    origin: Annotated[str, StringConstraints(min_length=1, max_length=2000)]
    path_params: dict[Annotated[str, StringConstraints(min_length=1, max_length=200)],
                      Annotated[str, StringConstraints(min_length=1, max_length=200)]] = Field(
        default_factory=dict, max_length=20, description="A value for each {name} in the path, one path segment each")
    template_ids: list[TemplateId] = Field(min_length=1, max_length=len(PLANS) or 1)
    request_id: UUID | None = Field(None, description="Sending the same request_id again returns the saved run")


class DastRequest(BaseModel):
    path: str
    status_code: int | None
    outcome: Verdict


class DastTemplateResult(BaseModel):
    template_id: str
    name: str
    category: str
    verdict: Verdict
    requests: list[DastRequest]


class DastRun(BaseModel):
    id: UUID
    api_ref: str
    service: str
    method: str
    path_template: str
    path: str = Field(description="The path sent, with the parameters filled in")
    origin: str
    state: Literal["running", "done", "interrupted"]
    base_status: int | None = None
    summary: dict[Verdict, int] = Field(default_factory=dict, description="Templates by verdict")
    results: list[DastTemplateResult] = Field(default_factory=list)
    requests: int = Field(0, description="Requests sent")
    created_at: datetime
    checked_at: datetime | None = None


class DastRuns(BaseModel):
    items: list[DastRun]


def _fill(path_template: str, values: dict[str, str]) -> str:
    names = _PARAM.findall(path_template)
    if set(values) - set(names):
        raise ProblemException(422, "path_params has a name the path does not have: "
                               + ", ".join(sorted(set(values) - set(names))))
    if missing := [n for n in names if n not in values]:
        raise ProblemException(422, "Fill in every path parameter: " + ", ".join(missing))
    for name in names:
        value = values[name]
        if not _SEGMENT_VALUE.fullmatch(value) or value in (".", ".."):
            raise ProblemException(422, f"{name}: one path segment of letters, digits and . _ ~ -")
    path = _PARAM.sub(lambda m: values[m.group(1)], path_template)
    _check_path(path)
    return path


def _check_path(path: str) -> None:
    if (not path.startswith("/") or path.startswith("//") or not _PATH_CHARS.fullmatch(path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise ProblemException(422, f"This path cannot be sent as written: {path}")


def _request_path(api_path: str, target: tuple[str, bool]) -> str:
    value, rooted = target
    if rooted:
        return value
    if not value:
        return api_path
    return (api_path.rstrip("/") if value.startswith("/") else api_path) + value


def _api(conn, run_id: str | None, api_ref: str) -> dict:
    try:
        api_key = api_refs.decode(api_ref)
    except ValueError as e:
        raise ProblemException(422, str(e)) from None
    try:
        run = results.resolve_run(conn, run_id)
    except results.RunNotFound:
        raise ProblemException(404, "No completed run with this run_id") from None
    if run is None:
        raise ProblemException(404, "No completed run yet")
    row = conn.execute(f"SELECT payload FROM result.inventory WHERE run_id = %s AND api_key = %s AND {results.LISTED_SQL}",
                       (run.run_id, api_key)).fetchone()
    if row is None:
        raise ProblemException(404, "No API with this api_ref in the run")
    return row["payload"]


def _read(client: httpx.Client, url: str, headers: dict, deadline: float) -> tuple[int | None, dict | None]:
    """(status, record for the Akto conditions). The record is None when the response was not read in full."""
    left = deadline - time.monotonic()
    if left <= 0:
        return None, None
    try:
        with client.stream("GET", url, headers=headers, timeout=min(REQUEST_SECONDS, left)) as response:
            record = {"method": "GET", "url": urlsplit(url).path, "response_code": response.status_code,
                      "request_headers": {k.lower(): v for k, v in headers.items()}, "request_payload": "",
                      "response_headers": {k.lower(): v for k, v in response.headers.items()}}
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                return response.status_code, None
            body = bytearray()
            for chunk in response.iter_raw():
                if len(body) + len(chunk) > MAX_BODY or time.monotonic() >= deadline:
                    return response.status_code, None
                body.extend(chunk)
            record["response_payload"] = body.decode("utf-8", errors="replace")
            return response.status_code, record
    except httpx.HTTPError:
        return None, None


def _outcome(conditions, record: dict | None) -> Verdict:
    if record is None:
        return "inconclusive"
    matched = akto_adapter.evaluate(_conditions(conditions), record)
    return "fail" if matched is True else "pass" if matched is False else "inconclusive"


def execute(origin: str, api_path: str, plans: list[Plan]) -> dict:
    """Send the requests and judge each template. Returns base_status, results and requests sent."""
    host_root = "{0.scheme}://{0.netloc}".format(urlsplit(origin))
    headers = {"Accept": "*/*", "Accept-Encoding": "identity"}
    if authorization := _authorization():
        headers["Authorization"] = authorization
    deadline = time.monotonic() + MAX_SECONDS
    seen: dict[str, tuple[int | None, dict | None]] = {}
    with httpx.Client(follow_redirects=False, trust_env=False) as client:
        def read(path: str, rooted: bool = False):
            url = (host_root if rooted else origin) + path
            if url not in seen:
                seen[url] = _read(client, url, headers, deadline)
            return seen[url]

        base_status, base = read(api_path)
        out = []
        for plan in plans:
            doc = plan.template.doc
            result = {"template_id": plan.template.id, "name": plan.name, "category": plan.category, "requests": []}
            selected = akto_adapter.evaluate(_conditions(doc.get("api_selection_filters")), base) if base else None
            if selected is not True:
                result["verdict"] = "not_applicable" if selected is False else "inconclusive"
                out.append(result)
                continue
            for target in plan.targets:
                path = _request_path(api_path, target)
                _check_path(path)
                status, record = read(path, rooted=target[1])
                result["requests"].append({"path": path, "status_code": status,
                                           "outcome": _outcome(doc.get("validate"), record)})
            outcomes = {r["outcome"] for r in result["requests"]}
            result["verdict"] = "fail" if "fail" in outcomes else "inconclusive" if "inconclusive" in outcomes else "pass"
            out.append(result)
    return {"base_status": base_status, "results": out, "requests": len(seen)}


def _summary(items: list[dict]) -> dict:
    summary = {"fail": 0, "pass": 0, "not_applicable": 0, "inconclusive": 0}
    for item in items:
        summary[item["verdict"]] += 1
    return summary


def _stored(row: dict) -> DastRun:
    if row["result"] is not None:
        return DastRun.model_validate({**row["selection"], **row["result"], "state": "done", "created_at": row["created_at"]})
    stale = row["created_at"] < datetime.now(timezone.utc) - STALE_AGE
    return DastRun.model_validate({**row["selection"], "state": "interrupted" if stale else "running",
                               "created_at": row["created_at"]})


def get_run(run_id: UUID) -> DastRun:
    with db.connection() as conn:
        row = conn.execute("SELECT selection, result, created_at FROM ops.dast_run WHERE id = %s", (run_id,)).fetchone()
    if row is None:
        raise ProblemException(404, "No DAST run with this id")
    return _stored(row)


def list_runs(api_ref: str | None, limit: int) -> DastRuns:
    with db.connection() as conn:
        if api_ref is None:
            rows = conn.execute("SELECT selection, result, created_at FROM ops.dast_run "
                                "ORDER BY created_at DESC, id DESC LIMIT %s", (limit,)).fetchall()
        else:
            try:
                api_key = api_refs.decode(api_ref)
            except ValueError as e:
                raise ProblemException(422, str(e)) from None
            rows = conn.execute("SELECT selection, result, created_at FROM ops.dast_run WHERE api_key = %s "
                                "ORDER BY created_at DESC, id DESC LIMIT %s", (api_key, limit)).fetchall()
    return DastRuns(items=[_stored(row) for row in rows])


def run(body: DastRunInput) -> DastRun:
    origin = _origin(body.origin)
    if origin is None or origin not in allowed_origins():
        raise ProblemException(422, f"Send only to an address listed in {ORIGINS_ENV}.")
    if len(set(body.template_ids)) != len(body.template_ids):
        raise ProblemException(422, "template_ids lists a template twice.")
    plans = []
    for template_id in body.template_ids:
        plan = PLANS.get(template_id)
        if plan is None or plan.reason:
            raise ProblemException(422, f"{template_id}: not a template DAST can run.")
        plans.append(plan)
    with db.connection() as conn:
        api = _api(conn, body.run_id, body.api_ref)
    if api.get("http.request.method") != "GET":
        raise ProblemException(422, "DAST sends GET requests only; this API is " + str(api.get("http.request.method")))
    path = _fill(api["sade.path_template"], body.path_params)
    if 1 + sum(len(p.targets) for p in plans) > MAX_REQUESTS:
        raise ProblemException(422, f"These templates send more than {MAX_REQUESTS} requests. Select fewer.")
    run_id = body.request_id or uuid4()
    selection = {"id": str(run_id), "api_ref": body.api_ref, "service": api["sade.service"], "method": "GET",
                 "path_template": api["sade.path_template"], "path": path, "origin": origin,
                 "template_ids": body.template_ids}
    with db.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('sade.dast.admission'))")
        inserted = conn.execute("INSERT INTO ops.dast_run (id, api_key, origin, selection) VALUES (%s, %s, %s, %s) "
                                "ON CONFLICT DO NOTHING RETURNING id",
                                (run_id, api["sade.api_key"], origin, Jsonb(selection))).fetchone()
        if inserted:
            usage = conn.execute(
                "SELECT count(*) FILTER (WHERE created_at >= now() - interval '1 minute') AS recent, "
                "count(*) FILTER (WHERE result IS NULL AND created_at >= now() - %s) AS active "
                "FROM ops.dast_run WHERE origin = %s", (STALE_AGE, origin)).fetchone()
            if usage["active"] > 1 or usage["recent"] > RUNS_PER_MINUTE:
                raise ProblemException(429, f"One run at a time and {RUNS_PER_MINUTE} runs a minute per address.")
    if not inserted:
        previous = get_run(run_id)
        if previous.model_dump(include={"api_ref", "origin", "path"}) != {k: selection[k] for k in ("api_ref", "origin", "path")}:
            raise ProblemException(409, "This request_id belongs to another run.")
        return previous
    done = execute(origin, path, plans)
    result = {**done, "summary": _summary(done["results"]), "checked_at": datetime.now(timezone.utc).isoformat()}
    with db.connection() as conn:
        conn.execute("UPDATE ops.dast_run SET result = %s WHERE id = %s", (Jsonb(result), run_id))
        row = conn.execute("SELECT selection, result, created_at FROM ops.dast_run WHERE id = %s", (run_id,)).fetchone()
    return _stored(row)
