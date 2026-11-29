"""Test runs: the selected DAST checks on many inventory APIs at once, in the background (the inventory's Run test).

The APIs are the ones picked in the inventory, or every API the inventory's current filters list. DAST sends GET
only, so other methods are counted and left out. Requests go to one QA address: the one chosen, else the address
SADE_DAST_TARGETS gives the APIs' host (`api.shop.com=http://qa-shop:8080,*=http://qa:8080`, `*` for APIs with no
known host). Within MAX_REQUESTS and MAX_SECONDS, highest priority first, a run sends:
- once: the checks that request fixed paths (scope `host`) and path suffixes (`api_probe`), at the QA address root,
  since a file left on the server answers on any path;
- per API: its GET, judged by the response checks (`passive`), and two checks from what the code declares:
  `SADE_CODE_AUTH` (the code requires sign-in: a GET without credentials must not answer 2xx) and
  `SADE_CODE_ANON_SENSITIVE` (the code allows no sign-in: a 2xx answer must not carry the response fields the code
  marks sensitive; field names are compared, values never kept).
Path parameters get a test value from the type the code gives them. Only status, path, verdict and field names are
stored (ops.dast_campaign).
"""

import json
import logging
import os
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from sade_backend import api_ref as api_refs, db
from sade_backend.problems import ProblemException
from sade_backend.services import akto_dast, results

log = logging.getLogger(__name__)

TARGETS_ENV = "SADE_DAST_TARGETS"
UNKNOWN_HOST = "*"
MAX_APIS = 2000
MAX_REQUESTS = 2000
MAX_SECONDS = 15 * 60
REQUESTS_PER_SECOND = 10
STALE_AGE = timedelta(minutes=3)       # a running test with no progress for this long was interrupted
GRADES = ("P1", "P2", "P3", "P4")
CODE_AUTH = "SADE_CODE_AUTH"
CODE_ANON = "SADE_CODE_ANON_SENSITIVE"
CODE_CATEGORY = "SADE Code Checks"
CODE_CHECKS = {
    CODE_AUTH: ("Sign-in required by code, open without credentials", "HIGH"),
    CODE_ANON: ("Sensitive response fields without sign-in", "HIGH"),
}
_DEFAULT_VALUE = {"int": "1", "num": "1", "bool": "true"}
_LIST_FILTERS = ("service", "method", "status", "source", "external", "exposure", "access_scope", "auth", "usage",
                 "label", "priority_grade", "priority_status", "kind")
FilterKey = Literal["service", "method", "status", "source", "external", "exposure", "access_scope", "auth", "usage",
                    "label", "priority_grade", "priority_status", "kind", "q", "sensitive", "scan_id",
                    "analysis_status", "gateway_bypass"]

Verdict = akto_dast.Verdict


# ---- the checks a test can pick -------------------------------------------------------------------------------

class Check(BaseModel):
    id: str
    name: str
    category: str
    severity: str
    scope: Literal["passive", "api_probe", "host", "code"]


def checks() -> list[Check]:
    """Every check a test run can execute: the runnable bundled templates and SADE's code checks."""
    out = [Check(id=p.template.id, name=p.name, category=p.category, severity=p.severity, scope=p.scope)
           for p in akto_dast.PLANS.values() if p.scope]
    out += [Check(id=i, name=n, category=CODE_CATEGORY, severity=s, scope="code") for i, (n, s) in CODE_CHECKS.items()]
    return out


# ---- where requests go ----------------------------------------------------------------------------------------

def qa_targets() -> dict[str, str]:
    """host → QA origin from SADE_DAST_TARGETS. Invalid entries are left out."""
    out = {}
    for entry in os.environ.get(TARGETS_ENV, "").split(","):
        host, sep, origin = entry.partition("=")
        host, normalized = host.strip().lower(), akto_dast._origin(origin)
        if sep and host and normalized:
            out[host] = normalized
    return out


def _hosts(payload: dict) -> list[str]:
    found = []
    for base in payload.get("sade.base_urls") or []:
        url = str(base.get("url") or "")
        host = (urlsplit(url).hostname if "://" in url else url.split("/")[0].split(":")[0]) or ""
        if host and host.lower() not in found:
            found.append(host.lower())
    return found or [UNKNOWN_HOST]


# ---- one test run ---------------------------------------------------------------------------------------------

class TestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = Field(
        None, description="Result run the APIs are read from. Default: latest completed run")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    api_refs: list[Annotated[str, StringConstraints(min_length=1, max_length=4000)]] | None = Field(
        None, max_length=MAX_APIS, description="The APIs picked in the inventory. Omit to test every API `filters` lists")
    filters: dict[FilterKey, Annotated[str, StringConstraints(max_length=2000)]] = Field(
        default_factory=dict, description="The inventory's filters, as GET /apis takes them")
    check_ids: list[Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,100}$")]] = Field(min_length=1, max_length=200)
    origin: Annotated[str, StringConstraints(min_length=1, max_length=2000)] | None = Field(
        None, description=f"QA address. Default: the one {TARGETS_ENV} gives the APIs' host")


class CheckResult(BaseModel):
    check_id: str
    name: str
    category: str
    severity: str | None = None
    verdict: Verdict
    note: str | None = None
    requests: list[akto_dast.DastRequest] = Field(default_factory=list)


class ApiResult(BaseModel):
    api_ref: str
    service: str
    path_template: str
    path: str
    priority_grade: str | None
    base_status: int | None
    findings: list[CheckResult] = Field(description="Checks that failed or could not be judged")


class TestRun(BaseModel):
    id: UUID
    name: str
    origin: str
    state: Literal["running", "done", "interrupted"]
    checks: int = Field(description="Checks selected")
    endpoints: int = Field(description="GET APIs to test")
    skipped: int = Field(description="Selected APIs left out: not GET, or a path that cannot be sent")
    done: int = Field(description="APIs tested so far")
    not_run: int = Field(description="APIs left out when the request or time budget ran out")
    requests: int
    issues: int = Field(description="Failed checks")
    host_findings: list[CheckResult] = Field(default_factory=list)
    apis: list[ApiResult] = Field(default_factory=list)
    created_at: datetime
    finished_at: datetime | None = None


class TestRuns(BaseModel):
    items: list[TestRun]
    issues: int = Field(description="Failed checks across these runs")


def _filters(values: dict[str, str]) -> results.ApiFilters:
    def split(key):
        return tuple(sorted({v.strip().upper() if key == "method" else v.strip()
                             for v in values.get(key, "").split(",") if v.strip()}))
    if set(split("kind")) - set(results.ROW_KINDS):
        raise ProblemException(422, "Unknown row kind in filters.")
    sensitive = values.get("sensitive")
    return results.ApiFilters(**{k: split(k) for k in _LIST_FILTERS}, q=values.get("q") or None,
                              sensitive=None if sensitive is None else sensitive == "true",
                              scan_id=values.get("scan_id") or None, analysis_status=values.get("analysis_status") or None,
                              gateway_bypass=True if values.get("gateway_bypass") == "true" else None)


def _rows(conn, run_id: str, body: TestInput) -> list[dict]:
    if body.api_refs is not None:
        try:
            keys = [api_refs.decode(r) for r in body.api_refs]
        except ValueError as e:
            raise ProblemException(422, str(e)) from None
        rows = conn.execute(f"SELECT payload, priority_grade, auth_summary FROM result.inventory "
                            f"WHERE run_id = %s AND api_key = ANY(%s) AND {results.LISTED_SQL}", (run_id, keys)).fetchall()
    else:
        where, params = results._api_where(run_id, _filters(body.filters))
        rows = conn.execute(f"SELECT payload, priority_grade, auth_summary FROM result.inventory WHERE {' AND '.join(where)} "
                            f"LIMIT {MAX_APIS + 1}", params).fetchall()
        if len(rows) > MAX_APIS:
            raise ProblemException(422, f"More than {MAX_APIS} APIs. Narrow the filters.")
    rank = {g: i for i, g in enumerate(GRADES)}
    return sorted(rows, key=lambda r: (rank.get(r["priority_grade"], len(GRADES)), r["payload"]["sade.service"],
                                       r["payload"]["sade.path_template"]))


def _path_values(payload: dict) -> dict[str, str]:
    types = {f.get("name"): f.get("type") for f in payload.get("sade.fields") or [] if f.get("part") == "path"}
    return {name: _DEFAULT_VALUE.get(types.get(name) or "", "1")
            for name in akto_dast._PARAM.findall(payload["sade.path_template"])}


def _sensitive_fields(payload: dict) -> list[str]:
    """Response field keys the code marks sensitive (`shipping.phone` → `phone`), compared with JSON keys."""
    out = set()
    for f in payload.get("sade.fields") or []:
        if f.get("direction") == "response" and (f.get("sensitive") or {}).get("labels"):
            key = str(f.get("name") or "").split(".")[-1].replace("[]", "")
            if key:
                out.add(key)
    return sorted(out)


def _plan(rows: list[dict], selected: set[str]) -> tuple[list[dict], int]:
    """The GET APIs to test with their path and code checks, and how many selected APIs were left out."""
    apis, skipped = [], 0
    for row in rows:
        payload = row["payload"]
        if payload.get("http.request.method") != "GET":
            skipped += 1
            continue
        try:
            path = akto_dast._fill(payload["sade.path_template"], _path_values(payload))
        except ProblemException:
            skipped += 1
            continue
        code = []
        if CODE_AUTH in selected and row["auth_summary"] in ("required", "mismatch"):
            code.append(CODE_AUTH)
        sensitive = _sensitive_fields(payload)
        if CODE_ANON in selected and row["auth_summary"] == "none" and sensitive:
            code.append(CODE_ANON)
        apis.append({"api_ref": api_refs.encode(payload["sade.api_key"]), "service": payload["sade.service"],
                     "path_template": payload["sade.path_template"], "path": path,
                     "priority_grade": row["priority_grade"], "code": code, "sensitive": sensitive,
                     "hosts": _hosts(payload)})
    return apis, skipped


def _host_path(target: tuple[str, bool]) -> str:
    """A once-per-run check's path at the QA address root: fixed paths as written, path suffixes after `/`."""
    value, rooted = target
    return value if rooted else "/" + value.lstrip("/")


def _result(check_id: str, verdict: Verdict, requests: list[dict], note: str | None = None) -> dict:
    if check_id in CODE_CHECKS:
        (name, severity), category = CODE_CHECKS[check_id], CODE_CATEGORY
    else:
        p = akto_dast.PLANS[check_id]
        name, severity, category = p.name, p.severity, p.category
    return {"check_id": check_id, "name": name, "category": category, "severity": severity, "verdict": verdict,
            "note": note, "requests": requests}


def _auth_verdict(status: int | None, headers: dict | None) -> tuple[Verdict, str | None]:
    if status is None:
        return "inconclusive", "No answer without credentials."
    if 200 <= status < 300:
        return "fail", f"HTTP {status} without credentials."
    if status in (401, 403) or (300 <= status < 400 and (headers or {}).get("location")):
        return "pass", None
    return "inconclusive", f"HTTP {status} without credentials."


def _keys(payload: str | None) -> set[str]:
    try:
        doc = json.loads(payload or "")
    except ValueError:
        return set()
    keys, stack = set(), [doc]
    while stack and len(keys) < 5000:
        node = stack.pop()
        if isinstance(node, dict):
            keys.update(str(k).lower() for k in node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return keys


class _Sender:
    """GETs within the run's budget, each URL and credential pair once, at most REQUESTS_PER_SECOND."""

    def __init__(self, client: httpx.Client, deadline: float):
        self.client, self.deadline, self.seen, self.last = client, deadline, {}, 0.0
        self.authorization = akto_dast._authorization()

    def get(self, url: str, *, credentials: bool = True):
        key = (url, credentials and self.authorization is not None)
        if key not in self.seen:
            wait = self.last + 1 / REQUESTS_PER_SECOND - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.last = time.monotonic()
            headers = {"Accept": "*/*", "Accept-Encoding": "identity"}
            if key[1]:
                headers["Authorization"] = self.authorization
            self.seen[key] = akto_dast._read(self.client, url, headers, self.deadline)
        return self.seen[key]

    @property
    def spent(self) -> bool:
        return time.monotonic() >= self.deadline or len(self.seen) >= MAX_REQUESTS - 2


def _test_api(send: _Sender, origin: str, api: dict, passive: list[akto_dast.Plan]) -> dict:
    url = origin + api["path"]
    status, base, note = send.get(url)
    found = []
    for p in passive:
        doc = p.template.doc
        selected = akto_dast.akto_adapter.evaluate(akto_dast._conditions(doc.get("api_selection_filters")), base) if base else None
        if selected is False:
            continue
        if selected is None:
            found.append(_result(p.template.id, "inconclusive", [], akto_dast._BODY_NOTES.get(note or "unreadable")))
            continue
        outcome = akto_dast._outcome(doc.get("validate"), base)
        if outcome != "pass":
            found.append(_result(p.template.id, outcome, [{"path": api["path"], "status_code": status, "outcome": outcome}]))
    if api["code"]:
        anon_status, anon, _ = send.get(url, credentials=False)
        request = {"path": api["path"], "status_code": anon_status}
        if CODE_AUTH in api["code"]:
            verdict, why = _auth_verdict(anon_status, (anon or {}).get("response_headers"))
            if verdict != "pass":
                found.append(_result(CODE_AUTH, verdict, [{**request, "outcome": verdict}], why))
        if CODE_ANON in api["code"] and anon_status is not None and 200 <= anon_status < 300:
            leaked = sorted({f.lower() for f in api["sensitive"]} & _keys((anon or {}).get("response_payload")))
            if leaked:
                found.append(_result(CODE_ANON, "fail", [{**request, "outcome": "fail"}], ", ".join(leaked)))
    return {k: api[k] for k in ("api_ref", "service", "path_template", "path", "priority_grade")} | {
        "base_status": status, "findings": found}


def _test_host(send: _Sender, origin: str, plans: list[akto_dast.Plan]) -> list[dict]:
    root = "{0.scheme}://{0.netloc}".format(urlsplit(origin))
    found = []
    for p in plans:
        requests = []
        for target in p.targets:
            path = _host_path(target)
            akto_dast._check_path(path)
            status, record, _ = send.get((root if target[1] else origin) + path)
            requests.append({"path": path, "status_code": status,
                             "outcome": akto_dast._outcome(p.template.doc.get("validate"), record)})
        outcomes = {r["outcome"] for r in requests}
        if outcomes & {"fail", "inconclusive"}:
            found.append(_result(p.template.id, "fail" if "fail" in outcomes else "inconclusive",
                                 [r for r in requests if r["outcome"] != "pass"]))
    return found


def _save(test_id: UUID, progress: dict, result: dict | None = None, state: str = "running") -> None:
    with db.connection() as conn:
        conn.execute("UPDATE ops.dast_campaign SET progress = %s, result = COALESCE(%s, result), state = %s, "
                     "updated_at = now() WHERE id = %s",
                     (Jsonb(progress), Jsonb(result) if result is not None else None, state, test_id))


def _execute(test_id: UUID, origin: str, apis: list[dict], check_ids: list[str], progress: dict) -> None:
    plans = [akto_dast.PLANS[i] for i in check_ids if i in akto_dast.PLANS]
    result = {"host_findings": [], "apis": []}
    try:
        with httpx.Client(follow_redirects=False, trust_env=False) as client:
            send = _Sender(client, time.monotonic() + MAX_SECONDS)
            result["host_findings"] = _test_host(send, origin, [p for p in plans if p.scope in ("host", "api_probe")])
            passive = [p for p in plans if p.scope == "passive"]
            for i, api in enumerate(apis):
                if send.spent:
                    progress["not_run"] = len(apis) - i
                    break
                result["apis"].append(_test_api(send, origin, api, passive))
                progress.update(done=i + 1, requests=len(send.seen))
                if i % 5 == 4:
                    _save(test_id, progress, result)
            progress["requests"] = len(send.seen)
        _save(test_id, progress, result, "done")
    except Exception:
        log.exception("DAST test %s stopped", test_id)
        _save(test_id, progress, result, "interrupted")


def _spawn(fn, *args) -> None:
    threading.Thread(target=fn, args=args, daemon=True, name="dast-test").start()


def start(body: TestInput) -> TestRun:
    selected = set(body.check_ids)
    if unknown := sorted(selected - {c.id for c in checks()}):
        raise ProblemException(422, "Not a check DAST can run: " + ", ".join(unknown))
    with db.connection() as conn:
        try:
            run = results.resolve_run(conn, body.run_id)
        except results.RunNotFound:
            raise ProblemException(404, "No completed run with this run_id") from None
        if run is None:
            raise ProblemException(404, "No completed run yet")
        apis, skipped = _plan(_rows(conn, run.run_id, body), selected)
    if not apis:
        raise ProblemException(422, "No GET API to test in this selection.")
    if body.origin is not None:
        origin = akto_dast._origin(body.origin)
        if origin is None or origin not in akto_dast.allowed_origins():
            raise ProblemException(422, "Send only to an allowed QA address.")
    else:
        targets = qa_targets()
        hosts = Counter(h for a in apis for h in a["hosts"] if h in targets)
        if not hosts:
            raise ProblemException(422, f"No QA address for these APIs' hosts. Set {TARGETS_ENV} or choose one.")
        origin = targets[hosts.most_common(1)[0][0]]
    test_id = uuid4()
    check_ids = [c.id for c in checks() if c.id in selected]
    selection = {"name": body.name, "origin": origin, "checks": len(check_ids), "run_id": run.run_id}
    progress = {"endpoints": len(apis), "skipped": skipped, "done": 0, "requests": 0, "not_run": 0}
    with db.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('sade.dast.test'))")
        if conn.execute("SELECT 1 FROM ops.dast_campaign WHERE origin = %s AND state = 'running' "
                        "AND updated_at >= now() - %s", (origin, STALE_AGE)).fetchone():
            raise ProblemException(429, "A test is already running against this QA address.")
        conn.execute("INSERT INTO ops.dast_campaign (id, origin, selection, progress, state) "
                     "VALUES (%s, %s, %s, %s, 'running')", (test_id, origin, Jsonb(selection), Jsonb(progress)))
    _spawn(_execute, test_id, origin, apis, check_ids, dict(progress))
    return get(test_id)


def _stored(row: dict, *, detail: bool = True) -> TestRun:
    selection, progress, result = row["selection"], row["progress"] or {}, row["result"] or {}
    state = row["state"]
    if state == "running" and row["updated_at"] < datetime.now(timezone.utc) - STALE_AGE:
        state = "interrupted"
    host, apis = result.get("host_findings") or [], result.get("apis") or []
    issues = sum(f["verdict"] == "fail" for f in host) + sum(f["verdict"] == "fail" for a in apis for f in a["findings"])
    return TestRun(id=row["id"], name=selection["name"], origin=selection["origin"], state=state,
                   checks=selection["checks"], endpoints=progress.get("endpoints", 0),
                   skipped=progress.get("skipped", 0), done=progress.get("done", 0),
                   not_run=progress.get("not_run", 0), requests=progress.get("requests", 0), issues=issues,
                   host_findings=host if detail else [], apis=apis if detail else [],
                   created_at=row["created_at"], finished_at=row["updated_at"] if state != "running" else None)


def get(test_id: UUID) -> TestRun:
    with db.connection() as conn:
        row = conn.execute("SELECT id, selection, progress, result, state, created_at, updated_at "
                           "FROM ops.dast_campaign WHERE id = %s", (test_id,)).fetchone()
    if row is None:
        raise ProblemException(404, "No test run with this id")
    return _stored(row)


def list_runs(limit: int) -> TestRuns:
    with db.connection() as conn:
        rows = conn.execute("SELECT id, selection, progress, result, state, created_at, updated_at "
                            "FROM ops.dast_campaign ORDER BY created_at DESC LIMIT %s", (limit,)).fetchall()
    items = [_stored(r, detail=False) for r in rows]
    return TestRuns(items=items, issues=sum(i.issues for i in items))
