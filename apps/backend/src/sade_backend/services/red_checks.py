"""One explicitly selected, read-only access-policy contract against a registered QA fixture."""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from sade_backend import db
from sade_backend.problems import ProblemException

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Access = Literal["allow", "login_required", "forbidden"]
Verdict = Literal["match", "mismatch", "inconclusive"]
STALE_RUN_AGE = timedelta(minutes=2)
MAX_BODY = 32 * 1024
MAX_SECONDS = 8
RUNS_PER_MINUTE = 12
CATALOG_FILE = Path("/etc/sade/red-checks.json")
DEMO_ID = "local-orders"
_ephemeral_key = secrets.token_bytes(32)

EXPECTED = {
    "allow": "HTTP 200 · 지정한 테스트 데이터 반환",
    "login_required": "HTTP 401 · 로그인 필요, 테스트 데이터 없음",
    "forbidden": "HTTP 403 · 접근 거부, 테스트 데이터 없음",
}
OBSERVED = {
    "fixture_returned": "지정한 테스트 데이터가 반환됐어요.",
    "login_required": "서버가 로그인 필요 응답을 반환했고 테스트 데이터는 없었어요.",
    "forbidden": "서버가 접근 거부 응답을 반환했고 테스트 데이터는 없었어요.",
    "conflicting_evidence": "서버가 거부 상태와 함께 보호 대상 테스트 데이터를 반환했어요.",
    "unknown_response": "응답이 이 테스트에 등록한 상태와 본문 조건에 맞지 않아요.",
    "unreachable": "지정한 테스트 서비스의 응답을 확인하지 못했어요.",
    "credential_unavailable": "이 역할의 테스트 계정이 연결되지 않았어요.",
    "interrupted": "점검이 중단되어 응답을 확인할 수 없어요.",
}
EXPECTED_EN = {
    "allow": "HTTP 200 · Return the designated test data",
    "login_required": "HTTP 401 · Require sign-in and withhold the test data",
    "forbidden": "HTTP 403 · Deny access and withhold the test data",
}
OBSERVED_EN = {
    "fixture_returned": "The service returned the designated test data.",
    "login_required": "The service requested sign-in and withheld the test data.",
    "forbidden": "The service denied access and withheld the test data.",
    "conflicting_evidence": "The service returned the protected test data with a denial status.",
    "unknown_response": "The status or body did not match a registered response.",
    "unreachable": "The test service did not provide a complete response.",
    "credential_unavailable": "No usable test credential is configured for this role.",
    "interrupted": "The check was interrupted before its response was recorded.",
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunInput(StrictModel):
    environment_id: Identifier
    api_id: Identifier
    scenario_id: Identifier
    role_id: Identifier
    request_id: UUID | None = None


class Role(StrictModel):
    id: Identifier
    label: Label
    label_en: Label | None = None
    access: Access
    token_env: Annotated[str, StringConstraints(pattern=r"^SADE_RED_QA_[A-Z0-9_]{1,80}$")] | None = None


class Scenario(StrictModel):
    id: Identifier
    label: Label
    label_en: Label | None = None
    category: Literal["authentication", "authorization"]
    roles: list[Role] = Field(min_length=1, max_length=32)


class FixtureAPI(StrictModel):
    id: Identifier
    service: Label
    path: str = Field(pattern=r"^/[A-Za-z0-9/_{}.%~-]*$", max_length=256)
    request_path: str = Field(pattern=r"^/[A-Za-z0-9/_~-]*$", max_length=256)
    # A dedicated marker in the synthetic data positively identifies the fixture.
    marker_field: Identifier
    marker_value: Label
    # A denied response must match the test environment's exact small JSON error body.
    login_required_body: dict[str, str]
    forbidden_body: dict[str, str]
    scenarios: list[Scenario] = Field(min_length=1, max_length=24)

    @model_validator(mode="after")
    def validate_contract(self):
        if self.request_path.startswith("//") or self.path.startswith("//"):
            raise ValueError("Use a path relative to the test environment.")
        if not self.login_required_body or not self.forbidden_body:
            raise ValueError("A denial requires an explicit response contract.")
        for body in (self.login_required_body, self.forbidden_body):
            if self.marker_field in body:
                raise ValueError("The protected marker cannot occur in a denial contract.")
        _unique(self.scenarios)
        for scenario in self.scenarios:
            _unique(scenario.roles)
        return self


def _unique(items):
    if len(items) != len({item.id for item in items}):
        raise ValueError("Duplicate contract identifier.")


class Environment(StrictModel):
    id: Identifier
    label: Label
    label_en: Label | None = None
    origin: str
    apis: list[FixtureAPI] = Field(min_length=1, max_length=200)

    @field_validator("origin")
    @classmethod
    def local_qa_origin(cls, value):
        # The exact origin and endpoint come only from the operator's mounted file.
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or parsed.hostname not in
                {"127.0.0.1", "::1", "host.docker.internal"} or not parsed.port
                or parsed.path or parsed.query or parsed.fragment
                or parsed.username is not None or parsed.password is not None):
            raise ValueError("Use the local QA service origin and explicit port.")
        return value

    @model_validator(mode="after")
    def validate_apis(self):
        _unique(self.apis)
        return self


class Catalog(StrictModel):
    environments: list[Environment] = Field(max_length=25)


_GUEST = Role(id="guest", label="비로그인", label_en="Guest", access="login_required")
_MEMBER_A = Role(id="member-a", label="회원 A · 주문 소유자", label_en="Member A · Order owner", access="allow")
_MEMBER_B = Role(id="member-b", label="회원 B · 다른 회원", label_en="Member B · Other member", access="forbidden")
DEMO_API = FixtureAPI(
    id="get-order", service="orders-demo", path="/orders/{id}", request_path="/internal/red-fixture/orders/sample",
    marker_field="fixture_id", marker_value="sample-order-a", login_required_body={"error": "login_required"},
    forbidden_body={"error": "forbidden"}, scenarios=[
        Scenario(id="login", label="주문 조회 시 로그인 확인", label_en="Sign-in for order access",
                 category="authentication", roles=[_GUEST, _MEMBER_A]),
        Scenario(id="ownership", label="본인 주문만 조회", label_en="Access to own orders",
                 category="authorization", roles=[_MEMBER_A, _MEMBER_B]),
    ],
)
DEMO = Environment(id=DEMO_ID, label="로컬 주문 샘플", label_en="Local order sample",
                   origin="http://127.0.0.1:8000", apis=[DEMO_API])


def environments() -> list[Environment]:
    if not CATALOG_FILE.exists():
        return [DEMO]
    try:
        with CATALOG_FILE.open("rb") as stream:
            data = stream.read(256 * 1024 + 1)
        if len(data) > 256 * 1024:
            raise ValueError("Catalog is too large.")
        configured = Catalog.model_validate_json(data).environments
        items = [DEMO, *configured]
        _unique(items)
        return items
    except (OSError, ValueError) as exc:
        raise ProblemException(503, "등록된 테스트 환경 설정을 읽을 수 없어요.") from exc


def catalog() -> dict:
    return {"environments": [
        {"id": env.id, "label": env.label, "label_en": env.label_en or env.label, "apis": [
            {"id": api.id, "service": api.service, "method": "GET", "path": api.path, "scenarios": [
                {"id": case.id, "label": case.label, "label_en": case.label_en or case.label,
                 "category": case.category, "roles": [
                    {"id": role.id, "label": role.label, "label_en": role.label_en or role.label,
                     "expected": EXPECTED[role.access], "expected_en": EXPECTED_EN[role.access]}
                    for role in case.roles]}
                for case in api.scenarios]}
            for api in env.apis]}
        for env in environments()]}


def demo_token(role_id: str) -> str:
    key = os.environ.get("SADE_SECRET_KEY", "").encode() or _ephemeral_key
    return hmac.new(key, b"sade-red-orders-fixture-v1:" + role_id.encode(), hashlib.sha256).hexdigest()


def observe(api: FixtureAPI, status: int, content: bytes) -> str:
    try:
        data = json.loads(content)
    except (ValueError, UnicodeError, RecursionError):
        return "unknown_response"
    if not isinstance(data, dict):
        return "unknown_response"
    if data.get(api.marker_field) == api.marker_value:
        if status == 200:
            return "fixture_returned"
        if status in (401, 403):
            return "conflicting_evidence"
    if status == 401 and data == api.login_required_body:
        return "login_required"
    if status == 403 and data == api.forbidden_body:
        return "forbidden"
    return "unknown_response"


def read_once(env: Environment, api: FixtureAPI, role: Role) -> tuple[int | None, str]:
    token = None
    if env.id == DEMO_ID and role.id != "guest":
        token = demo_token(role.id)
    elif role.token_env:
        token = os.environ.get(role.token_env)
        if not token or not re.fullmatch(r"[!-~]{1,8192}", token):
            return None, "credential_unavailable"
    elif env.id != DEMO_ID and role.access != "login_required":
        return None, "credential_unavailable"
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = "Bearer " + token
    status = None
    started = time.monotonic()
    try:
        with httpx.Client(timeout=4, follow_redirects=False, trust_env=False) as client:
            with client.stream("GET", env.origin + api.request_path, headers=headers) as response:
                status = response.status_code
                media_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
                if (status not in (200, 401, 403)
                        or (media_type != "application/json" and not media_type.endswith("+json"))
                        or response.headers.get("content-encoding", "identity").lower() != "identity"):
                    return status, "unknown_response"
                payload = bytearray()
                for chunk in response.iter_raw():
                    if len(payload) + len(chunk) > MAX_BODY or time.monotonic() - started > MAX_SECONDS:
                        return status, "unknown_response"
                    payload.extend(chunk)
                return status, observe(api, status, payload)
    except httpx.HTTPError:
        return status, "unreachable"


def finish(summary: dict, status: int | None, observation: str) -> dict:
    access = summary["expected_access"]
    if observation == {"allow": "fixture_returned", "login_required": "login_required", "forbidden": "forbidden"}[access]:
        verdict = "match"
    elif observation == "conflicting_evidence" or observation == "fixture_returned":
        verdict = "mismatch"
    elif access == "allow" and observation == "forbidden":
        verdict = "mismatch"
    else:
        # An expired credential can look like a policy denial. Never claim an authorization pass from it.
        verdict = "inconclusive"
    return {**summary, "status_code": status, "observation": observation, "observed": OBSERVED[observation],
            "observed_en": OBSERVED_EN[observation], "verdict": verdict, "checked_at": datetime.now(timezone.utc).isoformat()}


def _stored_result(row: dict, cutoff: datetime) -> dict:
    if row["result"] is not None:
        return row["result"]
    if row["created_at"] < cutoff:
        result = finish(row["selection"], None, "interrupted")
        result["checked_at"] = row["created_at"].isoformat()
        return result
    raise ProblemException(409, "이 점검을 실행 중이에요.")


def get_run(run_id: UUID) -> dict:
    with db.connection() as conn:
        row = conn.execute("SELECT selection, result, created_at FROM ops.red_check_run WHERE id=%s", (run_id,)).fetchone()
    if not row:
        raise ProblemException(404, "점검 결과가 없어요.")
    return _stored_result(row, datetime.now(timezone.utc) - STALE_RUN_AGE)


def list_runs(limit: int, offset: int, verdict: Verdict | None, service: str | None,
              method: str | None, path: str | None) -> dict:
    cutoff = datetime.now(timezone.utc) - STALE_RUN_AGE
    criteria = "WHERE (result IS NOT NULL OR created_at < %s)"
    params = [cutoff]
    if verdict is not None:
        criteria += " AND COALESCE(result->>'verdict', 'inconclusive') = %s"
        params.append(verdict)
    fields = {key: value for key, value in (("service", service), ("method", method), ("path", path)) if value is not None}
    if fields:
        criteria += " AND selection @> %s"
        params.append(Jsonb(fields))
    with db.connection() as conn:
        # Count and page use the same snapshot even when a concurrent check finishes.
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        total = conn.execute("SELECT COUNT(*) AS n FROM ops.red_check_run " + criteria, params).fetchone()["n"]
        rows = conn.execute(
            "SELECT selection, result, created_at FROM ops.red_check_run " + criteria +
            " ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            [*params, limit, offset],
        ).fetchall()
    return {"items": [_stored_result(row, cutoff) for row in rows], "total": total}


def _select(items, identifier: str):
    for item in items:
        if item.id == identifier:
            return item
    raise ProblemException(422, "등록된 테스트 환경, API, 시나리오와 역할을 선택하세요.")


def run_check(body: RunInput) -> dict:
    env = _select(environments(), body.environment_id)
    api = _select(env.apis, body.api_id)
    case = _select(api.scenarios, body.scenario_id)
    role = _select(case.roles, body.role_id)
    run_id = body.request_id or uuid4()
    selection = body.model_dump(exclude={"request_id"})
    summary = {**selection, "id": str(run_id), "environment": env.label, "environment_en": env.label_en or env.label,
               "service": api.service, "method": "GET", "path": api.path, "scenario": case.label, "scenario_en": case.label_en or case.label,
               "role": role.label, "role_en": role.label_en or role.label, "expected_access": role.access,
               "expected": EXPECTED[role.access], "expected_en": EXPECTED_EN[role.access]}
    # Commit the reservation before the network read. A retried click can never dispatch it again.
    with db.connection() as conn:
        # Serialize admission across API processes, releasing the lock before the HTTP call.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('sade.red-check.admission'))")
        inserted = conn.execute(
            "INSERT INTO ops.red_check_run(id,selection) VALUES (%s,%s) ON CONFLICT DO NOTHING RETURNING id",
            (run_id, Jsonb(summary)),
        ).fetchone()
        if inserted:
            usage = conn.execute(
                """SELECT count(*) FILTER (WHERE created_at >= now() - interval '1 minute') AS recent,
                          count(*) FILTER (WHERE result IS NULL) AS active
                   FROM ops.red_check_run
                   WHERE selection->>'environment_id' = %s AND created_at >= now() - %s""",
                (env.id, STALE_RUN_AGE),
            ).fetchone()
            if usage["active"] > 1 or usage["recent"] > RUNS_PER_MINUTE:
                raise ProblemException(429, "이 환경은 한 번에 한 건, 1분에 12건까지 점검할 수 있어요.")
    if not inserted:
        previous = get_run(run_id)
        if any(previous[key] != value for key, value in selection.items()):
            raise ProblemException(409, "같은 실행 ID에 다른 점검이 등록되어 있어요.")
        return previous
    status, observation = read_once(env, api, role)
    result = finish(summary, status, observation)
    with db.connection() as conn:
        conn.execute("UPDATE ops.red_check_run SET result=%s WHERE id=%s", (Jsonb(result), run_id))
    return result
