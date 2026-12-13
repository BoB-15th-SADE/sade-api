"""Framework checks judged from SADE's own facts, with no model call.

data/framework_checks.json holds the 103 checks of the 41 framework controls (unit, sources, applies-to and, for 40,
a copy-ready remediation text). The rules in RULE_FUNCS decide a few of them per API from the mapping result, through
the table in data/finding_rules.json; every other check is shown with why SADE does not decide it. Evidence text holds names, counts and times only, never a logged value.
"""
import json
import re
from collections.abc import Callable
from datetime import UTC
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from uuid import UUID

import psycopg
from sade_common.fields import openapi_operations
from sade_common.tables.code_sensitive import digest

from sade_backend import api_ref as api_refs
from sade_backend.models import ApiDetail
from sade_backend.services import log_daily
from sade_backend.services.results import HISTORY_SQL, LISTED_SQL

CATALOG = json.loads((Path(__file__).parent.parent / "data" / "framework_checks.json").read_text(encoding="utf-8"))

LABELS = {
    "name": "이름", "email": "이메일", "phone": "전화번호", "address": "주소", "rrn": "주민등록번호",
    "foreign_id": "외국인등록번호", "ci": "연계정보(CI)", "di": "중복가입확인정보(DI)", "driver_license": "운전면허번호",
    "passport": "여권번호", "birth_date": "생년월일", "account_number": "계좌번호", "card_number": "카드번호",
    "password": "비밀번호", "access_token": "액세스 토큰", "refresh_token": "리프레시 토큰", "api_key": "API 키",
    "session_cookie": "세션 쿠키", "secret": "비밀값",
    # Older names of the same types (fixtures and rows written before the label ids settled)
    "card_no": "카드번호", "phone_no": "전화번호", "account_no": "계좌번호", "resident_no": "주민등록번호",
}
CREDENTIALS = {"password", "access_token", "refresh_token", "api_key", "session_cookie", "secret"}
# Test, debug and documentation paths that should not be open in production (3.3.3). A narrow name heuristic.
DEBUG_PATH = re.compile(r"/(actuator|debug|test|tests|swagger-ui|swagger|api-docs|v3/api-docs|h2-console|\.git|phpinfo)(/|$)",
                        re.IGNORECASE)
HEALTH_PROBE = re.compile(r"/actuator/health(/(liveness|readiness))?/?$", re.IGNORECASE)

# One API's outcome for one check: None = the check does not apply to this API.
Outcome = tuple[str, str] | None
Rule = Callable[[ApiDetail, dict], Outcome]


def _norm(names) -> set[str]:
    """Label ids are lower case (sade_common.sensitive); older data has them upper case."""
    return {n.lower() for n in names}


def _labels(names) -> str:
    return ", ".join(dict.fromkeys(LABELS.get(n.lower(), n) for n in names))


def _fields(api: ApiDetail, *, direction: str | None = None, labels: set[str] | None = None,
            source: str | None = None) -> list[str]:
    out = []
    for f in api.fields:
        found = _norm(f.sensitive.labels) & labels if labels is not None else _norm(f.sensitive.labels)
        if not found or (direction and f.direction != direction) or (source and not getattr(f.sensitive_from, source)):
            continue
        out.append(f"{f.name}({_labels(sorted(found))})")
    return list(dict.fromkeys(out))


def _short(items: list[str], limit: int = 5) -> str:
    return ", ".join(items[:limit]) + (f" 외 {len(items) - limit}건" if len(items) > limit else "")


def _when(value, *, timespec="minutes") -> str:
    if value is None:
        return "기록 없음"
    return value.astimezone(UTC).isoformat(sep=" ", timespec=timespec).removesuffix("+00:00") + " UTC"


def r_importance(api, ctx):                                            # 3.1.1-1
    if api.priority.grade:
        return "pass", f"관리 우선순위 {api.priority.grade}로 평가됨"
    missing = len(api.priority.missing_inputs)
    if missing:
        # The rules had too little evidence to grade it; nobody skipped the assessment, so it is not a failure.
        return "unknown", f"판단 근거 {missing}건이 부족해 중요도를 매길 수 없음"
    return "fail", "중요도 미산정"


def r_owner(api, ctx):                                                 # 3.1.3-1
    if api.owner_assignment.owners:
        return "pass", "지정 담당자: " + ", ".join(api.owner_assignment.owners)
    candidates = [c.handle for c in api.code.owner_candidates] if api.code else []
    return "fail", ("담당자 미지정 (CODEOWNERS 후보: " + ", ".join(dict.fromkeys(candidates)) + ")") if candidates else "담당자 미지정 (후보 없음)"


def r_spec(api, ctx):                                                  # 3.2.1-1
    if api.sources.spec:
        return "pass", "명세 등록됨"
    found = "코드" if api.sources.code else "로그"
    if not ctx["spec_connected"]:
        return "unknown", "명세 미연동으로 판정 불가"
    return "fail", f"명세 미등록 ({found}에서 확인)"


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _production_server(servers):
    for server in servers:
        if not isinstance(server, dict):
            continue
        environment = _text(server.get("x-environment") or server.get("description")).casefold()
        if environment not in {"prod", "production", "production server", "운영", "운영 서버", "운영 환경"}:
            continue
        try:
            address = urlsplit(_text(server.get("url")))
        except ValueError:
            continue
        if address.scheme in {"https", "http"} and address.hostname and "{" not in address.netloc:
            return True
    return False


def r_spec_metadata(api, ctx):                                        # 3.2.1-3
    reference = next((e for e in api.priority.evidence if e.code == "SPEC_EFFECTIVE_SECURITY"
                      and e.source == "spec" and e.input_ref and e.pointer), None)
    specs = ctx.get("specs", {})
    if not api.sources.spec or reference is None or reference.input_ref not in specs:
        return "unknown", "선택한 분석에 연결된 원본 명세를 확인할 수 없습니다."
    document, operations = specs[reference.input_ref]
    pointer = reference.pointer.split("/")
    if len(pointer) != 4 or pointer[:2] != ["", "paths"]:
        return "unknown", "원본 명세에서 이 API의 위치를 확인할 수 없습니다."
    path = pointer[2].replace("~1", "/").replace("~0", "~")
    operation = operations.get((path, pointer[3].upper()))
    if operation is None:
        return "unknown", "원본 명세에서 이 API의 위치를 확인할 수 없습니다."
    info = document.get("info") or {}
    missing = [label for value, label in (
        (info.get("version"), "버전(info.version)"),
        ((info.get("contact") or {}).get("name"), "담당자 또는 팀(info.contact.name)"),
    ) if not _text(value)]
    if missing:
        return "fail", f"명세에 빠진 정보: {', '.join(missing)}"
    path_item = document["paths"][path]
    if "$ref" in path_item and "servers" not in operation and "servers" not in path_item:
        return "unknown", "경로가 참조하는 명세의 운영 서버를 확인할 수 없습니다."
    servers = operation.get("servers", path_item.get("servers", document.get("servers"))) or []
    if not _production_server(servers):
        return "unknown", "명세에서 운영으로 명시된 서버 주소를 확인할 수 없습니다."
    return "pass", "명세에 운영 서버, 버전과 담당자 또는 팀이 기록돼 있습니다."


def r_spec_matches(api, ctx):                                          # 3.2.2-1
    if api.sources.code and not api.sources.spec and not ctx["spec_connected"]:
        return "unknown", "명세 미연동으로 판정 불가"
    if not (api.sources.code and api.sources.spec):
        return None
    if api.mismatch is None:
        return "unknown", "코드와 명세 비교 불가"
    if not api.mismatch:
        return "pass", "코드와 명세 필드 일치"
    kinds = {"not_in_spec": "명세 누락", "not_in_code": "코드 누락", "not_in_log": "로그 미확인", "type_differs": "타입 불일치"}
    return "fail", _short([f"{m.name}({kinds[m.kind]})" for m in api.mismatch])


def r_inventory_reflects_logs(_api, ctx):                              # 3.2.3-1
    log_keys = ctx.get("log_keys")
    if log_keys is None:
        return "unknown", "선택한 분석의 원본 로그 집계가 없어 API 목록과 대조할 수 없습니다."
    if not log_keys:
        return None
    covered = ctx["inventory_log_keys"] | ctx["direct_log_keys"]
    missing = log_keys - covered
    summary = f"관측 경로 {len(log_keys)}개 중 {len(log_keys) - len(missing)}개 반영"
    if ctx["services_without_logs"]:
        summary += f" (로그가 없는 서비스 {ctx['services_without_logs']}개는 대조 범위에서 제외)"
    if not missing:
        return "pass", summary
    if not ctx["log_mapping_recorded"]:
        return "unknown", f"{summary}. 기존 분석에서 매핑 근거가 없는 {len(missing)}개는 확인이 필요합니다."
    return "fail", f"{summary}, 미반영 {len(missing)}개"


def r_first_found(api, ctx):                                           # 3.2.4-1
    if api.history.first_found_at is None:
        return "unknown", "저장된 최초 발견 시각이 없습니다."
    return "pass", f"최초 발견 시각 {_when(api.history.first_found_at)}"


def r_last_called(api, ctx):                                           # 3.2.4-2
    if api.usage.reason == "no_logs_for_service":
        return "unknown", "선택한 분석에 이 서비스의 로그가 없습니다."
    if api.usage.reason == "undetermined":
        return "unknown", "같은 서비스 이름의 저장소 여러 곳이 이 API를 선언해 로그로는 어느 쪽 호출인지 알 수 없습니다."
    if api.usage.reason == "not_called" and api.usage.calls == 0:
        return None
    observed = api.usage.last_seen
    if not api.usage.calls or observed is None:
        return "unknown", "선택한 분석에서 마지막 호출의 관측 시각을 확인할 수 없습니다."
    # A legacy API without a stored row can show last_seen as its display fallback.
    # first_found_at is required on persisted rows and absent in that fallback.
    if api.history.first_found_at is None:
        return "unknown", f"저장된 API 이력이 없습니다. 선택한 분석의 마지막 호출: {_when(observed)}"
    recorded = api.history.last_called_at
    if recorded is None or recorded < observed:
        return "fail", (f"선택한 분석의 마지막 호출: {_when(observed, timespec='auto')}, "
                        f"저장된 마지막 호출: {_when(recorded, timespec='auto')}")
    return "pass", f"저장된 마지막 호출 시각 {_when(recorded)}"


AMBIGUOUS = object()


def _daily_periods(api, ctx):
    """Daily records are kept per log writer. A gateway access log names the gateway as its writer and the
    service it forwarded to as the API's service, so its records are read through the gateway's name."""
    counts = ctx.get("period_counts", {})
    if api.api_key in counts:
        return counts[api.api_key]
    path = api.api_key.split(":", 2)[2]
    keys = [f"{writer}:{api.method}:{path}" for writer in sorted(ctx.get("log_writers", {}).get(api.service, ()))]
    keys = [key for key in keys if key in counts]
    if any(key in ctx.get("shared_writer_keys", ()) for key in keys) or len(keys) > 1:
        return AMBIGUOUS
    return counts[keys[0]] if keys else None


def r_period_calls(api, ctx):                                          # 3.2.4-3
    if api.usage.reason == "not_called" and api.usage.calls == 0:
        return None
    if api.usage.reason == "no_logs_for_service":
        return "unknown", "선택한 분석에 이 서비스의 로그가 없습니다."
    if not api.usage.calls or ctx.get("source_call_counts", {}).get(api.api_key) != api.usage.calls:
        return "unknown", "선택한 분석의 호출을 일별 집계 경로와 직접 대조할 수 없습니다."
    periods = _daily_periods(api, ctx)
    if periods is AMBIGUOUS:
        return "unknown", "게이트웨이의 일별 집계를 이 API 하나의 호출로 나눌 수 없습니다."
    if not periods:
        return "unknown", "선택한 분석 기간에 대조할 일별 집계가 없습니다."
    expected = api.usage.calls
    daily = sum(periods["day"].values())
    if any(sum(periods[period].values()) != expected for period in ("day", "week", "month")):
        return "unknown", f"선택한 분석의 호출 {expected}건과 일별 집계 {daily}건의 범위가 일치하지 않습니다."
    return "pass", f"일 {len(periods['day'])}개, 주 {len(periods['week'])}개, 월 {len(periods['month'])}개 구간에 {expected}건이 반영돼 있습니다."


def r_shadow(api, ctx):                                                # 3.2.5-1
    scopes = [s.environment for s in api.deployment_evidence if s.shadow is True and s.environment]
    if scopes:
        return "fail", f"공식 명세에서 누락된 배포 환경: {', '.join(scopes)}"
    if api.state.value == "shadow":
        return "fail", f"서비스 로그에 {api.usage.calls}건이 관측됐고 명세에서 해당 API를 찾지 못했습니다."
    if api.status in ("shadow", "not_in_spec") and api.state.scope_status != "assessed":
        return "unknown", "해당 배포와 공식 명세의 적용 범위를 확인해야 합니다."
    return None


def r_unused(api, ctx):                                                # 3.2.9-2
    unused = [s.environment for s in api.deployment_evidence if s.zombie is True and s.environment]
    if unused:
        return "fail", f"충분한 관측 기간 동안 호출이 없는 배포 환경: {', '.join(unused)}"
    if api.state.value == "zombie":
        return "fail", "서비스 로그 관측 기간에 이 API의 호출이 없습니다. 현재 사용 여부를 확인하세요."
    if api.usage.reason == "no_logs_for_service":
        return None
    if api.usage.reason == "undetermined":
        return "unknown", "같은 서비스 이름의 저장소 여러 곳이 이 API를 선언해 로그로는 사용 여부를 알 수 없습니다."
    if api.usage.reason == "route_not_found":
        return "unknown", f"관측된 {api.usage.calls}건이 모두 404 또는 405 응답입니다. 명세 경로의 사용 여부를 확인하세요."
    if api.usage.reason in ("not_called", "gateway_not_called", "gateway_scope_incomplete"):
        return "unknown", "배포 환경과 관측 기간의 수집 범위를 확인해야 합니다."
    return "pass", f"최근 호출 {_when(api.usage.last_seen)}"


def r_bypass(api, ctx):                                                # 3.3.2-3
    # Without a logged call there is nothing that went through or around the gateway.
    if api.gateway_bypass is None or not api.usage.calls:
        return None
    if api.gateway_bypass:
        return "fail", f"게이트웨이 우회 호출 확인 (전체 호출 {api.usage.calls}건)"
    return "pass", "전체 호출이 게이트웨이 경유"


def r_debug_path(api, ctx):                                            # 3.3.3-1
    # Spring Boot's health probe is the one actuator endpoint exposed on the web by default, for load balancers;
    # it returns only UP/DOWN unless details are switched on, so it is not a debug path.
    if not DEBUG_PATH.search(api.path_template) or HEALTH_PROBE.search(api.path_template):
        return None
    if api.external == "public":
        return "fail", f"외부 접근 가능 경로: {api.path_template}"
    if api.external == "none":
        return "pass", "외부 호출 이력 없음"
    return "unknown", "외부 노출 여부 확인 불가"


def r_auth_defined(api, ctx):                                          # 3.4.1-1
    if not api.sources.spec:
        return "unknown", "API의 명세를 연결해야 인증 방식을 확인할 수 있습니다."
    # The mapper resolves operation overrides, inherited security, and empty alternatives.
    spec_security = next((e for e in api.priority.evidence
                          if e.source == "spec" and e.code == "SPEC_EFFECTIVE_SECURITY"), None)
    if spec_security is None:
        return "unknown", "이 분석에 명세의 인증 요구 확인 결과가 없습니다."
    if api.sources.code and api.priority.signals.H is True:
        return "fail", "인증 요구 여부가 코드와 명세에서 불일치합니다."
    if spec_security.value is True:
        return "unknown", "명세가 익명 접근을 허용합니다. 인증 예외 사유를 확인해야 합니다."
    if spec_security.value is False:
        return "pass", "명세에 적용되는 인증 방식이 정의돼 있습니다."
    if api.access.auth.spec == "not_declared":
        # A spec without security is a documentation gap, judged by spec_security; there is nothing to compare here.
        return "unknown", "명세에 인증 방식이 없어 코드와 비교할 수 없습니다."
    return "unknown", "명세에 선언된 인증 방식을 확인할 수 없습니다."


def r_spec_security(api, ctx):                                         # 3.2.1-3
    if not api.sources.spec:
        return None
    if api.access.auth.spec == "not_declared":
        return "fail", "명세에 이 API의 인증 방식(security)이 적혀 있지 않습니다."
    return "pass", "명세에 인증 방식이 적혀 있습니다."


def r_server_auth(api, ctx):                                           # 3.4.3-1
    if not (api.sources.code and api.sensitive_labels):
        return None
    where = f"{api.code.file}:{api.code.line}에" if api.code and api.code.file else "코드에"
    state = api.access.auth.code
    if state == "declared":
        return "pass", "코드 인증 정의 확인"
    if state == "not_declared":
        return "fail", f"{where} 인증 정의 없음 (처리 정보: {_labels(api.sensitive_labels)})"
    return "unknown", "코드 인증 정의 확인 불가"


def r_sensitive(api, ctx):                                             # 3.5.1-1
    declared = {source: label for source, label in (("code", "코드"), ("spec", "명세"))
                if getattr(api.sources, source)}
    if not declared:
        return "unknown", "코드나 명세를 연결해야 요청, 응답 필드 분석 범위를 확인할 수 있습니다."

    found = _fields(api)
    evidence = f" 확인된 중요 필드: {_short(found)}" if found else ""
    incomplete = []
    for source, label in declared.items():
        coverage = api.sensitive_analysis.get(source)
        if (coverage is None or coverage.status != "completed" or coverage.declaration_variants
                or coverage.unresolved_declarations or coverage.apis_unprocessed):
            incomplete.append(label)
    if incomplete:
        return "unknown", f"필드 분석 완료를 확인할 수 없는 자료: {', '.join(incomplete)}.{evidence}"

    field_labels = _norm(label for field in api.fields for label in field.sensitive.labels)
    unlocated = _norm(api.sensitive_labels) - field_labels
    if unlocated:
        return "unknown", f"필드 위치가 확인되지 않은 중요정보: {_labels(sorted(unlocated))}.{evidence}"
    return "pass", f"연결된 {', '.join(declared.values())}의 필드 분석이 완료됐습니다.{evidence}"


def r_sensitive_records(api, ctx):                                     # 3.5.1-2
    status, evidence = r_sensitive(api, ctx)
    if status != "pass":
        return status, evidence
    classified = [field for field in api.fields if field.sensitive.labels]
    if not classified:
        return None
    missing = [field.name for field in classified if not field.field_path and field.name != "$"]
    if missing:
        return "fail", f"필드 경로가 비어 있습니다: {_short(missing)}"
    return "pass", f"중요 필드 {len(classified)}개가 API의 필드 경로별로 기록돼 있습니다."


def r_public_response(api, ctx):                                       # 3.5.2-2
    if api.external != "public":
        return None
    found = _fields(api, direction="response")
    if found:
        return "fail", _short(found)
    if any(f.direction == "response" for f in api.fields):
        return "pass", "응답 중요 필드 미검출"
    return "unknown", "응답 필드 정보 없음"


def r_plain_http(api, ctx):                                            # 3.5.4-1
    if api.external != "public":
        return None
    if not api.base_urls:
        return "unknown", "외부 호출은 확인됐지만 접속 주소의 프로토콜(http, https) 정보가 없습니다."
    plain = [b.url for b in api.base_urls if b.url.startswith("http://")]
    if plain:
        return "fail", _short(plain, 3)
    if all(b.url.startswith("https://") for b in api.base_urls):
        return "pass", "HTTPS만 사용"
    return "unknown", "프로토콜 확인 불가"


def r_rrn(api, ctx):                                                   # 3.5.7-2
    found = _fields(api, direction="request", labels={"rrn"})
    return ("fail", _short(found)) if found else None


def r_log_credentials(api, ctx):                                       # 3.6.1-3
    if not api.sources.log:
        return None
    # Log labels are added to the API, not to a field (mapping_rules.md 6장): a credential label that no field
    # carries came from the logs. One a field also carries may or may not have been in the logs.
    credentials = _norm(api.sensitive_labels) & CREDENTIALS
    in_fields = set().union(*(_norm(f.sensitive.labels) for f in api.fields)) if api.fields else set()
    from_log = credentials - in_fields
    if from_log:
        return "fail", "로그에서 인증정보 검출: " + _labels(sorted(from_log))
    if not credentials:
        return "pass", "로그 인증정보 미검출"
    return "unknown", "필드와 로그 구분 불가 (인증정보 필드 존재)"


# The rule functions by their own ids. data/finding_rules.json ties each rule to framework checks and outside
# standards, so a renumbered framework changes that table, not the rules.
RULE_FUNCS: dict[str, Rule] = {
    "importance": r_importance, "owner": r_owner, "spec": r_spec, "spec_metadata": r_spec_metadata, "spec_security": r_spec_security,
    "spec_matches": r_spec_matches, "inventory_reflects_logs": r_inventory_reflects_logs,
    "first_found": r_first_found, "last_called": r_last_called, "period_calls": r_period_calls, "shadow": r_shadow,
    "unused": r_unused, "bypass": r_bypass, "debug_path": r_debug_path, "auth_defined": r_auth_defined,
    "server_auth": r_server_auth, "sensitive": r_sensitive, "sensitive_records": r_sensitive_records,
    "public_response": r_public_response, "plain_http": r_plain_http, "rrn": r_rrn, "log_credentials": r_log_credentials,
}
FINDING_RULES = json.loads((Path(__file__).parent.parent / "data" / "finding_rules.json").read_text(encoding="utf-8"))
RULE_META = {r["id"]: r for r in FINDING_RULES["rules"]}
# Check id -> the ids of the rules that judge it.
RULES: dict[str, list[str]] = {}
for _rule in FINDING_RULES["rules"]:
    for _check in _rule["checks"]:
        RULES.setdefault(_check, []).append(_rule["id"])
EVIDENCE_SCOPE = {
    "3.2.1-3": "선택한 명세의 운영 서버 표시, info.version, info.contact.name을 확인합니다. 실제 배포 버전과의 일치는 별도로 확인합니다.",
    "3.2.4-1": "SADE가 코드, 명세, 로그에서 API를 처음 발견해 이력에 저장한 시각을 확인합니다. 최초 호출 시각은 별도 기록입니다.",
    "3.2.4-2": "선택한 분석의 마지막 호출 시각이 누적 이력에 반영됐는지 확인합니다. 수집 기간에 호출이 없는 API는 갱신 대상에서 제외합니다.",
    "3.2.4-3": "저장된 일별 집계로 주, 월 호출 수를 계산해 선택한 분석과 대조합니다. 경로와 호출 범위를 일치시킬 수 없는 경우는 증적 부족으로 표시합니다.",
    "3.4.1-1": "연결된 명세의 인증 요구와 확인된 코드 선언의 불일치를 점검합니다. 호출자 범위와 인증 예외 사유는 회사 기준으로 확인합니다.",
    "3.5.1-1": "연결된 코드, 명세의 필드 분석 범위를 점검합니다. 실제 요청, 응답 전체와 사내 중요정보 분류 기준은 별도로 확인합니다.",
    "3.5.1-2": "API 목록에서 분류 결과가 필드 경로에 연결됐는지 확인합니다. 명세에 분류를 직접 표기했는지는 별도로 확인합니다.",
}
# Why a check with no rule is not judged by SADE.
MANUAL_REASON = {
    "조직": "관리 절차에 관한 항목으로, 내부 문서와 운영 기록으로 확인합니다.",
    "저장소": "소스 저장소 이력과 설정을 직접 확인해야 하는 항목입니다.",
    "불가": "SADE 수집 자료로는 판정할 수 없는 항목으로, 담당 부서에서 직접 확인합니다.",
    "준비": "수집 자료로 일부 확인할 수 있으나, 자동 판정 기준이 마련되지 않은 항목입니다.",
}
# A check with targets: any failing API fails it; else any unknown makes it need evidence.
ORDER = ("fail", "unknown", "pass")


def _rule_refs(rule_ids: list[str]) -> list[dict]:
    refs = []
    for rid in rule_ids:
        meta = RULE_META[rid]
        refs.append({"id": rid, "title": meta["title"], "severity": meta["severity"], "risk": meta.get("risk"),
                     "fix": meta.get("fix", []), "verify": meta.get("verify", []),
                     "standards": [{"framework": f["id"], "control": c} for f in FINDING_RULES["frameworks"]
                                   for c in meta.get(f["id"], [])]})
    return refs


def _check_result(check: dict, apis: list[ApiDetail], ctx: dict) -> dict:
    rule_ids = RULES.get(check["id"], [])
    base = {"id": check["id"], "number": check["번호"], "question": check["점검_항목"], "action": check["조치_사항"],
            "action_details": check.get("조치_세부", []), "unit": check["단위"], "sources": check["확인_자료"],
            "applies_to": check["적용_조건"], "copy_template": check.get("복사용_조치"), "rules": _rule_refs(rule_ids)}
    if not rule_ids:
        key = "조직" if check["단위"] == "조직" else "저장소" if check["단위"] == "저장소" else \
            "불가" if check["SADE_판단_초안"] == "불가" else "준비"
        return {**base, "status": "manual", "reason": MANUAL_REASON[key], "counts": None, "findings": []}
    rules = [RULE_FUNCS[r] for r in rule_ids]
    if base["unit"] == "조직":
        outcomes = [rule(None, ctx) for rule in rules] if apis or "log_keys" in ctx else []
        outcomes = [o for o in outcomes if o]
        if not outcomes:
            status, reason = "not_applicable", "수집 기간에 관측된 호출이 없어 대조할 경로가 없습니다."
        else:
            status = next(s for s in ORDER if any(o[0] == s for o in outcomes))
            reason = " / ".join(o[1] for o in outcomes if o[0] == status)
        # An unmapped log path has no inventory API reference.
        return {**base, "status": status, "reason": reason, "counts": None, "findings": []}

    findings, counts = [], {"fail": 0, "unknown": 0, "pass": 0}
    for api in apis:
        # One API's result for this check: the worst of its rules that apply.
        outcomes = [o for o in (rule(api, ctx) for rule in rules) if o is not None]
        if not outcomes:
            continue
        status = next(s for s in ORDER if any(o[0] == s for o in outcomes))
        evidence = " / ".join(o[1] for o in outcomes if o[0] == status)
        counts[status] += 1
        if status != "pass":
            findings.append({"api_ref": api.api_ref, "method": api.method, "path": api.path_template,
                             "service": api.service, "status": status, "evidence": evidence})
    targets = sum(counts.values())
    status = next((s for s in ORDER if counts[s]), "not_applicable") if targets else "not_applicable"
    reason = EVIDENCE_SCOPE.get(check["id"])
    if not targets:
        empty_reasons = {
            "3.2.4-2": "수집 기간에 관측된 호출이 없어 갱신할 시각이 없습니다.",
            "3.2.4-3": "수집 기간에 관측된 호출이 없어 대조할 집계가 없습니다.",
        }
        reason = (empty_reasons.get(check["id"]) if apis else None) or "수집 자료에 판정 대상 API가 없습니다."
    findings.sort(key=lambda f: (f["status"] != "fail", f["service"], f["path"], f["method"]))
    return {**base, "status": status, "reason": reason, "counts": {**counts, "targets": targets}, "findings": findings}


def evaluate(apis: list[ApiDetail], *, evidence: dict | None = None) -> dict:
    ctx = {**(evidence or {}), "spec_connected": any(a.sources.spec for a in apis),
           "direct_log_keys": {a.api_key for a in apis if a.sources.log and a.usage.calls > 0},
           "services_without_logs": len({a.service for a in apis} -
                                        {a.service for a in apis if a.usage.reason != "no_logs_for_service"})}
    areas, summary = [], {"fail": 0, "unknown": 0, "pass": 0, "manual": 0, "not_applicable": 0}
    for area in CATALOG["영역"]:
        items = []
        for item in area["항목"]:
            checks = [_check_result(c, apis, ctx) for c in item["점검"]]
            for c in checks:
                summary[c["status"]] += 1
            items.append({"id": item["번호"], "name": item["이름"], "risk": item["위험"], "criterion": item["기준"],
                          "checks": checks})
        areas.append({"id": area["번호"], "name": area["이름"], "description": area["설명"], "items": items})
    meta = CATALOG["meta"]
    return {"framework": {"name": meta["이름"], "edition": meta["판"], "source_url": meta["출처"]},
            "summary": summary, "rule_count": len(RULES), "areas": areas,
            "standards": [{"id": f["id"], "name": f["name"], "edition": f["edition"], "source_url": f["source_url"],
                           "controls": f["controls"]} for f in FINDING_RULES["frameworks"]]}


def _spec_documents(conn, inputs):
    selected = {}
    for item in inputs.get("uploads") or []:
        if not isinstance(item, dict) or not item.get("sha256"):
            continue
        try:
            selected[UUID(str(item.get("id")))] = item["sha256"]
        except ValueError:
            continue
    if not selected:
        return {}
    rows = conn.execute(
        "SELECT id, payload FROM staging.openapi_spec WHERE source='upload' AND id=ANY(%s)",
        (list(selected),),
    ).fetchall()
    return {
        f"staging.openapi_spec:{row['id']}": (
            row["payload"], {(path, method): op for path, method, op in openapi_operations(row["payload"])})
        for row in rows if digest(row["payload"]) == selected[row["id"]]
    }


def _log_input(conn, inputs):
    log = inputs.get("log")
    if not isinstance(log, dict):
        return None
    try:
        log_id = UUID(str(log.get("id")))
        flow_id = UUID(str(log["flow_id"])) if log.get("sha256") else None
    except (KeyError, ValueError):
        return None
    row = conn.execute(
        "SELECT i.payload, f.payload AS flow FROM staging.log_inventory i"
        " LEFT JOIN staging.log_flow f ON f.parent_id=i.id AND f.status='done' AND f.id=%s"
        " WHERE i.id=%s AND i.status='done'",
        (flow_id, log_id),
    ).fetchone()
    if row is None or (flow_id is not None and (
            row["flow"] is None or digest([row["payload"], row["flow"]]) != log["sha256"])):
        return None
    return row["payload"], row["flow"]


def load_run_evidence(conn, run_id: str) -> dict:
    row = conn.execute("SELECT inputs FROM result.run WHERE run_id=%s", (run_id,)).fetchone()
    if row is None:
        return {}
    inputs = row["inputs"] or {}
    log, flow = _log_input(conn, inputs) or (None, None)
    log_rows = log.get("sade.apis") if isinstance(log, dict) else None
    evidence = {"specs": _spec_documents(conn, inputs), "log_keys": None}
    if not isinstance(log_rows, list) or any(
        not isinstance(r, dict) or not isinstance(r.get("sade.api_key"), str)
        or type(r.get("sade.calls")) is not int or r["sade.calls"] < 0 for r in log_rows
    ):
        return evidence
    mapped = conn.execute(
        "SELECT payload->'sade.source_log_keys' AS log_keys FROM result.inventory WHERE run_id=%s", (run_id,),
    ).fetchall()
    evidence.update(
        log_keys={r["sade.api_key"] for r in log_rows if r["sade.calls"] > 0},
        inventory_log_keys={key for row in mapped if isinstance(row["log_keys"], list)
                            for key in row["log_keys"] if isinstance(key, str)},
        log_mapping_recorded=all(isinstance(row["log_keys"], list) for row in mapped),
    )
    window = log.get("sade.window")
    if isinstance(window, dict) and evidence["log_keys"]:
        calls: dict[str, int] = {}
        for item in log_rows:
            key = item["sade.api_key"]
            calls[key] = calls.get(key, 0) + item["sade.calls"]
        evidence["source_call_counts"] = calls
        services = {r["sade.service"] for r in log_rows
                    if r["sade.calls"] > 0 and isinstance(r.get("sade.service"), str) and r["sade.service"]}
        writers: dict[str, set[str]] = {}
        for call in (flow or {}).get("sade.calls") or []:
            if (isinstance(call, dict) and call.get("to_type") == "service" and call.get("to") in services
                    and isinstance(call.get("from"), str) and call["from"]):
                writers.setdefault(call["to"], set()).add(call["from"])
        claimed: dict[str, int] = {}
        for r in log_rows:
            if r["sade.calls"] > 0 and r.get("sade.service") in writers:
                path = r["sade.api_key"].split(":", 2)[-1]
                for writer in writers[r["sade.service"]]:
                    key = f"{writer}:{r.get('http.request.method')}:{path}"
                    claimed[key] = claimed.get(key, 0) + 1
        evidence["log_writers"] = writers
        evidence["shared_writer_keys"] = {key for key, n in claimed.items() if n > 1}
        try:
            evidence["period_counts"] = log_daily.period_counts(
                window, services | {w for found in writers.values() for w in found})
        except (KeyError, TypeError, ValueError, OverflowError, OSError, URLError):
            # Expired buckets or unavailable storage cannot establish a missing record.
            evidence["period_counts"] = {}
    return evidence


def evaluate_run(conn, run_id: str, apis: list[ApiDetail] | None = None) -> dict:
    apis = load_apis(conn, run_id) if apis is None else apis
    return evaluate(apis, evidence=load_run_evidence(conn, run_id))


def score(result: dict) -> dict:
    """Overview score: of the checks SADE judged by rule with a decision (vulnerable or good), the share that is good.
    Insufficient evidence, manual review and not-applicable checks are counted as excluded, never as good."""
    summary = result["summary"]
    evaluated = summary["pass"] + summary["fail"]
    return {"score": summary["pass"] / evaluated * 100 if evaluated else None, "evaluated": evaluated,
            "satisfied": summary["pass"], "excluded": sum(summary.values()) - evaluated,
            "status": "ready" if evaluated else "not_assessed"}


def load_apis(conn: psycopg.Connection, run_id: str) -> list[ApiDetail]:
    rows = conn.execute(
        # Gateway probes and outside targets are not this app's APIs; the inventory list leaves them out too.
        f"SELECT api_key, payload, {HISTORY_SQL} AS history FROM result.inventory WHERE run_id=%s AND {LISTED_SQL}",
        (run_id,),
    ).fetchall()
    keys = [r["api_key"] for r in rows]
    owners = {r["api_key"]: r for r in conn.execute(
        "SELECT api_key, owners, source, version, updated_at FROM ops.api_owners WHERE api_key=ANY(%s)", (keys,)
    ).fetchall()} if keys else {}
    out = []
    for r in rows:
        owner = owners.get(r["api_key"])
        out.append(ApiDetail.model_validate({
            **r["payload"], "api_ref": api_refs.encode(r["api_key"]), "history": r["history"],
            "owner_assignment": {k: owner[k] for k in ("owners", "source", "version", "updated_at")} if owner else
            {"owners": [], "source": "none", "version": 0, "updated_at": None}}))
    return out
