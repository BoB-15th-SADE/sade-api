"""Direct answers from the selected API detail record, without a model call."""

import re
from datetime import datetime, timedelta, timezone

from sade_backend.models import ApiDetail
from sade_backend.services import ai_chat_evidence, flow, impact, results


# Keep the subject separate from the intent. GET /owners/auth is not a
# request for either an owner or an authentication summary.
_SUBJECT = re.compile(
    r"(?:https?://[^\s/]+)?/[\w./%{}~:@+-]+(?:\?[^\s]*)?|"
    r"(?<![a-z0-9_-])(?:[a-z0-9_.-]+-service|get|post|put|patch|delete|head|options|api|endpoint)"
    r"(?![a-z0-9_-])(?:에\s*대한|에서|의|이|가|은|는|을|를|도)?", re.ASCII,
)
_TOPICS = {
    "owner": r"담당(?:자|팀|부서|조직|계정)?(?:이름|목록)?|관리자|소유자|"
             r"누가(?:관리|담당|맡)(?:해|하니|하지|고있어|고있나|하고있어|하고있나|아)?|"
             r"(?:어느|어떤)팀(?:에서|이)?(?:담당|관리)(?:해|해요)?|"
             r"owners?|who(?:owns|manages|maintains|isresponsible|isowner|sowner)(?:it)?|owningteam",
    "authentication": r"(?:인증|로그인)(?:이|은|도)?(?:필수|필요|필요여부|여부|선언|상태)?(?:인지|한지|해|한가|해야해|야)?|"
                      r"auth(?:entication)?(?:required)?|(?:doesit)?(?:need|require)authentication",
    "usage": r"사용량|호출(?:수|횟수|건수)(?:와|과|랑|및)?마지막호출(?:시각|시간|일시)?|"
             r"(?:최초|처음|첫|마지막|최근)?(?:으로)?(?:총)?(?:언제|몇[번회건](?:이나)?|얼마나(?:자주)?)?"
             r"호출(?:이|을|은|한(?=횟수|건수|시각|시간|일시))?(?:량|수|횟수|건수|기록|현황|시각|시간|일시|이력|언제|몇[번회건])?"
             r"(?:됐어|되었어|했어|됐나|됐는지|됐지|되었나|돼|했나|이야)?|"
             r"(?:first|last|latest|total|howmany)?(?:calls?|callcount|calltime)|(?:first|last|latest|total|howmany)requests?|usage|"
             r"whenwas(?:it)?(?:last|first)?called",
    "location": r"위치|(?:소스)?코드(?:상|의|는|가)?(?:위치|파일|어디(?:서|에)?(?:있어|확인해|봐)?)?|"
                r"(?:파일|핸들러|구현|정의)(?:위치|명)?|어디(?:서|에)?(?:구현|정의|확인해|봐)(?:됐어|돼있어)?|"
                r"(?:source|code|file|handler)(?:file|location)?|whereis(?:it)?(?:defined|implemented)",
    "priority": r"(?:관리)?(?:우선순위|등급)|(?:management)?priority(?:grade)?",
    "status": r"명세(?:서)?(?:에)?(?:등록|누락|포함)?(?:여부|상태|됐어|돼있어|있어)?|"
              r"documentationstatus|(?:isit)?documented",
    "status_codes": r"(?:http)?(?:응답|상태|응답상태)코드(?:별건수)?|(?:http)?(?:status|response)codes?",
}
_FIELD = re.compile(
    r"(요청|입력|응답|반환|출력|request|response)?"
    r"(본문|바디|쿼리|경로|헤더|쿠키|body|query|path|headers?|cookies?)?"
    r"(필드|파라미터|매개변수|인자|fields?|params?|parameters?)?(?:이름|명|목록|names?|list)?"
)
_PART = {"본문": "body", "바디": "body", "쿼리": "query", "경로": "path", "헤더": "header", "쿠키": "cookie"}


def _intent(question: str) -> tuple[str | None, str | None]:
    # Match the whole remaining question. Explanations, multi-part questions
    # and requests for values stay on the general evidence path.
    q = _SUBJECT.sub(" ", question.casefold())
    q = re.sub(r"^(?:지금|현재)?\s*(?:이\s*)?화면(?:에(?:서)?|의)?\s*", "", q)
    q = re.sub(r"\b(?:the|this|that|its|please|show|me|tell|of|for)\b", " ", q, flags=re.ASCII)
    q = re.sub(r"[\s\x60'\".,!?？~()\[\]]+", "", q)
    q = re.sub(r"^(?:그러면|그럼)?(?:지금|현재)?(?:선택한|보고있는|열린|그거|이거|그|이|해당|여기|"
               r"what(?:is|are|s)|is)?(?:도|의|은|는|에)?(?:관련된|관련|다시)?", "", q)
    q = re.sub(r"(?:을|를|은|는|이|가|도|만)?(?:좀|다시|한번더){0,2}(?:누구(?:야|지|예요|에요|인가요)?|어디(?:야|예요)?|"
               r"뭐(?:야|지|예요)?|머야|뭔데|어때|알려(?:줘|주세요)|보여(?:줘|주세요)|확인해줘)?(?:요)?$", "", q)
    if re.fullmatch(r"(?:인증|로그인)(?:방식|방법|수단)|auth(?:entication)?(?:scheme|method)", q):
        return "authentication", "method"
    if re.fullmatch(r"(?:서)?(?:어떤|어느)?(?:db|데이터베이스)?테이블(?:에|을|로)?"
                    r"(?:(?:저장|접근|조회|기록)(?:해|돼|하는지|되는지|하니|하나요)?)?|"
                    r"(?:어떤|어느)?(?:db|데이터베이스)에저장(?:해|돼|하는지|되는지|하니|하나요)?|"
                    r"(?:which)?(?:db|database)?tables?", q):
        return "tables", None
    if re.fullmatch(r"(?:호출하는|연결된)(?:서비스|외부서비스)(?:나|또는|와|랑)(?:db|데이터베이스)(?:는|가)?", q):
        return "destinations", None
    for name, pattern in _TOPICS.items():
        if re.fullmatch(pattern, q):
            return name, None
    match = _FIELD.fullmatch(q)
    if match:
        direction, part, noun = match.groups()
        if noun or (direction and part) or direction in ("응답", "response"):
            kind = "response_fields" if direction in ("응답", "반환", "출력", "response") else "request_fields"
            return kind, _PART.get(part, part.rstrip("s") if part else None)
    return None, None


def topic(question: str) -> str | None:
    return _intent(question)[0]


def _owner(api: ApiDetail, ko: bool) -> str:
    # load_apis joins ops.api_owners just as GET /apis/{api_ref} does. A handle
    # can name either a person or a team, including handles with a slash.
    assignment = api.owner_assignment
    if not assignment.owners:
        return ("지정된 담당자가 없어요. 최신 분석의 API 상세에서 담당자를 지정할 수 있어요."
                if ko else "No owner is assigned. You can assign one in API Details in the latest analysis.")
    source = {
        "last_editor": ("최근 수정자 기준 자동 지정", "auto-assigned from the last editor"),
        "codeowners": ("CODEOWNERS 기준 자동 지정", "auto-assigned from CODEOWNERS"),
        "manual": ("직접 지정", "manually assigned"),
    }.get(assignment.source)
    heading = "등록된 담당 계정" if ko else "Assigned owners"
    if source:
        heading += f" ({source[0 if ko else 1]})"
    return "\n".join([heading, *(f"- {handle}" for handle in assignment.owners)])


def _authentication(api: ApiDetail, ko: bool) -> str:
    access = api.access
    if access.auth_summary == "required":
        places = [name for name, source in (("코드" if ko else "Code", access.auth.code),
                                           ("명세" if ko else "OpenAPI", access.auth.spec)) if source == "declared"]
        if ko:
            where = "와 ".join(places) or "분석 결과"
            return f"{where}에 인증이 필요하다고 선언돼 있어요. 실제 적용 여부는 확인되지 않았어요."
        where = " and ".join(places) or "Collected declarations"
        return f"Authentication is required according to {where}. Runtime enforcement is unverified."
    return {
        "none": ("인증 요구 사항이 선언돼 있지 않아요. 실제로 인증 없이 접근 가능한지는 확인되지 않았어요.",
                 "No authentication requirement is declared. Runtime access is unverified."),
        "mismatch": ("코드와 명세의 인증 선언이 서로 달라요. API 상세에서 두 선언을 비교해 주세요.",
                     "Code and specification disagree about authentication. Compare both declarations in API Details."),
        "unknown": ("수집된 정보로는 인증 필요 여부를 확인할 수 없어요. 코드와 OpenAPI 명세의 인증 설정을 확인해 주세요.",
                    "Authentication requirements are unknown. Check the code and OpenAPI security declarations."),
    }[access.auth_summary][0 if ko else 1]


def _auth_method(api: ApiDetail, ko: bool) -> str:
    # Same source preference as the dashboard auth card. A declaration name
    # describes code evidence, not the protocol enforced at runtime.
    declarations = api.auth_evidence.declarations if api.auth_evidence else (api.code.access if api.code else None)
    names = ", ".join(dict.fromkeys(item.name for item in declarations or []))
    if names:
        return (f"코드에서 확인한 인증 선언은 {names}입니다. 실제 적용 방식은 별도 확인이 필요해요."
                if ko else f"Authentication declarations found in code include {names}. Runtime enforcement is unverified.")
    required = api.access.auth_summary == "required"
    intro = ("인증이 필요하다고 선언돼 있어요. " if ko else "Authentication is declared as required. ") if required else ""
    return intro + ("구체적인 인증 방식은 확인되지 않았어요. API의 인증 코드나 OpenAPI 명세의 securitySchemes를 확인해 주세요."
                    if ko else "The authentication method is unknown. Check the API's authentication code or OpenAPI securitySchemes.")


def _time(value: datetime, ko: bool) -> str:
    if value.tzinfo is None:
        return value.isoformat(sep=" ", timespec="seconds")
    zone = timezone(timedelta(hours=9), "KST") if ko else timezone.utc
    return value.astimezone(zone).strftime("%Y-%m-%d %H:%M:%S %Z")


def _usage(api: ApiDetail, question: str, ko: bool) -> str:
    usage = api.usage
    unavailable = {
        "no_logs_for_service": ("서비스 로그가 없어 호출 횟수를 알 수 없어요. 해당 서비스의 로그를 연동해 주세요.",
                                "No service logs are available. Connect the service logs to count calls."),
        "undetermined": ("로그와 연결할 저장소를 구분할 수 없어 호출 여부를 판단하기 어려워요.",
                         "Calls cannot be attributed to a unique repository."),
        "gateway_scope_incomplete": ("게이트웨이 로그가 이 경로를 충분히 포함하지 않아 호출 횟수를 확인할 수 없어요.",
                                     "Gateway coverage is incomplete for this route. The call count is unknown."),
        "gateway_not_called": ("확인된 게이트웨이 관측 기간에는 호출 기록이 없어요.",
                               "No calls were observed in the verified gateway window."),
        "not_called": ("수집된 서비스 로그에서 호출은 0건이에요.", "There were 0 calls in the collected service logs."),
    }
    if usage.reason in unavailable:
        return unavailable[usage.reason][0 if ko else 1]
    q = _SUBJECT.sub(" ", question.casefold())
    first = bool(re.search(r"최초|처음|첫|first", q))
    at = usage.first_seen if first else usage.last_seen
    kind = ("첫" if first else "마지막") if ko else ("First" if first else "Last")
    text = (f"수집된 로그에서 호출은 {usage.calls:,}건이에요." if ko
            else f"The collected logs show {usage.calls:,} call{'s' if usage.calls != 1 else ''}.")
    count = re.search(r"횟수|건수|몇\s*[번회건]|얼마나|호출\s*수|how many|count", q)
    when = first or re.search(r"마지막|언제|시각|일시|시간|last|when|time", q)
    if when and not count:
        text = ""
    if at and (when or not count):
        text += f" {kind} 호출은 {_time(at, ko)}입니다." if ko else f" {kind} call at {_time(at, ko)}."
    elif when:
        text += f" {kind} 호출 시각은 기록되지 않았어요." if ko else f" {kind} call time was not recorded."
    if usage.reason == "route_not_found":
        text += " 404 또는 405 응답만 관측됐어요." if ko else " Only 404 or 405 responses were observed."
    return text.strip()


def _fields(api: ApiDetail, kind: str, part: str | None, ko: bool) -> str:
    direction = kind.split("_")[0]
    label = ("요청" if direction == "request" else "응답") if ko else direction.capitalize()
    if part:
        label += " " + ({"body": "본문", "query": "쿼리", "path": "경로", "header": "헤더", "cookie": "쿠키"}[part] if ko else part)
    fields = [f for f in api.fields if f.direction == direction and (not part or f.part == part)]
    names = list(dict.fromkeys(".".join(f.field_path).replace(".[]", "[]") or f.name for f in fields))
    if not names:
        return (f"수집된 {label} 필드 정보가 없어요. OpenAPI 명세에 해당 필드를 정의하고 연동 → API 명세에서 갱신해 주세요."
                if ko else f"{label} fields have not been collected. Update the OpenAPI definition in Connect → Specifications.")
    shown = ", ".join(names[:12])
    if len(names) > 12:
        return (f"{label} 필드 {len(names)}개 중 12개입니다.\n{shown}\n\n나머지는 API 상세의 필드 탭에서 확인할 수 있어요."
                if ko else f"Showing 12 of {len(names)} {label.lower()} fields.\n{shown}\n\nSee all fields in API Details.")
    return f"{label} 필드는 {shown}입니다." if ko else f"{label} fields include {shown}."


def _flow_targets(data: dict, include_services: bool, ko: bool) -> str:
    """Only describe API-specific links, never general service links or raw queries."""
    paragraphs = []
    if include_services:
        names = list(dict.fromkeys(s["node"] for s in data["downstream"] if s["depth"] == 1 and s.get("node")))
        if names:
            paragraphs.append(("직접 호출 대상은 " if ko else "Direct calls to ") + ", ".join(names[:10])[:650]
                              + ("입니다." if ko else "."))
        else:
            paragraphs.append("직접 호출하는 서비스가 확인되지 않았어요." if ko else "No direct service call was identified.")
    rows = list(dict.fromkeys((t.get("table"), t.get("operation"), t["depth"]) for t in data["tables"] if t.get("table")))
    if rows:
        heading = "Flow에서 확인된 테이블과 작업" if ko else "Tables and operations in Flows"
        lines = []
        for table, operation, depth in rows[:10]:
            relation = ("직접" if ko else "direct") if depth == 1 else ("다른 API 경유" if ko else "via another API")
            lines.append(f"- {str(table)[:96]} {str(operation or '')[:48]} ({relation})")
        paragraphs.append("\n".join([heading, *lines]))
        if len(rows) > len(lines):
            paragraphs.append(f"총 {len(rows)}건 중 10건만 표시했어요." if ko else f"Showing 10 of {len(rows)} records.")
    else:
        paragraphs.append("현재 Flow에서 이 API와 연결된 DB 테이블을 찾지 못했어요. 실제 저장 여부는 판단할 수 없어요."
                          "\n\n저장 여부를 확인하려면 해당 API의 DB 호출 코드나 쿼리 기록을 확인해 주세요." if ko else
                          "No table was linked in Flows. This does not establish whether data is stored. "
                          "Check the API's database calls or query logs.")
    return "\n\n".join(paragraphs)


def answer(conn, run_id: str, api: ApiDetail, question: str, language: str) -> str | None:
    """Use the already loaded run-specific record. Never send owner handles to a model."""
    kind, part = _intent(question)
    ko = language == "ko"
    if kind == "owner":
        text = _owner(api, ko)
    elif kind in ("tables", "destinations"):
        graph = flow.Graph.from_payload(results.get_flow(conn, run_id))
        data = impact.impact(graph, api.api_key, api.service)
        text = _flow_targets(data, kind == "destinations", ko)
    elif kind == "authentication":
        text = _auth_method(api, ko) if part == "method" else _authentication(api, ko)
    elif kind == "usage":
        text = _usage(api, question, ko)
    elif kind == "location":
        code = api.code
        if not code or not code.file:
            text = ("소스 파일 위치가 확인되지 않았어요. 해당 저장소를 연동하고 코드를 다시 스캔해 주세요."
                    if ko else "Source location is unavailable. Connect the repository and rescan the code.")
        else:
            line = f":{code.line}" if code.line is not None else ""
            handler = f" ({code.handler})" if code.handler else ""
            text = f"{code.file}{line}{handler}"
    elif kind in ("request_fields", "response_fields"):
        if not part:
            guidance = ai_chat_evidence.field_guidance(api, "응답 필드" if kind == "response_fields" else "요청 필드", language)
            if guidance:
                return guidance
        text = _fields(api, kind, part, ko)
    elif kind == "priority":
        grade = api.priority.grade
        if not grade:
            text = "관리 우선순위가 아직 평가되지 않았어요." if ko else "Management priority is unassessed."
        else:
            provisional = ("잠정 " if ko else "provisional ") if api.priority.provisional else ""
            text = f"관리 우선순위는 {provisional}{grade}입니다." if ko else f"Management priority is {provisional}{grade}."
    elif kind == "status":
        text = {
            "documented": ("연동된 API 명세에 등록돼 있어요.", "Listed in the connected specification."),
            "not_in_spec": ("해당 서비스의 명세에 이 API가 빠져 있어요.", "Missing from the service specification."),
            "shadow": ("수집된 로그에서만 확인된 API예요.", "Observed only in the collected logs."),
            "unknown": ("명세 등록 여부를 판단할 근거가 부족해요.", "Documentation status is unknown."),
        }[api.status][0 if ko else 1]
    elif kind == "status_codes":
        counts = api.usage.status_counts
        if counts:
            text = ", ".join(f"HTTP {code} {count:,}{'건' if ko else ' call' if count == 1 else ' calls'}"
                             for code, count in sorted(counts.items()))
        else:
            text = "기록된 응답 코드가 없어요." if ko else "No response codes were recorded."
    else:
        return None
    return f"{api.method} {api.path_template.split('?')[0]} ({api.service})\n\n{text}"
