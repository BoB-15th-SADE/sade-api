"""Inventory workbook reads the decision and tie-break inputs pinned to each run.
The possible-grade ladder below applies only to historical v1 results.
"""

from datetime import datetime
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from sade_backend.models import ApiPriority, PRIORITY_GRADES, PriorityAssessmentV5, read_priority
from sade_backend.services.inventory_csv import ACCESS_SCOPE_WORDS, DASH, STATUS_WORDS, Lang, _words

# (English, Korean) per column, in sheet order.
COLUMNS: tuple[tuple[str, str], ...] = (
    ("Priority", "우선순위"),
    ("API", "API"),
    ("Service", "서비스"),
    ("Why this grade", "이 등급인 이유"),
    ("Highest possible", "최대 가능 등급"),
    ("Missing data", "빠진 자료"),
    ("Found in", "수집원"),
    ("Access Scope", "접근 범위"),
    ("Sensitive Data", "민감정보"),
    ("Spec Status", "Spec 등록"),
    ("Calls (not in grade)", "호출 수 (등급 미반영)"),
)
HEADER: dict[str, tuple[str, ...]] = {
    "en": tuple(en for en, _ in COLUMNS),
    "ko": tuple(ko for _, ko in COLUMNS),
}
SHEET_NAME = {"en": "Priority", "ko": "우선순위"}
SUMMARY_NAME = {"en": "Summary", "ko": "요약"}
NUMBER_COLUMNS = frozenset({"Calls (not in grade)"})
CHECK_COLUMNS: frozenset[str] = frozenset()
GRADE_COLUMN = "Priority"

ORDER = PRIORITY_GRADES
UNASSESSED = {"en": "Unassessed", "ko": "미평가"}
REANALYSE = {"en": "No assessment in this result. Reanalysis is required.",
             "ko": "이 결과에는 우선순위 평가가 없음. 다시 분석 필요"}
NOT_JUDGED = {"en": "Not enough data to judge", "ko": "판정할 자료 부족"}
SOURCE_WORDS = _words(code=("Code", "코드"), spec=("Spec", "Spec"), log=("Log", "로그"))

# What each grade means, for the summary.
GRADE_MEANING = _words(
    P1=("Sensitive data or a credential seen leaving over an unsafe path", "민감정보나 자격증명이 위험한 경로로 전달되는 것이 관측됨"),
    P2=("Risk conditions overlap, e.g. sensitive data + external access", "위험 조건이 겹침 (예: 민감정보 + 외부 접근)"),
    P3=("One risk condition: sensitive data, external access, auth conflict or consistency", "위험 조건 하나 (민감정보, 외부 접근, 인증 충돌, 정합성 중 하나)"),
    P4=("Every condition checked and none found", "모든 조건을 확인했고 해당 없음"),
    unassessed=("Not enough data to judge yet", "아직 판정할 자료가 부족함"),
)

# The ladder clause each stored rule stands for, in plain words.
RULE_WORDS = _words(
    P2_EXTERNAL_HIGH_IMPACT=("External reach with high impact", "외부 도달 및 고영향"),
    P3_EXTERNAL_MEDIUM_IMPACT=("External reach with medium impact", "외부 도달 및 중영향"),
    P3_HIGH_IMPACT_UNKNOWN_REACH=("High impact with unconfirmed external reach", "고영향 및 외부 도달 미확인"),
    P3_EXTERNAL_HTTP=("Plaintext on an observed external segment", "동일 관측에서 외부 평문 전송 확인"),
    P4_CHECK_AUTH=("Check code authentication on this external API", "외부 API의 코드상 익명 허용 여부 확인"),
    P4_CHECK_WRITE=("Check for an API-linked write", "해당 API의 쓰기 경로 확인"),
    P4_CHECK_DATA=("Check field sensitivity", "민감 필드 검사 범위 확인"),
    P4_CHECK_REACHABILITY=("Check external reachability", "외부 도달성 확인"),
    P4_CHECK_METHOD_REACH=("Confirm app reach for the method outside the specification", "공식 명세 밖 메서드의 앱 도달 확인"),
    P4_CHECK_AUTH_COMPARISON=("Compare code and official authentication", "코드와 공식 명세의 인증 선언 비교"),
    P4_CHECK_FIELD_COMPARISON=("Check official field comparison", "공식 명세 필드 비교 결과 확인"),
    P5_CHECKS_COMPLETE=("Applicable checks completed without a higher-grade reason", "적용 범위 점검 완료"),
    V4_MATRIX=("Impact and reachability matrix", "영향·도달성 매트릭스"),
    P2_EXTERNAL_ANONYMOUS_CHANGE_OR_RESPONSE=("External anonymous access with a DB write or sensitive response",
                                               "외부 도달·코드의 익명 허용과 DB 쓰기 또는 민감 응답"),
    P1_EXTERNAL_HTTP_SENSITIVE=("Sensitive data sent over external HTTP (seen in logs)",
                                "외부 HTTP 구간으로 민감정보가 전달됨 (로그로 확인)"),
    P1_URL_LONG_CREDENTIAL=("A password or long-lived credential sent in the URL (seen in logs)",
                            "URL에 비밀번호/장기 자격증명이 실려 전달됨 (로그로 확인)"),
    P2_SENSITIVE_EXTERNAL=("Handles sensitive data and is reached from outside", "민감정보를 다루고 외부에서 접근됨"),
    P2_URL_CREDENTIAL=("A credential goes in the URL path or query", "URL 경로/쿼리에 자격증명이 들어감"),
    P2_PUBLIC_ANON_WRITE=("Anyone can change data without signing in", "로그인 없이 누구나 데이터를 바꿀 수 있음"),
    P2_AUTH_CONFLICT=("Code and spec disagree on auth, with sensitive data or external access",
                      "코드와 명세의 인증 선언이 다르고, 민감정보나 외부 접근이 있음"),
    P3_SENSITIVE=("Handles sensitive data", "민감정보를 다룸"),
    P3_EXTERNAL=("Reached from outside", "외부에서 접근됨"),
    P3_AUTH_CONFLICT=("Code and spec disagree on auth", "코드와 명세의 인증 선언이 다름"),
    P3_MAINTENANCE=("Not in the spec, a Shadow API, or fields differ from the spec",
                    "명세에 없거나(Shadow 포함) 명세와 필드가 다름"),
    P4_EVALUATED_NEGATIVE=("Every condition checked and none found", "모든 조건을 확인했고 해당 없음"),
)
# The data that would tell each unknown item: a short name for the rows, and the Management tab's "add data" words
# once in the summary.
NEED_TAGS = _words(
    S=("Bodies", "요청/응답 본문"),
    E=("Client IPs", "클라이언트 IP"),
    U=("Path/query", "요청 경로/쿼리"),
    O=("url.scheme", "url.scheme"),
    H=("OpenAPI spec", "OpenAPI 명세"),
    D=("OpenAPI spec", "OpenAPI 명세"),
    M=("Auth declarations", "인증 선언"),
)
NEED_WORDS = _words(
    S=("Request/response bodies in logs, or a code scan", "로그의 요청/응답 본문 또는 코드 스캔"),
    E=("Client IPs in logs", "로그의 클라이언트 IP"),
    U=("Request path and query in logs", "로그의 요청 경로/쿼리"),
    O=("Map url.scheme in the log mapping", "로그 매핑에 url.scheme 연결"),
    H=("Connect an OpenAPI spec", "OpenAPI 명세 연결"),
    D=("Connect an OpenAPI spec", "OpenAPI 명세 연결"),
    M=("Auth declarations in code or spec", "코드 또는 명세의 인증 선언"),
)
JOIN = ", "


def _ladder(v: Mapping[str, bool]) -> int:
    """The stored ladder on known-true items: 1 to 3, or 5 when no rung is met (P4 needs every item known)."""
    s, e, h, u, m, o, d = (v[k] for k in ("S", "E", "H", "U", "M", "O", "D"))
    return 1 if o else 2 if (s and e) or u or m or (h and (s or e)) else 3 if s or e or h or d else 5


def raisers(priority: ApiPriority) -> tuple[int | None, list[str]]:
    """The best grade an unknown item could still reach, and the unknown items that could raise it."""
    if priority.rule_version != "api-priority-v1":
        return None, []
    known = {k: v is True for k, v in priority.signals.model_dump().items()}
    now = ORDER.index(priority.grade) + 1 if priority.grade in ORDER else 5
    best, keys = now, []
    for key in NEED_WORDS["en"]:
        if getattr(priority.signals, key) is not None:
            continue
        world = {**known, key: True}
        if key in ("U", "O"):
            world["S"] = True  # a credential or a delivery problem is sensitive data
        if key == "M":
            world["E"] = True  # public anonymous change is public access
        reach = _ladder(world)
        if reach < now:
            keys.append(key)
            best = min(best, reach)
    return (best if keys else None), keys


def needs(priority: ApiPriority, lang: Lang) -> list[str]:
    """The short names of the data to add, once each, in ladder order."""
    if priority.assessment:
        return priority.assessment.unknowns
    out: list[str] = []
    for key in raisers(priority)[1]:
        if NEED_TAGS[lang][key] not in out:
            out.append(NEED_TAGS[lang][key])
    return out


def sort_key(priority: ApiPriority, api_key: str) -> tuple:
    grade = ORDER.index(priority.grade) if priority.grade in ORDER else len(ORDER)
    assessment = priority.assessment
    if assessment is None:
        return (grade,)
    facts = assessment.sort
    if isinstance(assessment, PriorityAssessmentV5):
        def newest(value):
            return (value is None, -datetime.fromisoformat(value).timestamp() if value else 0)

        if priority.grade == "P1":
            return (grade, -facts.o_event_count if facts.o_event_count is not None else 1,
                    *newest(facts.o_last_seen_at), api_key)
        if priority.grade is None:
            return grade, api_key
        return (grade, ("observation", "declaration", "inference", None).index(facts.evidence_basis),
                -facts.calls if facts.calls is not None else 1,
                -facts.dependency_count if facts.dependency_count is not None else 1,
                *newest(facts.last_called_at), api_key)
    impact = ("high", "medium", "low", "unknown").index(assessment.impact)
    scope = ("public", "partner", "unknown").index(assessment.reachability)
    write = (True, False, None).index(facts.db_write)
    # Null counts follow a known zero. Keep the same precedence as results._V4_TIES.
    calls = -facts.calls if facts.calls is not None else 1
    dependencies = -facts.dependency_count if facts.dependency_count is not None else 1
    last = -datetime.fromisoformat(facts.last_called_at).timestamp() if facts.last_called_at else 0
    return grade, impact, scope, write, calls, dependencies, facts.last_called_at is None, last, api_key


def ordered(payloads: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """By grade, keeping the list's order inside each grade (a stable sort)."""
    return sorted(payloads, key=lambda p: sort_key(read_priority(p.get("sade.priority")), p.get("sade.api_key", "")))


def values(payload: Mapping[str, Any], lang: Lang = "en") -> list[str | int | None]:
    """One API's cells, in COLUMNS order."""
    priority = read_priority(payload.get("sade.priority"))
    sources = payload.get("sade.sources") or {}
    usage = payload.get("sade.usage") or {}
    legacy = priority.rule_version is None
    why = JOIN.join(RULE_WORDS[lang].get(rule, rule) for rule in priority.matched_rules)
    if priority.assessment and "V4_MATRIX" in priority.matched_rules:
        a = priority.assessment
        cell = f"{a.impact} × {a.reachability} → {a.matrix_rank or DASH}"
        why = why.replace(RULE_WORDS[lang]["V4_MATRIX"], cell)
    best, _ = raisers(priority)
    return [
        priority.grade or (DASH if priority.assessment else UNASSESSED[lang]),
        f"{payload.get('http.request.method') or ''} {payload.get('sade.path_template') or ''}".strip(),
        payload.get("sade.service"),
        why or (REANALYSE[lang] if legacy else NOT_JUDGED[lang]),
        ORDER[best - 1] if best and best <= 4 else DASH,
        JOIN.join(needs(priority, lang)) or DASH,
        JOIN.join(SOURCE_WORDS[lang][s] for s in ("code", "spec", "log") if sources.get(s)),
        ACCESS_SCOPE_WORDS[lang].get(payload.get("sade.access_scope"), DASH),
        ", ".join(payload.get("sade.sensitive_labels") or []),
        STATUS_WORDS[lang].get(payload.get("sade.status") or "unknown", ""),
        priority.assessment.sort.calls if isinstance(priority.assessment, PriorityAssessmentV5) else usage.get("calls") or 0,
    ]


SUMMARY_WORDS = _words(
    title=("API management priority", "API 관리 우선순위 요약"),
    grade=("Grade", "등급"),
    meaning=("Meaning", "뜻"),
    apis=("APIs", "API 수"),
    total=("Total", "합계"),
    data=("Missing data", "빠진 자료"),
    where=("Where to add it", "채우는 방법"),
    helps=("API count: APIs whose grade could be decided or go higher with this data.",
           "API 수: 이 자료가 있으면 등급이 정해지거나 올라갈 수 있는 API 수"),
    highest=("Highest possible: the grade the API could reach once the missing data comes in. A dash means the grade is final.",
             "최대 가능 등급: 빠진 자료가 채워졌을 때 올라갈 수 있는 가장 높은 등급. 빈칸(—)이면 지금 등급이 확정"),
    none=("Nothing is missing that could change a grade.", "등급을 바꿀 수 있는 빠진 자료 없음"),
    calls=("Calls are shown for reference only. They never change a grade.", "호출 수는 참고용이며 등급에 반영하지 않음"),
)


def summary(payloads: Iterable[Mapping[str, Any]], lang: Lang = "en", priority_version: str | None = None) -> dict[str, Any]:
    """Counts per grade, and per missing data the number of APIs it could change, most first."""
    v4 = priority_version == "api-priority-v4"
    v5 = priority_version == "api-priority-v5"
    grades: Counter[str] = Counter()
    data: Counter[str] = Counter()
    for payload in payloads:
        priority = read_priority(payload.get("sade.priority"))
        v4 |= priority.rule_version == "api-priority-v4"
        v5 |= priority.rule_version == "api-priority-v5"
        grades[priority.grade or "unassessed"] += 1
        data.update(needs(priority, lang))
    meanings = GRADE_MEANING[lang]
    if v4:
        meanings = _words(
            P1=("Delivery problem observed in this run", "현재 분석에서 전달 문제 관측"),
            P2=("Impact and reachability, or a P2 floor", "영향·도달성 조합 또는 P2 하한"),
            P3=("Impact and reachability, or a P3 floor", "영향·도달성 조합 또는 P3 하한"),
            P4=("Disabled for v4 runs", "v4 비활성"),
            unassessed=("No grade assigned", "등급 없음"),
        )[lang]
    if v5:
        meanings = _words(
            P1=("Delivery issue observed in this run", "해당 분석에서 전송 문제 관측"),
            P2=("URL credential or confirmed external impact", "URL 자격증명 또는 확인된 외부 영향"),
            P3=("Impact, authentication, management gap or observed external HTTP", "영향·인증 충돌·관리 공백 또는 외부 평문 관측"),
            P4=("An identified check could change the grade", "상위 등급을 결정할 구체적인 확인 항목 있음"),
            P5=("Applicable checks completed", "적용 범위 점검 완료"),
            unassessed=("Insufficient evidence to start assessment", "판정을 시작할 근거 부족"),
        )[lang]
    rows = [(UNASSESSED[lang] if g == "unassessed" else g, meanings[g], grades[g])
            for g in (*(ORDER if v5 else ORDER[:4]), "unassessed")]
    where = {NEED_TAGS[lang][k]: NEED_WORDS[lang][k] for k in NEED_TAGS[lang]}
    found = [(tag, where.get(tag, DASH), n) for tag, n in sorted(data.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"v4": v4, "v5": v5, "grades": rows, "total": sum(grades.values()), "data": found}
