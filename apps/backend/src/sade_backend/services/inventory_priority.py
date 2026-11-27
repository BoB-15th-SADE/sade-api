"""The Summary and Priority sheets of the Inventory workbook: the same APIs, read by management priority.

Priority sheet: one row per API, grade first (P1 to P4, then unassessed; the list's own order inside a grade). For
each API it says why it has its grade, the highest grade it could still reach and, by a short name, the missing data
that could lift it. Only data that could change the grade is named. Summary sheet: how many APIs per grade, and which missing data holds back the most
APIs, so a gap of the whole run is read once instead of on every row.

The words follow the Management tab (frontend `pages/api-detail/priority.tsx`). Calls are shown for reference and
never change the order. Pure and read only: the stored grade is never recalculated, the "could go higher" check only
asks which unknown item, if found true, would meet a higher rung of the stored ladder.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from sade_backend.models import ApiPriority, read_priority
from sade_backend.services.inventory_csv import DASH, EXTERNAL_WORDS, STATUS_WORDS, Lang, _words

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

ORDER = ("P1", "P2", "P3", "P4")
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
    if priority.rule_version is None:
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
    out: list[str] = []
    for key in raisers(priority)[1]:
        if NEED_TAGS[lang][key] not in out:
            out.append(NEED_TAGS[lang][key])
    return out


def rank(payload: Mapping[str, Any]) -> int:
    """Sort key: P1 first, unassessed last."""
    grade = read_priority(payload.get("sade.priority")).grade
    return ORDER.index(grade) if grade in ORDER else len(ORDER)


def ordered(payloads: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """By grade, keeping the list's order inside each grade (a stable sort)."""
    return sorted(payloads, key=rank)


def values(payload: Mapping[str, Any], lang: Lang = "en") -> list[str | int | None]:
    """One API's cells, in COLUMNS order."""
    priority = read_priority(payload.get("sade.priority"))
    sources = payload.get("sade.sources") or {}
    usage = payload.get("sade.usage") or {}
    legacy = priority.rule_version is None
    why = JOIN.join(RULE_WORDS[lang].get(rule, rule) for rule in priority.matched_rules)
    best, _ = raisers(priority)
    return [
        priority.grade or UNASSESSED[lang],
        f"{payload.get('http.request.method') or ''} {payload.get('sade.path_template') or ''}".strip(),
        payload.get("sade.service"),
        why or (REANALYSE[lang] if legacy else NOT_JUDGED[lang]),
        ORDER[best - 1] if best and best <= 4 else DASH,
        JOIN.join(needs(priority, lang)) or DASH,
        JOIN.join(SOURCE_WORDS[lang][s] for s in ("code", "spec", "log") if sources.get(s)),
        EXTERNAL_WORDS[lang].get(payload.get("sade.external") or "unknown", DASH),
        ", ".join(payload.get("sade.sensitive_labels") or []),
        STATUS_WORDS[lang].get(payload.get("sade.status") or "unknown", ""),
        usage.get("calls") or 0,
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


def summary(payloads: Iterable[Mapping[str, Any]], lang: Lang = "en") -> dict[str, Any]:
    """Counts per grade, and per missing data the number of APIs it could change, most first."""
    grades: Counter[str] = Counter()
    data: Counter[str] = Counter()
    for payload in payloads:
        priority = read_priority(payload.get("sade.priority"))
        grades[priority.grade or "unassessed"] += 1
        data.update(needs(priority, lang))
    rows = [(UNASSESSED[lang] if g == "unassessed" else g, GRADE_MEANING[lang][g], grades[g])
            for g in (*ORDER, "unassessed")]
    where = {NEED_TAGS[lang][k]: NEED_WORDS[lang][k] for k in NEED_TAGS[lang]}
    found = [(tag, where[tag], n) for tag, n in sorted(data.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"grades": rows, "total": sum(grades.values()), "data": found}
