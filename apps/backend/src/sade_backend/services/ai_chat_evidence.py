"""Evidence retrieval and comparison for the read-only API assistant."""
import re
from sade_backend.models import ApiDetail, ApiListItem
from sade_backend.services import results

_COMPARE_TIME = re.compile(r"이전|직전|지난|최신|최근|전후|previous|latest|last (?:run|analysis)", re.I)
_COMPARE_ACTION = re.compile(r"비교|달라|다른 점|바뀌|바뀐|변경|차이|compar|chang|differ", re.I)
_REFERENCE = re.compile(r"그\s*(?:api|경로|엔드포인트)|이\s*(?:api|경로)|지난번에 본|"
                        r"\b(?:it|this api|that api|that route)\b", re.I)


def is_comparison(question: str) -> bool:
    return bool(_COMPARE_TIME.search(question) and _COMPARE_ACTION.search(question))


def uses_memory(question: str) -> bool:
    return is_comparison(question) or bool(_REFERENCE.search(question))


_TOPIC_MATCH = {
    "authentication": r"인증|로그인|토큰|권한|\bauth\w*\b|\blog ?in\b",
    "usage": r"사용량|호출\s*(?:량|수|횟수|건수|기록|현황|이력|됐|되었|했|됐는)|"
             r"(?:마지막|최근)\s*호출|몇\s*(?:번|건).*호출|얼마나.*호출|호출.*(?:많|몇\s*(?:번|건))|"
             r"\busage\b|how (?:often|many times)|\b(?:last call|call count|calls)\b",
    "location": r"위치|어느\s*파일|어디.*(?:파일|핸들러|정의|구현)|(?:코드|소스)\s*파일|"
                r"코드.*어디|\b(?:code location|source file|handler location)\b|where.*(?:defined|implemented|handler)",
}
_OTHER_TOPIC = re.compile(
    r"보안\s*점검|프레임워크|취약|우선순위|민감정보|개인정보|파라미터|필드|응답\s*코드|"
    r"데이터베이스|DB\s*테이블|호출\s*관계|영향\s*범위|흐름|요약|한눈에|전체|모든|API들|목록|"
    r"\b(?:framework|priority|vulnerab\w*|fields?|flow|summary|parameters?|database|apis|top)\b", re.I
)
_FOLLOW_UP = {
    "usage": ("이 API가 얼마나 자주 호출됐는지도 궁금하세요?", "Would you like to see how often this API was called?"),
    "authentication": ("이 API에서 인증이 필요한지도 궁금하세요?", "Would you like to check whether this API requires authentication?"),
    "response_fields": ("응답 필드도 보여드릴까요?", "Would you like to see the response fields too?"),
}
_FOLLOW_UP_QUESTION = {
    "usage": "그 API의 호출 횟수를 알려줘.",
    "authentication": "그 API는 인증이 필요한지 알려줘.",
    "response_fields": "그 API의 응답 필드를 알려줘.",
}
_ACCEPT = re.compile(
    r"(?:(?:네{1,3}|예|응{1,3}|어{1,3}|ㅇ{1,4}|좋아요?|그래요?|넵|오케이|ㅇㅋ|yes|yeah|yep|sure|ok(?:ay)?)"
    r"(?:[,.!~… ]*(?:알려|보여|해|진행해|계속해)?\s*(?:줘(?:요|봐)?|주세요|봐|please|ㄱ{1,4}))?"
    r"|ㄱ{1,4}|고고|진행해(?:줘|주세요)?|(?:보여|알려)\s*(?:줘(?:봐|요)?|주세요)|please|go ahead|show me)"
    r"[.!~… ]*", re.I,
)
_RESPONSE_FIELDS_OFFER = re.compile(
    r"응답\s*필드.*(?:보여|알려|확인|살펴).*드릴까요[?？]$|"
    r"(?:would you like|shall i|want me to).*\bresponse fields\b.*\?$", re.I,
)


def _without_routes(question: str) -> str:
    return re.sub(r"(?:https?://[^\s/]+)?/[^\s,]+", " ", question)


def question_topic(question: str) -> str | None:
    # Routes can contain terms like /auth or /usage even when the question is about a different topic.
    question = _without_routes(question)
    if _OTHER_TOPIC.search(question) or is_comparison(question):
        return None
    matches = [topic for topic, pattern in _TOPIC_MATCH.items() if re.search(pattern, question, re.I)]
    return matches[0] if len(matches) == 1 else None


def is_acceptance(question: str) -> bool:
    return bool(_ACCEPT.fullmatch(" ".join(question.split())))


def accepted_follow_up(question: str, history: list[dict]) -> str | None:
    if not history or not is_acceptance(question):
        return None
    last_turn = history[-1]
    offer = re.split(r"\n|(?<=[.!?？])\s+", last_turn["answer"].strip())[-1]
    for target, alternatives in _FOLLOW_UP.items():
        if offer in alternatives:
            return target
    # Older generated replies sometimes offered these fields in their own words.
    if _FIELD_QUESTION.search(_without_routes(last_turn["question"])) and _RESPONSE_FIELDS_OFFER.search(offer):
        return "response_fields"
    return None


def follow_up_question(target: str) -> str:
    return _FOLLOW_UP_QUESTION[target]


def offer_for(api: ApiDetail, question: str, history: list[dict]) -> str | None:
    topic = question_topic(question)
    if topic in ("authentication", "location") and api.usage.reason in ("ok", "not_called"):
        target = "usage"
    elif topic in ("usage", "location") and api.access.auth_summary in ("required", "none", "mismatch"):
        target = "authentication"
    elif request_field_question(question) and {"request", "response"} <= {field.direction for field in api.fields}:
        target = "response_fields"
    else:
        return None
    if any(question_topic(turn["question"]) == target or
           any(phrase in turn["answer"] for phrase in _FOLLOW_UP[target]) for turn in history):
        return None
    return target


def offer_text(target: str, language: str) -> str:
    return _FOLLOW_UP[target][language == "en"]


def suggest_follow_up(api: ApiDetail, question: str, language: str, history: list[dict]) -> str | None:
    target = offer_for(api, question, history)
    return offer_text(target, language) if target else None


_FIELD_QUESTION = re.compile(
    r"필드|파라미터|매개변수|요청\s*(?:본문|값)|응답\s*(?:본문|값)|\b(?:fields?|parameters?|"
    r"(?:request|response) (?:body|values?))\b", re.I
)
_FIELD_VALUES = re.compile(
    r"필드\s*값|(?:요청|응답)\s*값|실제\s*(?:(?:전송|요청|응답)\s*)?값|"
    r"\b(?:field|request|response|actual|real|raw) values?\b", re.I
)
_REQUEST = re.compile(r"요청|입력|파라미터|매개변수|\b(?:request|input|parameters?)\b", re.I)
_RESPONSE = re.compile(r"응답|반환|출력|\b(?:response|return(?:ed)?|output)\b", re.I)


def request_field_question(question: str) -> bool:
    question = _without_routes(question)
    if not _FIELD_QUESTION.search(question) or _RESPONSE.search(question) or _FIELD_VALUES.search(question):
        return False
    other_words = _FIELD_QUESTION.sub("", question)
    return not _OTHER_TOPIC.search(other_words) and not question_topic(other_words)


def field_guidance(api: ApiDetail, question: str, language: str) -> str | None:
    """Explain a missing field schema and point to synthetic test data for actual values."""
    question = _without_routes(question)
    if not _FIELD_QUESTION.search(question):
        return None
    values = bool(_FIELD_VALUES.search(question))
    response = bool(_RESPONSE.search(question))
    request = bool(_REQUEST.search(question))
    directions = {"request", "response"} if response and request else {"response"} if response else {"request"}
    missing = directions - {field.direction for field in api.fields}
    if not missing and not values:
        return None

    label = f"{api.method} {api.path_template.split('?')[0]} ({api.service})"
    ko = language == "ko"
    paragraphs = []
    if missing:
        definitions = {
            frozenset(("request",)): ("요청", "request", "requestBody 또는 parameters", "requestBody or parameters"),
            frozenset(("response",)): ("응답", "response", "responses", "responses"),
            frozenset(("request", "response")): ("요청·응답", "request or response",
                                                "requestBody 또는 parameters와 responses",
                                                "requestBody or parameters, and responses"),
        }
        kind_ko, kind_en, section_ko, section_en = definitions[frozenset(missing)]
        if ko:
            paragraphs.extend([
                f"{label}의 {kind_ko} 필드 정보가 아직 수집되지 않았어요.",
                f"필드 이름과 타입을 보려면 연동 → API 명세에서 {api.service}의 OpenAPI JSON을 등록하거나 갱신해 주세요. "
                f"이 API의 {section_ko}에 필드 정의를 넣으면, 분석 결과가 갱신된 뒤 API 상세의 필드 탭에서 확인할 수 있어요.",
            ])
        else:
            paragraphs.extend([
                f"SADE has no collected {kind_en} field definitions for {label} yet.",
                f"To see field names and types, go to Connect → Specifications and upload or update the OpenAPI JSON for {api.service}. "
                f"Include this API's field definitions in {section_en} and check the Fields tab after the analysis refreshes.",
            ])
    elif ko:
        paragraphs.append(f"{label}의 필드 이름과 타입은 API 상세의 필드 탭에서 볼 수 있어요.")
    else:
        paragraphs.append(f"The Fields tab shows the collected field names and types for {label}.")

    if values:
        if ko:
            body = "응답 본문" if directions == {"response"} else "요청·응답 본문" if response else "요청 본문"
            paragraphs.append(f"실제 전송값이 궁금하면 테스트 환경에서 가상 데이터로 호출해 보세요. "
                              f"사용한 API 클라이언트에서 {body}을 확인할 수 있어요.")
        else:
            body = "the response body" if directions == {"response"} else "the request and response" if response else "the request body"
            paragraphs.append(f"To inspect actual values, send a request with synthetic data in a test environment and check {body} in your API client.")
    return "\n\n".join(paragraphs)


def response_field_answer(api: ApiDetail, language: str) -> str:
    guidance = field_guidance(api, follow_up_question("response_fields"), language)
    if guidance is not None:
        return guidance
    fields = list(dict.fromkeys(".".join(field.field_path) or field.name
                                for field in api.fields if field.direction == "response"))
    label = f"{api.method} {api.path_template.split('?')[0]}"
    names = ", ".join(fields[:8])
    if language == "ko":
        more = "\n\n나머지는 API 상세의 필드 탭에서 볼 수 있어요." if len(fields) > 8 else ""
        return f"{label}의 응답에는 {names} 필드가 있어요.{more}"
    more = "\n\nSee the Fields tab for the remaining fields." if len(fields) > 8 else ""
    return f"The response fields for {label} are {names}.{more}"


_CHECK_TERMS = {
    "shadow": r"shadow|[섀쉐]도우?|미등록",
    "zombie": r"zombie|좀비|미사용|호출이\s*없는|호출\s*수가?\s*0|unused",
    "인증": r"인증|로그인|\bauth(?:entication|enticate\w*)?\b",
    "권한": r"권한|(?<![가-힣])인가(?![가-힣])|authorization|permissions?",
    "로그": r"로그(?!인)|접속\s*기록|\blog(?:s|ging)?\b",
    "보관": r"보관(?!소)|보존|retention|retain\w*",
    "암호화": r"암호화|encrypt\w*",
    "명세": r"명세|openapi|spec(?:ification)?s?\b",
    "토큰": r"토큰|tokens?",
    "개인정보": r"개인\s*정보|personal data|\bpii\b",
}
_CHECK_STOP = set(
    "api apis sade 조치 점검 기준 방법 보안 항목 관리 가이드 확인 기간 알려줘 어떻게 뭐야 있어 "
    "the what how for about do we should can is to check checks security guide".split()
)


def _check_terms(text: str) -> set[str]:
    # Normalize both sides so an English topic can match the Korean wording in the catalog.
    text = text.casefold()
    for term, pattern in _CHECK_TERMS.items():
        text = re.sub(pattern, f" {term} ", text)
    words = re.findall(r"[a-z]{2,}|[가-힣]{2,}", text)
    return {re.sub(r"(?:에서는|에서|으로|은|는|이|가|을|를|의|에)$", "", w) if len(w) > 2 else w
            for w in words} - _CHECK_STOP


def check_relevance(question: str, check: dict) -> int:
    """Rank direct check matches above related actions and evidence labels."""
    query = _check_terms(_without_routes(question))
    if not query:
        return 0
    labels = " ".join([check.get("applies_to") or "", *(check.get("sources") or [])])
    return (4 * len(query & _check_terms(check.get("question") or ""))
            + 2 * len(query & _check_terms(check.get("action") or ""))
            + len(query & _check_terms(labels)))


def find_document_evidence(question: str, document: str) -> list[dict[str, str]]:
    """Find bounded excerpts in the infrastructure document saved in AI settings."""
    words = set(re.findall(r"[a-z0-9가-힣]{2,}", question.casefold()))
    stop = {"the", "what", "about", "에서", "우리", "알려줘", "뭐야", "있어", "어떻게"}
    words -= stop
    # Retain keyword stems for common Korean particles without changing the quoted document.
    words = {re.sub(r"(?:에서는|에서|으로|은|는|이|가|을|를|의)$", "", w) if len(w) > 2 else w for w in words}
    heading = ""
    hits = []
    for block in re.split(r"\n\s*\n|(?=^#{1,6}\s)", document, flags=re.M):
        if not block.strip():
            continue
        block = block.strip()
        first, _, text = block.partition("\n")
        if re.match(r"^#{1,6}\s", first):
            heading = first.lstrip("# ").strip()[:120]
            block = text.strip()
        if not block:
            continue
        content = block[:1200]
        title = heading.casefold()
        folded = content.casefold()
        score = sum(2 * (word in title) + (word in folded) for word in words if len(word) > 1)
        if score:
            hits.append((score, {"section": heading, "excerpt": content}))
    hits.sort(key=lambda hit: -hit[0])
    return [hit for _, hit in hits[:3]]


def _usage(api: ApiListItem, ko: bool) -> str:
    if api.usage.reason in ("ok", "not_called"):
        return f"{api.usage.calls:,}건" if ko else f"{api.usage.calls:,} calls"
    if api.usage.reason == "no_logs_for_service":
        return "서비스 로그 없음" if ko else "no service logs"
    return "호출 수 확인 불가" if ko else "call count unverified"


def compare_api(conn, run: results.Run, api: ApiDetail, language: str) -> str:
    ko = language == "ko"
    label = f"{api.method} {api.path_template} ({api.service})"
    basis = (run.inputs.get("input_scope"), run.settings_version, run.rule_version, run.priority_rule_version)
    previous = None
    if all(isinstance(value, str) and value.strip() for value in basis):
        previous = conn.execute(
            "SELECT run_id, finished_at, log_window FROM result.run WHERE status='done'"
            " AND (finished_at, run_id)<(%s,%s) AND inputs->>'input_scope'=%s AND settings_version=%s"
            " AND rule_version=%s AND priority_rule_version=%s ORDER BY finished_at DESC, run_id DESC LIMIT 1",
            (run.finished_at, run.run_id, *basis),
        ).fetchone()
    if previous is None:
        return (f"{label}의 현재 결과를 찾았어요. 같은 수집 범위와 판정 기준의 이전 분석이 없어요." if ko else
                f"I found {label} in the selected analysis. No earlier analysis has matching inputs and rules.")

    payload = results.get_api(conn, previous["run_id"], api.api_key, listed_only=True)
    before_date, now_date = (previous["finished_at"].isoformat(timespec="minutes"), run.finished_at.isoformat(timespec="minutes"))
    period = f"{before_date} → {now_date}"
    if payload is None:
        return (f"{label}은 현재 목록에 있어요. 이전 분석 목록에서는 찾지 못했어요.\n- 분석 비교 {period}" if ko else
                f"{label} is listed in the selected analysis. It was absent from the previous inventory.\n- Analyses {period}")

    before = ApiListItem.model_validate({**payload, "api_ref": api.api_ref})
    auth_ko = {"required": "필수", "none": "인증 선언 없음", "mismatch": "근거 불일치", "unknown": "확인 필요"}
    spec_ko = {"documented": "명세 등록", "shadow": "섀도 API", "not_in_spec": "명세에서 찾지 못함", "unknown": "확인 필요"}
    fallback = "미평가" if ko else "not assessed"
    values = (
        ("인증" if ko else "Authentication", before.access.auth_summary, api.access.auth_summary, auth_ko),
        ("명세" if ko else "Specification", before.status, api.status, spec_ko),
        ("우선순위" if ko else "Priority", before.priority.grade or fallback, api.priority.grade or fallback, {}),
    )
    changes = [f"- {name} {labels.get(old, old) if ko else old} → {labels.get(new, new) if ko else new}"
               for name, old, new, labels in values if old != new]
    if _usage(before, ko) != _usage(api, ko):
        heading = "수집 로그의 호출 기록" if ko else "Calls in the collected logs"
        changes.append(f"- {heading} {_usage(before, ko)} → {_usage(api, ko)}")
        if (not run.log_window or previous["log_window"] != run.log_window) and all(
            item.usage.reason in ("ok", "not_called") for item in (before, api)
        ):
            changes.append("- 두 분석의 로그 기간이 같다고 확인할 수 없어요." if ko else
                           "- The two log windows are not confirmed to be identical.")
    if changes:
        first = f"{label}의 두 분석 결과가 달라요." if ko else f"Results for {label} changed between the two analyses."
    else:
        first = (f"{label}의 인증·명세·우선순위·호출 기록은 같아요." if ko else
                 f"Authentication, specification, priority and recorded usage for {label} are unchanged.")
    return "\n".join([first, *changes, f"- {'분석 비교' if ko else 'Analyses'} {period}"])
