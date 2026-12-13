"""Resolve short replies from the saved chat, keeping dashboard identifiers out of model prompts."""
import re

from sade_backend.services import ai_chat_evidence as evidence

# Resolve "the second one" against the actual linked rows, never a freshly sorted/global list.
_ORDINAL = re.compile(r"(?<![\d가-힣])((?:첫|두|세|네|다섯|여섯|일곱|여덟|아홉|열)(?=\s*번\s*째)|\d{1,5})\s*"
                      r"(?:번\s*째|번(?!\s*(?:호출|접속|요청|전송|조회|실행|이상|미만|이하|넘게)))|"
                      r"\b(first|second|third|fourth|fifth|last)\s+(?:one|api)\b|마지막\s*(?:항목|번째|거|꺼|api)", re.I)
_NUMBER = {word: i for i, word in enumerate(("첫", "두", "세", "네", "다섯", "여섯", "일곱", "여덟", "아홉", "열"), 1)}
_NUMBER.update({"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5})
_RECALL_REVIEW = re.compile(r"(?:아까|방금|앞서|이전|먼저|처음).{0,20}(?:추천|조치하라|뽑아|골라|우선순위)|"
                             r"(?:추천해?\s*준|추천한)\s*(?:\S+\s*)?api|(?:earlier|previous) recommendation", re.I)
_RECALL_API = re.compile(r"(?<![가-힣])(?:그|방금|앞서|직전|아까)\s*(?:(?:말한|물어본|본|그)\s*)?(?:api|경로|엔드포인트)|"
                         r"\b(?:that|previous) (?:api|route)\b", re.I)
_HANDOFF = re.compile(r"(?:그\s*(?:사람|분|팀)|담당자|담당\s*팀)(?:한테|에게|께|에).*(?:전달|공유|알리|말|설명|보내|요청|알려)", re.I)
_ROUTE = re.compile(r"/[a-z0-9_{]", re.I)
_LINK = re.compile(r"(?:링크|바로가기|상세\s*(?:열어|보여)|이동해|\blink\b|open (?:the )?details)", re.I)
_FOCUS_QUESTION = re.compile(r"^(?:(?:그럼|그러면|그중|그\s*중|그)\s*)?"
                             r"(?:(?:첫|두|세|네|다섯|여섯|일곱|여덟|아홉|열|\d{1,5})\s*(?:번(?:째)?|번째))"
                             r"\s*(?:것|거|건|api)?(?:은|는|도)?[?？! ]*$", re.I)
_TOPIC_QUESTIONS = {
    "owner": "담당자는 누구야?", "usage": "호출 횟수는?", "authentication": "인증은 필요해?",
    "location": "코드 위치는?", "request_fields": "요청 필드는?", "response_fields": "응답 필드는?",
    "priority": "우선순위는?", "link": "상세 링크 알려줘",
    "status": "명세 등록 여부는?", "status_codes": "HTTP 상태 코드는?",
}


def offered_detail(question: str, turns: list[dict]) -> str | None:
    if not turns or not evidence.is_acceptance(question):
        return None
    state = turns[-1].get("dialog_state")
    if state is not None:
        action = state.get("pending")
        return action if action in ("authentication", "usage", "response_fields") else None
    # Chats saved before action IDs existed used the text of the offer.
    return evidence.accepted_follow_up(question, turns[-1:])


def _refs(turn: dict) -> list[str]:
    return list(dict.fromkeys(link["api_ref"] for link in (turn.get("api_links") or [])))


def referenced_api(question: str, turns: list[dict]) -> tuple[str | None, bool]:
    """Return a saved ref and whether an explicit reference failed to resolve."""
    if _ROUTE.search(question):
        return None, False
    ordinal = _ORDINAL.search(question)
    review = _RECALL_REVIEW.search(question)
    handoff = _HANDOFF.search(question) and turns and (turns[-1].get("dialog_state") or {}).get("topic") == "owner"
    if not (ordinal or review or handoff or _RECALL_API.search(question)):
        return None, False
    number = None
    if ordinal:
        word = (ordinal[1] or ordinal[2] or "last").lower()
        number = int(word) if word.isdigit() else _NUMBER.get(word, -1)
    for turn in reversed(turns):
        refs = _refs(turn)
        view = turn.get("inventory_context") or {}
        state = turn.get("dialog_state") or {}
        if review and not (state.get("topic") == "review" or view.get("review")):
            continue
        if ordinal:
            if not refs or not ("page_start" in view or view.get("review") or len(refs) > 1
                                or state.get("topic") == "review" or view.get("next_offset")):
                continue
            offset = view.get("page_start", max(0, view.get("next_offset", 0) - len(refs)))
            if number == -1:
                return refs[-1], False
            if offset < number <= offset + len(refs):
                return refs[number - offset - 1], False
            if 1 <= number <= len(refs):
                return refs[number - 1], False
            if offset == 0:
                return None, True
            # "5번" after the page with 11~12 is on an earlier page of the same list
            continue
        if len(refs) == 1:
            return refs[0], False
        if refs or view:
            break
    return None, bool(ordinal or review)


def follow_up_topic(question: str, turns: list[dict]) -> str:
    """'두 번째는?' asks for the same property as the preceding detail question."""
    if turns and _FOCUS_QUESTION.fullmatch(question.strip()):
        previous_topic = (turns[-1].get("dialog_state") or {}).get("topic")
        return _TOPIC_QUESTIONS.get(previous_topic, question)
    # The subject has already been resolved to a run-scoped reference. Parse
    # the remaining predicate in the same way as a direct API detail question.
    if ordinal := _ORDINAL.search(question):
        prefix = re.sub(r"^(?:그럼|그러면|그\s*중(?:에|에서)?|목록에서)?\s*$", "", question[:ordinal.start()].strip())
        rest = re.sub(r"^\s*(?:항목|것|거|건)?(?:은|는|의|도)?\s*", "", question[ordinal.end():])
        return (prefix + " " + rest).strip() or question
    if _RECALL_REVIEW.search(question):
        return re.sub(r"^(?:아까|방금|앞서|이전(?:에)?|먼저|처음에?)?\s*(?:추천한|추천해\s*준|추천했던|골라준)"
                      r"\s*(?:[가-힣]+\s*)?api", "이 API", question, count=1, flags=re.I)
    return _RECALL_API.sub("이 API", question, count=1)


def wants_link(question: str) -> bool:
    return bool(_LINK.search(question))


def implicit_focus(question: str, screen: list[str], turns: list[dict]) -> str | None:
    """A bare continuation keeps the conversation target until the user switches the panel."""
    if len(screen) != 1 or not turns or _ROUTE.search(question):
        return None
    if re.search(r"화면|현재|지금|선택|여기|보고\s*있는|이\s*api|열려|열린|\b(?:this|selected|open|current)\b", question, re.I):
        return None
    state = turns[-1].get("dialog_state") or {}
    if state.get("screen") == screen[0]:
        refs = _refs(turns[-1])
        if len(refs) == 1:
            return refs[0]
    return None


def model_history(turns: list[dict]) -> list[dict]:
    """Only send bounded dialogue text. Team and user accounts are for the local UI."""
    context = []
    for turn in turns[-4:]:
        if (turn.get("dialog_state") or {}).get("topic") == "owner":
            continue
        context.append({"question": turn["question"], "answer": turn["answer"][:1200]})
    return context
