"""Scope follow-ups to the displayed assessment rather than unrelated inventory rows."""
import re


_OVERVIEW = re.compile(r"몇\s*(?:개|건|가지)|개수|건수|요약|현황|결과|어때|보여|화면\s*봐|how many|summary|totals?", re.I)
_FOLLOW = re.compile(r"(?:이|그|해당|같은|방금)\s*(?:항목|점검|체크)|조치|어떻게|왜|이유|근거|미충족|개선|고쳐|해결|"
                     r"what about|fix|why|that check|remediat", re.I)
_SIMPLE_ACTION = re.compile(r"(?:어떻게|뭘|무엇을|조치|고쳐|해결|개선|수정)", re.I)
_SIMPLE_REASON = re.compile(r"미충족|취약|판정|점검\s*결과|몇\s*(?:개|건)|결과|상태")
_SPECIFIC = re.compile(r"예시|코드|담당|목록|리스트|구체|상세|자세|작성|메일|슬랙|보고|우선|단계|비교|대상\s*API", re.I)


def overview(body) -> bool:
    q = body.question
    if body.check_id or re.search(r"\d\.\d|(?:취약|위험|해당|미충족)\s*(?:한\s*)?API|API\s*(?:는|가|총)?\s*몇", q, re.I):
        return False
    scoped = (re.search(r"(?:보안|프레임워크)\s*점검|점검\s*항목|assessment|framework checks", q, re.I)
              or (body.page == "/assessments" and re.search(r"항목|점검|취약|증적\s*부족|이\s*화면|여기|checks?", q, re.I)))
    return bool(scoped and _OVERVIEW.search(q) and not _SPECIFIC.search(q))


def follow_up(body, turns: list[dict], explicit: set[str], initial: str | None) -> str | None:
    if explicit:
        ids = [n for n in explicit if "-" in n]
        return ids[0] if len(ids) == 1 else None
    if body.check_id:
        return body.check_id
    if body.api_refs or not turns or not _FOLLOW.search(body.question) or re.search(
            r"/[a-z0-9_{]|(?:이|그|다른)\s*api|새로운\s*항목|다른\s*항목", body.question, re.I):
        return None
    state = turns[-1].get("dialog_state")
    if state is None:  # Legacy chats stored the initial check only.
        return initial
    return state.get("check_id")


def summary(data: dict, ko: bool) -> str:
    counts = data["summary"]
    total = sum(counts.values())
    if ko:
        return (f"전체 점검 항목 {total:,}개 중 취약 판정은 {counts['fail']:,}개예요.\n\n"
                f"양호 {counts['pass']:,}개, 증적 부족 {counts['unknown']:,}개, 담당자 점검 {counts['manual']:,}개, "
                f"해당 없음 {counts['not_applicable']:,}개예요.")
    return (f"{counts['fail']:,} out of {total:,} checks failed.\n\n"
            f"Passed {counts['pass']:,}, insufficient evidence {counts['unknown']:,}, "
            f"manual review {counts['manual']:,}, not applicable {counts['not_applicable']:,}.")


def direct_answer(check: dict, question: str) -> str | None:
    """Keep IDs, counts and remediation together. Leave complex explanations to the provider."""
    if _SPECIFIC.search(question):
        return None
    heading = f"{check['id']}  {check['question']}"
    if _SIMPLE_ACTION.search(question) and not re.search("왜|이유", question):
        return heading + "\n\n" + check["action"]
    if not _SIMPLE_REASON.search(question):
        return None
    label = {"fail": "취약", "pass": "양호", "unknown": "증적 부족", "manual": "담당자 점검",
             "not_applicable": "해당 없음"}[check["status"]]
    counts = check["counts"]
    if counts:
        return (f"{heading}\n\n판정은 {label}입니다. 대상 {counts['targets']:,}개 중 미충족 {counts['fail']:,}개, "
                f"충족 {counts['pass']:,}개, 증적 부족 {counts['unknown']:,}개예요.")
    return f"{heading}\n\n판정은 {label}입니다. {check.get('reason') or ''}".strip()
