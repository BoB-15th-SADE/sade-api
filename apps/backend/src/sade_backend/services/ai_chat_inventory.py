"""Read-only dashboard tools. Resolve the scope in the application, never ask a model to count a sample."""
from dataclasses import dataclass, field
import hashlib
import json
import re

from sade_backend import api_ref
from sade_backend.models import ApiListItem
from sade_backend.services import ai_chat_evidence, ai_models as m, framework_checks, results
from sade_backend.services.inventory_priority import reason_labels

PAGE_SIZE = 10
_SCREEN = re.compile(r"화면|여기|대시보드|(?:현재|지금|이)\s*목록|(?:current|this) (?:view|screen|page)", re.I)
_SUBSET = re.compile(r"그\s*중|그\s*안|그중에서|거기서|그\s*\d+\s*개|이\s*중|위\s*목록|얘네|이들|of (?:these|those|them)|among", re.I)
_COUNT = re.compile(r"몇\s*(?:개|건|종|곳|개소)|개수|갯수|건수|(?:api|엔드포인트)\s*수|얼마나|how many|\bcount\b", re.I)
_LIST = re.compile(r"목록|리스트|나열|어떤\s*api|뭐\s*있|뭐가\s*있|보여\s*줘|보여\s*주세|list\b|show (?:me|them)", re.I)
_NEXT = re.compile(
    r"(?:(?:ㅇㅇ|어어?|응|네|ㄱㄱ)\s*)?(?:다음|남은|계속|더|나머지|이어서|next|more)"
    r"(?:\s*(?:\d+\s*개|페이지|목록|거|것|건|꺼|항목|page))?(?:도|를|을)?"
    r"(?:\s*(?:보여|알려|이어|진행해)\s*(?:줘(?:요|봐)?|주세요|봐)?|\s*ㄱㄱ)?[.!?~ ]*", re.I)
_CORRECT = re.compile(r"(\d[\d,]{0,10})\s*(?:개|건)\s*(?:가?\s*있|인데|잖|라|아니|가?\s*맞|야|라고)|(?:there are|should be)\s+([\d,]+)", re.I)
_ALL = re.compile(r"필터\s*(?:빼|제외|해제|무시)|전체\s*(?:분석|기준|에서|서비스)|unfiltered|across all", re.I)
_DETAIL = re.compile(r"/[a-z0-9_{]|요청|응답|필드\s*(?:수|몇|개수)|"
                     r"조치|수정|위험|왜|이유|근거|방법|절차|설명|비교|차이|호출\s*(?:수|횟수|건수)|"
                     r"호출이?\s*0|호출\s*기록|(?:점검|분석)\s*항목|(?:제외|빼고|말고|except)|"
                     r"how (?:do|to)|why\b|explain|remediat|(?:request|response) fields?|how many (?:calls|requests)", re.I)
_SUMMARY = re.compile(r"(?:민감정보|개인정보).*(?:유형별|종류별|분포)|(?:유형별|종류별).*(?:민감정보|개인정보)")
_RANK = re.compile(r"가장\s*(?:위험|시급)|제일\s*(?:위험|시급)|먼저\s*(?:볼|봐|조치|확인)|우선순위.*높|highest priority", re.I)
_STATE_DEFINITION = re.compile(
    r"차이|다른\s*점|어떻게\s*(?:다|달)|비교|구분|뜻|정의|개념|뭐(?:야|지|예요)|뭔(?:지|데)|무엇|"
    r"\b(?:differ\w*|versus|vs|define|definition|what (?:is|are)|compare)\b", re.I)
_PAIR_REFERENCE = re.compile(r"둘|두\s*(?:가지|종류|유형|상태)|각각|\b(?:both|each|the two|respectively)\b", re.I)
_PAIR_MORE = re.compile(r"더\s*많|어느\s*쪽이\s*많|\bwhich\b.*\b(?:more|larger|higher)\b", re.I)
_STATE_PAIR = "shadow,zombie"
_TOTAL = re.compile(
    r"(?:전체|총|모든|우리|현재|지금|등록된|수집된|분석한|분석된|확인된|여기|이|서비스|의|에|서|\s)*"
    r"(?:api|엔드포인트)(?:는|가|를|의|들|이|도|\s|총|전체)*(?:몇|개수|건수|갯수|수|목록|리스트|얼마|보여).*"
    r"|(?:how many|list|count)\s+(?:total |all )?apis?\s*(?:are there)?[?.! ]*", re.I)

_NAMES = framework_checks.LABELS
_ALIASES = {
    "email": ("이메일", "이메일주소", "메일주소", "메일", "e-mail"),
    "rrn": ("주민번호", "주민등록번호", "주민등록증"),
    "phone": ("휴대폰", "휴대전화", "핸드폰", "휴대폰번호", "핸드폰번호", "전화번호"),
    "access_token": ("액세스토큰", "엑세스토큰", "접근토큰"),
    "account_number": ("계좌번호", "계좌정보"),
}
# First match per dimension. The Overview's "external access" includes partners, "public" doesn't.
_RULES = {
    "access_scope": [
        (r"외부접근|externalaccess", "public,partner"),
        (r"협력사|제휴|파트너|partner", "partner"),
        (r"내부|사내|internal", "internal"),
        (r"외부|공개|공인|public|exposed", "public"),
    ],
    "state": [(r"섀도|쉐도|shadow", "shadow"), (r"좀비|미사용|zombie", "zombie")],
    "auth": [(r"인증(?:이)?(?:불일치|다른)", "mismatch"), (r"인증(?:이)?(?:필수|필요|있는)", "required"),
             (r"인증(?:이)?(?:없는|없음|없이|미선언)", "none")],
    "status": [(r"명세(?:에|에서)?(?:누락|없는|미등록)", "not_in_spec")],
}
_TITLES = {
    "access_scope": {"public": "외부 노출", "partner": "협력사", "public,partner": "외부 접근(공개 및 협력사)",
                     "internal": "내부", "unknown": "접근 범위 미확인"},
    "state": {"shadow": "Shadow", "zombie": "Zombie", _STATE_PAIR: "Shadow 또는 Zombie"},
    "sensitive": {"true": "민감정보 포함", "false": "민감정보 미탐지"},
    "auth": {"required": "인증 필수", "mismatch": "인증 불일치", "none": "인증 선언 없음"},
    "status": {"not_in_spec": "명세 누락"},
}


@dataclass
class Answer:
    text: str
    context: dict | None = None
    items: list[ApiListItem] = field(default_factory=list)

    def links(self, text: str) -> list[m.AssessmentChatLink]:
        """Bind each listed path to that exact service, even when two services share a route."""
        links = []
        lines = iter(re.finditer(r"^- .+$", text, re.M))
        for item, line in zip(self.items, lines, strict=False):
            path = item.path_template.split("?")[0]
            prefix = f"- {item.method} "
            if path.startswith("/") and line[0].startswith(prefix + path + " "):
                start = line.start() + len(prefix)
                links.append(m.AssessmentChatLink(start=start, end=start + len(path), api_ref=item.api_ref))
        return links


def filters_for(values: dict[str, str]) -> results.ApiFilters:
    filters = {}
    for key, value in values.items():
        if key in ("q", "scan_id", "added_since_run_id", "added_since_scan_id", "analysis_status"):
            filters[key] = value
        elif key in ("sensitive", "gateway_bypass"):
            filters[key] = value == "true"
        else:
            parts = (value.upper() if key == "method" else value).split(",")
            filters[key] = tuple(sorted({v.strip() for v in parts if v.strip()}))
    return results.ApiFilters(**filters)


def _criteria(question: str) -> dict[str, str]:
    q = "".join(question.lower().split())
    words = set(re.findall("[a-z0-9_]+", question.lower()))
    labels = set()
    for label, name in _NAMES.items():
        if label in words or ("_" in label and label.replace("_", " ") in question.lower()) or name.replace(" ", "") in q:
            labels.add(name)
    for label, aliases in _ALIASES.items():
        if any(a in q for a in aliases):
            labels.add(_NAMES[label])
    if "메일주소" in q:
        labels.discard("주소")
    filters = {}
    if labels:
        filters["label"] = ",".join(k for k, v in _NAMES.items() if v in labels)
    elif re.search(r"민감정보|개인정보|민감한|sensitive|pii", q):
        filters["sensitive"] = "true"
    for key, rules in _RULES.items():
        for pattern, value in rules:
            if re.search(pattern, q):
                filters[key] = value
                break
    grades = sorted(set(re.findall(r"p[1-5](?!\d)", q)))
    if grades:
        filters["priority_grade"] = ",".join(grades).upper()
    methods = words.intersection({"get", "post", "put", "delete", "patch", "head", "options"})
    if methods:
        filters["method"] = ",".join(sorted(methods)).upper()
    service = re.search(r"(?<![\w-])([a-zA-Z0-9_.-]+-service)(?![a-zA-Z0-9_-])", question)
    if service:
        filters["service"] = service[1]
    if all(re.search(pattern, q) for pattern, _ in _RULES["state"]):
        filters["state"] = _STATE_PAIR
    elif "미등록" in q and "status" not in filters:
        filters["state"] = "shadow"
    return filters


def _describe(values: dict[str, str], ko: bool) -> str:
    parts = []
    for key in ("service", "method", "priority_grade", "state", "access_scope", "auth", "status", "label", "sensitive"):
        if key not in values:
            continue
        value = values[key]
        if key == "label":
            names = dict.fromkeys(_NAMES.get(x, x) if ko else x for x in value.split(","))
            parts.append((" 또는 " if ko else " or ").join(names) + (" 포함" if ko else ""))
        else:
            parts.append(_TITLES.get(key, {}).get(value, value) if ko else value)
    return ", ".join(parts)[:180]


def _digest(values: dict) -> str:
    # A saved conversation must not contain raw search text or leak it to a model.
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest() if values else ""


def _state_definition(state: str, ko: bool) -> str:
    # The asset badge in mapping/deployment_state.py needs an observed call for Shadow.
    if ko:
        shadow = "공식 명세에 없는데 실제 호출이 확인된 API"
        zombie = "배포 기록이나 코드, 명세에 남아 있지만 충분한 관측 기간 동안 호출이 없었던 API"
        if state == _STATE_PAIR:
            return f"Shadow는 {shadow}, Zombie는 {zombie}예요."
        return f"{state.title()}는 {shadow if state == 'shadow' else zombie}예요."
    shadow = "A Shadow API received calls but is missing from the official specification."
    zombie = ("A Zombie API appears in deployment records, code or a specification and had no calls "
              "during the verified observation window.")
    if state == _STATE_PAIR:
        return f"{shadow} {zombie}"
    return shadow if state == "shadow" else zombie


def _state_counts(conn, run_id, combined, scope, ko, compare):
    # Intersect each badge with the visible selection, including a single-state filter.
    allowed = combined["state"].split(",")
    shadow, zombie = (
        results.count_apis(conn, run_id, filters_for({**combined, "state": state})) if state in allowed else 0
        for state in ("shadow", "zombie")
    )
    title = _describe({k: v for k, v in combined.items() if k != "state"}, ko)
    if title:
        scope = f"{title} · {scope}"
    text = (f"{scope}으로 Shadow API {shadow:,}개, Zombie API {zombie:,}개예요." if ko
            else f"{scope}, Shadow APIs {shadow:,}, Zombie APIs {zombie:,}.")
    if compare:
        if shadow == zombie:
            return text + (" 두 수가 같아요." if ko else " The counts are equal.")
        larger = "Shadow" if shadow > zombie else "Zombie"
        text += (f" {larger} API가 더 많아요." if ko else f" {larger} APIs are more numerous.")
    return text


def _overview(conn, run_id: str, ko: bool, breakdown: bool) -> Answer:
    counts = results.counts(conn, run_id)
    types = results.sensitive_types(conn, run_id)
    total, sensitive = counts["apis"], counts["sensitive_apis"]
    states = counts["by_state"]
    if ko:
        text = f"현재 분석에서 전체 API {total:,}개 중 {sensitive:,}개에 민감정보가 있어요."
        labels = [f"{_NAMES.get(t['label'], t['label'])} {t['apis']:,}개" for t in types]
    else:
        text = f"{sensitive:,} of {total:,} APIs in this analysis have sensitive data."
        labels = [f"{t['label']} {t['apis']:,}" for t in types]
    if labels:
        text += "\n\n" + ", ".join(labels[:20 if breakdown else 5])[:1500]
    if not breakdown:
        unit = "개" if ko else ""
        text += f"\n\nShadow API {states['shadow']:,}{unit}, Zombie API {states['zombie']:,}{unit}"
    elif labels:
        text += ("\n\n같은 API가 여러 유형에 포함될 수 있어요." if ko else "\n\nAn API may have multiple labels.")
    return Answer(text)


def _list(conn, run, filters, offset, count, header, ctx, ko, review_count=None):
    rows, _ = results.list_apis(conn, run.run_id, filters, "priority", review_count or PAGE_SIZE, None,
                                offset=offset, priority_version=run.priority_rule_version)
    items, lines = [], []
    for row in rows:
        data = results.with_history(row["payload"], row["history"], row["service_sources"])
        item = ApiListItem.model_validate({**data, "api_ref": api_ref.encode(row["api_key"])})
        if review_count and not item.priority.grade:
            break
        line = f"- {item.method} {item.path_template.split('?')[0]} ({item.service}"
        if item.priority.grade:
            line += f", {item.priority.grade}"
        line += ")"
        if len(line) > 2000:
            line = line[:1999] + "…"
        if sum(map(len, lines)) + len(line) > 2400:
            break
        lines.append(line)
        items.append(item)
    if review_count:
        ctx.update(review=True, offer=False)
        if not items:
            return Answer(header + ("\n\n이 범위에는 우선순위가 평가된 API가 없어요." if ko
                                    else "\n\nNo API in this selection has a priority grade."), ctx)
        intro = ("이 중에서 먼저 확인할 API예요." if ko else "Review these matching APIs first.")
        text = f"{header} {intro}\n\n" + "\n".join(lines)
        if len(items) == 1:
            reasons = reason_labels(items[0].priority, "ko" if ko else "en")
            if ko and "P3_EXTERNAL_MEDIUM_IMPACT" in items[0].priority.matched_rules:
                text += "\n\n외부 접근이 가능하고 데이터 영향도가 중간으로 평가됐어요."
            elif reasons:
                text += ("\n\n판단 근거는 " + ", ".join(reasons[:2]) + "입니다." if ko
                         else "\n\nBased on " + ", ".join(reasons[:2]) + ".")
        return Answer(text[:3000], ctx, items)
    end = offset + len(items)
    ctx.update(next_offset=end, offer=end < count, page_start=offset)
    page = f"관리 우선순위 기준 {offset + 1}~{end}번째" if ko else f"By priority, {offset + 1}–{end}"
    text = f"{header}\n\n{page}\n\n" + "\n".join(lines)
    if end < count:
        text += "\n\n" + ("다음 목록도 보여드릴까요?" if ko else "Show the next page?")
    return Answer(text, ctx, items)


def answer(conn, run: results.Run, body: m.AssessmentChatInput, turns: list[dict],
           review_count: int | None = None) -> Answer | None:
    """Resolve explicit inventory questions and continuations of a saved read-only query."""
    q, ko = body.question, body.language == "ko"
    q = re.sub(r"\b((?:shadow|zombie)(?:\s*apis?)?)\s*/\s*(?=shadow|zombie)", r"\1 ", q, flags=re.I)
    if ai_chat_evidence.is_comparison(q) or re.search(r"/[a-z0-9_{]", q, re.I):
        return None
    screen = bool(_SCREEN.search(q))
    previous = (turns[-1].get("inventory_context") or {}) if turns else {}
    criteria = _criteria(q)
    state = criteria.get("state")
    pair_ref = not state and bool(_PAIR_REFERENCE.search(q))
    compare = bool((pair_ref or state == _STATE_PAIR) and _PAIR_MORE.search(q))
    count_requested = bool(_COUNT.search(q) or compare)
    visible = body.inventory_filters if body.page in ("/inventory", "/flows") and not _ALL.search(q) else {}
    if state and not (count_requested or review_count or _RANK.search(q)) and _STATE_DEFINITION.search(q) and not re.search(
            r"조치|위험|해결|대응|방법|우선순위|remediat|risk|priority", q, re.I):
        context = ({"filters": {"state": state}, "screen": _digest(visible), "offer": False}
                   if state == _STATE_PAIR else None)
        return Answer(_state_definition(state, ko), context)
    if count_requested:
        review_count = None  # e.g. "How many P2 priority APIs?" is a count, even after a recommendation.
        if pair_ref:
            prior = previous.get("filters") or (_criteria(turns[-1].get("question", "")) if turns else {})
            if prior.get("state") != _STATE_PAIR and not previous.get("state_pair"):
                return Answer("어떤 두 항목을 각각 집계할까요?" if ko else "Which two categories should I count?")
            criteria["state"] = _STATE_PAIR
    pair_count = count_requested and criteria.get("state") == _STATE_PAIR
    listing = bool(_LIST.search(q)) and not count_requested
    correction = _CORRECT.search(q)
    next_page = bool(_NEXT.fullmatch(q))
    # A short "go ahead" after the last list page must not start an unrelated conversation.
    if ("page_start" in previous and previous.get("next_offset", 0) > previous["page_start"]
            and not previous.get("offer") and ai_chat_evidence.is_acceptance(q)
            and not (turns[-1].get("dialog_state") or {}).get("pending")):
        next_page = True
    # Restore a list across an intervening question about a row. A bare yes only accepts the latest offer.
    if not previous and (next_page or _SUBSET.search(q) or re.search(r"(?:아까|이전|방금|앞서).*(?:목록|리스트)", q)):
        previous = next((t["inventory_context"] for t in reversed(turns) if t.get("inventory_context")), {})
    if not review_count and (previous or body.inventory_filters) and _RANK.search(q) and not count_requested:
        review_count = 1
    if not review_count and _DETAIL.search(q):
        return None
    if correction and not previous and turns:
        # A chat created before structured queries were saved can still be corrected.
        prior = _criteria(turns[-1]["question"])
        if prior and _COUNT.search(turns[-1]["question"]):
            previous = {"filters": prior}
    accepted = previous.get("offer") and ai_chat_evidence.is_acceptance(q)
    advance = bool(previous and (next_page or accepted))
    if advance:
        review_count = None
    has_api = bool(re.search("api|엔드포인트|endpoint", q, re.I))
    subset = bool(_SUBSET.search(q) or re.search(r"(?:아까|이전|방금|앞서).*(?:목록|리스트)", q))
    inherit = bool(previous and not screen and not _ALL.search(q) and (
        advance or correction or subset or (pair_count and pair_ref) or (not criteria and listing and not has_api)
        or (review_count and not criteria and not re.search(r"전체|모든|\ball\b", q, re.I))
    ))
    if review_count and not (criteria or inherit or body.inventory_filters or body.inventory_filters_incomplete):
        return None  # Global ranking and API-specific questions use the full review evidence.
    if not (review_count or criteria or inherit or has_api or screen):
        return None
    if _SUMMARY.search(q) and not body.inventory_filters:
        return _overview(conn, run.run_id, ko, True)
    if screen and not (count_requested or listing or criteria or review_count):
        if body.api_refs:
            return None  # The API or flow that's open takes precedence.
        if body.page == "/overview":
            return _overview(conn, run.run_id, ko, False)
        if body.page != "/inventory" and not (body.page == "/flows" and body.inventory_filters):
            return None
    elif not (review_count or count_requested or listing or advance or correction or subset
              or (criteria and has_api and re.search("있어|있나|있니", q))):
        return None
    if not (review_count or criteria or inherit or screen or _TOTAL.fullmatch(q)):
        return None  # A metric we couldn't identify must not fall back to the grand total.
    if subset and not (inherit or body.inventory_filters or screen):
        return None
    if len({_NAMES[x] for x in criteria.get("label", "").split(",") if x}) > 1 and not re.search(
            r"또는|이거나|하나라도|\bor\b", q, re.I):
        return Answer("두 유형을 각각 집계할까요? 한 번에 한 유형씩 물어보시면 중복 없이 확인할 수 있어요." if ko
                      else "Please ask for one data type at a time, or specify whether either label can match.")
    if body.inventory_filters_incomplete and not _ALL.search(q):
        return Answer("현재 화면의 필터를 모두 확인할 수 없어요. 검색어나 선택한 조건을 줄여 주세요." if ko
                      else "The current filters were incomplete. Shorten the search or reduce the selection.")
    if inherit and previous.get("screen", "") != _digest(visible):
        return Answer("화면 필터가 바뀌었어요. 현재 화면 기준으로 다시 질문해 주세요." if ko
                      else "The screen filters changed. Please ask again for the current view.")
    requested = dict(previous["filters"]) if inherit else {}
    combined = dict(visible)
    for source in (requested, criteria):
        for key, val in source.items():
            if key in combined:
                # A subset can only narrow the previous scope, never silently replace it.
                if pair_count and key == "state" and val == _STATE_PAIR:
                    continue
                common = set(combined[key].split(",")) & set(val.split(","))
                if not common:
                    if key == "label":
                        return Answer("두 민감정보 유형의 교집합은 현재 필터로 확인할 수 없어요. 한 유형씩 조회해 주세요." if ko
                                      else "This filter cannot intersect two sensitive labels. Please ask for one at a time.")
                    return Answer("이전 조건과 새 조건을 동시에 만족하는 API가 없어요. ‘전체 기준’으로 다시 물어보세요." if ko
                                  else "The requested filters conflict. Ask for an unfiltered count.")
                val = ",".join(v for v in val.split(",") if v in common)
            combined[key] = val
    # Only retain criteria derived from the question. Screen search terms stay on the client.
    requested = {key: combined[key] for key in requested.keys() | criteria.keys()}
    scope = ("현재 화면 기준" if ko else "Current view") if visible else ("현재 분석 기준" if ko else "Current analysis")
    if pair_count:
        context = {"filters": requested, "screen": _digest(visible), "offer": False, "state_pair": True}
        return Answer(_state_counts(conn, run.run_id, combined, scope, ko, compare), context)
    filters = filters_for(combined)
    count = results.count_apis(conn, run.run_id, filters)
    ctx = {"filters": requested, "screen": _digest(visible), "offer": count > 0, "next_offset": 0}
    title = _describe(combined, ko)
    noun = ("항목" if ko else "records") if combined.get("kind", "api") != "api" else "API"
    subject = f"{title} {noun}".strip()
    header = (f"{scope}으로 {subject}는 {count:,}개예요." if ko else f"{scope}, {subject} — {count:,}.")
    if correction:
        header = ("다시 집계했어요. " if ko else "I checked again. ") + header
    if count and (advance or listing or review_count):
        offset = previous.get("next_offset", 0) if advance else 0
        if offset >= count:
            return Answer(header + ("\n\n마지막 항목까지 보여드렸어요." if ko else "\n\nThat was the last page."), previous)
        return _list(conn, run, filters, offset, count, header, ctx, ko, review_count)
    if count:
        header += "\n\n" + ("해당 API 목록도 보여드릴까요?" if ko else "Show the matching APIs?")
    elif set(combined) == {"label"}:
        header += ("\n\n수집된 필드에 이 유형이 표시된 API가 없어요. 코드와 명세의 필드 수집 범위를 확인해 보세요." if ko
                   else "\n\nNo collected fields matched this label. Check code and specification coverage.")
    return Answer(header, ctx)
