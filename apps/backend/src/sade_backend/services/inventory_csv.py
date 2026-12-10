"""The Inventory as a CSV file for a spreadsheet: one API per row, a check per source (issue #119).

Everything the Inventory shows goes in: first the list's columns in the list's order (API, service, sources,
Base URL, Access Scope, State, Calls), then what the API panel adds (evidence, times, status codes,
sensitive labels, gateway, external paths, servers, code). Pure: rows come in as the inventory payloads GET /apis
reads, text comes out. Never log values. The words follow the screen's (frontend `pages/inventory/words.ts`),
in English or Korean.
"""

import csv
import io
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from sade_backend.models import read_priority

Lang = Literal["en", "ko"]

# (English, Korean) per column, in file order.
COLUMNS: tuple[tuple[str, str], ...] = (
    ("Method", "메서드"),
    ("API", "API"),
    ("Service", "서비스"),
    ("Code", "코드"),
    ("Spec", "Spec"),
    ("Log", "로그"),
    ("Base URL", "Base URL"),
    ("Access Scope", "접근 범위"),
    ("Access Scope Evidence", "접근 범위 근거"),
    ("State", "상태"),
    ("Spec Differences", "Spec 차이"),
    ("Calls", "호출 수"),
    ("First Seen", "최초 확인"),
    ("Last Seen", "최근 확인"),
    ("Status Codes", "상태 코드"),
    ("Sensitive Data", "민감정보"),
    ("Gateway", "게이트웨이"),
    ("External Paths", "외부 경로"),
    ("Server", "서버"),
    ("Handler", "핸들러"),
    ("Code Location", "코드 위치"),
    ("Priority", "우선순위"),
    ("Priority Status", "우선순위 평가 상태"),
    ("Priority Reasons", "우선순위 근거"),
    ("Priority Rule Version", "우선순위 규칙 버전"),
    ("Call observation", "호출 관측 근거"),
)
HEADER: dict[str, tuple[str, ...]] = {
    "en": tuple(en for en, _ in COLUMNS),
    "ko": tuple(ko for _, ko in COLUMNS),
}
# A source the API was found in. Empty when it was not.
CHECK = "✓"
# Not knowing reads as the dash, as on the screen.
DASH = "—"
# Several values in one cell (Base URLs, paths, servers).
JOIN = "; "


def _words(**pairs: tuple[str, str]) -> dict[str, dict[str, str]]:
    return {"en": {k: v[0] for k, v in pairs.items()}, "ko": {k: v[1] for k, v in pairs.items()}}


# State (12-06): Shadow or Zombie as on the Inventory screen (models.api_state), the dash for neither.
STATE_WORDS = _words(shadow=("Shadow", "Shadow"), zombie=("Zombie", "Zombie"))


def state_word(payload: Mapping[str, Any], lang: Lang) -> str:
    """Read the same stored deployment assessment as the Inventory list."""
    return STATE_WORDS[lang].get(payload.get("sade.state_value"), DASH)


ACCESS_SCOPE_WORDS = _words(public=("Public", "공개"), partner=("Partner", "파트너"), internal=("Internal", "내부"))
GATEWAY_WORDS = _words(via=("Via Gateway", "경유"), bypass=("Bypasses Gateway", "우회"))
BASE_URL_FROM = _words(
    settings=("Settings", "설정"), log=("Logs", "로그"), code_route=("Gateway route", "게이트웨이 라우트"),
    spec=("Spec servers", "Spec 서버 주소"),
)
EXPOSURE_FROM = _words(
    log_ip=("source IPs of this API in logs", "로그의 API 출발지 IP"),
    log_service=("source IPs of the service in logs", "로그의 서비스 출발지 IP"),
    code_route=("gateway routes in code", "코드의 게이트웨이 라우트"),
    settings_gateway=("gateway rules in settings", "설정의 게이트웨이 규칙"),
    spec_servers=("server addresses in the spec", "Spec의 서버 주소"),
    spec_x_internal=("x-internal in the spec", "Spec의 x-internal"),
)
EXTERNAL_PATH_FROM = _words(
    log=("Seen in logs before the gateway", "게이트웨이 앞단 로그에서 확인"),
    code_route=("Gateway route in code", "코드의 게이트웨이 라우트"),
    settings_gateway=("Gateway rule in settings", "설정의 게이트웨이 규칙"),
)
PARTNER = {"en": "called only from partner addresses", "ko": "파트너 주소에서만 호출됨"}
CALLS_WORD = {"en": "{n} calls", "ko": "호출 {n}회"}

# Excel reads UTF-8 only with the byte order mark in front.
BOM = "﻿"
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _text(value: Any) -> str:
    """A cell as text. A value a spreadsheet would run as a formula gets a quote in front."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _code_location(code: Mapping[str, Any] | None) -> str:
    if not code or not code.get("file"):
        return ""
    return f"{code['file']}:{code['line']}" if code.get("line") is not None else str(code["file"])


def _time(value: Any, utc_offset: int) -> str:
    """A time in the viewer's time zone (minutes east of UTC), to the minute. Empty when there is none."""
    if not value:
        return ""
    at = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at.astimezone(timezone(timedelta(minutes=utc_offset))).strftime("%Y-%m-%d %H:%M")


def _base_urls(payload: Mapping[str, Any], lang: Lang) -> str:
    """Each Base URL with where it was found, as the panel writes it: `https://a.com (Logs, 3 calls)`."""
    out = []
    for b in payload.get("sade.base_urls") or []:
        found = BASE_URL_FROM[lang].get(b.get("from"), b.get("from") or "")
        if b.get("calls") is not None:
            found += ", " + CALLS_WORD[lang].format(n=f"{b['calls']:,}")
        out.append(f"{b.get('url')} ({found})" if found else str(b.get("url")))
    return JOIN.join(out)


def _evidence(payload: Mapping[str, Any], lang: Lang) -> str:
    words = [EXPOSURE_FROM[lang].get(e, e) for e in payload.get("sade.exposure_from") or []]
    if payload.get("sade.exposure") == "partner":
        words.append(PARTNER[lang])
    return ", ".join(words)


def _external_paths(payload: Mapping[str, Any], lang: Lang) -> str:
    return JOIN.join(
        f"{x.get('path')} ({EXTERNAL_PATH_FROM[lang].get(x.get('from'), x.get('from'))})"
        for x in payload.get("sade.external_paths") or []
    )


def _status_codes(usage: Mapping[str, Any]) -> str:
    counts = usage.get("status_counts") or {}
    # "200 (2,990)": with a colon a spreadsheet reads "200: 41" as a time.
    return ", ".join(f"{code} ({n:,})" for code, n in sorted(counts.items()))


def _gateway(payload: Mapping[str, Any], lang: Lang) -> str:
    bypass = payload.get("sade.gateway_bypass")
    return DASH if bypass is None else GATEWAY_WORDS[lang]["bypass" if bypass else "via"]


def _differences(payload: Mapping[str, Any]) -> int | None:
    mismatch = payload.get("sade.mismatch")
    return None if mismatch is None else len(mismatch)


# Columns that hold a count (numbers in a spreadsheet) and checks (centred).
NUMBER_COLUMNS = frozenset({"Spec Differences", "Calls"})
CHECK_COLUMNS = frozenset({"Code", "Spec", "Log"})


def values(payload: Mapping[str, Any], lang: Lang = "en", utc_offset: int = 0) -> list[str | int | None]:
    """One API's values, in COLUMNS order: text, or an int for the counts. Shared by the CSV and the Excel file."""
    sources = payload.get("sade.sources") or {}
    usage = payload.get("sade.usage") or {}
    code = payload.get("sade.code") or {}
    priority = read_priority(payload.get("sade.priority"))
    assessment = priority.assessment
    if assessment:
        reasons = [
            (f"V4_MATRIX ({assessment.impact} × {assessment.reachability} → {assessment.matrix_rank})"
             if rule == "V4_MATRIX" else rule)
            for rule in assessment.applied_rules
        ]
    else:
        reasons = [reason.code for reason in priority.reasons]
    cells = [
        payload.get("http.request.method"),
        payload.get("sade.path_template"),
        payload.get("sade.service"),
        *(CHECK if sources.get(source) else "" for source in ("code", "spec", "log")),
        _base_urls(payload, lang),
        ACCESS_SCOPE_WORDS[lang].get(payload.get("sade.access_scope"), DASH),
        _evidence(payload, lang),
        state_word(payload, lang),
        _differences(payload),
        # The screen writes 0 when no call was seen, also when the service sent no logs.
        DASH if usage.get("reason") == "gateway_scope_incomplete" else usage.get("calls") or 0,
        _time(usage.get("first_seen"), utc_offset),
        _time(usage.get("last_seen"), utc_offset),
        _status_codes(usage),
        ", ".join(payload.get("sade.sensitive_labels") or []),
        _gateway(payload, lang),
        _external_paths(payload, lang),
        JOIN.join(payload.get("sade.hosts") or []),
        code.get("handler"),
        _code_location(code),
        priority.grade or (DASH if priority.assessment else None),
        priority.status,
        JOIN.join(reasons),
        priority.rule_version,
        JOIN.join(filter(None, [
            {"route_not_found": ("Spec only · 404/405", "명세에만 등록 · 404/405 관측"),
             "gateway_not_called": ("No calls at gateway", "게이트웨이 관측 기간 내 미호출"),
             "gateway_scope_incomplete": ("Gateway coverage incomplete", "게이트웨이 관측 범위 부족")}
            .get(usage.get("reason"), ("", ""))[lang == "ko"],
            *(f"{v['service']} ({v['calls']})" for v in payload.get("sade.log_via") or []),
            *(" ".join(str(c[k]) for k in ("gateway", "path", "environment", "start", "end") if c.get(k))
              for c in usage.get("gateway_coverage") or []),
        ])),
    ]
    return cells


def row(payload: Mapping[str, Any], lang: Lang = "en", utc_offset: int = 0) -> list[str]:
    """One API's CSV cells, in COLUMNS order."""
    return [_text(cell) for cell in values(payload, lang, utc_offset)]


def render(payloads: Iterable[Mapping[str, Any]], lang: Lang = "en", utc_offset: int = 0) -> str:
    """The whole file: the mark, the header row, then one row per API in the order given."""
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(HEADER[lang])
    for payload in payloads:
        writer.writerow(row(payload, lang, utc_offset))
    return BOM + out.getvalue()
