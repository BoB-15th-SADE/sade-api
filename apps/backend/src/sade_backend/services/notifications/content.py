"""Build semantic P1 content from stored rules and the existing guidance catalog; no LLM."""

from urllib.parse import urlencode

from sade_backend.services.framework_checks import CATALOG
from .models import NotificationContent

CHECKS = {check["id"]: check for area in CATALOG["영역"] for item in area["항목"] for check in item["점검"]}
P1_CHECKS = {"P1_EXTERNAL_HTTP_SENSITIVE": ("3.5.3-1",), "P1_URL_LONG_CREDENTIAL": ("3.5.3-3", "3.4.4-2", "3.4.4-3")}
P1_REASONS = {
    "P1_EXTERNAL_HTTP_SENSITIVE": "민감정보가 포함된 평문 HTTP 전송이 관측됐습니다.",
    "P1_URL_LONG_CREDENTIAL": "URL 경로 또는 쿼리에 비밀번호나 장기 인증정보가 포함된 전송이 관측됐습니다.",
}
# 3.4.4 action ② points at the guide's deadline table; a URL credential seen in logs is its "suspected exposure" row.
CHECK_SUMMARIES = {"3.4.4-2": ("노출이 의심되는 인증정보는 즉시 회수한다.",)}



def short(value, limit=300):
    return " ".join(str(value).split())[:limit]


def build(api, run_id, handles, dashboard_url):
    rules = list(dict.fromkeys(rule for rule in api.priority.matched_rules if rule.startswith("P1_")))[:4]
    reasons = list(dict.fromkeys(P1_REASONS.get(rule, "저장된 P1 판정 근거는 상세 화면에서 확인해 주세요.")
                                 for rule in rules)) or ["저장된 P1 판정 근거는 상세 화면에서 확인해 주세요."]
    check_ids = list(dict.fromkeys(key for rule in rules for key in P1_CHECKS.get(rule, ())))
    guidance = []
    for key in check_ids:
        check = CHECKS[key]
        guidance.extend(CHECK_SUMMARIES.get(key, (check["조치_사항"], *check.get("조치_세부", [])[:2])))
    guidance = list(dict.fromkeys(guidance)) or [
        "해당 판정에 연결된 기존 조치 안내가 없습니다. 상세 근거를 확인해 주세요."]

    url = None
    if dashboard_url:
        url = dashboard_url.rstrip("/") + "/#/apis/" + api.api_ref + "?" + urlencode({"run_id": run_id})
        if len(url) > 3000:
            url = dashboard_url.rstrip("/") + "/#/inventory?" + urlencode({"run_id": run_id})
        if len(url) > 3000:
            url = None
    return NotificationContent(
        title="[담당 API 점검 요청]", method=short(api.method),
        path=short(api.path_template.split("?")[0], 600),
        owners=tuple(handle.removeprefix("@") for handle in handles),
        reasons=tuple(short(item) for item in reasons), actions=tuple(short(item) for item in guidance),
        detail_url=url,
    )
